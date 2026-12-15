package server

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"private-registry/internal/auth"
	"private-registry/internal/scim"
)

const authentikCookie = "__Host-registry-authentik-state"

func (h *authHTTP) registerAuthentikRoutes(router chi.Router, receiver *scim.Receiver, login *auth.AuthentikLogin) {
	canonicalTLS := func(handler http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			origin, err := normalizeOrigin("https://" + r.Host)
			if err != nil || origin != h.canonicalOrigin || !requestUsesHTTPS(r, h.trustedProxies) {
				_, finish := scim.WithHTTPDeadline(w, r, 10*time.Second)
				defer finish()
				w.WriteHeader(http.StatusForbidden)
				return
			}
			handler(w, r)
		}
	}
	router.HandleFunc("/scim/v2/*", canonicalTLS(receiver.ServeHTTP))
	router.HandleFunc("/api/v1/scim/reconciliation", canonicalTLS(receiver.Reconciliation))
	router.Get("/api/v1/auth/authentik/start", func(w http.ResponseWriter, r *http.Request) {
		setAuthResponseHeaders(w)
		if !h.requireCanonicalNavigation(w, r) {
			return
		}
		if r.URL.RawQuery != "" {
			writeAPIError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		start, err := login.Begin(r.Context())
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeAuthentikState(w, start.SealedState, int(start.ExpiresIn.Seconds()))
		w.Header().Set("Location", start.AuthorizeURL)
		w.WriteHeader(http.StatusFound)
	})
	router.Get("/api/v1/auth/authentik/callback", func(w http.ResponseWriter, r *http.Request) {
		setAuthResponseHeaders(w)
		if !h.requireCanonicalNavigation(w, r) {
			return
		}
		sealed, found, err := uniqueCookie(r, authentikCookie)
		writeAuthentikState(w, "", -1)
		if err != nil || !found || len(r.URL.RawQuery) > 8192 {
			writeAPIError(w, http.StatusUnauthorized, "authentication_failed")
			return
		}
		query := r.URL.Query()
		if len(query["state"]) != 1 || len(query["code"]) != 1 || query.Has("error") {
			writeAPIError(w, http.StatusUnauthorized, "authentication_failed")
			return
		}
		result, err := login.Complete(r.Context(), sealed, query.Get("state"), query.Get("code"))
		if err != nil {
			writeServiceError(w, err)
			return
		}
		setSessionCookies(w, result.Credentials)
		if browserNavigation(r) {
			redirectToInterface(w, "/#/login?stage="+string(result.Stage))
			return
		}
		writeJSON(w, http.StatusOK, loginResponse{Stage: string(result.Stage)})
	})
	router.Get("/api/v1/admin/scim", func(w http.ResponseWriter, r *http.Request) {
		session, ok := h.validateAuthenticatedSession(w, r)
		if !ok {
			return
		}
		if err := h.repositories.RequireInstanceAdministrator(r.Context(), session.UserID); err != nil {
			writeRepositoryError(w, err)
			return
		}
		setAuthResponseHeaders(w)
		status, err := receiver.Directory.Status(r.Context())
		if err != nil {
			writeSCIMAdminError(w, err)
			return
		}
		affected, err := receiver.Directory.Affected(r.Context())
		if err != nil {
			writeSCIMAdminError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			scim.Health
			Affected []scim.Affected `json:"affected"`
		}{status, affected})
	})
	router.Post("/api/v1/admin/scim/users/{userID}/exception", func(w http.ResponseWriter, r *http.Request) {
		r, finish := scim.WithHTTPDeadline(w, r, 10*time.Second)
		defer finish()
		actor, ok := h.scimAdminMutation(w, r)
		if !ok {
			return
		}
		var input struct {
			Reason  string `json:"reason"`
			Minutes int    `json:"minutes"`
		}
		if status := decodeJSONBody(w, r, &input); status != 0 {
			writeAPIError(w, status, requestErrorCode(status))
			return
		}
		if input.Minutes < 1 || input.Minutes > 60 {
			writeSCIMAdminError(w, scim.ErrInvalid)
			return
		}
		if err := receiver.Directory.GrantException(r.Context(), actor, chi.URLParam(r, "userID"), input.Reason, time.Duration(input.Minutes)*time.Minute); err != nil {
			writeSCIMAdminError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	router.Put("/api/v1/admin/scim/mappings", func(w http.ResponseWriter, r *http.Request) {
		r, finish := scim.WithHTTPDeadline(w, r, 10*time.Second)
		defer finish()
		actor, ok := h.scimAdminMutation(w, r)
		if !ok {
			return
		}
		var input struct {
			scim.Mapping
			Enabled *bool `json:"enabled"`
		}
		if status := decodeJSONBody(w, r, &input); status != 0 {
			writeAPIError(w, status, requestErrorCode(status))
			return
		}
		if input.Enabled == nil {
			writeSCIMAdminError(w, scim.ErrInvalid)
			return
		}
		if err := receiver.Directory.SetMapping(r.Context(), actor, input.Mapping, *input.Enabled); err != nil {
			writeSCIMAdminError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func (h *authHTTP) scimAdminMutation(w http.ResponseWriter, r *http.Request) (string, bool) {
	actor, ok := h.goMutation(w, r)
	if !ok {
		return "", false
	}
	if err := h.repositories.RequireInstanceAdministrator(r.Context(), actor); err != nil {
		writeRepositoryError(w, err)
		return "", false
	}
	return actor, true
}

func writeAuthentikState(w http.ResponseWriter, value string, age int) {
	http.SetCookie(w, &http.Cookie{
		Name: authentikCookie, Value: value, Path: "/", MaxAge: age,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func writeSCIMAdminError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, scim.ErrInvalid):
		writeAPIError(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, scim.ErrForbidden):
		writeAPIError(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, scim.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, scim.ErrConflict):
		writeAPIError(w, http.StatusConflict, "directory_state_conflict")
	default:
		writeAPIError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
	}
}
