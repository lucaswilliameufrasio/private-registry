package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"private-registry/internal/auth"
	"private-registry/internal/config"
	"private-registry/internal/scim"
)

func TestAuthentikSCIMControlsOIDCSignIn(t *testing.T) {
	fixture := newAuthHTTPFixture(t)
	const callback = authTestOrigin + "/api/v1/auth/authentik/callback"
	const subject = "315f1cf9121d00cb955ee94fee98e0858d40130b8490d412d21199ffdc94851d0"
	ctx := context.Background()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeMuira{t: t, key: key}
	fake.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/token" {
			fake.serve(w, r)
			return
		}
		client, secret, basic := r.BasicAuth()
		if !basic || client != muiraTestClientID || secret != muiraTestClientSecret ||
			r.Method != http.MethodPost || r.ParseForm() != nil || r.PostForm.Get("grant_type") != "authorization_code" ||
			r.PostForm.Get("redirect_uri") != callback {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		code := strings.Split(r.PostForm.Get("code"), ".")
		digest := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if len(code) != 3 || code[0] != base64.RawURLEncoding.EncodeToString(digest[:]) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "synthetic-oidc-token", "token_type": "Bearer",
			"id_token": fake.sign(muiraGrant{audience: muiraTestClientID, subject: code[2], nonce: code[1]}),
		})
	}))
	defer fake.server.Close()
	client := fake.server.Client()
	client.Timeout = 5 * time.Second
	oidc, err := auth.NewAuthentikLogin(fixture.service, auth.AuthentikOptions{
		Issuer: fake.server.URL, ClientID: muiraTestClientID, ClientSecret: muiraTestClientSecret,
		RedirectURL: callback, HTTPClient: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	directory := scim.New(fixture.db, config.SQLite)
	if err := directory.Configure(ctx, fake.server.URL, time.Hour); err != nil {
		t.Fatal(err)
	}
	bearer, snapshotBearer := strings.Repeat("x", 32), strings.Repeat("y", 32)
	receiver, err := scim.NewReceiver(directory, bearer, snapshotBearer, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	options := AuthHTTPConfig{CanonicalOrigin: authTestOrigin, AssetOrigin: authTestAssetOrigin}
	newHandler := func(options AuthHTTPConfig) (http.Handler, error) {
		return NewHandler(NewHealth(fixture.db), fixture.service, fixture.workspaceService, fixture.repositoryService, fixture.artifactService, options)
	}
	disabled, err := newHandler(options)
	if err != nil {
		t.Fatal(err)
	}
	if r := authHTTPRequest(disabled, "GET", "/scim/v2/Users", "", "", "registry.example"); r.Code != 404 {
		t.Fatalf("SCIM exposed by default: %d", r.Code)
	}
	options.SCIM = receiver
	if _, err := newHandler(options); err == nil {
		t.Fatal("SCIM receiver enabled without OIDC")
	}
	options.Authentik = oidc
	handler, err := newHandler(options)
	if err != nil {
		t.Fatal(err)
	}
	scimRequest := func(method, path, credential, payload string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, authTestOrigin+path, strings.NewReader(payload))
		r.Header.Set("Content-Type", "application/scim+json")
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d, want %d: %s", method, path, w.Code, want, w.Body)
		}
		return w
	}
	login := func(subject string, wrongNonce bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		start := authHTTPRequest(handler, "GET", "/api/v1/auth/authentik/start", "", "", "registry.example")
		if start.Code != 302 {
			t.Fatalf("Authentik start: %d %s", start.Code, start.Body)
		}
		location, err := url.Parse(start.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		query := location.Query()
		if query.Get("code_challenge_method") != "S256" || query.Get("redirect_uri") != callback ||
			query.Get("client_id") != muiraTestClientID || query.Get("nonce") == "" {
			t.Fatal("invalid authorize redirect")
		}
		nonce := query.Get("nonce")
		if wrongNonce {
			nonce = "wrong-nonce"
		}
		code := query.Get("code_challenge") + "." + nonce + "." + subject
		cookies := responseCookies(start)
		response := authHTTPRequestWithCookies(handler, "GET", "/api/v1/auth/authentik/callback?state="+url.QueryEscape(query.Get("state"))+
			"&code="+url.QueryEscape(code), "", "", "registry.example", cookies, "")
		if response.Code != want {
			t.Fatalf("Authentik callback: %d, want %d: %s", response.Code, want, response.Body)
		}
		return response
	}
	login(subject, false, 401)
	body := fmt.Sprintf(`{"externalId":%q,"userName":%q,"displayName":"Synthetic Directory User","active":true}`, subject, authTestLogin)
	created := scimRequest("POST", "/scim/v2/Users", bearer, body, 201)
	login(subject, false, 401)
	reconcile := fmt.Sprintf(`{"revision":1,"observed_at":%q,"users":[%s],"groups":[]}`, time.Now().UTC().Format(time.RFC3339Nano), body)
	scimRequest("PUT", "/api/v1/scim/reconciliation", snapshotBearer, reconcile, 204)
	login(subject, true, 401)
	login("different-subject", false, 401)
	credentials := assertSessionCookies(t, login(subject, false, 200))
	if _, err := fixture.service.ValidateSession(ctx, credentials[sessionCookieName].Value); err != nil {
		t.Fatal(err)
	}
	// An overdue snapshot reaches its deadline even without a failure
	// report, worker, or materialized suspension.
	if _, err := fixture.db.Exec(`UPDATE registry_scim_directory SET expected_by_ms = ?`,
		time.Now().Add(-2*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	login(subject, false, 401)
	if _, err := fixture.service.ValidateSession(ctx, credentials[sessionCookieName].Value); err == nil {
		t.Fatal("overdue Authentik account retained its registry session")
	}
	adminCookies := muiraAdminMFACookies(t, handler)
	scimRequest("PATCH", created.Header().Get("Location"), bearer, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 200)
	login(subject, false, 401)
	if _, err := fixture.service.ValidateSession(ctx, credentials[sessionCookieName].Value); err == nil {
		t.Fatal("deactivated Authentik account retained its registry session")
	}
	response := authHTTPRequestWithCookies(handler, "GET", "/api/v1/admin/scim", "", "", "registry.example", adminCookies, "")
	if response.Code != 200 {
		t.Fatalf("local administrator could not read SCIM health: %d %s", response.Code, response.Body)
	}
	t.Run("admin HTTP1 rejected bodies", func(t *testing.T) {
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		client := server.Client()
		client.Timeout = 2 * time.Second
		checkRejection := func(method, path string, want int) {
			t.Helper()
			request, err := http.NewRequest(method, server.URL+path, strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			request.Host = "registry.example"
			request.Header.Set("Origin", authTestOrigin)
			request.Header.Set("Content-Type", "text/plain")
			request.Header.Set("Expect", "100-continue")
			request.Header.Set(csrfHeaderName, adminCookies[csrfCookieName].Value)
			for _, cookie := range adminCookies {
				request.AddCookie(cookie)
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != want || !response.Close {
				t.Fatalf("%s: status = %d, want %d; close = %t", path, response.StatusCode, want, response.Close)
			}
		}
		checkRejection(http.MethodPost, "/api/v1/admin/scim/users/synthetic/exception", http.StatusUnsupportedMediaType)
		checkRejection(http.MethodPut, "/api/v1/admin/scim/mappings", http.StatusUnsupportedMediaType)
		if _, err := fixture.db.ExecContext(ctx, `DELETE FROM registry_instance_admins`); err != nil {
			t.Fatal(err)
		}
		checkRejection(http.MethodPost, "/api/v1/admin/scim/users/synthetic/exception", http.StatusForbidden)
		checkRejection(http.MethodPut, "/api/v1/admin/scim/mappings", http.StatusForbidden)
	})
}
