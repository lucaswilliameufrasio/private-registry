package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"private-registry/internal/hexregistry"
	"private-registry/internal/repositories"
	"private-registry/internal/storage"
)

func (h *authHTTP) registerHexRoutes(router chi.Router) {
	api := "/api/v1/workspaces/{workspaceID}/repositories/{repositoryID}/hex"
	router.Post(api+"/releases", h.hexSubmit)
	router.Get(api+"/reviews", h.hexReviews)
	router.Get(api+"/reviews/{releaseID}/archive", h.hexReviewArchive)
	router.Post(api+"/reviews/{releaseID}/{decision}", h.hexDecide)
	router.Get(api+"/keys", h.hexKeys)
	router.Post(api+"/keys", h.hexAddKey)
	router.Delete(api+"/keys/{keyID}", h.hexRetireKey)

	base := "/hex/{workspaceID}/{repositoryID}/{keyID}"
	for _, path := range []string{"/public_key", "/names", "/versions", "/packages/{name}", "/tarballs/{filename}"} {
		router.Get(base+path, h.hexRead)
		router.Head(base+path, h.hexRead)
	}
}

func writeHexError(response http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, hexregistry.ErrArchive):
		writeAPIError(response, http.StatusBadRequest, "invalid_hex_archive")
	case errors.Is(err, hexregistry.ErrConflict):
		writeAPIError(response, http.StatusConflict, "hex_conflict")
	case errors.Is(err, hexregistry.ErrQuota):
		writeAPIError(response, http.StatusConflict, "logical_quota_exceeded")
	case errors.Is(err, hexregistry.ErrNotFound), errors.Is(err, repositories.ErrFormatMismatch):
		writeAPIError(response, http.StatusNotFound, "hex_resource_unavailable")
	case errors.Is(err, repositories.ErrPersonalTokenUnavailable):
		writeAPIError(response, http.StatusUnauthorized, "authentication_required")
	default:
		writeGoManagementError(response, err)
	}
}

func hexScope(request *http.Request) (string, string) {
	return chi.URLParam(request, "workspaceID"), chi.URLParam(request, "repositoryID")
}

func (h *authHTTP) hexSubmit(response http.ResponseWriter, request *http.Request) {
	actor, ok := h.goMutation(response, request)
	if !ok {
		return
	}
	workspace, repository := hexScope(request)
	if err := h.hex.CheckPublisher(request.Context(), actor, workspace, repository); err != nil {
		writeHexError(response, err)
		return
	}
	select {
	case h.hexUploadSlots <- struct{}{}:
		defer func() { <-h.hexUploadSlots }()
	default:
		writeAPIError(response, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	request, cancel, ok := goRequestContext(response, request, true)
	if !ok {
		return
	}
	defer cancel()
	limit := min(h.maxUploadBytes, int64(hexregistry.MaxArchiveBytes))
	body, err := io.ReadAll(http.MaxBytesReader(response, request.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeAPIError(response, http.StatusRequestEntityTooLarge, "request_too_large")
		} else {
			writeHexError(response, hexregistry.ErrArchive)
		}
		return
	}
	receipt, err := h.hex.Submit(request.Context(), actor, workspace, repository, body)
	if err != nil {
		writeHexError(response, err)
		return
	}
	writeJSON(response, http.StatusOK, receipt)
}

func (h *authHTTP) hexReviews(response http.ResponseWriter, request *http.Request) {
	session, ok := h.validateAuthenticatedSession(response, request)
	if !ok {
		return
	}
	workspace, repository := hexScope(request)
	items, err := h.hex.Reviews(request.Context(), session.UserID, workspace, repository, request.URL.Query().Get("after"))
	if err != nil {
		writeHexError(response, err)
		return
	}
	response.Header().Set("Cache-Control", "private, no-store")
	writeJSON(response, http.StatusOK, items)
}

func (h *authHTTP) hexDecide(response http.ResponseWriter, request *http.Request) {
	actor, ok := h.goMutation(response, request)
	if !ok {
		return
	}
	decision := chi.URLParam(request, "decision")
	if decision != "approve" && decision != "reject" {
		writeHexError(response, hexregistry.ErrNotFound)
		return
	}
	workspace, repository := hexScope(request)
	if err := h.hex.Decide(request.Context(), actor, workspace, repository, chi.URLParam(request, "releaseID"), decision == "approve"); err != nil {
		writeHexError(response, err)
		return
	}
	writeNoContent(response)
}

func (h *authHTTP) hexReviewArchive(response http.ResponseWriter, request *http.Request) {
	session, ok := h.validateAuthenticatedSession(response, request)
	if !ok {
		return
	}
	select {
	case h.hexReadSlots <- struct{}{}:
		defer func() { <-h.hexReadSlots }()
	default:
		writeAPIError(response, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	request, cancel, ok := hexReadContext(response, request)
	if !ok {
		return
	}
	defer cancel()
	h.hexObjectResponse(response, request, "", session.UserID)
}

func hexReadContext(response http.ResponseWriter, request *http.Request) (*http.Request, context.CancelFunc, bool) {
	deadline := time.Now().Add(goRequestTimeout)
	controller := http.NewResponseController(response)
	if err := controller.SetWriteDeadline(deadline); err != nil {
		writeAPIError(response, http.StatusServiceUnavailable, "temporarily_unavailable")
		return request, func() {}, false
	}
	ctx, cancel := context.WithDeadline(request.Context(), deadline)
	return request.WithContext(ctx), func() {
		cancel()
		_ = controller.SetWriteDeadline(time.Time{})
	}, true
}

func (h *authHTTP) hexObjectResponse(response http.ResponseWriter, request *http.Request, bearer, reviewer string) {
	workspace, repository := hexScope(request)
	var reader io.ReadCloser
	var size int64
	var etag string
	var err error
	if reviewer != "" {
		reader, size, err = h.hex.OpenReview(request.Context(), reviewer, workspace, repository, chi.URLParam(request, "releaseID"))
	} else {
		var info storage.ObjectInfo
		reader, info, err = h.hex.OpenArchive(request.Context(), bearer, workspace, repository, chi.URLParam(request, "keyID"), chi.URLParam(request, "filename"))
		size = info.Size
		etag = `"` + info.Key.SHA256 + `"`
	}
	if err != nil {
		writeHexError(response, err)
		return
	}
	defer reader.Close()
	response.Header().Set("Content-Disposition", "attachment")
	writeHexResource(response, request, reader, size, etag)
}

func writeHexResource(response http.ResponseWriter, request *http.Request, data io.Reader, size int64, etag string) {
	setAuthResponseHeaders(response)
	response.Header().Set("Cache-Control", "private, no-store")
	response.Header().Set("Vary", "Authorization")
	if etag != "" {
		response.Header().Set("ETag", etag)
		for _, condition := range request.Header.Values("If-None-Match") {
			for _, candidate := range strings.Split(condition, ",") {
				tag := strings.TrimSpace(candidate)
				if tag == "*" || strings.TrimPrefix(tag, "W/") == etag {
					response.WriteHeader(http.StatusNotModified)
					return
				}
			}
		}
	}
	response.Header().Set("Content-Type", "application/octet-stream")
	response.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	response.WriteHeader(http.StatusOK)
	if request.Method != http.MethodHead {
		_, _ = io.CopyN(response, data, size)
	}
}

func (h *authHTTP) hexRead(response http.ResponseWriter, request *http.Request) {
	workspace, repository, ok := h.npmReadScope(response, request)
	if !ok {
		return
	}
	// Hex auth-key is sent verbatim. The spike also demonstrated Basic.
	request = request.Clone(request.Context())
	if values := request.Header.Values("Authorization"); len(values) == 1 {
		if strings.HasPrefix(values[0], "prp_") {
			request.Header.Set("Authorization", "Bearer "+values[0])
		} else if user, token, ok := request.BasicAuth(); ok && user == "hex" && strings.HasPrefix(token, "prp_") {
			request.Header.Set("Authorization", "Bearer "+token)
		}
	}
	bearer, ok := h.npmReadCredential(response, request, workspace, repository)
	if !ok {
		return
	}
	select {
	case h.hexReadSlots <- struct{}{}:
		defer func() { <-h.hexReadSlots }()
	default:
		writeAPIError(response, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	request, cancel, ok := hexReadContext(response, request)
	if !ok {
		return
	}
	defer cancel()
	if chi.URLParam(request, "filename") != "" {
		h.hexObjectResponse(response, request, bearer, "")
		return
	}
	name := chi.URLParam(request, "name")
	resource := "package"
	if name == "" {
		resource = request.URL.Path[strings.LastIndexByte(request.URL.Path, '/')+1:]
	}
	data, err := h.hex.Metadata(request.Context(), bearer, workspace, repository, chi.URLParam(request, "keyID"), resource, name)
	if err != nil {
		writeHexError(response, err)
		return
	}
	writeHexResource(response, request, bytes.NewReader(data), int64(len(data)), "")
}

type hexConsumerKey struct {
	hexregistry.Key
	URL string `json:"url"`
}

func (h *authHTTP) hexConsumerKey(workspace, repository string, key hexregistry.Key) hexConsumerKey {
	return hexConsumerKey{Key: key, URL: h.canonicalOrigin + "/hex/" + workspace + "/" + repository + "/" + key.ID}
}

func (h *authHTTP) hexKeys(response http.ResponseWriter, request *http.Request) {
	session, ok := h.validateAuthenticatedSession(response, request)
	if !ok {
		return
	}
	workspace, repository := hexScope(request)
	name, keys, err := h.hex.Keys(request.Context(), session.UserID, workspace, repository)
	if err != nil {
		writeHexError(response, err)
		return
	}
	items := make([]hexConsumerKey, 0, len(keys))
	for _, key := range keys {
		items = append(items, h.hexConsumerKey(workspace, repository, key))
	}
	response.Header().Set("Cache-Control", "private, no-store")
	writeJSON(response, http.StatusOK, struct {
		Repository string           `json:"repository"`
		Keys       []hexConsumerKey `json:"keys"`
	}{name, items})
}

func (h *authHTTP) hexAddKey(response http.ResponseWriter, request *http.Request) {
	actor, ok := h.goMutation(response, request)
	if !ok {
		return
	}
	select {
	case h.hexKeySlots <- struct{}{}:
		defer func() { <-h.hexKeySlots }()
	default:
		writeAPIError(response, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	workspace, repository := hexScope(request)
	key, err := h.hex.AddKey(request.Context(), actor, workspace, repository)
	if err != nil {
		writeHexError(response, err)
		return
	}
	writeJSON(response, http.StatusCreated, h.hexConsumerKey(workspace, repository, key))
}

func (h *authHTTP) hexRetireKey(response http.ResponseWriter, request *http.Request) {
	actor, ok := h.goMutation(response, request)
	if !ok {
		return
	}
	workspace, repository := hexScope(request)
	if err := h.hex.RetireKey(request.Context(), actor, workspace, repository, chi.URLParam(request, "keyID")); err != nil {
		writeHexError(response, err)
		return
	}
	writeNoContent(response)
}
