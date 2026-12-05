package scim

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const messageURN = "urn:ietf:params:scim:api:messages:2.0:"
const scimPath = "/scim/v2/"

type Receiver struct {
	Directory    *Directory
	token        [32]byte
	snapshot     [32]byte
	interval     time.Duration
	slots        chan struct{}
	snapshotSlot chan struct{}
}

func NewReceiver(d *Directory, token, snapshotToken string, interval time.Duration) (*Receiver, error) {
	if d == nil || !validText(token, 256) || !validText(snapshotToken, 256) ||
		strings.Contains(token, " ") || strings.Contains(snapshotToken, " ") ||
		len(token) < 32 || len(snapshotToken) < 32 || token == snapshotToken ||
		interval < time.Minute || interval > time.Hour {
		return nil, ErrInvalid
	}
	return &Receiver{Directory: d, token: sha256.Sum256([]byte(token)),
		snapshot: sha256.Sum256([]byte(snapshotToken)), interval: interval,
		slots: make(chan struct{}, 4), snapshotSlot: make(chan struct{}, 1)}, nil
}

func (s *Receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.serve(w, r, s.token, s.slots, s.resources)
}

func (s *Receiver) Reconciliation(w http.ResponseWriter, r *http.Request) {
	s.serve(w, r, s.snapshot, s.snapshotSlot, func(w http.ResponseWriter, r *http.Request) error {
		switch r.Method {
		case http.MethodGet:
			status, err := s.Directory.Status(r.Context())
			if err != nil {
				return err
			}
			write(w, http.StatusOK, status)
		case http.MethodPut:
			var snapshot Snapshot
			if err := decode(w, r, &snapshot, 4<<20); err != nil {
				return err
			}
			if err := s.Directory.Reconcile(r.Context(), snapshot, s.interval); err != nil {
				return err
			}
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPost:
			var report Failure
			if err := decode(w, r, &report, 4<<10); err != nil {
				return err
			}
			if err := s.Directory.ReportFailure(r.Context(), report); err != nil {
				return err
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			return errMethod
		}
		return nil
	})
}

func (s *Receiver) serve(w http.ResponseWriter, r *http.Request, credential [32]byte, slots chan struct{}, endpoint func(http.ResponseWriter, *http.Request) error) {
	r, finish := WithHTTPDeadline(w, r, 20*time.Second)
	defer finish()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") || len(values[0]) > 263 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, "", "bearer authentication required")
		return
	}
	presented := sha256.Sum256([]byte(strings.TrimPrefix(values[0], "Bearer ")))
	if subtle.ConstantTimeCompare(presented[:], credential[:]) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, "", "bearer authentication required")
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "", "directory busy")
		return
	}
	if err := endpoint(w, r); err != nil {
		switch {
		case errors.Is(err, ErrInvalid):
			writeError(w, http.StatusBadRequest, "invalidValue", "invalid or unsupported directory data")
		case errors.Is(err, errFilter):
			writeError(w, http.StatusBadRequest, "invalidFilter", "unsupported filter")
		case errors.Is(err, errLarge):
			writeError(w, http.StatusRequestEntityTooLarge, "", "request too large")
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusNotFound, "", "resource not found")
		case errors.Is(err, ErrConflict):
			writeError(w, http.StatusConflict, "uniqueness", "directory state conflict")
		case errors.Is(err, errMethod):
			writeError(w, http.StatusMethodNotAllowed, "", "method not supported")
		default:
			writeError(w, http.StatusServiceUnavailable, "", "directory unavailable")
		}
	}
}

// WithHTTPDeadline bounds SCIM I/O through net/http's response finalization.
// The server owns the deadlines again when it starts the next request.
func WithHTTPDeadline(w http.ResponseWriter, r *http.Request, timeout time.Duration) (*http.Request, func()) {
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	deadline, _ := ctx.Deadline()
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(deadline)
	_ = controller.SetWriteDeadline(deadline)
	r = r.WithContext(ctx)
	if r.ProtoMajor != 1 || r.ContentLength == 0 {
		return r, cancel
	}

	// While the body is pending, prevent net/http from draining it before
	// sending an early response. Restore the original headers on EOF.
	headers := w.Header()
	connection := headers.Values("Connection")
	headers.Set("Connection", "close")
	body := &scimHTTPBody{ReadCloser: r.Body, onEOF: func() {
		headers.Del("Connection")
		for _, value := range connection {
			headers.Add("Connection", value)
		}
	}}
	r.Body = body
	return r, func() {
		cancel()
		if body.onEOF != nil {
			// net/http may still try to drain on Body.Close after flushing.
			_ = controller.SetReadDeadline(time.Now())
		}
	}
}

type scimHTTPBody struct {
	io.ReadCloser
	onEOF func()
}

func (b *scimHTTPBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF && b.onEOF != nil {
		b.onEOF()
		b.onEOF = nil
	}
	return n, err
}

func (s *Receiver) resources(w http.ResponseWriter, r *http.Request) error {
	path := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, scimPath), "/")
	collection, id, item := strings.Cut(path, "/")
	if collection == "ServiceProviderConfig" && !item && r.Method == http.MethodGet {
		write(w, http.StatusOK, providerConfig())
		return nil
	}
	if collection != users && collection != groups || item && !validID(id) {
		return ErrNotFound
	}
	if r.Method == http.MethodGet {
		if item {
			resource, err := s.Directory.read(r.Context(), collection, id)
			if err != nil {
				return err
			}
			write(w, http.StatusOK, resource)
			return nil
		}
		if len(r.URL.RawQuery) > 4096 {
			return ErrInvalid
		}
		list, err := parseList(r, collection)
		if err != nil {
			return err
		}
		page, err := s.Directory.list(r.Context(), collection, list)
		if err != nil {
			return err
		}
		write(w, http.StatusOK, page)
		return nil
	}
	var input Resource
	var operations []operation
	switch {
	case !item && r.Method == http.MethodPost, item && r.Method == http.MethodPut:
		if err := decode(w, r, &input, 1<<20); err != nil {
			return err
		}
	case item && r.Method == http.MethodPatch:
		var patch struct {
			Schemas []string    `json:"schemas"`
			Ops     []operation `json:"Operations"`
		}
		if err := decode(w, r, &patch, 1<<20); err != nil {
			return err
		}
		// Authentik may omit the default schema when serializing PATCH.
		if len(patch.Schemas) > 0 && (len(patch.Schemas) != 1 || patch.Schemas[0] != messageURN+"PatchOp") ||
			len(patch.Ops) < 1 || len(patch.Ops) > 100 {
			return ErrInvalid
		}
		operations = patch.Ops
	case item && r.Method == http.MethodDelete:
	default:
		return errMethod
	}
	resource, err := s.Directory.mutate(r.Context(), collection, r.Method, id, input, operations)
	if err != nil {
		return err
	}
	switch r.Method {
	case http.MethodPost:
		w.Header().Set("Location", scimPath+collection+"/"+resource.ID)
		write(w, http.StatusCreated, resource)
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	default:
		write(w, http.StatusOK, resource)
	}
	return nil
}

var (
	errMethod = errors.New("unsupported method")
	errFilter = errors.New("unsupported filter")
	errLarge  = errors.New("body too large")
	eqFilter  = regexp.MustCompile(`(?i)^([a-z]+)\s+eq\s+("(?:[^"\\]|\\.)*")$`)
)

type listRequest struct {
	start, count int
	column, val  string
}

type listResponse struct {
	Schemas []string   `json:"schemas"`
	Total   int        `json:"totalResults"`
	Start   int        `json:"startIndex"`
	Count   int        `json:"itemsPerPage"`
	Items   []Resource `json:"Resources"`
}

func parseList(r *http.Request, collection string) (listRequest, error) {
	list := listRequest{start: 1, count: 100}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return list, ErrInvalid
	}
	for key, limit := range map[string]*int{"startIndex": &list.start, "count": &list.count} {
		if values, set := query[key]; set {
			value, err := strconv.Atoi(values[0])
			if err != nil || len(values) != 1 || value < 0 || value > 1_000_000 {
				return list, ErrInvalid
			}
			*limit = value
		}
	}
	list.start = max(1, list.start)
	list.count = min(200, list.count)
	if filters, set := query["filter"]; set {
		match := eqFilter.FindStringSubmatch(strings.TrimSpace(filters[0]))
		if len(filters) != 1 || match == nil || json.Unmarshal([]byte(match[2]), &list.val) != nil {
			return list, errFilter
		}
		switch strings.ToLower(match[1]) {
		case "externalid":
			list.column = "external_id"
		case "displayname":
			list.column = "display_name"
		case "id":
			_, list.column = source(collection)
		case "username":
			if collection != users {
				return list, errFilter
			}
			list.column = "username"
		default:
			return list, errFilter
		}
	}
	return list, nil
}

func (d *Directory) read(ctx context.Context, collection, id string) (Resource, error) {
	var result Resource
	err := d.write(ctx, func(t transaction) error {
		_, column := source(collection)
		var err error
		result, err = t.find(collection, column, id, false)
		return err
	})
	return result, err
}

func (d *Directory) list(ctx context.Context, collection string, list listRequest) (listResponse, error) {
	page := listResponse{Schemas: []string{messageURN + "ListResponse"}, Start: list.start, Items: []Resource{}}
	err := d.write(ctx, func(t transaction) error {
		table, id := source(collection)
		selection := ` FROM ` + table + ` WHERE deleted = 0`
		args := []any{list.count, list.start - 1}
		if list.column != "" {
			selection += ` AND ` + list.column + ` = $1`
			args = append([]any{list.val}, args...)
			if err := t.row(`SELECT count(*)`+selection, list.val).Scan(&page.Total); err != nil {
				return err
			}
		} else if err := t.row(`SELECT count(*)` + selection).Scan(&page.Total); err != nil {
			return err
		}
		limit := ` LIMIT $1 OFFSET $2`
		if list.column != "" {
			limit = ` LIMIT $2 OFFSET $3`
		}
		rows, err := t.rows(`SELECT `+id+selection+` ORDER BY `+id+limit, args...)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var value string
			if err := rows.Scan(&value); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, value)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, value := range ids {
			resource, err := t.find(collection, id, value, false)
			if err != nil {
				return err
			}
			page.Items = append(page.Items, resource)
		}
		page.Count = len(page.Items)
		return nil
	})
	return page, err
}

func providerConfig() map[string]any {
	return map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"patch":   map[string]bool{"supported": true},
		"filter":  map[string]any{"supported": true, "maxResults": 200},
		// Authentik also reads maxOperations to chunk group PATCH requests.
		"bulk":           map[string]any{"supported": false, "maxOperations": 100, "maxPayloadSize": 0},
		"sort":           map[string]bool{"supported": false},
		"etag":           map[string]bool{"supported": false},
		"changePassword": map[string]bool{"supported": false},
		"authenticationSchemes": []map[string]any{{
			"type": "oauthbearertoken", "name": "Bearer Token", "description": "Directory-specific bearer credential", "primary": true,
		}},
	}
}

func decode(w http.ResponseWriter, r *http.Request, value any, size int64) error {
	content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || content != "application/scim+json" && content != "application/json" {
		return ErrInvalid
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, size))
	err = decoder.Decode(value)
	if err == nil {
		err = decoder.Decode(new(json.RawMessage))
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		return errLarge
	}
	return ErrInvalid
}

func write(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, kind, detail string) {
	body := map[string]any{"schemas": []string{messageURN + "Error"}, "status": strconv.Itoa(status), "detail": detail}
	if kind != "" {
		body["scimType"] = kind
	}
	write(w, status, body)
}
