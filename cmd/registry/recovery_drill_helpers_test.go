//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"private-registry/internal/auth"
	"private-registry/internal/bootstrap"
	"private-registry/internal/config"
	"private-registry/internal/database"
)

const (
	drillLogin    = "recovery.admin"
	drillPassword = "synthetic-recovery-drill-password-never-reuse"
	drillPackage  = "@fixture/recovery-drill"
	drillPayload  = "module.exports = 'original recovery drill bytes';\n"
)

type recoveryDrillRegistry struct {
	t     *testing.T
	ctx   context.Context
	root  string
	env   map[string]string
	tls   drillTLSFront
	proxy atomic.Pointer[httputil.ReverseProxy]
}

func newRecoveryDrillRegistry(t *testing.T, ctx context.Context, root string, backup map[string]string, driver config.DatabaseDriver) *recoveryDrillRegistry {
	t.Helper()
	registry := &recoveryDrillRegistry{t: t, ctx: ctx, root: root}
	// The canonical TLS origin survives backend restarts.
	registry.tls = newDrillTLSFront(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy := registry.proxy.Load()
		if proxy == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	for _, dir := range []string{"keys", "home"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	registry.env = map[string]string{
		"PATH":                      os.Getenv("PATH"),
		"HOME":                      filepath.Join(root, "home"),
		"REGISTRY_LISTEN_ADDRESS":   "127.0.0.1:0",
		"REGISTRY_DATABASE_DRIVER":  string(driver),
		"REGISTRY_DATA_DIR":         filepath.Join(root, "data"),
		"REGISTRY_CANONICAL_ORIGIN": registry.tls.URL,
		"REGISTRY_ASSET_ORIGIN":     "https://assets.example.invalid",
		"REGISTRY_TRUSTED_PROXIES":  "127.0.0.1",
		"REGISTRY_EXPERIMENTAL_NPM": "true",
	}
	registry.env["REGISTRY_MASTER_KEY_FILE"] = registry.masterKey()
	for key, value := range backup {
		registry.env[key] = value
	}
	return registry
}

func (r *recoveryDrillRegistry) masterKey() string {
	return filepath.Join(r.root, "keys", "master.key")
}

func (r *recoveryDrillRegistry) command(args ...string) *exec.Cmd {
	r.t.Helper()
	exe, err := os.Executable()
	if err != nil {
		r.t.Fatal(err)
	}
	command := exec.CommandContext(r.ctx, exe, append([]string{"-test.run=^TestRecoveryDrillCommandHelper$", "--"}, args...)...)
	command.Dir = r.root
	command.Env = []string{"REGISTRY_DRILL_CHILD=1", "GORACE=atexit_sleep_ms=0"}
	for key, value := range r.env {
		command.Env = append(command.Env, key+"="+value)
	}
	return command
}

// TestRecoveryDrillCommandHelper runs the CLI dispatcher against its local
// services. The network sandbox has its own isolated fixture.
func TestRecoveryDrillCommandHelper(t *testing.T) {
	if os.Getenv("REGISTRY_DRILL_CHILD") != "1" {
		t.Skip("only run in the recovery drill subprocess")
	}
	if len(os.Args) < 4 || os.Args[2] != "--" {
		t.Fatal("recovery drill subprocess requires a command")
	}
	args := os.Args[3:]
	if args[0] == "active-run" {
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		db, err := database.Open(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		var id string
		if err := db.QueryRowContext(t.Context(), `SELECT id FROM registry_object_operation_runs WHERE finished_at IS NULL`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		fmt.Println(id)
		os.Exit(0)
	}
	if args[0] != "seed-admin" {
		os.Args = append(os.Args[:1], args...)
		runCLI()
		os.Exit(0)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := bootstrap.CreateFirstAdmin(t.Context(), db, cfg.DatabaseDriver, bootstrap.AdminInput{
		LoginName: drillLogin, DisplayName: "Recovery drill administrator", Email: "recovery@example.invalid",
		Password: []byte(drillPassword), OperatorLabel: "recovery-drill",
	})
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	fmt.Println(admin)
	// Bypass the testing runner's PASS footer: stdout carries the fixture ID.
	os.Exit(0)
}

// activeOperationRun returns the id of the object-operation reservation the
// restored database carries from the source installation.
func (r *recoveryDrillRegistry) activeOperationRun(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(r.mustRun("active-run"))
}

func (r *recoveryDrillRegistry) mustRun(args ...string) string {
	r.t.Helper()
	output, err := r.command(args...).CombinedOutput()
	if err != nil {
		r.t.Fatalf("registry %s: %v\n%s", args[0], err, output)
	}
	return string(output)
}

func (r *recoveryDrillRegistry) mustFail(reason string, args ...string) {
	r.t.Helper()
	output, err := r.command(args...).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(output), reason) {
		r.t.Fatalf("registry %s did not reject for %q: %v\n%s", args[0], reason, err, output)
	}
}

func (r *recoveryDrillRegistry) serve() func() {
	r.t.Helper()
	cmd := r.command("serve")
	var logs bytes.Buffer
	addressLog := &serveAddressLog{ready: make(chan string, 1)}
	output := io.MultiWriter(&logs, addressLog)
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		r.t.Fatal(err)
	}
	done := make(chan struct{})
	var result error
	go func() {
		result = cmd.Wait()
		close(done)
	}()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		r.proxy.Store(nil)
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
			r.t.Errorf("signal registry: %v", err)
		}
		<-done // CommandContext also kills the process at the drill deadline.
		if result != nil {
			r.t.Errorf("serve stopped: %v\n%s", result, &logs)
		}
	}
	r.t.Cleanup(stop)
	address := addressLog.wait(r.t, r.ctx, done)
	target := "http://" + address
	waitForDrillHTTP(r.t, r.ctx, target+"/readyz", http.StatusNoContent, done)
	proxy := drillReverseProxy(r.t, target)
	r.proxy.Store(proxy)
	return stop
}

// serveAddressLog reads the CLI's structured startup message, including when
// os/exec delivers the log across multiple writes.
type serveAddressLog struct {
	ready   chan string
	pending []byte
	found   bool
}

func (l *serveAddressLog) Write(p []byte) (int, error) {
	if l.found {
		return len(p), nil
	}
	l.pending = append(l.pending, p...)
	for {
		line, rest, ok := bytes.Cut(l.pending, []byte{'\n'})
		if !ok {
			break
		}
		l.pending = rest
		var entry struct {
			Message string `json:"msg"`
			Address string `json:"address"`
		}
		if json.Unmarshal(line, &entry) == nil && entry.Message == "registry HTTP server listening" && entry.Address != "" {
			l.pending = nil
			l.found = true
			l.ready <- entry.Address
			break
		}
	}
	return len(p), nil
}

func (l *serveAddressLog) wait(t *testing.T, ctx context.Context, done <-chan struct{}) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	select {
	case address := <-l.ready:
		return address
	case <-done:
		t.Fatal("registry exited before reporting its HTTP address")
	case <-ctx.Done():
		t.Fatalf("registry did not report its HTTP address: %v", ctx.Err())
	}
	return ""
}

type drillTLSFront struct{ *httptest.Server }

func (f drillTLSFront) caPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Certificate().Raw})
}

func drillTLSProxy(t *testing.T, target string) drillTLSFront {
	t.Helper()
	return newDrillTLSFront(t, drillReverseProxy(t, target))
}

func drillReverseProxy(t *testing.T, target string) *httputil.ReverseProxy {
	t.Helper()
	upstream, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	proxy.Transport = transport
	t.Cleanup(transport.CloseIdleConnections)
	return proxy
}

func newDrillTLSFront(t *testing.T, handler http.Handler) drillTLSFront {
	t.Helper()
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Forwarded-Proto", "https")
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	return drillTLSFront{front}
}

func waitForDrillHTTP(t *testing.T, ctx context.Context, endpoint string, status int, done <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: time.Second, Transport: transport}
	ticker := time.NewTicker(30 * time.Millisecond)
	defer ticker.Stop()
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == status {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("readiness timed out for %s: %v", endpoint, ctx.Err())
		case <-done:
			t.Fatalf("registry exited before readiness at %s", endpoint)
		case <-ticker.C:
		}
	}
}

type drillBrowser struct {
	registry *recoveryDrillRegistry
	client   *http.Client
	origin   *url.URL
}

func (r *recoveryDrillRegistry) browser() drillBrowser {
	r.t.Helper()
	origin, err := url.Parse(r.tls.URL)
	if err != nil {
		r.t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		r.t.Fatal(err)
	}
	client := &http.Client{Transport: r.tls.Client().Transport, Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return drillBrowser{registry: r, client: client, origin: origin}
}

func (b drillBrowser) request(method, path, payload string, status int, output any) {
	t := b.registry.t
	t.Helper()
	request, err := http.NewRequestWithContext(b.registry.ctx, method, b.origin.String()+path, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", b.origin.String())
	for _, cookie := range b.client.Jar.Cookies(request.URL) {
		if cookie.Name == "__Host-registry-csrf" {
			request.Header.Set("X-CSRF-Token", cookie.Value)
		}
	}
	response, err := b.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != status {
		t.Fatalf("%s %s: HTTP %d, want %d", method, path, response.StatusCode, status)
	}
	if output != nil {
		if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(output); err != nil {
			t.Fatalf("decode %s %s: %v", method, path, err)
		}
	}
}

func (b drillBrowser) login(stage auth.Stage) {
	b.registry.t.Helper()
	var body struct {
		Stage auth.Stage `json:"stage"`
	}
	b.request(http.MethodPost, "/api/v1/auth/login", fmt.Sprintf(`{"login_name":%q,"password":%q}`, drillLogin, drillPassword), http.StatusOK, &body)
	if body.Stage != stage {
		b.registry.t.Fatalf("login stage = %q, want %q", body.Stage, stage)
	}
}

func (b drillBrowser) enrollTOTP() ([]byte, int64) {
	t := b.registry.t
	t.Helper()
	var enrollment struct {
		Secret string `json:"secret"`
	}
	b.request(http.MethodPost, "/api/v1/auth/mfa/enrollment", "", http.StatusOK, &enrollment)
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrollment.Secret)
	if err != nil || len(seed) != 20 {
		t.Fatal("enrollment did not return a valid TOTP seed")
	}
	now := time.Now().Unix()
	step := now / 30
	// Use the previous accepted step when there is ample time left in this
	// period, so a fast recovery needn't sleep for a fresh TOTP window.
	if now%30 < 20 {
		step--
	}
	var completion struct {
		Stage auth.Stage `json:"stage"`
	}
	b.request(http.MethodPost, "/api/v1/auth/mfa/enrollment/complete", drillTOTP(seed, step), http.StatusOK, &completion)
	if completion.Stage != auth.StageAuthenticated {
		t.Fatal("source TOTP enrollment did not authenticate")
	}
	return seed, step
}

func drillFreshTOTP(t *testing.T, ctx context.Context, seed []byte, previousStep int64) string {
	t.Helper()
	if wait := time.Until(time.Unix((previousStep+1)*30, 0)); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	return drillTOTP(seed, time.Now().Unix()/30)
}

func drillTOTP(seed []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, seed)
	_, _ = mac.Write(counter[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 15
	code := (binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fffffff) % 1_000_000
	return fmt.Sprintf(`{"code":"%06d"}`, code)
}

func (b drillBrowser) createWorkspace(slug string) string {
	t := b.registry.t
	t.Helper()
	var workspace struct {
		ID string `json:"workspace_id"`
	}
	b.request(http.MethodPost, "/api/v1/workspaces", fmt.Sprintf(`{"slug":%q,"display_name":%q}`, slug, slug), http.StatusCreated, &workspace)
	if workspace.ID == "" {
		t.Fatal("workspace ID is missing")
	}
	return workspace.ID
}

func (b drillBrowser) checkWorkspaces(wantIDs ...string) {
	t := b.registry.t
	t.Helper()
	var listing struct {
		Workspaces []struct {
			ID string `json:"workspace_id"`
		} `json:"workspaces"`
		HasMore bool `json:"has_more"`
	}
	b.request(http.MethodGet, "/api/v1/workspaces", "", http.StatusOK, &listing)
	if listing.HasMore || len(listing.Workspaces) != len(wantIDs) {
		t.Fatalf("workspace count = %d, want %d (has_more=%t)", len(listing.Workspaces), len(wantIDs), listing.HasMore)
	}
	gotIDs := make([]string, 0, len(listing.Workspaces))
	for _, item := range listing.Workspaces {
		gotIDs = append(gotIDs, item.ID)
	}
	slices.Sort(gotIDs)
	slices.Sort(wantIDs)
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatal("workspace identities differ from the expected recovery point")
	}
}

func (b drillBrowser) issueToken(path string) string {
	t := b.registry.t
	t.Helper()
	var token struct {
		Bearer string `json:"bearer"`
	}
	b.request(http.MethodPost, path, `{"ttl_seconds":3600}`, http.StatusCreated, &token)
	if token.Bearer == "" {
		t.Fatal("issued token is empty")
	}
	return token.Bearer
}

func (r *recoveryDrillRegistry) publish(npm, path, token string) {
	r.t.Helper()
	dir := r.t.TempDir()
	drillWriteFile(r.t, filepath.Join(dir, "package.json"), []byte(`{"name":"`+drillPackage+`","version":"1.0.0"}`))
	drillWriteFile(r.t, filepath.Join(dir, "index.js"), []byte(drillPayload))
	r.npm(npm, dir, path, token, "publish")
}

func (r *recoveryDrillRegistry) install(npm, path, token string) [sha256.Size]byte {
	t := r.t
	t.Helper()
	dir := t.TempDir()
	drillWriteFile(t, filepath.Join(dir, "package.json"), []byte(`{"name":"recovery-consumer","version":"1.0.0","private":true}`))
	r.npm(npm, dir, path, token, "install", drillPackage+"@1.0.0")
	installed, err := os.ReadFile(filepath.Join(dir, "node_modules", drillPackage, "index.js"))
	if err != nil {
		t.Fatal(err)
	}
	if string(installed) != drillPayload {
		t.Fatal("installed npm package does not contain the original fixture bytes")
	}
	return sha256.Sum256(installed)
}

func (r *recoveryDrillRegistry) npm(npm, dir, path, token string, args ...string) {
	r.t.Helper()
	configDir := r.t.TempDir()
	ca, npmrc := filepath.Join(configDir, "ca.pem"), filepath.Join(configDir, "synthetic-npmrc")
	drillWriteFile(r.t, ca, r.tls.caPEM())
	host := strings.TrimPrefix(r.tls.URL, "https://")
	drillWriteFile(r.t, npmrc, fmt.Appendf(nil, "registry=%s%s\n//%s%s:_authToken=%s\n", r.tls.URL, path, host, path, token))
	command := exec.CommandContext(r.ctx, npm, append(args, "--ignore-scripts", "--no-audit", "--no-fund")...)
	command.Dir = dir
	command.Env = []string{
		"PATH=" + r.env["PATH"], "HOME=" + configDir, "NODE_EXTRA_CA_CERTS=" + ca,
		"NPM_CONFIG_USERCONFIG=" + npmrc, "NPM_CONFIG_GLOBALCONFIG=/dev/null",
		"NPM_CONFIG_CACHE=" + filepath.Join(configDir, "cache"), "NPM_CONFIG_UPDATE_NOTIFIER=false", "NPM_CONFIG_FETCH_RETRIES=0",
		"HTTP_PROXY=http://127.0.0.1:9", "HTTPS_PROXY=http://127.0.0.1:9", "NO_PROXY=127.0.0.1",
	}
	if output, err := command.CombinedOutput(); err != nil {
		r.t.Fatalf("npm %s: %v\n%s", args[0], err, strings.ReplaceAll(string(output), token, "[redacted]"))
	}
}

func drillWriteFile(t *testing.T, path string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}

func drillCopyFile(t *testing.T, source, destination string) {
	t.Helper()
	contents, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(contents)
	drillWriteFile(t, destination, contents)
}
