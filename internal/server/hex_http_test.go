//go:build linux

package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"private-registry/internal/artifacts"
	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/hexregistry"
	"private-registry/internal/objectmaint"
	"private-registry/internal/repositories"
	"private-registry/internal/secrets"
	"private-registry/internal/sessions"
	"private-registry/internal/storage"
	"private-registry/internal/workspaces"
)

type hexHTTPFixture struct {
	authHTTPFixture
	ctx              context.Context
	server           *httptest.Server
	workspace, repo  string
	owner, publisher sessions.Credentials
	read             string
	store            *storage.FileSystem
	master           *secrets.MasterKey
	caPEM            []byte
}

func newHexHTTPFixture(t *testing.T, wrap func(http.Handler) http.Handler) *hexHTTPFixture {
	t.Helper()
	f := &hexHTTPFixture{authHTTPFixture: newAuthHTTPFixture(t)}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	f.ctx = ctx
	f.seed(t, config.SQLite, seedHTTPUser(t, f.authHTTPFixture, "hex.publisher"))
	root := t.TempDir()
	data := filepath.Join(root, "data")
	keys := filepath.Join(root, "keys")
	for _, dir := range []string{data, keys} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keyPath := filepath.Join(keys, "master.key")
	if err := secrets.InitializeMasterKey(keyPath, data); err != nil {
		t.Fatal(err)
	}
	f.loadStorage(t, data, keyPath)
	f.serve(t, config.SQLite, wrap)
	return f
}

func (f *hexHTTPFixture) seed(t *testing.T, driver config.DatabaseDriver, publisher string) {
	t.Helper()
	ctx := f.ctx
	var owner string
	if err := f.db.QueryRowContext(ctx, `SELECT user_id FROM registry_instance_admins`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	workspace, err := f.workspaceService.CreateWorkspace(ctx, owner, "hex-workspace", "Hex workspace")
	if err != nil {
		t.Fatal(err)
	}
	f.workspace = workspace.ID
	if _, err := f.repositoryService.CreateWithFormat(ctx, owner, workspace.ID, "disabled", "Disabled", repositories.FormatHex); err != repositories.ErrInvalidFormat {
		t.Fatalf("Hex format without opt-in: %v", err)
	}
	if err := f.repositoryService.EnableFormatCreation(repositories.FormatHex); err != nil {
		t.Fatal(err)
	}
	repo, err := f.repositoryService.CreateWithFormat(ctx, owner, workspace.ID, "reg-fixture", "Hex", repositories.FormatHex)
	if err != nil {
		t.Fatal(err)
	}
	f.repo = repo.ID
	// Both can manage the workspace, so the self-approval negative is not
	// explained by the publisher simply lacking the manager role.
	if err := f.workspaceService.SetMembershipRole(ctx, owner, workspace.ID, publisher, workspaces.RoleAdministrator); err != nil {
		t.Fatal(err)
	}
	if _, err := f.repositoryService.GrantRepositoryRole(ctx, owner, workspace.ID, repo.ID, publisher, repositories.GrantPublisher); err != nil {
		t.Fatal(err)
	}
	if _, err := f.repositoryService.GrantRepositoryRole(ctx, owner, workspace.ID, repo.ID, owner, repositories.GrantReader); err != nil {
		t.Fatal(err)
	}
	read, err := f.repositoryService.IssuePersonalReadToken(ctx, owner, workspace.ID, repo.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.read = read.Bearer
	sessionStore, err := sessions.New(f.db, driver)
	if err != nil {
		t.Fatal(err)
	}
	f.owner, err = sessionStore.CreateVerified(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	f.publisher, err = sessionStore.CreateVerified(ctx, publisher)
	if err != nil {
		t.Fatal(err)
	}
}

func (f *hexHTTPFixture) loadStorage(t *testing.T, data, keyPath string) {
	t.Helper()
	master, err := secrets.LoadMasterKeyFile(keyPath, data)
	if err != nil {
		t.Fatal(err)
	}
	f.master = &master
	t.Cleanup(f.master.Destroy)
	f.store, err = storage.NewFileSystem(filepath.Join(data, "objects"))
	if err != nil {
		t.Fatal(err)
	}
}

func (f *hexHTTPFixture) serve(t *testing.T, driver config.DatabaseDriver, wrap func(http.Handler) http.Handler) {
	t.Helper()
	service, err := hexregistry.New(f.repositoryService, driver, f.store, f.master)
	if err != nil {
		t.Fatal(err)
	}
	var handler http.Handler
	ready := make(chan struct{})
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-ready
		handler.ServeHTTP(w, r)
	}))
	cert, ca := hexTestCertificate(t)
	f.caPEM = ca
	f.server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	f.server.StartTLS()
	defer close(ready)
	t.Cleanup(f.server.Close)
	handler, err = NewHandler(NewHealth(f.db), f.service, f.workspaceService, f.repositoryService, f.artifactService,
		AuthHTTPConfig{CanonicalOrigin: f.server.URL, AssetOrigin: authTestAssetOrigin, Hex: service})
	if err != nil {
		t.Fatal(err)
	}
	if wrap != nil {
		handler = wrap(handler)
	}
}

func hexTestCertificate(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issuer := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	issuer.Subject.CommonName = "Synthetic Hex fixture CA"
	ca, err := x509.CreateCertificate(rand.Reader, issuer, issuer, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	server := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: issuer.NotBefore, NotAfter: issuer.NotAfter,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	server.Subject.CommonName = "127.0.0.1"
	leaf, err := x509.CreateCertificate(rand.Reader, server, issuer, &serverKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leaf, ca}, PrivateKey: serverKey}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca})
}

func (f *hexHTTPFixture) api() string {
	return f.server.URL + "/api/v1/workspaces/" + f.workspace + "/repositories/" + f.repo + "/hex"
}

func (f *hexHTTPFixture) request(t *testing.T, method, url string, body []byte, creds sessions.Credentials, bearer string, want int) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(f.ctx, method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", f.server.URL)
	if creds.BearerToken != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: creds.BearerToken})
		req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: creds.CSRFToken})
		req.Header.Set(csrfHeaderName, creds.CSRFToken)
	}
	if bearer != "" {
		req.Header.Set("Authorization", bearer)
	}
	response, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != want {
		t.Fatalf("%s %s: got %d want %d; %s (%v)", method, url, response.StatusCode, want, data, err)
	}
	return data
}

func (f *hexHTTPFixture) addKey(t *testing.T) hexConsumerKey {
	t.Helper()
	var key hexConsumerKey
	if err := json.Unmarshal(f.request(t, "POST", f.api()+"/keys", nil, f.owner, "", 201), &key); err != nil || key.URL == "" {
		t.Fatalf("Hex key response: %v", err)
	}
	return key
}

func (f *hexHTTPFixture) submit(t *testing.T, archive []byte) hexregistry.Receipt {
	t.Helper()
	var receipt hexregistry.Receipt
	if err := json.Unmarshal(f.request(t, "POST", f.api()+"/releases", archive, f.publisher, "", 200), &receipt); err != nil || receipt.ID == "" {
		t.Fatalf("Hex receipt response: %v", err)
	}
	return receipt
}

func hexTestArchive(t *testing.T, name, code string) []byte {
	t.Helper()
	meta := fmt.Sprintf("{<<\"name\">>,<<%q>>}.\n{<<\"version\">>,<<\"1.0.0\">>}.\n{<<\"requirements\">>,[]}.\n", name)
	return hexFixtureArchive(t, meta, map[string]string{"lib/fixture.ex": code})
}

func hexFixtureArchive(t *testing.T, metadata string, files map[string]string) []byte {
	t.Helper()
	var contents, outer bytes.Buffer
	zip := gzip.NewWriter(&contents)
	w := tar.NewWriter(zip)
	add := func(name string, content []byte) {
		t.Helper()
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range files {
		add(name, []byte(content))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zip.Close(); err != nil {
		t.Fatal(err)
	}
	meta := []byte(metadata)
	checksum := sha256.New()
	checksum.Write([]byte("3"))
	checksum.Write(meta)
	checksum.Write(contents.Bytes())
	w = tar.NewWriter(&outer)
	add("VERSION", []byte("3"))
	add("CHECKSUM", []byte(fmt.Sprintf("%X", checksum.Sum(nil))))
	add("metadata.config", meta)
	add("contents.tar.gz", contents.Bytes())
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return outer.Bytes()
}

func TestHexHTTPReviewQuotaRotationAndRecovery(t *testing.T) {
	f := newHexHTTPFixture(t, nil)
	key := f.addKey(t)
	disabled := httptest.NewRecorder()
	f.handler.ServeHTTP(disabled, httptest.NewRequest("GET", key.URL+"/names", nil))
	if disabled.Code != http.StatusNotFound {
		t.Fatalf("disabled Hex route: %d", disabled.Code)
	}
	archive := hexTestArchive(t, "test_leaf", "synthetic")
	api := f.api()
	f.request(t, "POST", api+"/releases", archive, f.owner, "", 403)
	f.request(t, "POST", api+"/releases", []byte("not a Hex tarball"), f.publisher, "", 400)
	traversal := hexFixtureArchive(t, "{<<\"name\">>,<<\"traversal\">>}.\n{<<\"version\">>,<<\"1.0.0\">>}.\n",
		map[string]string{"../outside": "synthetic"})
	f.request(t, "POST", api+"/releases", traversal, f.publisher, "", 400)
	if _, err := f.db.Exec(`UPDATE registry_workspaces SET logical_quota_bytes = ? WHERE workspace_id = ?`, len(archive), f.workspace); err != nil {
		t.Fatal(err)
	}
	receipt := f.submit(t, archive)
	if existing := f.submit(t, archive); existing != receipt || receipt.Status != "pending" {
		t.Fatalf("idempotent pending receipt: %+v, %+v", receipt, existing)
	}
	owner := f.owner.Session.UserID
	generic, err := f.repositoryService.Create(f.ctx, owner, f.workspace, "generic", "Generic")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.repositoryService.GrantRepositoryRole(f.ctx, owner, f.workspace, generic.ID, owner, repositories.GrantPublisher); err != nil {
		t.Fatal(err)
	}
	if _, err := f.artifactService.StartUpload(f.ctx, owner, f.workspace, generic.ID, artifacts.StartUploadRequest{
		Collection: "fixture", Version: "v1", Path: "artifact.bin", ContentType: "application/octet-stream", Size: 1, SHA256: receipt.Digest,
	}); !errors.Is(err, artifacts.ErrLogicalQuotaExceeded) {
		t.Fatalf("generic upload failed to count pending Hex usage: %v", err)
	}
	f.request(t, "POST", api+"/releases", hexTestArchive(t, "other", "synthetic"), f.publisher, "", 409)
	f.request(t, "POST", api+"/releases", hexTestArchive(t, "test_leaf", "changed"), f.publisher, "", 409)
	f.request(t, "GET", key.URL+"/packages/test_leaf", nil, sessions.Credentials{}, f.read, 404)
	f.request(t, "GET", key.URL+"/tarballs/test_leaf-1.0.0.tar", nil, sessions.Credentials{}, f.read, 404)
	decision := api + "/reviews/" + receipt.ID
	f.request(t, "POST", decision+"/approve", nil, f.publisher, "", 403)
	if got := f.request(t, "GET", decision+"/archive", nil, f.owner, "", 200); !bytes.Equal(got, archive) {
		t.Fatal("review archive does not match submission")
	}
	restoreDirectoryDeadline := expirePublisherDirectoryDeadline(t, f.authHTTPFixture, f.publisher.Session.UserID)
	f.request(t, "POST", decision+"/approve", nil, f.owner, "", 409)
	f.request(t, "GET", key.URL+"/packages/test_leaf", nil, sessions.Credentials{}, f.read, 404)
	restoreDirectoryDeadline()
	f.request(t, "POST", decision+"/approve", nil, f.owner, "", 204)
	f.request(t, "POST", decision+"/approve", nil, f.owner, "", 204)
	f.request(t, "POST", decision+"/reject", nil, f.owner, "", 409)
	f.request(t, "GET", key.URL+"/packages/test_leaf", nil, sessions.Credentials{}, "", 401)
	signed := f.request(t, "GET", key.URL+"/packages/test_leaf", nil, sessions.Credentials{}, f.read, 200)
	archiveURL := key.URL + "/tarballs/test_leaf-1.0.0.tar"
	f.request(t, "HEAD", archiveURL, nil, sessions.Credentials{}, f.read, 200)
	req, err := http.NewRequestWithContext(f.ctx, "GET", archiveURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", f.read)
	req.Header.Set("If-None-Match", `"`+receipt.Digest+`"`)
	response, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNotModified {
		t.Fatalf("authenticated conditional tarball request: %d", response.StatusCode)
	}
	other, err := f.repositoryService.CreateWithFormat(f.ctx, f.owner.Session.UserID, f.workspace, "other", "Other", repositories.FormatHex)
	if err != nil {
		t.Fatal(err)
	}
	f.request(t, "GET", f.server.URL+"/hex/"+f.workspace+"/"+other.ID+"/"+key.ID+"/names", nil, sessions.Credentials{}, f.read, 401)
	next := f.addKey(t)
	if next.PublicKey == key.PublicKey || bytes.Equal(signed, f.request(t, "GET", next.URL+"/packages/test_leaf", nil, sessions.Credentials{}, f.read, 200)) {
		t.Fatal("rotation did not change signed resources")
	}
	if got := f.request(t, "GET", key.URL+"/packages/test_leaf", nil, sessions.Credentials{}, f.read, 200); !bytes.Equal(got, signed) {
		t.Fatal("rotation changed the old generation")
	}
	f.request(t, "DELETE", api+"/keys/"+key.ID, nil, f.owner, "", 204)
	f.request(t, "GET", key.URL+"/public_key", nil, sessions.Credentials{}, f.read, 404)

	// Rebuild an isolated installation from a SQLite snapshot and only the
	// objects required by the backup inventory, using its original master key.
	root := filepath.Join(t.TempDir(), "restore")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "snapshot.sqlite")
	if _, err := f.db.ExecContext(f.ctx, `VACUUM INTO ?`, dbPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dbPath, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(f.ctx, config.Config{DataDir: root, DatabaseDriver: config.SQLite, DatabaseDSN: dbPath, DatabaseMaxOpenConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := objectmaint.RequiredObjectsTx(f.ctx, tx)
	_ = tx.Rollback()
	object := storage.ObjectKey{WorkspaceID: f.workspace, SHA256: receipt.Digest}
	if _, ok := refs[object]; err != nil || !ok || len(refs) != 1 {
		t.Fatalf("Hex not captured by backup inventory: %v (%v)", refs, err)
	}
	collection, err := objectmaint.ReferencedObjects(f.ctx, db, config.SQLite)
	if _, ok := collection[object]; err != nil || !ok {
		t.Fatalf("Hex not protected from object collection: %v (%v)", collection, err)
	}
	dst, err := storage.NewFileSystem(filepath.Join(root, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := objectmaint.Copy(f.ctx, f.store, dst, hexregistry.MaxArchiveBytes, nil); err != nil {
		t.Fatal(err)
	}
	repos, err := repositories.New(db, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := hexregistry.New(repos, config.SQLite, dst, f.master)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := restored.Metadata(f.ctx, f.read, f.workspace, f.repo, next.ID, "package", "test_leaf")
	if err != nil || !bytes.Equal(metadata, f.request(t, "GET", next.URL+"/packages/test_leaf", nil, sessions.Credentials{}, f.read, 200)) {
		t.Fatalf("restored signed metadata mismatch: %v", err)
	}
	reader, archiveInfo, err := restored.OpenArchive(f.ctx, f.read, f.workspace, f.repo, next.ID, "test_leaf-1.0.0.tar")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	got, err := io.ReadAll(reader)
	if err != nil || archiveInfo.Size != int64(len(archive)) || !bytes.Equal(got, archive) {
		t.Fatalf("restored archive mismatch: %v", err)
	}

	if _, err := f.db.Exec(`UPDATE registry_workspaces SET logical_quota_bytes = NULL WHERE workspace_id = ?`, f.workspace); err != nil {
		t.Fatal(err)
	}
	pending := f.submit(t, hexTestArchive(t, "revoked_publisher", "synthetic"))
	if err := f.repositoryService.RevokeRepositoryRole(f.ctx, owner, f.workspace, f.repo, f.publisher.Session.UserID, repositories.GrantPublisher); err != nil {
		t.Fatal(err)
	}
	review := api + "/reviews/" + pending.ID
	f.request(t, "POST", review+"/approve", nil, f.owner, "", 409)
	f.request(t, "POST", review+"/reject", nil, f.owner, "", 204)
	f.request(t, "GET", next.URL+"/packages/revoked_publisher", nil, sessions.Credentials{}, f.read, 404)
	if err := f.repositoryService.RevokeRepositoryRole(f.ctx, owner, f.workspace, f.repo, owner, repositories.GrantReader); err != nil {
		t.Fatal(err)
	}
	f.request(t, "GET", next.URL+"/versions", nil, sessions.Credentials{}, f.read, 401)
	var audited int
	if err := f.db.QueryRow(`SELECT COUNT(*) FROM registry_audit_events WHERE action IN ('hex.release.approved', 'hex.release.rejected', 'hex.key.created', 'hex.key.retired')`).Scan(&audited); err != nil || audited != 5 {
		t.Fatalf("unexpected Hex audit count: %d, %v", audited, err)
	}
}

func TestHexRejectedReceiptRetainsBytesAndReleasesVersion(t *testing.T) {
	f := newHexHTTPFixture(t, nil)
	archive := hexTestArchive(t, "corrected", "first")
	receipt := f.submit(t, archive)
	api := f.api()
	review := api + "/reviews/" + receipt.ID
	f.request(t, "POST", review+"/reject", nil, f.owner, "", 204)
	if got := f.request(t, "GET", review+"/archive", nil, f.owner, "", 200); !bytes.Equal(got, archive) {
		t.Fatal("rejected archive was lost")
	}
	if retry := f.submit(t, archive); retry.ID != receipt.ID || retry.Status != "rejected" {
		t.Fatalf("rejected retry returned %+v", retry)
	}

	owner := f.owner.Session.UserID
	generic, err := f.repositoryService.Create(f.ctx, owner, f.workspace, "generic", "Generic")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.repositoryService.GrantRepositoryRole(f.ctx, owner, f.workspace, generic.ID, owner, repositories.GrantPublisher); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`UPDATE registry_workspaces SET logical_quota_bytes = ? WHERE workspace_id = ?`, len(archive), f.workspace); err != nil {
		t.Fatal(err)
	}
	corrected := hexTestArchive(t, "corrected", "second")
	f.request(t, "POST", api+"/releases", corrected, f.publisher, "", 409)
	if _, err := f.artifactService.StartUpload(f.ctx, owner, f.workspace, generic.ID, artifacts.StartUploadRequest{
		Collection: "fixture", Version: "v1", Path: "artifact.bin", ContentType: "application/octet-stream", Size: 1, SHA256: receipt.Digest,
	}); !errors.Is(err, artifacts.ErrLogicalQuotaExceeded) {
		t.Fatalf("generic upload failed to count retained Hex bytes: %v", err)
	}

	// Seed a package with enough archived reviews to fill the old version
	// limit, without issuing 128 review requests.
	if _, err := f.db.Exec(`WITH RECURSIVE attempts(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM attempts WHERE n < 127)
		INSERT INTO registry_hex_releases (release_id, workspace_id, repository_id, name, version, inner_sha256,
			tarball_sha256, tarball_size, dependencies, publisher_id, publisher_grant_id, status, reviewer_id, review_sequence)
		SELECT 'old-' || n, workspace_id, repository_id, name, '0.0.' || n, inner_sha256,
			tarball_sha256, tarball_size, dependencies, publisher_id, publisher_grant_id, status, reviewer_id, review_sequence + n
		FROM registry_hex_releases CROSS JOIN attempts WHERE release_id = ?`, receipt.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`UPDATE registry_workspaces SET logical_quota_bytes = ? WHERE workspace_id = ?`, 128*len(archive)+len(corrected), f.workspace); err != nil {
		t.Fatal(err)
	}
	next := f.submit(t, corrected)
	if next.ID == receipt.ID || next.Version != receipt.Version || next.Status != "pending" {
		t.Fatalf("corrected upload returned %+v", next)
	}
	assertHexObjectInventory(t, f, config.SQLite, 2)

	// Simulate a full rejected archive with quotas unset. Only the logical
	// byte totals are needed to exercise the limit; no large fixture files.
	if _, err := f.db.Exec(`UPDATE registry_workspaces SET logical_quota_bytes = NULL WHERE workspace_id = ?`, f.workspace); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`UPDATE registry_hex_releases SET tarball_size = 8388608 WHERE status = 'rejected'`); err != nil {
		t.Fatal(err)
	}
	f.request(t, "POST", api+"/releases", hexTestArchive(t, "fallback_quota", "bounded"), f.publisher, "", 409)
}

type hexBlockedStore struct {
	storage.Driver
	started chan struct{}
	resume  chan struct{}
	entered atomic.Bool
}

func (s *hexBlockedStore) Put(ctx context.Context, workspace string, data io.Reader, size int64) (storage.ObjectInfo, error) {
	if !s.entered.CompareAndSwap(false, true) {
		return storage.ObjectInfo{}, errors.New("unexpected second write through the stalled Hex store")
	}
	close(s.started)
	select {
	case <-s.resume:
		return s.Driver.Put(ctx, workspace, data, size)
	case <-ctx.Done():
		return storage.ObjectInfo{}, ctx.Err()
	}
}

func TestHexReservationWhileStorageWaits(t *testing.T) {
	checkHexReservationWhileStorageWaits(t, newHexHTTPFixture(t, nil), config.SQLite)
}

func TestHexReviewCursorIncludesEarlierReservationFinalizedLater(t *testing.T) {
	f := newHexHTTPFixture(t, nil)
	store := &hexBlockedStore{Driver: f.store, started: make(chan struct{}), resume: make(chan struct{})}
	blocked, err := hexregistry.New(f.repositoryService, config.SQLite, store, f.master)
	if err != nil {
		t.Fatal(err)
	}
	fast, err := hexregistry.New(f.repositoryService, config.SQLite, f.store, f.master)
	if err != nil {
		t.Fatal(err)
	}
	publisher, owner := f.publisher.Session.UserID, f.owner.Session.UserID
	data := hexTestArchive(t, "slow_first", "first")
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := blocked.Submit(ctx, publisher, f.workspace, f.repo, data)
		result <- err
	}()
	select {
	case <-store.started:
	case err := <-result:
		t.Fatalf("first reservation never reached storage: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	cursor, err := fast.Submit(ctx, publisher, f.workspace, f.repo, hexTestArchive(t, "fast_second", "second"))
	if err != nil {
		t.Fatal(err)
	}
	close(store.resume)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	next, err := fast.Reviews(ctx, owner, f.workspace, f.repo, cursor.ID)
	if err != nil || len(next) != 1 || next[0].Name != "slow_first" {
		t.Fatalf("review after %s = %+v, %v", cursor.ID, next, err)
	}
}

func checkHexReservationWhileStorageWaits(t *testing.T, f *hexHTTPFixture, driver config.DatabaseDriver) {
	t.Helper()
	store := &hexBlockedStore{Driver: f.store, started: make(chan struct{}), resume: make(chan struct{})}
	svc, err := hexregistry.New(f.repositoryService, driver, store, f.master)
	if err != nil {
		t.Fatal(err)
	}
	archive := hexTestArchive(t, "blocked", "first")
	owner, publisher := f.owner.Session.UserID, f.publisher.Session.UserID
	quota := `UPDATE registry_workspaces SET logical_quota_bytes = ? WHERE workspace_id = ?`
	if driver == config.Postgres {
		quota = `UPDATE registry_workspaces SET logical_quota_bytes = $1 WHERE workspace_id = $2`
	}
	if _, err := f.db.ExecContext(f.ctx, quota, len(archive), f.workspace); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := svc.Submit(ctx, publisher, f.workspace, f.repo, archive)
		result <- err
	}()
	select {
	case <-store.started:
	case err := <-result:
		t.Fatalf("reservation failed before storage: %v", err)
	case <-f.ctx.Done():
		t.Fatal("storage never started")
	}

	short, stop := context.WithTimeout(f.ctx, 3*time.Second)
	defer stop()
	other, err := f.workspaceService.CreateWorkspace(short, owner, "hex-concurrent", "Hex concurrent")
	if err != nil {
		t.Fatalf("another workspace could not write during storage: %v", err)
	}
	if other.ID == f.workspace {
		t.Fatal("concurrent workspace was not distinct")
	}
	if _, err := svc.Submit(short, publisher, f.workspace, f.repo, archive); !errors.Is(err, hexregistry.ErrConflict) {
		t.Fatalf("parallel submit for the reserved version: %v", err)
	}
	if _, err := svc.Submit(short, publisher, f.workspace, f.repo, hexTestArchive(t, "blocked_other", "second")); !errors.Is(err, hexregistry.ErrQuota) {
		t.Fatalf("parallel submit for another version did not count reserved bytes: %v", err)
	}
	assertHexObjectInventory(t, f, driver, 0)
	if err := f.repositoryService.RevokeRepositoryRole(short, owner, f.workspace, f.repo, publisher, repositories.GrantPublisher); err != nil {
		t.Fatal(err)
	}
	if _, err := f.repositoryService.GrantRepositoryRole(short, owner, f.workspace, f.repo, publisher, repositories.GrantPublisher); err != nil {
		t.Fatal(err)
	}
	close(store.resume)
	if err := <-result; !errors.Is(err, hexregistry.ErrConflict) {
		t.Fatalf("storage completion with replaced grant: %v", err)
	}
	assertHexObjectInventory(t, f, driver, 0)
	retry, err := hexregistry.New(f.repositoryService, driver, f.store, f.master)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := retry.Submit(f.ctx, publisher, f.workspace, f.repo, archive); err != nil || got.Status != "pending" {
		t.Fatalf("retry after abandoned reservation: %+v, %v", got, err)
	}
	assertHexObjectInventory(t, f, driver, 1)

	// Model a process that disappeared without running its cleanup. The old
	// reservation has expired and must no longer charge or reserve the name.
	another := hexTestArchive(t, "expired", "second")
	if _, err := f.db.ExecContext(f.ctx, quota, len(archive)+len(another), f.workspace); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ExecContext(f.ctx, `INSERT INTO registry_hex_releases (release_id, workspace_id, repository_id, name,
		version, inner_sha256, tarball_sha256, tarball_size, dependencies, publisher_id, publisher_grant_id, status, reservation_expires_at)
		SELECT 'expired-reservation', workspace_id, repository_id, 'expired', version, inner_sha256, tarball_sha256, tarball_size,
			dependencies, publisher_id, publisher_grant_id, 'storing', 1 FROM registry_hex_releases WHERE status = 'pending'`); err != nil {
		t.Fatal(err)
	}
	var charged int
	if err := f.db.QueryRowContext(f.ctx, `SELECT COUNT(*) FROM registry_hex_quota_objects WHERE release_id = 'expired-reservation'`).Scan(&charged); err != nil || charged != 0 {
		t.Fatalf("expired reservation still counts toward quota: %d, %v", charged, err)
	}
	if got, err := retry.Submit(f.ctx, publisher, f.workspace, f.repo, another); err != nil || got.Status != "pending" {
		t.Fatalf("submission after reservation expiry: %+v, %v", got, err)
	}
	assertHexObjectInventory(t, f, driver, 2)
}

func assertHexObjectInventory(t *testing.T, f *hexHTTPFixture, driver config.DatabaseDriver, want int) {
	t.Helper()
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	required, err := objectmaint.RequiredObjectsTx(f.ctx, tx)
	_ = tx.Rollback()
	if err != nil || len(required) != want {
		t.Fatalf("backup inventory has %d objects, want %d: %v", len(required), want, err)
	}
	referenced, err := objectmaint.ReferencedObjects(f.ctx, f.db, driver)
	if err != nil || len(referenced) != want {
		t.Fatalf("collection inventory has %d objects, want %d: %v", len(referenced), want, err)
	}
}
