//go:build integration && linux

package main

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"
	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/objectmaint"
	"private-registry/internal/postgreslock"
	"private-registry/internal/repositories"
	"private-registry/internal/spikes/remotebackup"
	"private-registry/internal/spikes/testinfra"
	"private-registry/internal/storage"
	registryinfra "private-registry/internal/testinfra"
)

type pausedObjectDeletion struct {
	storage.Driver
	object  storage.ListedObject
	started chan struct{}
	loss    chan error
	finish  chan struct{}
}

func (s pausedObjectDeletion) Walk(_ context.Context, visit func(storage.ListedObject) error) error {
	return visit(s.object)
}

func (s pausedObjectDeletion) Delete(ctx context.Context, _ storage.ObjectKey) error {
	close(s.started)
	<-ctx.Done()
	s.loss <- context.Cause(ctx)
	// Model a storage call whose outcome is still unknown after cancellation.
	<-s.finish
	return context.Cause(ctx)
}

func TestPostgresCollectionExcludedAcrossDataDirectories(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	fixture, err := registryinfra.StartPostgres(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fixture.Stop(); err != nil {
			t.Error(err)
		}
	})
	serverCfg := config.Config{
		DataDir: t.TempDir(), DatabaseDriver: config.Postgres,
		DatabaseDSN: fixture.DSN(), DatabaseMaxOpenConns: 1,
	}
	collectorCfg := serverCfg
	collectorCfg.DataDir = filepath.Join(t.TempDir(), "collector")
	db, err := database.Open(ctx, collectorCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	collect := func(apply bool) error {
		return runObjectMaintenance(ctx, db, collectorCfg, logger, "collect-objects", apply)
	}
	instance, err := postgreslock.Acquire(ctx, serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	err = collect(false)
	if closeErr := instance.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if !errors.Is(err, postgreslock.ErrAlreadyServing) {
		t.Fatalf("dry run proceeded while another host held the serve lock: %v", err)
	}
	if err := objectmaint.WithSourceLock(ctx, serverCfg, false, func(context.Context) error {
		if err := collect(true); !errors.Is(err, objectmaint.ErrSourceBusy) {
			t.Fatalf("apply proceeded while another host held a backup source lock: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresCollectionReservationSurvivesInstanceSessionLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	fixture, err := registryinfra.StartPostgres(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fixture.Stop(); err != nil {
			t.Error(err)
		}
	})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Setenv("REGISTRY_DATABASE_DRIVER", "postgres")
	t.Setenv("REGISTRY_DATABASE_DSN", fixture.DSN())
	t.Setenv("REGISTRY_DATABASE_MAX_OPEN_CONNS", "2")
	t.Setenv("REGISTRY_CANONICAL_ORIGIN", "https://registry.example")
	t.Setenv("REGISTRY_ASSET_ORIGIN", "https://assets.example")
	t.Setenv("REGISTRY_TRUSTED_PROXIES", "127.0.0.1")
	configurePostgresServeInstance(t, ctx, logger)
	if err := run(ctx, []string{"migrate"}, logger); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REGISTRY_DATABASE_MAX_OPEN_CONNS", "1")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DataDir = filepath.Join(t.TempDir(), "collector")
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := os.Mkdir(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	objectDir := filepath.Join(cfg.DataDir, "object-store")
	if err := os.WriteFile(objectDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runObjectMaintenance(ctx, db, cfg, logger, "collect-objects", true); err == nil {
		t.Fatal("collection accepted a store that could not open")
	}
	if err := os.Remove(objectDir); err != nil {
		t.Fatal(err)
	}
	var runs int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM registry_object_operation_runs WHERE operation = 'collect-objects'`).Scan(&runs); err != nil || runs != 0 {
		t.Fatalf("opening the store created a reservation: runs=%d err=%v", runs, err)
	}

	store := pausedObjectDeletion{
		object: storage.ListedObject{
			Key:      storage.ObjectKey{WorkspaceID: uuid.NewString(), SHA256: strings.Repeat("a", 64)},
			Modified: time.Now().Add(-2 * objectCollectionGrace),
			Size:     1,
		},
		started: make(chan struct{}),
		loss:    make(chan error, 1),
		finish:  make(chan struct{}, 1),
	}
	result := make(chan error, 1)
	done := make(chan struct{})
	collectCtx, stopCollection := context.WithCancel(ctx)
	defer func() {
		stopCollection()
		close(store.finish)
		<-done
	}()
	go func() {
		defer close(done)
		result <- withObjectMaintenance(collectCtx, db, cfg, logger, func(work context.Context, reservePostgres func() error) error {
			if err := reservePostgres(); err != nil {
				return err
			}
			_, err := objectmaint.Collect(work, db, cfg.DatabaseDriver, store, time.Now(), objectCollectionGrace, true)
			return err
		})
	}()
	select {
	case <-store.started:
	case err := <-result:
		t.Fatalf("collection did not enter reserved work: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	id := activePostgresObjectRun(t, ctx, db, "collect-objects")
	stopPostgresInstanceSession(t, ctx, db)
	select {
	case err := <-store.loss:
		if !errors.Is(err, postgreslock.ErrLost) {
			t.Fatalf("collection canceled with %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// The query above killed only the advisory lock session, not this pool.
	if got := activePostgresObjectRun(t, ctx, db, "collect-objects"); got != id {
		t.Fatalf("reservation changed: %s -> %s", id, got)
	}
	if err := run(ctx, []string{"serve"}, logger); !errors.Is(err, postgreslock.ErrObjectRunActive) {
		t.Fatalf("serve admitted before the collection finished: %v", err)
	}
	recoverRun := func(id uuid.UUID) error {
		return run(ctx, []string{"recover-object-maintenance", "--confirm-stopped", id.String()}, logger)
	}
	if err := recoverRun(id); !errors.Is(err, objectmaint.ErrSourceBusy) {
		t.Fatalf("recovery admitted with the source lock held: %v", err)
	}
	store.finish <- struct{}{}
	select {
	case err := <-result:
		if !errors.Is(err, postgreslock.ErrLost) {
			t.Fatalf("interrupted collection returned %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := run(ctx, []string{"collect-objects", "--apply"}, logger); !errors.Is(err, postgreslock.ErrObjectRunActive) {
		t.Fatalf("collection resumed without operator confirmation: %v", err)
	}
	if err := recoverRun(uuid.New()); !errors.Is(err, postgreslock.ErrObjectRunNotFound) {
		t.Fatalf("recovery accepted a mismatched run: %v", err)
	}
	if err := recoverRun(id); err != nil {
		t.Fatalf("release stopped collection: %v", err)
	}
	if err := run(ctx, []string{"collect-objects", "--apply"}, logger); err != nil {
		t.Fatalf("fresh collection after release: %v", err)
	}
	var released, completed, active int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FILTER (WHERE id = $1 AND outcome = 'operator-released'),
		       COUNT(*) FILTER (WHERE id <> $1 AND outcome = 'completed'),
		       COUNT(*) FILTER (WHERE finished_at IS NULL)
		FROM registry_object_operation_runs WHERE operation = 'collect-objects'
	`, id).Scan(&released, &completed, &active); err != nil || released != 1 || completed != 1 || active != 0 {
		t.Fatalf("unexpected collection journal: released=%d completed=%d active=%d err=%v", released, completed, active, err)
	}
}

// TestMigrateObjectsFromFilesystemToS3 moves an installation that started
// with local storage to S3: packages published before the move are served
// from the bucket afterwards with their original integrity.
func TestMigrateObjectsFromFilesystemToS3(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	floci, err := testinfra.StartFloci(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := floci.Stop(); err != nil {
			t.Error(err)
		}
	})
	for {
		response, err := (&http.Client{Timeout: time.Second}).Get(floci.Endpoint + "/health")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("isolated Floci did not become ready")
		case <-time.After(50 * time.Millisecond):
		}
	}
	admin, err := remotebackup.NewClient(floci.Endpoint, "test", "test")
	if err != nil {
		t.Fatal(err)
	}
	bucket := "synthetic-" + uuid.NewString()
	if _, err := admin.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatal(err)
	}
	upstream, err := url.Parse(floci.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	tlsFront := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(upstream))
	defer tlsFront.Close()
	host, _, err := net.SplitHostPort(strings.TrimPrefix(tlsFront.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}

	// Life with local storage.
	root := t.TempDir()
	exerciseNPMServeJourney(t, root)

	secretsDir := filepath.Join(root, "s3-secrets")
	if err := os.Mkdir(secretsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		filepath.Join(secretsDir, "access-key-id"):     []byte("test\n"),
		filepath.Join(secretsDir, "secret-access-key"): []byte("test\n"),
		filepath.Join(secretsDir, "ca.pem"):            pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsFront.Certificate().Raw}),
	}
	for path, contents := range files {
		if err := os.WriteFile(path, contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("REGISTRY_STORAGE_DRIVER", "s3")
	t.Setenv("REGISTRY_S3_ENDPOINT", tlsFront.URL)
	t.Setenv("REGISTRY_S3_REGION", "us-east-1")
	t.Setenv("REGISTRY_S3_BUCKET", bucket)
	t.Setenv("REGISTRY_S3_PREFIX", "registry/objects")
	t.Setenv("REGISTRY_S3_ACCESS_KEY_ID_FILE", filepath.Join(secretsDir, "access-key-id"))
	t.Setenv("REGISTRY_S3_SECRET_ACCESS_KEY_FILE", filepath.Join(secretsDir, "secret-access-key"))
	t.Setenv("REGISTRY_S3_CA_FILE", filepath.Join(secretsDir, "ca.pem"))
	t.Setenv("REGISTRY_S3_ALLOWED_NETWORKS", host+"/32")

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := run(ctx, []string{"migrate-objects"}, logger); err != nil {
		t.Fatalf("migrate-objects: %v", err)
	}
	if err := run(ctx, []string{"migrate-objects"}, logger); err != nil {
		t.Fatalf("repeated migrate-objects: %v", err)
	}
	listed, err := admin.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket), Prefix: aws.String("registry/objects/workspaces/")})
	if err != nil || len(listed.Contents) == 0 {
		t.Fatalf("migrated objects: %v", err)
	}
	// The local copy is kept; the operator removes it when satisfied.
	if _, err := os.Stat(filepath.Join(root, "data", "object-store", "objects")); err != nil {
		t.Fatalf("filesystem objects were removed: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REGISTRY_LISTEN_ADDRESS", address)
	t.Setenv("REGISTRY_CANONICAL_ORIGIN", "https://registry.example")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var owner, workspace, repository string
	if err := db.QueryRowContext(ctx, `SELECT packages.repository_id, repositories.workspace_id, repositories.created_by FROM registry_npm_packages AS packages JOIN registry_repositories AS repositories ON repositories.repository_id = packages.repository_id WHERE packages.name = '@fixture/serve-package'`).Scan(&repository, &workspace, &owner); err != nil {
		t.Fatal(err)
	}
	repos, err := repositories.New(db, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	readToken, err := repos.IssuePersonalReadToken(ctx, owner, workspace, repository, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Prove the bytes come from the bucket: remove the local copy first.
	if err := os.RemoveAll(filepath.Join(root, "data", "object-store")); err != nil {
		t.Fatal(err)
	}
	serverCtx, stop := context.WithCancel(ctx)
	result := make(chan error, 1)
	go func() { result <- run(serverCtx, []string{"serve"}, logger) }()
	defer func() {
		stop()
		if err := <-result; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("stop server: %v", err)
		}
	}()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	for {
		response, err := client.Get("http://" + address + "/readyz")
		if err == nil {
			ready := response.StatusCode == http.StatusNoContent
			_ = response.Body.Close()
			if ready {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("server did not become ready")
		case err := <-result:
			t.Fatalf("server stopped: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	// Offline maintenance refuses to run while serve holds the data directory.
	if err := run(ctx, []string{"collect-objects"}, logger); !errors.Is(err, objectmaint.ErrInstanceRunning) {
		t.Fatalf("collect-objects while serving: %v", err)
	}
	get := func(path string) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Host = "registry.example"
		request.Header.Set("X-Forwarded-Proto", "https")
		request.Header.Set("Authorization", "Bearer "+readToken.Bearer)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: %d %v", path, response.StatusCode, err)
		}
		return body
	}
	var packument struct {
		Versions map[string]struct {
			Dist struct {
				Tarball   string `json:"tarball"`
				Integrity string `json:"integrity"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(get("/npm/"+workspace+"/"+repository+"/@fixture%2fserve-package"), &packument); err != nil {
		t.Fatal(err)
	}
	version := packument.Versions["1.0.0"]
	tarballURL, err := url.Parse(version.Dist.Tarball)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum512(get(tarballURL.EscapedPath()))
	if got := "sha512-" + base64.StdEncoding.EncodeToString(sum[:]); got != version.Dist.Integrity {
		t.Fatalf("migrated tarball integrity = %s, published %s", got, version.Dist.Integrity)
	}
}
