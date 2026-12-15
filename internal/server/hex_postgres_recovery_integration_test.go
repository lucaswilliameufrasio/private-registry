//go:build linux && integration

package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"

	"private-registry/internal/artifacts"
	"private-registry/internal/auth"
	"private-registry/internal/bootstrap"
	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/fullbackup"
	"private-registry/internal/migrations"
	"private-registry/internal/repositories"
	"private-registry/internal/secrets"
	"private-registry/internal/sessions"
	"private-registry/internal/spikes/remotebackup"
	flocifixture "private-registry/internal/spikes/testinfra"
	"private-registry/internal/testinfra"
	"private-registry/internal/workspaces"
)

func TestHexPostgresRemoteRecoveryAfterSourceLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	mix := newHexMixFixture(t, ctx)
	bucket := startHexBackupBucket(t, ctx)
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	wrongIdentity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}

	sourceRoot, custody := t.TempDir(), t.TempDir()
	sourceData := filepath.Join(sourceRoot, "data")
	if err := os.Mkdir(sourceData, 0o700); err != nil {
		t.Fatal(err)
	}
	sourceKey := filepath.Join(sourceRoot, "master.key")
	if err := secrets.InitializeMasterKey(sourceKey, sourceData); err != nil {
		t.Fatal(err)
	}
	escrow := filepath.Join(custody, "master.key")
	keyBytes, err := os.ReadFile(sourceKey)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(escrow, keyBytes, 0o600)
	clear(keyBytes)
	if err != nil {
		t.Fatal(err)
	}

	sourceDB, sourceConfig, sourcePG := startHexPostgres(t, ctx)
	if _, err := migrations.Migrate(ctx, sourceDB, sourceConfig); err != nil {
		t.Fatal(err)
	}
	source := newHexPostgresHTTPFixture(t, ctx, sourceDB, sourceData, sourceKey)
	seedHexPostgresUsers(t, source)
	source.serve(t, config.Postgres, nil)
	old := source.addKey(t)
	mix.publish(t, source, old)
	next := source.addKey(t)
	mix.mustRun(t, mix.configure(t, source, "postgres-overlap", old), "deps.get")
	mix.consume(t, source, "postgres-source", next)
	source.request(t, http.MethodDelete, source.api()+"/keys/"+old.ID, nil, source.owner, "", http.StatusNoContent)
	source.request(t, http.MethodGet, old.URL+"/public_key", nil, sessions.Credentials{}, source.read, http.StatusNotFound)

	pendingBytes := hexTestArchive(t, "pending_fixture", "synthetic pending release")
	pending := source.submit(t, pendingBytes)
	parentPath := "/packages/registry_fixture_parent"
	signed := source.request(t, http.MethodGet, next.URL+parentPath, nil, sessions.Credentials{}, source.read, http.StatusOK)
	var installation string
	if err := sourceDB.QueryRowContext(ctx, `SELECT installation_id FROM registry_installation`).Scan(&installation); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	backup, err := fullbackup.Run(ctx, fullbackup.Options{
		DB: sourceDB, Driver: config.Postgres, DSN: sourceConfig.DatabaseDSN, Store: source.store,
		Bucket: bucket, Recipient: identity.Recipient(), Staging: filepath.Join(sourceRoot, "backup-staging"), Retain: 1,
	})
	if err != nil || backup.ID == "" || backup.Objects != 3 || backup.ObjectsUploaded != 3 {
		t.Fatalf("remote backup: %+v %v", backup, err)
	}
	t.Logf("remote backup of three Hex tarballs: %s", time.Since(start).Round(time.Millisecond))

	source.server.Close()
	source.master.Destroy()
	if err := sourceDB.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sourcePG.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(sourceRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(sourceRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source directory still accessible: %v", err)
	}
	recoveryStart := time.Now()

	verifyStaging := filepath.Join(t.TempDir(), "verify")
	if _, err := fullbackup.Verify(ctx, bucket, wrongIdentity, backup.ID, verifyStaging, ""); err == nil ||
		!strings.Contains(err.Error(), "could not be decrypted with this identity") {
		t.Fatalf("wrong age identity: %v", err)
	}
	verified, err := fullbackup.Verify(ctx, bucket, identity, backup.ID, verifyStaging, "")
	if err != nil || verified.ID != backup.ID || verified.Objects != 3 {
		t.Fatalf("verify after loss: %+v %v", verified, err)
	}
	targetDB, targetConfig, _ := startHexPostgres(t, ctx)
	target := newHexPostgresHTTPFixture(t, ctx, targetDB, t.TempDir(), escrow)
	restored, err := fullbackup.Restore(ctx, fullbackup.RestoreOptions{
		Bucket: bucket, Identity: identity, ID: backup.ID, Staging: filepath.Join(t.TempDir(), "restore"), Driver: config.Postgres,
		DB: targetDB, DSN: targetConfig.DatabaseDSN, Store: target.store,
	})
	if err != nil || restored.ID != backup.ID || restored.ObjectsRestored != 3 {
		t.Fatalf("restore after loss: %+v %v", restored, err)
	}
	if err := migrations.VerifyCurrent(ctx, targetDB, config.Postgres, installation); err != nil {
		t.Fatal(err)
	}
	target.workspace, target.repo, target.read = source.workspace, source.repo, source.read
	reviewSessions, err := sessions.New(targetDB, config.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	target.owner, err = reviewSessions.CreateVerified(ctx, source.owner.Session.UserID)
	if err != nil {
		t.Fatal(err)
	}
	target.serve(t, config.Postgres, nil)
	// Keep the generation path and PEM pinned before loss; only the test
	// TLS origin changes. Each client starts without a lockfile or cached tarballs.
	active := next
	active.URL = target.server.URL + strings.TrimPrefix(next.URL, source.server.URL)
	retiredURL := target.server.URL + strings.TrimPrefix(old.URL, source.server.URL)
	target.request(t, http.MethodGet, retiredURL+"/public_key", nil, sessions.Credentials{}, target.read, http.StatusNotFound)
	target.request(t, http.MethodGet, active.URL+parentPath, nil, sessions.Credentials{}, "", http.StatusUnauthorized)
	if got := target.request(t, http.MethodGet, active.URL+parentPath, nil, sessions.Credentials{}, target.read, http.StatusOK); !bytes.Equal(got, signed) {
		t.Fatal("restored signed package metadata differs from the source")
	}
	target.request(t, http.MethodGet, active.URL+"/packages/pending_fixture", nil, sessions.Credentials{}, target.read, http.StatusNotFound)
	review := target.api() + "/reviews/" + pending.ID + "/archive"
	if got := target.request(t, http.MethodGet, review, nil, target.owner, "", http.StatusOK); !bytes.Equal(got, pendingBytes) {
		t.Fatal("restored pending review archive differs")
	}
	wrongPin := active
	wrongPin.PublicKey = old.PublicKey
	output, err := mix.run(mix.configure(t, target, "postgres-wrong-pin", wrongPin), "deps.get")
	if err == nil || !strings.Contains(strings.ToLower(string(output)), "signature") {
		t.Fatalf("Mix did not reject the retired PEM at the active URL: %v\n%s", err, output)
	}
	mix.consume(t, target, "postgres-restored", active)
	t.Logf("recovery after source teardown through cold pinned Mix consumption: %s", time.Since(recoveryStart).Round(time.Millisecond))
}

func TestHexPostgresReservationWhileStorageWaits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	db, cfg, _ := startHexPostgres(t, ctx)
	if _, err := migrations.Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	data, key := filepath.Join(root, "data"), filepath.Join(root, "master.key")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := secrets.InitializeMasterKey(key, data); err != nil {
		t.Fatal(err)
	}
	f := newHexPostgresHTTPFixture(t, ctx, db, data, key)
	seedHexPostgresUsers(t, f)
	checkHexReservationWhileStorageWaits(t, f, config.Postgres)
}

func seedHexPostgresUsers(t *testing.T, f *hexHTTPFixture) {
	t.Helper()
	if _, err := bootstrap.CreateFirstAdmin(f.ctx, f.db, config.Postgres, bootstrap.AdminInput{
		LoginName: authTestLogin, DisplayName: "Synthetic Hex Owner", Email: "hex-owner@example.invalid",
		Password: []byte(authTestPassword), OperatorLabel: "synthetic-test-operator",
	}); err != nil {
		t.Fatal(err)
	}
	publisher := uuid.NewString()
	now := time.Now().UTC()
	if _, err := f.db.ExecContext(f.ctx, `INSERT INTO registry_users
		(user_id, display_name, status, created_at, updated_at)
		VALUES ($1, 'Synthetic Hex Publisher', 'active', $2, $2)`, publisher, now); err != nil {
		t.Fatal(err)
	}
	f.seed(t, config.Postgres, publisher)
}

func startHexPostgres(t *testing.T, ctx context.Context) (*sql.DB, config.Config, *testinfra.Postgres) {
	t.Helper()
	pg, err := testinfra.StartPostgres(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pg.Stop(); err != nil {
			t.Error(err)
		}
	})
	cfg := config.Config{DatabaseDriver: config.Postgres, DatabaseDSN: pg.DSN() + " password=synthetic-hex-fixture", DatabaseMaxOpenConns: 4}
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, cfg, pg
}

func newHexPostgresHTTPFixture(t *testing.T, ctx context.Context, db *sql.DB, data, key string) *hexHTTPFixture {
	t.Helper()
	f := &hexHTTPFixture{ctx: ctx, authHTTPFixture: authHTTPFixture{db: db}}
	f.loadStorage(t, data, key)
	var err error
	f.service, err = auth.New(db, config.Postgres, f.master)
	if err != nil {
		t.Fatal(err)
	}
	f.workspaceService, err = workspaces.New(db, config.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	f.repositoryService, err = repositories.New(db, config.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	f.artifactService, err = artifacts.New(db, config.Postgres, f.repositoryService, f.store, artifacts.Options{
		MaxUploadBytes: 1 << 20, MaxConcurrentUploads: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func startHexBackupBucket(t *testing.T, ctx context.Context) fullbackup.Bucket {
	t.Helper()
	floci, err := flocifixture.StartFloci(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := floci.Stop(); err != nil {
			t.Error(err)
		}
	})
	startup, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	httpClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{}}
	defer httpClient.CloseIdleConnections()
	for {
		req, err := http.NewRequestWithContext(startup, http.MethodGet, floci.Endpoint+"/health", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := httpClient.Do(req)
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case <-startup.Done():
			t.Fatal("isolated Floci did not become ready")
		case <-time.After(50 * time.Millisecond):
		}
	}
	client, err := remotebackup.NewClient(floci.Endpoint, "test", "test")
	if err != nil {
		t.Fatal(err)
	}
	name := "synthetic-hex-recovery"
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(name)}); err != nil {
		t.Fatal(err)
	}
	return fullbackup.Bucket{Client: client, Name: name, Prefix: "registry/backups"}
}
