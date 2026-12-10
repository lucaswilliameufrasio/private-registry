package gomod

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/migrations"
	"private-registry/internal/repositories"
	"private-registry/internal/storage"
)

// A recovery-invalidated Go upload keeps its row for audit but must not keep
// consuming quota, otherwise retrying the same version is refused. A pending
// OCI review must consume the shared workspace quota in every format checker.
func TestReservationQuotaIgnoresInvalidatedUploadAndCountsOciReview(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	root := t.TempDir()
	cfg := config.Config{
		DataDir:              filepath.Join(root, "data"),
		DatabaseDriver:       config.SQLite,
		DatabaseDSN:          filepath.Join(root, "data", "registry.sqlite"),
		DatabaseMaxOpenConns: 4,
	}
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := migrations.Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	user, workspace, goRepo, ociRepo := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	now := time.Now().UTC()
	statements := []struct {
		query string
		args  []any
	}{
		{`INSERT INTO registry_users (user_id, display_name, email, email_verified, status, created_at, updated_at)
			VALUES (?, 'synthetic', NULL, 0, 'active', ?, ?)`, []any{user, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)}},
		{`INSERT INTO registry_workspaces (workspace_id, slug, display_name, created_by, created_at, logical_quota_bytes)
			VALUES (?, 'quota-recovery', 'Quota', ?, ?, 20)`, []any{workspace, user, now.Format(time.RFC3339Nano)}},
		{`INSERT INTO registry_repositories (repository_id, workspace_id, slug, display_name, created_by, created_at, updated_at, format)
			VALUES (?, ?, 'go', 'Go', ?, ?, ?, 'go')`, []any{goRepo, workspace, user, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)}},
		{`INSERT INTO registry_repositories (repository_id, workspace_id, slug, display_name, created_by, created_at, updated_at, format)
			VALUES (?, ?, 'oci', 'OCI', ?, ?, ?, 'oci')`, []any{ociRepo, workspace, user, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)}},
		{`INSERT INTO registry_go_upload_sessions
			(upload_session_id, workspace_id, repository_id, module_path, version, mod_bytes, zip_sha256, zip_size,
			 source_time, status, created_by, created_at_ms, expires_at_ms, object_verified, recovery_invalidated)
			VALUES (?, ?, ?, 'example.com/invalidated', 'v1.0.0', 'mod', ?, 10, ?, 'uploaded', ?, ?, ?, 1, 1)`,
			[]any{uuid.NewString(), workspace, goRepo, strings.Repeat("a", 64), now.Format(time.RFC3339Nano), user, now.UnixMilli(), now.Add(time.Hour).UnixMilli()}},
	}
	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement.query, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	repositoryService, err := repositories.New(db, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(root, "staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	objects, err := storage.NewFileSystem(filepath.Join(root, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(db, config.SQLite, repositoryService, objects, Options{StagingDirectory: staging, MaxZipBytes: 1024, MaxFiles: 10, MaxConcurrent: 1})
	if err != nil {
		t.Fatal(err)
	}
	check := func(size int64) error {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		return service.checkReservationQuota(ctx, tx, workspace, goRepo, size)
	}
	// 15 bytes of an invalidated upload must not compete with a new 15-byte
	// reservation for the 20-byte workspace quota.
	if err := check(15); err != nil {
		t.Fatalf("invalidated upload still counted against quota: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO registry_oci_reviews
		(review_id, repository_id, workspace_id, digest, media_type, content, image_name, tag, status, submitted_by, submitted_at_ms)
		VALUES (?, ?, ?, ?, 'application/vnd.oci.image.manifest.v1+json', ?, 'app', 'v1', 'pending', ?, ?)`,
		uuid.NewString(), ociRepo, workspace, "sha256:"+strings.Repeat("b", 64), []byte("0123456789"), user, now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err := check(15); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("pending OCI review did not count against the shared quota: %v", err)
	}
}
