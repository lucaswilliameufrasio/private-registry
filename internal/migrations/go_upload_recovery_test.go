package migrations

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/config"
	"private-registry/internal/database"
)

// TestSQLiteGoUploadRecoveryInvalidationUnblocksVersion covers the recovery
// gap where an invalidated uploaded session kept occupying the version's
// unique identity slot and could never be retired. Recovery invalidates the
// row without changing its status, so the index must ignore invalidated rows
// and the immutability trigger must allow uploaded -> expired once invalidated.
func TestSQLiteGoUploadRecoveryInvalidationUnblocksVersion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg := sqliteConfig(t)
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	exerciseGoUploadRecoveryInvalidation(t, ctx, db, cfg.DatabaseDriver)
}

func exerciseGoUploadRecoveryInvalidation(t *testing.T, ctx context.Context, db *sql.DB, driver config.DatabaseDriver) {
	t.Helper()
	p := func(n int) string { return bind(driver, n) }
	user, workspace, repository := uuid.NewString(), uuid.NewString(), uuid.NewString()
	now := time.Now().UTC()
	createdAt := now.UnixMilli()
	expiresAt := now.Add(time.Hour).UnixMilli()
	seed := []struct {
		query string
		args  []any
	}{
		{`INSERT INTO registry_users (user_id, display_name, created_at, updated_at) VALUES (` + p(1) + `, 'Synthetic', 'now', 'now')`, []any{user}},
		{`INSERT INTO registry_workspaces (workspace_id, slug, display_name, created_by, created_at) VALUES (` + p(1) + `, 'go-recovery', 'Fixture', ` + p(2) + `, 'now')`, []any{workspace, user}},
		{`INSERT INTO registry_workspace_memberships (workspace_id, user_id, role, created_by, created_at, updated_at) VALUES (` + p(1) + `, ` + p(2) + `, 'owner', ` + p(3) + `, 'now', 'now')`, []any{workspace, user, user}},
		{`INSERT INTO registry_repositories (repository_id, workspace_id, slug, display_name, created_by, created_at, updated_at, format) VALUES (` + p(1) + `, ` + p(2) + `, 'go-recovery', 'Fixture', ` + p(3) + `, 'now', 'now', 'go')`, []any{repository, workspace, user}},
	}
	for _, item := range seed {
		if _, err := db.ExecContext(ctx, item.query, item.args...); err != nil {
			t.Fatal(err)
		}
	}
	insertSession := func(status string, invalidated, verified int, version string) string {
		t.Helper()
		id := uuid.NewString()
		query := `INSERT INTO registry_go_upload_sessions
			(upload_session_id, workspace_id, repository_id, module_path, version, mod_bytes, zip_sha256, zip_size, source_time, status, recovery_invalidated, object_verified, created_by, created_at_ms, expires_at_ms)
			VALUES (` + p(1) + `, ` + p(2) + `, ` + p(3) + `, 'example.com/acme/mod', ` + p(4) + `, ` + p(5) + `, ` + p(6) + `, 12, 'now', ` + p(7) + `, ` + p(8) + `, ` + p(9) + `, ` + p(10) + `, ` + p(11) + `, ` + p(12) + `)`
		if _, err := db.ExecContext(ctx, query, id, workspace, repository, version, []byte("synthetic"), strings.Repeat("a", 64), status, invalidated, verified, user, createdAt, expiresAt); err != nil {
			t.Fatalf("insert %s session: %v", status, err)
		}
		return id
	}

	// Recovery leaves an uploaded receipt invalidated but still uploaded.
	invalidatedUpload := insertSession("uploaded", 1, 1, "v1.0.0")
	// A new upload for the same module version must not be blocked by it.
	insertSession("receiving", 0, 0, "v1.0.0")
	// The invalidated receipt may be retired to expired even though the
	// verified object remains referenced.
	if _, err := db.ExecContext(ctx, `UPDATE registry_go_upload_sessions SET status = 'expired' WHERE upload_session_id = `+p(1), invalidatedUpload); err != nil {
		t.Fatalf("invalidated uploaded session was not allowed to expire: %v", err)
	}
	var status string
	if err := db.QueryRowContext(ctx, `SELECT status FROM registry_go_upload_sessions WHERE upload_session_id = `+p(1), invalidatedUpload).Scan(&status); err != nil || status != "expired" {
		t.Fatalf("invalidated session status=%q error=%v", status, err)
	}

	// Live uploads keep the identity slot and cannot expire as verified
	// objects; only recovery invalidation opens that transition.
	liveUpload := insertSession("uploaded", 0, 1, "v2.0.0")
	if _, err := db.ExecContext(ctx, `UPDATE registry_go_upload_sessions SET status = 'expired' WHERE upload_session_id = `+p(1), liveUpload); err == nil {
		t.Fatal("verified upload expired without recovery invalidation")
	}
	duplicate := `INSERT INTO registry_go_upload_sessions
		(upload_session_id, workspace_id, repository_id, module_path, version, mod_bytes, zip_sha256, zip_size, source_time, status, recovery_invalidated, object_verified, created_by, created_at_ms, expires_at_ms)
		VALUES (` + p(1) + `, ` + p(2) + `, ` + p(3) + `, 'example.com/acme/mod', 'v2.0.0', ` + p(4) + `, ` + p(5) + `, 12, 'now', 'receiving', 0, 0, ` + p(6) + `, ` + p(7) + `, ` + p(8) + `)`
	if _, err := db.ExecContext(ctx, duplicate, uuid.NewString(), workspace, repository, []byte("synthetic"), strings.Repeat("a", 64), user, createdAt, expiresAt); err == nil {
		t.Fatal("live uploaded session did not keep the version identity reserved")
	}
}
