package artifacts

import (
	"bytes"
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestExpireUploadBatchReleasesUnpublishedUploads(t *testing.T) {
	fixture := newArtifactFixture(t)
	ctx := context.Background()
	actor := fixture.userIDs["publisher"]
	payload := []byte("never published")
	stale := startFixtureUpload(t, fixture, actor, "stale", "v1", "stale.bin", payload)
	if _, err := fixture.service.ReceiveUpload(ctx, actor, fixture.workspaceID, fixture.repositoryID, stale.ID, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	fresh := startFixtureUpload(t, fixture, actor, "stale", "v1", "fresh.bin", payload)
	if _, err := fixture.service.ReceiveUpload(ctx, actor, fixture.workspaceID, fixture.repositoryID, fresh.ID, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := now.Add(-UploadedSessionRetention - time.Hour).Format(time.RFC3339Nano)
	if _, err := fixture.db.ExecContext(ctx, `UPDATE registry_generic_upload_sessions SET updated_at = ? WHERE upload_session_id = ?`, old, stale.ID); err != nil {
		t.Fatal(err)
	}

	count, err := fixture.service.ExpireUploadBatch(ctx, now, maxExpirationBatch)
	if err != nil || count != 1 {
		t.Fatalf("expiration count = %d, error = %v; want 1", count, err)
	}
	var status string
	var digest sql.NullString
	var size sql.NullInt64
	if err := fixture.db.QueryRowContext(ctx, `SELECT status, object_sha256, object_size FROM registry_generic_upload_sessions WHERE upload_session_id = ?`, stale.ID).Scan(&status, &digest, &size); err != nil {
		t.Fatal(err)
	}
	if status != "expired" || digest.Valid || size.Valid {
		t.Fatalf("stale uploaded session = status:%q digest:%v size:%v; want expired without object", status, digest, size)
	}
	if status := readSessionStatus(t, fixture, fresh.ID); status != "uploaded" {
		t.Fatalf("retained session status = %q; want uploaded", status)
	}
	// The path is free again, so a publisher can still complete the version.
	replacement := startFixtureUpload(t, fixture, actor, "stale", "v1", "stale.bin", payload)
	if replacement.ID == stale.ID {
		t.Fatal("expired upload session was reused")
	}
}

func readSessionStatus(t *testing.T, fixture artifactFixture, id string) string {
	t.Helper()
	var status string
	if err := fixture.db.QueryRowContext(context.Background(), `SELECT status FROM registry_generic_upload_sessions WHERE upload_session_id = ?`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	return status
}

func TestExpireUploadBatchIsBoundedAndIdempotent(t *testing.T) {
	fixture := newArtifactFixture(t)
	ctx := context.Background()
	actor := fixture.userIDs["publisher"]
	first := startFixtureUpload(t, fixture, actor, "expire", "v1", "a", []byte("a"))
	second := startFixtureUpload(t, fixture, actor, "expire", "v1", "b", []byte("b"))
	active := startFixtureUpload(t, fixture, actor, "expire", "v1", "c", []byte("c"))
	now := time.Now().UTC()
	old := now.Add(-time.Minute).Format(time.RFC3339Nano)
	if _, err := fixture.db.ExecContext(ctx, `UPDATE registry_generic_upload_sessions SET expires_at = ? WHERE upload_session_id = ?`, old, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.db.ExecContext(ctx, `UPDATE registry_generic_upload_sessions SET expires_at = ?, status = 'uploading', upload_claim_id = ? WHERE upload_session_id = ?`, old, uuid.NewString(), second.ID); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{1, 1, 0} {
		got, err := fixture.service.ExpireUploadBatch(ctx, now, 1)
		if err != nil || got != want {
			t.Fatalf("expiration count = %d, error = %v; want %d", got, err, want)
		}
	}
	for _, id := range []string{first.ID, second.ID} {
		var status string
		var claim sql.NullString
		if err := fixture.db.QueryRowContext(ctx, `SELECT status, upload_claim_id FROM registry_generic_upload_sessions WHERE upload_session_id = ?`, id).Scan(&status, &claim); err != nil {
			t.Fatal(err)
		}
		if status != "expired" || claim.Valid {
			t.Fatalf("expired session has status %q and claim %v", status, claim)
		}
	}
	var status string
	if err := fixture.db.QueryRowContext(ctx, `SELECT status FROM registry_generic_upload_sessions WHERE upload_session_id = ?`, active.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "receiving" {
		t.Fatalf("unexpired session status = %q; want receiving", status)
	}
	if _, err := fixture.service.ExpireUploadBatch(ctx, now, maxExpirationBatch+1); err == nil {
		t.Fatal("unbounded expiration batch was accepted")
	}
}
