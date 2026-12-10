package artifacts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/config"
	"private-registry/internal/pub"
	"private-registry/internal/repositories"
)

// A bound session stops holding capacity once its reservation is terminal.
// Otherwise a long run of successful publications would hit the 128-session
// ceiling even with nothing pending.
func TestSQLitePubNativeUploadCapacityIgnoresTerminalSessions(t *testing.T) {
	fixture := newArtifactFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	repository := uuid.NewString()
	now := time.Now().UTC().Truncate(time.Millisecond)
	if _, err := fixture.db.ExecContext(ctx, `INSERT INTO registry_repositories (repository_id, workspace_id, slug, display_name, created_by, created_at, updated_at, format) VALUES (?, ?, 'pub-capacity', 'Pub Capacity', ?, ?, ?, 'pub')`, repository, fixture.workspaceID, fixture.userIDs["owner"], now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repositoryService.GrantRepositoryRole(ctx, fixture.userIDs["owner"], fixture.workspaceID, repository, fixture.userIDs["publisher"], repositories.GrantPublisher); err != nil {
		t.Fatal(err)
	}
	token, err := fixture.repositoryService.IssuePubWriteToken(ctx, fixture.userIDs["publisher"], fixture.workspaceID, repository, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	reservations, err := pub.NewReservationService(fixture.db, fixture.repositoryService, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	for i := 0; i < 128; i++ {
		reservationID := uuid.NewString()
		query := `INSERT INTO registry_pub_reservations (reservation_id, workspace_id, repository_id, name, version, version_identity, tarball_sha256, tarball_size, metadata_sha256, token_id, created_by, status, created_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, '1.0.0', '1.0.0', ?, 1, ?, ?, ?, 'cancelled', ?, ?)`
		if _, err := fixture.db.ExecContext(ctx, query, reservationID, fixture.workspaceID, repository, fmt.Sprintf("finished_%03d", i), digest, digest, token.ID, fixture.userIDs["publisher"], now.UnixMilli(), now.Add(time.Hour).UnixMilli()); err != nil {
			t.Fatal(err)
		}
		query = `INSERT INTO registry_pub_native_uploads (upload_id, workspace_id, repository_id, token_id, created_by, reservation_id, created_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
		if _, err := fixture.db.ExecContext(ctx, query, uuid.NewString(), fixture.workspaceID, repository, token.ID, fixture.userIDs["publisher"], reservationID, now.UnixMilli(), now.Add(30*time.Minute).UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := reservations.StartNativeUpload(ctx, token.Bearer, fixture.workspaceID, repository); err != nil {
		t.Fatalf("terminal sessions exhausted capacity: %v", err)
	}
	for i := 0; i < 127; i++ {
		query := `INSERT INTO registry_pub_native_uploads (upload_id, workspace_id, repository_id, token_id, created_by, created_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?)`
		if _, err := fixture.db.ExecContext(ctx, query, uuid.NewString(), fixture.workspaceID, repository, token.ID, fixture.userIDs["publisher"], now.UnixMilli(), now.Add(30*time.Minute).UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := reservations.StartNativeUpload(ctx, token.Bearer, fixture.workspaceID, repository); !errors.Is(err, pub.ErrNativeUploadCapacity) {
		t.Fatalf("pending sessions did not exhaust capacity: %v", err)
	}
}
