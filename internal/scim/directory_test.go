package scim

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/migrations"
	"private-registry/internal/repositories"
	"private-registry/internal/sessions"
	"private-registry/internal/workspaces"
)

func TestSCIMSQLite(t *testing.T) {
	// The directory exercise includes a full schema migration. Thirty seconds
	// is enough alone; `go test -race ./...` runs packages in parallel and
	// this context expired at the deadline before the assertions.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	exerciseDirectory(t, ctx, config.Config{DatabaseDriver: config.SQLite, DatabaseDSN: filepath.Join(dir, "scim.db")})
}

func exerciseDirectory(t *testing.T, ctx context.Context, cfg config.Config) {
	t.Helper()
	cfg.DatabaseMaxOpenConns = 4
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	report, err := migrations.Migrate(ctx, db, cfg)
	if err != nil || report.CurrentVersion != report.TargetVersion || report.CurrentVersion < 49 {
		t.Fatalf("SCIM schema migration: %+v, %v", report, err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	d := New(db, cfg.DatabaseDriver)
	d.now = func() time.Time { return now }
	if err := d.Configure(ctx, "https://authentik.example/application/o/registry/", time.Hour); err != nil {
		t.Fatal(err)
	}
	token, snapshotToken := strings.Repeat("s", 32), strings.Repeat("r", 32)
	api, err := NewReceiver(d, token, snapshotToken, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, credential string, data any, expected int) *httptest.ResponseRecorder {
		t.Helper()
		var body []byte
		if data != nil {
			body, err = json.Marshal(data)
			if err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+credential)
		req.Header.Set("Content-Type", "application/scim+json")
		response := httptest.NewRecorder()
		if strings.HasPrefix(path, "/scim/") {
			api.ServeHTTP(response, req)
		} else {
			api.Reconciliation(response, req)
		}
		if response.Code != expected {
			t.Fatalf("%s %s: %d, want %d: %s", method, path, response.Code, expected, response.Body)
		}
		return response
	}
	resource := func(response *httptest.ResponseRecorder) Resource {
		t.Helper()
		var r Resource
		if err := json.Unmarshal(response.Body.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	databaseCall := func(f func(transaction) error) {
		t.Helper()
		if err := d.write(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	generateStatus := func(user, want string) {
		t.Helper()
		databaseCall(func(tx transaction) error {
			var got string
			err := tx.row(`SELECT status FROM registry_users WHERE user_id = $1`, user).Scan(&got)
			if err != nil || got != want {
				t.Fatalf("user %s status %q, want %q, err %v", user, got, want, err)
			}
			return nil
		})
	}
	revision := func() int64 {
		t.Helper()
		status, err := d.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return status.Revision
	}
	admin, serviceUser := uuid.NewString(), uuid.NewString()
	databaseCall(func(tx transaction) error {
		for _, user := range []string{admin, serviceUser} {
			if err := tx.exec(`INSERT INTO registry_users (user_id, display_name, created_at, updated_at) VALUES ($1, 'Synthetic', 'now', 'now')`, user); err != nil {
				return err
			}
		}
		if err := tx.exec(`INSERT INTO registry_instance_admins (user_id, granted_at) VALUES ($1, 'now')`, admin); err != nil {
			return err
		}
		return tx.exec(`INSERT INTO registry_local_credentials (user_id, login_name, password_hash, created_at, updated_at, password_changed_at)
			VALUES ($1, 'synthetic', '$argon2id$v=19$m=synthetic-placeholder-not-a-valid-password', 'now', 'now', 'now')`, admin)
	})
	const reconcilePath = "/api/v1/scim/reconciliation"
	request(http.MethodGet, scimPath+"Users", snapshotToken, nil, 401)
	request(http.MethodGet, reconcilePath, token, nil, 401)
	request(http.MethodGet, scimPath+"ServiceProviderConfig", token, nil, 200)
	const subject = "stable-authentik-subject"
	userInput := Resource{ExternalID: subject, UserName: "synthetic", DisplayName: "Managed User", Active: new(true)}
	user := resource(request(http.MethodPost, scimPath+"Users", token, userInput, 201))
	if user.ID == admin || user.ID == "" {
		t.Fatal("SCIM matched by local username")
	}
	generateStatus(user.ID, "suspended")
	request(http.MethodPost, scimPath+"Users", token, userInput, 409)
	other := resource(request(http.MethodPost, scimPath+"Users", token,
		Resource{ExternalID: "never-reactivate", UserName: "inactive", DisplayName: "Inactive", Active: new(false)}, 201))
	groupsBefore := []Resource{
		{ExternalID: "a", DisplayName: "Team A", Members: &[]Member{{Value: user.ID}}},
		{ExternalID: "b", DisplayName: "Team B", Members: &[]Member{{Value: user.ID}}},
	}
	groupA := resource(request(http.MethodPost, scimPath+"Groups", token, groupsBefore[0], 201))
	request(http.MethodPost, scimPath+"Groups", token, groupsBefore[1], 201)
	request(http.MethodPost, scimPath+"Groups", token, Resource{ExternalID: "different-group", DisplayName: "Team A"}, 400)
	request(http.MethodGet, scimPath+"Groups?count=1&filter="+url.QueryEscape(`displayName eq "Team A"`), token, nil, 200)
	request(http.MethodGet, scimPath+"Groups?filter="+url.QueryEscape(`displayName ne "Team A"`), token, nil, 400)

	snapshotGroups := []Resource{
		{ExternalID: "a", DisplayName: "Team A", Members: &[]Member{{Value: subject}}},
		{ExternalID: "b", DisplayName: "Team B", Members: &[]Member{{Value: subject}}},
	}
	secondInput := Resource{ExternalID: "second-managed", UserName: "second", DisplayName: "Second", Active: new(true)}
	snapshot := Snapshot{Revision: revision(), ObservedAt: now, Users: []Resource{userInput, secondInput}, Groups: snapshotGroups}
	request(http.MethodPut, reconcilePath, snapshotToken, Snapshot{Revision: snapshot.Revision, ObservedAt: now}, 400)
	request(http.MethodPut, reconcilePath, snapshotToken, snapshot, 204)
	generateStatus(user.ID, "active")
	generateStatus(other.ID, "suspended")
	var secondID string
	databaseCall(func(tx transaction) error {
		return tx.row(`SELECT user_id FROM registry_scim_users WHERE external_id = $1`, secondInput.ExternalID).Scan(&secondID)
	})
	request(http.MethodPut, reconcilePath, snapshotToken, snapshot, 409)

	workspaceService, err := workspaces.New(db, cfg.DatabaseDriver)
	if err != nil {
		t.Fatal(err)
	}
	repos, err := repositories.New(db, cfg.DatabaseDriver)
	if err != nil {
		t.Fatal(err)
	}
	if err := repos.EnableFormatCreation(repositories.FormatOCI); err != nil {
		t.Fatal(err)
	}
	ws, err := workspaceService.CreateWorkspace(ctx, admin, "scim-team", "Directory workspace")
	if err != nil {
		t.Fatal(err)
	}
	if err := workspaceService.SetMembershipRole(ctx, admin, ws.ID, user.ID, workspaces.RoleMember); err != nil {
		t.Fatal(err)
	}
	if err := workspaceService.SetMembershipRole(ctx, admin, ws.ID, serviceUser, workspaces.RoleMember); err != nil {
		t.Fatal(err)
	}
	repo, err := repos.Create(ctx, admin, ws.ID, "scim-repo", "Directory repository")
	if err != nil {
		t.Fatal(err)
	}
	databaseCall(func(tx transaction) error {
		return tx.exec(`INSERT INTO registry_service_accounts (user_id, workspace_id, description, created_by, created_at_ms)
			VALUES ($1, $2, 'Synthetic service', $3, $4)`, serviceUser, ws.ID, user.ID, now.UnixMilli())
	})
	for _, externalID := range []string{"a", "b"} {
		if err := d.SetMapping(ctx, admin, Mapping{ExternalGroupID: externalID, WorkspaceID: ws.ID, RepositoryID: repo.ID}, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := repos.GrantRepositoryRole(ctx, admin, ws.ID, repo.ID, user.ID, repositories.GrantReader); err != nil {
		t.Fatal(err)
	}
	activeGrants := func(want int) {
		t.Helper()
		databaseCall(func(tx transaction) error {
			var got int
			err := tx.row(`SELECT count(*) FROM registry_repository_grants WHERE user_id = $1 AND revoked_at IS NULL AND role = 'reader'`, user.ID).Scan(&got)
			if err != nil || got != want {
				t.Fatalf("reader grants = %d, want %d: %v", got, want, err)
			}
			return nil
		})
	}
	activeGrants(3)
	patch := func(path, op string, value any) map[string]any {
		return map[string]any{"schemas": []string{messageURN + "PatchOp"}, "Operations": []map[string]any{{
			"path": path, "op": op, "value": value,
		}}}
	}
	request(http.MethodPatch, scimPath+"Groups/"+groupA.ID, token, patch(`members[value eq "`+user.ID+`"]`, "remove", nil), 200)
	request(http.MethodPatch, scimPath+"Groups/"+groupA.ID, token, map[string]any{"Operations": []map[string]any{{
		"op": "replace", "value": map[string]any{"externalId": "a", "displayName": "Team A renamed", "schemas": []string{userSchema(groups)}},
	}}}, 200)
	activeGrants(2)
	if err := repos.RevokeRepositoryRole(ctx, admin, ws.ID, repo.ID, user.ID, repositories.GrantReader); err != nil {
		t.Fatal(err)
	}
	activeGrants(1)
	checkUploadRetirement := prepareUploadRetirement(t, ctx, d, repos, ws.ID, repo.ID, admin, user.ID)
	ownerWorkspace, err := workspaceService.CreateWorkspace(ctx, admin, "scim-owners", "Owner protection")
	if err != nil {
		t.Fatal(err)
	}
	if err := workspaceService.SetMembershipRole(ctx, admin, ownerWorkspace.ID, user.ID, workspaces.RoleOwner); err != nil {
		t.Fatal(err)
	}
	issued, err := repos.IssuePersonalReadToken(ctx, user.ID, ws.ID, repo.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repos.VerifyPersonalReadToken(ctx, issued.Bearer, ws.ID, repo.ID); err != nil {
		t.Fatal(err)
	}
	ociRepo, err := repos.CreateWithFormat(ctx, admin, ws.ID, "scim-oci", "Directory OCI repository", repositories.FormatOCI)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repos.GrantRepositoryRole(ctx, admin, ws.ID, ociRepo.ID, user.ID, repositories.GrantPublisher); err != nil {
		t.Fatal(err)
	}
	ociToken, err := repos.IssueOCIWriteToken(ctx, user.ID, ws.ID, ociRepo.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	checkOCI := func(want error) {
		t.Helper()
		authorized := false
		err := repos.WithOCIWriteTokenTransaction(ctx, ociToken.Bearer, ws.ID, ociRepo.ID, func(_ *sql.Tx, actor string) error {
			authorized = actor == user.ID
			return nil
		})
		if !errors.Is(err, want) || authorized != (want == nil) {
			t.Fatalf("OCI write token authorization: allowed=%t error=%v, want %v", authorized, err, want)
		}
	}
	checkOCI(nil)
	store, err := sessions.New(db, cfg.DatabaseDriver)
	if err != nil {
		t.Fatal(err)
	}
	session, err := store.Create(ctx, user.ID, sessions.LevelStandard)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	request(http.MethodPost, reconcilePath, snapshotToken, Failure{Revision: revision(), Observed: now, Code: "source_unavailable"}, 204)
	generateStatus(user.ID, "active")
	request(http.MethodPatch, scimPath+"Groups/"+groupA.ID, token, patch("members", "add", []Member{{Value: user.ID}}), 200)
	activeGrants(1) // no expansion during grace
	now = now.Add(time.Hour)
	// Put the persisted deadline in the past for request paths that use the
	// database clock. No sweep has materialized the account status yet.
	databaseCall(func(tx transaction) error {
		return tx.exec(`UPDATE registry_scim_directory SET failed_since_ms = $1`, time.Now().Add(-2*time.Hour).UnixMilli())
	})
	generateStatus(user.ID, "active")
	if err := workspaceService.RemoveMembership(ctx, admin, ownerWorkspace.ID, admin); !errors.Is(err, workspaces.ErrLastOwner) {
		t.Fatalf("last authorized owner could leave before sweep: %v", err)
	}
	if err := workspaceService.SetMembershipRole(ctx, admin, ownerWorkspace.ID, admin, workspaces.RoleMember); !errors.Is(err, workspaces.ErrLastOwner) {
		t.Fatalf("last authorized owner could demote themselves before sweep: %v", err)
	}
	if cfg.DatabaseDriver == config.Postgres {
		lock, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		var id int
		if err := lock.QueryRowContext(ctx, `SELECT singleton_id FROM registry_installation WHERE singleton_id = 1 FOR UPDATE`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		wait, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		err = d.Sweep(wait)
		cancel()
		if err == nil || !errors.Is(wait.Err(), context.DeadlineExceeded) {
			t.Fatalf("sweep did not time out behind the installation lock: %v", err)
		}
		if _, err := store.Validate(ctx, session.BearerToken); !errors.Is(err, sessions.ErrSessionUnavailable) {
			t.Fatalf("session validation while sweep is blocked: %v", err)
		}
		if _, err := store.Create(ctx, admin, sessions.LevelStandard); err != nil {
			t.Fatalf("local session issuance while sweep is blocked: %v", err)
		}
		if err := lock.Rollback(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Validate(ctx, session.BearerToken); !errors.Is(err, sessions.ErrSessionUnavailable) {
		t.Fatalf("session at expired directory deadline before sweep: %v", err)
	}
	if _, err := repos.VerifyPersonalReadToken(ctx, issued.Bearer, ws.ID, repo.ID); err == nil {
		t.Fatal("personal token remained valid before sweep")
	}
	checkOCI(repositories.ErrOCIWriteTokenUnavailable)
	if _, err := store.Create(ctx, admin, sessions.LevelStandard); err != nil {
		t.Fatalf("non-SCIM session issuance during outage: %v", err)
	}
	if err := d.Configure(ctx, "https://authentik.example/application/o/registry/", 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(ctx, user.ID, sessions.LevelStandard); !errors.Is(err, sessions.ErrUserUnavailable) {
		t.Fatalf("extending configured grace reopened expired access: %v", err)
	}
	if err := d.Configure(ctx, "https://authentik.example/application/o/registry/", time.Hour); err != nil {
		t.Fatal(err)
	}
	// Interrupt the cycle after its first account commit. The second
	// account stays materially active, but cannot open a session.
	ordered := []string{user.ID, secondID}
	slices.Sort(ordered)
	interrupted, interrupt := context.WithCancel(ctx)
	defer interrupt()
	clockReads := 0
	d.now = func() time.Time {
		clockReads++
		if clockReads == 3 {
			interrupt()
		}
		return now
	}
	err = d.Sweep(interrupted)
	d.now = func() time.Time { return now }
	if err == nil || interrupted.Err() == nil {
		t.Fatalf("interrupted sweep: %v", err)
	}
	generateStatus(ordered[0], "suspended")
	generateStatus(ordered[1], "active")
	if _, err := store.Create(ctx, ordered[1], sessions.LevelStandard); !errors.Is(err, sessions.ErrUserUnavailable) {
		t.Fatalf("pending sweep account could open a session: %v", err)
	}
	if err := d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	generateStatus(secondID, "suspended")
	generateStatus(user.ID, "suspended")
	generateStatus(admin, "active")
	generateStatus(serviceUser, "active")
	if _, err := store.Validate(ctx, session.BearerToken); err == nil {
		t.Fatal("account still has a session after expiry")
	}
	if _, err := repos.VerifyPersonalReadToken(ctx, issued.Bearer, ws.ID, repo.ID); err == nil {
		t.Fatal("account still has a token after expiry")
	}
	if err := d.GrantException(ctx, serviceUser, user.ID, "not an administrator", time.Minute); err != ErrForbidden {
		t.Fatalf("untrusted exception = %v", err)
	}
	if err := d.GrantException(ctx, admin, user.ID, "Synthetic incident", time.Minute); err != nil {
		t.Fatal(err)
	}
	generateStatus(user.ID, "active")
	activeGrants(1)
	overrideSession, err := store.Create(ctx, user.ID, sessions.LevelStandard)
	if err != nil {
		t.Fatal(err)
	}
	overrideToken, err := repos.IssuePersonalReadToken(ctx, user.ID, ws.ID, repo.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	databaseCall(func(tx transaction) error {
		return tx.exec(`UPDATE registry_scim_users SET exception_until_ms = $1 WHERE user_id = $2`,
			time.Now().Add(-time.Second).UnixMilli(), user.ID)
	})
	generateStatus(user.ID, "active")
	if _, err := store.Validate(ctx, overrideSession.BearerToken); !errors.Is(err, sessions.ErrSessionUnavailable) {
		t.Fatalf("session at expired exception before sweep: %v", err)
	}
	if _, err := repos.VerifyPersonalReadToken(ctx, overrideToken.Bearer, ws.ID, repo.ID); !errors.Is(err, repositories.ErrPersonalTokenUnavailable) {
		t.Fatalf("personal token at expired exception before sweep: %v", err)
	}
	if err := d.GrantException(ctx, admin, user.ID, "Renewed after expiration", time.Minute); err != nil {
		t.Fatal(err)
	}
	generateStatus(user.ID, "active")
	if _, err := repos.VerifyPersonalReadToken(ctx, overrideToken.Bearer, ws.ID, repo.ID); !errors.Is(err, repositories.ErrPersonalTokenUnavailable) {
		t.Fatalf("renewed exception resurrected a personal token: %v", err)
	}
	request(http.MethodPatch, scimPath+"Users/"+user.ID, token, patch("active", "replace", false), 200)
	if err := d.GrantException(ctx, admin, user.ID, "disabled", time.Minute); err != ErrConflict {
		t.Fatalf("disabled user exception = %v", err)
	}
	snapshot = Snapshot{Revision: revision(), ObservedAt: now, Users: []Resource{
		{ExternalID: subject, UserName: "renamed", DisplayName: "Renamed", Active: new(true)},
	}, Groups: []Resource{}}
	request(http.MethodPut, reconcilePath, snapshotToken, snapshot, 204)
	generateStatus(user.ID, "active")
	generateStatus(other.ID, "suspended")
	activeGrants(0)
	checkUploadRetirement()
	if _, err := store.Validate(ctx, overrideSession.BearerToken); err == nil {
		t.Fatal("exception session was resurrected")
	}
	if _, err := repos.VerifyPersonalReadToken(ctx, issued.Bearer, ws.ID, repo.ID); err == nil {
		t.Fatal("token was resurrected")
	}
	checkOCI(repositories.ErrOCIWriteTokenUnavailable)
	fresh, err := store.Create(ctx, user.ID, sessions.LevelStandard)
	if err != nil {
		t.Fatal(err)
	}
	request(http.MethodPatch, scimPath+"Users/"+user.ID, token, patch("active", "replace", false), 200)
	if _, err := store.Validate(ctx, fresh.BearerToken); err == nil {
		t.Fatal("active:false did not immediately revoke a live session")
	}
	request(http.MethodPatch, scimPath+"Users/"+user.ID, token, patch("active", "replace", true), 200)
	generateStatus(user.ID, "active")
	if _, err := store.Validate(ctx, fresh.BearerToken); err == nil {
		t.Fatal("active:true resurrected a revoked session")
	}
	now = now.Add(10 * time.Minute)
	if err := d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	health, err := d.Status(ctx)
	if err != nil || health.FailureCode != "snapshot_overdue" || health.BlockAt != now.Add(time.Hour).UnixMilli() {
		t.Fatalf("missing snapshot did not start a grace period: %+v / %v", health, err)
	}
	generateStatus(user.ID, "active")
	now = now.Add(time.Hour)
	if err := d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	generateStatus(user.ID, "suspended")
	request(http.MethodDelete, scimPath+"Users/"+user.ID, token, nil, 204)
	request(http.MethodGet, scimPath+"Users/"+user.ID, token, nil, 404)
	generateStatus(user.ID, "suspended")
	databaseCall(func(tx transaction) error {
		var count int
		if err := tx.row(`SELECT count(*) FROM registry_scim_exceptions x
			JOIN registry_audit_events a ON a.target_id = x.exception_id AND a.actor_user_id = x.actor_user_id
			WHERE a.action = 'scim.exception_granted' AND x.user_id = $1 AND x.reason = 'Synthetic incident'`, user.ID).Scan(&count); err != nil {
			return err
		}
		if count != 1 {
			t.Fatal("exception audit was not persisted with justification")
		}
		var revoked sql.NullString
		if err := tx.row(`SELECT revoked_at FROM registry_auth_sessions WHERE session_id = $1`, session.Session.ID).Scan(&revoked); err != nil {
			return err
		}
		if !revoked.Valid {
			t.Fatal("session not durably revoked")
		}
		return nil
	})
	exerciseSnapshotMemberDiff(t, ctx, d, &now)
	exerciseProvisioningCapacity(t, ctx, d, &now)
}
