package scim

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"private-registry/internal/config"
)

func submitSnapshot(t *testing.T, ctx context.Context, d *Directory, now *time.Time, userList, groupList []Resource) error {
	t.Helper()
	h, err := d.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Millisecond)
	return d.Reconcile(ctx, Snapshot{Revision: h.Revision, ObservedAt: *now, Users: userList, Groups: groupList}, 10*time.Minute)
}

func exerciseSnapshotMemberDiff(t *testing.T, ctx context.Context, d *Directory, now *time.Time) {
	t.Helper()
	const dimension = 100
	userList, groupList := make([]Resource, dimension), make([]Resource, dimension)
	members := make([]Member, dimension)
	for i := range userList {
		id := "member-" + strconv.Itoa(i)
		userList[i] = Resource{ExternalID: id, UserName: id, DisplayName: id, Active: new(true)}
		members[i] = Member{Value: id}
	}
	for i := range groupList {
		id := "group-" + strconv.Itoa(i)
		groupList[i] = Resource{ExternalID: id, DisplayName: id, Members: &members}
	}
	if err := submitSnapshot(t, ctx, d, now, userList, groupList); err != nil {
		t.Fatal(err)
	}
	create := []string{
		`CREATE TRIGGER no_member_insert BEFORE INSERT ON registry_scim_members BEGIN SELECT RAISE(ABORT, 'unchanged member inserted'); END`,
		`CREATE TRIGGER no_member_delete BEFORE DELETE ON registry_scim_members BEGIN SELECT RAISE(ABORT, 'unchanged member deleted'); END`,
	}
	drop := []string{`DROP TRIGGER no_member_insert`, `DROP TRIGGER no_member_delete`}
	if d.driver == config.Postgres {
		create = []string{
			`CREATE FUNCTION no_member_rewrite() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'unchanged membership rewritten'; END; $$`,
			`CREATE TRIGGER no_member_rewrite BEFORE INSERT OR DELETE ON registry_scim_members FOR EACH ROW EXECUTE FUNCTION no_member_rewrite()`,
		}
		drop = []string{`DROP TRIGGER no_member_rewrite ON registry_scim_members`, `DROP FUNCTION no_member_rewrite()`}
	}
	schema := func(statements []string) {
		t.Helper()
		for _, statement := range statements {
			if _, err := d.db.ExecContext(ctx, statement); err != nil {
				t.Fatal(err)
			}
		}
	}
	schema(create)
	if err := submitSnapshot(t, ctx, d, now, userList, groupList); err != nil {
		t.Fatalf("unchanged 10,000 memberships were rewritten: %v", err)
	}
	schema(drop)
	checkCount := func(want int) {
		t.Helper()
		var count int
		if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM registry_scim_members`).Scan(&count); err != nil || count != want {
			t.Fatalf("membership count = %d, want %d: %v", count, want, err)
		}
	}
	groupList[0].Members = &[]Member{{Value: "missing"}}
	if err := submitSnapshot(t, ctx, d, now, userList, groupList); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid member replacement: %v", err)
	}
	checkCount(dimension * dimension)
	groupList[0].Members = &[]Member{{Value: members[0].Value}, {Value: members[0].Value}}
	if err := submitSnapshot(t, ctx, d, now, userList, groupList); err != nil {
		t.Fatal(err)
	}
	checkCount((dimension-1)*dimension + 1)
}

func exerciseProvisioningCapacity(t *testing.T, ctx context.Context, d *Directory, now *time.Time) {
	t.Helper()
	managed := Resource{ExternalID: "new-user", UserName: "new-user", DisplayName: "New user", Active: new(true)}
	group := Resource{ExternalID: "new-group", DisplayName: "New group", Members: &[]Member{}}
	if err := submitSnapshot(t, ctx, d, now, []Resource{}, []Resource{}); err != nil {
		t.Fatal(err)
	}
	// Preload a full historical inventory without provisioning one at a time.
	const ids = `WITH RECURSIVE history(n) AS (
		SELECT 1 UNION ALL SELECT n + 1 FROM history WHERE n < $1
	), identities AS (
		SELECT '00111111-1111-4111-8111-' || substr('000000000000' || CAST(n AS TEXT), length(CAST(n AS TEXT)) + 1) AS id FROM history
	) `
	if err := d.write(ctx, func(tx transaction) error {
		for _, statement := range []string{
			`INSERT INTO registry_users (user_id, display_name, status, created_at, updated_at)
				SELECT id, id, 'suspended', 'now', 'now' FROM identities`,
			`INSERT INTO registry_scim_users (user_id, external_id, username, display_name, active, deleted)
				SELECT id, id, id, id, 0, 1 FROM identities`,
			`INSERT INTO registry_scim_groups (group_id, external_id, display_name, deleted)
				SELECT id, id, id, 1 FROM identities`,
		} {
			if err := tx.exec(ids+statement, maxResources); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := submitSnapshot(t, ctx, d, now, []Resource{managed}, []Resource{group}); err != nil {
		t.Fatalf("tombstones exhausted snapshot capacity: %v", err)
	}
	for _, entry := range []struct {
		collection, externalID string
		resource               Resource
	}{
		{users, managed.ExternalID, managed},
		{groups, group.ExternalID, group},
	} {
		table, idColumn := source(entry.collection)
		currentID := ""
		if err := d.write(ctx, func(tx transaction) error {
			if err := tx.row(`SELECT `+idColumn+` FROM `+table+` WHERE external_id = $1`, entry.externalID).Scan(&currentID); err != nil {
				return err
			}
			return tx.exec(`UPDATE ` + table + ` SET deleted = 0 WHERE external_id LIKE '00111111-%'`)
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := d.mutate(ctx, entry.collection, "DELETE", currentID, Resource{}, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := d.mutate(ctx, entry.collection, "POST", "", entry.resource, nil); !errors.Is(err, ErrConflict) {
			t.Fatalf("restored %s exceeded live capacity: %v", entry.collection, err)
		}
		const replaced = "00111111-1111-4111-8111-000000000001"
		if _, err := d.mutate(ctx, entry.collection, "DELETE", replaced, Resource{}, nil); err != nil {
			t.Fatal(err)
		}
		restored, err := d.mutate(ctx, entry.collection, "POST", "", entry.resource, nil)
		if err != nil || restored.ID != currentID {
			t.Fatalf("restoring %s after releasing a slot: %q (want %q), %v", entry.collection, restored.ID, currentID, err)
		}
	}
}
