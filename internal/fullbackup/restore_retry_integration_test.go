//go:build integration && linux

package fullbackup_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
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
	"private-registry/internal/fullbackup"
	"private-registry/internal/migrations"
	"private-registry/internal/storage"
	"private-registry/internal/testinfra"
)

// TestPostgresRestoreFailureLeavesTheTargetReusable proves that a restore
// rejected after pg_restore committed empties the target again instead of
// leaving it populated and blocking every retry as "not empty".
func TestPostgresRestoreFailureLeavesTheTargetReusable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	bucket, client := startBucket(t, ctx)
	identity, _ := identities(t)
	open := func() (*sql.DB, string) {
		t.Helper()
		fixture, err := testinfra.StartPostgres(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := fixture.Stop(); err != nil {
				t.Error(err)
			}
		})
		cfg := config.Config{DatabaseDriver: config.Postgres, DatabaseDSN: fixture.DSN(), DatabaseMaxOpenConns: 4}
		db, err := database.Open(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db, fixture.DSN()
	}
	source, sourceDSN := open()
	cfg := config.Config{DatabaseDriver: config.Postgres, DatabaseDSN: sourceDSN, DatabaseMaxOpenConns: 4}
	if _, err := migrations.Migrate(ctx, source, cfg); err != nil {
		t.Fatal(err)
	}
	dataDir := privateDir(t, "data")
	store, err := storage.NewFileSystem(filepath.Join(dataDir, "object-store"))
	if err != nil {
		t.Fatal(err)
	}
	seed(t, ctx, source, config.Postgres, store, filepath.Join(dataDir, "oci-staging"))
	report, err := fullbackup.Run(ctx, fullbackup.Options{DB: source, Driver: config.Postgres, DSN: sourceDSN, Store: store, Bucket: bucket, Recipient: identity.Recipient(), Staging: filepath.Join(dataDir, "backup-staging"), Retain: 3})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}

	// The manifest is not signed: point it at another installation so the
	// post-restore reference check rejects an otherwise valid database.
	key := bucket.Prefix + "/backups/" + report.ID + "/manifest.json"
	object, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket.Name), Key: aws.String(key)})
	if err != nil {
		t.Fatalf("manifest download: %v", err)
	}
	document, err := io.ReadAll(object.Body)
	_ = object.Body.Close()
	if err != nil {
		t.Fatalf("manifest read: %v", err)
	}
	var manifest fullbackup.Manifest
	if err := json.Unmarshal(document, &manifest); err != nil {
		t.Fatalf("manifest decode: %v", err)
	}
	manifest.InstallationID = uuid.NewString()
	tampered, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("manifest encode: %v", err)
	}
	if _, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket.Name), Key: aws.String(key), Body: bytes.NewReader(tampered)}); err != nil {
		t.Fatalf("manifest upload: %v", err)
	}

	target, targetDSN := open()
	// A schema the target already had, and which the dump does not mention,
	// must survive a rejected restore: cleanup only drops what pg_restore added.
	if _, err := target.ExecContext(ctx, `CREATE SCHEMA preexisting_empty`); err != nil {
		t.Fatal(err)
	}
	// public belongs to the operator. The reset after a rejected restore
	// recreates it, so its owner and a deliberately non-default ACL must
	// survive: PUBLIC is revoked and one test role gets USAGE only.
	const aclRole = "restore_acl_probe"
	if _, err := target.ExecContext(ctx, `CREATE ROLE `+aclRole); err != nil {
		t.Fatal(err)
	}
	if _, err := target.ExecContext(ctx, `REVOKE ALL ON SCHEMA public FROM PUBLIC`); err != nil {
		t.Fatal(err)
	}
	if _, err := target.ExecContext(ctx, `GRANT USAGE ON SCHEMA public TO `+aclRole); err != nil {
		t.Fatal(err)
	}
	var publicOwner string
	if err := target.QueryRowContext(ctx, `SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'public'`).Scan(&publicOwner); err != nil {
		t.Fatal(err)
	}
	checkPublic := func(stage string) {
		t.Helper()
		var owner string
		if err := target.QueryRowContext(ctx, `SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'public'`).Scan(&owner); err != nil {
			t.Fatal(err)
		}
		if owner != publicOwner {
			t.Fatalf("%s: public owner changed from %q to %q", stage, publicOwner, owner)
		}
		var publicEntries int
		if err := target.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.nspname = 'public' AND a.grantee = 0`).Scan(&publicEntries); err != nil {
			t.Fatal(err)
		}
		if publicEntries != 0 {
			t.Fatalf("%s: public regained the privileges revoked from PUBLIC", stage)
		}
		var usage, create bool
		if err := target.QueryRowContext(ctx, `SELECT has_schema_privilege($1::name, 'public', 'USAGE'), has_schema_privilege($1::name, 'public', 'CREATE')`, aclRole).Scan(&usage, &create); err != nil {
			t.Fatal(err)
		}
		if !usage || create {
			t.Fatalf("%s: captured ACL was not restored: USAGE=%t CREATE=%t", stage, usage, create)
		}
	}
	checkPublic("before restore")
	targetStore, err := storage.NewFileSystem(filepath.Join(privateDir(t, "target"), "object-store"))
	if err != nil {
		t.Fatal(err)
	}
	options := fullbackup.RestoreOptions{Bucket: bucket, Identity: identity, ID: report.ID, Staging: privateDir(t, "restore-staging"), Driver: config.Postgres, DB: target, DSN: targetDSN, Store: targetStore}
	_, err = fullbackup.Restore(ctx, options)
	if err == nil || !strings.Contains(err.Error(), "another installation") {
		t.Fatalf("restore should reject the tampered installation: %v", err)
	}
	if !strings.Contains(err.Error(), "emptied") {
		t.Fatalf("rejected restore should report an emptied target: %v", err)
	}
	counts := func(schema string) (relations, routines, types int) {
		t.Helper()
		err := target.QueryRowContext(ctx, `
SELECT
  (SELECT COUNT(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1),
  (SELECT COUNT(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = $1),
  (SELECT COUNT(*) FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname = $1 AND t.typtype IN ('b', 'c', 'd', 'e', 'r', 'm'))`, schema).Scan(&relations, &routines, &types)
		if err != nil {
			t.Fatal(err)
		}
		return relations, routines, types
	}
	if relations, routines, types := counts("public"); relations != 0 || routines != 0 || types != 0 {
		t.Fatalf("rejected restore left objects in public: %d relations, %d routines, %d types", relations, routines, types)
	}
	var kept int
	if err := target.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_namespace WHERE nspname = 'preexisting_empty'`).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if kept != 1 {
		t.Fatal("rejected restore dropped a schema that existed before it ran")
	}
	if relations, routines, types := counts("preexisting_empty"); relations != 0 || routines != 0 || types != 0 {
		t.Fatalf("rejected restore changed the pre-existing schema: %d relations, %d routines, %d types", relations, routines, types)
	}
	checkPublic("after the rejected restore")

	// The next attempt must reach the reference check again, not fail with the
	// non-empty guard that used to block retries.
	_, err = fullbackup.Restore(ctx, options)
	if err == nil || strings.Contains(err.Error(), "not empty") {
		t.Fatalf("retry after a rejected restore was blocked by the target state: %v", err)
	}
	if !strings.Contains(err.Error(), "another installation") {
		t.Fatalf("retry failed for an unexpected reason: %v", err)
	}
	checkPublic("after the retry reset")

	// The empty guard must reject user objects that are not relations: dropping
	// and recreating public would silently delete them.
	if _, err := target.ExecContext(ctx, `CREATE TABLE preexisting_empty.kept (id integer)`); err != nil {
		t.Fatal(err)
	}
	if err := fullbackup.RequireEmptyPostgresTargetForTest(ctx, target); err == nil {
		t.Fatal("the empty guard accepted a pre-existing table in a user schema")
	}
	if _, err := target.ExecContext(ctx, `DROP TABLE preexisting_empty.kept`); err != nil {
		t.Fatal(err)
	}
	if _, err := target.ExecContext(ctx, `CREATE FUNCTION public.preexisting_function() RETURNS integer LANGUAGE sql AS 'SELECT 1'`); err != nil {
		t.Fatal(err)
	}
	if err := fullbackup.RequireEmptyPostgresTargetForTest(ctx, target); err == nil {
		t.Fatal("the empty guard accepted a pre-existing function in public")
	}
	if _, err := target.ExecContext(ctx, `DROP FUNCTION public.preexisting_function()`); err != nil {
		t.Fatal(err)
	}
	if _, err := target.ExecContext(ctx, `CREATE TYPE public.preexisting_type AS ENUM ('one')`); err != nil {
		t.Fatal(err)
	}
	if err := fullbackup.RequireEmptyPostgresTargetForTest(ctx, target); err == nil {
		t.Fatal("the empty guard accepted a pre-existing type in public")
	}
	if _, err := target.ExecContext(ctx, `DROP TYPE public.preexisting_type`); err != nil {
		t.Fatal(err)
	}
	if err := fullbackup.RequireEmptyPostgresTargetForTest(ctx, target); err != nil {
		t.Fatalf("the empty guard rejected an empty target with an empty pre-existing schema: %v", err)
	}

	// A cancelled context observed after pg_restore committed must not run the
	// destructive cleanup: the target may hold the only evidence of an
	// incomplete restore and has to be inspected manually. The wrapper holds a
	// lock on the table the reference check reads, so the cancellation is
	// observed inside validation instead of racing the pg_restore process.
	base := t.TempDir()
	marker := filepath.Join(base, "restored")
	wrapper := filepath.Join(base, "pg_restore_holding_lock.sh")
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then
	exec pg_restore "$@"
fi
pg_restore "$@" || exit $?
psql -X -q -v ON_ERROR_STOP=1 -c "BEGIN; LOCK TABLE registry_migration_checksums IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(60);" </dev/null >/dev/null 2>&1 &
i=0
while [ "$i" -lt 200 ]; do
	if [ "$(psql -X -q -tA -c "SELECT COUNT(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation WHERE c.relname = 'registry_migration_checksums' AND l.mode = 'AccessExclusiveLock' AND l.granted" 2>/dev/null)" = "1" ]; then
		break
	fi
	sleep 0.05
	i=$((i+1))
done
: > '` + marker + `'
exit 0
`
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cancelCtx, cancelRestore := context.WithCancel(ctx)
	defer cancelRestore()
	options.PgRestore = wrapper
	restored := make(chan error, 1)
	go func() {
		_, err := fullbackup.Restore(cancelCtx, options)
		restored <- err
	}()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the restore wrapper never reported that pg_restore committed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Let the wrapper exit so the cancellation reaches validation rather than
	// killing pg_restore while it is still running.
	time.Sleep(500 * time.Millisecond)
	cancelRestore()
	select {
	case err := <-restored:
		if err == nil || !strings.Contains(err.Error(), "manual inspection") {
			t.Fatalf("a cancelled restore should report that the target needs inspection: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a cancelled restore did not return")
	}
	if relations, routines, types := counts("public"); relations == 0 && routines == 0 && types == 0 {
		t.Fatal("a cancelled restore emptied the target instead of leaving it for inspection")
	}
	if _, err := target.ExecContext(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND query LIKE '%pg_sleep(60)%'`); err != nil {
		t.Logf("the lock holder could not be terminated: %v", err)
	}
}
