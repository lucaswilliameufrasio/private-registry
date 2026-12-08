//go:build integration && linux

package fullbackup_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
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
	relations := func(schema string) int {
		t.Helper()
		var count int
		err := target.QueryRowContext(ctx, `
SELECT COUNT(*)
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = $1
  AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')`, schema).Scan(&count)
		if err != nil {
			t.Fatal(err)
		}
		return count
	}
	if left := relations("public"); left != 0 {
		t.Fatalf("rejected restore left %d relations in public", left)
	}
	var kept int
	if err := target.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_namespace WHERE nspname = 'preexisting_empty'`).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if kept != 1 {
		t.Fatal("rejected restore dropped a schema that existed before it ran")
	}
	if left := relations("preexisting_empty"); left != 0 {
		t.Fatalf("rejected restore populated the pre-existing schema with %d relations", left)
	}

	// The next attempt must reach the reference check again, not fail with the
	// non-empty guard that used to block retries.
	_, err = fullbackup.Restore(ctx, options)
	if err == nil || strings.Contains(err.Error(), "not empty") {
		t.Fatalf("retry after a rejected restore was blocked by the target state: %v", err)
	}
	if !strings.Contains(err.Error(), "another installation") {
		t.Fatalf("retry failed for an unexpected reason: %v", err)
	}
}
