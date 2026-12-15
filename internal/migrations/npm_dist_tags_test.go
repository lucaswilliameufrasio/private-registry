package migrations

import (
	"context"
	"database/sql"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"private-registry/internal/config"
	"private-registry/internal/database"
)

func TestSQLiteNPMDistTagMigration(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "upgrade", true: "rollback"}[fail], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			cfg := sqliteConfig(t)
			db, err := database.Open(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			exerciseNPMDistTagMigration(t, ctx, db, cfg, fail)
		})
	}
}

func exerciseNPMDistTagMigration(t *testing.T, ctx context.Context, db *sql.DB, cfg config.Config, fail bool) {
	t.Helper()
	first, err := fs.ReadFile(embeddedMigrations, "sql/sqlite/000001_installation.sql")
	if err != nil {
		t.Fatal(err)
	}
	old := migrationFS(t, "sql/sqlite/000001_installation.sql", string(first)).(fstest.MapFS)
	delete(old, "sql/sqlite/000032_npm_dist_tags.sql")
	delete(old, "sql/postgres/000032_npm_dist_tags.sql")
	delete(old, "sql/sqlite/000033_pub_repository_format.sql")
	delete(old, "sql/postgres/000033_pub_repository_format.sql")
	delete(old, "sql/sqlite/000034_pub_catalog.sql")
	delete(old, "sql/postgres/000034_pub_catalog.sql")
	delete(old, "sql/sqlite/000035_pub_write_tokens.sql")
	delete(old, "sql/postgres/000035_pub_write_tokens.sql")
	delete(old, "sql/sqlite/000036_pub_reservations.sql")
	delete(old, "sql/postgres/000036_pub_reservations.sql")
	delete(old, "sql/sqlite/000037_pub_receipts.sql")
	delete(old, "sql/postgres/000037_pub_receipts.sql")
	delete(old, "sql/sqlite/000038_pub_review.sql")
	delete(old, "sql/postgres/000038_pub_review.sql")
	delete(old, "sql/sqlite/000039_pub_publications.sql")
	delete(old, "sql/postgres/000039_pub_publications.sql")
	delete(old, "sql/sqlite/000040_pub_native_uploads.sql")
	delete(old, "sql/postgres/000040_pub_native_uploads.sql")
	delete(old, "sql/sqlite/000041_oci_repository_format.sql")
	delete(old, "sql/postgres/000041_oci_repository_format.sql")
	delete(old, "sql/sqlite/000042_oci_registry.sql")
	delete(old, "sql/postgres/000042_oci_registry.sql")
	delete(old, "sql/sqlite/000043_oci_policies.sql")
	delete(old, "sql/postgres/000043_oci_policies.sql")
	delete(old, "sql/sqlite/000044_invitations_and_oci_review.sql")
	delete(old, "sql/postgres/000044_invitations_and_oci_review.sql")
	delete(old, "sql/sqlite/000045_service_accounts_recovery_passkeys.sql")
	delete(old, "sql/postgres/000045_service_accounts_recovery_passkeys.sql")
	delete(old, "sql/sqlite/000046_email_delivery.sql")
	delete(old, "sql/postgres/000046_email_delivery.sql")
	delete(old, "sql/sqlite/000047_email_failures.sql")
	delete(old, "sql/sqlite/000048_job_dead_letter_code.sql")
	delete(old, "sql/postgres/000047_email_failures.sql")
	delete(old, "sql/postgres/000048_job_dead_letter_code.sql")
	delete(old, "sql/sqlite/000049_hex_repository.sql")
	delete(old, "sql/postgres/000049_hex_repository.sql")
	delete(old, "sql/sqlite/000050_scim.sql")
	delete(old, "sql/postgres/000050_scim.sql")
	delete(old, "sql/sqlite/000051_object_operation_runs.sql")
	delete(old, "sql/postgres/000051_object_operation_runs.sql")
	delete(old, "sql/sqlite/000052_oci_referrers.sql")
	delete(old, "sql/postgres/000052_oci_referrers.sql")
	if report, err := migrateWithFS(ctx, db, cfg, old); err != nil || report.CurrentVersion != 31 {
		t.Fatalf("prepare v31 fixture: %+v err=%v", report, err)
	}
	if !fail {
		report, err := Migrate(ctx, db, cfg)
		if err != nil || report.CurrentVersion != 52 || len(report.AppliedVersions) != 21 || report.AppliedVersions[0] != 32 || report.AppliedVersions[1] != 33 || report.AppliedVersions[2] != 34 || report.AppliedVersions[3] != 35 || report.AppliedVersions[4] != 36 || report.AppliedVersions[5] != 37 || report.AppliedVersions[6] != 38 || report.AppliedVersions[7] != 39 || report.AppliedVersions[8] != 40 || report.AppliedVersions[9] != 41 || report.AppliedVersions[10] != 42 || report.AppliedVersions[11] != 43 || report.AppliedVersions[12] != 44 || report.AppliedVersions[13] != 45 || report.AppliedVersions[14] != 46 || report.AppliedVersions[15] != 47 || report.AppliedVersions[16] != 48 || report.AppliedVersions[17] != 49 || report.AppliedVersions[18] != 50 || report.AppliedVersions[19] != 51 || report.AppliedVersions[20] != 52 {
			t.Fatalf("v32 upgrade failed: %+v err=%v", report, err)
		}
		if err := VerifyCurrent(ctx, db, cfg.DatabaseDriver, report.InstallationID); err != nil {
			t.Fatal(err)
		}
		return
	}
	path := "sql/sqlite/000032_npm_dist_tags.sql"
	query := `SELECT count(*) FROM sqlite_schema WHERE name = 'registry_npm_dist_tags'`
	if cfg.DatabaseDriver == config.Postgres {
		path = "sql/postgres/000032_npm_dist_tags.sql"
		query = `SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'registry_npm_dist_tags'`
	}
	contents, err := fs.ReadFile(embeddedMigrations, path)
	if err != nil {
		t.Fatal(err)
	}
	broken := strings.Replace(string(contents), "-- +goose Down", "INSERT INTO nonexistent_npm_failure_fixture VALUES (1);\n-- +goose Down", 1)
	if broken == string(contents) {
		t.Fatal("failed to inject npm dist-tag migration failure")
	}
	if _, err := migrateWithFS(ctx, db, cfg, migrationFS(t, path, broken)); err == nil {
		t.Fatal("injected npm dist-tag migration failure succeeded")
	}
	var count int
	if err := db.QueryRowContext(ctx, query).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed dist-tag migration left table: count=%d err=%v", count, err)
	}
	upgraded, err := Migrate(ctx, db, cfg)
	if err != nil {
		t.Fatalf("repaired pending migration was not accepted: %v", err)
	}
	if upgraded.CurrentVersion != 52 {
		t.Fatalf("repaired pending migration left schema at %d", upgraded.CurrentVersion)
	}
	if err := VerifyCurrent(ctx, db, cfg.DatabaseDriver, upgraded.InstallationID); err != nil {
		t.Fatalf("verify schema after a repaired pending migration: %v", err)
	}
}
