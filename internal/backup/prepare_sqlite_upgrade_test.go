//go:build linux

package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/migrations"
	"private-registry/internal/spikes/sqlitebackup"
)

// TestPrepareSQLiteRecoveryUpgradesOlderSchema covers a backup taken before
// migration 48: the isolated copy must be upgraded with the embedded chain
// instead of being refused for not matching the binary's current version.
func TestPrepareSQLiteRecoveryUpgradesOlderSchema(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cfg := config.Config{DataDir: dataDir, DatabaseDriver: config.SQLite, DatabaseDSN: filepath.Join(dataDir, "registry.sqlite"), DatabaseMaxOpenConns: 4}
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	report, err := migrations.Migrate(ctx, db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	installationID := report.InstallationID

	// Simulate a v47 backup: the last migration's column and history go away.
	for _, statement := range []string{
		`ALTER TABLE registry_jobs DROP COLUMN dead_letter_code`,
		`DELETE FROM goose_db_version WHERE version_id = 48`,
		`DELETE FROM registry_migration_checksums WHERE version_id = 48`,
		`DELETE FROM registry_migration_attempts WHERE version_id = 48`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	var version int64
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied = TRUE AND version_id > 0`).Scan(&version); err != nil || version != 47 {
		t.Fatalf("prepared v47 fixture version=%d error=%v", version, err)
	}

	snapshotPath := filepath.Join(root, "registry-v47.sqlite")
	if _, err := sqlitebackup.Snapshot(ctx, db, snapshotPath, sqlitebackup.Options{PagesPerStep: 16}); err != nil {
		t.Fatal(err)
	}
	snapshotBytes, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(snapshotBytes)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	backupID := uuid.NewString()
	set := GenericSet{
		Version:        1,
		InstallationID: installationID,
		BackupID:       backupID,
		SnapshotSHA256: hex.EncodeToString(digest[:]),
		Objects:        []ObjectReceipt{},
	}
	envelope, err := SignGenericSet(set, private)
	if err != nil {
		t.Fatal(err)
	}
	trusted := GenericSetRecovery{Signer: public, InstallationID: installationID, BackupID: backupID, SnapshotSHA256: set.SnapshotSHA256}
	parent := filepath.Join(root, "private-parent")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}

	prepared, err := PrepareSQLiteRecovery(ctx, bytes.NewReader(snapshotBytes), 64<<20, 10, 10, envelope, trusted, parent, "upgraded")
	if err != nil {
		t.Fatalf("older backup was refused: %v", err)
	}
	if _, err := os.Stat(filepath.Join(parent, "upgraded", "RECOVERY_INCOMPLETE")); err != nil {
		t.Fatal("recovery incomplete marker missing:", err)
	}
	preparedCfg := config.Config{DataDir: filepath.Join(parent, "upgraded"), DatabaseDriver: config.SQLite, DatabaseDSN: prepared.DatabasePath, DatabaseMaxOpenConns: 2}
	preparedDB, err := database.Open(ctx, preparedCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer preparedDB.Close()
	if err := preparedDB.QueryRowContext(ctx, `SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied = TRUE AND version_id > 0`).Scan(&version); err != nil || version != 48 {
		t.Fatalf("upgraded recovery version=%d error=%v", version, err)
	}
	var column int
	if err := preparedDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('registry_jobs') WHERE name = 'dead_letter_code'`).Scan(&column); err != nil || column != 1 {
		t.Fatalf("upgraded recovery column count=%d error=%v", column, err)
	}
	if _, err := preparedDB.ExecContext(ctx, `SELECT 1`); err != nil {
		t.Fatal(err)
	}
	var checksummed int
	if err := preparedDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM registry_migration_checksums WHERE version_id = 48`).Scan(&checksummed); err != nil || checksummed != 1 {
		t.Fatalf("upgraded recovery checksum count=%d error=%v", checksummed, err)
	}
}
