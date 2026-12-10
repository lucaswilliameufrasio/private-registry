// Package objectmaint holds offline maintenance of stored package objects:
// copying them between drivers and deleting objects nothing references. Both
// require that no registry process is serving, because the object store does
// not take part in database transactions.
package objectmaint

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"private-registry/internal/config"
	"private-registry/internal/storage"
)

// KnownSchemaVersion is the newest schema whose object references this
// package knows. A newer schema may reference objects from tables listed
// nowhere here, so collection refuses to run against it.
const KnownSchemaVersion = 52 // v49–v52 add Hex, SCIM, object runs and OCI referrers; only Hex stores objects.

// referenceQueries list every column that can name a stored object. Rows are
// counted whatever their state: an object referenced by an expired upload or a
// rejected review is kept, which wastes space but never loses data. Backups use
// this complete set.
// A storing reservation has no verified object. An interrupted PUT may leave
// an orphan, which is eligible for offline collection after the usual grace.
const hexReferenceQuery = `SELECT workspace_id, tarball_sha256 FROM registry_hex_releases WHERE status <> 'storing'`

var referenceQueries = []string{
	hexReferenceQuery,
	`SELECT workspace_id, sha256 FROM registry_generic_artifact_files`,
	`SELECT workspace_id, object_sha256 FROM registry_generic_upload_sessions WHERE object_sha256 IS NOT NULL`,
	`SELECT workspace_id, expected_sha256 FROM registry_generic_upload_sessions`,
	`SELECT workspace_id, zip_sha256 FROM registry_go_module_versions`,
	`SELECT workspace_id, zip_sha256 FROM registry_go_upload_sessions`,
	`SELECT workspace_id, archive_sha256 FROM registry_cargo_versions`,
	`SELECT workspace_id, archive_sha256 FROM registry_cargo_reservations`,
	`SELECT workspace_id, metadata_sha256 FROM registry_cargo_reservations`,
	`SELECT workspace_id, tarball_sha256 FROM registry_npm_versions`,
	`SELECT workspace_id, tarball_sha256 FROM registry_npm_reservations`,
	`SELECT workspace_id, metadata_sha256 FROM registry_npm_reservations`,
	`SELECT workspace_id, tarball_sha256 FROM registry_pub_versions`,
	`SELECT workspace_id, tarball_sha256 FROM registry_pub_reservations`,
	`SELECT workspace_id, metadata_sha256 FROM registry_pub_reservations`,
	`SELECT workspace_id, SUBSTR(digest, 8) FROM registry_oci_blobs`,
	// Manifests live in the database; their references are recorded too.
	`SELECT m.workspace_id, SUBSTR(r.referenced_digest, 8) FROM registry_oci_manifest_references r JOIN registry_oci_manifests m ON m.repository_id = r.repository_id AND m.digest = r.manifest_digest`,
}

// activeReferenceQueries keep published content and attempts that can still
// become a publication. Failed attempts are handled separately by age, so their
// storage can be reclaimed after reconciliation.
var activeReferenceQueries = []string{
	`SELECT workspace_id, sha256 FROM registry_generic_artifact_files`,
	`SELECT workspace_id, object_sha256 FROM registry_generic_upload_sessions WHERE object_sha256 IS NOT NULL AND status IN ('uploaded', 'published') AND recovery_invalidated = 0`,
	`SELECT workspace_id, expected_sha256 FROM registry_generic_upload_sessions WHERE status IN ('receiving', 'uploading', 'uploaded', 'published') AND recovery_invalidated = 0`,
	`SELECT workspace_id, zip_sha256 FROM registry_go_module_versions`,
	`SELECT workspace_id, zip_sha256 FROM registry_go_upload_sessions WHERE status IN ('receiving', 'uploading', 'uploaded') AND recovery_invalidated = 0`,
	`SELECT workspace_id, archive_sha256 FROM registry_cargo_versions`,
	`SELECT workspace_id, archive_sha256 FROM registry_cargo_reservations WHERE status IN ('reserved', 'uploading', 'uploaded') AND recovery_invalidated = 0`,
	`SELECT workspace_id, metadata_sha256 FROM registry_cargo_reservations WHERE status IN ('reserved', 'uploading', 'uploaded') AND recovery_invalidated = 0`,
	`SELECT workspace_id, tarball_sha256 FROM registry_npm_versions`,
	`SELECT workspace_id, tarball_sha256 FROM registry_npm_reservations WHERE status IN ('reserved', 'uploading', 'uploaded') AND recovery_invalidated = 0`,
	`SELECT workspace_id, metadata_sha256 FROM registry_npm_reservations WHERE status IN ('reserved', 'uploading', 'uploaded') AND recovery_invalidated = 0`,
	`SELECT workspace_id, tarball_sha256 FROM registry_pub_versions`,
	`SELECT workspace_id, tarball_sha256 FROM registry_pub_reservations WHERE status IN ('reserved', 'uploading', 'uploaded') AND recovery_invalidated = 0`,
	`SELECT workspace_id, metadata_sha256 FROM registry_pub_reservations WHERE status IN ('reserved', 'uploading', 'uploaded') AND recovery_invalidated = 0`,
	`SELECT workspace_id, SUBSTR(digest, 8) FROM registry_oci_blobs`,
	`SELECT m.workspace_id, SUBSTR(r.referenced_digest, 8) FROM registry_oci_manifest_references r JOIN registry_oci_manifests m ON m.repository_id = r.repository_id AND m.digest = r.manifest_digest`,
}

type referenceQuery struct {
	sql  string
	args []any
}

func quotedQueries(queries []string) []referenceQuery {
	converted := make([]referenceQuery, 0, len(queries))
	for _, query := range queries {
		converted = append(converted, referenceQuery{sql: query})
	}
	return converted
}

// failedReferenceQueries count abandoned attempts only while their grace window
// is open. After reconciliation they stop holding storage that no published
// version shares. The cutoff argument is the oldest attempt still counted.
func failedReferenceQueries(cutoff time.Time, driver config.DatabaseDriver) []referenceQuery {
	text := cutoff.UTC().Format(time.RFC3339Nano)
	millis := cutoff.UTC().UnixMilli()
	placeholder := "?"
	if driver == config.Postgres {
		placeholder = "$1"
	}
	queries := []referenceQuery{
		{sql: `SELECT workspace_id, COALESCE(object_sha256, expected_sha256) FROM registry_generic_upload_sessions WHERE (status IN ('expired', 'rejected') OR recovery_invalidated = 1) AND updated_at >= ` + placeholder, args: []any{text}},
		{sql: `SELECT workspace_id, zip_sha256 FROM registry_go_upload_sessions WHERE (status IN ('expired', 'rejected') OR recovery_invalidated = 1) AND expires_at_ms >= ` + placeholder, args: []any{millis}},
		{sql: `SELECT workspace_id, archive_sha256 FROM registry_cargo_reservations WHERE (status IN ('expired', 'cancelled') OR recovery_invalidated = 1) AND expires_at_ms >= ` + placeholder, args: []any{millis}},
		{sql: `SELECT workspace_id, metadata_sha256 FROM registry_cargo_reservations WHERE (status IN ('expired', 'cancelled') OR recovery_invalidated = 1) AND expires_at_ms >= ` + placeholder, args: []any{millis}},
		{sql: `SELECT workspace_id, tarball_sha256 FROM registry_npm_reservations WHERE (status IN ('expired', 'cancelled') OR recovery_invalidated = 1) AND expires_at_ms >= ` + placeholder, args: []any{millis}},
		{sql: `SELECT workspace_id, metadata_sha256 FROM registry_npm_reservations WHERE (status IN ('expired', 'cancelled') OR recovery_invalidated = 1) AND expires_at_ms >= ` + placeholder, args: []any{millis}},
		{sql: `SELECT workspace_id, tarball_sha256 FROM registry_pub_reservations WHERE (status IN ('expired', 'cancelled') OR recovery_invalidated = 1) AND expires_at_ms >= ` + placeholder, args: []any{millis}},
		{sql: `SELECT workspace_id, metadata_sha256 FROM registry_pub_reservations WHERE (status IN ('expired', 'cancelled') OR recovery_invalidated = 1) AND expires_at_ms >= ` + placeholder, args: []any{millis}},
	}
	return queries
}

// requiredQueries list the references that must have a stored object: what
// is published, and attempts whose verified object can still become a
// publication. Terminal attempts are excluded on purpose: once their grace
// window closes, collection reclaims their objects, so a backup that still
// demanded them could never complete. This is what a backup has to contain.
var requiredQueries = []string{
	hexReferenceQuery,
	`SELECT workspace_id, sha256 FROM registry_generic_artifact_files`,
	`SELECT workspace_id, object_sha256 FROM registry_generic_upload_sessions WHERE object_sha256 IS NOT NULL AND status IN ('uploaded', 'published') AND recovery_invalidated = 0`,
	`SELECT workspace_id, zip_sha256 FROM registry_go_module_versions`,
	`SELECT workspace_id, zip_sha256 FROM registry_go_upload_sessions WHERE object_verified = 1 AND status IN ('uploaded', 'published') AND recovery_invalidated = 0`,
	`SELECT workspace_id, archive_sha256 FROM registry_cargo_versions`,
	`SELECT workspace_id, archive_sha256 FROM registry_cargo_reservations WHERE object_verified = 1 AND status = 'uploaded' AND recovery_invalidated = 0`,
	`SELECT workspace_id, tarball_sha256 FROM registry_npm_versions`,
	`SELECT workspace_id, tarball_sha256 FROM registry_npm_reservations WHERE object_verified = 1 AND status = 'uploaded' AND recovery_invalidated = 0`,
	`SELECT workspace_id, tarball_sha256 FROM registry_pub_versions`,
	`SELECT workspace_id, tarball_sha256 FROM registry_pub_reservations WHERE object_verified = 1 AND status = 'uploaded' AND recovery_invalidated = 0`,
	`SELECT workspace_id, SUBSTR(digest, 8) FROM registry_oci_blobs`,
}

// RequiredObjectsTx returns the objects that must exist for the database in
// tx to be served, inside the caller's transaction.
func RequiredObjectsTx(ctx context.Context, tx *sql.Tx) (map[storage.ObjectKey]struct{}, error) {
	return collectReferences(ctx, tx, quotedQueries(requiredQueries))
}

// RequiredObjects reads the objects the database must have to be served, in
// one read transaction.
func RequiredObjects(ctx context.Context, db *sql.DB, driver config.DatabaseDriver) (map[storage.ObjectKey]struct{}, error) {
	return readObjects(ctx, db, driver, requiredQueries)
}

// ReferencedObjects reads every object reference in one read transaction.
func ReferencedObjects(ctx context.Context, db *sql.DB, driver config.DatabaseDriver) (map[storage.ObjectKey]struct{}, error) {
	return readObjects(ctx, db, driver, referenceQueries)
}

func readObjects(ctx context.Context, db *sql.DB, driver config.DatabaseDriver, queries []string) (map[storage.ObjectKey]struct{}, error) {
	if db == nil || ctx == nil {
		return nil, errors.New("object reference parameters are invalid")
	}
	options := &sql.TxOptions{ReadOnly: true}
	if driver == config.Postgres {
		options.Isolation = sql.LevelRepeatableRead
	}
	tx, err := db.BeginTx(ctx, options)
	if err != nil {
		return nil, errors.New("object references could not be read")
	}
	defer func() { _ = tx.Rollback() }()
	return collectReferences(ctx, tx, quotedQueries(queries))
}

// ReferencedObjectsTx reads every object reference inside the caller's
// transaction, for callers that need the references consistent with another
// read of the same snapshot.
func ReferencedObjectsTx(ctx context.Context, tx *sql.Tx) (map[storage.ObjectKey]struct{}, error) {
	if tx == nil || ctx == nil {
		return nil, errors.New("object reference parameters are invalid")
	}
	return collectReferences(ctx, tx, quotedQueries(referenceQueries))
}

func collectReferences(ctx context.Context, tx *sql.Tx, queries []referenceQuery) (map[storage.ObjectKey]struct{}, error) {
	if err := requireKnownSchema(ctx, tx); err != nil {
		return nil, err
	}
	referenced := make(map[storage.ObjectKey]struct{})
	for _, query := range queries {
		rows, err := tx.QueryContext(ctx, query.sql, query.args...)
		if err != nil {
			return nil, errors.New("object references could not be read")
		}
		for rows.Next() {
			var workspace, digest string
			if err := rows.Scan(&workspace, &digest); err != nil {
				_ = rows.Close()
				return nil, errors.New("object reference could not be read")
			}
			key, err := storage.NewObjectKey(workspace, digest)
			if err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("object reference %s/%s is malformed; refusing to continue", workspace, digest)
			}
			referenced[key] = struct{}{}
		}
		if err := rows.Close(); err != nil {
			return nil, errors.New("object references could not be read")
		}
		if err := rows.Err(); err != nil {
			return nil, errors.New("object references could not be read")
		}
	}
	return referenced, nil
}

// collectibleObjects keeps published content, live attempts and failed attempts
// still inside their grace window. It is the GC view, not the backup view: a
// failed attempt older than cutoff stops holding an object that no published
// version shares.
func collectibleObjects(ctx context.Context, db *sql.DB, driver config.DatabaseDriver, cutoff time.Time) (map[storage.ObjectKey]struct{}, error) {
	if db == nil || ctx == nil {
		return nil, errors.New("object reference parameters are invalid")
	}
	options := &sql.TxOptions{ReadOnly: true}
	if driver == config.Postgres {
		options.Isolation = sql.LevelRepeatableRead
	}
	tx, err := db.BeginTx(ctx, options)
	if err != nil {
		return nil, errors.New("object references could not be read")
	}
	defer func() { _ = tx.Rollback() }()
	referenced, err := collectReferences(ctx, tx, quotedQueries(activeReferenceQueries))
	if err != nil {
		return nil, err
	}
	failed, err := collectReferences(ctx, tx, failedReferenceQueries(cutoff, driver))
	if err != nil {
		return nil, err
	}
	for key := range failed {
		referenced[key] = struct{}{}
	}
	return referenced, nil
}

type CollectionReport struct {
	Scanned       int
	Referenced    int
	TooRecent     int
	Unreferenced  int
	Deleted       int
	DeletedBytes  int64
	UnrefBytes    int64
	FirstFailures []string
}

// Collect deletes stored objects that no table references and that are older
// than grace. With apply false it only reports. The grace period covers clock
// skew and objects written just before serve stopped.
func Collect(ctx context.Context, db *sql.DB, driver config.DatabaseDriver, store storage.Driver, now time.Time, grace time.Duration, apply bool) (CollectionReport, error) {
	return collectWithHook(ctx, db, driver, store, now, grace, apply, nil)
}

// collectWithHook is Collect with a callback that runs once, immediately before
// the first deletion. SQLite with S3 uses it to persist the local reservation
// under the same locks that protect the walk.
func collectWithHook(ctx context.Context, db *sql.DB, driver config.DatabaseDriver, store storage.Driver, now time.Time, grace time.Duration, apply bool, beforeDelete func() error) (CollectionReport, error) {
	if grace < time.Hour {
		return CollectionReport{}, errors.New("object collection grace must be at least one hour")
	}
	walker, ok := store.(storage.Walker)
	if !ok {
		return CollectionReport{}, errors.New("object storage cannot be listed")
	}
	cutoff := now.Add(-grace)
	referenced, err := collectibleObjects(ctx, db, driver, cutoff)
	if err != nil {
		return CollectionReport{}, err
	}
	var report CollectionReport
	err = walker.Walk(ctx, func(object storage.ListedObject) error {
		report.Scanned++
		if _, keep := referenced[object.Key]; keep {
			report.Referenced++
			return nil
		}
		if object.Modified.IsZero() || object.Modified.After(cutoff) {
			report.TooRecent++
			return nil
		}
		report.Unreferenced++
		report.UnrefBytes += object.Size
		if !apply {
			return nil
		}
		if beforeDelete != nil {
			if err := beforeDelete(); err != nil {
				return err
			}
			beforeDelete = nil
		}
		if err := store.Delete(ctx, object.Key); err != nil {
			if len(report.FirstFailures) < 10 {
				report.FirstFailures = append(report.FirstFailures, object.Key.WorkspaceID+"/"+object.Key.SHA256)
			}
			return nil
		}
		report.Deleted++
		report.DeletedBytes += object.Size
		return nil
	})
	if err != nil {
		return report, err
	}
	if len(report.FirstFailures) > 0 {
		return report, fmt.Errorf("%d objects could not be deleted", report.Unreferenced-report.Deleted)
	}
	return report, nil
}

type CopyReport struct {
	Copied int
	Bytes  int64
}

// Copy writes every object of source into destination, verifying the digest
// on both sides. It never deletes from source and can be repeated: objects
// already present are verified and skipped by the destination driver.
func Copy(ctx context.Context, source, destination storage.Driver, maxObjectBytes int64, progress func(CopyReport)) (CopyReport, error) {
	walker, ok := source.(storage.Walker)
	if !ok {
		return CopyReport{}, errors.New("source object storage cannot be listed")
	}
	var report CopyReport
	err := walker.Walk(ctx, func(object storage.ListedObject) error {
		reader, info, err := source.Open(ctx, object.Key)
		if err != nil {
			return fmt.Errorf("source object %s/%s could not be read or failed verification: %w", object.Key.WorkspaceID, object.Key.SHA256, err)
		}
		written, putErr := destination.Put(ctx, object.Key.WorkspaceID, io.LimitReader(reader, info.Size+1), maxObjectBytes)
		closeErr := reader.Close()
		if putErr != nil || closeErr != nil {
			return fmt.Errorf("object %s/%s could not be copied: %w", object.Key.WorkspaceID, object.Key.SHA256, errors.Join(putErr, closeErr))
		}
		if written.Key != object.Key || written.Size != info.Size {
			return fmt.Errorf("object %s/%s changed while being copied", object.Key.WorkspaceID, object.Key.SHA256)
		}
		report.Copied++
		report.Bytes += info.Size
		if progress != nil && report.Copied%100 == 0 {
			progress(report)
		}
		return nil
	})
	return report, err
}

// RequirePresent fails unless every required object is present in store and
// its content hashes to its key. It is meant for an offline migration that
// must not report success while the database names an object the destination
// does not hold, or holds corrupted.
func RequirePresent(ctx context.Context, store storage.Driver, required map[storage.ObjectKey]struct{}) error {
	if ctx == nil || store == nil {
		return errors.New("object presence parameters are invalid")
	}
	walker, ok := store.(storage.Walker)
	if !ok {
		return errors.New("object storage cannot be listed")
	}
	listed := make(map[storage.ObjectKey]int64, len(required))
	err := walker.Walk(ctx, func(object storage.ListedObject) error {
		if _, needed := required[object.Key]; needed {
			listed[object.Key] = object.Size
		}
		return nil
	})
	if err != nil {
		return err
	}
	var missing int
	var first storage.ObjectKey
	for key := range required {
		if _, ok := listed[key]; ok {
			continue
		}
		if missing == 0 {
			first = key
		}
		missing++
	}
	if missing > 0 {
		return fmt.Errorf("destination is missing %d object(s) the database requires, starting with %s/%s", missing, first.WorkspaceID, first.SHA256)
	}
	// A listed key proves only that an entry exists. Read every required
	// object and compare its bytes with the key; a truncated or replaced
	// object would otherwise be served as if it were the published content.
	hasher := sha256.New()
	for key := range required {
		size := listed[key]
		reader, info, err := store.Open(ctx, key)
		if err != nil {
			return fmt.Errorf("destination object %s/%s could not be read or failed verification: %w", key.WorkspaceID, key.SHA256, err)
		}
		written, readErr := io.Copy(hasher, io.LimitReader(reader, size+1))
		closeErr := reader.Close()
		digest := hex.EncodeToString(hasher.Sum(nil))
		hasher.Reset()
		if readErr != nil || closeErr != nil {
			return fmt.Errorf("destination object %s/%s could not be verified: %w", key.WorkspaceID, key.SHA256, errors.Join(readErr, closeErr))
		}
		if written != size || info.Size != size || digest != key.SHA256 {
			return fmt.Errorf("destination object %s/%s does not match its key; the destination holds corrupted content", key.WorkspaceID, key.SHA256)
		}
	}
	return nil
}

func requireKnownSchema(ctx context.Context, tx *sql.Tx) error {
	var count, minimum, maximum int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MIN(version_id), 0), COALESCE(MAX(version_id), 0) FROM registry_migration_checksums`).Scan(&count, &minimum, &maximum); err != nil || count != KnownSchemaVersion || minimum != 1 || maximum != KnownSchemaVersion {
		return fmt.Errorf("database schema is not version %d; object maintenance does not know its references", KnownSchemaVersion)
	}
	return nil
}
