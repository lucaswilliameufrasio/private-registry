package fullbackup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"filippo.io/age"
	"private-registry/internal/config"
	"private-registry/internal/objectmaint"
	"private-registry/internal/storage"
)

// VerifyReport is the outcome of a full verification.
type VerifyReport struct {
	ID            string
	Objects       int
	DatabaseBytes int64
	// ReferencesChecked reports whether the object references inside the dump
	// were compared with the manifest. It is false for PostgreSQL, whose dump
	// is checked structurally without a restore.
	ReferencesChecked bool
}

// Verify downloads and decrypts one backup with the operator's identity,
// checks the database digest and integrity, checks that the database names
// only objects the manifest lists, and decrypts and checks every object. It
// never touches the installation. For PostgreSQL the dump is only listed
// structurally, so its own object references are not compared; the report says
// so through ReferencesChecked.
func Verify(ctx context.Context, bucket Bucket, identity age.Identity, id, staging, pgRestore string) (VerifyReport, error) {
	manifest, plaintextPath, cleanup, err := fetchDatabase(ctx, bucket, identity, id, staging)
	if err != nil {
		return VerifyReport{}, err
	}
	defer cleanup()
	referencesChecked := false
	listed := make(map[storage.ObjectKey]int64, len(manifest.Objects))
	for _, object := range manifest.Objects {
		key, _ := storage.NewObjectKey(object.WorkspaceID, object.SHA256)
		listed[key] = object.Size
	}
	switch config.DatabaseDriver(manifest.Driver) {
	case config.SQLite:
		referencesChecked = true
		db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(plaintextPath)+"?mode=ro&immutable=1")
		if err != nil {
			return VerifyReport{}, errors.New("backed-up database could not be opened")
		}
		defer db.Close()
		for _, check := range []string{"PRAGMA integrity_check", "PRAGMA foreign_key_check"} {
			rows, err := db.QueryContext(ctx, check)
			if err != nil {
				return VerifyReport{}, fmt.Errorf("%s could not run on the backup", check)
			}
			problems := 0
			for rows.Next() {
				var first any
				columns, _ := rows.Columns()
				values := make([]any, len(columns))
				for index := range values {
					values[index] = &first
				}
				_ = rows.Scan(values...)
				if check == "PRAGMA integrity_check" {
					if text, ok := first.(string); ok && text == "ok" {
						continue
					}
				}
				problems++
			}
			_ = rows.Close()
			if problems > 0 {
				return VerifyReport{}, fmt.Errorf("backed-up database failed %s", check)
			}
		}
		installation, referenced, err := readInstallation(ctx, db, config.SQLite)
		if err != nil {
			return VerifyReport{}, err
		}
		if installation != manifest.InstallationID {
			return VerifyReport{}, errors.New("backed-up database belongs to another installation than its manifest says")
		}
		for key := range referenced {
			if _, ok := listed[key]; !ok {
				return VerifyReport{}, fmt.Errorf("backed-up database references object %s/%s that the backup does not contain", key.WorkspaceID, key.SHA256)
			}
		}
	case config.Postgres:
		if pgRestore == "" {
			pgRestore = "pg_restore"
		}
		// Reading the archive's table of contents checks its structure
		// without a server; restoring it is the restore drill's job.
		if err := postgresTool(ctx, pgRestore, "", io.Discard, nil, "--list", plaintextPath); err != nil {
			return VerifyReport{}, err
		}
	default:
		return VerifyReport{}, errors.New("backup manifest names an unknown database driver")
	}
	for key, size := range listed {
		if err := verifyObject(ctx, bucket, identity, manifest.RecipientFingerprint, key, size, io.Discard); err != nil {
			return VerifyReport{}, err
		}
	}
	return VerifyReport{ID: manifest.ID, Objects: len(listed), DatabaseBytes: manifest.DatabaseBytes, ReferencesChecked: referencesChecked}, nil
}

// fetchDatabase downloads, decrypts and checks the database dump of id (the
// newest complete backup when id is empty) into a private staging file.
func fetchDatabase(ctx context.Context, bucket Bucket, identity age.Identity, id, staging string) (Manifest, string, func(), error) {
	if identity == nil || staging == "" {
		return Manifest{}, "", nil, errors.New("backup identity and staging directory are required")
	}
	if err := os.MkdirAll(staging, 0o700); err != nil {
		return Manifest{}, "", nil, errors.New("staging directory could not be created")
	}
	if info, err := os.Lstat(staging); err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return Manifest{}, "", nil, errors.New("staging directory must be private")
	}
	if id == "" {
		ids, err := ListBackups(ctx, bucket)
		if err != nil {
			return Manifest{}, "", nil, err
		}
		if len(ids) == 0 {
			return Manifest{}, "", nil, errors.New("the backup bucket holds no complete backup")
		}
		id = ids[0]
	}
	manifest, err := readManifest(ctx, bucket, id)
	if err != nil {
		return Manifest{}, "", nil, err
	}
	encrypted, err := os.CreateTemp(staging, "database-*.age")
	if err != nil {
		return Manifest{}, "", nil, errors.New("staging file could not be created")
	}
	defer os.Remove(encrypted.Name())
	if err := bucket.get(ctx, bucket.key("backups", id, "database.age"), maxDumpBytes+(maxDumpBytes>>4), encrypted); err != nil {
		_ = encrypted.Close()
		return Manifest{}, "", nil, fmt.Errorf("encrypted database could not be downloaded: %w", err)
	}
	if _, err := encrypted.Seek(0, io.SeekStart); err != nil {
		_ = encrypted.Close()
		return Manifest{}, "", nil, errors.New("staging file could not be rewound")
	}
	plaintext, err := os.CreateTemp(staging, "database-*.dump")
	if err != nil {
		_ = encrypted.Close()
		return Manifest{}, "", nil, errors.New("staging file could not be created")
	}
	cleanup := func() { removeDatabaseFiles(plaintext.Name()) }
	// age authenticates every chunk; the digest then ties the bytes to the
	// manifest. Nothing reads the dump before both checks pass.
	reader, err := age.Decrypt(encrypted, identity)
	if err != nil {
		_ = encrypted.Close()
		_ = plaintext.Close()
		cleanup()
		return Manifest{}, "", nil, errors.New("database dump could not be decrypted with this identity")
	}
	hash := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(plaintext, hash), io.LimitReader(reader, maxDumpBytes+1))
	closeErr := errors.Join(encrypted.Close(), plaintext.Close())
	if copyErr != nil || closeErr != nil {
		cleanup()
		return Manifest{}, "", nil, errors.New("database dump failed decryption or could not be staged")
	}
	if size != manifest.DatabaseBytes || hex.EncodeToString(hash.Sum(nil)) != manifest.DatabaseSHA256 {
		cleanup()
		return Manifest{}, "", nil, errors.New("database dump does not match its manifest")
	}
	return manifest, plaintext.Name(), cleanup, nil
}

func verifyObject(ctx context.Context, bucket Bucket, identity age.Identity, fingerprint string, key storage.ObjectKey, size int64, destination io.Writer) error {
	var encrypted bytes.Buffer
	if err := bucket.get(ctx, bucket.objectKey(fingerprint, key), size+size/8+4096, &encrypted); err != nil {
		return fmt.Errorf("backup object %s/%s could not be downloaded: %w", key.WorkspaceID, key.SHA256, err)
	}
	reader, err := age.Decrypt(&encrypted, identity)
	if err != nil {
		return fmt.Errorf("backup object %s/%s could not be decrypted", key.WorkspaceID, key.SHA256)
	}
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(destination, hash), io.LimitReader(reader, size+1))
	if err != nil || written != size || hex.EncodeToString(hash.Sum(nil)) != key.SHA256 {
		return fmt.Errorf("backup object %s/%s failed verification", key.WorkspaceID, key.SHA256)
	}
	return nil
}

// RestoreOptions configures a restore onto an empty installation.
type RestoreOptions struct {
	Bucket    Bucket
	Identity  age.Identity
	ID        string
	Staging   string
	Driver    config.DatabaseDriver
	SQLite    string // destination path; must not exist
	DB        *sql.DB
	DSN       string
	PgRestore string
	Store     storage.Driver
}

type RestoreReport struct {
	ID              string
	ObjectsRestored int
}

// Restore copies every object of the backup into the configured store, then
// restores the database. Objects come first so the database never names an
// object that is missing. The target database must be empty and the target
// SQLite path absent: nothing is overwritten.
func Restore(ctx context.Context, options RestoreOptions) (RestoreReport, error) {
	if options.Store == nil {
		return RestoreReport{}, errors.New("restore needs the configured object store")
	}
	manifest, plaintextPath, cleanup, err := fetchDatabase(ctx, options.Bucket, options.Identity, options.ID, options.Staging)
	if err != nil {
		return RestoreReport{}, err
	}
	defer cleanup()
	if config.DatabaseDriver(manifest.Driver) != options.Driver {
		return RestoreReport{}, fmt.Errorf("backup holds a %s database; the installation is configured for %s", manifest.Driver, options.Driver)
	}
	var baseline postgresBaseline
	switch options.Driver {
	case config.SQLite:
		if _, err := os.Lstat(options.SQLite); err == nil {
			return RestoreReport{}, errors.New("a database already exists at the configured path; restore-backup never overwrites one")
		}
	case config.Postgres:
		if options.DB == nil {
			return RestoreReport{}, errors.New("restore needs a connection to the empty target database")
		}
		if err := requireEmptyPostgresTarget(ctx, options.DB); err != nil {
			return RestoreReport{}, err
		}
		// The target may have empty schemas and extensions of its own. Record
		// them now; cleanup after a rejected restore must not drop what the
		// operator had before pg_restore ran.
		var err error
		baseline, err = capturePostgresBaseline(ctx, options.DB)
		if err != nil {
			return RestoreReport{}, err
		}
	}
	report := RestoreReport{ID: manifest.ID}
	listed := make(map[storage.ObjectKey]struct{}, len(manifest.Objects))
	for _, object := range manifest.Objects {
		key, _ := storage.NewObjectKey(object.WorkspaceID, object.SHA256)
		listed[key] = struct{}{}
	}
	// The manifest is not signed, so its object list alone cannot prove that
	// the database it describes has every object it needs. Read the references
	// from the authenticated dump before installing it, whenever its schema is
	// the one this build knows. Other schemas are left to the schema check that
	// serve performs.
	if options.Driver == config.SQLite {
		db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(plaintextPath)+"?mode=ro&immutable=1")
		if err != nil {
			return report, errors.New("backed-up database could not be opened")
		}
		known, knownErr := knownSchema(ctx, db)
		var installation string
		var referenced map[storage.ObjectKey]struct{}
		var readErr, closeErr error
		if knownErr == nil && known {
			installation, referenced, readErr = readInstallation(ctx, db, config.SQLite)
		}
		closeErr = db.Close()
		if knownErr != nil {
			return report, knownErr
		}
		if readErr != nil {
			return report, readErr
		}
		if closeErr != nil {
			return report, errors.New("backed-up database could not be closed")
		}
		if known {
			if installation != manifest.InstallationID {
				return report, errors.New("backed-up database belongs to another installation than its manifest says")
			}
			for key := range referenced {
				if _, ok := listed[key]; !ok {
					return report, fmt.Errorf("backed-up database references object %s/%s that the backup does not contain", key.WorkspaceID, key.SHA256)
				}
			}
		}
	}
	for _, object := range manifest.Objects {
		key, _ := storage.NewObjectKey(object.WorkspaceID, object.SHA256)
		var plaintext bytes.Buffer
		if err := verifyObject(ctx, options.Bucket, options.Identity, manifest.RecipientFingerprint, key, object.Size, &plaintext); err != nil {
			return report, err
		}
		written, err := options.Store.Put(ctx, key.WorkspaceID, &plaintext, object.Size)
		if err != nil || written.Key != key {
			return report, fmt.Errorf("object %s/%s could not be restored: %w", key.WorkspaceID, key.SHA256, err)
		}
		report.ObjectsRestored++
	}
	switch options.Driver {
	case config.SQLite:
		directory := filepath.Dir(options.SQLite)
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return report, errors.New("database directory could not be created")
		}
		// The verified file is linked into place, so a crash cannot leave a
		// partial database at the configured path.
		stage := filepath.Join(directory, ".restore-"+manifest.ID+".sqlite")
		if err := copyFile(plaintextPath, stage); err != nil {
			return report, err
		}
		defer os.Remove(stage)
		if err := os.Link(stage, options.SQLite); err != nil {
			return report, errors.New("restored database could not be put in place; nothing was overwritten")
		}
		// The file data is already durable. The directory entry is not, until
		// the directory itself is synced. A crash before that can lose
		// registry.sqlite even though Restore returned.
		if err := syncRestoredDirectory(directory); err != nil {
			return report, err
		}
	case config.Postgres:
		if options.PgRestore == "" {
			options.PgRestore = "pg_restore"
		}
		if err := postgresMajor(ctx, options.DB, options.PgRestore); err != nil {
			return report, err
		}
		dump, err := os.Open(plaintextPath)
		if err != nil {
			return report, errors.New("database dump could not be read")
		}
		defer dump.Close()
		name, err := postgresDatabaseName(options.DSN)
		if err != nil {
			return report, err
		}
		if err := postgresTool(ctx, options.PgRestore, options.DSN, io.Discard, dump, "--no-owner", "--no-acl", "--single-transaction", "--exit-on-error", "--dbname="+name); err != nil {
			return report, err
		}
		// PostgreSQL cannot be inspected without restoring its dump, so the
		// reference check runs after pg_restore committed. A validation
		// failure empties the target again so the destination stays reusable
		// instead of blocking every retry as "not empty"; an interrupted
		// restore is left for inspection instead.
		if err := validateRestoredReferences(ctx, options.DB, manifest, listed); err != nil {
			if cleanupErr := cleanRejectedRestore(ctx, options.DB, baseline); cleanupErr != nil {
				return report, fmt.Errorf("%w; %v", err, cleanupErr)
			}
			return report, fmt.Errorf("%w; the target database was emptied so the restore can be retried", err)
		}
	}
	return report, nil
}

// cleanRejectedRestore empties a target whose restore was rejected after
// pg_restore committed, so a validation failure does not block every retry as
// "not empty". The destructive reset runs only when the caller's context is
// still live: a cancelled restore may have left the target incomplete, and
// dropping what is there would destroy the only evidence of it. Once the reset
// is decided, it is detached from cancellation and bounded so it can finish.
func cleanRejectedRestore(ctx context.Context, db *sql.DB, baseline postgresBaseline) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("the target database was left untouched because the restore was interrupted and may be incomplete; it requires manual inspection before retrying: %w", err)
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
	defer cancel()
	if err := resetPostgresTarget(cleanupCtx, db, baseline); err != nil {
		return fmt.Errorf("the target database also could not be emptied for a retry: %w", err)
	}
	return nil
}

// validateRestoredReferences checks the installation identity and the object
// references of a restored PostgreSQL database. A schema this build does not
// know is left to the schema check that serve performs.
func validateRestoredReferences(
	ctx context.Context,
	db *sql.DB,
	manifest Manifest,
	listed map[storage.ObjectKey]struct{},
) error {
	known, err := knownSchema(ctx, db)
	if err != nil {
		return err
	}
	if !known {
		return nil
	}
	installation, referenced, err := readInstallation(ctx, db, config.Postgres)
	if err != nil {
		return err
	}
	if installation != manifest.InstallationID {
		return errors.New("backed-up database belongs to another installation than its manifest says")
	}
	for key := range referenced {
		if _, ok := listed[key]; !ok {
			return fmt.Errorf("backed-up database references object %s/%s that the backup does not contain", key.WorkspaceID, key.SHA256)
		}
	}
	return nil
}

// postgresGrant is one privilege entry of a schema ACL, captured before
// pg_restore so cleanup can put it back after recreating the schema.
type postgresGrant struct {
	grantee   string
	privilege string
	grantable bool
}

// postgresBaseline records the user schemas and extensions the target database
// already had before pg_restore. Cleanup must leave them in place: they belong
// to the operator, not to the dump. public is recreated by cleanup, so its
// owner and ACL are recorded too: nspacl is captured as NULL (publicACLSet
// false) when the target left the default in place, and as an explicit grant
// list otherwise.
type postgresBaseline struct {
	schemas      map[string]struct{}
	extensions   map[string]struct{}
	publicOwner  string
	publicACL    []postgresGrant
	publicACLSet bool
}

// requireEmptyPostgresTarget fails when any user schema holds any object: a
// relation of any kind, a routine, or a user-defined type. A restore may only
// land on a target that holds no user data, and the destructive cleanup after
// a rejected restore recreates public, so a pre-existing object there would be
// lost. Empty user schemas are allowed; cleanup preserves them.
func requireEmptyPostgresTarget(ctx context.Context, db *sql.DB) error {
	var relations, routines, types int
	err := db.QueryRowContext(ctx, `
SELECT
  (SELECT COUNT(*)
   FROM pg_class c
   JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'),
  (SELECT COUNT(*)
   FROM pg_proc p
   JOIN pg_namespace n ON n.oid = p.pronamespace
   WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'),
  (SELECT COUNT(*)
   FROM pg_type t
   JOIN pg_namespace n ON n.oid = t.typnamespace
   WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
     AND t.typtype IN ('b', 'c', 'd', 'e', 'r', 'm'))`).Scan(&relations, &routines, &types)
	if err != nil {
		return errors.New("target database could not be inspected")
	}
	if relations != 0 || routines != 0 || types != 0 {
		return errors.New("target PostgreSQL database is not empty; restore-backup never overwrites data")
	}
	return nil
}

// capturePostgresBaseline reads the user schemas and extensions that exist
// before a restore, so cleanup can tell them apart from what the dump added.
// public is always reset, so its owner and ACL are captured as well.
func capturePostgresBaseline(ctx context.Context, db *sql.DB) (postgresBaseline, error) {
	baseline := postgresBaseline{
		schemas:    make(map[string]struct{}),
		extensions: make(map[string]struct{}),
	}
	if err := readPostgresNames(ctx, db, `SELECT nspname FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'`, baseline.schemas); err != nil {
		return postgresBaseline{}, errors.New("target database schemas could not be inspected")
	}
	if err := readPostgresNames(ctx, db, `SELECT extname FROM pg_extension`, baseline.extensions); err != nil {
		return postgresBaseline{}, errors.New("target database extensions could not be inspected")
	}
	err := db.QueryRowContext(ctx, `SELECT pg_get_userbyid(nspowner), nspacl IS NOT NULL FROM pg_namespace WHERE nspname = 'public'`).Scan(&baseline.publicOwner, &baseline.publicACLSet)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return postgresBaseline{}, errors.New("target database public schema could not be inspected")
	}
	if baseline.publicACLSet {
		granted, err := readPostgresGrants(ctx, db)
		if err != nil {
			return postgresBaseline{}, errors.New("target database public schema privileges could not be inspected")
		}
		baseline.publicACL = granted
	}
	return baseline, nil
}

// readPostgresGrants expands the explicit ACL of public into the grants
// cleanup has to replay. An entry for grantee 0 is the PUBLIC pseudo-role.
func readPostgresGrants(ctx context.Context, db *sql.DB) ([]postgresGrant, error) {
	rows, err := db.QueryContext(ctx, `
SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
       a.privilege_type,
       a.is_grantable
FROM pg_namespace n
CROSS JOIN LATERAL aclexplode(n.nspacl) a
WHERE n.nspname = 'public' AND a.privilege_type IN ('USAGE', 'CREATE')
ORDER BY 1, 2`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var grants []postgresGrant
	for rows.Next() {
		var grant postgresGrant
		if err := rows.Scan(&grant.grantee, &grant.privilege, &grant.grantable); err != nil {
			return nil, err
		}
		grants = append(grants, grant)
	}
	return grants, rows.Err()
}

func readPostgresNames(ctx context.Context, db *sql.DB, query string, names map[string]struct{}) error {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		names[name] = struct{}{}
	}
	return rows.Err()
}

// resetPostgresTarget returns the target database to the empty state that a
// restore requires, so a rejected restore does not block the next attempt.
// It drops only the extensions and schemas the dump added, keeping the system
// schemas and everything the target had in baseline. public is the one
// baseline schema a dump repopulates, and requireEmptyPostgresTarget has
// guaranteed it held no objects at all, so recreating it only removes what
// pg_restore created. The schema still belongs to the operator: its owner and
// its explicit ACL are restored, and a NULL ACL is left as the default.
func resetPostgresTarget(ctx context.Context, db *sql.DB, baseline postgresBaseline) error {
	extensions := make(map[string]struct{})
	if err := readPostgresNames(ctx, db, `SELECT extname FROM pg_extension WHERE extname <> 'plpgsql'`, extensions); err != nil {
		return err
	}
	for name := range extensions {
		if _, keep := baseline.extensions[name]; keep {
			continue
		}
		if _, err := db.ExecContext(ctx, `DROP EXTENSION IF EXISTS `+quoteIdentifier(name)+` CASCADE`); err != nil {
			return err
		}
	}

	var schemas []string
	rows, err := db.QueryContext(ctx, `SELECT nspname FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		schemas = append(schemas, name)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, name := range schemas {
		if _, keep := baseline.schemas[name]; keep && name != "public" {
			continue
		}
		if _, err := db.ExecContext(ctx, `DROP SCHEMA IF EXISTS `+quoteIdentifier(name)+` CASCADE`); err != nil {
			return err
		}
	}
	create := `CREATE SCHEMA IF NOT EXISTS public`
	if baseline.publicOwner != "" {
		create += ` AUTHORIZATION ` + quoteIdentifier(baseline.publicOwner)
	}
	if _, err := db.ExecContext(ctx, create); err != nil {
		return err
	}
	if !baseline.publicACLSet {
		return nil
	}
	for _, grant := range baseline.publicACL {
		statement := `GRANT ` + grant.privilege + ` ON SCHEMA public TO ` + quotePrincipal(grant.grantee)
		if grant.grantable {
			statement += ` WITH GRANT OPTION`
		}
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

// quotePrincipal quotes a role name, except for the PUBLIC pseudo-role that a
// captured ACL reports for grantee 0.
func quotePrincipal(name string) string {
	if name == "PUBLIC" {
		return "PUBLIC"
	}
	return quoteIdentifier(name)
}

func quoteIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// knownSchema reports whether db holds the schema version whose object
// references objectmaint can enumerate. The manifest's own schema field is
// not trusted for this decision.
func knownSchema(ctx context.Context, db *sql.DB) (bool, error) {
	var version int64
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version_id), 0) FROM registry_migration_checksums`).Scan(&version); err != nil {
		return false, errors.New("backed-up database schema could not be read")
	}
	return version == objectmaint.KnownSchemaVersion, nil
}

func copyFile(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return errors.New("database dump could not be read")
	}
	defer input.Close()
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errors.New("restored database could not be staged")
	}
	_, copyErr := io.Copy(output, input)
	if err := errors.Join(copyErr, output.Sync(), output.Close()); err != nil {
		_ = os.Remove(destination)
		return errors.New("restored database could not be staged")
	}
	return nil
}

func syncRestoredDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	directory, err := os.Open(path)
	if err != nil {
		return errors.New("restored database directory could not be opened")
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return errors.New("restored database directory could not be synchronized")
	}
	return nil
}
