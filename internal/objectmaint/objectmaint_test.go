package objectmaint_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/bootstrap"
	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/migrations"
	"private-registry/internal/objectmaint"
	"private-registry/internal/oci"
	"private-registry/internal/repositories"
	"private-registry/internal/storage"
	"private-registry/internal/workspaces"
)

// The visitor deliberately ignores cancellation to prove Collect enforces it
// even when a storage driver has already buffered the next listing page.
type cancelingCollectionStore struct {
	storage.Driver
	objects []storage.ListedObject
	cancel  context.CancelFunc
	deletes int
}

func (s *cancelingCollectionStore) Walk(_ context.Context, visit func(storage.ListedObject) error) error {
	for _, object := range s.objects {
		if err := visit(object); err != nil {
			return err
		}
	}
	return nil
}

func (s *cancelingCollectionStore) Delete(ctx context.Context, key storage.ObjectKey) error {
	s.deletes++
	err := s.Driver.Delete(ctx, key)
	s.cancel()
	return err
}

func digestOf(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func TestCollectionReconcilesFailedAttemptsByGrace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{DataDir: dataDir, DatabaseDriver: config.SQLite, DatabaseDSN: filepath.Join(dataDir, "registry.sqlite"), DatabaseMaxOpenConns: 4}
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrations.Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	owner, err := bootstrap.CreateFirstAdmin(ctx, db, config.SQLite, bootstrap.AdminInput{LoginName: "failed.owner", DisplayName: "Failed", Email: "failed@example.invalid", Password: []byte("synthetic-failed-password-never-reuse"), OperatorLabel: "synthetic-test-operator"})
	if err != nil {
		t.Fatal(err)
	}
	workspaceService, err := workspaces.New(db, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := workspaceService.CreateWorkspace(ctx, owner, "failed", "Failed")
	if err != nil {
		t.Fatal(err)
	}
	repos, err := repositories.New(db, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := repos.CreateWithFormat(ctx, owner, workspace.ID, "modules", "Modules", repositories.FormatGo)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store, err := storage.NewFileSystem(filepath.Join(root, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	put := func(content []byte) storage.ObjectKey {
		t.Helper()
		info, err := store.Put(ctx, workspace.ID, bytes.NewReader(content), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "objects", "objects", "workspaces", workspace.ID, info.Key.SHA256[:2], info.Key.SHA256)
		when := time.Now().Add(-72 * time.Hour)
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
		return info.Key
	}
	failedOnly := put([]byte("failed attempt only"))
	shared := put([]byte("shared with a published version"))
	now := time.Now().UTC()
	created := now.Add(-96 * time.Hour)
	modBytes := []byte("module example.com/failed\n")

	insertSession := func(module, version string, key storage.ObjectKey, expires time.Time) {
		t.Helper()
		_, err := db.ExecContext(ctx, `INSERT INTO registry_go_upload_sessions
			(upload_session_id, workspace_id, repository_id, repository_format, module_path, version, mod_bytes, zip_sha256, zip_size, source_time, status, recovery_invalidated, object_verified, created_by, created_at_ms, expires_at_ms)
			VALUES (?, ?, ?, 'go', ?, ?, ?, ?, ?, ?, 'expired', 1, 0, ?, ?, ?)`,
			uuid.NewString(), workspace.ID, repository.ID, module, version, modBytes, key.SHA256, 1024, "2026-01-01T00:00:00Z", owner, created.UnixMilli(), expires.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
	}
	insertSession("example.com/failed", "v1.0.0", failedOnly, now.Add(-time.Hour))
	insertSession("example.com/shared", "v1.0.0", shared, now.Add(-72*time.Hour))
	if _, err := db.ExecContext(ctx, `INSERT INTO registry_go_module_versions
		(module_version_id, workspace_id, repository_id, repository_format, module_path, version, mod_bytes, zip_sha256, zip_size, source_time, created_by, created_at)
		VALUES (?, ?, ?, 'go', 'example.com/shared', 'v1.0.0', ?, ?, 1024, '2026-01-01T00:00:00Z', ?, ?)`,
		uuid.NewString(), workspace.ID, repository.ID, modBytes, shared.SHA256, owner, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}

	report, err := objectmaint.Collect(ctx, db, config.SQLite, store, now, 24*time.Hour, false)
	if err != nil || report.Referenced != 2 || report.Unreferenced != 0 {
		t.Fatalf("pending failed attempts were not counted: %+v %v", report, err)
	}
	// The pending attempt has aged past reconciliation without any row change.
	later := now.Add(72 * time.Hour)
	report, err = objectmaint.Collect(ctx, db, config.SQLite, store, later, 24*time.Hour, false)
	if err != nil || report.Referenced != 1 || report.Unreferenced != 1 {
		t.Fatalf("reconciled failed attempt: %+v %v", report, err)
	}
	report, err = objectmaint.Collect(ctx, db, config.SQLite, store, later, 24*time.Hour, true)
	if err != nil || report.Deleted != 1 {
		t.Fatalf("collect reconciled failed attempt: %+v %v", report, err)
	}
	if reader, _, err := store.Open(ctx, failedOnly); err == nil {
		_ = reader.Close()
		t.Fatal("failed-only object survived collection")
	}
	reader, _, err := store.Open(ctx, shared)
	if err != nil {
		t.Fatalf("shared published object was collected: %v", err)
	}
	_ = reader.Close()
}

// TestCollectionPreservesEveryRequiredObject keeps the backup and collection
// policies aligned: whatever RequiredObjects names before a collection must
// still exist afterwards. A verified attempt that reached a terminal state
// (rejected, or invalidated by recovery) is reclaimed once its grace window
// closes, so it must not be part of the backup's required set either.
func TestCollectionPreservesEveryRequiredObject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{DataDir: dataDir, DatabaseDriver: config.SQLite, DatabaseDSN: filepath.Join(dataDir, "registry.sqlite"), DatabaseMaxOpenConns: 4}
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrations.Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	owner, err := bootstrap.CreateFirstAdmin(ctx, db, config.SQLite, bootstrap.AdminInput{LoginName: "required.owner", DisplayName: "Required", Email: "required@example.invalid", Password: []byte("synthetic-required-password-never-reuse"), OperatorLabel: "synthetic-test-operator"})
	if err != nil {
		t.Fatal(err)
	}
	workspaceService, err := workspaces.New(db, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := workspaceService.CreateWorkspace(ctx, owner, "required", "Required")
	if err != nil {
		t.Fatal(err)
	}
	repos, err := repositories.New(db, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := repos.CreateWithFormat(ctx, owner, workspace.ID, "modules", "Modules", repositories.FormatGo)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store, err := storage.NewFileSystem(filepath.Join(root, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	put := func(content []byte) storage.ObjectKey {
		t.Helper()
		info, err := store.Put(ctx, workspace.ID, bytes.NewReader(content), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "objects", "objects", "workspaces", workspace.ID, info.Key.SHA256[:2], info.Key.SHA256)
		when := time.Now().Add(-72 * time.Hour)
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
		return info.Key
	}
	invalidated := put([]byte("verified attempt invalidated by recovery"))
	rejected := put([]byte("verified attempt rejected by review"))
	live := put([]byte("verified attempt that can still publish"))
	published := put([]byte("published module"))
	now := time.Now().UTC()
	created := now.Add(-96 * time.Hour)
	modBytes := []byte("module example.com/required\n")
	insertSession := func(module string, key storage.ObjectKey, status string, invalidated int, verified int, expires time.Time) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `INSERT INTO registry_go_upload_sessions
			(upload_session_id, workspace_id, repository_id, repository_format, module_path, version, mod_bytes, zip_sha256, zip_size, source_time, status, recovery_invalidated, object_verified, created_by, created_at_ms, expires_at_ms)
			VALUES (?, ?, ?, 'go', ?, 'v1.0.0', ?, ?, 1024, '2026-01-01T00:00:00Z', ?, ?, ?, ?, ?, ?)`,
			uuid.NewString(), workspace.ID, repository.ID, module, modBytes, key.SHA256, status, invalidated, verified, owner, created.UnixMilli(), expires.UnixMilli()); err != nil {
			t.Fatalf("insert %s session: %v", status, err)
		}
	}
	insertSession("example.com/invalidated", invalidated, "uploaded", 1, 1, now.Add(-48*time.Hour))
	insertSession("example.com/rejected", rejected, "rejected", 0, 1, now.Add(-48*time.Hour))
	insertSession("example.com/live", live, "uploaded", 0, 1, now.Add(time.Hour))
	if _, err := db.ExecContext(ctx, `INSERT INTO registry_go_module_versions
		(module_version_id, workspace_id, repository_id, repository_format, module_path, version, mod_bytes, zip_sha256, zip_size, source_time, created_by, created_at)
		VALUES (?, ?, ?, 'go', 'example.com/published', 'v1.0.0', ?, ?, 1024, '2026-01-01T00:00:00Z', ?, ?)`,
		uuid.NewString(), workspace.ID, repository.ID, modBytes, published.SHA256, owner, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}

	required, err := objectmaint.RequiredObjects(ctx, db, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	for _, terminal := range []storage.ObjectKey{invalidated, rejected} {
		if _, ok := required[terminal]; ok {
			t.Fatalf("terminal attempt %s is still required by a backup", terminal.SHA256)
		}
	}
	for _, kept := range []storage.ObjectKey{live, published} {
		if _, ok := required[kept]; !ok {
			t.Fatalf("live reference %s is missing from the required set", kept.SHA256)
		}
	}

	report, err := objectmaint.Collect(ctx, db, config.SQLite, store, now, 24*time.Hour, true)
	if err != nil || report.Deleted != 2 {
		t.Fatalf("collect terminal attempts: %+v %v", report, err)
	}
	for _, terminal := range []storage.ObjectKey{invalidated, rejected} {
		if reader, _, err := store.Open(ctx, terminal); err == nil {
			_ = reader.Close()
			t.Fatalf("terminal object %s survived collection", terminal.SHA256)
		}
	}
	if err := objectmaint.RequirePresent(ctx, store, required); err != nil {
		t.Fatalf("collection removed an object the database requires: %v", err)
	}
}

func TestSQLiteObjectCollection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{DataDir: dataDir, DatabaseDriver: config.SQLite, DatabaseDSN: filepath.Join(dataDir, "registry.sqlite"), DatabaseMaxOpenConns: 4}
	if runtime.GOOS == "linux" {
		if err := objectmaint.WithSourceLock(ctx, cfg, false, func(ctx context.Context) error {
			err := objectmaint.WithSourceLock(ctx, cfg, true, func(context.Context) error {
				t.Error("offline collection entered while a backup held the local source lock")
				return nil
			})
			if !errors.Is(err, objectmaint.ErrSourceBusy) {
				t.Fatalf("exclusive SQLite source lock: %v", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := objectmaint.WithSourceLock(ctx, cfg, true, func(context.Context) error { return nil }); err != nil {
			t.Fatalf("could not reacquire SQLite source lock: %v", err)
		}
	}
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrations.Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	ExerciseObjectCollection(t, ctx, db, config.SQLite)
}

// ExerciseObjectCollection is shared with the PostgreSQL test.
func ExerciseObjectCollection(t *testing.T, ctx context.Context, db *sql.DB, driver config.DatabaseDriver) {
	t.Helper()
	owner, err := bootstrap.CreateFirstAdmin(ctx, db, driver, bootstrap.AdminInput{LoginName: "objects.owner", DisplayName: "Objects", Email: "objects@example.invalid", Password: []byte("synthetic-objects-password-never-reuse"), OperatorLabel: "synthetic-test-operator"})
	if err != nil {
		t.Fatal(err)
	}
	workspaceService, err := workspaces.New(db, driver)
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := workspaceService.CreateWorkspace(ctx, owner, "objects", "Objects")
	if err != nil {
		t.Fatal(err)
	}
	repos, err := repositories.New(db, driver)
	if err != nil {
		t.Fatal(err)
	}
	if err := repos.EnableFormatCreation(repositories.FormatOCI); err != nil {
		t.Fatal(err)
	}
	repository, err := repos.CreateWithFormat(ctx, owner, workspace.ID, "images", "Images", repositories.FormatOCI)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []repositories.GrantRole{repositories.GrantReader, repositories.GrantPublisher} {
		if _, err := repos.GrantRepositoryRole(ctx, owner, workspace.ID, repository.ID, owner, role); err != nil {
			t.Fatal(err)
		}
	}
	token, err := repos.IssueOCIWriteToken(ctx, owner, workspace.ID, repository.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store, err := storage.NewFileSystem(filepath.Join(root, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := oci.New(db, driver, repos, store, oci.Options{StagingDirectory: filepath.Join(root, "staging"), MaxBlobBytes: 1 << 20, MaxUploads: 4})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := service.Authorize(ctx, token.Bearer, workspace.ID, repository.ID)
	if err != nil {
		t.Fatal(err)
	}
	referenced := []byte("referenced through an OCI repository")
	id, err := service.StartUpload(writer, workspace.ID, repository.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.FinishUpload(ctx, writer, workspace.ID, repository.ID, id, "sha256:"+digestOf(referenced), bytes.NewReader(referenced)); err != nil {
		t.Fatal(err)
	}
	put := func(content []byte, age time.Duration) storage.ObjectKey {
		t.Helper()
		info, err := store.Put(ctx, workspace.ID, bytes.NewReader(content), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "objects", "objects", "workspaces", workspace.ID, info.Key.SHA256[:2], info.Key.SHA256)
		when := time.Now().Add(-age)
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
		return info.Key
	}
	orphan := put([]byte("orphaned after a failed commit"), 48*time.Hour)
	recent := put([]byte("written just before serve stopped"), time.Minute)
	kept := storage.ObjectKey{WorkspaceID: workspace.ID, SHA256: digestOf(referenced)}
	path := filepath.Join(root, "objects", "objects", "workspaces", workspace.ID, kept.SHA256[:2], kept.SHA256)
	if err := os.Chtimes(path, time.Now().Add(-48*time.Hour), time.Now().Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}

	report, err := objectmaint.Collect(ctx, db, driver, store, time.Now(), 24*time.Hour, false)
	if err != nil || report.Scanned != 3 || report.Referenced != 1 || report.TooRecent != 1 || report.Unreferenced != 1 || report.Deleted != 0 {
		t.Fatalf("dry run: %+v %v", report, err)
	}
	open := func(key storage.ObjectKey) error {
		reader, _, err := store.Open(ctx, key)
		if err == nil {
			_ = reader.Close()
		}
		return err
	}
	if err := open(orphan); err != nil {
		t.Fatalf("dry run deleted an object: %v", err)
	}
	firstOrphan := put([]byte("first deletion before the interruption"), 48*time.Hour)
	walkCtx, cancelWalk := context.WithCancel(ctx)
	defer cancelWalk()
	interruptStore := &cancelingCollectionStore{
		Driver: store, cancel: cancelWalk,
		objects: []storage.ListedObject{
			{Key: firstOrphan, Modified: time.Now().Add(-48 * time.Hour)},
			{Key: orphan, Modified: time.Now().Add(-48 * time.Hour)},
		},
	}
	report, err = objectmaint.Collect(walkCtx, db, driver, interruptStore, time.Now(), 24*time.Hour, true)
	if err == nil || report.Deleted != 1 || interruptStore.deletes != 2 || len(report.FirstFailures) != 1 {
		t.Fatalf("interrupted collection: %+v, calls=%d, %v", report, interruptStore.deletes, err)
	}
	if err := open(orphan); err != nil {
		t.Fatalf("collector deleted after interruption: %v", err)
	}
	report, err = objectmaint.Collect(ctx, db, driver, store, time.Now(), 24*time.Hour, true)
	if err != nil || report.Deleted != 1 || report.DeletedBytes != int64(len("orphaned after a failed commit")) {
		t.Fatalf("apply: %+v %v", report, err)
	}
	if err := open(orphan); err == nil {
		t.Fatal("unreferenced object survived collection")
	}
	for _, key := range []storage.ObjectKey{kept, recent} {
		if err := open(key); err != nil {
			t.Fatalf("collection deleted a referenced or recent object: %v", err)
		}
	}
	if _, err := objectmaint.Collect(ctx, db, driver, store, time.Now(), time.Minute, true); err == nil {
		t.Fatal("a grace shorter than an hour was accepted")
	}
	// A schema this package does not know might reference objects elsewhere.
	if _, err := db.ExecContext(ctx, `INSERT INTO registry_migration_checksums (version_id, checksum) VALUES (`+map[config.DatabaseDriver]string{config.SQLite: "?, ?", config.Postgres: "$1, $2"}[driver]+`)`, objectmaint.KnownSchemaVersion+1, strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := objectmaint.Collect(ctx, db, driver, store, time.Now(), 24*time.Hour, true); err == nil {
		t.Fatal("collection ran against an unknown schema")
	}

	// Copying into another store is complete, verified and repeatable.
	target, err := storage.NewFileSystem(filepath.Join(root, "target"))
	if err != nil {
		t.Fatal(err)
	}
	copied, err := objectmaint.Copy(ctx, store, target, 1<<20, nil)
	if err != nil || copied.Copied != 2 {
		t.Fatalf("copy: %+v %v", copied, err)
	}
	if again, err := objectmaint.Copy(ctx, store, target, 1<<20, nil); err != nil || again.Copied != 2 {
		t.Fatalf("repeated copy: %+v %v", again, err)
	}
	for _, key := range []storage.ObjectKey{kept, recent} {
		reader, _, err := target.Open(ctx, key)
		if err != nil {
			t.Fatalf("copied object unreadable: %v", err)
		}
		_ = reader.Close()
	}
	// A corrupted source object stops the copy instead of being propagated.
	corruptPath := filepath.Join(root, "objects", "objects", "workspaces", workspace.ID, recent.SHA256[:2], recent.SHA256)
	if err := os.WriteFile(corruptPath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	other, err := storage.NewFileSystem(filepath.Join(root, "other"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := objectmaint.Copy(ctx, store, other, 1<<20, nil); err == nil {
		t.Fatal("a corrupted object was copied")
	}
}

func TestInstanceLockExcludesASecondHolder(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the instance lock is Linux only")
	}
	dir := filepath.Join(t.TempDir(), "data")
	first, err := objectmaint.AcquireInstanceLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := objectmaint.AcquireInstanceLock(dir); !errors.Is(err, objectmaint.ErrInstanceRunning) {
		t.Fatalf("second holder: %v", err)
	}
	if err := first.Release(); err != nil {
		t.Fatal(err)
	}
	second, err := objectmaint.AcquireInstanceLock(dir)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	_ = second.Release()
}

func TestRequirePresentFindsEveryRequiredObject(t *testing.T) {
	ctx := context.Background()
	store, err := storage.NewFileSystem(filepath.Join(t.TempDir(), "objects"))
	if err != nil {
		t.Fatal(err)
	}
	workspace := "018f0000-0000-7000-8000-000000000001"
	info, err := store.Put(ctx, workspace, bytes.NewReader([]byte("present")), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	required := map[storage.ObjectKey]struct{}{info.Key: {}}
	if err := objectmaint.RequirePresent(ctx, store, required); err != nil {
		t.Fatalf("present object was reported missing: %v", err)
	}
	missing, err := storage.NewObjectKey(workspace, digestOf([]byte("missing")))
	if err != nil {
		t.Fatal(err)
	}
	required[missing] = struct{}{}
	if err := objectmaint.RequirePresent(ctx, store, required); err == nil {
		t.Fatal("missing required object was accepted")
	}
}

// uncheckedDriver reads stored objects without verifying their digest, so the
// content check inside RequirePresent is what rejects a corrupted object
// instead of the storage driver hiding the defect.
type uncheckedDriver struct {
	store *storage.FileSystem
	root  string
}

func (d uncheckedDriver) Put(ctx context.Context, workspaceID string, source io.Reader, maxBytes int64) (storage.ObjectInfo, error) {
	return d.store.Put(ctx, workspaceID, source, maxBytes)
}

func (d uncheckedDriver) Open(ctx context.Context, key storage.ObjectKey) (io.ReadCloser, storage.ObjectInfo, error) {
	path := filepath.Join(d.root, "objects", "workspaces", key.WorkspaceID, key.SHA256[:2], key.SHA256)
	file, err := os.Open(path)
	if err != nil {
		return nil, storage.ObjectInfo{}, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, storage.ObjectInfo{}, err
	}
	return file, storage.ObjectInfo{Key: key, Size: info.Size()}, nil
}

func (d uncheckedDriver) OpenRange(ctx context.Context, key storage.ObjectKey, offset int64, length int64) (io.ReadCloser, storage.ObjectInfo, error) {
	return nil, storage.ObjectInfo{}, errors.New("range reads are not used")
}

func (d uncheckedDriver) Delete(ctx context.Context, key storage.ObjectKey) error {
	return d.store.Delete(ctx, key)
}

func (d uncheckedDriver) Walk(ctx context.Context, visit func(storage.ListedObject) error) error {
	return d.store.Walk(ctx, visit)
}

func TestRequirePresentRejectsCorruptedObject(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "objects")
	store, err := storage.NewFileSystem(root)
	if err != nil {
		t.Fatal(err)
	}
	workspace := "018f0000-0000-7000-8000-000000000001"
	content := []byte("published bytes")
	info, err := store.Put(ctx, workspace, bytes.NewReader(content), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	required := map[storage.ObjectKey]struct{}{info.Key: {}}
	driver := uncheckedDriver{store: store, root: root}
	if err := objectmaint.RequirePresent(ctx, driver, required); err != nil {
		t.Fatalf("intact object was rejected: %v", err)
	}
	path := filepath.Join(root, "objects", "workspaces", workspace, info.Key.SHA256[:2], info.Key.SHA256)
	// Same length as the published content: only the digest can tell them apart.
	if err := os.WriteFile(path, []byte("tampered bytes!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := objectmaint.RequirePresent(ctx, driver, required); err == nil {
		t.Fatal("corrupted required object was accepted")
	}
}
