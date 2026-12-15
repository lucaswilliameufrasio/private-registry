package oci_test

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
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/backup"
	"private-registry/internal/bootstrap"
	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/migrations"
	"private-registry/internal/oci"
	"private-registry/internal/repositories"
	"private-registry/internal/storage"
	"private-registry/internal/workspaces"
)

func digestOf(content []byte) string {
	sum := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestSQLiteOCIRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{DataDir: dataDir, DatabaseDriver: config.SQLite, DatabaseMaxOpenConns: 4}
	cfg.DatabaseDSN = filepath.Join(cfg.DataDir, "registry.sqlite")
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrations.Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	exerciseOCIRegistry(t, ctx, db, config.SQLite)
}

func TestSQLiteOCILifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{DataDir: dataDir, DatabaseDriver: config.SQLite, DatabaseMaxOpenConns: 4}
	cfg.DatabaseDSN = filepath.Join(cfg.DataDir, "registry.sqlite")
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrations.Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	exerciseOCILifecycle(t, ctx, db, config.SQLite)
}

func TestSQLiteOCIReview(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{DataDir: dataDir, DatabaseDriver: config.SQLite, DatabaseMaxOpenConns: 4}
	cfg.DatabaseDSN = filepath.Join(cfg.DataDir, "registry.sqlite")
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrations.Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	exerciseOCIReview(t, ctx, db, config.SQLite)
}

// exerciseOCILifecycle covers quota, immutable tags, deletion and blob
// collection on either engine.
func exerciseOCILifecycle(t *testing.T, ctx context.Context, db *sql.DB, driver config.DatabaseDriver) {
	t.Helper()
	owner, err := bootstrap.CreateFirstAdmin(ctx, db, driver, bootstrap.AdminInput{LoginName: "oci.lifecycle", DisplayName: "Synthetic OCI Lifecycle", Email: "oci-lifecycle@example.invalid", Password: []byte("synthetic-oci-password-never-reuse"), OperatorLabel: "synthetic-test-operator"})
	if err != nil {
		t.Fatal(err)
	}
	workspaceService, err := workspaces.New(db, driver)
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := workspaceService.CreateWorkspace(ctx, owner, "oci-lifecycle", "OCI lifecycle")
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
	root := t.TempDir()
	store, err := storage.NewFileSystem(filepath.Join(root, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := oci.New(db, driver, repos, store, oci.Options{StagingDirectory: filepath.Join(root, "staging"), MaxBlobBytes: 1 << 20, MaxUploads: 4})
	if err != nil {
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
	writer, err := service.Authorize(ctx, token.Bearer, workspace.ID, repository.ID)
	if err != nil {
		t.Fatal(err)
	}
	push := func(content []byte) (string, error) {
		t.Helper()
		id, err := service.StartUpload(writer, workspace.ID, repository.ID)
		if err != nil {
			t.Fatal(err)
		}
		_, err = service.FinishUpload(ctx, writer, workspace.ID, repository.ID, id, digestOf(content), bytes.NewReader(content))
		if err != nil {
			_ = service.CancelUpload(writer, workspace.ID, repository.ID, id)
		}
		return digestOf(content), err
	}
	manifestFor := func(configBlob []byte, layers ...[]byte) []byte {
		document := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"%s","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%d},"layers":[`, oci.MediaTypeOCIManifest, digestOf(configBlob), len(configBlob))
		for index, layer := range layers {
			if index > 0 {
				document += ","
			}
			document += fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"%s","size":%d}`, digestOf(layer), len(layer))
		}
		return []byte(document + "]}")
	}

	// Quota: a 5 KiB repository limit admits the first layer, refuses the
	// second, and does not charge again for bytes the repository holds.
	limit := int64(5 << 10)
	if _, err := repos.SetLogicalQuotaPolicy(ctx, owner, workspace.ID, repository.ID, 0, &limit); err != nil {
		t.Fatal(err)
	}
	configBlob := []byte(`{"os":"linux"}`)
	layerA := bytes.Repeat([]byte("a"), 3<<10)
	layerB := bytes.Repeat([]byte("b"), 3<<10)
	if _, err := push(configBlob); err != nil {
		t.Fatal(err)
	}
	if _, err := push(layerA); err != nil {
		t.Fatalf("layer within quota: %v", err)
	}
	if _, err := push(layerB); !errors.Is(err, oci.ErrQuota) {
		t.Fatalf("layer beyond quota: %v", err)
	}
	if _, err := service.StatBlob(ctx, repository.ID, digestOf(layerB)); !errors.Is(err, oci.ErrBlobUnknown) {
		t.Fatalf("refused blob became visible: %v", err)
	}
	if _, err := push(layerA); err != nil {
		t.Fatalf("re-uploading a held blob was charged again: %v", err)
	}
	if _, err := repos.SetLogicalQuotaPolicy(ctx, owner, workspace.ID, repository.ID, 1, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := push(layerB); err != nil {
		t.Fatal(err)
	}

	destination, err := repos.CreateWithFormat(ctx, owner, workspace.ID, "mounted", "Mounted", repositories.FormatOCI)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repos.GrantRepositoryRole(ctx, owner, workspace.ID, destination.ID, owner, repositories.GrantPublisher); err != nil {
		t.Fatal(err)
	}
	destToken, err := repos.IssueOCIWriteToken(ctx, owner, workspace.ID, destination.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	destWriter, err := service.Authorize(ctx, destToken.Bearer, workspace.ID, destination.ID)
	if err != nil {
		t.Fatal(err)
	}
	mount := func(digest string) (bool, error) {
		return service.MountBlob(ctx, destWriter, workspace.ID, destination.ID, repository.ID, digest)
	}
	destManifest := manifestFor(configBlob, layerA)
	destLimit := int64(len(layerA) + len(configBlob) + len(destManifest))
	if _, err := repos.SetLogicalQuotaPolicy(ctx, owner, workspace.ID, destination.ID, 0, &destLimit); err != nil {
		t.Fatal(err)
	}
	for _, content := range [][]byte{layerA, layerA, configBlob} {
		if mounted, err := mount(digestOf(content)); !mounted || err != nil {
			t.Fatalf("mount within quota: mounted=%v err=%v", mounted, err)
		}
	}
	if mounted, err := mount(digestOf(layerB)); mounted || !errors.Is(err, oci.ErrQuota) {
		t.Fatalf("mount beyond quota: mounted=%v err=%v", mounted, err)
	}
	if _, err := service.StatBlob(ctx, destination.ID, digestOf(layerB)); !errors.Is(err, oci.ErrBlobUnknown) {
		t.Fatalf("quota-denied mount became visible: %v", err)
	}
	if _, err := service.PutManifest(ctx, destWriter, workspace.ID, destination.ID, "app", "v1", oci.MediaTypeOCIManifest, destManifest); err != nil {
		t.Fatalf("publish with mounted blobs at the exact quota: %v", err)
	}

	// Immutable tags: off by default, then a moved tag is refused while the
	// same digest may be pushed again.
	first := manifestFor(configBlob, layerA)
	second := manifestFor(configBlob, layerB)
	firstDigest, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "app", "v1", oci.MediaTypeOCIManifest, first)
	if err != nil {
		t.Fatal(err)
	}
	if policy, err := service.GetPolicy(ctx, owner, workspace.ID, repository.ID); err != nil || policy.ImmutableTags || policy.Revision != 0 {
		t.Fatalf("default policy: %+v %v", policy, err)
	}
	if _, err := service.SetPolicy(ctx, owner, workspace.ID, repository.ID, 3, true); !errors.Is(err, oci.ErrPolicyRevision) {
		t.Fatalf("stale policy revision: %v", err)
	}
	policy, err := service.SetPolicy(ctx, owner, workspace.ID, repository.ID, 0, true)
	if err != nil || !policy.ImmutableTags || policy.Revision != 1 {
		t.Fatalf("enable immutable tags: %+v %v", policy, err)
	}
	if _, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "app", "v1", oci.MediaTypeOCIManifest, second); !errors.Is(err, oci.ErrTagImmutable) {
		t.Fatalf("immutable tag moved: %v", err)
	}
	if got, err := service.GetManifest(ctx, repository.ID, "app", "v1"); err != nil || got.Digest != firstDigest {
		t.Fatalf("immutable tag changed: %v", err)
	}
	if _, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "app", "v1", oci.MediaTypeOCIManifest, first); err != nil {
		t.Fatalf("re-pushing the same digest to an immutable tag: %v", err)
	}
	secondDigest, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "app", "v2", oci.MediaTypeOCIManifest, second)
	if err != nil {
		t.Fatalf("new tag under immutability: %v", err)
	}
	// The same tag name of another image is a different tag.
	if _, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "other", "v1", oci.MediaTypeOCIManifest, second); err != nil {
		t.Fatalf("tag of another image: %v", err)
	}

	if err := service.DeleteTag(ctx, owner, workspace.ID, repository.ID, "app", "missing"); !errors.Is(err, oci.ErrTagUnknown) {
		t.Fatalf("delete of an unknown tag: %v", err)
	}
	if err := service.DeleteTag(ctx, owner, workspace.ID, repository.ID, "app", "v2"); err != nil {
		t.Fatal(err)
	}
	// repository (36) + image (180) + tag (128) plus separators is 346
	// characters, past the audit target_id limit of 256. The delete must
	// still commit and record an audit row that fits.
	longImage := strings.Repeat("a", 180)
	longTag := strings.Repeat("b", 128)
	if _, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, longImage, longTag, oci.MediaTypeOCIManifest, first); err != nil {
		t.Fatalf("publish a long image and tag: %v", err)
	}
	if err := service.DeleteTag(ctx, owner, workspace.ID, repository.ID, longImage, longTag); err != nil {
		t.Fatalf("delete a long image and tag: %v", err)
	}
	if _, err := service.GetManifest(ctx, repository.ID, longImage, longTag); !errors.Is(err, oci.ErrManifestUnknown) {
		t.Fatalf("long tag still resolves: %v", err)
	}
	var longAudit string
	if err := db.QueryRowContext(ctx, `SELECT target_id FROM registry_audit_events WHERE action = 'oci_tag.deleted' AND target_id NOT LIKE '%/app:%' ORDER BY occurred_at DESC LIMIT 1`).Scan(&longAudit); err != nil {
		t.Fatalf("long tag audit: %v", err)
	}
	if len(longAudit) < 1 || len(longAudit) > 256 || !strings.HasPrefix(longAudit, repository.ID+"/") {
		t.Fatalf("long tag audit target = %q (%d bytes)", longAudit, len(longAudit))
	}
	if _, err := service.GetManifest(ctx, repository.ID, "app", "v2"); !errors.Is(err, oci.ErrManifestUnknown) {
		t.Fatalf("deleted tag still resolves: %v", err)
	}
	if _, err := service.GetManifest(ctx, repository.ID, "app", secondDigest); err != nil {
		t.Fatalf("tag deletion removed the manifest: %v", err)
	}

	// A manifest listed by an index cannot be deleted until the index is.
	index := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"%s","manifests":[{"mediaType":"%s","digest":"%s","size":%d}]}`, oci.MediaTypeOCIIndex, oci.MediaTypeOCIManifest, firstDigest, len(first)))
	indexDigest, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "app", "multi", oci.MediaTypeOCIIndex, index)
	if err != nil {
		t.Fatal(err)
	}
	referrer := fmt.Appendf(nil, `{"schemaVersion":2,"manifests":[],"subject":{"mediaType":%q,"digest":%q,"size":%d}}`,
		oci.MediaTypeOCIManifest, firstDigest, len(first))
	refDigest, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "app", digestOf(referrer), oci.MediaTypeOCIIndex, referrer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.DeleteManifest(ctx, owner, workspace.ID, repository.ID, firstDigest); !errors.Is(err, oci.ErrManifestInUse) {
		t.Fatalf("deleting a manifest an index lists: %v", err)
	}
	if removed, err := service.DeleteManifest(ctx, owner, workspace.ID, repository.ID, indexDigest); err != nil || removed != 1 {
		t.Fatalf("delete index: removed=%d err=%v", removed, err)
	}
	if removed, err := service.DeleteManifest(ctx, owner, workspace.ID, repository.ID, firstDigest); err != nil || removed != 1 {
		t.Fatalf("delete manifest and its tag: removed=%d err=%v", removed, err)
	}
	if _, err := service.GetManifest(ctx, repository.ID, "app", firstDigest); !errors.Is(err, oci.ErrManifestUnknown) {
		t.Fatalf("deleted manifest still resolves: %v", err)
	}
	if _, err := service.DeleteManifest(ctx, owner, workspace.ID, repository.ID, firstDigest); !errors.Is(err, oci.ErrManifestUnknown) {
		t.Fatalf("second delete: %v", err)
	}
	if refs, _, err := service.ListReferrers(ctx, repository.ID, firstDigest, "", "", 1); err != nil || len(refs) != 1 || refs[0].Digest != refDigest {
		t.Fatalf("deleting subject removed its weak association: %+v %v", refs, err)
	}
	if _, err := service.DeleteManifest(ctx, owner, workspace.ID, repository.ID, refDigest); err != nil {
		t.Fatal(err)
	}
	if refs, _, err := service.ListReferrers(ctx, repository.ID, firstDigest, "", "", 1); err != nil || len(refs) != 0 {
		t.Fatalf("deleted referrer remains discoverable: %+v %v", refs, err)
	}
	var audited int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM registry_audit_events WHERE action IN ('oci_tag.deleted', 'oci_manifest.deleted', 'oci_policy.changed')`).Scan(&audited); err != nil || audited != 6 {
		t.Fatalf("management actions audited: %d %v", audited, err)
	}

	// Collection: layerA is now unreferenced; layerB and config are still
	// used by the second manifest. Nothing is collected inside the grace
	// period; afterwards only the unreferenced blob goes, and its stored
	// object stays in place.
	if removed, err := service.CollectUnreferencedBlobs(ctx, time.Now(), time.Hour); err != nil || removed != 0 {
		t.Fatalf("collection inside the grace period: removed=%d err=%v", removed, err)
	}
	removed, err := service.CollectUnreferencedBlobs(ctx, time.Now().Add(2*time.Hour), time.Hour)
	if err != nil || removed != 1 {
		t.Fatalf("collection after the grace period: removed=%d err=%v", removed, err)
	}
	if _, err := service.StatBlob(ctx, repository.ID, digestOf(layerA)); !errors.Is(err, oci.ErrBlobUnknown) {
		t.Fatalf("collected blob still visible: %v", err)
	}
	if reader, _, err := service.OpenBlob(ctx, workspace.ID, destination.ID, digestOf(layerA)); err != nil {
		t.Fatalf("mounted blob disappeared with source membership: %v", err)
	} else {
		_ = reader.Close()
	}
	for _, kept := range [][]byte{layerB, configBlob} {
		if _, err := service.StatBlob(ctx, repository.ID, digestOf(kept)); err != nil {
			t.Fatalf("referenced blob collected: %v", err)
		}
	}
	object, _, err := store.Open(ctx, storage.ObjectKey{WorkspaceID: workspace.ID, SHA256: strings.TrimPrefix(digestOf(layerA), "sha256:")})
	if err != nil {
		t.Fatalf("collection deleted a stored object: %v", err)
	}
	_ = object.Close()
	// The released bytes count no more: a repository limit that the held
	// content fits now admits a new layer of the collected size.
	var used int64
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(SUM(size_bytes), 0) FROM registry_oci_blobs WHERE repository_id = `+map[config.DatabaseDriver]string{config.SQLite: "?", config.Postgres: "$1"}[driver], repository.ID).Scan(&used); err != nil {
		t.Fatal(err)
	}
	var manifests int64
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(SUM(LENGTH(content)), 0) FROM registry_oci_manifests WHERE repository_id = `+map[config.DatabaseDriver]string{config.SQLite: "?", config.Postgres: "$1"}[driver], repository.ID).Scan(&manifests); err != nil {
		t.Fatal(err)
	}
	limit = used + manifests + int64(len(layerA))
	if _, err := repos.SetLogicalQuotaPolicy(ctx, owner, workspace.ID, repository.ID, 2, &limit); err != nil {
		t.Fatal(err)
	}
	if _, err := push(layerA); err != nil {
		t.Fatalf("re-upload after collection within the freed quota: %v", err)
	}
}

// exerciseOCIReview covers human review: pending submissions publish nothing,
// pending blobs stay unreadable, the submitter cannot approve, and approval
// publishes after revalidating the submitter's grant.
func exerciseOCIReview(t *testing.T, ctx context.Context, db *sql.DB, driver config.DatabaseDriver) {
	t.Helper()
	owner, err := bootstrap.CreateFirstAdmin(ctx, db, driver, bootstrap.AdminInput{LoginName: "oci.reviewed", DisplayName: "Synthetic OCI Review", Email: "oci-review@example.invalid", Password: []byte("synthetic-oci-password-never-reuse"), OperatorLabel: "synthetic-test-operator"})
	if err != nil {
		t.Fatal(err)
	}
	workspaceService, err := workspaces.New(db, driver)
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := workspaceService.CreateWorkspace(ctx, owner, "oci-review", "OCI review")
	if err != nil {
		t.Fatal(err)
	}
	reviewer, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	bindings := map[config.DatabaseDriver][]string{config.SQLite: {"?", "?"}, config.Postgres: {"$1", "$2"}}[driver]
	if _, err := db.ExecContext(ctx, `INSERT INTO registry_users (user_id, display_name, created_at, updated_at) VALUES (`+bindings[0]+`, 'Reviewer', 'now', `+bindings[1]+`)`, reviewer.String(), "now"); err != nil {
		t.Fatal(err)
	}
	if err := workspaceService.SetMembershipRole(ctx, owner, workspace.ID, reviewer.String(), workspaces.RoleAdministrator); err != nil {
		t.Fatal(err)
	}
	repos, err := repositories.New(db, driver)
	if err != nil {
		t.Fatal(err)
	}
	if err := repos.EnableFormatCreation(repositories.FormatOCI); err != nil {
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
	repository, err := repos.CreateWithFormat(ctx, owner, workspace.ID, "reviewed", "Reviewed", repositories.FormatOCI)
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
	writer, err := service.Authorize(ctx, token.Bearer, workspace.ID, repository.ID)
	if err != nil {
		t.Fatal(err)
	}
	push := func(content []byte) string {
		t.Helper()
		id, err := service.StartUpload(writer, workspace.ID, repository.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.FinishUpload(ctx, writer, workspace.ID, repository.ID, id, digestOf(content), bytes.NewReader(content)); err != nil {
			t.Fatal(err)
		}
		return digestOf(content)
	}
	manifestFor := func(configBlob, layer []byte) []byte {
		return []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"%s","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"%s","size":%d}]}`, oci.MediaTypeOCIManifest, digestOf(configBlob), len(configBlob), digestOf(layer), len(layer)))
	}
	if _, err := repos.SetOCIReviewPolicy(ctx, owner, workspace.ID, repository.ID, 0, true); err != nil {
		t.Fatal(err)
	}
	configBlob, layer := []byte(`{"os":"linux"}`), bytes.Repeat([]byte("secret layer "), 100)
	push(configBlob)
	layerDigest := push(layer)
	manifest := manifestFor(configBlob, layer)
	subject := digestOf([]byte("subject not published yet"))
	manifest = append(manifest[:len(manifest)-1], fmt.Appendf(nil, `,"subject":{"mediaType":%q,"digest":%q,"size":25}}`, oci.MediaTypeOCIManifest, subject)...)
	if _, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "app", "v1", oci.MediaTypeOCIManifest, manifest); !errors.Is(err, oci.ErrReviewPending) {
		t.Fatalf("push under review: %v", err)
	}
	if _, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "app", "v1", oci.MediaTypeOCIManifest, manifest); !errors.Is(err, oci.ErrReviewPending) {
		t.Fatalf("repeated push under review: %v", err)
	}
	if _, err := service.GetManifest(ctx, repository.ID, "app", "v1"); !errors.Is(err, oci.ErrManifestUnknown) {
		t.Fatalf("pending manifest is visible: %v", err)
	}
	if refs, _, err := service.ListReferrers(ctx, repository.ID, subject, "", "", 1); err != nil || len(refs) != 0 {
		t.Fatalf("pending referrer is visible: %+v %v", refs, err)
	}
	// The layer was uploaded but is not readable by digest until published.
	if _, err := service.StatReadableBlob(ctx, workspace.ID, repository.ID, layerDigest); !errors.Is(err, oci.ErrBlobUnknown) {
		t.Fatalf("pending blob readable: %v", err)
	}
	if _, _, err := service.OpenBlob(ctx, workspace.ID, repository.ID, layerDigest); !errors.Is(err, oci.ErrBlobUnknown) {
		t.Fatalf("pending blob downloadable: %v", err)
	}
	if _, err := service.StatBlob(ctx, repository.ID, layerDigest); err != nil {
		t.Fatalf("publisher existence probe: %v", err)
	}
	// Collection must keep the blobs a pending review needs; its document is
	// not a manifest, so it has no recorded references.
	if removed, err := service.CollectUnreferencedBlobs(ctx, time.Now().Add(48*time.Hour), time.Hour); err != nil || removed != 0 {
		t.Fatalf("collection while a review is pending: removed=%d err=%v", removed, err)
	}
	if _, err := service.StatBlob(ctx, repository.ID, layerDigest); err != nil {
		t.Fatalf("pending review blob was collected: %v", err)
	}
	reviews, err := service.ListReviews(ctx, reviewer.String(), workspace.ID, repository.ID)
	if err != nil || len(reviews) != 1 || reviews[0].Tag != "v1" || reviews[0].Image != "app" || reviews[0].SubmittedBy != owner {
		t.Fatalf("pending reviews: %+v %v", reviews, err)
	}
	if page, more, err := service.ListReviewsPage(ctx, reviewer.String(), workspace.ID, repository.ID, "", 1); err != nil || len(page) != 1 || more || page[0].ID != reviews[0].ID {
		t.Fatalf("paged reviews: %+v more=%t err=%v", page, more, err)
	}
	if _, _, err := service.ListReviewsPage(ctx, reviewer.String(), workspace.ID, repository.ID, "not-a-uuid", 1); !errors.Is(err, oci.ErrReviewCursor) {
		t.Fatalf("invalid review cursor = %v; want ErrReviewCursor", err)
	}
	if _, _, err := service.ListReviewsPage(ctx, reviewer.String(), workspace.ID, repository.ID, "", 201); !errors.Is(err, oci.ErrReviewCursor) {
		t.Fatalf("oversized review page = %v; want ErrReviewCursor", err)
	}
	if submitted, err := service.ReviewManifest(ctx, reviewer.String(), workspace.ID, repository.ID, reviews[0].ID); err != nil || !bytes.Equal(submitted.Content, manifest) {
		t.Fatalf("review manifest: %v", err)
	}
	if err := service.DecideReview(ctx, owner, workspace.ID, repository.ID, reviews[0].ID, true); !errors.Is(err, oci.ErrSelfReview) {
		t.Fatalf("submitter approved their own push: %v", err)
	}
	placeholder := "?"
	if driver == config.Postgres {
		placeholder = "$1"
	}
	if _, err := db.ExecContext(ctx, `UPDATE registry_oci_reviews SET scim_invalidated = 1 WHERE review_id = `+placeholder, reviews[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "app", "v1", oci.MediaTypeOCIManifest, manifest); !errors.Is(err, oci.ErrReviewPending) {
		t.Fatalf("resubmit of a SCIM-invalidated review: %v", err)
	}
	var stillInvalidated int
	if err := db.QueryRowContext(ctx, `SELECT scim_invalidated FROM registry_oci_reviews WHERE review_id = `+placeholder, reviews[0].ID).Scan(&stillInvalidated); err != nil || stillInvalidated != 0 {
		t.Fatalf("SCIM-invalidated review was not reopened: invalidated=%d err=%v", stillInvalidated, err)
	}
	limit := int64(len(configBlob) + len(layer) + len(manifest))
	if _, err := repos.SetLogicalQuotaPolicy(ctx, owner, workspace.ID, repository.ID, 0, &limit); err != nil {
		t.Fatal(err)
	}
	if err := service.DecideReview(ctx, reviewer.String(), workspace.ID, repository.ID, reviews[0].ID, true); err != nil {
		t.Fatalf("approve at exact quota: %v", err)
	}
	if _, err := repos.SetLogicalQuotaPolicy(ctx, owner, workspace.ID, repository.ID, 1, nil); err != nil {
		t.Fatal(err)
	}
	if refs, _, err := service.ListReferrers(ctx, repository.ID, subject, "application/vnd.oci.image.config.v1+json", "", 1); err != nil || len(refs) != 1 || refs[0].Digest != digestOf(manifest) {
		t.Fatalf("approved referrer not discoverable by config media type: %+v %v", refs, err)
	}
	if got, err := service.GetManifest(ctx, repository.ID, "app", "v1"); err != nil || !bytes.Equal(got.Content, manifest) {
		t.Fatalf("approved manifest not published: %v", err)
	}
	if _, err := service.StatReadableBlob(ctx, workspace.ID, repository.ID, layerDigest); err != nil {
		t.Fatalf("published blob unreadable: %v", err)
	}
	if err := service.DecideReview(ctx, reviewer.String(), workspace.ID, repository.ID, reviews[0].ID, true); !errors.Is(err, oci.ErrReviewUnknown) {
		t.Fatalf("decided twice: %v", err)
	}
	// Retagging a published digest needs no review.
	if _, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "app", "stable", oci.MediaTypeOCIManifest, manifest); err != nil {
		t.Fatalf("retag of a reviewed digest: %v", err)
	}

	// A rejected submission publishes nothing.
	otherLayer := bytes.Repeat([]byte("rejected "), 50)
	push(otherLayer)
	rejected := manifestFor(configBlob, otherLayer)
	if _, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "app", "v2", oci.MediaTypeOCIManifest, rejected); !errors.Is(err, oci.ErrReviewPending) {
		t.Fatal(err)
	}
	reviews, _ = service.ListReviews(ctx, reviewer.String(), workspace.ID, repository.ID)
	if len(reviews) != 1 {
		t.Fatalf("pending after approval: %+v", reviews)
	}
	if err := service.DecideReview(ctx, reviewer.String(), workspace.ID, repository.ID, reviews[0].ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := service.GetManifest(ctx, repository.ID, "app", "v2"); !errors.Is(err, oci.ErrManifestUnknown) {
		t.Fatalf("rejected manifest published: %v", err)
	}

	// Approval rechecks the submitter's grant.
	third := bytes.Repeat([]byte("third "), 50)
	push(third)
	if _, err := service.PutManifest(ctx, writer, workspace.ID, repository.ID, "app", "v3", oci.MediaTypeOCIManifest, manifestFor(configBlob, third)); !errors.Is(err, oci.ErrReviewPending) {
		t.Fatal(err)
	}
	if err := repos.RevokeRepositoryRole(ctx, owner, workspace.ID, repository.ID, owner, repositories.GrantPublisher); err != nil {
		t.Fatal(err)
	}
	reviews, _ = service.ListReviews(ctx, reviewer.String(), workspace.ID, repository.ID)
	if len(reviews) != 1 {
		t.Fatalf("pending: %+v", reviews)
	}
	if err := service.DecideReview(ctx, reviewer.String(), workspace.ID, repository.ID, reviews[0].ID, true); !errors.Is(err, oci.ErrReviewStale) {
		t.Fatalf("approval after the submitter lost the grant: %v", err)
	}
	if _, err := service.GetManifest(ctx, repository.ID, "app", "v3"); !errors.Is(err, oci.ErrManifestUnknown) {
		t.Fatalf("stale approval published: %v", err)
	}
}

// exerciseOCIRegistry runs the same publication, read, isolation and
// revocation checks on either database engine.
func exerciseOCIRegistry(t *testing.T, ctx context.Context, db *sql.DB, driver config.DatabaseDriver) {
	t.Helper()
	owner, err := bootstrap.CreateFirstAdmin(ctx, db, driver, bootstrap.AdminInput{LoginName: "oci.owner", DisplayName: "Synthetic OCI Owner", Email: "oci@example.invalid", Password: []byte("synthetic-oci-password-never-reuse"), OperatorLabel: "synthetic-test-operator"})
	if err != nil {
		t.Fatal(err)
	}
	workspaceService, err := workspaces.New(db, driver)
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := workspaceService.CreateWorkspace(ctx, owner, "oci-engine", "OCI engine")
	if err != nil {
		t.Fatal(err)
	}
	repos, err := repositories.New(db, driver)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repos.CreateWithFormat(ctx, owner, workspace.ID, "disabled", "Disabled", repositories.FormatOCI); !errors.Is(err, repositories.ErrInvalidFormat) {
		t.Fatalf("OCI repository created before the format was enabled: %v", err)
	}
	if err := repos.EnableFormatCreation(repositories.FormatOCI); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store, err := storage.NewFileSystem(filepath.Join(root, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := oci.New(db, driver, repos, store, oci.Options{StagingDirectory: filepath.Join(root, "staging"), MaxBlobBytes: 1 << 20, MaxUploads: 2})
	if err != nil {
		t.Fatal(err)
	}
	setup := func(slug string) (string, oci.Principal, oci.Principal) {
		t.Helper()
		repository, err := repos.CreateWithFormat(ctx, owner, workspace.ID, slug, slug, repositories.FormatOCI)
		if err != nil {
			t.Fatal(err)
		}
		for _, role := range []repositories.GrantRole{repositories.GrantReader, repositories.GrantPublisher} {
			if _, err := repos.GrantRepositoryRole(ctx, owner, workspace.ID, repository.ID, owner, role); err != nil {
				t.Fatal(err)
			}
		}
		write, err := repos.IssueOCIWriteToken(ctx, owner, workspace.ID, repository.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		read, err := repos.IssuePersonalReadToken(ctx, owner, workspace.ID, repository.ID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		writer, err := service.Authorize(ctx, write.Bearer, workspace.ID, repository.ID)
		if err != nil || !writer.CanWrite || !writer.CanRead {
			t.Fatalf("write token authorization: %+v %v", writer, err)
		}
		reader, err := service.Authorize(ctx, read.Bearer, workspace.ID, repository.ID)
		if err != nil || reader.CanWrite || !reader.CanRead {
			t.Fatalf("read token authorization: %+v %v", reader, err)
		}
		return repository.ID, writer, reader
	}
	repository, writer, reader := setup("images")
	push := func(repository string, principal oci.Principal, content []byte) string {
		t.Helper()
		id, err := service.StartUpload(principal, workspace.ID, repository)
		if err != nil {
			t.Fatal(err)
		}
		half := len(content) / 2
		if size, err := service.AppendUpload(ctx, principal, workspace.ID, repository, id, 0, bytes.NewReader(content[:half])); err != nil || size != int64(half) {
			t.Fatalf("append: size=%d err=%v", size, err)
		}
		if size, err := service.FinishUpload(ctx, principal, workspace.ID, repository, id, digestOf(content), bytes.NewReader(content[half:])); err != nil || size != int64(len(content)) {
			t.Fatalf("finish: size=%d err=%v", size, err)
		}
		return digestOf(content)
	}
	config1 := []byte(`{"architecture":"arm64","os":"linux"}`)
	layer := bytes.Repeat([]byte{0, 1, 2, 3, 255}, 9000)
	configDigest := push(repository, writer, config1)
	layerDigest := push(repository, writer, layer)
	manifest := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"%s","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"%s","size":%d}]}`, oci.MediaTypeOCIManifest, configDigest, len(config1), layerDigest, len(layer)))

	if _, err := service.StartUpload(reader, workspace.ID, repository); !errors.Is(err, oci.ErrUnauthorized) {
		t.Fatalf("read principal started an upload: %v", err)
	}
	if _, err := service.PutManifest(ctx, reader, workspace.ID, repository, "app", "v1", oci.MediaTypeOCIManifest, manifest); !errors.Is(err, oci.ErrUnauthorized) {
		t.Fatalf("read principal pushed a manifest: %v", err)
	}
	digest, err := service.PutManifest(ctx, writer, workspace.ID, repository, "app", "v1", oci.MediaTypeOCIManifest, manifest)
	if err != nil || digest != digestOf(manifest) {
		t.Fatalf("manifest push: %q %v", digest, err)
	}
	if again, err := service.PutManifest(ctx, writer, workspace.ID, repository, "app", "v1", oci.MediaTypeOCIManifest, manifest); err != nil || again != digest {
		t.Fatalf("repeated manifest push is not idempotent: %v", err)
	}
	index := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"%s","manifests":[{"mediaType":"%s","digest":"%s","size":%d}]}`, oci.MediaTypeOCIIndex, oci.MediaTypeOCIManifest, digest, len(manifest)))
	if _, err := service.PutManifest(ctx, writer, workspace.ID, repository, "app", "multi", oci.MediaTypeOCIIndex, index); err != nil {
		t.Fatalf("index push: %v", err)
	}
	for _, reference := range []string{"v1", digest} {
		got, err := service.GetManifest(ctx, repository, "app", reference)
		if err != nil || got.Digest != digest || got.MediaType != oci.MediaTypeOCIManifest || !bytes.Equal(got.Content, manifest) {
			t.Fatalf("manifest read by %s: %v", reference, err)
		}
	}
	if tags, err := service.ListTags(ctx, repository, "app", "", 10); err != nil || fmt.Sprint(tags) != "[multi v1]" {
		t.Fatalf("tags: %v %v", tags, err)
	}
	if tags, err := service.ListTags(ctx, repository, "app", "multi", 10); err != nil || fmt.Sprint(tags) != "[v1]" {
		t.Fatalf("tags after cursor: %v %v", tags, err)
	}
	blob, size, err := service.OpenBlob(ctx, workspace.ID, repository, layerDigest)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := io.ReadAll(blob)
	if closeErr := blob.Close(); err != nil || closeErr != nil || size != int64(len(layer)) || !bytes.Equal(stored, layer) {
		t.Fatalf("blob read: size=%d err=%v close=%v", size, err, closeErr)
	}
	var references int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM registry_oci_manifest_references`).Scan(&references); err != nil || references != 3 {
		t.Fatalf("reference edges: %d %v", references, err)
	}

	// Another repository of the same workspace shares the object store but
	// not blob membership.
	other, otherWriter, _ := setup("other")
	if _, err := service.StatBlob(ctx, other, layerDigest); !errors.Is(err, oci.ErrBlobUnknown) {
		t.Fatalf("blob visible in another repository: %v", err)
	}
	if _, err := service.PutManifest(ctx, otherWriter, workspace.ID, other, "app", "v1", oci.MediaTypeOCIManifest, manifest); !errors.Is(err, oci.ErrManifestBlob) {
		t.Fatalf("manifest accepted with blobs of another repository: %v", err)
	}
	if _, err := service.PutManifest(ctx, otherWriter, workspace.ID, repository, "app", "hijack", oci.MediaTypeOCIManifest, manifest); !errors.Is(err, oci.ErrUnauthorized) {
		t.Fatalf("token of another repository committed a manifest: %v", err)
	}
	if _, err := service.GetManifest(ctx, other, "app", digest); !errors.Is(err, oci.ErrManifestUnknown) {
		t.Fatalf("manifest visible in another repository: %v", err)
	}

	// Capacity: two live sessions are the configured maximum.
	first, err := service.StartUpload(writer, workspace.ID, repository)
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.StartUpload(writer, workspace.ID, repository)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.StartUpload(writer, workspace.ID, repository); !errors.Is(err, oci.ErrBusy) {
		t.Fatalf("upload capacity not enforced: %v", err)
	}
	if err := service.CancelUpload(writer, workspace.ID, repository, second); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AppendUpload(ctx, writer, workspace.ID, repository, first, -1, bytes.NewReader(bytes.Repeat([]byte("x"), (1<<20)+1))); !errors.Is(err, oci.ErrTooLarge) {
		t.Fatalf("oversized chunk: %v", err)
	}
	if size, err := service.UploadSize(writer, workspace.ID, repository, first); err != nil || size != 0 {
		t.Fatalf("rejected chunk left bytes behind: size=%d err=%v", size, err)
	}

	// Revocation between upload and commit: the transaction that would
	// record the blob or the manifest rechecks the grant and refuses.
	if _, err := service.AppendUpload(ctx, writer, workspace.ID, repository, first, 0, bytes.NewReader([]byte("pending"))); err != nil {
		t.Fatal(err)
	}
	if err := repos.RevokeRepositoryRole(ctx, owner, workspace.ID, repository, owner, repositories.GrantPublisher); err != nil {
		t.Fatal(err)
	}
	if _, err := service.FinishUpload(ctx, writer, workspace.ID, repository, first, digestOf([]byte("pending")), nil); !errors.Is(err, oci.ErrUnauthorized) {
		t.Fatalf("blob recorded after revocation: %v", err)
	}
	if _, err := service.StatBlob(ctx, repository, digestOf([]byte("pending"))); !errors.Is(err, oci.ErrBlobUnknown) {
		t.Fatalf("revoked upload became visible: %v", err)
	}
	if _, err := service.PutManifest(ctx, writer, workspace.ID, repository, "app", "late", oci.MediaTypeOCIManifest, manifest); !errors.Is(err, oci.ErrUnauthorized) {
		t.Fatalf("manifest committed after revocation: %v", err)
	}
	if _, err := service.GetManifest(ctx, repository, "app", "late"); !errors.Is(err, oci.ErrManifestUnknown) {
		t.Fatalf("tag exists after revoked commit: %v", err)
	}

	// Recovery does not capture OCI blobs yet, so it must refuse this
	// installation instead of promoting manifests without their content.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, recoveryErr := backup.InvalidateRestoredCredentials(ctx, tx, driver, time.Now())
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if recoveryErr == nil || !strings.Contains(recoveryErr.Error(), "OCI content") {
		t.Fatalf("recovery accepted an installation with OCI content: %v", recoveryErr)
	}
}
