package migrations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/oci"
	"private-registry/internal/repositories"
	"private-registry/internal/storage"
)

func TestSQLiteOCIReferrersUpgrade(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cfg := sqliteConfig(t)
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDatabase(t, db)()
	exerciseOCIReferrersUpgrade(t, ctx, db, cfg, goose.DialectSQLite3)
}

func exerciseOCIReferrersUpgrade(t *testing.T, ctx context.Context, db *sql.DB, cfg config.Config, dialect goose.Dialect) {
	t.Helper()
	dir := "sql/" + string(cfg.DatabaseDriver)
	last := dir + "/000051_oci_referrers.sql"
	files, err := fs.Glob(embeddedMigrations, dir+"/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	old := fstest.MapFS{}
	for _, path := range files {
		if path >= last {
			continue
		}
		content, err := fs.ReadFile(embeddedMigrations, path)
		if err != nil {
			t.Fatal(err)
		}
		old[path] = &fstest.MapFile{Data: content}
	}
	if _, err := migrateWithFS(ctx, db, cfg, old); err != nil {
		t.Fatal(err)
	}

	p := func(n int) string { return bind(cfg.DatabaseDriver, n) }
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	user, workspace, repository := uuid.NewString(), uuid.NewString(), uuid.NewString()
	exec(`INSERT INTO registry_users (user_id, display_name, created_at, updated_at) VALUES (`+p(1)+`, 'Synthetic', 'now', 'now')`, user)
	exec(`INSERT INTO registry_workspaces (workspace_id, slug, display_name, created_by, created_at) VALUES (`+p(1)+`, 'oci-upgrade', 'Fixture', `+p(2)+`, 'now')`, workspace, user)
	exec(`INSERT INTO registry_repositories (repository_id, workspace_id, slug, display_name, created_by, created_at, updated_at, format)
		VALUES (`+p(1)+`, `+p(2)+`, 'images', 'Fixture', `+p(3)+`, 'now', 'now', 'oci')`, repository, workspace, user)

	subject := "sha256:" + strings.Repeat("a", 64)
	edge := fmt.Sprintf(`"subject":{"mediaType":%q,"digest":%q,"size":7}`, oci.MediaTypeOCIManifest, subject)
	seed := func(mediaType, document string) string {
		t.Helper()
		body := []byte(document)
		digest := fmt.Sprintf("sha256:%x", sha256.Sum256(body))
		exec(`INSERT INTO registry_oci_manifests (repository_id, workspace_id, digest, media_type, content, created_by, created_at_ms)
			VALUES (`+p(1)+`, `+p(2)+`, `+p(3)+`, `+p(4)+`, `+p(5)+`, `+p(6)+`, 17)`, repository, workspace, digest, mediaType, body, user)
		return digest
	}
	legacyType := strings.Repeat("a", 4200)
	legacyBody := fmt.Sprintf(`{"schemaVersion":2,%s,"artifactType":42,"config":{"mediaType":%q},"annotations":{"old":"kept"}}`, edge, legacyType)
	legacy := seed(oci.MediaTypeOCIManifest, legacyBody)
	malformedBody := `{"schemaVersion":2,` + edge + `} {}`
	malformed := seed(oci.MediaTypeOCIIndex, malformedBody)
	seed(oci.MediaTypeDockerList, `{"schemaVersion":2,"manifests":[],`+edge+`}`)
	seed(oci.MediaTypeOCIIndex, `{"schemaVersion":2,"manifests":[],"subject":{"digest":"invalid"}}`)
	for n := range 34 {
		seed(oci.MediaTypeOCIIndex, fmt.Sprintf(`{"schemaVersion":2,"manifests":[],%s,"artifactType":"alternate","annotations":{"n":%q}}`, edge, fmt.Sprint(n)))
	}

	content, err := fs.ReadFile(embeddedMigrations, last)
	if err != nil {
		t.Fatal(err)
	}
	old[last] = &fstest.MapFile{Data: content}
	report, err := migrateWithFS(ctx, db, cfg, old)
	if err != nil || len(report.AppliedVersions) != 1 || report.AppliedVersions[0] != ociReferrersVersion {
		t.Fatalf("apply OCI referrers migration: %+v, %v", report, err)
	}
	repos, err := repositories.New(db, cfg.DatabaseDriver)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store, err := storage.NewFileSystem(filepath.Join(root, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := oci.New(db, cfg.DatabaseDriver, repos, store, oci.Options{StagingDirectory: filepath.Join(root, "staging"), MaxBlobBytes: 1, MaxUploads: 1})
	if err != nil {
		t.Fatal(err)
	}
	assertLegacy := func() {
		t.Helper()
		for digest, document := range map[string]string{legacy: legacyBody, malformed: malformedBody} {
			var body []byte
			var created int64
			query := `SELECT content, created_at_ms FROM registry_oci_manifests WHERE repository_id = ` + p(1) + ` AND digest = ` + p(2)
			if err := db.QueryRowContext(ctx, query, repository, digest).Scan(&body, &created); err != nil || created != 17 || !bytes.Equal(body, []byte(document)) {
				t.Fatalf("legacy document %s changed: created=%d, err=%v", digest, created, err)
			}
		}
	}
	assertReferrers := func() {
		t.Helper()
		refs, next, err := service.ListReferrers(ctx, repository, subject, legacyType, "", 1)
		if err != nil || next != "" || len(refs) != 1 || refs[0].Digest != legacy ||
			refs[0].Size != len(legacyBody) || refs[0].ArtifactType != legacyType || refs[0].Annotations["old"] != "kept" {
			t.Fatalf("legacy descriptor: refs=%d next=%q err=%v", len(refs), next, err)
		}
		refs, next, err = service.ListReferrers(ctx, repository, subject, "", "", 100)
		if err != nil || next != "" || len(refs) != 35 {
			t.Fatalf("unfiltered legacy discovery: refs=%d next=%q err=%v", len(refs), next, err)
		}
	}
	assertLegacy()
	assertReferrers()

	engineFS, err := fs.Sub(old, dir)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := newMigrationProvider(db, cfg.DatabaseDriver, dialect, engineFS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(ctx, ociReferrersVersion-1); err != nil {
		t.Fatal(err)
	}
	assertLegacy()
	if _, err := provider.UpByOne(ctx); err != nil {
		t.Fatal(err)
	}
	assertReferrers()

	exec(`DELETE FROM registry_oci_manifests WHERE repository_id = `+p(1)+` AND digest = `+p(2), repository, legacy)
	refs, next, err := service.ListReferrers(ctx, repository, subject, legacyType, "", 1)
	if err != nil || next != "" || len(refs) != 0 {
		t.Fatalf("deleted referrer remained discoverable: refs=%d next=%q err=%v", len(refs), next, err)
	}
}
