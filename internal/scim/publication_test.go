package scim

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"private-registry/internal/artifacts"
	"private-registry/internal/gomod"
	"private-registry/internal/repositories"
	"private-registry/internal/storage"
)

func prepareUploadRetirement(t *testing.T, ctx context.Context, d *Directory, repos *repositories.Service, workspace, genericRepo, owner, managed string) func() {
	t.Helper()
	objects, err := storage.NewFileSystem(filepath.Join(t.TempDir(), "objects"))
	if err != nil {
		t.Fatal(err)
	}
	generic, err := artifacts.New(d.db, d.driver, repos, objects, artifacts.Options{MaxUploadBytes: 1024, MaxConcurrentUploads: 1})
	if err != nil {
		t.Fatal(err)
	}
	grantPublisher := func(repo, actor string) {
		t.Helper()
		if _, err := repos.GrantRepositoryRole(ctx, owner, workspace, repo, actor, repositories.GrantPublisher); err != nil {
			t.Fatal(err)
		}
	}
	grantPublisher(genericRepo, managed)
	grantPublisher(genericRepo, owner)
	payload := []byte("synthetic")
	digest := sha256.Sum256(payload)
	request := artifacts.StartUploadRequest{
		Collection: "scim-fixture", Version: "v1", Path: "data.txt", ContentType: "text/plain",
		Size: int64(len(payload)), SHA256: hex.EncodeToString(digest[:]),
	}
	// A quota of exactly one file ensures that the old receipt stops counting.
	if _, err := repos.SetLogicalQuotaPolicy(ctx, owner, workspace, genericRepo, 0, &request.Size); err != nil {
		t.Fatal(err)
	}
	startGeneric := func(actor string) artifacts.UploadSession {
		t.Helper()
		session, err := generic.StartUpload(ctx, actor, workspace, genericRepo, request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := generic.ReceiveUpload(ctx, actor, workspace, genericRepo, session.ID, bytes.NewReader(payload)); err != nil {
			t.Fatal(err)
		}
		return session
	}
	oldDraft := startGeneric(managed)

	goRepo, err := repos.CreateWithFormat(ctx, owner, workspace, "scim-go", "Go review fixture", repositories.FormatGo)
	if err != nil {
		t.Fatal(err)
	}
	grantPublisher(goRepo.ID, managed)
	if _, err := repos.GrantGoReviewer(ctx, owner, workspace, goRepo.ID, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := repos.SetGoReviewPolicy(ctx, owner, workspace, goRepo.ID, 0, true); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(t.TempDir(), "go-staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	modules, err := gomod.NewService(d.db, d.driver, repos, objects, gomod.Options{
		StagingDirectory: staging, MaxZipBytes: 1 << 20, MaxFiles: 10, MaxConcurrent: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	const modulePath, version = "example.com/private/scim", "v1.0.0"
	mod := "module " + modulePath + "\n\ngo 1.26\n"
	var archive bytes.Buffer
	zipWriter := zip.NewWriter(&archive)
	for name, contents := range map[string]string{"go.mod": mod, "scim.go": "package scim\n"} {
		entry, err := zipWriter.Create(modulePath + "@" + version + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(entry, contents); err != nil {
			t.Fatal(err)
		}
	}
	if err := zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	zipDigest := sha256.Sum256(archive.Bytes())
	goRequest := gomod.ReservationRequest{
		ModulePath: modulePath, Version: version, ModBytes: []byte(mod), SourceTime: time.Now().UTC().Truncate(time.Second),
		ZipSHA256: hex.EncodeToString(zipDigest[:]), ZipSize: int64(archive.Len()),
	}
	receiveGo := func() gomod.Reservation {
		t.Helper()
		reservation, err := modules.ReservePublication(ctx, managed, workspace, goRepo.ID, goRequest)
		if err != nil {
			t.Fatal(err)
		}
		if err := modules.ReceiveReservation(ctx, managed, workspace, goRepo.ID, reservation.ID, bytes.NewReader(archive.Bytes())); err != nil {
			t.Fatal(err)
		}
		return reservation
	}
	oldGo := receiveGo()
	return func() {
		t.Helper()
		if _, err := generic.Publish(ctx, managed, workspace, genericRepo, oldDraft.ArtifactVersionID); !errors.Is(err, artifacts.ErrVersionIncomplete) {
			t.Fatalf("old generic draft still publishable: %v", err)
		}
		if err := d.write(ctx, func(tx transaction) error {
			var status, sha string
			var invalidated int
			if err := tx.row(`SELECT status, recovery_invalidated, object_sha256 FROM registry_generic_upload_sessions WHERE upload_session_id = $1`, oldDraft.ID).Scan(&status, &invalidated, &sha); err != nil {
				return err
			}
			if status != "rejected" || invalidated != 1 || sha != request.SHA256 {
				t.Fatalf("old generic receipt: %q, invalidated=%d, digest=%q", status, invalidated, sha)
			}
			var verified, held int
			if err := tx.row(`SELECT status, recovery_invalidated, object_verified, review_hold FROM registry_go_upload_sessions WHERE upload_session_id = $1`, oldGo.ID).Scan(&status, &invalidated, &verified, &held); err != nil {
				return err
			}
			if status != "rejected" || invalidated != 1 || verified != 1 || held != 1 {
				t.Fatalf("old Go receipt: %q, invalidated=%d, verified=%d, held=%d", status, invalidated, verified, held)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		next := startGeneric(owner)
		if next.ArtifactVersionID == oldDraft.ArtifactVersionID {
			t.Fatal("generic upload reused the invalidated generation")
		}
		if value, err := generic.Publish(ctx, owner, workspace, genericRepo, next.ArtifactVersionID); err != nil || len(value.Files) != 1 {
			t.Fatalf("publish replacement generic draft: %+v / %v", value, err)
		}
		if _, err := generic.StartUpload(ctx, owner, workspace, genericRepo, request); !errors.Is(err, artifacts.ErrVersionConflict) {
			t.Fatalf("published generic label could be reserved again: %v", err)
		}
		if err := modules.PublishReservation(ctx, managed, workspace, goRepo.ID, oldGo.ID); !errors.Is(err, gomod.ErrReservationUnavailable) {
			t.Fatalf("old Go receipt still publishable: %v", err)
		}
		newGo := receiveGo()
		if newGo.ID == oldGo.ID {
			t.Fatal("Go upload reused the invalidated reservation")
		}
		if err := modules.ApproveReservation(ctx, owner, workspace, goRepo.ID, newGo.ID); err != nil {
			t.Fatal(err)
		}
		if err := modules.PublishReservation(ctx, managed, workspace, goRepo.ID, newGo.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := modules.ReservePublication(ctx, managed, workspace, goRepo.ID, goRequest); !errors.Is(err, gomod.ErrVersionExists) {
			t.Fatalf("published Go version could be reserved again: %v", err)
		}
	}
}
