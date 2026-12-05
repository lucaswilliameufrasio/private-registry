//go:build linux

package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"
	"private-registry/internal/artifacts"
	"private-registry/internal/auth"
	"private-registry/internal/bootstrap"
	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/fullbackup"
	"private-registry/internal/migrations"
	"private-registry/internal/npm"
	"private-registry/internal/objectmaint"
	"private-registry/internal/repositories"
	"private-registry/internal/secrets"
	"private-registry/internal/storage"
	"private-registry/internal/workspaces"
)

const capacitySeedPackages = 32

type npmCapacityFixture struct {
	handler              http.Handler
	base, reader, writer string
	backup               func(context.Context) (fullbackup.Report, error)
}

func newNPMCapacityFixture(b *testing.B, ctx context.Context) npmCapacityFixture {
	b.Helper()
	root := b.TempDir()
	cfg := config.Config{DataDir: filepath.Join(root, "data"), DatabaseDriver: config.SQLite, DatabaseMaxOpenConns: 4}
	cfg.DatabaseDSN = filepath.Join(cfg.DataDir, "registry.sqlite")
	db, err := database.Open(ctx, cfg)
	capacityCheck(b, err)
	b.Cleanup(func() { capacityCheck(b, db.Close()) })
	_, err = migrations.Migrate(ctx, db, cfg)
	capacityCheck(b, err)
	_, err = bootstrap.CreateFirstAdmin(ctx, db, config.SQLite, bootstrap.AdminInput{
		LoginName: authTestLogin, DisplayName: "Capacity fixture", Email: "capacity@example.invalid",
		Password: []byte(authTestPassword), OperatorLabel: "capacity-fixture",
	})
	capacityCheck(b, err)
	var owner string
	capacityCheck(b, db.QueryRowContext(ctx, `SELECT user_id FROM registry_instance_admins`).Scan(&owner))
	keyDir := filepath.Join(root, "keys")
	capacityCheck(b, os.Mkdir(keyDir, 0o700))
	keyPath := filepath.Join(keyDir, "master.key")
	capacityCheck(b, secrets.InitializeMasterKey(keyPath, cfg.DataDir))
	key, err := secrets.LoadMasterKeyFile(keyPath, cfg.DataDir)
	capacityCheck(b, err)
	b.Cleanup(key.Destroy)
	authService, err := auth.New(db, config.SQLite, &key)
	capacityCheck(b, err)
	workspacesService, err := workspaces.New(db, config.SQLite)
	capacityCheck(b, err)
	workspace, err := workspacesService.CreateWorkspace(ctx, owner, "npm-capacity", "npm capacity")
	capacityCheck(b, err)
	repositoriesService, err := repositories.New(db, config.SQLite)
	capacityCheck(b, err)
	repo := uuid.NewString()
	_, err = db.ExecContext(ctx, `INSERT INTO registry_repositories
		(repository_id, workspace_id, slug, display_name, created_by, created_at, updated_at, format)
		VALUES (?, ?, 'npm', 'npm', ?, 'now', 'now', 'npm')`, repo, workspace.ID, owner)
	capacityCheck(b, err)
	for _, role := range []repositories.GrantRole{repositories.GrantReader, repositories.GrantPublisher} {
		_, err = repositoriesService.GrantRepositoryRole(ctx, owner, workspace.ID, repo, owner, role)
		capacityCheck(b, err)
	}
	_, err = repositoriesService.GrantNPMTagManager(ctx, owner, workspace.ID, repo, owner)
	capacityCheck(b, err)
	readToken, err := repositoriesService.IssuePersonalReadToken(ctx, owner, workspace.ID, repo, time.Hour)
	capacityCheck(b, err)
	writeToken, err := repositoriesService.IssueNPMWriteToken(ctx, owner, workspace.ID, repo, time.Hour)
	capacityCheck(b, err)

	objects, err := storage.NewFileSystem(filepath.Join(cfg.DataDir, "objects"))
	capacityCheck(b, err)
	stage := filepath.Join(root, "npm-stage")
	capacityCheck(b, os.Mkdir(stage, 0o700))
	reservations, err := npm.NewReservationService(db, repositoriesService, config.SQLite)
	capacityCheck(b, err)
	receipts, err := npm.NewReceiptService(db, repositoriesService, config.SQLite, objects, npm.ReceiptOptions{
		StagingDirectory: stage, MaxConcurrent: 2,
		Limits: npm.ArchiveLimits{MaxCompressedBytes: 1 << 20, MaxUncompressedBytes: 1 << 20, MaxEntries: 20, MaxManifestBytes: 4096},
	})
	capacityCheck(b, err)
	artifactService, err := artifacts.New(db, config.SQLite, repositoriesService, objects, artifacts.Options{
		MaxUploadBytes: 1 << 20, MaxConcurrentUploads: 2,
	})
	capacityCheck(b, err)
	handler, err := NewHandler(NewHealth(db), authService, workspacesService, repositoriesService, artifactService, AuthHTTPConfig{
		CanonicalOrigin: authTestOrigin, AssetOrigin: authTestAssetOrigin,
		NPMReservations: reservations, NPMReceipts: receipts, NPMReadProtocol: true,
		NPMWriteProtocol: &NPMWriteProtocolConfig{StagingDirectory: stage, MaxDocumentBytes: 2 << 20, MaxArchiveBytes: 1 << 20, MaxConcurrent: 2},
	})
	capacityCheck(b, err)
	identity, err := age.GenerateX25519Identity()
	capacityCheck(b, err)
	return npmCapacityFixture{
		handler: handler, base: "/npm/" + workspace.ID + "/" + repo, reader: readToken.Bearer, writer: writeToken.Bearer,
		backup: func(ctx context.Context) (fullbackup.Report, error) {
			var report fullbackup.Report
			err := objectmaint.WithSourceLock(ctx, cfg, false, func(ctx context.Context) error {
				result, err := fullbackup.Run(ctx, fullbackup.Options{
					DB: db, Driver: config.SQLite, Store: objects,
					Bucket: newCapacityBackupBucket(), Recipient: identity.Recipient(),
					Staging: filepath.Join(root, "backup-stage"), Retain: 1,
				})
				report = result
				return err
			})
			return report, err
		},
	}
}

type capacityPackage struct {
	name              string
	tarball, document []byte
}

func makeCapacityPackage(b *testing.B, name string, payload []byte) capacityPackage {
	b.Helper()
	manifest := fmt.Appendf(nil, `{"name":%q,"version":"1.0.0"}`, name)
	var content bytes.Buffer
	gz, err := gzip.NewWriterLevel(&content, gzip.BestSpeed)
	capacityCheck(b, err)
	archive := tar.NewWriter(gz)
	for _, file := range []struct {
		name string
		data []byte
	}{{"package/package.json", manifest}, {"package/payload.bin", payload}} {
		capacityCheck(b, archive.WriteHeader(&tar.Header{Name: file.name, Mode: 0o600, Size: int64(len(file.data))}))
		_, err := archive.Write(file.data)
		capacityCheck(b, err)
	}
	capacityCheck(b, archive.Close())
	capacityCheck(b, gz.Close())
	document, err := json.Marshal(map[string]any{
		"_id": name, "name": name,
		"versions":     map[string]json.RawMessage{"1.0.0": manifest},
		"dist-tags":    map[string]string{"latest": "1.0.0"},
		"_attachments": map[string]any{name + ".tgz": map[string]any{"data": base64.StdEncoding.EncodeToString(content.Bytes()), "length": content.Len()}},
	})
	capacityCheck(b, err)
	return capacityPackage{name: name, tarball: content.Bytes(), document: document}
}

func (f npmCapacityFixture) request(ctx context.Context, method, path, token string, body io.Reader) *httptest.ResponseRecorder {
	request := httptest.NewRequestWithContext(ctx, method, authTestOrigin+path, body)
	request.TLS = &tls.ConnectionState{}
	request.RemoteAddr = "192.0.2.10:54321"
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	f.handler.ServeHTTP(testDeadlineResponse{ResponseRecorder: response}, request)
	return response
}

func (f npmCapacityFixture) publish(ctx context.Context, pkg capacityPackage) error {
	response := f.request(ctx, http.MethodPut, f.base+"/"+pkg.name, f.writer, bytes.NewReader(pkg.document))
	if response.Code != http.StatusCreated {
		return capacityHTTPError{"publish", pkg.name, response.Code}
	}
	return nil
}

func (f npmCapacityFixture) read(ctx context.Context, pkg capacityPackage) error {
	response := f.request(ctx, http.MethodGet, f.base+"/"+pkg.name, f.reader, nil)
	if response.Code != http.StatusOK {
		return capacityHTTPError{"metadata", pkg.name, response.Code}
	}
	var metadata struct {
		Tags     map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			Dist struct {
				Tarball string
			}
		}
	}
	if err := json.Unmarshal(response.Body.Bytes(), &metadata); err != nil {
		return fmt.Errorf("metadata %s: %w", pkg.name, err)
	}
	path, ok := strings.CutPrefix(metadata.Versions["1.0.0"].Dist.Tarball, authTestOrigin)
	if !ok || !strings.HasPrefix(path, f.base+"/-/tarballs/") || metadata.Tags["latest"] != "1.0.0" {
		return fmt.Errorf("metadata %s: invalid latest tag or tarball URL", pkg.name)
	}
	response = f.request(ctx, http.MethodGet, path, f.reader, nil)
	if response.Code != http.StatusOK {
		return capacityHTTPError{"tarball", pkg.name, response.Code}
	}
	if !bytes.Equal(response.Body.Bytes(), pkg.tarball) {
		return fmt.Errorf("tarball %s: contents differ", pkg.name)
	}
	return nil
}

type capacityHTTPError struct {
	stage, name string
	status      int
}

func (err capacityHTTPError) Error() string {
	return fmt.Sprintf("%s %s: HTTP %d", err.stage, err.name, err.status)
}

type capacitySample struct {
	start, end time.Time
	err        error
}

type capacityBackupRun struct {
	start, end time.Time
	report     fullbackup.Report
	err        error
}

// Each iteration represents one publication per writer. Use -benchtime=Nx
// to keep catalog growth identical across scenarios. Readers run until the
// final writer finishes, then drain any in-flight reads.
func BenchmarkNPMCapacity(b *testing.B) {
	for _, workers := range []int{1, 2} {
		b.Run(fmt.Sprintf("%dp-%dr/baseline", workers, workers), func(b *testing.B) {
			benchmarkNPMCapacity(b, workers, false)
		})
		b.Run(fmt.Sprintf("%dp-%dr/full-backup", workers, workers), func(b *testing.B) {
			benchmarkNPMCapacity(b, workers, true)
		})
	}
}

func benchmarkNPMCapacity(b *testing.B, workers int, withBackup bool) {
	const maxPublicationsPerWriter = 200
	if b.N > maxPublicationsPerWriter {
		b.Fatalf("use a fixed -benchtime=Nx with N <= %d", maxPublicationsPerWriter)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	fixture := newNPMCapacityFixture(b, ctx)
	payload := make([]byte, 256<<10)
	_, err := rand.NewChaCha8([32]byte{1}).Read(payload)
	capacityCheck(b, err)
	seeds := make([]capacityPackage, capacitySeedPackages)
	for index := range seeds {
		seeds[index] = makeCapacityPackage(b, fmt.Sprintf("seed-%03d", index), payload)
		capacityCheck(b, fixture.publish(ctx, seeds[index]))
		capacityCheck(b, fixture.read(ctx, seeds[index]))
	}
	// Build one document per publisher. Additional iterations change the package
	// name, but preserve payload size and publish a new object each time.
	publications := make([]capacityPackage, workers*b.N)
	for index := range publications {
		publications[index] = makeCapacityPackage(b, fmt.Sprintf("publish-%07d", index), payload[:64<<10])
	}

	start := make(chan struct{})
	backupDone := make(chan capacityBackupRun, 1)
	if withBackup {
		go func() {
			<-start
			began := time.Now()
			report, err := fixture.backup(ctx)
			backupDone <- capacityBackupRun{began, time.Now(), report, err}
		}()
	}
	publishes := make([]capacitySample, len(publications))
	reads := make([][]capacitySample, workers)
	stopReads := make(chan struct{})
	var writers, readers sync.WaitGroup
	for worker := range workers {
		writers.Go(func() {
			<-start
			for index := range b.N {
				slot := worker*b.N + index
				began := time.Now()
				err := fixture.publish(ctx, publications[slot])
				publishes[slot] = capacitySample{began, time.Now(), err}
				if ctx.Err() != nil {
					return
				}
			}
		})
		readers.Go(func() {
			<-start
			for index := 0; ctx.Err() == nil; index++ {
				began := time.Now()
				err := fixture.read(ctx, seeds[(worker+index)%len(seeds)])
				reads[worker] = append(reads[worker], capacitySample{began, time.Now(), err})
				select {
				case <-stopReads:
					return
				default:
				}
			}
		})
	}
	b.ResetTimer()
	close(start)
	writers.Wait()
	close(stopReads)
	readers.Wait()
	b.StopTimer()
	var backup capacityBackupRun
	if withBackup {
		backup = <-backupDone
		capacityCheck(b, backup.err)
		if backup.report.ObjectsUploaded < len(seeds) || backup.report.DatabaseBytes == 0 {
			b.Fatal("backup did not include the seeded objects and database")
		}
		b.ReportMetric(float64(backup.end.Sub(backup.start))/float64(time.Millisecond), "backup_ms")
		b.ReportMetric(float64(backup.report.ObjectsUploaded), "backup_objects")
		b.ReportMetric(float64(backup.report.DatabaseBytes), "backup_db_B")
	}
	capacityCheck(b, ctx.Err())
	reportCapacitySamples(b, "publish", publishes, backup)
	reportCapacitySamples(b, "read", slices.Concat(reads...), backup)
	b.ReportMetric(0, "ns/op")
	for index, sample := range publishes {
		if sample.err == nil {
			capacityCheck(b, fixture.read(ctx, publications[index]))
		}
	}
}

func reportCapacitySamples(b *testing.B, kind string, samples []capacitySample, backup capacityBackupRun) {
	b.Helper()
	all := make([]time.Duration, 0, len(samples))
	var during []time.Duration
	var failures, overlap, overlapFailures int
	statuses := make(map[int]int)
	for _, sample := range samples {
		overlaps := !backup.start.IsZero() && sample.start.Before(backup.end) && sample.end.After(backup.start)
		if overlaps {
			overlap++
		}
		if sample.err != nil {
			// HTTP failures are workload outcomes. Invalid successful responses
			// (corrupt bytes or metadata) invalidate the measurement.
			httpErr, ok := sample.err.(capacityHTTPError)
			if !ok {
				b.Fatal(sample.err)
			}
			failures++
			statuses[httpErr.status]++
			if overlaps {
				overlapFailures++
			}
			continue
		}
		elapsed := sample.end.Sub(sample.start)
		all = append(all, elapsed)
		if !backup.start.IsZero() && !sample.start.Before(backup.start) && !sample.end.After(backup.end) {
			during = append(during, elapsed)
		}
	}
	for status, count := range statuses {
		b.ReportMetric(float64(count), fmt.Sprintf("%s_http_%d_n", kind, status))
	}
	b.ReportMetric(float64(failures), kind+"_errors")
	b.ReportMetric(float64(len(all)), kind+"_n")
	b.ReportMetric(float64(len(all))/b.Elapsed().Seconds(), kind+"/s")
	reportLatency := func(label string, durations []time.Duration) {
		slices.Sort(durations)
		for _, percentile := range []int{50, 95, 99} {
			rank := (len(durations)*percentile + 99) / 100
			metric := fmt.Sprintf("%s_p%d_ms", label, percentile)
			b.ReportMetric(float64(durations[rank-1])/float64(time.Millisecond), metric)
		}
	}
	if len(all) != 0 {
		reportLatency(kind, all)
	}
	if !backup.start.IsZero() {
		b.ReportMetric(float64(overlap), kind+"_overlap_n")
		b.ReportMetric(float64(overlapFailures), kind+"_overlap_errors")
		b.ReportMetric(float64(len(during)), kind+"_during_n")
		if len(during) != 0 {
			reportLatency(kind+"_during", during)
		}
	}
}

func capacityCheck(b *testing.B, err error) {
	b.Helper()
	if err != nil {
		b.Fatal(err)
	}
}
