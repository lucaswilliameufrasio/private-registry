//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/repositories"
	"private-registry/internal/workspaces"
)

const ociToolsRoot = "/tmp/opencode/private-registry-oci-tools"

type ociServeFixture struct {
	ctx        context.Context
	root       string
	db         *sql.DB
	host       string
	caPath     string
	owner      string
	workspace  string
	repository string
	reference  string
	write      string
	read       string
}

// startOCIServe runs the real serve command with OCI enabled behind a local
// TLS front and prepares one repository with a write and a read token.
func startOCIServe(t *testing.T) ociServeFixture {
	t.Helper()
	return startOCIServeWithTLSListener(t, nil)
}

func startOCIServeWithTLSListener(t *testing.T, tlsListener net.Listener) ociServeFixture {
	t.Helper()
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	upstream, err := url.Parse("http://" + address)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	proxyServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Forwarded-Proto", "https")
		proxy.ServeHTTP(w, r)
	}))
	if tlsListener != nil {
		if err := proxyServer.Listener.Close(); err != nil {
			t.Fatal(err)
		}
		proxyServer.Listener = tlsListener
	}
	proxyServer.StartTLS()
	t.Cleanup(proxyServer.Close)
	t.Setenv("REGISTRY_DATA_DIR", filepath.Join(root, "data"))
	t.Setenv("REGISTRY_DATABASE_DRIVER", "sqlite")
	t.Setenv("REGISTRY_MASTER_KEY_FILE", filepath.Join(keys, "master.key"))
	t.Setenv("REGISTRY_CANONICAL_ORIGIN", proxyServer.URL)
	t.Setenv("REGISTRY_ASSET_ORIGIN", "https://assets.example")
	t.Setenv("REGISTRY_TRUSTED_PROXIES", "127.0.0.1")
	t.Setenv("REGISTRY_LISTEN_ADDRESS", address)
	t.Setenv("REGISTRY_EXPERIMENTAL_OCI", "true")
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	t.Cleanup(cancel)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := run(ctx, []string{"migrate"}, logger); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, []string{"init-master-key"}, logger); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	owner := uuid.NewString()
	if _, err := db.ExecContext(ctx, `INSERT INTO registry_users (user_id, display_name, created_at, updated_at) VALUES (?, 'Synthetic owner', 'now', 'now')`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO registry_instance_admins (user_id, granted_at) VALUES (?, 'now')`, owner); err != nil {
		t.Fatal(err)
	}
	workspaceService, err := workspaces.New(db, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := workspaceService.CreateWorkspace(ctx, owner, "oci-serve", "OCI serve")
	if err != nil {
		t.Fatal(err)
	}
	repos, err := repositories.New(db, config.SQLite)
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
	writeToken, err := repos.IssueOCIWriteToken(ctx, owner, workspace.ID, repository.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	readToken, err := repos.IssuePersonalReadToken(ctx, owner, workspace.ID, repository.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	serverCtx, stop := context.WithCancel(ctx)
	result := make(chan error, 1)
	go func() { result <- run(serverCtx, []string{"serve"}, logger) }()
	t.Cleanup(func() {
		stop()
		if err := <-result; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("stop server: %v", err)
		}
		_ = db.Close()
	})
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	for {
		response, err := client.Get("http://" + address + "/readyz")
		if err == nil {
			ready := response.StatusCode == http.StatusNoContent
			_ = response.Body.Close()
			if ready {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("server did not become ready")
		case <-time.After(20 * time.Millisecond):
		}
	}
	caPath := filepath.Join(root, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxyServer.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(proxyServer.URL, "https://")
	reference := host + "/" + workspace.ID + "/" + repository.ID + "/team/artifact"

	return ociServeFixture{ctx: ctx, root: root, db: db, host: host, caPath: caPath, owner: owner, workspace: workspace.ID, repository: repository.ID, reference: reference, write: writeToken.Bearer, read: readToken.Bearer}
}

// TestExperimentalOCIServeRealClientJourney pushes and pulls with the real
// ORAS client through the real serve command behind a local TLS front. The
// fixture prepares the user, grants and tokens directly; it does not cover the
// administrative journey or any recovery path.
func TestExperimentalOCIServeRealClientJourney(t *testing.T) {
	oras := filepath.Join(ociToolsRoot, "oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatalf("ORAS fixture is missing; run make setup-oci: %v", err)
	}
	fixture := startOCIServe(t)
	ctx, root, db, caPath, reference := fixture.ctx, fixture.root, fixture.db, fixture.caPath, fixture.reference
	repositoryID := fixture.repository
	writeBearer, readBearer := fixture.write, fixture.read
	source := filepath.Join(root, "source")
	if err := os.Mkdir(source, 0o700); err != nil {
		t.Fatal(err)
	}
	// Larger than a single small request so the client exercises its normal
	// blob upload path.
	payload := bytes.Repeat([]byte("synthetic oci artifact payload\n"), 40000)
	if err := os.WriteFile(filepath.Join(source, "artifact.bin"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	runORAS := func(dir, token string, wantSuccess bool, args ...string) string {
		t.Helper()
		command := exec.CommandContext(ctx, oras, args...)
		command.Dir = dir
		command.Stdin = strings.NewReader(token)
		// No Docker configuration, credential helper or proxy is inherited.
		command.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + root, "DOCKER_CONFIG=" + filepath.Join(root, "empty-docker-config"), "HTTP_PROXY=http://127.0.0.1:9", "HTTPS_PROXY=http://127.0.0.1:9", "NO_PROXY=127.0.0.1,localhost"}
		output, err := command.CombinedOutput()
		text := string(output)
		for _, credential := range []string{token, readBearer, writeBearer} {
			if credential != "" {
				text = strings.ReplaceAll(text, credential, "[redacted]")
				text = strings.ReplaceAll(text, base64.StdEncoding.EncodeToString([]byte("token:"+credential)), "[redacted]")
			}
		}
		if wantSuccess && err != nil {
			t.Fatalf("oras %s failed: %v output=%s", args[0], err, text)
		}
		if !wantSuccess && err == nil {
			t.Fatalf("oras %s unexpectedly succeeded: %s", args[0], text)
		}
		return text
	}
	credentials := []string{"--ca-file", caPath, "--username", "token", "--password-stdin"}

	runORAS(source, readBearer, false, append([]string{"push", reference + ":denied", "artifact.bin:application/octet-stream"}, credentials...)...)
	runORAS(source, "prow_"+uuid.NewString()+"."+strings.Repeat("A", 43), false, append([]string{"push", reference + ":denied", "artifact.bin:application/octet-stream"}, credentials...)...)
	runORAS(source, writeBearer, true, append([]string{"push", reference + ":v1", "artifact.bin:application/octet-stream"}, credentials...)...)

	var tagged, blobs int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM registry_oci_tags WHERE repository_id = ? AND image_name = 'team/artifact'`, repositoryID).Scan(&tagged); err != nil || tagged != 1 {
		t.Fatalf("tags after push: count=%d err=%v", tagged, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM registry_oci_blobs WHERE repository_id = ?`, repositoryID).Scan(&blobs); err != nil || blobs < 2 {
		t.Fatalf("blobs after push: count=%d err=%v", blobs, err)
	}

	destination := filepath.Join(root, "destination")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	runORAS(destination, readBearer, true, append([]string{"pull", reference + ":v1"}, credentials...)...)
	pulled, err := os.ReadFile(filepath.Join(destination, "artifact.bin"))
	if err != nil || !bytes.Equal(pulled, payload) {
		t.Fatalf("pulled artifact differs: %v", err)
	}
	if tags := runORAS(destination, readBearer, true, append([]string{"repo", "tags", reference}, credentials...)...); strings.TrimSpace(tags) != "v1" {
		t.Fatalf("tag listing through the client: %q", tags)
	}
	// Retagging through the client and pulling by the new tag.
	runORAS(destination, writeBearer, true, append([]string{"tag", reference + ":v1", "stable"}, credentials...)...)
	again := filepath.Join(root, "again")
	if err := os.Mkdir(again, 0o700); err != nil {
		t.Fatal(err)
	}
	runORAS(again, readBearer, true, append([]string{"pull", reference + ":stable"}, credentials...)...)
	if pulled, err := os.ReadFile(filepath.Join(again, "artifact.bin")); err != nil || !bytes.Equal(pulled, payload) {
		t.Fatalf("artifact pulled by the new tag differs: %v", err)
	}
	runORAS(destination, "", false, "pull", "--ca-file", caPath, reference+":v1")
	const artifactType = "application/vnd.example.attestation"
	if err := os.WriteFile(filepath.Join(source, "attestation.txt"), []byte("synthetic attestation"), 0o600); err != nil {
		t.Fatal(err)
	}
	runORAS(source, writeBearer, true, append([]string{"attach", "--artifact-type", artifactType, reference + ":v1", "attestation.txt:text/plain"}, credentials...)...)
	discover := func(ref, read string) {
		t.Helper()
		output := runORAS(source, read, true, append([]string{"discover", "--distribution-spec", "v1.1-referrers-api", "--artifact-type", artifactType, "--format", "json", "--depth", "1", ref}, credentials...)...)
		if !strings.Contains(output, artifactType) {
			t.Fatalf("ORAS did not discover the attachment: %s", output)
		}
	}
	discover(reference+":v1", readBearer)

	repos, err := repositories.New(db, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	if err := repos.EnableFormatCreation(repositories.FormatOCI); err != nil {
		t.Fatal(err)
	}
	copyRepo, err := repos.CreateWithFormat(ctx, fixture.owner, fixture.workspace, "copies", "Copies", repositories.FormatOCI)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []repositories.GrantRole{repositories.GrantReader, repositories.GrantPublisher} {
		if _, err := repos.GrantRepositoryRole(ctx, fixture.owner, fixture.workspace, copyRepo.ID, fixture.owner, role); err != nil {
			t.Fatal(err)
		}
	}
	copyWrite, err := repos.IssueOCIWriteToken(ctx, fixture.owner, fixture.workspace, copyRepo.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	copyRef := fixture.host + "/" + fixture.workspace + "/" + copyRepo.ID + "/team/copy:v1"
	// ORAS only attempts mount when both credential options match. Supply
	// the distinct repository-scoped tokens as test-only HTTP headers.
	basicHeader := func(token string) string {
		return "Authorization:Basic " + base64.StdEncoding.EncodeToString([]byte("token:"+token))
	}
	runORAS(source, copyWrite.Bearer, true, "copy", "--recursive",
		"--from-ca-file", caPath, "--from-header", basicHeader(readBearer),
		"--to-ca-file", caPath, "--to-header", basicHeader(copyWrite.Bearer),
		reference+":v1", copyRef)
	discover(copyRef, copyWrite.Bearer)
	var mounted int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM registry_audit_events WHERE action = 'oci_blob.mounted' AND target_id LIKE ?`, copyRepo.ID+"@%").Scan(&mounted); err != nil || mounted == 0 {
		t.Fatalf("ORAS copy did not exercise mount: count=%d err=%v", mounted, err)
	}
	if entries, err := os.ReadDir(filepath.Join(root, "data", "oci-staging")); err != nil || len(entries) != 0 {
		t.Fatalf("OCI staging not empty after the journey: %d %v", len(entries), err)
	}
}

// TestExperimentalOCIServeDockerJourney pushes and pulls a locally built image
// with the Docker CLI and a local rootless daemon, on the daemon's loopback.
func TestExperimentalOCIServeDockerJourney(t *testing.T) {
	if os.Getenv("OCI_TEST_DOCKER") != "1" {
		t.Skip("set OCI_TEST_DOCKER=1 to exercise the Docker daemon")
	}
	if expectedNetwork := os.Getenv(ociDockerChild); expectedNetwork != "" {
		sendOCIDockerListener(t, expectedNetwork)
		return
	}
	client := localOCIDocker(t)
	if os.Getenv(ociDockerIsolated) != "1" {
		client.runIsolated(t)
		return
	}
	// Docker's existing loopback policy accepts the fixture's local test
	// certificate. The listener serves TLS only, with no HTTP fallback.
	fixture := startOCIServeWithTLSListener(t, client.loopbackListener(t))
	docker := client.journey(t, fixture)
	// A one-layer image built without any network access.
	layerDir := filepath.Join(fixture.root, "layer")
	if err := os.Mkdir(layerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := "synthetic-" + uuid.NewString()
	if err := os.WriteFile(filepath.Join(layerDir, "marker.txt"), []byte(marker), 0o644); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(fixture.root, "layer.tar")
	if output, err := exec.CommandContext(fixture.ctx, "tar", "-C", layerDir, "-cf", archive, "marker.txt").CombinedOutput(); err != nil {
		t.Fatalf("tar: %v %s", err, output)
	}
	image := fixture.host + "/" + strings.SplitN(fixture.reference, "/", 2)[1] + "-docker:v1"
	docker("", "import", archive, image)
	imagePresent := true
	t.Cleanup(func() {
		if imagePresent {
			client.cleanup(t, "rmi", image)
		}
	})

	docker(fixture.read, "login", fixture.host, "--username", "token", "--password-stdin")
	output, err := client.run(fixture.ctx, "", "push", image)
	if err == nil || !strings.Contains(string(output), "denied") {
		t.Fatalf("docker push with read token did not return an authorization denial: %v", err)
	}
	docker(fixture.write, "login", fixture.host, "--username", "token", "--password-stdin")
	docker("", "push", image)
	var tagged int
	if err := fixture.db.QueryRowContext(fixture.ctx, `SELECT COUNT(*) FROM registry_oci_tags WHERE repository_id = ? AND tag = 'v1'`, fixture.repository).Scan(&tagged); err != nil || tagged != 1 {
		t.Fatalf("tag after docker push: count=%d err=%v", tagged, err)
	}
	docker("", "rmi", image)
	imagePresent = false
	docker(fixture.read, "login", fixture.host, "--username", "token", "--password-stdin")
	docker("", "pull", image)
	imagePresent = true
	container := strings.TrimSpace(docker("", "create", "--pull=never", "--network=none", image, "/marker.txt"))
	t.Cleanup(func() {
		client.cleanup(t, "rm", container)
	})
	extracted := docker("", "cp", container+":/marker.txt", "-")
	if !strings.Contains(extracted, marker) {
		t.Fatal("pulled image does not contain the pushed layer")
	}
}
