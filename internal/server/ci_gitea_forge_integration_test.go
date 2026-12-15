//go:build linux && integration

package server

import (
	"context"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"private-registry/internal/config"
	"private-registry/internal/npm"
	"private-registry/internal/repositories"
	"private-registry/internal/storage"
)

func TestGiteaNPMTagPublish(t *testing.T) {
	gitea, runner := os.Getenv("TEST_GITEA_BIN"), os.Getenv("TEST_ACT_RUNNER_BIN")
	if gitea == "" || runner == "" {
		t.Skip("use scripts/test-gitea-npm-local.sh with the official binaries")
	}
	if !filepath.IsAbs(gitea) || !filepath.IsAbs(runner) {
		t.Fatal("provide absolute Gitea and act_runner paths")
	}
	interfaces, err := net.Interfaces()
	giteaMust(t, err)
	if len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("the forge test requires a network namespace with loopback only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	root := t.TempDir()
	registry := newGiteaNPMRegistry(t, ctx, root)
	forge := startGiteaNPMForge(t, ctx, root, gitea, runner, registry.ca)
	const api = "/repos/fixture/release/actions"
	forge.request(http.MethodPost, "/user/repos", map[string]any{
		"name": "release", "private": true, "default_branch": "main",
	}, 201)
	forge.request(http.MethodPatch, "/repos/fixture/release", map[string]any{
		"has_actions": true,
	}, 200)
	forge.request(http.MethodPut, api+"/secrets/REGISTRY_NPM_WRITE_TOKEN",
		map[string]string{"data": registry.token}, 201, 204)
	for name, value := range map[string]string{
		"REGISTRY_ORIGIN":        registry.origin,
		"REGISTRY_WORKSPACE_ID":  registry.workspace,
		"REGISTRY_REPOSITORY_ID": registry.target,
	} {
		forge.request(http.MethodPost, api+"/variables/"+name, map[string]string{"value": value}, 201, 204)
	}

	project := filepath.Join(root, "release")
	giteaMust(t, os.Mkdir(project, 0o700))
	for destination, example := range map[string]string{
		".gitea/workflows/publish.yml":     "gitea-npm-token.yml",
		".ci/private-registry-publish.mjs": "private-registry-publish.mjs",
	} {
		data, err := os.ReadFile(filepath.Join("..", "..", "examples", "ci", example))
		giteaMust(t, err)
		giteaMust(t, os.MkdirAll(filepath.Join(project, filepath.Dir(destination)), 0o700))
		giteaWrite(t, filepath.Join(project, destination), string(data))
	}
	git := func(args ...string) string {
		return forge.command(project, "git", args...)
	}
	git("init", "-b", "main")
	git("config", "user.name", "Synthetic publisher")
	git("config", "user.email", "fixture@example.invalid")
	git("remote", "add", "origin", forge.origin+"/fixture/release.git")
	git("add", ".")
	git("commit", "-m", "Install release workflow without a package")
	forge.push(project, "refs/heads/main")
	forge.checkPrivateCheckout()
	forge.startRunner()

	for _, release := range []struct {
		tag, version, repository         string
		runStatus, httpStatus, published int
	}{
		{"v1.0.0", "1.0.0", registry.target, 1, 201, 1},
		{"v1.0.1", "1.0.1", registry.other, 2, 401, 0},
	} {
		if release.repository == registry.other {
			forge.request(http.MethodPut, api+"/variables/REGISTRY_REPOSITORY_ID",
				map[string]string{"value": release.repository}, 200, 204)
		}
		giteaWrite(t, filepath.Join(project, "package.json"),
			fmt.Sprintf(`{"name":"@fixture/forge-release","version":%q}`, release.version))
		git("add", "package.json")
		git("commit", "-m", "Release "+release.version)
		sha := git("rev-parse", "HEAD")
		git("tag", "-a", release.tag, "-m", "Synthetic release "+release.version)
		forge.push(project, "refs/tags/"+release.tag)
		forge.waitForRun(release.tag, sha, git("rev-parse", release.tag), release.runStatus)

		select {
		case upload := <-registry.uploads:
			if upload.repository != release.repository || upload.status != release.httpStatus {
				t.Fatalf("%s unexpected npm PUT: repository=%s HTTP %d", release.tag, upload.repository, upload.status)
			}
			if !upload.sameToken {
				t.Fatalf("%s: npm did not send the original scoped token", release.tag)
			}
			t.Logf("%s npm PUT with the same scoped token: HTTP %d", release.tag, upload.status)
		default:
			t.Fatalf("%s finished without a registry npm PUT", release.tag)
		}
		var count int
		giteaMust(t, registry.countVersion(ctx, release.repository, release.version, &count))
		if count != release.published {
			t.Fatalf("%s: expected %d persisted versions, got %d", release.tag, release.published, count)
		}
		t.Logf("%s versions persisted: %d", release.tag, count)
	}
	forge.checkRunCount(2)
	t.Log("Exactly two tag runs; the branch push created no run")
}

type giteaNPMUpload struct {
	repository string
	status     int
	sameToken  bool
}

type giteaNPMResponse struct {
	http.ResponseWriter
	status int
}

func (response *giteaNPMResponse) Unwrap() http.ResponseWriter {
	return response.ResponseWriter
}

func (response *giteaNPMResponse) WriteHeader(status int) {
	response.status = status
	response.ResponseWriter.WriteHeader(status)
}

type giteaNPMRegistry struct {
	origin, ca, token, workspace, target, other string
	uploads                                     chan giteaNPMUpload
	countVersion                                func(context.Context, string, string, *int) error
}

func newGiteaNPMRegistry(t *testing.T, ctx context.Context, root string) giteaNPMRegistry {
	t.Helper()
	fixture := newAuthHTTPFixture(t)
	var owner string
	giteaMust(t, fixture.db.QueryRowContext(ctx, `SELECT user_id FROM registry_instance_admins`).Scan(&owner))
	repos, err := repositories.New(fixture.db, config.SQLite)
	giteaMust(t, err)
	giteaMust(t, repos.EnableFormatCreation(repositories.FormatNPM))
	workspace, err := fixture.workspaceService.CreateWorkspace(ctx, owner, "forge-npm", "Forge npm")
	giteaMust(t, err)
	target, err := repos.CreateWithFormat(ctx, owner, workspace.ID, "target", "Target", repositories.FormatNPM)
	giteaMust(t, err)
	other, err := repos.CreateWithFormat(ctx, owner, workspace.ID, "other", "Other", repositories.FormatNPM)
	giteaMust(t, err)
	account, err := fixture.workspaceService.CreateServiceAccount(ctx, owner, workspace.ID, "Synthetic forge publisher")
	giteaMust(t, err)
	// The identity has the same role at both destinations. Only the token scope differs.
	for _, repository := range []string{target.ID, other.ID} {
		_, err := repos.GrantRepositoryRole(ctx, owner, workspace.ID, repository, account.UserID, repositories.GrantPublisher)
		giteaMust(t, err)
		_, err = repos.GrantNPMTagManager(ctx, owner, workspace.ID, repository, account.UserID)
		giteaMust(t, err)
	}
	token, err := repos.IssueNPMWriteToken(ctx, account.UserID, workspace.ID, target.ID, time.Hour)
	giteaMust(t, err)
	stage := filepath.Join(root, "stage")
	giteaMust(t, os.Mkdir(stage, 0o700))
	objects, err := storage.NewFileSystem(filepath.Join(root, "objects"))
	giteaMust(t, err)
	reservations, err := npm.NewReservationService(fixture.db, repos, config.SQLite)
	giteaMust(t, err)
	receipts, err := npm.NewReceiptService(fixture.db, repos, config.SQLite, objects, npm.ReceiptOptions{
		StagingDirectory: stage, MaxConcurrent: 1,
		Limits: npm.ArchiveLimits{MaxCompressedBytes: 1 << 20, MaxUncompressedBytes: 1 << 20, MaxEntries: 20, MaxManifestBytes: 4096},
	})
	giteaMust(t, err)
	uploads := make(chan giteaNPMUpload, 4)
	var handler http.Handler
	local := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || !strings.HasPrefix(r.URL.Path, "/npm/"+workspace.ID+"/") {
			handler.ServeHTTP(w, r)
			return
		}
		response := &giteaNPMResponse{ResponseWriter: w, status: http.StatusOK}
		handler.ServeHTTP(response, r)
		repository, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/npm/"+workspace.ID+"/"), "/")
		sameToken := r.Header.Get("Authorization") == "Bearer "+token.Bearer
		select {
		case uploads <- giteaNPMUpload{repository: repository, status: response.status, sameToken: sameToken}:
		default:
			t.Error("unexpected additional npm uploads")
		}
	}))
	t.Cleanup(local.Close)
	origin := "https://" + local.Listener.Addr().String()
	handler, err = NewHandler(NewHealth(fixture.db), fixture.service, fixture.workspaceService, repos, fixture.artifactService, AuthHTTPConfig{
		CanonicalOrigin: origin, AssetOrigin: authTestAssetOrigin,
		NPMReservations: reservations, NPMReceipts: receipts, NPMReadProtocol: true,
		NPMWriteProtocol: &NPMWriteProtocolConfig{StagingDirectory: stage, MaxDocumentBytes: 2 << 20, MaxArchiveBytes: 1 << 20, MaxConcurrent: 1},
	})
	giteaMust(t, err)
	local.StartTLS()
	ca := filepath.Join(root, "ca.pem")
	giteaWrite(t, ca, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: local.Certificate().Raw})))
	return giteaNPMRegistry{
		origin: origin, ca: ca, token: token.Bearer, workspace: workspace.ID, target: target.ID, other: other.ID, uploads: uploads,
		countVersion: func(ctx context.Context, repository, version string, count *int) error {
			return fixture.db.QueryRowContext(ctx, `
				SELECT COUNT(*) FROM registry_npm_versions v
				JOIN registry_npm_packages p ON p.package_id = v.package_id
				WHERE v.repository_id = ? AND p.name = '@fixture/forge-release' AND v.version = ?`,
				repository, version).Scan(count)
		},
	}
}
