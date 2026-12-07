//go:build linux && integration

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"
	"private-registry/internal/config"
	"private-registry/internal/npm"
	"private-registry/internal/repositories"
	"private-registry/internal/storage"
	"private-registry/internal/trustedpub"
)

func TestCINPMExamples(t *testing.T) {
	for _, command := range []string{"bash", "node", "npm"} {
		if _, err := exec.LookPath(command); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	fixture := newAuthHTTPFixture(t)
	var owner string
	if err := fixture.db.QueryRowContext(ctx, `SELECT user_id FROM registry_instance_admins`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	repos, err := repositories.New(fixture.db, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	if err := repos.EnableFormatCreation(repositories.FormatNPM); err != nil {
		t.Fatal(err)
	}
	workspace, err := fixture.workspaceService.CreateWorkspace(ctx, owner, "ci-npm", "CI npm")
	if err != nil {
		t.Fatal(err)
	}
	target, err := repos.CreateWithFormat(ctx, owner, workspace.ID, "ci-target", "CI target", repositories.FormatNPM)
	if err != nil {
		t.Fatal(err)
	}
	other, err := repos.CreateWithFormat(ctx, owner, workspace.ID, "ci-other", "CI other", repositories.FormatNPM)
	if err != nil {
		t.Fatal(err)
	}
	account, err := fixture.workspaceService.CreateServiceAccount(ctx, owner, workspace.ID, "synthetic CI")
	if err != nil {
		t.Fatal(err)
	}
	// The identity can publish to both. Its token is still limited to target.
	for _, repository := range []string{target.ID, other.ID} {
		if _, err := repos.GrantRepositoryRole(ctx, owner, workspace.ID, repository, account.UserID, repositories.GrantPublisher); err != nil {
			t.Fatal(err)
		}
		if _, err := repos.GrantNPMTagManager(ctx, owner, workspace.ID, repository, account.UserID); err != nil {
			t.Fatal(err)
		}
	}
	static, err := repos.IssueNPMWriteToken(ctx, account.UserID, workspace.ID, target.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	stage := filepath.Join(root, "stage")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	objects, err := storage.NewFileSystem(filepath.Join(root, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	reservations, err := npm.NewReservationService(fixture.db, repos, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	receipts, err := npm.NewReceiptService(fixture.db, repos, config.SQLite, objects, npm.ReceiptOptions{
		StagingDirectory: stage, MaxConcurrent: 2,
		Limits: npm.ArchiveLimits{MaxCompressedBytes: 1 << 20, MaxUncompressedBytes: 1 << 20, MaxEntries: 20, MaxManifestBytes: 4096},
	})
	if err != nil {
		t.Fatal(err)
	}

	var handler http.Handler
	var origin, identity string
	requestCredential := uuid.NewString()
	local := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ci-oidc" {
			if r.Method != http.MethodGet || r.URL.Query().Get("audience") != origin ||
				r.URL.Query().Get("existing") != "1" || r.Header.Get("Authorization") != "Bearer "+requestCredential {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"value": identity})
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(local.Close)
	origin = "https://" + local.Listener.Addr().String()
	issuer := newFakeGitHubOIDC(t)
	identity = issuer.token(t, map[string]any{"aud": origin, "ref": "refs/tags/v1.0.0", "environment": "registry-release"})
	issuerClient := issuer.server.Client()
	issuerClient.Timeout = 5 * time.Second
	trusted, err := trustedpub.New(fixture.db, config.SQLite, repos, issuer.server.URL, origin, issuerClient)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trusted.CreatePublisher(ctx, owner, workspace.ID, target.ID, account.UserID, "octo/app", "refs/tags/v*", "registry-release"); err != nil {
		t.Fatal(err)
	}
	handler, err = NewHandler(NewHealth(fixture.db), fixture.service, fixture.workspaceService, repos, fixture.artifactService, AuthHTTPConfig{
		CanonicalOrigin: origin, AssetOrigin: authTestAssetOrigin, TrustedPublishing: trusted,
		NPMReservations: reservations, NPMReceipts: receipts, NPMReadProtocol: true,
		NPMWriteProtocol: &NPMWriteProtocolConfig{StagingDirectory: stage, MaxDocumentBytes: 2 << 20, MaxArchiveBytes: 1 << 20, MaxConcurrent: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	local.StartTLS()
	ca := filepath.Join(root, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: local.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	examples := filepath.Join("..", "..", "examples", "ci")
	helper, err := os.ReadFile(filepath.Join(examples, "private-registry-publish.mjs"))
	if err != nil {
		t.Fatal(err)
	}
	oidcArgs := []string{"ACTIONS_ID_TOKEN_REQUEST_URL=" + origin + "/ci-oidc?existing=1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=" + requestCredential}
	staticArgs := []string{"REGISTRY_NPM_WRITE_TOKEN=" + static.Bearer}
	tests := []struct {
		name, workflow, repository, failure string
		env                                 []string
	}{
		{"github", "github-npm-oidc.yml", target.ID, "", oidcArgs},
		{"github-replay", "github-npm-oidc.yml", target.ID, "Troca no registry: HTTP 401", oidcArgs},
		{"gitea", "gitea-npm-token.yml", target.ID, "", staticArgs},
		{"gitea-outside-scope", "gitea-npm-token.yml", other.ID, "npm publish falhou", staticArgs},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			project := t.TempDir()
			data, err := os.ReadFile(filepath.Join(examples, test.workflow))
			if err != nil {
				t.Fatal(err)
			}
			var workflow struct {
				Jobs map[string]struct {
					Steps []struct{ Run string }
				}
			}
			if err := yaml.Unmarshal(data, &workflow); err != nil {
				t.Fatal(err)
			}
			script := workflow.Jobs["publish"].Steps
			if len(script) != 2 || script[1].Run == "" {
				t.Fatal("expected checkout and publication steps")
			}
			if err := os.Mkdir(filepath.Join(project, ".ci"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(project, ".ci", "private-registry-publish.mjs"), helper, 0o600); err != nil {
				t.Fatal(err)
			}
			manifest := fmt.Sprintf(`{"name":"@fixture/%s","version":"1.0.0","scripts":{"prepack":"exit 19","prepare":"exit 19","prepublishOnly":"exit 19"}}`, test.name)
			if err := os.WriteFile(filepath.Join(project, "package.json"), []byte(manifest), 0o600); err != nil {
				t.Fatal(err)
			}
			const projectCredential = "synthetic-project-credential"
			const environmentCredential = "synthetic-environment-credential"
			authKey := fmt.Sprintf("//%s/npm/%s/%s/:_authToken=", local.Listener.Addr(), workspace.ID, test.repository)
			badConfig := filepath.Join(t.TempDir(), "adverse-npmrc")
			for filename, contents := range map[string]string{
				filepath.Join(project, ".npmrc"): "@fixture:registry=" + origin + "/misconfigured/\n" + authKey + projectCredential + "\n",
				badConfig:                        authKey + environmentCredential + "\n",
			} {
				if err := os.WriteFile(filename, []byte(contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			command := exec.CommandContext(ctx, "bash", "-e", "-c", script[1].Run)
			command.Dir = project
			command.Env = append([]string{
				"PATH=" + os.Getenv("PATH"), "HOME=" + project, "TMPDIR=" + project,
				"NODE_EXTRA_CA_CERTS=" + ca, "NPM_CONFIG_GLOBALCONFIG=" + badConfig,
				"npm_config_userconfig=" + badConfig, "npm_config_offline=true", "npm_config_dry_run=true",
				"NPM_CONFIG_IGNORE_SCRIPTS=false",
				"PRIVATE_REGISTRY_NPM_AUTH=" + environmentCredential,
				"REGISTRY_ORIGIN=" + origin, "REGISTRY_WORKSPACE_ID=" + workspace.ID,
				"REGISTRY_REPOSITORY_ID=" + test.repository,
			}, test.env...)
			output, err := command.CombinedOutput()
			for _, credential := range []string{identity, requestCredential, static.Bearer, "prnw_", projectCredential, environmentCredential} {
				if strings.Contains(string(output), credential) {
					t.Fatal("publication leaked a credential")
				}
			}
			if test.failure == "" && err != nil {
				t.Fatalf("publication failed: %v\n%s", err, output)
			}
			if test.failure != "" && (err == nil || !strings.Contains(string(output), test.failure)) {
				t.Fatalf("expected %q, got %v\n%s", test.failure, err, output)
			}
			var versions int
			if err := fixture.db.QueryRowContext(ctx, `
				SELECT COUNT(*) FROM registry_npm_versions v
				JOIN registry_npm_packages p ON p.package_id = v.package_id
				WHERE v.repository_id = ? AND p.name = ?`,
				test.repository, "@fixture/"+test.name).Scan(&versions); err != nil {
				t.Fatal(err)
			}
			if (test.failure == "" && versions != 1) || (test.failure != "" && versions != 0) {
				t.Fatalf("unexpected published version count: %d", versions)
			}
		})
	}
}
