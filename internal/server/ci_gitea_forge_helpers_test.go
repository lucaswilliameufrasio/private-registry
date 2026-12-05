//go:build linux && integration

package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type giteaNPMForge struct {
	t                                        *testing.T
	ctx                                      context.Context
	dir, runner, runnerDir, origin, password string
	env                                      []string
	db                                       *sql.DB
	client                                   *http.Client
}

func startGiteaNPMForge(t *testing.T, ctx context.Context, root, gitea, runner, ca string) *giteaNPMForge {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	giteaMust(t, err)
	addr := listener.Addr().(*net.TCPAddr)
	giteaMust(t, listener.Close())
	dir := filepath.Join(root, "forge")
	runnerDir := filepath.Join(root, "runner")
	home := filepath.Join(root, "home")
	for _, path := range []string{dir, runnerDir, home} {
		giteaMust(t, os.Mkdir(path, 0o700))
	}
	f := &giteaNPMForge{
		t: t, ctx: ctx, dir: dir, runner: runner, runnerDir: runnerDir,
		origin: "http://" + addr.String(), password: uuid.NewString(),
		client: &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		env: []string{
			"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + root, "GOMAXPROCS=2",
			"GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "NPM_CONFIG_GLOBALCONFIG=/dev/null",
		},
	}
	dbPath := filepath.Join(dir, "gitea.db")
	config := filepath.Join(dir, "app.ini")
	giteaWrite(t, config, fmt.Sprintf(`
APP_NAME = Synthetic local forge
[server]
HTTP_ADDR = 127.0.0.1
HTTP_PORT = %d
ROOT_URL = %s/
DISABLE_SSH = true
APP_DATA_PATH = %s
[database]
DB_TYPE = sqlite3
PATH = %s
[security]
INSTALL_LOCK = true
[service]
DISABLE_REGISTRATION = true
[actions]
ENABLED = true
DEFAULT_ACTIONS_URL = self
`, addr.Port, f.origin, filepath.Join(dir, "data"), dbPath))
	giteaArgs := []string{"--work-path", dir, "--config", config}
	f.start(dir, gitea, slices.Concat(giteaArgs, []string{"web"}), "gitea")
	f.until(25*time.Second, "Gitea readiness", func() bool {
		status, err := f.status(http.MethodGet, "/api/v1/version", nil, false)
		return err == nil && status == 200
	})
	f.command(dir, gitea, slices.Concat(giteaArgs, []string{"admin", "user", "create", "--username", "fixture",
		"--password", f.password, "--email", "fixture@example.invalid", "--admin"})...)
	registration := f.command(dir, gitea, slices.Concat(giteaArgs, []string{"actions", "generate-runner-token"})...)
	giteaWrite(t, filepath.Join(runnerDir, "runner.yml"), fmt.Sprintf(`
runner:
  capacity: 1
  env_file: unused-runner-settings
  timeout: 45s
  fetch_interval: 500ms
  envs:
    NODE_EXTRA_CA_CERTS: %q
  labels:
    - registry-publisher:host
cache:
  enabled: false
container:
  docker_host: "-"
`, ca))
	f.command(runnerDir, runner, "--config", "runner.yml", "register", "--no-interactive",
		"--instance", f.origin, "--token", registration, "--name", "local-npm-runner", "--labels", "registry-publisher:host")
	f.db, err = sql.Open("sqlite", "file:"+dbPath+"?mode=ro&_pragma=busy_timeout(2000)")
	giteaMust(t, err)
	t.Cleanup(func() { _ = f.db.Close() })
	return f
}

func (f *giteaNPMForge) startRunner() {
	f.t.Helper()
	f.start(f.runnerDir, f.runner, []string{"--config", "runner.yml", "daemon"}, "act-runner")
}

func (f *giteaNPMForge) start(dir, binary string, args []string, name string) {
	f.t.Helper()
	log, err := os.OpenFile(filepath.Join(dir, name+".log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	giteaMust(f.t, err)
	defer log.Close()
	cmd := exec.CommandContext(f.ctx, binary, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, f.env, log, log
	giteaMust(f.t, cmd.Start())
	f.t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if f.t.Failed() {
			data, _ := os.ReadFile(log.Name())
			// Do not dump job lines or URLs. These markers locate the failure without credentials.
			for _, marker := range []string{"Starting new runner daemon", "Listening on", "Success - Main Fetch release source",
				"Failure - Main Fetch release source", "Success - Main Publish with repository-scoped token",
				"Failure - Main Publish with repository-scoped token", "npm publish concluído", "npm publish falhou",
				"Cannot connect to the Docker daemon", "permission denied", "x509: certificate", "authentication failed",
				"could not read Username", "Connection refused", "Bad Request"} {
				if strings.Contains(string(data), marker) {
					f.t.Logf("%s: %s", name, marker)
				}
			}
		}
	})
}

func (f *giteaNPMForge) command(dir, binary string, args ...string) string {
	f.t.Helper()
	cmd := exec.CommandContext(f.ctx, binary, args...)
	cmd.Dir, cmd.Env = dir, f.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Only log stderr for Git commands without an Authorization header.
		if binary == "git" && !slices.Contains(args, "push") {
			f.t.Logf("git: %s", out)
		}
		f.t.Fatalf("%s %s failed: %v", filepath.Base(binary), args[0], err)
	}
	return strings.TrimSpace(string(out))
}

func (f *giteaNPMForge) push(project, ref string) {
	f.t.Helper()
	basic := base64.StdEncoding.EncodeToString([]byte("fixture:" + f.password))
	f.command(project, "git", "-c", "http.followRedirects=false", "-c", "http.extraHeader=Authorization: Basic "+basic,
		"push", "origin", ref)
}

func (f *giteaNPMForge) checkPrivateCheckout() {
	f.t.Helper()
	path := "/fixture/release.git/info/refs?service=git-upload-pack"
	status, err := f.status(http.MethodGet, path, nil, false)
	giteaMust(f.t, err)
	if status != 401 && status != 403 && status != 404 {
		f.t.Fatalf("private Git fetch unexpectedly returned HTTP %d without a token", status)
	}
	f.t.Logf("Unauthenticated Git fetch: HTTP %d", status)
}

func (f *giteaNPMForge) request(method, path string, body any, expected ...int) {
	f.t.Helper()
	status, err := f.status(method, "/api/v1"+path, body, true)
	giteaMust(f.t, err)
	if !slices.Contains(expected, status) {
		f.t.Fatalf("Gitea %s %s: expected HTTP %v, got %d", method, path, expected, status)
	}
}

func (f *giteaNPMForge) status(method, path string, body any, authenticated bool) (int, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	request, err := http.NewRequestWithContext(f.ctx, method, f.origin+path, strings.NewReader(string(data)))
	if err != nil {
		return 0, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if authenticated {
		request.SetBasicAuth("fixture", f.password)
	}
	response, err := f.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	return response.StatusCode, err
}

func (f *giteaNPMForge) waitForRun(tag, sha, tagObject string, expected int) {
	f.t.Helper()
	ref := "refs/tags/" + tag
	var id int64
	var event, commit string
	var runStatus, jobStatus int
	f.until(35*time.Second, "terminal run for "+ref, func() bool {
		err := f.db.QueryRowContext(f.ctx, `
			SELECT r.id, r.event, r.commit_sha, r.status, j.status
			FROM action_run r JOIN action_run_job j ON j.run_id = r.id
			WHERE r.ref = ? AND j.job_id = 'publish'`, ref).Scan(&id, &event, &commit, &runStatus, &jobStatus)
		if errors.Is(err, sql.ErrNoRows) {
			return false
		}
		giteaMust(f.t, err)
		// Gitea 1.27 persists success/failure/cancelled/skipped as 1 through 4.
		return runStatus >= 1 && runStatus <= 4 && jobStatus >= 1 && jobStatus <= 4
	})
	if event != "push" || (commit != sha && commit != tagObject) || runStatus != expected || jobStatus != expected {
		f.describeTask(id)
		f.t.Fatalf("Gitea run %d ref=%s event=%s sha=%s run=%d job=%d; expected statuses %d",
			id, ref, event, commit, runStatus, jobStatus, expected)
	}
	var runnerName string
	giteaMust(f.t, f.db.QueryRowContext(f.ctx, `
		SELECT r.name FROM action_runner r JOIN action_task t ON t.runner_id = r.id
		JOIN action_run_job j ON t.job_id = j.id
		WHERE j.run_id = ? AND j.job_id = 'publish'`, id).Scan(&runnerName))
	if runnerName != "local-npm-runner" {
		f.t.Fatalf("Gitea run %d assigned to unexpected runner %q", id, runnerName)
	}
	f.t.Logf("Gitea run %d: push %s sha=%s, runner=%s, publish status=%d", id, ref, commit, runnerName, jobStatus)
}

func (f *giteaNPMForge) describeTask(runID int64) {
	f.t.Helper()
	var taskID int64
	var logFile string
	err := f.db.QueryRowContext(f.ctx, `
		SELECT t.id, t.log_filename FROM action_task t JOIN action_run_job j ON t.job_id = j.id
		WHERE j.run_id = ? ORDER BY t.id DESC LIMIT 1`, runID).Scan(&taskID, &logFile)
	if err != nil {
		f.t.Logf("read task log location: %v", err)
		return
	}
	f.t.Logf("Gitea task %d log: %s", taskID, logFile)
	if !filepath.IsLocal(logFile) {
		return
	}
	cmd := exec.CommandContext(f.ctx, "zstd", "-dc", filepath.Join(f.dir, "data", "actions_log", logFile))
	cmd.Dir, cmd.Env = f.dir, f.env
	data, err := cmd.Output()
	if err != nil {
		f.t.Logf("read compressed task log: %v", err)
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "Authorization") || strings.Contains(line, "prnw_") {
			continue
		}
		for _, marker := range []string{"fatal:", "Error:", "error:", "npm error", "npm ERR!", "Exit prior",
			"Failure -", "npm publish falhou", "no such file", "not found", "Cannot connect"} {
			if strings.Contains(line, marker) {
				f.t.Logf("Gitea task %d: %s", taskID, line)
				break
			}
		}
	}
}

func (f *giteaNPMForge) checkRunCount(expected int) {
	f.t.Helper()
	var count int
	giteaMust(f.t, f.db.QueryRowContext(f.ctx, "SELECT COUNT(*) FROM action_run").Scan(&count))
	if count != expected {
		f.t.Fatalf("expected %d tag runs and no branch run; got %d runs total", expected, count)
	}
}

func (f *giteaNPMForge) until(timeout time.Duration, description string, ready func() bool) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for !ready() {
		select {
		case <-ctx.Done():
			f.t.Fatalf("timeout waiting for %s", description)
		case <-ticker.C:
		}
	}
}

func giteaMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func giteaWrite(t *testing.T, path, contents string) {
	t.Helper()
	giteaMust(t, os.WriteFile(path, []byte(contents), 0o600))
}
