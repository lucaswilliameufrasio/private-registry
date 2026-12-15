//go:build integration && linux

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"private-registry/internal/auth"
	"private-registry/internal/config"
	"private-registry/internal/spikes/remotebackup"
	flocifixture "private-registry/internal/spikes/testinfra"
	pgfixture "private-registry/internal/testinfra"
)

// TestTotalLossRecoveryDrill exercises one private package and one local admin
// per engine. The backup bucket and operator custody survive; both source
// installations (including the PostgreSQL cluster itself) are disposable.
func TestTotalLossRecoveryDrill(t *testing.T) {
	for _, driver := range []config.DatabaseDriver{config.SQLite, config.Postgres} {
		t.Run(string(driver), func(t *testing.T) {
			testTotalLossRecovery(t, driver)
		})
	}
}

func testTotalLossRecovery(t *testing.T, driver config.DatabaseDriver) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("the native npm client is required:", err)
	}
	root, custody := t.TempDir(), t.TempDir()
	backup := recoveryDrillBucket(t, ctx, custody)
	source := newRecoveryDrillRegistry(t, ctx, filepath.Join(root, "source"), backup, driver)
	var sourcePG *pgfixture.Postgres
	if driver == config.Postgres {
		sourcePG = recoveryDrillPostgres(t, ctx, source)
	}
	source.mustRun("migrate")
	source.mustRun("init-master-key")
	adminID := strings.TrimSpace(source.mustRun("seed-admin"))
	escrow := filepath.Join(custody, "master.key")
	drillCopyFile(t, source.masterKey(), escrow)

	stopSource := source.serve()
	browser := source.browser()
	browser.login(auth.StageMFAEnrollment)
	seed, enrollmentStep := browser.enrollTOTP()
	defer clear(seed)
	workspace := browser.createWorkspace("recoverable")
	repositories := "/api/v1/workspaces/" + workspace + "/repositories"
	var repo struct {
		ID         string `json:"repository_id"`
		Visibility string `json:"visibility"`
	}
	browser.request(http.MethodPost, repositories, `{"slug":"npm","display_name":"Recovery npm","format":"npm"}`, http.StatusCreated, &repo)
	if repo.ID == "" || repo.Visibility != "private" {
		t.Fatal("the source did not create a private npm repository")
	}
	repository := repositories + "/" + repo.ID
	for _, role := range []string{"reader", "publisher"} {
		browser.request(http.MethodPut, repository+"/grants/"+adminID+"/"+role, "", http.StatusOK, nil)
	}
	browser.request(http.MethodPut, repository+"/npm/tag-managers/"+adminID, "", http.StatusOK, nil)
	writeToken := browser.issueToken(repository + "/npm-write-tokens")
	readToken := browser.issueToken(repository + "/personal-read-tokens")
	registryPath := "/npm/" + workspace + "/" + repo.ID + "/"
	source.publish(npm, registryPath, writeToken)
	baseline := source.install(npm, registryPath, readToken)

	snapshotEarliest := time.Now()
	source.mustRun("backup")
	t.Logf("backup online: %s", time.Since(snapshotEarliest).Round(time.Millisecond))
	afterSnapshot := browser.createWorkspace("after-backup")
	// Confirm the write was visible at the source before destroying it.
	browser.checkWorkspaces(workspace, afterSnapshot)

	loss := time.Now()
	stopSource()
	if sourcePG != nil {
		if err := sourcePG.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(source.root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(source.root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source directory still exists: %v", err)
	}
	recoveryStart := time.Now()
	t.Logf("source teardown: %s; snapshot age at loss at most %s (one later write demonstrated)",
		recoveryStart.Sub(loss).Round(time.Millisecond), loss.Sub(snapshotEarliest).Round(time.Millisecond))

	// The verifier gets neither a database DSN for either installation nor
	// the master key. For PostgreSQL it needs only the local pg_restore tool.
	verifier := newRecoveryDrillRegistry(t, ctx, filepath.Join(root, "verifier"), backup, config.SQLite)
	delete(verifier.env, "REGISTRY_MASTER_KEY_FILE")
	identityPath := filepath.Join(custody, "age.identity")
	wrongIdentity := filepath.Join(custody, "wrong-age.identity")
	drillWriteIdentity(t, wrongIdentity)
	verifier.mustFail("could not be decrypted with this identity", "verify-backup", "--identity", wrongIdentity)
	start := time.Now()
	verifier.mustRun("verify-backup", "--identity", identityPath)
	t.Logf("verify after loss: %s", time.Since(start).Round(time.Millisecond))

	target := newRecoveryDrillRegistry(t, ctx, filepath.Join(root, "target"), backup, driver)
	if driver == config.Postgres {
		recoveryDrillPostgres(t, ctx, target)
	}
	start = time.Now()
	target.mustRun("restore-backup", "--identity", identityPath)
	t.Logf("restore into empty destination: %s", time.Since(start).Round(time.Millisecond))
	// A backup taken from a running PostgreSQL installation carries its active
	// object-operation reservation. Release it with the documented recovery
	// command before serving the restored copy.
	if driver == config.Postgres {
		target.mustRun("recover-object-maintenance", "--confirm-stopped", target.activeOperationRun(t))
	}

	// Restoration can rebuild the database and objects without the master
	// key. A valid but unrelated master key cannot unlock the restored TOTP.
	target.mustRun("init-master-key")
	stopWrongKey := target.serve()
	wrongKeyBrowser := target.browser()
	wrongKeyBrowser.login(auth.StageMFAChallenge)
	code := drillFreshTOTP(t, ctx, seed, enrollmentStep)
	wrongKeyBrowser.request(http.MethodPost, "/api/v1/auth/mfa/challenge", code, http.StatusServiceUnavailable, nil)
	stopWrongKey()

	drillCopyFile(t, escrow, target.masterKey())
	stopTarget := target.serve()
	defer stopTarget()
	recovered := target.browser()
	recovered.login(auth.StageMFAChallenge)
	recovered.request(http.MethodGet, "/api/v1/workspaces", "", http.StatusForbidden, nil)
	var completion struct {
		Stage auth.Stage `json:"stage"`
	}
	recovered.request(http.MethodPost, "/api/v1/auth/mfa/challenge", drillFreshTOTP(t, ctx, seed, enrollmentStep), http.StatusOK, &completion)
	if completion.Stage != auth.StageAuthenticated {
		t.Fatalf("restored TOTP did not authenticate: stage=%q", completion.Stage)
	}
	recovered.checkWorkspaces(workspace)
	if installed := target.install(npm, registryPath, readToken); installed != baseline {
		t.Fatal("cold npm install after recovery differs from the source")
	}
	t.Logf("end-to-end recovery after source teardown (including negative probes and any TOTP wait): %s",
		time.Since(recoveryStart).Round(time.Millisecond))
}

func recoveryDrillPostgres(t *testing.T, ctx context.Context, registry *recoveryDrillRegistry) *pgfixture.Postgres {
	t.Helper()
	start := time.Now()
	pg, err := pgfixture.StartPostgres(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pg.Stop(); err != nil {
			t.Error(err)
		}
	})
	// The fixture uses trust on its private socket. Supplying a synthetic
	// password still matters: libpq must not fall back to the user's .pgpass.
	registry.env["REGISTRY_DATABASE_DSN"] = pg.DSN() + " password=recovery-drill-fixture"
	t.Logf("%s PostgreSQL provision: %s", filepath.Base(registry.root), time.Since(start).Round(time.Millisecond))
	return pg
}

func recoveryDrillBucket(t *testing.T, ctx context.Context, custody string) map[string]string {
	t.Helper()
	floci, err := flocifixture.StartFloci(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := floci.Stop(); err != nil {
			t.Error(err)
		}
	})
	waitForDrillHTTP(t, ctx, floci.Endpoint+"/health", http.StatusOK, nil)
	// Floci's fixture enables S3 auth with its built-in test account.
	const fixtureCredential = "test"
	client, err := remotebackup.NewClient(floci.Endpoint, fixtureCredential, fixtureCredential)
	if err != nil {
		t.Fatal(err)
	}
	const bucket = "recovery-drill"
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatal(err)
	}
	front := drillTLSProxy(t, floci.Endpoint)
	identity := drillWriteIdentity(t, filepath.Join(custody, "age.identity"))
	access := filepath.Join(custody, "backup-access")
	key := filepath.Join(custody, "backup-key")
	ca := filepath.Join(custody, "backup-ca.pem")
	drillWriteFile(t, access, []byte(fixtureCredential+"\n"))
	drillWriteFile(t, key, []byte(fixtureCredential+"\n"))
	drillWriteFile(t, ca, front.caPEM())
	return map[string]string{
		"REGISTRY_BACKUP_S3_ENDPOINT":               front.URL,
		"REGISTRY_BACKUP_S3_REGION":                 "us-east-1",
		"REGISTRY_BACKUP_S3_BUCKET":                 bucket,
		"REGISTRY_BACKUP_S3_PREFIX":                 "drill/backups",
		"REGISTRY_BACKUP_S3_ACCESS_KEY_ID_FILE":     access,
		"REGISTRY_BACKUP_S3_SECRET_ACCESS_KEY_FILE": key,
		"REGISTRY_BACKUP_S3_CA_FILE":                ca,
		"REGISTRY_BACKUP_S3_ALLOWED_NETWORKS":       "127.0.0.1/32",
		"REGISTRY_BACKUP_AGE_RECIPIENT":             identity.Recipient().String(),
	}
}

func drillWriteIdentity(t *testing.T, path string) *age.HybridIdentity {
	t.Helper()
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	drillWriteFile(t, path, fmt.Appendf(nil, "%s\n", identity))
	return identity
}
