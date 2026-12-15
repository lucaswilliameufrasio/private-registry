//go:build integration

package scim

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/migrations"
)

func TestSCIMAuthentikReconcilerThroughTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{DatabaseDriver: config.SQLite, DatabaseDSN: filepath.Join(dir, "scim.db"), DatabaseMaxOpenConns: 2}
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrations.Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	d := New(db, cfg.DatabaseDriver)
	const group = "a9168733-bda8-4e70-9168-64b4937707d1"
	sourceBearer, registryBearer := strings.Repeat("a", 32), strings.Repeat("b", 32)
	externalID := strings.Repeat("f", 64)
	var active, failing atomic.Bool
	active.Store(true)
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+sourceBearer {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if failing.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v3/core/groups/" + group + "/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"pk": group, "name": "Synthetic", "parents": []string{}, "children": []string{}, "users": []int{123},
			})
		case "/api/v3/core/users/123/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"pk": 123, "name": "Synthetic", "username": "synthetic", "uid": externalID, "type": "internal", "is_active": active.Load(),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer source.Close()
	if err := d.Configure(ctx, source.URL+"/application/o/registry/", time.Hour); err != nil {
		t.Fatal(err)
	}
	receiver, err := NewReceiver(d, strings.Repeat("c", 32), registryBearer, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	registry := httptest.NewTLSServer(http.HandlerFunc(receiver.Reconciliation))
	defer registry.Close()
	writeFixture := func(name string, value []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, value, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	sourceToken := writeFixture("source-token", []byte(sourceBearer))
	registryToken := writeFixture("snapshot-token", []byte(registryBearer))
	sourceCA := writeFixture("source-ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: source.Certificate().Raw}))
	registryCA := writeFixture("registry-ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: registry.Certificate().Raw}))
	run := func(wantSuccess bool, authentikCA string) {
		t.Helper()
		command := exec.CommandContext(ctx, "python3", "../../scripts/authentik-reconcile.py",
			"--authentik", source.URL, "--registry", registry.URL, "--group", group,
			"--authentik-token-file", sourceToken, "--snapshot-token-file", registryToken,
			"--authentik-ca-file", authentikCA, "--registry-ca-file", registryCA)
		if output, err := command.CombinedOutput(); (err == nil) != wantSuccess {
			t.Fatalf("reconcile result %v, want success %t: %s", err, wantSuccess, output)
		}
	}
	assertStatus := func(expected string) {
		t.Helper()
		var status string
		err := db.QueryRowContext(ctx, `SELECT u.status FROM registry_users u JOIN registry_scim_users s ON s.user_id = u.user_id
			WHERE s.external_id = ?`, externalID).Scan(&status)
		if err != nil || status != expected {
			t.Fatalf("managed user: status %q, want %q: %v", status, expected, err)
		}
	}
	run(true, sourceCA)
	assertStatus("active")
	failing.Store(true)
	run(false, sourceCA)
	assertStatus("active")
	health, err := d.Status(ctx)
	if err != nil || health.FailedSince == 0 || health.FailureCode != "source_unavailable" {
		t.Fatalf("source outage did not reach registry: %+v / %v", health, err)
	}
	active.Store(false)
	failing.Store(false)
	run(true, sourceCA)
	assertStatus("suspended")
	health, err = d.Status(ctx)
	if err != nil || !health.healthy() {
		t.Fatalf("complete recovery did not clear the outage: %+v / %v", health, err)
	}
	run(false, "")
	assertStatus("suspended")
	health, err = d.Status(ctx)
	if err != nil || health.FailureCode != "source_unavailable" {
		t.Fatalf("untrusted TLS source did not reach registry as unavailable: %+v / %v", health, err)
	}
}
