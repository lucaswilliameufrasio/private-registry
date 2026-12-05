//go:build integration && linux && !cgo && (amd64 || arm64)

package sandbox

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Invoked in the registry-side namespace by testdata/postgres-veth.sh.
func TestPostgresToolsEgress(t *testing.T) {
	host := os.Getenv("EGRESS_POSTGRES_ALLOWED")
	if host == "" {
		t.Skip("run testdata/postgres-veth.sh to provision the isolated PostgreSQL fixture")
	}
	deniedHost := os.Getenv("EGRESS_POSTGRES_DENIED")
	if net.ParseIP(host) == nil || net.ParseIP(deniedHost) == nil || host == deniedHost {
		t.Fatal("expected two distinct numeric PostgreSQL fixture addresses")
	}
	if os.Getenv("REGISTRY_EGRESS_ALLOWLIST") == "" {
		t.Fatal("PostgreSQL fixture requires an explicit allowlist")
	}

	archive := filepath.Join(t.TempDir(), "fixture.dump")
	if err := Enter(); err != nil {
		t.Fatal(err)
	}
	run := func(host, database, tool string, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, tool, append([]string{
			"--host", host, "--port", "5432", "--username", "postgres", "--no-password", "--dbname", database,
		}, args...)...)
		command.Env = []string{localTools, "LC_ALL=C", "PGPASSWORD=egress-fixture", "PGCONNECT_TIMEOUT=2",
			"PGSSLMODE=disable", "PGGSSENCMODE=disable", "PGPASSFILE=/dev/null"}
		output, err := command.CombinedOutput()
		return string(output), err
	}
	dump := []string{"--format=custom", "--no-owner", "--no-acl", "--file", archive}
	restore := []string{"--single-transaction", "--exit-on-error", "--no-owner", "--no-acl", archive}
	if output, err := run(host, "source_fixture", "pg_dump", dump...); err != nil {
		t.Fatalf("pg_dump at listed address: %v\n%s", err, output)
	}
	file, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	var magic [5]byte
	_, err = io.ReadFull(file, magic[:])
	file.Close()
	if err != nil || string(magic[:]) != "PGDMP" {
		t.Fatalf("pg_dump did not produce a custom archive: %v", err)
	}
	if output, err := run(host, "restore_fixture", "pg_restore", restore...); err != nil {
		t.Fatalf("pg_restore at listed address: %v\n%s", err, output)
	}
	t.Log("pg_dump created a custom archive; pg_restore completed at the listed TCP endpoint")
	if output, err := run(deniedHost, "source_fixture", "pg_dump", "--file", archive+".denied"); err == nil || !strings.Contains(output, "timeout expired") {
		t.Fatalf("pg_dump at omitted address: expected libpq timeout, got %v\n%s", err, output)
	}
	if output, err := run(deniedHost, "denied_fixture", "pg_restore", restore...); err == nil || !strings.Contains(output, "timeout expired") {
		t.Fatalf("pg_restore at omitted address: expected libpq timeout, got %v\n%s", err, output)
	}
	t.Log("both tools timed out at the omitted address of the same PostgreSQL server")
}
