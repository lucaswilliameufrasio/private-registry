//go:build integration && linux

package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/postgreslock"
	"private-registry/internal/testinfra"
)

func TestPostgresServeExcludesOtherDataDirectoriesAndStopsOnSessionLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	fixture, err := testinfra.StartPostgres(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fixture.Stop(); err != nil {
			t.Error(err)
		}
	})
	t.Setenv("REGISTRY_DATABASE_DRIVER", "postgres")
	t.Setenv("REGISTRY_DATABASE_DSN", fixture.DSN())
	t.Setenv("REGISTRY_DATABASE_MAX_OPEN_CONNS", "2")
	t.Setenv("REGISTRY_CANONICAL_ORIGIN", "https://registry.example")
	t.Setenv("REGISTRY_ASSET_ORIGIN", "https://assets.example")
	t.Setenv("REGISTRY_TRUSTED_PROXIES", "127.0.0.1")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	firstAddress := configurePostgresServeInstance(t, ctx, logger)
	if err := run(ctx, []string{"migrate"}, logger); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REGISTRY_DATABASE_MAX_OPEN_CONNS", "1")
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()

	serve := func(address string) (context.CancelFunc, <-chan error) {
		serverCtx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		result := make(chan error, 1)
		go func() {
			defer close(done)
			result <- run(serverCtx, []string{"serve"}, logger)
		}()
		t.Cleanup(func() {
			stop()
			<-done
		})
		startup, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		for {
			response, err := client.Get("http://" + address + "/readyz")
			if err == nil {
				_ = response.Body.Close()
				if response.StatusCode == http.StatusNoContent {
					return stop, result
				}
			}
			select {
			case err := <-result:
				t.Fatalf("serve exited before becoming ready: %v", err)
			case <-startup.Done():
				t.Fatal("serve did not become ready")
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	stopFirst, firstResult := serve(firstAddress)
	secondAddress := configurePostgresServeInstance(t, ctx, logger)
	attempt, stopAttempt := context.WithTimeout(ctx, 5*time.Second)
	defer stopAttempt()
	if err := run(attempt, []string{"serve"}, logger); !errors.Is(err, postgreslock.ErrAlreadyServing) {
		t.Fatalf("second serve was not rejected by PostgreSQL: %v", err)
	}

	stopFirst()
	if err := <-firstResult; err != nil {
		t.Fatalf("stop first serve: %v", err)
	}
	_, secondResult := serve(secondAddress)
	db, err := database.Open(ctx, config.Config{
		DatabaseDriver: config.Postgres, DatabaseDSN: fixture.DSN(), DatabaseMaxOpenConns: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stopPostgresInstanceSession(t, ctx, db)
	select {
	case err := <-secondResult:
		if !errors.Is(err, postgreslock.ErrLost) {
			t.Fatalf("serve exit after lock loss: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not exit after PostgreSQL session loss")
	}
	client.CloseIdleConnections()
	if response, err := client.Get("http://" + secondAddress + "/livez"); err == nil {
		_ = response.Body.Close()
		t.Fatalf("serve still accepts HTTP after lock loss: status=%d", response.StatusCode)
	}
	id := activePostgresObjectRun(t, ctx, db, "serve")
	if err := run(ctx, []string{"collect-objects", "--apply"}, logger); !errors.Is(err, postgreslock.ErrObjectRunActive) {
		t.Fatalf("destructive collection accepted the interrupted serve reservation: %v", err)
	}
	if err := run(ctx, []string{"recover-object-maintenance", "--confirm-stopped", id.String()}, logger); err != nil {
		t.Fatalf("release stopped serve: %v", err)
	}
	stopRestarted, restartedResult := serve(secondAddress)
	stopRestarted()
	if err := <-restartedResult; err != nil {
		t.Fatalf("stop restarted serve: %v", err)
	}
}

func stopPostgresInstanceSession(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	var terminated bool
	// Only the two-integer lock is on the instance session; leave the source
	// lock, the work pools and the fixture running.
	if err := db.QueryRowContext(ctx, `
		SELECT pg_catalog.pg_terminate_backend(pid, 5000)
		FROM pg_catalog.pg_locks
		WHERE locktype = 'advisory' AND granted AND objsubid = 2
		  AND classid = $1::oid AND objid = 1::oid
	`, uint32(0x50524547)).Scan(&terminated); err != nil || !terminated {
		t.Fatalf("stop fixture instance session: terminated=%t err=%v", terminated, err)
	}
}

func activePostgresObjectRun(t *testing.T, ctx context.Context, db *sql.DB, operation string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := db.QueryRowContext(ctx, `
		SELECT id FROM registry_object_operation_runs WHERE finished_at IS NULL AND operation = $1
	`, operation).Scan(&id); err != nil {
		t.Fatalf("read active %s reservation: %v", operation, err)
	}
	return id
}

func configurePostgresServeInstance(t *testing.T, ctx context.Context, logger *slog.Logger) string {
	t.Helper()
	root := t.TempDir()
	keyDir := filepath.Join(root, "keys")
	if err := os.Mkdir(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REGISTRY_DATA_DIR", filepath.Join(root, "data"))
	t.Setenv("REGISTRY_MASTER_KEY_FILE", filepath.Join(keyDir, "master.key"))
	if err := run(ctx, []string{"init-master-key"}, logger); err != nil {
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
	t.Setenv("REGISTRY_LISTEN_ADDRESS", address)
	return address
}
