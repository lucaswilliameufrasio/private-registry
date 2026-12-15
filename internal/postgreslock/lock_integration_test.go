//go:build integration

package postgreslock

import (
	"context"
	"errors"
	"testing"
	"time"

	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/testinfra"
)

func TestInstanceLockSharesDatabaseWithoutUsingApplicationPool(t *testing.T) {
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
	cfg := config.Config{DatabaseDriver: config.Postgres, DatabaseDSN: fixture.DSN(), DatabaseMaxOpenConns: 1}
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	t.Run("excludes competing sessions and frees lock on close", func(t *testing.T) {
		lock, err := Acquire(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := lock.Close(); err != nil {
				t.Error(err)
			}
		}()
		if other, err := Acquire(ctx, cfg); !errors.Is(err, ErrAlreadyServing) {
			if other != nil {
				t.Cleanup(func() { _ = other.Close() })
			}
			t.Fatalf("competing acquisition: %v", err)
		}
		queryCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := db.PingContext(queryCtx); err != nil || db.Stats().MaxOpenConnections != 1 {
			t.Fatalf("application pool with capacity one was not preserved: %v", err)
		}
	})

	t.Run("detects missing lock on a live session", func(t *testing.T) {
		lock, err := Acquire(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := lock.Close(); err != nil {
				t.Error(err)
			}
		}()
		if _, err := lock.conn.ExecContext(ctx, `SELECT pg_catalog.pg_advisory_unlock_all()`); err != nil {
			t.Fatal(err)
		}
		select {
		case <-lock.Loss().Done():
			if err := context.Cause(lock.Loss()); !errors.Is(err, ErrLost) {
				t.Fatalf("loss cause: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("missing lock was not detected")
		}
	})
}
