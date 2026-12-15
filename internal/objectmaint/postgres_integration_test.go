//go:build integration

package objectmaint_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/migrations"
	"private-registry/internal/objectmaint"
	"private-registry/internal/testinfra"
)

func TestPostgresObjectCollection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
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
	cfg := config.Config{DatabaseDriver: config.Postgres, DatabaseDSN: fixture.DSN(), DatabaseMaxOpenConns: 4}
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrations.Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	otherHost := cfg
	otherHost.DataDir = t.TempDir()
	if err := objectmaint.WithSourceLock(ctx, cfg, false, func(ctx context.Context) error {
		if err := objectmaint.WithSourceLock(ctx, otherHost, false, func(context.Context) error { return nil }); err != nil {
			t.Fatalf("backups to separate destinations may share the source: %v", err)
		}
		err := objectmaint.WithSourceLock(ctx, otherHost, true, func(context.Context) error {
			t.Error("offline collection entered while a backup held the source lock")
			return nil
		})
		if !errors.Is(err, objectmaint.ErrSourceBusy) {
			t.Fatalf("exclusive source lock: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := objectmaint.WithSourceLock(ctx, otherHost, true, func(ctx context.Context) error {
		err := objectmaint.WithSourceLock(ctx, cfg, false, func(context.Context) error {
			t.Error("backup entered while offline collection held the source lock")
			return nil
		})
		if !errors.Is(err, objectmaint.ErrSourceBusy) {
			t.Fatalf("shared source lock: %v", err)
		}
		var terminated bool
		if err := db.QueryRowContext(ctx, `
			SELECT pg_terminate_backend(pid)
			FROM pg_catalog.pg_locks
			WHERE locktype = 'advisory' AND objsubid = 1 AND mode = 'ExclusiveLock' AND granted
		`).Scan(&terminated); err != nil || !terminated {
			t.Fatalf("failed to terminate the synthetic lock session: %v", err)
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(10 * time.Second):
			t.Fatal("source lock loss did not cancel active maintenance")
			return nil
		}
	}); !errors.Is(err, objectmaint.ErrSourceLost) {
		t.Fatalf("expected a source lock loss error: %v", err)
	}
	if err := objectmaint.WithSourceLock(ctx, cfg, true, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("could not reacquire the source lock after loss: %v", err)
	}
	ExerciseObjectCollection(t, ctx, db, config.Postgres)
}
