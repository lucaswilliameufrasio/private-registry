//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/objectmaint"
	"private-registry/internal/storage"
)

type sqliteCollectionFixture struct {
	storage.Driver
	objects []storage.ListedObject
	walkErr error
	delete  func(storage.ObjectKey) error
}

func (s sqliteCollectionFixture) Walk(_ context.Context, visit func(storage.ListedObject) error) error {
	for _, object := range s.objects {
		if err := visit(object); err != nil {
			return err
		}
	}
	return s.walkErr
}

func (s sqliteCollectionFixture) Delete(_ context.Context, key storage.ObjectKey) error {
	return s.delete(key)
}

func TestSQLiteS3CollectionReservation(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	t.Setenv("REGISTRY_DATA_DIR", dataDir)
	t.Setenv("REGISTRY_DATABASE_DRIVER", "sqlite")
	t.Setenv("REGISTRY_DATABASE_DSN", filepath.Join(dataDir, "registry.sqlite"))
	t.Setenv("REGISTRY_DATABASE_MAX_OPEN_CONNS", "2")
	t.Setenv("REGISTRY_STORAGE_DRIVER", "filesystem")
	// Serve must hit the reservation check before trying to load this file.
	t.Setenv("REGISTRY_MASTER_KEY_FILE", filepath.Join(dataDir, "unused.key"))
	t.Setenv("REGISTRY_CANONICAL_ORIGIN", "https://registry.example")
	t.Setenv("REGISTRY_ASSET_ORIGIN", "https://assets.example")
	t.Setenv("REGISTRY_TRUSTED_PROXIES", "127.0.0.1")

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := run(ctx, []string{"migrate"}, logger); err != nil {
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
	defer db.Close()
	// Use real SQLite, source and instance locks, and command admission. The
	// object store is an in-process fixture with no network or credentials.
	cfg.Storage.Driver = config.StorageS3
	apply := func(store sqliteCollectionFixture) error {
		return withObjectMaintenance(ctx, db, cfg, logger, func(ctx context.Context, _ func() error) error {
			return collectStoredObjects(ctx, db, cfg, logger, store, true)
		})
	}
	recoverRun := func(id uuid.UUID) error {
		return run(ctx, []string{"recover-object-maintenance", "--confirm-stopped", id.String()}, logger)
	}

	listErr := errors.New("fixture list failed before DELETE")
	if err := apply(sqliteCollectionFixture{walkErr: listErr}); !errors.Is(err, listErr) {
		t.Fatalf("listing failure: %v", err)
	}
	if err := objectmaint.CheckLocalReservation(dataDir); err != nil {
		t.Fatalf("listing failure left a reservation: %v", err)
	}

	old := storage.ListedObject{
		Key:      storage.ObjectKey{WorkspaceID: uuid.NewString(), SHA256: strings.Repeat("a", 64)},
		Modified: time.Now().Add(-2 * objectCollectionGrace),
	}
	other := old
	other.Key.SHA256 = strings.Repeat("b", 64)
	deletes := 0
	store := sqliteCollectionFixture{
		objects: []storage.ListedObject{old, other},
		delete: func(storage.ObjectKey) error {
			deletes++
			if err := objectmaint.CheckLocalReservation(dataDir); !errors.Is(err, objectmaint.ErrLocalRunActive) {
				t.Errorf("DELETE entered without a reservation: %v", err)
			}
			return context.DeadlineExceeded
		},
	}
	if err := apply(store); err == nil || !strings.Contains(err.Error(), "could not be deleted") || deletes != 2 {
		t.Fatalf("inconclusive result: %v (DELETEs: %d)", err, deletes)
	}
	_, loggedID, found := strings.Cut(logs.String(), "run_id=")
	if !found {
		t.Fatal("reservation UUID was not logged")
	}
	id, err := uuid.Parse(strings.Fields(loggedID)[0])
	if err != nil {
		t.Fatal(err)
	}
	assertBlocked := func() {
		t.Helper()
		for _, args := range [][]string{{"serve"}, {"collect-objects"}, {"collect-objects", "--apply"}} {
			err := run(ctx, args, logger)
			if !errors.Is(err, objectmaint.ErrLocalRunActive) || !strings.Contains(err.Error(), id.String()) {
				t.Fatalf("%v did not report reserved run %s: %v", args, id, err)
			}
		}
	}
	assertBlocked()
	if err := recoverRun(uuid.New()); !errors.Is(err, objectmaint.ErrLocalRunMismatch) {
		t.Fatalf("recovery with another UUID: %v", err)
	}
	assertBlocked()
	if err := objectmaint.WithSourceLock(ctx, cfg, false, func(context.Context) error {
		return recoverRun(id)
	}); !errors.Is(err, objectmaint.ErrSourceBusy) {
		t.Fatalf("recovery with source lock held: %v", err)
	}
	if err := recoverRun(id); err != nil {
		t.Fatal(err)
	}

	store.delete = func(storage.ObjectKey) error {
		deletes++
		return nil
	}
	if err := apply(store); err != nil || deletes != 4 {
		t.Fatalf("retry after confirmation: %v (DELETEs: %d)", err, deletes)
	}
	if err := recoverRun(id); !errors.Is(err, objectmaint.ErrLocalRunMismatch) {
		t.Fatalf("recovery replay after successful collection: %v", err)
	}
	if err := run(ctx, []string{"collect-objects"}, logger); err != nil {
		t.Fatalf("collection still blocked after success: %v", err)
	}
}
