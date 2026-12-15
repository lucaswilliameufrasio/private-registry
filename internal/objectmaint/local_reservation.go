package objectmaint

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"

	"private-registry/internal/config"
	"private-registry/internal/storage"
)

const reservationFile = "registry.object-maintenance.run"

var (
	ErrLocalRunActive   = errors.New("SQLite object maintenance run is reserved")
	ErrLocalRunMismatch = errors.New("no SQLite object maintenance reservation matches the confirmed run")
)

// CheckLocalReservation must be called with the instance lock held, including
// when SQLite is presently configured to use filesystem storage.
func CheckLocalReservation(dataDir string) error {
	id, err := readLocalReservation(dataDir)
	if err != nil {
		return err
	}
	if id != uuid.Nil {
		return fmt.Errorf("%w: %s; confirm the storage operation stopped before recovery", ErrLocalRunActive, id)
	}
	return nil
}

// CollectSQLiteS3 applies collection with a durable local reservation. The
// caller must hold the instance and exclusive source locks throughout.
func CollectSQLiteS3(ctx context.Context, db *sql.DB, dataDir string, store storage.Driver, now time.Time, grace time.Duration, onReserved func(uuid.UUID)) (CollectionReport, error) {
	if err := CheckLocalReservation(dataDir); err != nil {
		return CollectionReport{}, err
	}
	var id uuid.UUID
	report, err := collectWithHook(ctx, db, config.SQLite, store, now, grace, true, func() error {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if id != uuid.Nil {
			return nil
		}
		runID, err := uuid.NewRandom()
		if err != nil {
			return err
		}
		if err := writeLocalReservation(dataDir, runID); err != nil {
			return fmt.Errorf("could not persist SQLite object maintenance run %s: %w", runID, err)
		}
		id = runID
		onReserved(id)
		return context.Cause(ctx)
	})
	if id == uuid.Nil {
		return report, err
	}
	if err != nil {
		return report, fmt.Errorf("SQLite collect-objects run %s remains reserved: %w", id, err)
	}
	return report, ReleaseLocalReservation(dataDir, id)
}

// ReleaseLocalReservation clears only the exact run. A recovery caller must
// hold the instance and exclusive source locks and confirm remote quiescence.
func ReleaseLocalReservation(dataDir string, id uuid.UUID) error {
	active, err := readLocalReservation(dataDir)
	if err != nil {
		return err
	}
	if active == uuid.Nil || active != id {
		return ErrLocalRunMismatch
	}
	if err := os.Remove(filepath.Join(dataDir, reservationFile)); err != nil {
		return err
	}
	return syncReservationDir(dataDir)
}

func readLocalReservation(dataDir string) (uuid.UUID, error) {
	path := filepath.Join(dataDir, reservationFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() != 37 {
		return uuid.Nil, errors.New("invalid SQLite object maintenance reservation file")
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return uuid.Nil, err
	}
	if len(body) != 37 {
		return uuid.Nil, errors.New("invalid SQLite object maintenance reservation file")
	}
	id, err := uuid.Parse(string(body[:36]))
	if err != nil || id == uuid.Nil || string(body) != id.String()+"\n" {
		return uuid.Nil, errors.New("invalid SQLite object maintenance reservation run ID")
	}
	return id, nil
}

func writeLocalReservation(dataDir string, id uuid.UUID) error {
	// Publish a complete UUID atomically; a crash before rename cannot strand
	// a partial marker. The instance lock serializes readers and writers.
	file, err := os.CreateTemp(dataDir, "."+reservationFile+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.WriteString(id.String() + "\n")
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filepath.Join(dataDir, reservationFile)); err != nil {
		return err
	}
	return syncReservationDir(dataDir)
}

func syncReservationDir(dataDir string) error {
	dir, err := os.Open(dataDir)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
