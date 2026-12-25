//go:build integration

package postgreslock

import (
	"context"
	"testing"
	"time"

	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/migrations"
	"private-registry/internal/testinfra"
)

// The ownership monitor and the object reservation share one PostgreSQL
// session. Overlapping queries on it corrupted each other's results, so serve
// could stop without releasing its reservation.
func TestObjectRunsDoNotOverlapOwnershipChecks(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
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
	lock, err := Acquire(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Check ownership continuously instead of once per second.
	stop, checked := make(chan struct{}), make(chan int)
	go func() {
		lost := 0
		for {
			select {
			case <-stop:
				checked <- lost
				return
			default:
				if !lock.held() {
					lost++
				}
			}
		}
	}()
	var runErr error
	for range 200 {
		id, err := lock.BeginObjectRun(ctx, "serve")
		if err == nil {
			err = lock.CompleteObjectRun(ctx, id)
		}
		if err != nil {
			runErr = err
			break
		}
	}
	close(stop)
	if lost := <-checked; lost != 0 {
		t.Errorf("ownership reported lost %d times while the lock was held", lost)
	}
	if runErr != nil {
		t.Errorf("object run failed while ownership was checked: %v", runErr)
	}
	if err := lock.Close(); err != nil {
		t.Error(err)
	}
}
