//go:build linux

package migrations

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"private-registry/internal/config"
)

func TestAcquirePostgresMigrationLockRejectsSingleConnectionPool(t *testing.T) {
	const dsn = "postgres://registry:registry@127.0.0.1:1/registry"
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	db.SetMaxOpenConns(1)
	if _, err := acquireMigrationLock(context.Background(), db, config.Postgres, dsn); err == nil || !strings.Contains(err.Error(), "at least two") {
		t.Fatalf("single connection migration lock error = %v; want pool rejection", err)
	}
}
