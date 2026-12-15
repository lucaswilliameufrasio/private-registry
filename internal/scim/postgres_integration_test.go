//go:build integration

package scim

import (
	"context"
	"testing"
	"time"

	"private-registry/internal/config"
	"private-registry/internal/testinfra"
)

func TestSCIMPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
	exerciseDirectory(t, ctx, config.Config{DatabaseDriver: config.Postgres, DatabaseDSN: fixture.DSN()})
}
