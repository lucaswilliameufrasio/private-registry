package postgreslock

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

var (
	ErrObjectRunActive   = errors.New("a PostgreSQL object operation is still reserved")
	ErrObjectRunNotFound = errors.New("no active PostgreSQL object operation matches that run ID")
)

// BeginObjectRun records an exclusive reservation before any publication or
// physical collection can start. The row survives loss of the lock session.
func (l *Lock) BeginObjectRun(ctx context.Context, operation string) (uuid.UUID, error) {
	l.queries.Lock()
	defer l.queries.Unlock()
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	id := uuid.New()
	var started uuid.UUID
	err := l.conn.QueryRowContext(ctx, `
		INSERT INTO registry_object_operation_runs (id, operation)
		VALUES ($1, $2)
		ON CONFLICT DO NOTHING
		RETURNING id`, id, operation).Scan(&started)
	if errors.Is(err, sql.ErrNoRows) {
		var activeID uuid.UUID
		var activeOperation string
		if err := l.conn.QueryRowContext(ctx, `
			SELECT id, operation FROM registry_object_operation_runs WHERE finished_at IS NULL
		`).Scan(&activeID, &activeOperation); err != nil {
			return uuid.Nil, ErrObjectRunActive
		}
		return uuid.Nil, fmt.Errorf("%w: %s run %s", ErrObjectRunActive, activeOperation, activeID)
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("could not confirm PostgreSQL %s reservation (run %s): %w", operation, id, err)
	}
	return started, nil
}

// CompleteObjectRun releases a reservation after all work has finished.
func (l *Lock) CompleteObjectRun(ctx context.Context, id uuid.UUID) error {
	return l.finishObjectRun(ctx, id, "completed")
}

// ReleaseStoppedObjectRun records the operator's confirmation that the exact
// process and its storage operations have stopped.
func (l *Lock) ReleaseStoppedObjectRun(ctx context.Context, id uuid.UUID) error {
	return l.finishObjectRun(ctx, id, "operator-released")
}

func (l *Lock) finishObjectRun(ctx context.Context, id uuid.UUID, outcome string) error {
	l.queries.Lock()
	defer l.queries.Unlock()
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var finished uuid.UUID
	err := l.conn.QueryRowContext(ctx, `
		UPDATE registry_object_operation_runs
		SET finished_at = CURRENT_TIMESTAMP, outcome = $2
		WHERE id = $1 AND finished_at IS NULL
		RETURNING id`, id, outcome).Scan(&finished)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %s", ErrObjectRunNotFound, id)
	}
	if err != nil {
		return fmt.Errorf("could not confirm release of PostgreSQL object operation %s: %w", id, err)
	}
	return nil
}
