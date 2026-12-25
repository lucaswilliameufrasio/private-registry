package postgreslock

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"private-registry/internal/config"
	"private-registry/internal/database"
)

const (
	lockNamespace = 0x50524547 // PREG
	serveLock     = 1
	checkInterval = time.Second
	queryTimeout  = 2 * time.Second
)

var (
	ErrAlreadyServing = errors.New("another registry server holds the PostgreSQL instance lock")
	ErrLost           = errors.New("PostgreSQL instance lock was lost or could not be verified")
)

type Lock struct {
	db *sql.DB
	// queries serializes use of conn. sql.Conn allows overlapping calls, but
	// the driver keeps one result reader per session, so they corrupt each
	// other. Take it before starting a query deadline.
	queries sync.Mutex
	conn    *sql.Conn

	loss context.Context
	stop chan struct{}
	done chan struct{}
}

// Acquire reserves the database for serve on a dedicated PostgreSQL session.
// The connection must have session affinity for the lifetime of the lock.
func Acquire(ctx context.Context, cfg config.Config) (*Lock, error) {
	if cfg.DatabaseDriver != config.Postgres {
		return nil, errors.New("instance lock requires PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// Reuse the application's connection policy without using its pool.
	cfg.DatabaseMaxOpenConns = 1
	db, err := database.Open(ctx, cfg)
	if err != nil {
		return nil, errors.Join(errors.New("open PostgreSQL instance lock connection"), err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, errors.Join(errors.New("reserve PostgreSQL instance lock connection"), db.Close())
	}

	var acquired bool
	err = conn.QueryRowContext(ctx, `SELECT pg_catalog.pg_try_advisory_lock($1::integer, $2::integer)`, lockNamespace, serveLock).Scan(&acquired)
	if err != nil {
		return nil, errors.Join(errors.New("acquire PostgreSQL instance lock"), conn.Close(), db.Close())
	}
	if !acquired {
		return nil, errors.Join(ErrAlreadyServing, conn.Close(), db.Close())
	}
	if !holdsServeLock(ctx, conn) {
		return nil, errors.Join(ErrLost, conn.Close(), db.Close())
	}
	// Object reservations must reach durable WAL before storage work starts,
	// even if asynchronous commit is the database's default.
	if _, err := conn.ExecContext(ctx, `SET synchronous_commit = on`); err != nil {
		return nil, errors.Join(errors.New("configure durable PostgreSQL instance session"), conn.Close(), db.Close())
	}

	loss, reportLoss := context.WithCancelCause(context.Background())
	lock := &Lock{db: db, conn: conn, loss: loss, stop: make(chan struct{}), done: make(chan struct{})}
	go lock.monitor(reportLoss)
	return lock, nil
}

// Loss is canceled with ErrLost once ownership can no longer be established.
func (l *Lock) Loss() context.Context {
	return l.loss
}

func (l *Lock) monitor(reportLoss context.CancelCauseFunc) {
	defer close(l.done)
	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-ticker.C:
			if !l.held() {
				reportLoss(ErrLost)
				return
			}
		}
	}
}

func (l *Lock) held() bool {
	l.queries.Lock()
	defer l.queries.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	return holdsServeLock(ctx, l.conn)
}

func holdsServeLock(ctx context.Context, conn *sql.Conn) bool {
	var held bool
	err := conn.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT FROM pg_catalog.pg_locks
			WHERE locktype = 'advisory' AND granted AND mode = 'ExclusiveLock'
			  AND pid = pg_catalog.pg_backend_pid() AND objsubid = 2
			  AND classid = $1::integer::oid AND objid = $2::integer::oid
		)`, lockNamespace, serveLock).Scan(&held)
	return err == nil && held
}

// Close stops monitoring and closes the session, releasing its advisory locks.
// Call it once after the HTTP server and workers have stopped.
func (l *Lock) Close() error {
	close(l.stop)
	<-l.done
	var releaseErr error
	if l.loss.Err() == nil {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		defer cancel()
		var released bool
		err := l.conn.QueryRowContext(ctx, `SELECT pg_catalog.pg_advisory_unlock($1::integer, $2::integer)`, lockNamespace, serveLock).Scan(&released)
		if err != nil || !released {
			releaseErr = ErrLost
		}
	}
	// The dedicated pool has no idle slots, so returning the connection
	// closes the physical session even if unlocking failed.
	return errors.Join(releaseErr, l.conn.Close(), l.db.Close())
}
