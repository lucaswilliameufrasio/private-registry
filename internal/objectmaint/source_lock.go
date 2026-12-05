package objectmaint

import (
	"context"
	"errors"
	"time"

	"private-registry/internal/config"
	"private-registry/internal/database"
)

var (
	ErrSourceBusy = errors.New("source objects are locked by a backup or offline maintenance")
	ErrSourceLost = errors.New("PostgreSQL source object lock was lost or could not be verified")
)

// WithSourceLock protects the source objects for the whole operation. Backups
// take a shared lock, while offline maintenance takes the exclusive lock in
// addition to the instance lock used by serve.
func WithSourceLock(ctx context.Context, cfg config.Config, exclusive bool, work func(context.Context) error) (err error) {
	if cfg.DatabaseDriver == config.SQLite {
		lock, lockErr := acquireSourceFileLock(cfg.DataDir, exclusive)
		if lockErr != nil {
			return lockErr
		}
		defer func() { err = errors.Join(err, lock.Release()) }()
		return work(ctx)
	}
	if cfg.DatabaseDriver != config.Postgres {
		return errors.New("unsupported database driver for object maintenance")
	}

	// Use a separate session so even commands with a one-connection database
	// pool can take snapshots or read references while the lock is held.
	startup, cancelStartup := context.WithTimeout(ctx, 5*time.Second)
	defer cancelStartup()
	cfg.DatabaseMaxOpenConns = 1
	db, err := database.Open(startup, cfg)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	conn, err := db.Conn(startup)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, conn.Close()) }()

	// Use the bigint advisory key space, disjoint from the serve lock.
	const key int64 = 0x505245474f424a01
	query := `SELECT pg_catalog.pg_try_advisory_lock_shared($1::bigint)`
	mode := "ShareLock"
	if exclusive {
		query = `SELECT pg_catalog.pg_try_advisory_lock($1::bigint)`
		mode = "ExclusiveLock"
	}
	var acquired bool
	if err := conn.QueryRowContext(startup, query, key).Scan(&acquired); err != nil {
		return errors.Join(errors.New("could not acquire PostgreSQL source object lock"), err)
	}
	if !acquired {
		return ErrSourceBusy
	}

	workCtx, cancelWork := context.WithCancelCause(ctx)
	defer cancelWork(nil)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				probe, cancel := context.WithTimeout(context.WithoutCancel(workCtx), 2*time.Second)
				var held bool
				err := conn.QueryRowContext(probe, `
					SELECT EXISTS (
						SELECT FROM pg_catalog.pg_locks
						WHERE locktype = 'advisory' AND granted AND mode = $1
						  AND pid = pg_catalog.pg_backend_pid() AND objsubid = 1
						  AND classid = $2::bigint::oid AND objid = $3::bigint::oid
					)`, mode, key>>32, key&0xffffffff).Scan(&held)
				cancel()
				if err != nil || !held {
					cancelWork(ErrSourceLost)
					return
				}
			}
		}
	}()
	defer func() {
		close(stop)
		<-done
		err = errors.Join(err, context.Cause(workCtx))
	}()
	return work(workCtx)
}
