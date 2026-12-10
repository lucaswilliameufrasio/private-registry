package jobs

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"private-registry/internal/config"
	"private-registry/internal/database"
	"private-registry/internal/migrations"
)

func TestSQLiteQueueClaimsAndFencing(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	cfg := config.Config{DataDir: root, DatabaseDriver: config.SQLite, DatabaseDSN: filepath.Join(root, "registry.sqlite"), DatabaseMaxOpenConns: 4}
	ctx := context.Background()
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := migrations.Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	exerciseQueue(t, db, cfg.DatabaseDriver)
}

func TestQueueRefreshesLeaseClockAfterLock(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	cfg := config.Config{DataDir: root, DatabaseDriver: config.SQLite, DatabaseDSN: filepath.Join(root, "registry.sqlite"), DatabaseMaxOpenConns: 4}
	ctx := context.Background()
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := migrations.Migrate(ctx, db, cfg); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	current := base
	queue, err := NewWithClock(db, config.SQLite, func() time.Time { return current })
	if err != nil {
		t.Fatal(err)
	}
	id, err := queue.Enqueue(ctx, "clock-key", "clock-probe", "{}", 5, base, base)
	if err != nil {
		t.Fatal(err)
	}
	// The caller observes a stale instant, but the lock is acquired later.
	first, err := queue.Claim(ctx, "clock-probe", base, time.Minute)
	if err != nil || first.ID != id || !first.LeaseUntil.Equal(base.Add(time.Minute)) {
		t.Fatalf("first claim = %+v, %v", first, err)
	}
	current = base.Add(2 * time.Minute)
	second, err := queue.Claim(ctx, "clock-probe", base, time.Minute)
	if err != nil || second.ID != id || second.Attempts != 2 {
		t.Fatalf("reclaim with refreshed clock = %+v, %v", second, err)
	}
	if !second.LeaseUntil.Equal(current.Add(time.Minute)) {
		t.Fatalf("reclaimed lease until %s; want %s", second.LeaseUntil, current.Add(time.Minute))
	}
	if err := queue.Finish(ctx, id, second.LeaseToken, true, base, time.Time{}); err != nil {
		t.Fatalf("finish with refreshed clock: %v", err)
	}
}

func exerciseQueue(t *testing.T, db *sql.DB, driver config.DatabaseDriver) {
	t.Helper()
	ctx := context.Background()
	q, err := New(db, driver)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	id, err := q.Enqueue(ctx, "synthetic-key", "expire-upload", "{}", 3, now, now)
	if err != nil {
		t.Fatal(err)
	}
	if repeated, err := q.Enqueue(ctx, "synthetic-key", "expire-upload", "{}", 3, now, now); err != nil || repeated != id {
		t.Fatalf("idempotent enqueue = %q, %v", repeated, err)
	}
	if _, err := q.Enqueue(ctx, "synthetic-key", "expire-upload", "different", 3, now, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting enqueue = %v", err)
	}
	results := make(chan struct {
		job Job
		err error
	}, 2)
	for range 2 {
		go func() {
			job, err := q.Claim(ctx, "expire-upload", now, time.Minute)
			results <- struct {
				job Job
				err error
			}{job, err}
		}()
	}
	var first Job
	var successes, empty int
	for range 2 {
		result := <-results
		if result.err == nil {
			first = result.job
			successes++
		} else if errors.Is(result.err, ErrNoJob) {
			empty++
		} else {
			t.Fatalf("claim failed: %v", result.err)
		}
	}
	if successes != 1 || empty != 1 || first.ID != id || first.Attempts != 1 {
		t.Fatalf("claims: successes=%d empty=%d job=%+v", successes, empty, first)
	}
	if err := q.Heartbeat(ctx, id, first.LeaseToken, now.Add(30*time.Second), time.Minute); err != nil {
		t.Fatal("heartbeat:", err)
	}
	if _, err := q.Claim(ctx, "expire-upload", now.Add(70*time.Second), time.Minute); !errors.Is(err, ErrNoJob) {
		t.Fatalf("extended lease was reclaimed: %v", err)
	}
	second, err := q.Claim(ctx, "expire-upload", now.Add(91*time.Second), time.Minute)
	if err != nil || second.Attempts != 2 || second.LeaseToken == first.LeaseToken {
		t.Fatalf("reclaim = %+v, %v", second, err)
	}
	if err := q.Finish(ctx, id, first.LeaseToken, true, now.Add(92*time.Second), time.Time{}); !errors.Is(err, ErrLease) {
		t.Fatalf("stale worker finish = %v", err)
	}
	if err := q.Finish(ctx, id, second.LeaseToken, false, now.Add(92*time.Second), now.Add(2*time.Minute)); err != nil {
		t.Fatal("schedule retry:", err)
	}
	if _, err := q.Claim(ctx, "expire-upload", now.Add(119*time.Second), time.Minute); !errors.Is(err, ErrNoJob) {
		t.Fatalf("retry claimed before its scheduled time: %v", err)
	}
	if repeated, err := q.Enqueue(ctx, "synthetic-key", "expire-upload", "{}", 3, now, now); err != nil || repeated != id {
		t.Fatalf("enqueue after retry = %q, %v", repeated, err)
	}
	third, err := q.Claim(ctx, "expire-upload", now.Add(2*time.Minute), time.Minute)
	if err != nil || third.Attempts != 3 {
		t.Fatalf("retry claim = %+v, %v", third, err)
	}
	if err := q.Finish(ctx, id, third.LeaseToken, false, now.Add(121*time.Second), now.Add(3*time.Minute), "permanent_rejection"); err != nil {
		t.Fatal("dead-letter exhausted job:", err)
	}
	if _, err := q.Claim(ctx, "expire-upload", now.Add(4*time.Minute), time.Minute); !errors.Is(err, ErrNoJob) {
		t.Fatalf("dead job was claimed: %v", err)
	}
	completedID, err := q.Enqueue(ctx, "successful-key", "expire-upload", "{}", 1, now, now)
	if err != nil {
		t.Fatal(err)
	}
	completed, err := q.Claim(ctx, "expire-upload", now, time.Minute)
	if err != nil || completed.ID != completedID {
		t.Fatalf("success claim = %+v, %v", completed, err)
	}
	if err := q.Finish(ctx, completedID, completed.LeaseToken, true, now.Add(time.Second), time.Time{}); err != nil {
		t.Fatal("complete job:", err)
	}
	if err := q.Heartbeat(ctx, completedID, completed.LeaseToken, now.Add(2*time.Second), time.Minute); !errors.Is(err, ErrLease) {
		t.Fatalf("completed job heartbeat = %v", err)
	}
	if _, err := q.Claim(ctx, "expire-upload", now.Add(4*time.Minute), time.Minute); !errors.Is(err, ErrNoJob) {
		t.Fatalf("completed job was claimed: %v", err)
	}
	recurringID, err := q.Enqueue(ctx, "recurring-key", "expire-upload", "{}", 2, now, now)
	if err != nil {
		t.Fatal(err)
	}
	run, err := q.Claim(ctx, "expire-upload", now, time.Minute)
	if err != nil || run.ID != recurringID {
		t.Fatalf("recurring claim = %+v, %v", run, err)
	}
	if err := q.Reschedule(ctx, recurringID, run.LeaseToken, now.Add(time.Second), now.Add(2*time.Minute)); err != nil {
		t.Fatal("reschedule recurring job:", err)
	}
	if err := q.Reschedule(ctx, recurringID, run.LeaseToken, now.Add(2*time.Second), now.Add(3*time.Minute)); !errors.Is(err, ErrLease) {
		t.Fatalf("stale reschedule = %v", err)
	}
	if _, err := q.Claim(ctx, "expire-upload", now.Add(119*time.Second), time.Minute); !errors.Is(err, ErrNoJob) {
		t.Fatalf("recurring job ran early: %v", err)
	}
	secondRun, err := q.Claim(ctx, "expire-upload", now.Add(2*time.Minute), time.Minute)
	if err != nil || secondRun.ID != recurringID || secondRun.Attempts != 1 || secondRun.LeaseToken == run.LeaseToken {
		t.Fatalf("recurring second run = %+v, %v", secondRun, err)
	}
	expiredID, err := q.Enqueue(ctx, "expired-lease-key", "lease-probe", "{}", 1, now, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Claim(ctx, "lease-probe", now, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Claim(ctx, "lease-probe", now.Add(time.Second), time.Second); !errors.Is(err, ErrNoJob) {
		t.Fatalf("exhausted expired lease claim = %v", err)
	}
	var status, reason string
	var revision int64
	if err := db.QueryRowContext(ctx, `SELECT status, last_failure_code, revision FROM registry_jobs WHERE job_id = `+q.bind(1), expiredID).Scan(&status, &reason, &revision); err != nil || status != "dead" || reason != "lease_expired" || revision != 2 {
		t.Fatalf("expired lease status=%q reason=%q revision=%d err=%v", status, reason, revision, err)
	}
	var deadReason string
	if err := db.QueryRowContext(ctx, `SELECT dead_letter_code FROM registry_jobs WHERE job_id = `+q.bind(1), id).Scan(&deadReason); err != nil || deadReason != "permanent_rejection" {
		t.Fatalf("dead job reason=%q err=%v; want permanent_rejection", deadReason, err)
	}

	abandonID, err := q.Enqueue(ctx, "abandon-key", "abandon-probe", "{}", 1, now, now)
	if err != nil {
		t.Fatal(err)
	}
	abandoned, err := q.Claim(ctx, "abandon-probe", now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Abandon(ctx, abandonID, abandoned.LeaseToken, now.Add(time.Second), "unreadable_payload"); err != nil {
		t.Fatal("abandon job:", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT status, dead_letter_code FROM registry_jobs WHERE job_id = `+q.bind(1), abandonID).Scan(&status, &deadReason); err != nil || status != "dead" || deadReason != "unreadable_payload" {
		t.Fatalf("abandoned job status=%q reason=%q err=%v", status, deadReason, err)
	}
	if err := q.Abandon(ctx, abandonID, abandoned.LeaseToken, now.Add(2*time.Second), "bad code"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid failure code = %v; want ErrInvalid", err)
	}
}
