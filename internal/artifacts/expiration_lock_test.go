package artifacts

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sqlite "modernc.org/sqlite"
	"private-registry/internal/config"
	"private-registry/internal/repositories"
)

// tracedStatement is one statement a traced connection executed plus the
// transaction that executed it; zero means autocommit.
type tracedStatement struct {
	query string
	tx    int64
}

// queryTrace records statements so a test can prove that two writes shared the
// same transaction and, therefore, the same installation lock.
type queryTrace struct {
	mu     sync.Mutex
	next   int64
	events []tracedStatement
}

func (t *queryTrace) record(query string, tx int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.events = append(t.events, tracedStatement{query: query, tx: tx})
}

func (t *queryTrace) statements() []tracedStatement {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]tracedStatement(nil), t.events...)
}

func (t *queryTrace) transaction() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.next++
	return t.next
}

type tracingDriver struct {
	inner driver.Driver
	trace *queryTrace
}

func (d tracingDriver) Open(name string) (driver.Conn, error) {
	conn, err := d.inner.Open(name)
	if err != nil {
		return nil, err
	}
	return &tracingConn{Conn: conn, trace: d.trace}, nil
}

type tracingConn struct {
	driver.Conn
	trace *queryTrace
	tx    int64
}

func (c *tracingConn) Begin() (driver.Tx, error) {
	return c.begin(context.Background(), driver.TxOptions{})
}

func (c *tracingConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	return c.begin(ctx, options)
}

func (c *tracingConn) begin(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	var (
		tx  driver.Tx
		err error
	)
	if beginner, ok := c.Conn.(driver.ConnBeginTx); ok {
		tx, err = beginner.BeginTx(ctx, options)
	} else {
		tx, err = c.Conn.Begin()
	}
	if err != nil {
		return nil, err
	}
	c.tx = c.trace.transaction()
	return &tracingTx{Tx: tx, conn: c}, nil
}

func (c *tracingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	execer, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	c.trace.record(query, c.tx)
	return execer.ExecContext(ctx, query, args)
}

func (c *tracingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	c.trace.record(query, c.tx)
	return queryer.QueryContext(ctx, query, args)
}

func (c *tracingConn) ResetSession(ctx context.Context) error {
	if resetter, ok := c.Conn.(driver.SessionResetter); ok {
		return resetter.ResetSession(ctx)
	}
	return nil
}

func (c *tracingConn) IsValid() bool {
	if validator, ok := c.Conn.(driver.Validator); ok {
		return validator.IsValid()
	}
	return true
}

type tracingTx struct {
	driver.Tx
	conn *tracingConn
}

func (t *tracingTx) Commit() error {
	err := t.Tx.Commit()
	t.conn.tx = 0
	return err
}

func (t *tracingTx) Rollback() error {
	err := t.Tx.Rollback()
	t.conn.tx = 0
	return err
}

// TestUploadedExpirationRunsInInstallationTransaction proves that expiration of
// a never-published upload is performed under the same installation write
// transaction Publish uses. Without that lock, a Postgres publication could
// refresh its completeness views between the expiry commit and loading the
// receipts, and publish a version missing a file that expired in between.
func TestUploadedExpirationRunsInInstallationTransaction(t *testing.T) {
	fixture := newArtifactFixture(t)
	ctx := context.Background()
	actor := fixture.userIDs["publisher"]
	payload := []byte("never published")
	stale := startFixtureUpload(t, fixture, actor, "stale", "v1", "stale.bin", payload)
	if _, err := fixture.service.ReceiveUpload(ctx, actor, fixture.workspaceID, fixture.repositoryID, stale.ID, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	fresh := startFixtureUpload(t, fixture, actor, "stale", "v1", "fresh.bin", payload)
	if _, err := fixture.service.ReceiveUpload(ctx, actor, fixture.workspaceID, fixture.repositoryID, fresh.ID, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := now.Add(-UploadedSessionRetention - time.Hour).Format(time.RFC3339Nano)
	if _, err := fixture.db.ExecContext(ctx, `UPDATE registry_generic_upload_sessions SET updated_at = ? WHERE upload_session_id = ?`, old, stale.ID); err != nil {
		t.Fatal(err)
	}

	trace := &queryTrace{}
	driverName := "traced-sqlite-" + strings.ReplaceAll(t.Name(), "/", "-")
	sql.Register(driverName, tracingDriver{inner: &sqlite.Driver{}, trace: trace})
	tracedDB, err := sql.Open(driverName, tracedSQLiteDSN(fixture.dsn))
	if err != nil {
		t.Fatal(err)
	}
	defer tracedDB.Close()
	tracedDB.SetMaxOpenConns(4)
	tracedDB.SetMaxIdleConns(4)
	repositoryService, err := repositories.New(tracedDB, config.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	service, err := New(tracedDB, config.SQLite, repositoryService, fixture.storage, Options{
		MaxUploadBytes:       1 << 20,
		MaxConcurrentUploads: 2,
	})
	if err != nil {
		t.Fatal(err)
	}

	count, err := service.ExpireUploadBatch(ctx, now, maxExpirationBatch)
	if err != nil || count != 1 {
		t.Fatalf("expiration count = %d, error = %v; want 1", count, err)
	}
	if status := readSessionStatus(t, fixture, stale.ID); status != "expired" {
		t.Fatalf("stale session status = %q; want expired", status)
	}
	if status := readSessionStatus(t, fixture, fresh.ID); status != "uploaded" {
		t.Fatalf("retained session status = %q; want uploaded", status)
	}

	var (
		lockTx      int64
		lockIndex   = -1
		expiryTx    int64
		expiryIndex = -1
	)
	for index, event := range trace.statements() {
		if strings.HasPrefix(event.query, "UPDATE registry_installation") {
			lockTx, lockIndex = event.tx, index
		}
		if strings.Contains(event.query, "SET status = 'expired', object_sha256 = NULL") {
			expiryTx, expiryIndex = event.tx, index
		}
	}
	if lockTx == 0 || expiryTx == 0 || lockTx != expiryTx {
		t.Fatalf("installation lock tx = %d, expiry tx = %d; want both in the same transaction", lockTx, expiryTx)
	}
	if lockIndex > expiryIndex {
		t.Fatalf("expiry ran before the installation lock was acquired")
	}
}

func tracedSQLiteDSN(path string) string {
	parsed := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	query := parsed.Query()
	query.Add("_pragma", "journal_mode(WAL)")
	query.Add("_pragma", "foreign_keys(ON)")
	query.Add("_pragma", "busy_timeout(5000)")
	parsed.RawQuery = query.Encode()
	return parsed.String()
}
