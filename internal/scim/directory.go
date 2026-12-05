package scim

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/config"
	"private-registry/internal/database"
)

var (
	ErrInvalid   = errors.New("invalid directory data")
	ErrNotFound  = errors.New("directory resource not found")
	ErrConflict  = errors.New("directory state conflict")
	ErrForbidden = errors.New("local installation administrator required")
)

const maxResources = 5000

var postgresBind = regexp.MustCompile(`\$([0-9]+)`)

type Directory struct {
	db     *sql.DB
	driver config.DatabaseDriver
	now    func() time.Time
}

func New(db *sql.DB, driver config.DatabaseDriver) *Directory {
	return &Directory{db: db, driver: driver, now: time.Now}
}

type transaction struct {
	*sql.Tx
	driver config.DatabaseDriver
	ctx    context.Context
	now    time.Time
}

func (t transaction) sql(query string) string {
	if t.driver == config.SQLite {
		return postgresBind.ReplaceAllString(query, "?${1}")
	}
	return query
}

func (t transaction) exec(query string, args ...any) error {
	_, err := t.ExecContext(t.ctx, t.sql(query), args...)
	return err
}

func (t transaction) row(query string, args ...any) *sql.Row {
	return t.QueryRowContext(t.ctx, t.sql(query), args...)
}

func (t transaction) rows(query string, args ...any) (*sql.Rows, error) {
	return t.QueryContext(t.ctx, t.sql(query), args...)
}

// The same installation row orders directory mutations with grant changes
// and the final authorization checks for publication.
func (d *Directory) write(ctx context.Context, apply func(transaction) error) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := database.ReserveWrite(ctx, tx, d.driver); err != nil {
		return err
	}
	if d.driver == config.Postgres {
		var id int
		if err := tx.QueryRowContext(ctx, `SELECT singleton_id FROM registry_installation WHERE singleton_id = 1 FOR UPDATE`).Scan(&id); err != nil {
			return err
		}
	}
	if err := apply(transaction{Tx: tx, driver: d.driver, ctx: ctx, now: d.now().UTC()}); err != nil {
		return err
	}
	return tx.Commit()
}

// Configure preserves the existing trust domain across restarts. Replacing
// an issuer must never transfer existing users to a new directory.
func (d *Directory) Configure(ctx context.Context, issuer string, grace time.Duration) error {
	if !validText(issuer, 2048) || grace < time.Minute || grace > 24*time.Hour {
		return ErrInvalid
	}
	return d.write(ctx, func(t transaction) error {
		if err := t.exec(`INSERT INTO registry_scim_directory (singleton_id, issuer, grace_ms) VALUES (1, $1, $2)
			ON CONFLICT (singleton_id) DO NOTHING`, issuer, grace.Milliseconds()); err != nil {
			return err
		}
		var previous string
		if err := t.row(`SELECT issuer FROM registry_scim_directory WHERE singleton_id = 1`).Scan(&previous); err != nil {
			return err
		}
		if previous != issuer {
			return ErrConflict
		}
		// Changing configuration during an outage must not move the current
		// deadline and reopen access before outstanding revocations are recorded.
		return t.exec(`UPDATE registry_scim_directory SET next_grace_ms = $1,
			grace_ms = CASE WHEN failed_since_ms > 0 OR (expected_by_ms > 0 AND expected_by_ms <= $2)
				THEN grace_ms ELSE $1 END WHERE singleton_id = 1`, grace.Milliseconds(), t.now.UnixMilli())
	})
}

type Health struct {
	Issuer       string `json:"issuer"`
	Revision     int64  `json:"revision"`
	ReconciledAt int64  `json:"reconciled_at_ms"`
	ExpectedBy   int64  `json:"expected_by_ms"`
	FailedSince  int64  `json:"failed_since_ms"`
	FailureCode  string `json:"failure_code,omitempty"`
	BlockAt      int64  `json:"block_at_ms"`
	Blocked      int    `json:"blocked_users"`
}

func (t transaction) health() (Health, error) {
	var h Health
	var grace int64
	err := t.row(`SELECT issuer, revision, reconciled_at_ms, expected_by_ms, failed_since_ms, failure_code, grace_ms
		FROM registry_scim_directory WHERE singleton_id = 1`).Scan(&h.Issuer, &h.Revision, &h.ReconciledAt, &h.ExpectedBy, &h.FailedSince, &h.FailureCode, &grace)
	if err != nil {
		return h, err
	}
	if h.FailedSince == 0 && h.ExpectedBy > 0 && t.now.UnixMilli() >= h.ExpectedBy {
		h.FailedSince = h.ExpectedBy
		h.FailureCode = "snapshot_overdue"
	}
	if h.FailedSince > 0 {
		h.BlockAt = h.FailedSince + grace
	}
	return h, nil
}

func (h Health) healthy() bool {
	return h.ReconciledAt > 0 && h.FailedSince == 0
}

func (d *Directory) Status(ctx context.Context) (Health, error) {
	var h Health
	err := d.write(ctx, func(t transaction) error {
		var err error
		h, err = t.health()
		if err != nil {
			return err
		}
		return t.row(`SELECT count(*) FROM registry_scim_users WHERE blocked = 1 AND active = 1 AND deleted = 0`).Scan(&h.Blocked)
	})
	return h, err
}

func (t transaction) audit(actor, action, kind, target string) error {
	if actor == "" {
		return t.exec(`INSERT INTO registry_audit_events (event_id, actor_type, actor_label, action, target_type, target_id, outcome, occurred_at)
			VALUES ($1, 'operator', 'scim:authentik', $2, $3, $4, 'succeeded', $5)`, uuid.NewString(), action, kind, target, t.now.Format(time.RFC3339Nano))
	}
	return t.exec(`INSERT INTO registry_audit_events (event_id, actor_type, actor_user_id, action, target_type, target_id, outcome, occurred_at)
		VALUES ($1, 'user', $2, $3, $4, $5, 'succeeded', $6)`, uuid.NewString(), actor, action, kind, target, t.now.Format(time.RFC3339Nano))
}

func (t transaction) revision() error {
	return t.exec(`UPDATE registry_scim_directory SET revision = revision + 1 WHERE singleton_id = 1`)
}

func (t transaction) recordFailure(h Health) error {
	if h.FailedSince > 0 {
		result, err := t.ExecContext(t.ctx, t.sql(`UPDATE registry_scim_directory SET failed_since_ms = $1, failure_code = $2
			WHERE singleton_id = 1 AND failed_since_ms = 0`), h.FailedSince, h.FailureCode)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 {
			if err := t.audit("", "scim.sync_failed", "scim_directory", "authentik"); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t transaction) enforce(h Health, userID string) error {
	if err := t.recordFailure(h); err != nil {
		return err
	}
	query := `SELECT s.user_id, u.status, s.blocked, a.expires_at_ms, s.exception_until_ms
		FROM registry_scim_users s JOIN registry_users u ON u.user_id = s.user_id
		JOIN registry_scim_access_deadlines a ON a.user_id = s.user_id`
	var args []any
	if userID != "" {
		query += ` WHERE s.user_id = $1`
		args = append(args, userID)
	}
	rows, err := t.rows(query+` ORDER BY s.user_id`, args...)
	if err != nil {
		return err
	}
	type change struct {
		id      string
		suspend bool
	}
	var changes []change
	for rows.Next() {
		var id, status string
		var blocked int
		var deadline sql.NullInt64
		var exception int64
		if err := rows.Scan(&id, &status, &blocked, &deadline, &exception); err != nil {
			rows.Close()
			return err
		}
		permitted := !deadline.Valid || deadline.Int64 > t.now.UnixMilli()
		if !permitted && status == "active" {
			changes = append(changes, change{id: id, suspend: true})
		} else if permitted && blocked == 1 && status == "suspended" {
			// An incremental reactivation cannot reopen a blocked account
			// while the directory is incomplete.
			if h.healthy() || (h.FailedSince > 0 && exception > t.now.UnixMilli()) {
				changes = append(changes, change{id: id})
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, change := range changes {
		if change.suspend {
			if err := t.suspend(change.id); err != nil {
				return err
			}
		} else {
			if err := t.exec(`UPDATE registry_users SET status = 'active', updated_at = $1 WHERE user_id = $2`, t.now.Format(time.RFC3339Nano), change.id); err != nil {
				return err
			}
			if err := t.exec(`UPDATE registry_scim_users SET blocked = 0 WHERE user_id = $1`, change.id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t transaction) suspend(id string) error {
	stamp := t.now.Format(time.RFC3339Nano)
	// The user status transition also triggers revocation of personal read
	// tokens and protocol write tokens in the current schema.
	for _, entry := range []struct {
		query string
		args  []any
	}{
		{`UPDATE registry_users SET status = 'suspended', updated_at = $1 WHERE user_id = $2`, []any{stamp, id}},
		{`UPDATE registry_scim_users SET blocked = 1 WHERE user_id = $1`, []any{id}},
		{`UPDATE registry_auth_sessions SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL`, []any{stamp, id}},
		{`UPDATE registry_password_resets SET revoked_at_ms = $1 WHERE user_id = $2 AND revoked_at_ms IS NULL`, []any{t.now.UnixMilli(), id}},
		{`UPDATE registry_generic_artifact_versions SET scim_invalidated = 1
			WHERE status = 'receiving' AND scim_invalidated = 0 AND (created_by = $1 OR EXISTS (
				SELECT 1 FROM registry_generic_upload_sessions s
				WHERE s.artifact_version_id = registry_generic_artifact_versions.artifact_version_id
					AND s.created_by = $1 AND s.status IN ('receiving', 'uploading', 'uploaded')))`, []any{id}},
		// Expire unfinished claims and retain uploaded object references on
		// the rejected receipts. A fresh draft must start with fresh files.
		{`UPDATE registry_generic_upload_sessions SET recovery_invalidated = 1, upload_claim_id = NULL,
			status = CASE WHEN status = 'uploaded' THEN 'rejected' ELSE 'expired' END, updated_at = $1
			WHERE status IN ('receiving', 'uploading', 'uploaded') AND artifact_version_id IN
				(SELECT artifact_version_id FROM registry_generic_artifact_versions WHERE status = 'receiving' AND scim_invalidated = 1)`, []any{stamp}},
		{`UPDATE registry_go_upload_sessions SET recovery_invalidated = 1, upload_claim_id = NULL,
			status = CASE WHEN status = 'uploaded' THEN 'rejected' ELSE 'expired' END
			WHERE created_by = $1 AND status IN ('receiving', 'uploading', 'uploaded')`, []any{id}},
		{`UPDATE registry_oci_reviews SET scim_invalidated = 1 WHERE submitted_by = $1 AND status = 'pending'`, []any{id}},
		{`UPDATE registry_hex_releases SET scim_invalidated = 1 WHERE publisher_id = $1 AND status IN ('storing', 'pending')`, []any{id}},
	} {
		if err := t.exec(entry.query, entry.args...); err != nil {
			return err
		}
	}
	for _, table := range []string{"registry_cargo_reservations", "registry_npm_reservations", "registry_pub_reservations", "registry_pub_native_uploads"} {
		if err := t.exec(`UPDATE `+table+` SET recovery_invalidated = 1 WHERE created_by = $1 AND recovery_invalidated = 0`, id); err != nil {
			return err
		}
	}
	return t.audit("", "scim.access_blocked", "user", id)
}

// Sweep also runs when the receiver is switched off, so removing its
// configuration cannot silently exempt previously managed accounts.
func (d *Directory) Sweep(ctx context.Context) error {
	_, err := d.sweep(ctx)
	return err
}

func (d *Directory) sweep(ctx context.Context) (Health, error) {
	var h Health
	err := d.write(ctx, func(t transaction) error {
		var err error
		h, err = t.health()
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return t.recordFailure(h)
	})
	if err != nil || h.Issuer == "" {
		return h, err
	}
	for {
		var suspended bool
		err = d.write(ctx, func(t transaction) error {
			// Re-read eligibility under the lock on every transaction. A
			// snapshot or exception may have changed it since the previous one.
			var id string
			err := t.row(`SELECT a.user_id FROM registry_scim_access_deadlines a
				JOIN registry_users u ON u.user_id = a.user_id
				WHERE u.status = 'active' AND a.expires_at_ms <= $1
				ORDER BY a.user_id LIMIT 1`, t.now.UnixMilli()).Scan(&id)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if err := t.suspend(id); err != nil {
				return err
			}
			suspended = true
			return nil
		})
		if err != nil || !suspended {
			return h, err
		}
	}
}

func (d *Directory) Run(ctx context.Context, logger *slog.Logger) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var reportedFailure int64
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweepCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			status, err := d.sweep(sweepCtx)
			cancel()
			if err != nil && ctx.Err() == nil {
				logger.Error("SCIM authorization sweep failed")
			}
			if err == nil && status.FailedSince != reportedFailure {
				reportedFailure = status.FailedSince
				if reportedFailure > 0 {
					logger.Warn("SCIM reconciliation unavailable",
						"reason", status.FailureCode, "failed_since_ms", status.FailedSince, "block_at_ms", status.BlockAt)
				}
			}
		}
	}
}

func validText(text string, max int) bool {
	return text != "" && len(text) <= max && strings.TrimSpace(text) == text && !strings.ContainsAny(text, "\x00\r\n\t")
}

func validID(id string) bool {
	parsed, err := uuid.Parse(id)
	return err == nil && parsed != uuid.Nil && parsed.String() == id
}
