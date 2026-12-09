package artifacts

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const maxExpirationBatch = 256

// UploadedSessionRetention is how long a verified but unpublished generic
// upload keeps its quota reservation and object reference. Without a publisher,
// the declared version would otherwise hold both indefinitely.
const UploadedSessionRetention = 7 * 24 * time.Hour

// ExpireUploadBatch reconciles a bounded batch of expired, unfinished uploads
// and of uploaded receipts that were never published before the retention
// window. Expiring an uploaded receipt clears its digest, releasing quota and
// leaving the object for the offline collector; it never deletes the object
// itself, which may be shared with a published version.
func (s *Service) ExpireUploadBatch(ctx context.Context, now time.Time, limit int) (int, error) {
	if s == nil || s.db == nil || ctx == nil {
		return 0, errors.New("artifact expiration service is unavailable")
	}
	if now.IsZero() || limit < 1 || limit > maxExpirationBatch {
		return 0, errors.New("artifact expiration time or batch size is invalid")
	}
	expired, err := s.expireIncompleteUploads(ctx, now, limit)
	if err != nil || expired >= limit {
		return expired, err
	}
	stale, err := s.expireUploadedUploads(ctx, now, limit-expired)
	return expired + stale, err
}

// expireIncompleteUploads expires receiving or uploading sessions that never
// completed. RFC3339Nano omits trailing fractional zeroes, so lexical order
// within a second is not chronological. A one-second conservative cutoff avoids
// expiring early and still lets the existing expiry index bound each scan.
func (s *Service) expireIncompleteUploads(ctx context.Context, now time.Time, limit int) (int, error) {
	cutoff := now.UTC().Add(-time.Second).Format(time.RFC3339Nano)
	query := `SELECT upload_session_id, expires_at FROM registry_generic_upload_sessions
		WHERE status IN ('receiving', 'uploading') AND expires_at < ` + bind(s.driver, 1) + `
		ORDER BY expires_at, upload_session_id LIMIT ` + bind(s.driver, 2)
	rows, err := s.db.QueryContext(ctx, query, cutoff, limit)
	if err != nil {
		return 0, errors.New("artifact expiration candidates could not be read")
	}
	type candidate struct{ id, expiry string }
	var candidates []candidate
	for rows.Next() {
		var item candidate
		if err := rows.Scan(&item.id, &item.expiry); err != nil {
			_ = rows.Close()
			return 0, errors.New("artifact expiration candidate is invalid")
		}
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, errors.New("artifact expiration candidates could not be iterated")
	}
	if err := rows.Close(); err != nil {
		return 0, errors.New("artifact expiration candidates could not be closed")
	}
	if len(candidates) == 0 {
		return 0, nil
	}
	// Publish reads and rewrites the same receipts inside the installation
	// write transaction. Expiration takes that lock as well, so a publication
	// cannot observe a receipt after its file was expired without the
	// version being rejected. The comparison predicates revalidate each row
	// against what was read before the lock was acquired.
	count := 0
	err = s.repositories.WithInstallationWriteTransaction(ctx, func(tx *sql.Tx) error {
		for _, item := range candidates {
			expiry, err := time.Parse(time.RFC3339Nano, item.expiry)
			if err != nil {
				return errors.New("artifact expiration candidate has an invalid expiry")
			}
			if now.Before(expiry) {
				continue
			}
			update := `UPDATE registry_generic_upload_sessions SET status = 'expired', upload_claim_id = NULL, updated_at = ` + bind(s.driver, 1) +
				` WHERE upload_session_id = ` + bind(s.driver, 2) + ` AND expires_at = ` + bind(s.driver, 3) + ` AND status IN ('receiving', 'uploading')`
			result, err := tx.ExecContext(ctx, update, now.UTC().Format(time.RFC3339Nano), item.id, item.expiry)
			if err != nil {
				return errors.New("artifact expiration could not be recorded")
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return errors.New("artifact expiration result could not be checked")
			}
			count += int(changed)
		}
		return nil
	})
	return count, err
}

// expireUploadedUploads releases uploaded receipts that were never published.
// The row keeps its path and version so the version still reports an incomplete
// declaration; a publisher must upload the path again before publishing.
func (s *Service) expireUploadedUploads(ctx context.Context, now time.Time, limit int) (int, error) {
	cutoffTime := now.UTC().Add(-UploadedSessionRetention)
	cutoff := cutoffTime.Add(-time.Second).Format(time.RFC3339Nano)
	query := `SELECT upload_session_id, updated_at FROM registry_generic_upload_sessions
		WHERE status = 'uploaded' AND updated_at < ` + bind(s.driver, 1) + `
		ORDER BY updated_at, upload_session_id LIMIT ` + bind(s.driver, 2)
	rows, err := s.db.QueryContext(ctx, query, cutoff, limit)
	if err != nil {
		return 0, errors.New("uploaded artifact expiration candidates could not be read")
	}
	type candidate struct{ id, updated string }
	var candidates []candidate
	for rows.Next() {
		var item candidate
		if err := rows.Scan(&item.id, &item.updated); err != nil {
			_ = rows.Close()
			return 0, errors.New("uploaded artifact expiration candidate is invalid")
		}
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, errors.New("uploaded artifact expiration candidates could not be iterated")
	}
	if err := rows.Close(); err != nil {
		return 0, errors.New("uploaded artifact expiration candidates could not be closed")
	}
	if len(candidates) == 0 {
		return 0, nil
	}
	// A publisher may be reading these receipts to complete a version. The
	// shared installation lock serializes both writers, and the predicate
	// revalidates that the receipt is still the stale uploaded row that was
	// selected; a receipt published in the meantime is left untouched.
	count := 0
	err = s.repositories.WithInstallationWriteTransaction(ctx, func(tx *sql.Tx) error {
		for _, item := range candidates {
			updated, err := time.Parse(time.RFC3339Nano, item.updated)
			if err != nil {
				return errors.New("uploaded artifact expiration candidate has an invalid timestamp")
			}
			if updated.After(cutoffTime) {
				continue
			}
			update := `UPDATE registry_generic_upload_sessions
				SET status = 'expired', object_sha256 = NULL, object_size = NULL, upload_claim_id = NULL, updated_at = ` + bind(s.driver, 1) +
				` WHERE upload_session_id = ` + bind(s.driver, 2) + ` AND status = 'uploaded' AND updated_at = ` + bind(s.driver, 3)
			result, err := tx.ExecContext(ctx, update, now.UTC().Format(time.RFC3339Nano), item.id, item.updated)
			if err != nil {
				return errors.New("uploaded artifact expiration could not be recorded")
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return errors.New("uploaded artifact expiration result could not be checked")
			}
			count += int(changed)
		}
		return nil
	})
	return count, err
}
