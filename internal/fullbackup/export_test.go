package fullbackup

import (
	"context"
	"database/sql"

	"filippo.io/age"
)

// RecipientFingerprint exposes the bucket prefix derivation to tests outside
// the package, such as the integration journey that tampers with one object.
func RecipientFingerprint(recipient age.Recipient) (string, error) {
	return recipientFingerprint(recipient)
}

// RequireEmptyPostgresTargetForTest exposes the guard that decides whether a
// PostgreSQL target may receive a restore, so the integration test can prove
// it rejects objects that are not relations without running a restore.
func RequireEmptyPostgresTargetForTest(ctx context.Context, db *sql.DB) error {
	return requireEmptyPostgresTarget(ctx, db)
}
