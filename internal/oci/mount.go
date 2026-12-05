package oci

import (
	"context"
	"database/sql"
	"errors"

	"private-registry/internal/repositories"
)

// MountBlob adds destination membership for a blob the token owner can read
// at the source. Both repositories must be in the same workspace, where
// their memberships point at the same physical object. A miss (including
// denied source access) tells the caller to open an ordinary upload.
func (s *Service) MountBlob(ctx context.Context, principal Principal, workspace, destination, source, digest string) (bool, error) {
	if !principal.CanWrite {
		return false, ErrUnauthorized
	}
	if !ValidDigest(digest) {
		return false, ErrDigestInvalid
	}
	mounted := false
	err := s.repos.WithOCIWriteTokenTransaction(ctx, principal.bearer, workspace, destination, func(tx *sql.Tx, user string) error {
		// The write-token transaction already checked active membership
		// and user/workspace status. Check the separate source reader grant
		// under the same lock, even for a blob the destination already has.
		query := `SELECT b.size_bytes
			FROM registry_oci_blobs b
			JOIN registry_repositories r ON r.repository_id = b.repository_id AND r.workspace_id = b.workspace_id
			WHERE b.workspace_id = ` + s.bind(1) + ` AND b.repository_id = ` + s.bind(2) + ` AND b.digest = ` + s.bind(3) + `
			AND r.status = 'active' AND r.format = 'oci'
			AND EXISTS (
				SELECT 1 FROM registry_repository_grants g
				WHERE g.repository_id = r.repository_id AND g.workspace_id = r.workspace_id
				AND g.user_id = ` + s.bind(4) + ` AND g.role = 'reader' AND g.revoked_at IS NULL
			)
			AND (r.review_required = 0 OR EXISTS (
				SELECT 1 FROM registry_oci_manifest_references ref
				WHERE ref.repository_id = b.repository_id AND ref.referenced_digest = b.digest AND ref.kind = 'blob'
			))`
		var size int64
		err := tx.QueryRowContext(ctx, query, workspace, source, digest, user).Scan(&size)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return ErrUnavailable
		}
		if err := s.recordBlobMembership(ctx, tx, user, workspace, destination, digest, size); err != nil {
			return err
		}
		if err := repositories.RecordAudit(ctx, tx, s.driver, user, "oci_blob.mounted", "oci_blob", destination+"@"+digest); err != nil {
			return err
		}
		mounted = true
		return nil
	})
	if err != nil {
		return false, writeError(err)
	}
	return mounted, nil
}
