package oci

import (
	"context"

	"private-registry/internal/oci/manifest"
)

type Referrer = manifest.Referrer

// ListReferrers uses the same repository-wide digest namespace as GetManifest.
// Only published matches from the index are loaded, with one row of lookahead.
func (s *Service) ListReferrers(ctx context.Context, repository, subject, artifactType, after string, limit int) ([]Referrer, string, error) {
	if !ValidDigest(subject) || (after != "" && !ValidDigest(after)) {
		return nil, "", ErrDigestInvalid
	}
	if limit < 1 || limit > 100 {
		return nil, "", ErrManifestInvalid
	}
	query := `SELECT r.digest, m.media_type, m.content
		FROM registry_oci_referrers r
		JOIN registry_oci_manifests m ON m.repository_id = r.repository_id AND m.digest = r.digest
		WHERE r.repository_id = ` + s.bind(1) + ` AND r.subject_digest = ` + s.bind(2) + ` AND r.digest > ` + s.bind(3)
	args := []any{repository, subject, after}
	if artifactType != "" {
		args = append(args, manifest.ArtifactTypeKey(artifactType))
		query += ` AND r.artifact_type_hash = ` + s.bind(len(args))
	}
	args = append(args, limit+1)
	query += ` ORDER BY r.digest LIMIT ` + s.bind(len(args))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, "", ErrUnavailable
	}
	defer rows.Close()
	referrers := make([]Referrer, 0, limit)
	pageBytes := 0
	for rows.Next() {
		var digest, mediaType string
		var body []byte
		if err := rows.Scan(&digest, &mediaType, &body); err != nil {
			return nil, "", ErrUnavailable
		}
		if len(referrers) == limit || (len(referrers) > 0 && pageBytes+len(body) > MaxManifestBytes) {
			return referrers, referrers[len(referrers)-1].Digest, nil
		}
		target, ref := manifest.ParseReferrer(mediaType, digest, body)
		if target != subject || (artifactType != "" && ref.ArtifactType != artifactType) {
			return nil, "", ErrUnavailable
		}
		pageBytes += ref.Size
		referrers = append(referrers, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, "", ErrUnavailable
	}
	return referrers, "", nil
}
