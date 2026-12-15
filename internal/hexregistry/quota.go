package hexregistry

import (
	"context"
	"database/sql"
	"errors"
)

const (
	defaultRepositoryHexBytes = 1 << 30
	defaultWorkspaceHexBytes  = 4 << 30
)

func (s *Service) checkQuota(ctx context.Context, tx *sql.Tx, workspace, repository string, size int64) error {
	query := `SELECT w.logical_quota_bytes, r.logical_quota_bytes FROM registry_workspaces w
		JOIN registry_repositories r ON r.workspace_id = w.workspace_id WHERE w.workspace_id = ` + s.bind(1) + ` AND r.repository_id = ` + s.bind(2)
	var workspaceLimit, repoLimit sql.NullInt64
	if err := tx.QueryRowContext(ctx, query, workspace, repository).Scan(&workspaceLimit, &repoLimit); err != nil {
		return err
	}
	for _, limit := range []struct {
		value    sql.NullInt64
		local    bool
		fallback int64
	}{{repoLimit, true, defaultRepositoryHexBytes}, {workspaceLimit, false, defaultWorkspaceHexBytes}} {
		maximum := limit.fallback
		if limit.value.Valid {
			maximum = limit.value.Int64
		}
		remaining := maximum - size
		if remaining < 0 {
			return ErrQuota
		}
		for _, source := range []struct{ table, expression, filter string }{
			{"registry_hex_quota_objects", "tarball_size", ""},
			{"registry_generic_upload_sessions", "expected_size", " AND status IN ('receiving', 'uploading', 'uploaded', 'published')"},
			{"registry_go_module_versions", "zip_size + LENGTH(mod_bytes)", ""},
			{"registry_go_upload_sessions", "zip_size + LENGTH(mod_bytes)", " AND status IN ('receiving', 'uploading', 'uploaded')"},
			{"registry_cargo_versions", "archive_size", ""},
			{"registry_cargo_reservations", "archive_size", " AND status IN ('reserved', 'uploading', 'uploaded') AND NOT EXISTS (SELECT 1 FROM registry_cargo_publications p WHERE p.reservation_id = registry_cargo_reservations.reservation_id)"},
			{"registry_npm_versions", "tarball_size", ""},
			{"registry_npm_reservations", "tarball_size", " AND status IN ('reserved', 'uploading', 'uploaded') AND NOT EXISTS (SELECT 1 FROM registry_npm_publications p WHERE p.reservation_id = registry_npm_reservations.reservation_id)"},
			{"registry_pub_versions", "tarball_size", ""},
			{"registry_pub_reservations", "tarball_size", " AND status IN ('reserved', 'uploading', 'uploaded') AND NOT EXISTS (SELECT 1 FROM registry_pub_publications p WHERE p.reservation_id = registry_pub_reservations.reservation_id)"},
			{"registry_oci_blobs", "size_bytes", ""},
			{"registry_oci_manifests", "LENGTH(content)", ""},
		} {
			if (limit.local || !limit.value.Valid) && source.table != "registry_hex_quota_objects" {
				continue
			}
			query := `SELECT COALESCE(SUM(` + source.expression + `), 0) FROM ` + source.table + ` WHERE workspace_id = ` + s.bind(1) + source.filter
			args := []any{workspace}
			if limit.local {
				query += ` AND repository_id = ` + s.bind(2)
				args = append(args, repository)
			}
			var used int64
			if err := tx.QueryRowContext(ctx, query, args...).Scan(&used); err != nil || used < 0 {
				return errors.New("Hex quota usage could not be checked")
			}
			if used > remaining {
				return ErrQuota
			}
			remaining -= used
		}
	}
	return nil
}
