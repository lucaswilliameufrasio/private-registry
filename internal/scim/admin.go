package scim

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

type Failure struct {
	Revision int64     `json:"revision"`
	Observed time.Time `json:"observed_at"`
	Code     string    `json:"code"`
}

func (d *Directory) ReportFailure(ctx context.Context, failure Failure) error {
	if failure.Code != "source_unavailable" && failure.Code != "snapshot_incomplete" {
		return ErrInvalid
	}
	return d.write(ctx, func(t transaction) error {
		h, err := t.health()
		if err != nil {
			return err
		}
		if failure.Revision != h.Revision || failure.Observed.UnixMilli() <= h.ReconciledAt {
			return ErrConflict
		}
		if failure.Observed.After(t.now) || failure.Observed.Before(t.now.Add(-time.Hour)) {
			return ErrInvalid
		}
		if h.FailedSince == 0 {
			var grace int64
			if err := t.row(`SELECT grace_ms FROM registry_scim_directory WHERE singleton_id = 1`).Scan(&grace); err != nil {
				return err
			}
			h.FailedSince, h.FailureCode = failure.Observed.UnixMilli(), failure.Code
			h.BlockAt = h.FailedSince + grace
		}
		// Persist the outage independently of account revocation work.
		return t.recordFailure(h)
	})
}

func (t transaction) localAdmin(actor string) error {
	var allowed bool
	err := t.row(`SELECT EXISTS (SELECT 1 FROM registry_users u
		JOIN registry_local_credentials c ON c.user_id = u.user_id
		JOIN registry_instance_admins a ON a.user_id = u.user_id
		WHERE u.user_id = $1 AND u.status = 'active'
		AND NOT EXISTS (SELECT 1 FROM registry_scim_users s WHERE s.user_id = u.user_id))`, actor).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrForbidden
	}
	return nil
}

type Affected struct {
	UserID         string `json:"user_id"`
	Blocked        bool   `json:"blocked"`
	ExceptionUntil int64  `json:"exception_until_ms,omitempty"`
}

func (d *Directory) Affected(ctx context.Context) ([]Affected, error) {
	result := []Affected{}
	err := d.write(ctx, func(t transaction) error {
		rows, err := t.rows(`SELECT user_id, blocked, exception_until_ms FROM registry_scim_users
			WHERE active = 1 AND deleted = 0 AND (blocked = 1 OR exception_until_ms > $1) ORDER BY user_id`, t.now.UnixMilli())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var user Affected
			var blocked int
			if err := rows.Scan(&user.UserID, &blocked, &user.ExceptionUntil); err != nil {
				return err
			}
			user.Blocked = blocked == 1
			result = append(result, user)
		}
		return rows.Err()
	})
	return result, err
}

// GrantException bypasses only the outage block. It cannot alter the SCIM
// active flag, recreate a revoked grant, or resurrect any credential.
func (d *Directory) GrantException(ctx context.Context, actor, user, reason string, duration time.Duration) error {
	if !validID(user) || !validText(reason, 512) || duration < time.Minute || duration > time.Hour {
		return ErrInvalid
	}
	return d.write(ctx, func(t transaction) error {
		if err := t.localAdmin(actor); err != nil {
			return err
		}
		h, err := t.health()
		if err != nil {
			return err
		}
		if h.ReconciledAt == 0 || h.BlockAt == 0 || h.BlockAt > t.now.UnixMilli() {
			return ErrConflict
		}
		if err := t.enforce(h, user); err != nil {
			return err
		}
		var eligible bool
		if err := t.row(`SELECT EXISTS (SELECT 1 FROM registry_scim_users s JOIN registry_users u ON u.user_id = s.user_id
			WHERE s.user_id = $1 AND s.active = 1 AND s.deleted = 0 AND s.blocked = 1 AND u.status = 'suspended')`, user).Scan(&eligible); err != nil {
			return err
		}
		if !eligible {
			return ErrConflict
		}
		exception, until := uuid.NewString(), t.now.Add(duration).UnixMilli()
		if err := t.exec(`INSERT INTO registry_scim_exceptions (exception_id, user_id, actor_user_id, reason, expires_at_ms)
			VALUES ($1, $2, $3, $4, $5)`, exception, user, actor, reason, until); err != nil {
			return err
		}
		if err := t.exec(`UPDATE registry_scim_users SET exception_until_ms = $1 WHERE user_id = $2`, until, user); err != nil {
			return err
		}
		if err := t.enforce(h, user); err != nil {
			return err
		}
		return t.audit(actor, "scim.exception_granted", "scim_exception", exception)
	})
}

type Mapping struct {
	ExternalGroupID string `json:"external_group_id"`
	WorkspaceID     string `json:"workspace_id"`
	RepositoryID    string `json:"repository_id"`
}

func (d *Directory) SetMapping(ctx context.Context, actor string, m Mapping, enabled bool) error {
	if !validID(m.WorkspaceID) || !validID(m.RepositoryID) || !validText(m.ExternalGroupID, 1024) {
		return ErrInvalid
	}
	return d.write(ctx, func(t transaction) error {
		if err := t.localAdmin(actor); err != nil {
			return err
		}
		h, err := t.health()
		if err != nil {
			return err
		}
		var id string
		err = t.row(`SELECT mapping_id FROM registry_scim_mappings WHERE group_external_id = $1
			AND workspace_id = $2 AND repository_id = $3`, m.ExternalGroupID, m.WorkspaceID, m.RepositoryID).Scan(&id)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if id == "" && !enabled {
			return nil
		}
		if enabled {
			var exists bool
			if err := t.row(`SELECT EXISTS (SELECT 1 FROM registry_repositories
				WHERE workspace_id = $1 AND repository_id = $2 AND status = 'active')`, m.WorkspaceID, m.RepositoryID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrNotFound
			}
			if id == "" {
				var count int
				if err := t.row(`SELECT count(*) FROM registry_scim_mappings`).Scan(&count); err != nil {
					return err
				}
				if count >= 1000 {
					return ErrConflict
				}
				id = uuid.NewString()
				if err := t.exec(`INSERT INTO registry_scim_mappings (mapping_id, group_external_id, workspace_id, repository_id, created_by)
					VALUES ($1, $2, $3, $4, $5)`, id, m.ExternalGroupID, m.WorkspaceID, m.RepositoryID, actor); err != nil {
					return err
				}
			}
		}
		flag := 0
		if enabled {
			flag = 1
		}
		if err := t.exec(`UPDATE registry_scim_mappings SET enabled = $1 WHERE mapping_id = $2`, flag, id); err != nil {
			return err
		}
		if err := t.enforce(h, ""); err != nil {
			return err
		}
		if err := t.updateGrants(enabled && h.healthy()); err != nil {
			return err
		}
		action := "scim.mapping_removed"
		if enabled {
			action = "scim.mapping_allowed"
		}
		return t.audit(actor, action, "scim_mapping", id)
	})
}
