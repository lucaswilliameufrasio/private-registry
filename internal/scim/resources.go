package scim

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/config"
)

const (
	users  = "Users"
	groups = "Groups"
)

type Member struct {
	Value string `json:"value"`
}

type Resource struct {
	Schemas     []string          `json:"schemas,omitempty"`
	ID          string            `json:"id,omitempty"`
	ExternalID  string            `json:"externalId"`
	UserName    string            `json:"userName,omitempty"`
	DisplayName string            `json:"displayName,omitempty"`
	Active      *bool             `json:"active,omitempty"`
	Members     *[]Member         `json:"members,omitempty"`
	Meta        map[string]string `json:"meta,omitempty"`
}

func userSchema(collection string) string {
	return "urn:ietf:params:scim:schemas:core:2.0:" + strings.TrimSuffix(collection, "s")
}

func (r Resource) valid(collection string) bool {
	if !validText(r.ExternalID, 1024) {
		return false
	}
	if collection == users {
		return validText(r.UserName, 200) && validText(r.DisplayName, 200) && r.Members == nil
	}
	return validText(r.DisplayName, 200) && r.UserName == "" && r.Active == nil &&
		(r.Members == nil || len(*r.Members) <= maxResources)
}

func source(collection string) (table, idColumn string) {
	if collection == users {
		return "registry_scim_users", "user_id"
	}
	return "registry_scim_groups", "group_id"
}

func (t transaction) find(collection, column, value string, tombstones bool) (Resource, error) {
	table, id := source(collection)
	selected := id + ", external_id, display_name"
	if collection == users {
		selected += ", username, active"
	}
	query := `SELECT ` + selected + ` FROM ` + table + ` WHERE ` + column + ` = $1`
	if !tombstones {
		query += ` AND deleted = 0`
	}
	var r Resource
	fields := []any{&r.ID, &r.ExternalID, &r.DisplayName}
	var active int
	if collection == users {
		fields = append(fields, &r.UserName, &active)
	}
	if err := t.row(query, value).Scan(fields...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Resource{}, ErrNotFound
		}
		return Resource{}, err
	}
	if collection == users {
		value := active == 1
		r.Active = &value
	} else {
		members, err := t.members(r.ID)
		if err != nil {
			return Resource{}, err
		}
		r.Members = &members
	}
	r.Schemas = []string{userSchema(collection)}
	r.Meta = map[string]string{"resourceType": strings.TrimSuffix(collection, "s")}
	return r, nil
}

func (t transaction) members(group string) ([]Member, error) {
	rows, err := t.rows(`SELECT m.user_id FROM registry_scim_members m JOIN registry_scim_users s ON s.user_id = m.user_id
		WHERE m.group_id = $1 AND s.deleted = 0 ORDER BY m.user_id`, group)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	members := []Member{}
	for rows.Next() {
		var member Member
		if err := rows.Scan(&member.Value); err != nil {
			return nil, err
		}
		members = append(members, member)
	}
	return members, rows.Err()
}

func (t transaction) save(collection string, r Resource, existing bool, issuer string) error {
	table, id := source(collection)
	nameColumn, name := "display_name", r.DisplayName
	if collection == users {
		nameColumn, name = "username", r.UserName
	}
	var occupied bool
	if err := t.row(`SELECT EXISTS (SELECT 1 FROM `+table+` WHERE `+nameColumn+` = $1 AND deleted = 0 AND `+id+` <> $2)`, name, r.ID).Scan(&occupied); err != nil {
		return err
	}
	if occupied {
		// Authentik reacts to 409 by looking up the name. Never let a
		// name collision correlate it with a different external identity.
		return ErrInvalid
	}
	if collection == groups {
		return t.exec(`INSERT INTO registry_scim_groups (group_id, external_id, display_name)
			VALUES ($1, $2, $3) ON CONFLICT (group_id) DO UPDATE SET display_name = excluded.display_name, deleted = 0`, r.ID, r.ExternalID, r.DisplayName)
	}
	stamp := t.now.Format(time.RFC3339Nano)
	if !existing {
		// Never discover or adopt a registry account by username or email.
		if err := t.exec(`INSERT INTO registry_users (user_id, display_name, status, created_at, updated_at)
			VALUES ($1, $2, 'suspended', $3, $3)`, r.ID, r.DisplayName, stamp); err != nil {
			return err
		}
		if err := t.exec(`INSERT INTO registry_external_identities (external_identity_id, user_id, provider_id, issuer, subject, created_at)
			VALUES ($1, $2, 'authentik', $3, $4, $5)`, uuid.NewString(), r.ID, issuer, r.ExternalID, stamp); err != nil {
			return err
		}
	}
	active := 1
	if r.Active != nil && !*r.Active {
		active = 0
	}
	if err := t.exec(`INSERT INTO registry_scim_users (user_id, external_id, username, display_name, active, blocked)
		VALUES ($1, $2, $3, $4, $5, 1) ON CONFLICT (user_id) DO UPDATE SET username = excluded.username,
		display_name = excluded.display_name, active = excluded.active, deleted = 0,
		exception_until_ms = CASE WHEN excluded.active = 0 THEN 0 ELSE registry_scim_users.exception_until_ms END`,
		r.ID, r.ExternalID, r.UserName, r.DisplayName, active); err != nil {
		return err
	}
	return t.exec(`UPDATE registry_users SET display_name = $1, updated_at = $2 WHERE user_id = $3`, r.DisplayName, stamp, r.ID)
}

type membership struct {
	GroupID string `json:"group_id"`
	UserID  string `json:"user_id"`
}

// syncMembers applies the difference for one group or for the whole directory.
// Snapshot members have already been validated against the incoming users.
func (t transaction) syncMembers(groupID string, desired []membership) error {
	data, err := json.Marshal(desired)
	if err != nil {
		return err
	}
	const columns = `SELECT group_id, user_id FROM `
	incoming := `WITH incoming(group_id, user_id) AS (
		SELECT json_extract(value, '$.group_id'), json_extract(value, '$.user_id') FROM json_each($1)) `
	if t.driver == config.Postgres {
		incoming = `WITH incoming AS (
			SELECT * FROM jsonb_to_recordset($1::jsonb) AS entry(group_id TEXT, user_id TEXT)) `
	}
	args := []any{string(data)}
	current := columns + `registry_scim_members`
	if groupID != "" {
		var invalid bool
		if err := t.row(incoming+`SELECT EXISTS (
			SELECT 1 FROM incoming i LEFT JOIN registry_scim_users s ON s.user_id = i.user_id AND s.deleted = 0
			WHERE s.user_id IS NULL)`, args...).Scan(&invalid); err != nil {
			return err
		}
		if invalid {
			return ErrInvalid
		}
		current += ` WHERE group_id = $2`
		args = append(args, groupID)
	}
	if err := t.exec(incoming+`DELETE FROM registry_scim_members WHERE (group_id, user_id) IN (`+
		current+` EXCEPT `+columns+`incoming)`, args...); err != nil {
		return err
	}
	return t.exec(incoming+`INSERT INTO registry_scim_members (group_id, user_id) `+
		columns+`incoming EXCEPT `+current, args...)
}

func (t transaction) remove(collection, id string) error {
	if collection == groups {
		if err := t.exec(`DELETE FROM registry_scim_members WHERE group_id = $1`, id); err != nil {
			return err
		}
		return t.exec(`UPDATE registry_scim_groups SET deleted = 1 WHERE group_id = $1`, id)
	}
	if err := t.exec(`DELETE FROM registry_scim_members WHERE user_id = $1`, id); err != nil {
		return err
	}
	return t.exec(`UPDATE registry_scim_users SET deleted = 1, active = 0, exception_until_ms = 0 WHERE user_id = $1`, id)
}

// updateGrants retains independent source rows, including grants created by
// hand. A directory mapping cannot grant workspace membership or publishing.
func (t transaction) updateGrants(expand bool) error {
	const eligible = ` FROM registry_scim_mappings m
		JOIN registry_scim_groups g ON g.external_id = m.group_external_id AND g.deleted = 0 AND m.enabled = 1
		JOIN registry_scim_members gm ON gm.group_id = g.group_id
		JOIN registry_scim_users s ON s.user_id = gm.user_id AND s.active = 1 AND s.deleted = 0
		JOIN registry_workspace_memberships w ON w.workspace_id = m.workspace_id AND w.user_id = s.user_id AND w.status = 'active'
		JOIN registry_workspaces ws ON ws.workspace_id = m.workspace_id AND ws.status = 'active'
		JOIN registry_repositories r ON r.repository_id = m.repository_id AND r.workspace_id = m.workspace_id AND r.status = 'active'`
	stamp := t.now.Format(time.RFC3339Nano)
	if err := t.exec(`UPDATE registry_repository_grants SET revoked_at = $1, revocation_reason = 'membership_inactive'
		WHERE scim_mapping_id IS NOT NULL AND revoked_at IS NULL AND NOT EXISTS (SELECT 1`+eligible+`
		WHERE m.mapping_id = registry_repository_grants.scim_mapping_id AND s.user_id = registry_repository_grants.user_id)`, stamp); err != nil {
		return err
	}
	if !expand {
		return nil
	}
	rows, err := t.rows(`SELECT m.mapping_id, m.workspace_id, m.repository_id, s.user_id, m.created_by` + eligible + `
		JOIN registry_users u ON u.user_id = s.user_id AND u.status = 'active'
		WHERE NOT EXISTS (SELECT 1 FROM registry_repository_grants rg WHERE rg.scim_mapping_id = m.mapping_id
			AND rg.user_id = s.user_id AND rg.revoked_at IS NULL)`)
	if err != nil {
		return err
	}
	var additions [][5]string
	for rows.Next() {
		var values [5]string
		if err := rows.Scan(&values[0], &values[1], &values[2], &values[3], &values[4]); err != nil {
			rows.Close()
			return err
		}
		additions = append(additions, values)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, values := range additions {
		if err := t.exec(`INSERT INTO registry_repository_grants (grant_id, scim_mapping_id, workspace_id, repository_id, user_id, granted_by, granted_at, role)
			VALUES ($1, $2, $3, $4, $5, $6, $7, 'reader')`, uuid.NewString(), values[0], values[1], values[2], values[3], values[4], stamp); err != nil {
			return err
		}
	}
	return nil
}

func (d *Directory) mutate(ctx context.Context, collection, method, id string, input Resource, ops []operation) (Resource, error) {
	var result Resource
	err := d.write(ctx, func(t transaction) error {
		h, err := t.health()
		if err != nil {
			return err
		}
		// Settle an expired deadline before applying a potentially
		// re-enabling change, so credentials cannot outlive the outage.
		if err := t.enforce(h, ""); err != nil {
			return err
		}
		_, idColumn := source(collection)
		var previous Resource
		existing := true
		switch method {
		case "POST":
			previous, err = t.find(collection, "external_id", input.ExternalID, false)
			if err == nil {
				if collection == users && input.UserName != previous.UserName ||
					collection == groups && input.DisplayName != previous.DisplayName {
					return ErrInvalid
				}
				return ErrConflict
			}
			if !errors.Is(err, ErrNotFound) {
				return err
			}
			// A new or restored resource consumes a live slot. Keep
			// tombstones so the same external identity always gets its ID.
			table, _ := source(collection)
			var count int
			if err := t.row(`SELECT count(*) FROM ` + table + ` WHERE deleted = 0`).Scan(&count); err != nil {
				return err
			}
			if count >= maxResources {
				return ErrConflict
			}
			previous, err = t.find(collection, "external_id", input.ExternalID, true)
			if errors.Is(err, ErrNotFound) {
				existing = false
				previous.ID = uuid.NewString()
			} else if err != nil {
				return err
			}
		default:
			previous, err = t.find(collection, idColumn, id, false)
			if err != nil {
				return err
			}
		}
		if method == "DELETE" {
			if err := t.remove(collection, id); err != nil {
				return err
			}
		} else {
			switch method {
			case "PATCH":
				input, err = applyPatch(collection, previous, ops)
				if err != nil {
					return err
				}
			case "PUT":
				if input.ExternalID == "" {
					input.ExternalID = previous.ExternalID
				}
				if input.Active == nil {
					input.Active = previous.Active
				}
				if collection == groups && input.Members == nil {
					empty := []Member{}
					input.Members = &empty
				}
			}
			if input.ID != "" && input.ID != previous.ID || existing && input.ExternalID != previous.ExternalID {
				return ErrInvalid
			}
			input.ID = previous.ID
			if collection == users && input.DisplayName == "" {
				input.DisplayName = input.UserName
			}
			if !input.valid(collection) {
				return ErrInvalid
			}
			// A recorded deactivation needs a healthy feed before a
			// subsequent incremental may reverse it.
			if !h.healthy() && previous.Active != nil && !*previous.Active && (input.Active == nil || *input.Active) {
				return ErrConflict
			}
			if err := t.save(collection, input, existing, h.Issuer); err != nil {
				return err
			}
			if collection == groups && input.Members != nil {
				desired := make([]membership, 0, len(*input.Members))
				for _, member := range *input.Members {
					desired = append(desired, membership{GroupID: input.ID, UserID: member.Value})
				}
				if err := t.syncMembers(input.ID, desired); err != nil {
					return err
				}
			}
			result, err = t.find(collection, idColumn, input.ID, false)
			if err != nil {
				return err
			}
		}
		if err := t.enforce(h, ""); err != nil {
			return err
		}
		if err := t.updateGrants(h.healthy()); err != nil {
			return err
		}
		return t.revision()
	})
	return result, err
}

type Snapshot struct {
	Revision   int64      `json:"revision"`
	ObservedAt time.Time  `json:"observed_at"`
	Users      []Resource `json:"users"`
	Groups     []Resource `json:"groups"`
}

// Reconcile takes a complete snapshot from a separately authenticated reader
// of the authoritative directory. Member values here are external IDs.
func (d *Directory) Reconcile(ctx context.Context, snapshot Snapshot, interval time.Duration) error {
	if snapshot.Users == nil || snapshot.Groups == nil || len(snapshot.Users) > maxResources || len(snapshot.Groups) > maxResources {
		return ErrInvalid
	}
	return d.write(ctx, func(t transaction) error {
		h, err := t.health()
		if err != nil {
			return err
		}
		if snapshot.Revision != h.Revision || snapshot.ObservedAt.UnixMilli() <= max(h.ReconciledAt, h.FailedSince) {
			return ErrConflict
		}
		if interval < time.Minute || snapshot.ObservedAt.After(t.now) || !snapshot.ObservedAt.Add(interval).After(t.now) {
			return ErrInvalid
		}
		if err := t.enforce(h, ""); err != nil {
			return err
		}
		for _, statement := range []string{
			`UPDATE registry_scim_users SET deleted = 1 WHERE deleted = 0`,
			`UPDATE registry_scim_groups SET deleted = 1 WHERE deleted = 0`,
		} {
			if err := t.exec(statement); err != nil {
				return err
			}
		}
		identities := make(map[string]string, len(snapshot.Users))
		for _, r := range snapshot.Users {
			if r.Active == nil || !r.valid(users) || identities[r.ExternalID] != "" {
				return ErrInvalid
			}
			id, err := t.snapshotSave(users, r, h.Issuer)
			if err != nil {
				return err
			}
			identities[r.ExternalID] = id
		}
		groupIDs := make(map[string]bool, len(snapshot.Groups))
		desired := []membership{}
		for _, r := range snapshot.Groups {
			if r.Members == nil || !r.valid(groups) || groupIDs[r.ExternalID] {
				return ErrInvalid
			}
			groupIDs[r.ExternalID] = true
			groupID, err := t.snapshotSave(groups, r, h.Issuer)
			if err != nil {
				return err
			}
			for _, member := range *r.Members {
				id := identities[member.Value]
				if id == "" {
					return ErrInvalid
				}
				desired = append(desired, membership{GroupID: groupID, UserID: id})
			}
		}
		if err := t.syncMembers("", desired); err != nil {
			return err
		}
		if err := t.exec(`UPDATE registry_scim_users SET active = 0 WHERE deleted = 1 AND active <> 0`); err != nil {
			return err
		}
		// Snapshot processing can cross the previous access deadline. Settle
		// revocations before removing the old outage and exception state.
		t.now = d.now().UTC()
		h, err = t.health()
		if err != nil {
			return err
		}
		if !snapshot.ObservedAt.Add(interval).After(t.now) {
			return ErrInvalid
		}
		if err := t.enforce(h, ""); err != nil {
			return err
		}
		if err := t.exec(`UPDATE registry_scim_users SET exception_until_ms = 0 WHERE exception_until_ms <> 0`); err != nil {
			return err
		}
		h.ReconciledAt, h.ExpectedBy = snapshot.ObservedAt.UnixMilli(), snapshot.ObservedAt.Add(interval).UnixMilli()
		h.FailedSince, h.BlockAt = 0, 0
		if err := t.exec(`UPDATE registry_scim_directory SET reconciled_at_ms = $1, expected_by_ms = $2,
			grace_ms = COALESCE(next_grace_ms, grace_ms), next_grace_ms = NULL,
			failed_since_ms = 0, failure_code = '', revision = revision + 1 WHERE singleton_id = 1`, h.ReconciledAt, h.ExpectedBy); err != nil {
			return err
		}
		if err := t.enforce(h, ""); err != nil {
			return err
		}
		if err := t.updateGrants(true); err != nil {
			return err
		}
		return t.audit("", "scim.reconciled", "scim_directory", "authentik")
	})
}

func (t transaction) snapshotSave(collection string, r Resource, issuer string) (string, error) {
	table, idColumn := source(collection)
	err := t.row(`SELECT `+idColumn+` FROM `+table+` WHERE external_id = $1`, r.ExternalID).Scan(&r.ID)
	if errors.Is(err, sql.ErrNoRows) {
		r.ID = uuid.NewString()
	} else if err != nil {
		return "", err
	}
	return r.ID, t.save(collection, r, err == nil, issuer)
}

func sortMembers(members map[string]Member) []Member {
	result := make([]Member, 0, len(members))
	for _, member := range members {
		result = append(result, member)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Value < result[j].Value })
	return result
}
