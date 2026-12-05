-- +goose Up
CREATE TABLE registry_scim_directory (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    issuer TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 0,
    expected_by_ms BIGINT NOT NULL DEFAULT 0,
    grace_ms BIGINT NOT NULL,
    next_grace_ms BIGINT,
    reconciled_at_ms BIGINT NOT NULL DEFAULT 0,
    failed_since_ms BIGINT NOT NULL DEFAULT 0,
    failure_code TEXT NOT NULL DEFAULT ''
);

CREATE TABLE registry_scim_users (
    user_id TEXT PRIMARY KEY REFERENCES registry_users (user_id),
    external_id TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL,
    display_name TEXT NOT NULL,
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
    blocked INTEGER NOT NULL DEFAULT 0 CHECK (blocked IN (0, 1)),
    exception_until_ms BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX registry_scim_users_name ON registry_scim_users (username) WHERE deleted = 0;

-- NULL means no deadline; zero denies accounts not present in a trusted feed.
CREATE VIEW registry_scim_access_deadlines AS
SELECT s.user_id,
    CASE
        WHEN s.active = 0 OR s.deleted = 1 OR COALESCE(d.reconciled_at_ms, 0) = 0 THEN 0
        WHEN outage_ms IS NULL THEN NULL
        WHEN s.exception_until_ms > outage_ms THEN s.exception_until_ms
        ELSE outage_ms
    END AS expires_at_ms
FROM registry_scim_users s
LEFT JOIN (
    SELECT singleton_id, reconciled_at_ms,
        COALESCE(NULLIF(failed_since_ms, 0), NULLIF(expected_by_ms, 0)) + grace_ms AS outage_ms
    FROM registry_scim_directory
) d ON d.singleton_id = 1;

-- Read-time authority must not wait for the installation write lock or sweep.
CREATE VIEW registry_authorized_users AS
SELECT u.user_id FROM registry_users u
WHERE u.status = 'active' AND NOT EXISTS (
    SELECT 1 FROM registry_scim_access_deadlines a WHERE a.user_id = u.user_id
        AND a.expires_at_ms <= FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT
);

CREATE TABLE registry_scim_groups (
    group_id TEXT PRIMARY KEY,
    external_id TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1))
);
CREATE UNIQUE INDEX registry_scim_groups_name ON registry_scim_groups (display_name) WHERE deleted = 0;

CREATE TABLE registry_scim_members (
    group_id TEXT NOT NULL REFERENCES registry_scim_groups (group_id),
    user_id TEXT NOT NULL REFERENCES registry_scim_users (user_id),
    PRIMARY KEY (group_id, user_id)
);

CREATE TABLE registry_scim_mappings (
    mapping_id TEXT PRIMARY KEY,
    group_external_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    repository_id TEXT NOT NULL,
    created_by TEXT NOT NULL REFERENCES registry_users (user_id),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    UNIQUE (group_external_id, repository_id),
    FOREIGN KEY (repository_id, workspace_id) REFERENCES registry_repositories (repository_id, workspace_id)
);

ALTER TABLE registry_repository_grants ADD COLUMN scim_mapping_id TEXT REFERENCES registry_scim_mappings (mapping_id);
DROP INDEX registry_repository_grants_active_unique_idx;
CREATE UNIQUE INDEX registry_repository_grants_active_unique_idx
    ON registry_repository_grants (repository_id, user_id, role) WHERE revoked_at IS NULL AND scim_mapping_id IS NULL;
CREATE UNIQUE INDEX registry_repository_grants_scim_unique_idx
    ON registry_repository_grants (scim_mapping_id, user_id) WHERE revoked_at IS NULL AND scim_mapping_id IS NOT NULL;

CREATE TABLE registry_scim_exceptions (
    exception_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES registry_scim_users (user_id),
    actor_user_id TEXT NOT NULL REFERENCES registry_users (user_id),
    reason TEXT NOT NULL,
    expires_at_ms BIGINT NOT NULL
);

ALTER TABLE registry_oci_reviews ADD COLUMN scim_invalidated INTEGER NOT NULL DEFAULT 0
    CHECK (scim_invalidated IN (0, 1));
ALTER TABLE registry_hex_releases ADD COLUMN scim_invalidated INTEGER NOT NULL DEFAULT 0
    CHECK (scim_invalidated IN (0, 1));
ALTER TABLE registry_generic_artifact_versions ADD COLUMN scim_invalidated INTEGER NOT NULL DEFAULT 0
    CHECK (scim_invalidated IN (0, 1));
ALTER TABLE registry_generic_artifact_versions
    DROP CONSTRAINT registry_generic_artifact_ver_repository_id_collection_name_key;
CREATE UNIQUE INDEX registry_generic_artifact_versions_label_idx
    ON registry_generic_artifact_versions (repository_id, collection_name, version_label)
    WHERE status <> 'receiving' OR scim_invalidated = 0;

-- +goose Down
-- Forward-only: provenance, invalidations and directory audit must survive upgrades.
SELECT 1 FROM registry_scim_rollback_is_not_supported;
