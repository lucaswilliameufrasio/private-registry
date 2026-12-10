-- +goose Up
ALTER TABLE registry_repositories DROP CONSTRAINT registry_repositories_format_check;
ALTER TABLE registry_repositories ADD CONSTRAINT registry_repositories_format_check
    CHECK (format IN ('generic', 'go', 'cargo', 'npm', 'pub', 'oci', 'hex'));

CREATE TABLE registry_hex_releases (
    release_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    repository_id TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'hex' CHECK (format = 'hex'),
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    inner_sha256 TEXT NOT NULL CHECK (length(inner_sha256) = 64),
    tarball_sha256 TEXT NOT NULL CHECK (length(tarball_sha256) = 64),
    tarball_size BIGINT NOT NULL CHECK (tarball_size BETWEEN 1 AND 8388608),
    dependencies TEXT NOT NULL CHECK (length(dependencies) <= 49152),
    publisher_id TEXT NOT NULL REFERENCES registry_users (user_id),
    publisher_grant_id TEXT NOT NULL REFERENCES registry_repository_grants (grant_id),
    status TEXT NOT NULL CHECK (status IN ('storing', 'pending', 'approved', 'rejected')),
    reservation_expires_at BIGINT CHECK (reservation_expires_at > 0),
    review_sequence BIGINT CHECK (review_sequence > 0),
    reviewer_id TEXT REFERENCES registry_users (user_id) CHECK (reviewer_id <> publisher_id),
    CHECK ((status IN ('storing', 'pending')) = (reviewer_id IS NULL)),
    CHECK ((status = 'storing') = (reservation_expires_at IS NOT NULL)),
    CHECK ((status = 'storing') = (review_sequence IS NULL)),
    FOREIGN KEY (repository_id, workspace_id, format) REFERENCES registry_repositories (repository_id, workspace_id, format)
);
CREATE INDEX registry_hex_workspace_usage_idx ON registry_hex_releases (workspace_id, repository_id, status);
CREATE UNIQUE INDEX registry_hex_review_sequence_idx ON registry_hex_releases (repository_id, review_sequence)
    WHERE review_sequence IS NOT NULL;
CREATE UNIQUE INDEX registry_hex_active_version_idx ON registry_hex_releases (repository_id, name, version)
    WHERE status <> 'rejected';
CREATE INDEX registry_hex_rejected_retry_idx ON registry_hex_releases (repository_id, name, version, publisher_id, tarball_sha256)
    WHERE status = 'rejected';

CREATE VIEW registry_hex_quota_objects AS
    SELECT release_id, workspace_id, repository_id, tarball_size FROM registry_hex_releases
    WHERE reservation_expires_at IS NULL OR reservation_expires_at > EXTRACT(EPOCH FROM statement_timestamp());

CREATE TABLE registry_hex_keys (
    key_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    repository_id TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'hex' CHECK (format = 'hex'),
    public_key TEXT NOT NULL,
    sealed_key BYTEA NOT NULL,
    retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
    FOREIGN KEY (repository_id, workspace_id, format) REFERENCES registry_repositories (repository_id, workspace_id, format)
);
CREATE INDEX registry_hex_keys_scope_idx ON registry_hex_keys (repository_id, retired, key_id);

-- +goose Down
-- Forward-only: release identities and signing trust must not be discarded.
