-- +goose Up
-- Requires migration 50. Apply with registry migrate so the published
-- manifests are indexed in the same transaction as this schema change.
CREATE TABLE registry_oci_referrers (
    repository_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    subject_digest TEXT NOT NULL,
    artifact_type_hash TEXT NOT NULL,
    PRIMARY KEY (repository_id, digest),
    FOREIGN KEY (repository_id, digest) REFERENCES registry_oci_manifests (repository_id, digest) ON DELETE CASCADE
);
CREATE INDEX registry_oci_referrers_subject_idx ON registry_oci_referrers (repository_id, subject_digest, digest);
CREATE INDEX registry_oci_referrers_artifact_idx ON registry_oci_referrers (repository_id, subject_digest, artifact_type_hash, digest);

-- +goose Down
DROP TABLE registry_oci_referrers;
