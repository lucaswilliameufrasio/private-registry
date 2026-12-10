-- +goose Up
CREATE TABLE registry_object_operation_runs (
    id UUID PRIMARY KEY,
    operation TEXT NOT NULL CHECK (operation IN ('serve', 'collect-objects')),
    started_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMPTZ,
    outcome TEXT CHECK (outcome IN ('completed', 'operator-released')),
    CHECK ((finished_at IS NULL) = (outcome IS NULL))
);

CREATE UNIQUE INDEX registry_object_operation_one_active
    ON registry_object_operation_runs ((1)) WHERE finished_at IS NULL;

-- +goose Down
-- Dropping this table discards the operation history. Never downgrade with a run active.
DROP TABLE registry_object_operation_runs;
