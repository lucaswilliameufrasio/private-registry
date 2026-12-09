-- +goose Up
-- Dead-letter diagnostics carry the real failure reason that ended the job, not
-- only the generic retry label. It is written in the same statement as the dead
-- status, so a crash cannot leave a dead job without its reason.
ALTER TABLE registry_jobs ADD COLUMN dead_letter_code TEXT
    CHECK (dead_letter_code IS NULL OR length(dead_letter_code) BETWEEN 1 AND 80);

-- +goose Down
-- Forward-only: dead-letter diagnostics are audit evidence.
