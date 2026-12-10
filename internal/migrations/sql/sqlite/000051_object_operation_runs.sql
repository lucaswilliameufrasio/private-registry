-- +goose Up
-- SQLite uses an OS file lock that stays held until the process finishes.
-- The durable cross-host operation journal is only used on PostgreSQL.
SELECT 1;

-- +goose Down
SELECT 1;
