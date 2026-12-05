package migrations

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"

	"github.com/pressly/goose/v3"
	goosedb "github.com/pressly/goose/v3/database"
	"private-registry/internal/config"
	"private-registry/internal/oci/manifest"
)

const ociReferrersVersion = 51

func newMigrationProvider(db *sql.DB, driver config.DatabaseDriver, dialect goose.Dialect, engineFS fs.FS) (*goose.Provider, error) {
	store, err := goosedb.NewStore(dialect, gooseTable)
	if err != nil {
		return nil, err
	}
	return goose.NewProvider("", db, engineFS,
		goose.WithStore(ociReferrersMigrationStore{Store: store, driver: driver}),
		goose.WithDisableGlobalRegistry(true), goose.WithLogger(goose.NopLogger()))
}

type ociReferrersMigrationStore struct {
	goosedb.Store
	driver config.DatabaseDriver
}

// For transactional SQL migrations Goose calls Insert after the schema
// statements and before committing. Backfill here so the index and version
// are visible together, and an interrupted backfill can be retried.
func (s ociReferrersMigrationStore) Insert(ctx context.Context, db goosedb.DBTxConn, req goosedb.InsertRequest) error {
	if req.Version == ociReferrersVersion {
		tx, ok := db.(*sql.Tx)
		if !ok {
			return fmt.Errorf("OCI referrers migration requires a transaction")
		}
		if err := backfillOCIReferrers(ctx, tx, s.driver); err != nil {
			return fmt.Errorf("backfill OCI referrers: %w", err)
		}
	}
	return s.Store.Insert(ctx, db, req)
}

func backfillOCIReferrers(ctx context.Context, tx *sql.Tx, driver config.DatabaseDriver) error {
	const batchSize = 32
	type association struct{ repository, digest, subject, artifactKey string }
	cursorRepository, cursorDigest := "", ""
	selectBatch := `SELECT repository_id, digest, media_type, content FROM registry_oci_manifests
		WHERE (repository_id, digest) > (` + bind(driver, 1) + `, ` + bind(driver, 2) + `)
		AND media_type IN (` + bind(driver, 3) + `, ` + bind(driver, 4) + `)
		ORDER BY repository_id, digest LIMIT ` + bind(driver, 5)
	insert := `INSERT INTO registry_oci_referrers (repository_id, digest, subject_digest, artifact_type_hash)
		VALUES (` + bind(driver, 1) + `, ` + bind(driver, 2) + `, ` + bind(driver, 3) + `, ` + bind(driver, 4) + `)`
	for {
		rows, err := tx.QueryContext(ctx, selectBatch, cursorRepository, cursorDigest, manifest.MediaTypeManifest, manifest.MediaTypeIndex, batchSize)
		if err != nil {
			return err
		}
		var batch []association
		count := 0
		for rows.Next() {
			var mediaType string
			var body []byte
			if err := rows.Scan(&cursorRepository, &cursorDigest, &mediaType, &body); err != nil {
				_ = rows.Close()
				return err
			}
			count++
			subject, ref := manifest.ParseReferrer(mediaType, cursorDigest, body)
			if subject != "" {
				batch = append(batch, association{cursorRepository, cursorDigest, subject, manifest.ArtifactTypeKey(ref.ArtifactType)})
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, ref := range batch {
			if _, err := tx.ExecContext(ctx, insert, ref.repository, ref.digest, ref.subject, ref.artifactKey); err != nil {
				return err
			}
		}
		if count < batchSize {
			return nil
		}
	}
}
