package hexregistry

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/config"
	"private-registry/internal/repositories"
	"private-registry/internal/secrets"
	"private-registry/internal/storage"
)

const maxReleases = 10000
const maxPackageReleases = 128

var (
	ErrNotFound = errors.New("Hex resource unavailable")
	ErrConflict = errors.New("Hex operation conflicts with existing state")
	ErrQuota    = errors.New("Hex publication exceeds capacity or logical quota")
)

type Service struct {
	repos     *repositories.Service
	driver    config.DatabaseDriver
	objects   storage.Driver
	masterKey *secrets.MasterKey
}

func New(repos *repositories.Service, driver config.DatabaseDriver, objects storage.Driver, masterKey *secrets.MasterKey) (*Service, error) {
	if repos == nil || objects == nil || masterKey == nil || (driver != config.SQLite && driver != config.Postgres) {
		return nil, errors.New("Hex service configuration is invalid")
	}
	return &Service{repos: repos, driver: driver, objects: objects, masterKey: masterKey}, nil
}

func (s *Service) bind(n int) string {
	if s.driver == config.Postgres {
		return fmt.Sprintf("$%d", n)
	}
	return "?"
}

func canonicalID(text string) bool {
	id, err := uuid.Parse(text)
	return err == nil && id.String() == text
}

func (s *Service) withPublisher(ctx context.Context, actor, workspace, repository string, fn func(*sql.Tx) error) error {
	if !canonicalID(workspace) || !canonicalID(repository) || !canonicalID(actor) {
		return ErrNotFound
	}
	return s.repos.WithRepositoryGrantTransaction(ctx, actor, workspace, repository, repositories.GrantPublisher, func(tx *sql.Tx) error {
		if err := repositories.RequireFormat(ctx, tx, s.driver, workspace, repository, repositories.FormatHex); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (s *Service) CheckPublisher(ctx context.Context, actor, workspace, repository string) error {
	return s.withPublisher(ctx, actor, workspace, repository, func(*sql.Tx) error { return nil })
}

type Receipt struct {
	ID          string `json:"release_id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Status      string `json:"status"`
	Digest      string `json:"sha256"`
	Size        int64  `json:"size"`
	PublisherID string `json:"publisher_id"`
}

// Submit reserves the version and bytes before writing the object with no
// database lock held. Only finalization makes the verified object reviewable.
func (s *Service) Submit(ctx context.Context, actor, workspace, repository string, data []byte) (Receipt, error) {
	pkg, err := inspect(data)
	if err != nil {
		return Receipt{}, err
	}
	deps, err := json.Marshal(pkg.Dependencies)
	if err != nil || len(deps) > 49152 {
		return Receipt{}, ErrArchive
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	id, err := uuid.NewV7()
	if err != nil {
		return Receipt{}, err
	}
	reservation := id.String()
	size := int64(len(data))
	result := Receipt{Name: pkg.Name, Version: pkg.Version}
	err = s.withPublisher(ctx, actor, workspace, repository, func(tx *sql.Tx) error {
		scope := ` WHERE workspace_id = ` + s.bind(1) + ` AND repository_id = ` + s.bind(2)
		if _, err := tx.ExecContext(ctx, `DELETE FROM registry_hex_releases`+scope+`
			AND status = 'storing' AND NOT EXISTS (
				SELECT 1 FROM registry_hex_quota_objects q WHERE q.release_id = registry_hex_releases.release_id
			)`, workspace, repository); err != nil {
			return err
		}
		receipts := `SELECT release_id, status, tarball_sha256, tarball_size, publisher_id FROM registry_hex_releases` +
			scope + ` AND name = ` + s.bind(3) + ` AND version = ` + s.bind(4)
		err := tx.QueryRowContext(ctx, receipts+` AND status <> 'rejected'`, workspace, repository, pkg.Name, pkg.Version).
			Scan(&result.ID, &result.Status, &result.Digest, &result.Size, &result.PublisherID)
		if err == nil {
			if result.Status == "storing" || result.Digest != pkg.Outer || result.PublisherID != actor {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		query := receipts + ` AND status = 'rejected' AND publisher_id = ` + s.bind(5) +
			` AND tarball_sha256 = ` + s.bind(6) + ` ORDER BY release_id DESC LIMIT 1`
		err = tx.QueryRowContext(ctx, query, workspace, repository, pkg.Name, pkg.Version, actor, pkg.Outer).
			Scan(&result.ID, &result.Status, &result.Digest, &result.Size, &result.PublisherID)
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var total, packageTotal int
		query = `SELECT COUNT(*), COALESCE(SUM(CASE WHEN name = ` + s.bind(1) +
			` THEN 1 ELSE 0 END), 0) FROM registry_hex_releases WHERE repository_id = ` + s.bind(2) + ` AND status <> 'rejected'`
		if err := tx.QueryRowContext(ctx, query, pkg.Name, repository).Scan(&total, &packageTotal); err != nil {
			return err
		}
		if total >= maxReleases || packageTotal >= maxPackageReleases {
			return ErrQuota
		}
		if err := s.checkQuota(ctx, tx, workspace, repository, size); err != nil {
			return err
		}
		var grant string
		query = `SELECT grant_id FROM registry_repository_grants` + scope + ` AND user_id = ` + s.bind(3) + ` AND role = 'publisher' AND revoked_at IS NULL ORDER BY grant_id LIMIT 1`
		if err := tx.QueryRowContext(ctx, query, workspace, repository, actor).Scan(&grant); err != nil {
			return err
		}
		// Give cleanup some margin beyond the request timeout. The database
		// clock also determines when the reservation stops consuming quota.
		expiry := `unixepoch() + 30`
		if s.driver == config.Postgres {
			expiry = `CAST(FLOOR(EXTRACT(EPOCH FROM statement_timestamp())) AS BIGINT) + 30`
		}
		query = `INSERT INTO registry_hex_releases
			(release_id, workspace_id, repository_id, name, version, inner_sha256, tarball_sha256,
			tarball_size, dependencies, publisher_id, publisher_grant_id, status, reservation_expires_at)
			VALUES (` + s.bind(1) + `, ` + s.bind(2) + `, ` + s.bind(3) + `, ` + s.bind(4) + `, ` + s.bind(5) +
			`, ` + s.bind(6) + `, ` + s.bind(7) + `, ` + s.bind(8) + `, ` + s.bind(9) + `, ` + s.bind(10) + `, ` + s.bind(11) + `, 'storing', ` + expiry + `)`
		_, err = tx.ExecContext(ctx, query, reservation, workspace, repository, pkg.Name, pkg.Version,
			pkg.Inner, pkg.Outer, size, string(deps), actor, grant)
		return err
	})
	if err != nil {
		return Receipt{}, err
	}
	if result.ID != "" {
		return result, nil
	}

	info, err := s.objects.Put(ctx, workspace, bytes.NewReader(data), size)
	if err != nil || info.Key.WorkspaceID != workspace || info.Key.SHA256 != pkg.Outer || info.Size != size {
		s.abandonReservation(ctx, actor, workspace, repository, reservation)
		return Receipt{}, errors.New("Hex object could not be stored")
	}
	err = s.withPublisher(ctx, actor, workspace, repository, func(tx *sql.Tx) error {
		// A receipt enters the queue only after storage finishes. Reserve its
		// position under the same installation lock as the state change.
		query := `UPDATE registry_hex_releases SET status = 'pending', reservation_expires_at = NULL,
			review_sequence = (SELECT COALESCE(MAX(other.review_sequence), 0) + 1
				FROM registry_hex_releases other WHERE other.repository_id = registry_hex_releases.repository_id)
			WHERE release_id = ` + s.bind(1) + ` AND status = 'storing' AND scim_invalidated = 0
			AND EXISTS (SELECT 1 FROM registry_hex_quota_objects q WHERE q.release_id = registry_hex_releases.release_id)
			AND EXISTS (SELECT 1 FROM registry_repository_grants g
				WHERE g.grant_id = registry_hex_releases.publisher_grant_id AND g.revoked_at IS NULL)`
		update, err := tx.ExecContext(ctx, query, reservation)
		if err != nil {
			return err
		}
		changed, err := update.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrConflict
		}
		return repositories.RecordAudit(ctx, tx, s.driver, actor, "hex.release.submitted", "hex_release", reservation)
	})
	if err != nil {
		s.abandonReservation(ctx, actor, workspace, repository, reservation)
		return Receipt{}, err
	}
	return Receipt{ID: reservation, Name: pkg.Name, Version: pkg.Version, Status: "pending", Digest: pkg.Outer, Size: size, PublisherID: actor}, nil
}

func (s *Service) abandonReservation(ctx context.Context, actor, workspace, repository, id string) {
	// Never delete the object here: its digest may be shared with another
	// receipt. If cleanup cannot run, expiry releases the quota and slot.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	_ = s.withPublisher(cleanup, actor, workspace, repository, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(cleanup, `DELETE FROM registry_hex_releases WHERE release_id = `+s.bind(1)+` AND status = 'storing'`, id)
		return err
	})
}

func (s *Service) withManager(ctx context.Context, actor, workspace, repository string, fn func(*sql.Tx, string) error) error {
	if !canonicalID(workspace) || !canonicalID(repository) {
		return ErrNotFound
	}
	return s.repos.WithRepositoryManagerTransaction(ctx, actor, workspace, repository, repositories.FormatHex, fn)
}

func (s *Service) Reviews(ctx context.Context, actor, workspace, repository, after string) ([]Receipt, error) {
	items := make([]Receipt, 0)
	if after != "" && !canonicalID(after) {
		return nil, ErrNotFound
	}
	err := s.withManager(ctx, actor, workspace, repository, func(tx *sql.Tx, _ string) error {
		var sequence int64
		if after != "" {
			query := `SELECT review_sequence FROM registry_hex_releases WHERE workspace_id = ` + s.bind(1) +
				` AND repository_id = ` + s.bind(2) + ` AND release_id = ` + s.bind(3) + ` AND review_sequence IS NOT NULL`
			err := tx.QueryRowContext(ctx, query, workspace, repository, after).Scan(&sequence)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
		}
		query := `SELECT release_id, name, version, status, tarball_sha256, tarball_size, publisher_id FROM registry_hex_releases
			WHERE workspace_id = ` + s.bind(1) + ` AND repository_id = ` + s.bind(2) + ` AND review_sequence > ` + s.bind(3) +
			` AND status = 'pending' ORDER BY review_sequence LIMIT 100`
		rows, err := tx.QueryContext(ctx, query, workspace, repository, sequence)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item Receipt
			if err := rows.Scan(&item.ID, &item.Name, &item.Version, &item.Status, &item.Digest, &item.Size, &item.PublisherID); err != nil {
				return err
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (s *Service) Decide(ctx context.Context, actor, workspace, repository, id string, approve bool) error {
	if !canonicalID(id) {
		return ErrNotFound
	}
	return s.withManager(ctx, actor, workspace, repository, func(tx *sql.Tx, manager string) error {
		query := `SELECT publisher_id, publisher_grant_id, status, reviewer_id, scim_invalidated FROM registry_hex_releases
			WHERE workspace_id = ` + s.bind(1) + ` AND repository_id = ` + s.bind(2) + ` AND release_id = ` + s.bind(3) + ` AND status <> 'storing'`
		var publisher, grant, status string
		var reviewer sql.NullString
		var invalidated int
		err := tx.QueryRowContext(ctx, query, workspace, repository, id).Scan(&publisher, &grant, &status, &reviewer, &invalidated)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if publisher == manager {
			return repositories.ErrForbidden
		}
		decision := "rejected"
		if approve {
			decision = "approved"
		}
		if status == decision && reviewer.String == manager {
			return nil
		}
		if status != "pending" {
			return ErrConflict
		}
		if approve {
			if invalidated != 0 {
				return ErrConflict
			}
			query = `SELECT EXISTS (SELECT 1 FROM registry_repository_grants g
				JOIN registry_authorized_users u ON u.user_id = g.user_id
				JOIN registry_workspace_memberships m ON m.workspace_id = g.workspace_id AND m.user_id = g.user_id
				WHERE g.grant_id = ` + s.bind(1) + ` AND g.workspace_id = ` + s.bind(2) + ` AND g.repository_id = ` + s.bind(3) +
				` AND g.user_id = ` + s.bind(4) + ` AND g.role = 'publisher' AND g.revoked_at IS NULL
				AND m.status = 'active')`
			var granted bool
			if err := tx.QueryRowContext(ctx, query, grant, workspace, repository, publisher).Scan(&granted); err != nil {
				return err
			}
			if !granted {
				return ErrConflict
			}
			keys, err := s.activeKeys(ctx, tx, workspace, repository)
			if err != nil {
				return err
			}
			if keys == 0 {
				return ErrConflict
			}
		}
		query = `UPDATE registry_hex_releases SET status = ` + s.bind(1) + `, reviewer_id = ` + s.bind(2) + ` WHERE release_id = ` + s.bind(3)
		if _, err := tx.ExecContext(ctx, query, decision, manager, id); err != nil {
			return err
		}
		return repositories.RecordAudit(ctx, tx, s.driver, manager, "hex.release."+decision, "hex_release", id)
	})
}

func (s *Service) OpenReview(ctx context.Context, actor, workspace, repository, id string) (io.ReadCloser, int64, error) {
	if !canonicalID(id) {
		return nil, 0, ErrNotFound
	}
	var digest string
	var size int64
	err := s.withManager(ctx, actor, workspace, repository, func(tx *sql.Tx, _ string) error {
		query := `SELECT tarball_sha256, tarball_size FROM registry_hex_releases WHERE workspace_id = ` + s.bind(1) +
			` AND repository_id = ` + s.bind(2) + ` AND release_id = ` + s.bind(3) + ` AND status <> 'storing'`
		return tx.QueryRowContext(ctx, query, workspace, repository, id).Scan(&digest, &size)
	})
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	reader, err := s.openObject(ctx, workspace, digest, size)
	return reader, size, err
}

func (s *Service) openObject(ctx context.Context, workspace, digest string, size int64) (io.ReadCloser, error) {
	key, err := storage.NewObjectKey(workspace, digest)
	if err != nil {
		return nil, err
	}
	reader, info, err := s.objects.Open(ctx, key)
	if err != nil {
		return nil, err
	}
	if info.Key != key || info.Size != size {
		_ = reader.Close()
		return nil, errors.New("Hex object differs from its receipt")
	}
	return reader, nil
}
