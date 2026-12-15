package hexregistry

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"

	"github.com/google/uuid"
	"private-registry/internal/repositories"
)

type Key struct {
	ID          string `json:"key_id"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"sha256_pem"`
}

func describeKey(id, public string) Key {
	digest := sha256.Sum256([]byte(public))
	return Key{ID: id, PublicKey: public, Fingerprint: hex.EncodeToString(digest[:])}
}

func keyContext(workspace, repository, id string) []byte {
	return []byte("hex-signing-key:" + workspace + ":" + repository + ":" + id)
}

func (s *Service) activeKeys(ctx context.Context, tx *sql.Tx, workspace, repository string) (int, error) {
	var count int
	query := `SELECT COUNT(*) FROM registry_hex_keys WHERE workspace_id = ` + s.bind(1) + ` AND repository_id = ` + s.bind(2) + ` AND retired = 0`
	err := tx.QueryRowContext(ctx, query, workspace, repository).Scan(&count)
	return count, err
}

func (s *Service) Keys(ctx context.Context, actor, workspace, repository string) (string, []Key, error) {
	var name string
	keys := make([]Key, 0)
	err := s.withManager(ctx, actor, workspace, repository, func(tx *sql.Tx, _ string) error {
		var err error
		name, err = s.repositoryName(ctx, tx, workspace, repository)
		if err != nil {
			return err
		}
		query := `SELECT key_id, public_key FROM registry_hex_keys WHERE workspace_id = ` + s.bind(1) +
			` AND repository_id = ` + s.bind(2) + ` AND retired = 0 ORDER BY key_id DESC`
		rows, err := tx.QueryContext(ctx, query, workspace, repository)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, public string
			if err := rows.Scan(&id, &public); err != nil {
				return err
			}
			keys = append(keys, describeKey(id, public))
		}
		return rows.Err()
	})
	return name, keys, err
}

// AddKey starts another trust generation. Existing consumers keep using their
// pinned keys and URLs until the operator explicitly retires those generations.
func (s *Service) AddKey(ctx context.Context, actor, workspace, repository string) (Key, error) {
	checkCapacity := func(tx *sql.Tx) error {
		count, err := s.activeKeys(ctx, tx, workspace, repository)
		if err != nil {
			return err
		}
		if count >= 2 {
			return ErrConflict
		}
		return nil
	}
	if err := s.withManager(ctx, actor, workspace, repository, func(tx *sql.Tx, _ string) error {
		return checkCapacity(tx)
	}); err != nil {
		return Key{}, err
	}
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return Key{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return Key{}, err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		return Key{}, err
	}
	public := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	der := x509.MarshalPKCS1PrivateKey(private)
	defer clear(der)
	sealed, err := s.masterKey.Seal(der, keyContext(workspace, repository, id.String()))
	if err != nil {
		return Key{}, err
	}
	err = s.withManager(ctx, actor, workspace, repository, func(tx *sql.Tx, manager string) error {
		if err := checkCapacity(tx); err != nil {
			return err
		}
		query := `INSERT INTO registry_hex_keys (key_id, workspace_id, repository_id, public_key, sealed_key)
			VALUES (` + s.bind(1) + `, ` + s.bind(2) + `, ` + s.bind(3) + `, ` + s.bind(4) + `, ` + s.bind(5) + `)`
		if _, err := tx.ExecContext(ctx, query, id.String(), workspace, repository, public, sealed); err != nil {
			return err
		}
		return repositories.RecordAudit(ctx, tx, s.driver, manager, "hex.key.created", "hex_key", id.String())
	})
	return describeKey(id.String(), public), err
}

func (s *Service) RetireKey(ctx context.Context, actor, workspace, repository, id string) error {
	if !canonicalID(id) {
		return ErrNotFound
	}
	return s.withManager(ctx, actor, workspace, repository, func(tx *sql.Tx, manager string) error {
		scope := ` WHERE workspace_id = ` + s.bind(1) + ` AND repository_id = ` + s.bind(2) + ` AND key_id = ` + s.bind(3)
		var retired int
		err := tx.QueryRowContext(ctx, `SELECT retired FROM registry_hex_keys`+scope, workspace, repository, id).Scan(&retired)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil || retired != 0 {
			return err
		}
		count, err := s.activeKeys(ctx, tx, workspace, repository)
		if err != nil {
			return err
		}
		if count < 2 {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `UPDATE registry_hex_keys SET retired = 1`+scope, workspace, repository, id); err != nil {
			return err
		}
		return repositories.RecordAudit(ctx, tx, s.driver, manager, "hex.key.retired", "hex_key", id)
	})
}

func (s *Service) repositoryName(ctx context.Context, tx *sql.Tx, workspace, repository string) (string, error) {
	var slug string
	query := `SELECT slug FROM registry_repositories WHERE workspace_id = ` + s.bind(1) + ` AND repository_id = ` + s.bind(2)
	err := tx.QueryRowContext(ctx, query, workspace, repository).Scan(&slug)
	return slug, err
}
