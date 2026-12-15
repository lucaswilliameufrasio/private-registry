package hexregistry

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"private-registry/internal/repositories"
	"private-registry/internal/storage"
)

func (s *Service) withReader(ctx context.Context, bearer, workspace, repository string, fn func(*sql.Tx) error) error {
	if !canonicalID(workspace) || !canonicalID(repository) {
		return ErrNotFound
	}
	return s.repos.WithPersonalReadTokenTransaction(ctx, bearer, workspace, repository, func(tx *sql.Tx, _ string) error {
		if err := repositories.RequireFormat(ctx, tx, s.driver, workspace, repository, repositories.FormatHex); err != nil {
			return err
		}
		return fn(tx)
	})
}

// Metadata returns a public PEM or a gzip-compressed Hex signed protobuf
// snapshot. Payload and key generation are read under the same transaction.
func (s *Service) Metadata(ctx context.Context, bearer, workspace, repository, id, resource, name string) ([]byte, error) {
	if !canonicalID(id) || (resource == "package" && !packageName.MatchString(name)) {
		return nil, ErrNotFound
	}
	var payload, sealed []byte
	var public string
	err := s.withReader(ctx, bearer, workspace, repository, func(tx *sql.Tx) error {
		query := `SELECT public_key, sealed_key FROM registry_hex_keys WHERE workspace_id = ` + s.bind(1) +
			` AND repository_id = ` + s.bind(2) + ` AND key_id = ` + s.bind(3) + ` AND retired = 0`
		err := tx.QueryRowContext(ctx, query, workspace, repository, id).Scan(&public, &sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil || resource == "public_key" {
			return err
		}
		origin, err := s.repositoryName(ctx, tx, workspace, repository)
		if err != nil {
			return err
		}
		switch resource {
		case "names", "versions":
			payload, err = s.indexPayload(ctx, tx, workspace, repository, origin, resource == "versions")
		case "package":
			payload, err = s.packagePayload(ctx, tx, workspace, repository, origin, name)
		default:
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if resource == "public_key" {
		return []byte(public), nil
	}
	der, err := s.masterKey.Open(sealed, keyContext(workspace, repository, id))
	if err != nil {
		return nil, err
	}
	defer clear(der)
	key, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, err
	}
	return signPayload(key, payload)
}

func bytesField(dst []byte, number uint64, value []byte) []byte {
	dst = binary.AppendUvarint(dst, number<<3|2)
	dst = binary.AppendUvarint(dst, uint64(len(value)))
	return append(dst, value...)
}

func textField(dst []byte, number uint64, value string) []byte {
	return bytesField(dst, number, []byte(value))
}

func signPayload(key *rsa.PrivateKey, payload []byte) ([]byte, error) {
	digest := sha512.Sum512(payload)
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA512, digest[:])
	if err != nil {
		return nil, err
	}
	signed := bytesField(bytesField(nil, 1, payload), 2, signature)
	var result bytes.Buffer
	writer := gzip.NewWriter(&result)
	if _, err := writer.Write(signed); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return result.Bytes(), nil
}

func (s *Service) indexPayload(ctx context.Context, tx *sql.Tx, workspace, repository, origin string, versions bool) ([]byte, error) {
	query := `SELECT name, version FROM registry_hex_releases WHERE workspace_id = ` + s.bind(1) +
		` AND repository_id = ` + s.bind(2) + ` AND status = 'approved' ORDER BY name, version`
	rows, err := tx.QueryContext(ctx, query, workspace, repository)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := textField(nil, 2, origin)
	var packageFields []byte
	var previous string
	for rows.Next() {
		var name, version string
		if err := rows.Scan(&name, &version); err != nil {
			return nil, err
		}
		if name != previous {
			if previous != "" {
				out = bytesField(out, 1, packageFields)
			}
			packageFields, previous = textField(nil, 1, name), name
		}
		if versions {
			packageFields = textField(packageFields, 2, version)
		}
	}
	if previous != "" {
		out = bytesField(out, 1, packageFields)
	}
	return out, rows.Err()
}

func (s *Service) packagePayload(ctx context.Context, tx *sql.Tx, workspace, repository, origin, name string) ([]byte, error) {
	query := `SELECT version, inner_sha256, tarball_sha256, dependencies FROM registry_hex_releases
		WHERE workspace_id = ` + s.bind(1) + ` AND repository_id = ` + s.bind(2) + ` AND name = ` +
		s.bind(3) + ` AND status = 'approved' ORDER BY version`
	rows, err := tx.QueryContext(ctx, query, workspace, repository, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := textField(textField(nil, 2, name), 3, origin)
	found := false
	for rows.Next() {
		var version, inner, outer, deps string
		if err := rows.Scan(&version, &inner, &outer, &deps); err != nil {
			return nil, err
		}
		encoded, err := encodeRelease(version, inner, outer, deps)
		if err != nil {
			return nil, err
		}
		out = bytesField(out, 1, encoded)
		found = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrNotFound
	}
	return out, nil
}

func encodeRelease(version, inner, outer, rawDeps string) ([]byte, error) {
	innerBytes, err := hex.DecodeString(inner)
	if err != nil {
		return nil, err
	}
	outerBytes, err := hex.DecodeString(outer)
	if err != nil {
		return nil, err
	}
	var deps []dependency
	if err := json.Unmarshal([]byte(rawDeps), &deps); err != nil {
		return nil, err
	}
	out := textField(nil, 1, version)
	out = bytesField(out, 2, innerBytes)
	out = bytesField(out, 5, outerBytes)
	for _, dep := range deps {
		value := textField(nil, 1, dep.Package)
		value = textField(value, 2, dep.Requirement)
		if dep.Optional {
			value = append(value, 3<<3, 1)
		}
		value = textField(value, 4, dep.App)
		if dep.Repository != "" {
			value = textField(value, 5, dep.Repository)
		}
		out = bytesField(out, 3, value)
	}
	return out, nil
}

func (s *Service) OpenArchive(ctx context.Context, bearer, workspace, repository, id, filename string) (io.ReadCloser, storage.ObjectInfo, error) {
	name, version, ok := strings.Cut(strings.TrimSuffix(filename, ".tar"), "-")
	if !canonicalID(id) || !strings.HasSuffix(filename, ".tar") || !ok || !packageName.MatchString(name) || !validVersion(version) {
		return nil, storage.ObjectInfo{}, ErrNotFound
	}
	var digest string
	var size int64
	err := s.withReader(ctx, bearer, workspace, repository, func(tx *sql.Tx) error {
		query := `SELECT r.tarball_sha256, r.tarball_size FROM registry_hex_releases r
			JOIN registry_hex_keys k ON k.workspace_id = r.workspace_id AND k.repository_id = r.repository_id
			WHERE r.workspace_id = ` + s.bind(1) + ` AND r.repository_id = ` + s.bind(2) + ` AND k.key_id = ` +
			s.bind(3) + ` AND k.retired = 0 AND r.name = ` + s.bind(4) + ` AND r.version = ` + s.bind(5) + ` AND r.status = 'approved'`
		return tx.QueryRowContext(ctx, query, workspace, repository, id, name, version).Scan(&digest, &size)
	})
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	if err != nil {
		return nil, storage.ObjectInfo{}, err
	}
	reader, err := s.openObject(ctx, workspace, digest, size)
	return reader, storage.ObjectInfo{Key: storage.ObjectKey{WorkspaceID: workspace, SHA256: digest}, Size: size}, err
}
