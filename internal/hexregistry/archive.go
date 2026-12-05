package hexregistry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"

	"golang.org/x/mod/semver"
)

const MaxArchiveBytes = 8 << 20

var (
	ErrArchive  = errors.New("invalid or unsupported Hex archive")
	packageName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,99}$`)
	repoName    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
)

type dependency struct {
	Package, App, Requirement, Repository string
	Optional                              bool
}

type release struct {
	Name, Version string
	Inner, Outer  string
	Dependencies  []dependency
}

func validVersion(text string) bool {
	v := "v" + text
	return len(text) <= 100 && semver.IsValid(v) && semver.Canonical(v) == v
}

// inspect accepts Hex v3 tarballs and verifies both distribution checksums.
// It never extracts files or evaluates Erlang terms.
func inspect(data []byte) (release, error) {
	if len(data) == 0 || len(data) > MaxArchiveBytes {
		return release{}, ErrArchive
	}
	source := bytes.NewReader(data)
	reader := tar.NewReader(source)
	members := make(map[string][]byte, 4)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil || header.Typeflag != tar.TypeReg || header.Size < 1 || len(header.PAXRecords) != 0 {
			return release{}, ErrArchive
		}
		limit := int64(MaxArchiveBytes)
		switch header.Name {
		case "VERSION":
			limit = 1
		case "CHECKSUM":
			limit = 64
		case "metadata.config":
			limit = 128 << 10
		case "contents.tar.gz":
		default:
			return release{}, ErrArchive
		}
		if _, found := members[header.Name]; found || header.Size > limit {
			return release{}, ErrArchive
		}
		members[header.Name], err = io.ReadAll(reader)
		if err != nil {
			return release{}, ErrArchive
		}
	}
	if len(members) != 4 || string(members["VERSION"]) != "3" || !tarPadding(data[len(data)-source.Len():]) {
		return release{}, ErrArchive
	}
	hash := sha256.New()
	for _, name := range []string{"VERSION", "metadata.config", "contents.tar.gz"} {
		_, _ = hash.Write(members[name])
	}
	inner := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(inner, string(members["CHECKSUM"])) {
		return release{}, ErrArchive
	}
	result, err := parseMetadata(string(members["metadata.config"]))
	if err != nil || !validContents(members["contents.tar.gz"]) {
		return release{}, ErrArchive
	}
	outer := sha256.Sum256(data)
	result.Inner, result.Outer = inner, hex.EncodeToString(outer[:])
	return result, nil
}

func tarPadding(data []byte) bool {
	return len(data)%512 == 0 && len(bytes.Trim(data, "\x00")) == 0
}

func validContents(data []byte) bool {
	source := bytes.NewReader(data)
	compressed, err := gzip.NewReader(source)
	if err != nil {
		return false
	}
	defer compressed.Close()
	compressed.Multistream(false)
	limited := &io.LimitedReader{R: compressed, N: 128 << 20}
	reader := tar.NewReader(limited)
	seen := make(map[string]bool)
	files := 0
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil || len(seen) == 10000 || header.Size > limited.N {
			return false
		}
		for key := range header.PAXRecords {
			if strings.HasPrefix(key, "GNU.sparse.") {
				return false
			}
		}
		name := strings.TrimSuffix(header.Name, "/")
		if name == "." || name == ".." || len(name) > 1024 || path.Clean(name) != name ||
			path.IsAbs(name) || strings.HasPrefix(name, "../") || strings.ContainsAny(name, "\\:\x00\r\n") {
			return false
		}
		if _, exists := seen[name]; exists {
			return false
		}
		switch header.Typeflag {
		case tar.TypeDir:
			seen[name] = true
		case tar.TypeReg:
			seen[name] = false
			files++
		default:
			return false
		}
	}
	for name := range seen {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if directory, exists := seen[parent]; exists && !directory {
				return false
			}
		}
	}
	// Finish gzip, checking its trailer; tar implementations can pad to a
	// blocking factor (typically 10KiB).
	padding, err := io.ReadAll(io.LimitReader(limited, 64<<10))
	return err == nil && len(padding) < 64<<10 && tarPadding(padding) && limited.N > 0 && source.Len() == 0 && files > 0
}
