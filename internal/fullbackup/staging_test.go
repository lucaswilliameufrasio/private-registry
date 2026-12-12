package fullbackup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveStaleStagingKeepsForeignNames(t *testing.T) {
	dir := t.TempDir()
	stale := []string{
		"database-leftover.dump",
		"database-leftover.dump-wal",
		"database-leftover.age",
		"object-leftover.age",
	}
	for _, name := range stale {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "database-not-a-file.dump"), 0o700); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(dir, "operator-note.txt")
	if err := os.WriteFile(kept, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeStaleStaging(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range stale {
		_, err := os.Lstat(filepath.Join(dir, name))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still present: %v", name, err)
		}
	}
	if _, err := os.Lstat(kept); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "database-not-a-file.dump")); err != nil {
		t.Fatalf("unrelated directory was removed: %v", err)
	}
}
