package fullbackup

import (
	"errors"
	"testing"
	"time"
)

func TestOrderBackupEntriesKeepsAmbiguousSecond(t *testing.T) {
	second := time.Date(2026, 12, 8, 21, 44, 47, 0, time.UTC)
	entries := []backupOrderEntry{
		// The newest backup by ID has an unreadable manifest, so only the
		// truncated second is known for it.
		{id: "20261208T214447Z-bbbbbbbb", created: second},
		{id: "20261208T214447Z-aaaaaaaa", created: second},
	}
	ambiguous := orderBackupEntries(entries, func(id string) (Manifest, error) {
		if id == "20261208T214447Z-bbbbbbbb" {
			return Manifest{}, errors.New("transient manifest failure")
		}
		return Manifest{CreatedAt: second.Add(100 * time.Millisecond)}, nil
	})
	for _, id := range []string{"20261208T214447Z-aaaaaaaa", "20261208T214447Z-bbbbbbbb"} {
		if _, ok := ambiguous[id]; !ok {
			t.Fatalf("backup %s in a partially unreadable second was not reported ambiguous", id)
		}
	}
	// The truncated entry sorts as older; retention must not trust that.
	if entries[0].id != "20261208T214447Z-aaaaaaaa" {
		t.Fatalf("entry order = %q; the unreadable backup was treated as newest", entries[0].id)
	}
	keep := retentionKeep(entries, ambiguous, 1)
	for _, id := range []string{"20261208T214447Z-aaaaaaaa", "20261208T214447Z-bbbbbbbb"} {
		if _, ok := keep[id]; !ok {
			t.Fatalf("retention would delete ambiguous backup %s", id)
		}
	}
}

func TestOrderBackupEntriesReadsOnlySharedSeconds(t *testing.T) {
	second := time.Date(2026, 12, 8, 21, 44, 47, 0, time.UTC)
	entries := []backupOrderEntry{
		{id: "20261208T214448Z-00000000", created: second.Add(time.Second)},
		{id: "20261208T214447Z-bbbbbbbb", created: second},
		{id: "20261208T214447Z-aaaaaaaa", created: second},
	}
	reads := 0
	ambiguous := orderBackupEntries(entries, func(id string) (Manifest, error) {
		reads++
		if id == "20261208T214447Z-bbbbbbbb" {
			return Manifest{CreatedAt: second.Add(700 * time.Millisecond)}, nil
		}
		return Manifest{CreatedAt: second.Add(100 * time.Millisecond)}, nil
	})
	if reads != 2 {
		t.Fatalf("manifest reads = %d; want the two backups in the shared second", reads)
	}
	if len(ambiguous) != 0 {
		t.Fatalf("fully readable backups were reported ambiguous: %v", ambiguous)
	}
	want := []string{
		"20261208T214448Z-00000000",
		"20261208T214447Z-bbbbbbbb",
		"20261208T214447Z-aaaaaaaa",
	}
	for index, id := range want {
		if entries[index].id != id {
			t.Fatalf("entry %d = %q; want %q", index, entries[index].id, id)
		}
	}
}

func TestSortBackupEntriesUsesCreatedAtThenID(t *testing.T) {
	second := time.Date(2026, 12, 8, 21, 44, 47, 0, time.UTC)
	entries := []backupOrderEntry{
		{id: "20261208T214447Z-aaaaaaaa", created: second.Add(700 * time.Millisecond)},
		{id: "20261208T214447Z-bbbbbbbb", created: second.Add(100 * time.Millisecond)},
		{id: "20261208T214448Z-00000000", created: second.Add(time.Second)},
		{id: "20261208T214447Z-cccccccc", created: second.Add(700 * time.Millisecond)},
		{id: "20261208T214446Z-dddddddd", created: time.Time{}},
	}
	sortBackupEntries(entries)
	want := []string{
		"20261208T214448Z-00000000",
		"20261208T214447Z-cccccccc",
		"20261208T214447Z-aaaaaaaa",
		"20261208T214447Z-bbbbbbbb",
		"20261208T214446Z-dddddddd",
	}
	for index, id := range want {
		if entries[index].id != id {
			t.Fatalf("entry %d = %q; want %q", index, entries[index].id, id)
		}
	}
}
