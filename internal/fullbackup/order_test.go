package fullbackup

import (
	"testing"
	"time"
)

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
