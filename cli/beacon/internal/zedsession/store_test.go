package zedsession

import (
	"testing"
)

func TestStoreListAndReadZstd(t *testing.T) {
	dir := t.TempDir()
	writeThreadsDB(t, dir, []threadRow{
		{
			ID:          "newer",
			Summary:     "Newer thread",
			CreatedAt:   "2026-01-02T03:04:05Z",
			UpdatedAt:   "2026-01-02T05:00:00Z",
			FolderPaths: `["/home/dev/newer"]`,
			Data:        loadFixture(t, "thread_current.json"),
		},
		{
			ID:          "older",
			Summary:     "Older thread",
			UpdatedAt:   "2026-01-01T00:00:00Z",
			FolderPaths: "/home/dev/older\n/home/dev/second",
			DataType:    "json", // stored uncompressed
			Data:        loadFixture(t, "thread_legacy.json"),
		},
	})

	store := NewStore(dir)
	if !store.Exists() {
		t.Fatal("store should exist")
	}
	refs, err := store.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(refs) != 2 {
		t.Fatalf("got %d refs, want 2", len(refs))
	}
	// Oldest first.
	if refs[0].ID != "older" || refs[1].ID != "newer" {
		t.Errorf("order = [%s %s], want [older newer]", refs[0].ID, refs[1].ID)
	}
	// folder_paths decoded as a JSON array...
	if refs[1].WorkingDirectory != "/home/dev/newer" {
		t.Errorf("newer working dir = %q", refs[1].WorkingDirectory)
	}
	// ...and as a newline-separated list (first entry).
	if refs[0].WorkingDirectory != "/home/dev/older" {
		t.Errorf("older working dir = %q", refs[0].WorkingDirectory)
	}

	// A zstd row decodes.
	data, err := store.Read(refs[1])
	if err != nil {
		t.Fatalf("read newer: %v", err)
	}
	if data.Thread.Version != "0.3.0" || len(data.Thread.Messages) != 4 {
		t.Errorf("newer thread = version %q, %d messages", data.Thread.Version, len(data.Thread.Messages))
	}
	if data.Thread.Model.Name() != "claude-sonnet-4-5" {
		t.Errorf("newer model = %q", data.Thread.Model.Name())
	}

	// A plain-json row decodes, and its legacy version is recorded rather than refused.
	legacy, err := store.Read(refs[0])
	if err != nil {
		t.Fatalf("read older: %v", err)
	}
	if legacy.Thread.Version != "0.1.0" || len(legacy.Thread.Messages) != 2 {
		t.Errorf("older thread = version %q, %d messages", legacy.Thread.Version, len(legacy.Thread.Messages))
	}
	if legacy.Thread.Model.Name() != "gpt-4.1" {
		t.Errorf("older model = %q (provider_id/model_id keys)", legacy.Thread.Model.Name())
	}
}

func TestStoreListToleratesMissingColumns(t *testing.T) {
	dir := t.TempDir()
	writeThreadsDBLegacy(t, dir, []threadRow{
		{ID: "legacy", Summary: "No created_at or folder_paths here", UpdatedAt: "2026-01-01T00:00:00Z", Data: loadFixture(t, "thread_legacy.json")},
	})
	store := NewStore(dir)
	refs, err := store.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(refs) != 1 {
		t.Fatalf("got %d refs, want 1", len(refs))
	}
	if refs[0].WorkingDirectory != "" || refs[0].CreatedAt != "" {
		t.Errorf("absent columns should read as empty, got dir=%q created=%q", refs[0].WorkingDirectory, refs[0].CreatedAt)
	}
	if refs[0].ModTimeUnixMS == 0 {
		t.Error("updated_at should still parse")
	}
}

func TestStoreMissingDatabaseIsNoError(t *testing.T) {
	store := NewStore(t.TempDir())
	if store.Exists() {
		t.Fatal("store should not exist")
	}
	refs, err := store.List()
	if err != nil {
		t.Fatalf("list of missing store: %v", err)
	}
	if len(refs) != 0 {
		t.Fatalf("got %d refs, want 0", len(refs))
	}
}

func TestDecodeBlobUnknownTypeRefused(t *testing.T) {
	if _, err := decodeBlob("protobuf", []byte("x")); err == nil {
		t.Error("an unknown data type must be refused, not guessed")
	}
}
