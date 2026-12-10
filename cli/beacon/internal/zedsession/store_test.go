package zedsession

import (
	"encoding/json"
	"testing"
)

// primaryFolderPath picks the first-opened folder, not the alphabetically first. Zed stores
// folder_paths lexicographically sorted and keeps the open order in folder_paths_order (entry k is
// the open-order index of the k-th sorted path), so the workspace's primary folder is the sorted
// path whose order index is 0.
func TestPrimaryFolderPathUsesOpenOrder(t *testing.T) {
	cases := []struct {
		name, paths, order, want string
	}{
		{"open order points past the alphabetic first", "/home/u/api-lib\n/home/u/zproject", "1,0", "/home/u/zproject"},
		{"already first-opened", "/a\n/b\n/c", "0,1,2", "/a"},
		{"middle folder opened first", "/a\n/b\n/c", "2,0,1", "/b"},
		{"no order falls back to first", "/a\n/b", "", "/a"},
		{"mismatched order length falls back to first", "/a\n/b", "0", "/a"},
		{"malformed order falls back to first", "/a\n/b", "x,y", "/a"},
		{"json array shape, no order", `["/a","/b"]`, "", "/a"},
		{"empty", "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := primaryFolderPath(tc.paths, tc.order); got != tc.want {
				t.Errorf("primaryFolderPath(%q, %q) = %q, want %q", tc.paths, tc.order, got, tc.want)
			}
		})
	}
}

// List carries the open-order folder onto each thread's working directory.
func TestListWorkingDirectoryUsesOpenOrder(t *testing.T) {
	dir := t.TempDir()
	writeThreadsDB(t, dir, []threadRow{{
		ID: "s", UpdatedAt: "2026-01-01T00:00:00Z",
		FolderPaths: "/home/u/api-lib\n/home/u/zproject", FolderPathsOrder: "1,0",
		Data: threadJSON(userMsg("u1", "hi")),
	}})
	refs, err := NewStore(dir).List()
	if err != nil || len(refs) != 1 {
		t.Fatalf("List = %d refs, %v", len(refs), err)
	}
	if refs[0].WorkingDirectory != "/home/u/zproject" {
		t.Errorf("working directory = %q, want the first-opened folder /home/u/zproject", refs[0].WorkingDirectory)
	}
}

// A tool result whose content is a single value -- Zed's legacy shape, and a guard against format
// drift -- decodes to one part rather than failing the whole message. The current format writes an
// array, which must keep working too.
func TestToolResultContentAcceptsArrayOrSingleValue(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"array", `{"tool_use_id":"t","content":[{"Text":"hello"}]}`, "hello"},
		{"single object", `{"tool_use_id":"t","content":{"Text":"hello"}}`, "hello"},
		{"bare string", `{"tool_use_id":"t","content":"hello"}`, "hello"},
		{"null", `{"tool_use_id":"t","content":null}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var r ToolResult
			if err := json.Unmarshal([]byte(tc.in), &r); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if got := r.ResultText(); got != tc.want {
				t.Errorf("ResultText() = %q, want %q", got, tc.want)
			}
		})
	}
}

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
