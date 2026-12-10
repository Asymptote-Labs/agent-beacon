package zedsession

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

	// The SQLite driver is registered by this blank import, the same one sessionsync uses.
	_ "modernc.org/sqlite"
)

func mustParse(t *testing.T, ts string) time.Time {
	t.Helper()
	parsed, err := asymptoteobserve.ParseTimestamp(ts)
	if err != nil {
		t.Fatalf("parse %q: %v", ts, err)
	}
	return parsed
}

// threadRow is one row of the threads table a test writes.
type threadRow struct {
	ID               string
	Summary          string
	CreatedAt        string
	UpdatedAt        string
	FolderPaths      string
	FolderPathsOrder string
	ParentID         string
	DataType         string // "zstd", "json", or "" (treated as zstd)
	Data             []byte // the DbThread JSON, before any compression DataType implies
}

// writeThreadsDB builds a threads.db under dir (dir/threads/threads.db) from rows, compressing a
// row's data when its DataType is zstd or empty, and returns the data directory NewStore reads.
func writeThreadsDB(t *testing.T, dir string, rows []threadRow) string {
	t.Helper()
	dbPath := filepath.Join(dir, "threads", "threads.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE threads (
		id TEXT PRIMARY KEY,
		summary TEXT NOT NULL DEFAULT "",
		created_at TEXT,
		updated_at TEXT,
		folder_paths TEXT,
		folder_paths_order TEXT,
		parent_id TEXT,
		data_type TEXT,
		data BLOB
	)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	stmt := `INSERT INTO threads (id, summary, created_at, updated_at, folder_paths, folder_paths_order, parent_id, data_type, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	for _, row := range rows {
		data := row.Data
		dataType := row.DataType
		if dataType == "" || dataType == "zstd" {
			data = zstdCompress(t, row.Data)
			if dataType == "" {
				dataType = "zstd"
			}
		}
		if _, err := db.Exec(stmt, row.ID, row.Summary, nullable(row.CreatedAt), nullable(row.UpdatedAt), nullable(row.FolderPaths), nullable(row.FolderPathsOrder), nullable(row.ParentID), dataType, data); err != nil {
			t.Fatalf("insert %s: %v", row.ID, err)
		}
	}
	return dir
}

// writeThreadsDBLegacy builds a threads.db whose schema predates the later ALTERs: only id, summary,
// updated_at, data_type and data, so List must read the missing columns as NULL rather than fail.
func writeThreadsDBLegacy(t *testing.T, dir string, rows []threadRow) string {
	t.Helper()
	dbPath := filepath.Join(dir, "threads", "threads.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE threads (id TEXT PRIMARY KEY, summary TEXT, updated_at TEXT, data_type TEXT, data BLOB)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	for _, row := range rows {
		data := row.Data
		dataType := row.DataType
		if dataType == "" || dataType == "zstd" {
			data = zstdCompress(t, row.Data)
			if dataType == "" {
				dataType = "zstd"
			}
		}
		if _, err := db.Exec(`INSERT INTO threads (id, summary, updated_at, data_type, data) VALUES (?, ?, ?, ?, ?)`, row.ID, row.Summary, nullable(row.UpdatedAt), dataType, data); err != nil {
			t.Fatalf("insert %s: %v", row.ID, err)
		}
	}
	return dir
}

func nullable(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

func zstdCompress(t *testing.T, data []byte) []byte {
	t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatalf("zstd writer: %v", err)
	}
	defer enc.Close()
	return enc.EncodeAll(data, nil)
}

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return data
}
