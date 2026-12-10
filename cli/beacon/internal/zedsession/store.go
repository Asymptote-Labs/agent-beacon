package zedsession

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	threadsTable = "threads"
	// maxDecompressedBytes caps the JSON a single thread row may decompress to, so a crafted zstd
	// row cannot exhaust memory. A real thread is far smaller; one larger than this is treated as
	// unreadable rather than read.
	maxDecompressedBytes = 64 << 20
)

// Store reads Zed's built-in agent thread database.
type Store struct {
	// DataDir is Zed's application data directory, the one that holds the `threads` directory.
	DataDir string
	// DBPath is the threads database, <DataDir>/threads/threads.db.
	DBPath string
}

// DefaultDataDir is Zed's application data directory on this platform, the directory that holds
// `threads/threads.db`. Zed's own --user-data-dir (CUSTOM_DATA_DIR) moves it; a reader cannot
// discover that, so the collector takes a --data-dir flag for that case.
func DefaultDataDir() string {
	switch runtime.GOOS {
	case "windows":
		if dir := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); dir != "" {
			return filepath.Join(dir, "Zed")
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, "AppData", "Local", "Zed")
		}
		return "Zed"
	case "darwin":
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, "Library", "Application Support", "Zed")
		}
		return "Zed"
	default:
		// Linux, FreeBSD and the rest follow XDG, with Flatpak's own override first, matching Zed's
		// paths::data_dir().
		if dir := strings.TrimSpace(os.Getenv("FLATPAK_XDG_DATA_HOME")); dir != "" {
			return filepath.Join(dir, "zed")
		}
		if dir := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); dir != "" {
			return filepath.Join(dir, "zed")
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, ".local", "share", "zed")
		}
		return "zed"
	}
}

// NewStore reads dir as Zed's data directory, or DefaultDataDir when dir is empty.
func NewStore(dir string) *Store {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultDataDir()
	}
	return &Store{DataDir: dir, DBPath: filepath.Join(dir, "threads", "threads.db")}
}

// Exists reports whether the thread database is present.
func (s *Store) Exists() bool {
	info, err := sessionfs.Stat(s.DBPath)
	return err == nil && !info.IsDir()
}

// List returns every thread, oldest first, as metadata only; the conversation blob is read by Read.
//
// A missing database is not an error (Zed has not run here); it returns no threads. A column a Zed
// release has not added yet is read as empty rather than failing the query, the same tolerance the
// Antigravity summaries reader uses.
func (s *Store) List() ([]SessionRef, error) {
	if !s.Exists() {
		return nil, nil
	}
	db, err := sessionsync.OpenSQLite(s.DBPath, "busy_timeout(2000)")
	if err != nil {
		return nil, fmt.Errorf("open Zed thread store: %w", err)
	}
	defer db.Close()

	columns, err := sessionsync.TableColumns(db, threadsTable)
	if err != nil {
		return nil, fmt.Errorf("read Zed thread store: %w", err)
	}
	if !columns["id"] {
		return nil, nil
	}
	// id, summary and updated_at are in the original schema; the rest arrived as later ALTERs and
	// may be missing on an old database, so each is selected only when present and read as NULL
	// otherwise.
	selected := []string{"id", "summary", "updated_at"}
	for _, column := range []string{"created_at", "parent_id", "folder_paths", "folder_paths_order"} {
		if columns[column] {
			selected = append(selected, column)
		} else {
			selected = append(selected, "NULL")
		}
	}
	rows, err := db.Query("SELECT " + strings.Join(selected, ", ") + " FROM " + threadsTable)
	if err != nil {
		return nil, fmt.Errorf("read Zed thread store: %w", err)
	}
	defer rows.Close()
	var refs []SessionRef
	for rows.Next() {
		var id, summary, updatedAt, createdAt, parentID, folderPaths, folderPathsOrder sql.NullString
		if err := rows.Scan(&id, &summary, &updatedAt, &createdAt, &parentID, &folderPaths, &folderPathsOrder); err != nil {
			return nil, fmt.Errorf("read Zed thread store: %w", err)
		}
		if strings.TrimSpace(id.String) == "" {
			continue
		}
		ref := SessionRef{
			ID:               id.String,
			Title:            strings.TrimSpace(summary.String),
			UpdatedAt:        strings.TrimSpace(updatedAt.String),
			CreatedAt:        strings.TrimSpace(createdAt.String),
			ParentID:         strings.TrimSpace(parentID.String),
			WorkingDirectory: primaryFolderPath(folderPaths.String, folderPathsOrder.String),
		}
		ref.ModTimeUnixMS = parseMillis(ref.UpdatedAt)
		refs = append(refs, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read Zed thread store: %w", err)
	}
	sortRefsOldestFirst(refs)
	return refs, nil
}

// Read reads one thread's conversation from its data blob.
func (s *Store) Read(ref SessionRef) (SessionData, error) {
	data := SessionData{Ref: ref}
	if !s.Exists() {
		return data, nil
	}
	db, err := sessionsync.OpenSQLite(s.DBPath, "busy_timeout(2000)")
	if err != nil {
		return data, fmt.Errorf("open Zed thread store: %w", err)
	}
	defer db.Close()

	var dataType sql.NullString
	var blob []byte
	row := db.QueryRow("SELECT data_type, data FROM "+threadsTable+" WHERE id = ?", ref.ID)
	if err := row.Scan(&dataType, &blob); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return data, nil
		}
		return data, fmt.Errorf("read Zed thread %s: %w", ref.ID, err)
	}
	jsonBytes, err := decodeBlob(dataType.String, blob)
	if err != nil {
		return data, fmt.Errorf("read Zed thread %s: %w", ref.ID, err)
	}
	thread, err := decodeThread(jsonBytes)
	if err != nil {
		return data, fmt.Errorf("decode Zed thread %s: %w", ref.ID, err)
	}
	data.Thread = thread
	return data, nil
}

// decodeBlob returns the JSON bytes of a row: decompressed when data_type is "zstd" (Zed's only
// writer today), or the bytes as they are when it is "json". An unknown data_type is refused rather
// than guessed, matching Zed's own reader.
func decodeBlob(dataType string, blob []byte) ([]byte, error) {
	switch strings.TrimSpace(dataType) {
	case "zstd", "":
		// Empty is treated as zstd because that is the only type Zed writes; a plain-JSON blob is
		// marked "json".
		return decompressZstd(blob)
	case "json":
		return blob, nil
	default:
		return nil, fmt.Errorf("unknown thread data type %q", dataType)
	}
}

func decompressZstd(blob []byte) ([]byte, error) {
	dec, err := zstd.NewReader(bytes.NewReader(blob), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	// One extra byte distinguishes "exactly at the cap" from "over it".
	out, err := io.ReadAll(io.LimitReader(dec, maxDecompressedBytes+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxDecompressedBytes {
		return nil, fmt.Errorf("thread exceeds the %d byte decompression limit", maxDecompressedBytes)
	}
	return out, nil
}

// decodeThread parses a DbThread blob. The version is read first: CurrentVersion is the current
// externally-tagged format this parser reads. The legacy "agent 1" formats (0.1.0, 0.2.0 and the
// unversioned shape) store messages as flat {id, role, segments, tool_uses, tool_results} objects,
// not the current {"User":{...}}/{"Agent":{...}} tagging, so this parser cannot read them; a legacy
// thread is detected by its version (isLegacy) and skipped by the collector rather than decoded into
// empty messages and reported as collected.
func decodeThread(jsonBytes []byte) (Thread, error) {
	var blob struct {
		Version              string                `json:"version"`
		Title                string                `json:"title"`
		Messages             []json.RawMessage     `json:"messages"`
		Model                Model                 `json:"model"`
		RequestTokenUsage    map[string]TokenUsage `json:"request_token_usage"`
		CumulativeTokenUsage TokenUsage            `json:"cumulative_token_usage"`
	}
	if err := json.Unmarshal(jsonBytes, &blob); err != nil {
		return Thread{}, err
	}
	thread := Thread{
		Version:              blob.Version,
		Title:                strings.TrimSpace(blob.Title),
		Model:                blob.Model,
		RequestTokenUsage:    blob.RequestTokenUsage,
		CumulativeTokenUsage: blob.CumulativeTokenUsage,
	}
	// Each message is hashed from its raw JSON before it is decoded, so the cursor can detect a
	// thread a user edited: Zed rewrites the edited message and everything after it, which changes
	// those bytes while the unchanged prefix stays identical.
	thread.Messages = make([]Message, 0, len(blob.Messages))
	thread.MessageHashes = make([]string, 0, len(blob.Messages))
	for _, raw := range blob.Messages {
		var msg Message
		if err := json.Unmarshal(raw, &msg); err != nil {
			// A message that does not decode is kept as an unknown turn with its own hash, so it
			// still advances the cursor rather than being re-read every sweep.
			msg = Message{}
		}
		thread.Messages = append(thread.Messages, msg)
		thread.MessageHashes = append(thread.MessageHashes, messageHash(raw))
	}
	return thread, nil
}

// messageHash is a short, stable hash of a message's raw JSON, used only to compare a message
// against the one the cursor last saw at that index.
func messageHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

// primaryFolderPath is the directory Zed's agent worked in: the first folder the workspace opened,
// which is the project the thread belongs to. Zed stores folder_paths lexicographically sorted
// (util::path_list::PathList) and keeps the original open order in folder_paths_order, a
// comma-separated list where entry k is the open-order index of the k-th sorted path. So the
// first-opened folder is the sorted path whose order index is 0 -- not the alphabetically first one.
// When folder_paths_order is absent or does not line up (an old row, or the JSON-array fallback
// shape), the first listed path is taken, which matches Zed's own deserialize fallback.
func primaryFolderPath(pathsRaw, orderRaw string) string {
	paths := parseFolderPaths(pathsRaw)
	if len(paths) == 0 {
		return ""
	}
	if order := parseOrderIndices(orderRaw); len(order) == len(paths) {
		for k, openIndex := range order {
			if openIndex == 0 {
				return strings.TrimSpace(paths[k])
			}
		}
	}
	for _, p := range paths {
		if p = strings.TrimSpace(p); p != "" {
			return p
		}
	}
	return ""
}

// parseFolderPaths reads the folder_paths column leniently, since Zed encodes it in a module this
// collector does not depend on: a JSON array of strings, or a newline/NUL-separated list (Zed's own
// PathList::serialize joins the paths with newlines, and never emits an empty path). Order is
// preserved. If a malformed row did carry an empty segment, the separator split drops it and the
// count no longer matches folder_paths_order, so primaryFolderPath falls back to the first path
// rather than returning a wrong folder.
func parseFolderPaths(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var paths []string
	if json.Unmarshal([]byte(raw), &paths) == nil {
		return paths
	}
	return strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '\x00' })
}

// parseOrderIndices reads folder_paths_order: comma-separated non-negative integers. Any malformed
// entry yields nil, so the caller falls back to the first listed path rather than a wrong folder.
func parseOrderIndices(raw string) []int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	fields := strings.Split(raw, ",")
	order := make([]int, 0, len(fields))
	for _, field := range fields {
		n, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || n < 0 {
			return nil
		}
		order = append(order, n)
	}
	return order
}

func parseMillis(ts string) int64 {
	if t, err := asymptoteobserve.ParseTimestamp(ts); err == nil {
		return t.UnixMilli()
	}
	return 0
}

// sortRefsOldestFirst orders threads by update time, oldest first, with the id as a stable
// tiebreaker, so a sweep reads them in a deterministic order and the window filter keeps the newest.
func sortRefsOldestFirst(refs []SessionRef) {
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].ModTimeUnixMS == refs[j].ModTimeUnixMS {
			return refs[i].ID < refs[j].ID
		}
		return refs[i].ModTimeUnixMS < refs[j].ModTimeUnixMS
	})
}
