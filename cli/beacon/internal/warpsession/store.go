package warpsession

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

// DBName is the file Warp keeps its local state in, agent conversations among it.
const DBName = "warp.sqlite"

// appleTeamID is Warp's Apple developer team. On macOS Warp keeps warp.sqlite in the app group
// container named for it, and falls back to ~/Library/Application Support when the container is
// unavailable.
const appleTeamID = "2BBY89MBSN"

// DefaultDBPaths lists every warp.sqlite that exists on this machine for the current user: one per
// Warp channel (Stable, Preview, Dev, the open-source build) and data profile, and for each the
// database of the Warp agent CLI, which Warp keeps in a tui/ directory beside the app's.
//
// The directories are the ones Warp's own paths code resolves (warp_core::paths): on macOS the
// bundle id under the app group container, on Linux the XDG state directory, on Windows the
// local application data directory. Each base is listed rather than each channel named, so a
// channel or data profile Beacon has not heard of is still read.
func DefaultDBPaths() []string {
	home, _ := os.UserHomeDir()
	var paths []string
	for _, base := range candidateBases(runtime.GOOS, home, os.Getenv) {
		paths = append(paths, findDatabases(base)...)
	}
	return paths
}

// candidateBase is a directory whose children named with one of prefixes are Warp state
// directories, and the subdirectory of each that holds warp.sqlite.
type candidateBase struct {
	Dir      string
	Prefixes []string
	// Sub is the directory under each match that holds warp.sqlite: "" on macOS and Linux, "data"
	// on Windows, where Warp's directory is the project directory and its state is in data/.
	Sub string
}

func candidateBases(goos, home string, getenv func(string) string) []candidateBase {
	switch goos {
	case "darwin":
		if home == "" {
			return nil
		}
		prefixes := []string{"dev.warp.Warp"}
		return []candidateBase{
			{Dir: filepath.Join(home, "Library", "Group Containers", appleTeamID+".dev.warp", "Library", "Application Support"), Prefixes: prefixes},
			{Dir: filepath.Join(home, "Library", "Application Support"), Prefixes: prefixes},
		}
	case "windows":
		base := strings.TrimSpace(getenv("LOCALAPPDATA"))
		if base == "" && home != "" {
			base = filepath.Join(home, "AppData", "Local")
		}
		if base == "" {
			return nil
		}
		return []candidateBase{{Dir: filepath.Join(base, "warp"), Prefixes: []string{"Warp"}, Sub: "data"}}
	default:
		// Warp names its Linux directories after its package, warp-terminal, warp-terminal-preview
		// and so on, and the open-source build warp-oss; the directories crate puts the state
		// directory at $XDG_STATE_HOME, else ~/.local/state.
		base := strings.TrimSpace(getenv("XDG_STATE_HOME"))
		if base == "" || !filepath.IsAbs(base) {
			if home == "" {
				return nil
			}
			base = filepath.Join(home, ".local", "state")
		}
		return []candidateBase{{Dir: base, Prefixes: []string{"warp-terminal", "warp-oss"}}}
	}
}

// findDatabases lists the warp.sqlite files under one base: in each matching state directory, the
// app's database and the agent CLI's under tui/.
func findDatabases(base candidateBase) []string {
	entries, err := sessionfs.ReadDir(base.Dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, entry := range entries {
		name := entry.Name()
		if !hasAnyPrefix(name, base.Prefixes) {
			continue
		}
		dir := filepath.Join(base.Dir, name, base.Sub)
		for _, path := range []string{filepath.Join(dir, DBName), filepath.Join(dir, "tui", DBName)} {
			if info, err := sessionfs.Stat(path); err == nil && !info.IsDir() {
				out = append(out, path)
			}
		}
	}
	return out
}

func hasAnyPrefix(name string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// Store reads the agent conversations in one warp.sqlite.
type Store struct {
	DBPath string
}

// Stores reads every database Beacon collects from.
type Stores []*Store

// NewStores reads the given databases, or every one DefaultDBPaths finds when none is given.
func NewStores(paths ...string) Stores {
	var explicit []string
	for _, path := range paths {
		if strings.TrimSpace(path) != "" {
			explicit = append(explicit, path)
		}
	}
	if len(explicit) == 0 {
		explicit = DefaultDBPaths()
	}
	stores := make(Stores, 0, len(explicit))
	for _, path := range explicit {
		stores = append(stores, &Store{DBPath: path})
	}
	return stores
}

// Paths returns the databases the stores read.
func (s Stores) Paths() []string {
	out := make([]string, 0, len(s))
	for _, store := range s {
		out = append(out, store.DBPath)
	}
	return out
}

// List returns every conversation across the stores, least recently modified first. A conversation
// found in more than one database (Warp restores cloud-synced conversations into each client that
// opens them, and a person can go on with it in any of them) is read from the copy modified most
// recently, the earlier store winning a tie: that is the copy the latest activity went into. Every
// copy names its messages by the same ids, and the collector names events by them, so reading
// another copy than last time does not write an action twice.
func (s Stores) List() ([]SessionRef, error) {
	index := map[string]int{}
	var refs []SessionRef
	var errs []error
	for _, store := range s {
		listed, err := store.List()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", store.DBPath, err))
		}
		for _, ref := range listed {
			if i, seen := index[ref.ID]; seen {
				if ref.ModTimeUnixMS > refs[i].ModTimeUnixMS {
					refs[i] = ref
				}
				continue
			}
			index[ref.ID] = len(refs)
			refs = append(refs, ref)
		}
	}
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].ModTimeUnixMS == refs[j].ModTimeUnixMS {
			return refs[i].ID < refs[j].ID
		}
		return refs[i].ModTimeUnixMS < refs[j].ModTimeUnixMS
	})
	return refs, errors.Join(errs...)
}

// Exists reports whether the database is there to read.
func (s *Store) Exists() bool {
	info, err := sessionfs.Stat(s.DBPath)
	return err == nil && !info.IsDir()
}

func (s *Store) open() (*sql.DB, error) {
	if !s.Exists() {
		return nil, os.ErrNotExist
	}
	return sessionsync.OpenSQLite(s.DBPath, "busy_timeout(2000)")
}

// List returns the conversations in the database. A database without Warp's agent tables (an older
// Warp, or a database that is being created) holds none.
func (s *Store) List() ([]SessionRef, error) {
	db, err := s.open()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open Warp database: %w", err)
	}
	defer db.Close()

	conversationColumns, err := sessionsync.TableColumns(db, "agent_conversations")
	if err != nil {
		return nil, fmt.Errorf("read Warp conversations: %w", err)
	}
	if !conversationColumns["conversation_id"] {
		return nil, nil
	}
	taskColumns, err := sessionsync.TableColumns(db, "agent_tasks")
	if err != nil {
		return nil, fmt.Errorf("read Warp conversations: %w", err)
	}

	selected := []string{"c.conversation_id"}
	for _, column := range []string{"conversation_data", "last_modified_at", "summary"} {
		if conversationColumns[column] {
			selected = append(selected, "c."+column)
		} else {
			selected = append(selected, "NULL")
		}
	}
	// A task's row is rewritten whenever the conversation changes, and the conversation's own row
	// is not always, so the conversation's modification time is the later of the two.
	if taskColumns["conversation_id"] && taskColumns["last_modified_at"] {
		selected = append(selected, "(SELECT MAX(t.last_modified_at) FROM agent_tasks t WHERE t.conversation_id = c.conversation_id)")
	} else {
		selected = append(selected, "NULL")
	}
	if taskColumns["conversation_id"] {
		selected = append(selected, "(SELECT COUNT(*) FROM agent_tasks t WHERE t.conversation_id = c.conversation_id)")
	} else {
		selected = append(selected, "0")
	}
	rows, err := db.Query("SELECT " + strings.Join(selected, ", ") + " FROM agent_conversations c")
	if err != nil {
		return nil, fmt.Errorf("read Warp conversations: %w", err)
	}
	defer rows.Close()

	var refs []SessionRef
	for rows.Next() {
		var id, data, modified, summary, taskModified sql.NullString
		var tasks sql.NullInt64
		if err := rows.Scan(&id, &data, &modified, &summary, &taskModified, &tasks); err != nil {
			return nil, fmt.Errorf("read Warp conversations: %w", err)
		}
		conversationID := strings.TrimSpace(id.String)
		if conversationID == "" {
			continue
		}
		ref := SessionRef{
			ID:     conversationID,
			DBPath: s.DBPath,
			Tasks:  int(tasks.Int64),
		}
		_ = json.Unmarshal([]byte(data.String), &ref.Data)
		_ = json.Unmarshal([]byte(summary.String), &ref.Summary)
		mod := parseSQLiteTime(modified.String)
		if t := parseSQLiteTime(taskModified.String); t.After(mod) {
			mod = t
		}
		if !mod.IsZero() {
			ref.ModTimeUnixMS = mod.UnixMilli()
		}
		refs = append(refs, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read Warp conversations: %w", err)
	}

	queries, err := readQueries(db)
	if err != nil {
		return refs, err
	}
	for i := range refs {
		refs[i].Queries = queries[refs[i].ID]
		refs[i].WorkingDirectory = refs[i].workingDirectory()
	}
	return refs, nil
}

// readQueries reads the ai_queries rows, by conversation id, oldest first. Each is one prompt as
// the Warp client recorded it, with the directory it was submitted in and the model it was sent to.
// A missing table is not an error: it means no working directory, not a conversation that cannot
// be collected.
func readQueries(db *sql.DB) (map[string][]Query, error) {
	columns, err := sessionsync.TableColumns(db, "ai_queries")
	if err != nil {
		return nil, fmt.Errorf("read Warp queries: %w", err)
	}
	if !columns["conversation_id"] {
		return nil, nil
	}
	selected := []string{"conversation_id"}
	for _, column := range []string{"start_ts", "working_directory", "model_id"} {
		if columns[column] {
			selected = append(selected, column)
		} else {
			selected = append(selected, "NULL")
		}
	}
	order := ""
	if columns["start_ts"] {
		order = " ORDER BY start_ts"
	}
	rows, err := db.Query("SELECT " + strings.Join(selected, ", ") + " FROM ai_queries" + order)
	if err != nil {
		return nil, fmt.Errorf("read Warp queries: %w", err)
	}
	defer rows.Close()
	out := map[string][]Query{}
	for rows.Next() {
		var id, start, wd, model sql.NullString
		if err := rows.Scan(&id, &start, &wd, &model); err != nil {
			return nil, fmt.Errorf("read Warp queries: %w", err)
		}
		conversationID := strings.TrimSpace(id.String)
		if conversationID == "" {
			continue
		}
		out[conversationID] = append(out[conversationID], Query{
			Time:             parseSQLiteTime(start.String),
			WorkingDirectory: strings.TrimSpace(wd.String),
			Model:            strings.TrimSpace(model.String),
		})
	}
	return out, rows.Err()
}

// Read loads a conversation's tasks. A task blob that does not decode is counted and skipped, so
// one damaged task does not hide the rest of the conversation.
func (s *Store) Read(ref SessionRef) (SessionData, Stats, error) {
	var stats Stats
	data := SessionData{Ref: ref}
	db, err := s.open()
	if err != nil {
		return data, stats, fmt.Errorf("open Warp database: %w", err)
	}
	defer db.Close()
	columns, err := sessionsync.TableColumns(db, "agent_tasks")
	if err != nil {
		return data, stats, fmt.Errorf("read Warp tasks: %w", err)
	}
	if !columns["conversation_id"] || !columns["task"] {
		return data, stats, nil
	}
	order := ""
	if columns["id"] {
		order = " ORDER BY id"
	}
	// SQLite can get the byte length from the record header without reading a BLOB's contents.
	rows, err := db.Query(`SELECT CASE WHEN octet_length(task) <= ?1 THEN task END,
		COALESCE(octet_length(task) > ?1, 0) FROM agent_tasks WHERE conversation_id = ?2`+order,
		MaxTaskBytes, ref.ID)
	if err != nil {
		return data, stats, fmt.Errorf("read Warp tasks: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var blob []byte
		var oversized bool
		if err := rows.Scan(&blob, &oversized); err != nil {
			return data, stats, fmt.Errorf("read Warp tasks: %w", err)
		}
		if oversized {
			stats.Oversized++
			continue
		}
		task, err := DecodeTask(blob)
		if err != nil {
			stats.Malformed++
			continue
		}
		data.Tasks = append(data.Tasks, task)
	}
	return data, stats, rows.Err()
}

// MaxTaskBytes caps a task blob Beacon reads and decodes. A task holds every message of one agent's turns,
// file contents a read returned included; one larger than this is skipped and counted rather than
// held in memory whole.
const MaxTaskBytes = 64 << 20

// parseSQLiteTime reads a TIMESTAMP column as SQLite's CURRENT_TIMESTAMP and Diesel write it, UTC
// without a zone: "2006-01-02 15:04:05", with fractional seconds when Diesel wrote it.
func parseSQLiteTime(value string) time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}
	}
	for _, layout := range []string{"2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05.999999999", time.RFC3339Nano} {
		if t, err := time.ParseInLocation(layout, value, time.UTC); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
