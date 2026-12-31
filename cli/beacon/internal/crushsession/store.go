package crushsession

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"

	_ "modernc.org/sqlite"
)

const (
	envCrushGlobalData = "CRUSH_GLOBAL_DATA"
	projectsFileName   = "projects.json"
	dbFileName         = "crush.db"
)

// DefaultDataDir returns Crush's global data directory, which holds projects.json:
// CRUSH_GLOBAL_DATA -> XDG_DATA_HOME/crush -> %LOCALAPPDATA%\crush (Windows) or
// ~/.local/share/crush.
func DefaultDataDir() string {
	if v := strings.TrimSpace(os.Getenv(envCrushGlobalData)); v != "" {
		return filepath.Clean(v)
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(filepath.Clean(xdg), "crush")
	}
	if runtime.GOOS == "windows" {
		if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
			return filepath.Join(filepath.Clean(local), "crush")
		}
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".local", "share", "crush")
}

// DefaultProjectsFile returns the default path to Crush's projects.json index.
func DefaultProjectsFile() string {
	dir := DefaultDataDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, projectsFileName)
}

// Store locates and reads Crush's per-project SQLite session databases.
type Store struct {
	ProjectsFile string
	DataDir      string
}

// NewStore builds a Store targeting either an explicit data directory (holding crush.db) or a
// projects.json index (defaulting to DefaultProjectsFile).
func NewStore(projectsFile, dataDir string) *Store {
	s := &Store{
		ProjectsFile: strings.TrimSpace(projectsFile),
		DataDir:      strings.TrimSpace(dataDir),
	}
	if s.ProjectsFile == "" && s.DataDir == "" {
		s.ProjectsFile = DefaultProjectsFile()
	}
	return s
}

type projectsIndex struct {
	Projects []projectEntry `json:"projects"`
}

type projectEntry struct {
	Path         string `json:"path"`
	DataDir      string `json:"data_dir"`
	LastAccessed string `json:"last_accessed"`
}

// ListResult holds the discovered sessions across all readable Crush databases, plus counts of
// databases skipped because they were absent or outside system-mode confinement.
type ListResult struct {
	Databases        []DatabaseRef
	Sessions         []SessionRef
	SkippedDatabases int
}

// Databases resolves the list of Crush databases to inspect without walking the filesystem.
func (s *Store) Databases() ([]DatabaseRef, int, error) {
	if s.DataDir != "" {
		dbPath := s.DataDir
		if !strings.HasSuffix(strings.ToLower(dbPath), ".db") {
			dbPath = filepath.Join(dbPath, dbFileName)
		}
		if abs, err := filepath.Abs(dbPath); err == nil {
			dbPath = abs
		}
		dbPath = filepath.Clean(dbPath)
		dataDir := filepath.Dir(dbPath)
		projectPath := ""
		if filepath.Base(dataDir) == ".crush" {
			projectPath = filepath.Dir(dataDir)
		}
		if _, err := sessionfs.Stat(dbPath); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				if sessionfs.Active() && !sessionfs.Confined(dbPath) {
					return nil, 1, nil
				}
				return nil, 0, nil
			}
			return nil, 0, err
		}
		return []DatabaseRef{{Path: dbPath, ProjectPath: projectPath, DataDir: dataDir}}, 0, nil
	}
	if s.ProjectsFile == "" {
		return nil, 0, nil
	}
	raw, err := sessionfs.ReadFile(s.ProjectsFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, 0, nil
		}
		return nil, 0, fmt.Errorf("read crush projects index %s: %w", s.ProjectsFile, err)
	}
	var idx projectsIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return nil, 0, fmt.Errorf("parse crush projects index %s: %w", s.ProjectsFile, err)
	}

	seen := map[string]bool{}
	var dbs []DatabaseRef
	skipped := 0
	for _, p := range idx.Projects {
		projectPath := strings.TrimSpace(p.Path)
		dataDir := strings.TrimSpace(p.DataDir)
		if dataDir == "" {
			if projectPath == "" {
				continue
			}
			dataDir = filepath.Join(projectPath, ".crush")
		} else if !filepath.IsAbs(dataDir) && projectPath != "" {
			dataDir = filepath.Join(projectPath, dataDir)
		}
		dataDir = filepath.Clean(dataDir)
		dbPath := filepath.Join(dataDir, dbFileName)
		if seen[dbPath] {
			continue
		}
		seen[dbPath] = true

		if sessionfs.Active() && !sessionfs.Confined(dbPath) {
			skipped++
			continue
		}
		if _, err := sessionfs.Stat(dbPath); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				skipped++
				continue
			}
			skipped++
			continue
		}
		dbs = append(dbs, DatabaseRef{
			Path:        dbPath,
			ProjectPath: filepath.Clean(projectPath),
			DataDir:     dataDir,
		})
	}
	sort.Slice(dbs, func(i, j int) bool { return dbs[i].Path < dbs[j].Path })
	return dbs, skipped, nil
}

// List enumerates all sessions across discovered Crush databases.
func (s *Store) List() (ListResult, error) {
	dbs, skipped, err := s.Databases()
	if err != nil {
		return ListResult{SkippedDatabases: skipped}, err
	}
	res := ListResult{
		Databases:        dbs,
		SkippedDatabases: skipped,
	}
	var firstErr error
	for _, dbRef := range dbs {
		sessions, err := listSessionsInDB(dbRef)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				res.SkippedDatabases++
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		res.Sessions = append(res.Sessions, sessions...)
	}
	sort.Slice(res.Sessions, func(i, j int) bool {
		if res.Sessions[i].UpdatedAtSec != res.Sessions[j].UpdatedAtSec {
			return res.Sessions[i].UpdatedAtSec < res.Sessions[j].UpdatedAtSec
		}
		return res.Sessions[i].CursorKey() < res.Sessions[j].CursorKey()
	})
	return res, firstErr
}

func listSessionsInDB(dbRef DatabaseRef) ([]SessionRef, error) {
	db, err := sessionsync.OpenSQLite(dbRef.Path, "busy_timeout=5000")
	if err != nil {
		return nil, err
	}
	defer db.Close()

	cols, err := sessionsync.TableColumns(db, "sessions")
	if err != nil {
		return nil, fmt.Errorf("inspect crush sessions table %s: %w", dbRef.Path, err)
	}
	if len(cols) == 0 {
		return nil, nil
	}

	colOrNull := func(name, fallback string) string {
		if cols[name] {
			return "COALESCE(" + name + ", " + fallback + ")"
		}
		return fallback
	}

	query := fmt.Sprintf(`
		SELECT
			id,
			%s,
			%s,
			%s,
			%s,
			%s,
			%s,
			%s,
			%s
		FROM sessions
		ORDER BY updated_at ASC, id ASC`,
		colOrNull("parent_session_id", "''"),
		colOrNull("title", "''"),
		colOrNull("prompt_tokens", "0"),
		colOrNull("completion_tokens", "0"),
		colOrNull("cost", "0.0"),
		colOrNull("created_at", "0"),
		colOrNull("updated_at", "0"),
		colOrNull("summary_message_id", "''"),
	)

	rows, err := db.Query(query)
	if err != nil {
		return nil, fmt.Errorf("query crush sessions %s: %w", dbRef.Path, err)
	}
	defer rows.Close()

	var sessions []SessionRef
	for rows.Next() {
		var r SessionRef
		r.Database = dbRef
		if err := rows.Scan(
			&r.ID,
			&r.ParentSessionID,
			&r.Title,
			&r.PromptTokens,
			&r.CompletionTokens,
			&r.Cost,
			&r.CreatedAtSec,
			&r.UpdatedAtSec,
			&r.SummaryMessageID,
		); err != nil {
			return nil, fmt.Errorf("scan crush session %s: %w", dbRef.Path, err)
		}
		if strings.TrimSpace(r.ID) == "" {
			continue
		}
		sessions = append(sessions, r)
	}
	return sessions, rows.Err()
}

// ReadSession loads all messages for ref in rowid order from its crush.db.
func ReadSession(ref SessionRef) (SessionData, error) {
	db, err := sessionsync.OpenSQLite(ref.Database.Path, "busy_timeout=5000")
	if err != nil {
		return SessionData{}, err
	}
	defer db.Close()

	cols, err := sessionsync.TableColumns(db, "messages")
	if err != nil {
		return SessionData{}, fmt.Errorf("inspect crush messages table %s: %w", ref.Database.Path, err)
	}
	if len(cols) == 0 {
		return SessionData{Ref: ref}, nil
	}

	colOrNull := func(name, fallback string) string {
		if cols[name] {
			return "COALESCE(" + name + ", " + fallback + ")"
		}
		return fallback
	}

	query := fmt.Sprintf(`
		SELECT
			rowid,
			id,
			session_id,
			%s,
			%s,
			%s,
			%s,
			%s,
			%s,
			%s,
			%s,
			%s
		FROM messages
		WHERE session_id = ?
		ORDER BY rowid ASC`,
		colOrNull("role", "''"),
		colOrNull("parts", "'[]'"),
		colOrNull("model", "''"),
		colOrNull("provider", "''"),
		colOrNull("model_name", "''"),
		colOrNull("created_at", "0"),
		colOrNull("updated_at", "0"),
		colOrNull("finished_at", "0"),
		colOrNull("is_summary_message", "0"),
	)

	rows, err := db.Query(query, ref.ID)
	if err != nil {
		return SessionData{}, fmt.Errorf("query crush messages %s: %w", ref.Database.Path, err)
	}
	defer rows.Close()

	var msgs []Message
	for rows.Next() {
		var m Message
		var isSummary int
		if err := rows.Scan(
			&m.RowID,
			&m.ID,
			&m.SessionID,
			&m.Role,
			&m.PartsJSON,
			&m.Model,
			&m.Provider,
			&m.ModelName,
			&m.CreatedAtSec,
			&m.UpdatedAtSec,
			&m.FinishedAtSec,
			&isSummary,
		); err != nil {
			return SessionData{}, fmt.Errorf("scan crush message %s: %w", ref.Database.Path, err)
		}
		m.IsSummary = isSummary != 0 || (ref.SummaryMessageID != "" && m.ID == ref.SummaryMessageID)
		msgs = append(msgs, m)
	}
	if err := rows.Err(); err != nil {
		return SessionData{}, err
	}
	return SessionData{Ref: ref, Messages: msgs}, nil
}

// Keep blank import of database/sql satisfied in case of future helpers.
var _ *sql.DB
