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
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

const (
	projectsFileName = "projects.json"
	databaseFileName = "crush.db"
	// defaultProjectDataDir is where Crush keeps a project's state when its config names no
	// data_directory (internal/config/config.go).
	defaultProjectDataDir = ".crush"
)

// DefaultDataDir is Crush's global data directory, the directory of config.GlobalConfigData() in
// Crush v0.105.0: $CRUSH_GLOBAL_DATA, else $XDG_DATA_HOME/crush, else %LOCALAPPDATA%\crush on
// Windows and ~/.local/share/crush elsewhere.
func DefaultDataDir() string {
	if dir := strings.TrimSpace(os.Getenv("CRUSH_GLOBAL_DATA")); dir != "" {
		return dir
	}
	if dir := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); dir != "" {
		return filepath.Join(dir, "crush")
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		home = "."
	}
	if runtime.GOOS == "windows" {
		// os.UserHomeDir is %USERPROFILE% on Windows, Crush's fallback when LOCALAPPDATA is unset.
		local := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		if local == "" {
			local = filepath.Join(home, "AppData", "Local")
		}
		return filepath.Join(local, "crush")
	}
	return filepath.Join(home, ".local", "share", "crush")
}

// Store finds Crush's databases. With Database set it reads that one file and nothing else.
type Store struct {
	// DataDir is Crush's global data directory, holding projects.json.
	DataDir string
	// Database, when set, is one crush.db to read instead of the projects.json list.
	Database string
}

// NewStore reads the projects listed under dataDir (DefaultDataDir when empty), or only database
// when it is set.
func NewStore(dataDir, database string) Store {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = DefaultDataDir()
	}
	return Store{DataDir: dataDir, Database: strings.TrimSpace(database)}
}

// ProjectsPath is the projects.json the store reads.
func (s Store) ProjectsPath() string { return filepath.Join(s.DataDir, projectsFileName) }

type projectList struct {
	Projects []struct {
		Path    string `json:"path"`
		DataDir string `json:"data_dir"`
	} `json:"projects"`
}

// Databases lists the databases to read. A missing projects.json means Crush has never opened a
// project and is not an error; a project whose database is gone (deleted, or never written) is
// passed over.
func (s Store) Databases() ([]Database, error) {
	if s.Database != "" {
		return []Database{{Path: s.Database}}, nil
	}
	raw, err := sessionfs.ReadFile(s.ProjectsPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read Crush project list %s: %w", s.ProjectsPath(), err)
	}
	var list projectList
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("decode Crush project list %s: %w", s.ProjectsPath(), err)
	}
	var databases []Database
	// index is each database's place in databases. Projects that share a data_dir share one
	// database, whose sessions cannot be told apart by project, so it gets no project path.
	index := map[string]int{}
	for _, project := range list.Projects {
		projectPath := strings.TrimSpace(project.Path)
		dataDir := strings.TrimSpace(project.DataDir)
		if dataDir == "" {
			dataDir = defaultProjectDataDir
		}
		if !filepath.IsAbs(dataDir) {
			if projectPath == "" {
				continue
			}
			dataDir = filepath.Join(projectPath, dataDir)
		}
		path := filepath.Join(dataDir, databaseFileName)
		if at, ok := index[path]; ok {
			if databases[at].ProjectPath != projectPath {
				databases[at].ProjectPath = ""
			}
			continue
		}
		if info, err := sessionfs.Stat(path); err != nil || info.IsDir() {
			continue
		}
		index[path] = len(databases)
		databases = append(databases, Database{ProjectPath: projectPath, Path: path})
	}
	return databases, nil
}

// List lists the sessions of every database. A database that cannot be read is reported in the
// returned error and the others are still listed.
func (s Store) List() ([]SessionRef, error) {
	databases, err := s.Databases()
	if err != nil {
		return nil, err
	}
	var refs []SessionRef
	var errs []error
	for _, database := range databases {
		sessions, err := listSessions(database)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		refs = append(refs, sessions...)
	}
	return refs, errors.Join(errs...)
}

func openDatabase(path string) (*sql.DB, error) {
	db, err := sessionsync.OpenSQLite(path, "busy_timeout(1000)")
	if err != nil {
		return nil, fmt.Errorf("open Crush database %s: %w", path, err)
	}
	return db, nil
}

func listSessions(database Database) ([]SessionRef, error) {
	db, err := openDatabase(database.Path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT s.id, COALESCE(s.parent_session_id, ''), s.title, s.created_at,
		MAX(s.updated_at, COALESCE((SELECT MAX(m.updated_at) FROM messages m WHERE m.session_id = s.id), 0)),
		s.cost, COALESCE((SELECT MAX(m.rowid) FROM messages m WHERE m.session_id = s.id AND m.is_summary_message = 0), 0)
		FROM sessions s ORDER BY s.created_at, s.id`)
	if err != nil {
		return nil, fmt.Errorf("list Crush sessions in %s: %w", database.Path, err)
	}
	defer rows.Close()
	var refs []SessionRef
	for rows.Next() {
		ref := SessionRef{Database: database}
		var createdAt, updatedAt int64
		if err := rows.Scan(&ref.ID, &ref.ParentSessionID, &ref.Title, &createdAt, &updatedAt, &ref.CostUSD, &ref.MaxRowID); err != nil {
			return nil, fmt.Errorf("read Crush session in %s: %w", database.Path, err)
		}
		ref.CreatedAtMS, ref.UpdatedAtMS = createdAt*1000, updatedAt*1000
		refs = append(refs, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list Crush sessions in %s: %w", database.Path, err)
	}
	return refs, nil
}

// ReadStats counts what a read could not use.
type ReadStats struct {
	// MalformedParts counts parts whose data did not decode, and messages whose parts column was
	// not a JSON array.
	MalformedParts int
}

// readSession reads every message of one session in insertion order.
func readSession(ref SessionRef) (SessionData, ReadStats, error) {
	var stats ReadStats
	db, err := openDatabase(ref.Database.Path)
	if err != nil {
		return SessionData{}, stats, err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT rowid, id, role, parts, COALESCE(model, ''), COALESCE(provider, ''),
		created_at, finished_at IS NOT NULL, is_summary_message != 0
		FROM messages WHERE session_id = ? ORDER BY rowid`, ref.ID)
	if err != nil {
		return SessionData{}, stats, fmt.Errorf("read Crush session %s messages: %w", ref.ID, err)
	}
	defer rows.Close()
	data := SessionData{Ref: ref}
	for rows.Next() {
		var message Message
		var parts string
		if err := rows.Scan(&message.RowID, &message.ID, &message.Role, &parts, &message.Model, &message.Provider, &message.CreatedAt, &message.Finished, &message.Summary); err != nil {
			return SessionData{}, stats, fmt.Errorf("read Crush session %s message: %w", ref.ID, err)
		}
		decoded, malformed, err := decodeParts(parts)
		stats.MalformedParts += malformed
		if err != nil {
			stats.MalformedParts++
		}
		message.Parts = decoded
		data.Messages = append(data.Messages, message)
	}
	if err := rows.Err(); err != nil {
		return SessionData{}, stats, fmt.Errorf("read Crush session %s messages: %w", ref.ID, err)
	}
	return data, stats, nil
}
