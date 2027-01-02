package learning

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sqliteuri"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	storeFile          = "memory.db"
	storeSchemaVersion = 3

	// MatchAny ranks memory by terms found anywhere in its searchable fields. MatchAll preserves
	// the legacy behavior in which every whitespace-delimited term must be a substring.
	MatchAny = "any"
	MatchAll = "all"
)

type Store struct {
	dbPath string
}

type recordDB interface {
	Exec(query string, args ...any) (sql.Result, error)
	QueryRow(query string, args ...any) *sql.Row
}

type schemaDB interface {
	recordDB
	Query(query string, args ...any) (*sql.Rows, error)
}

// Query selects stored learning records.
//
// ProjectPath is the trust boundary of this package. The CLI resolves an
// operator-supplied path itself and only ever sets ProjectID; ProjectPath is
// set solely by relayed callers such as the local dashboard and the MCP
// server, whose value arrives in a request. It is therefore matched against
// the projects the store already holds (Store.ProjectIDForPath) rather than
// resolved against the filesystem.
type Query struct {
	ProjectPath string
	ProjectID   string
	// State is a candidate's state for ListCandidates and an evaluation's status for
	// ListEvaluations; ListMemories ignores it. Kind is a memory kind; ListEvaluations ignores it.
	// A value no record can have is a *FilterError, not an empty list.
	State string
	Kind  string
	Q     string
	// Match controls memory text search. Empty and "any" use ranked FTS; "all" preserves the
	// legacy all-term substring search. Candidate and evaluation lists always use legacy search.
	Match string
	Limit int
	Page  int
	// Tags keeps only records carrying every listed tag, compared case-insensitively. Only
	// memories and candidates carry tags; evaluations ignore it.
	Tags []string
}

func Open(path string) *Store {
	return &Store{dbPath: path}
}

func PathForRuntimeLog(logPath string) string {
	if strings.TrimSpace(logPath) == "" {
		return storeFile
	}
	dir := filepath.Dir(logPath)
	if filepath.Base(dir) == "logs" {
		return filepath.Join(filepath.Dir(dir), storeFile)
	}
	return filepath.Join(dir, storeFile)
}

func (s *Store) Path() string {
	return s.dbPath
}

// dsn opens the store with a busy timeout, and with review transactions taking the write lock at
// BEGIN, so a competing review waits instead of failing with SQLITE_BUSY when it upgrades.
func (s *Store) dsn() string {
	return sqliteuri.File(s.dbPath, url.Values{"_pragma": {"busy_timeout(5000)"}, "_txlock": {"immediate"}})
}

func (s *Store) readDSN() string {
	return sqliteuri.File(s.dbPath, url.Values{"mode": {"ro"}, "_pragma": {"busy_timeout(5000)"}})
}

// db opens the store for writing, creating it on first use. The file is created here rather than
// by SQLite so its mode is 0600 from the first byte, as the trace history's is: it holds
// evaluations, candidates and memories distilled from session traces. SQLite gives the -wal and
// -shm files the database file's mode.
func (s *Store) db() (*sql.DB, error) {
	if s.dbPath == "" {
		s.dbPath = storeFile
	}
	if err := os.MkdirAll(filepath.Dir(s.dbPath), 0700); err != nil && filepath.Dir(s.dbPath) != "." {
		return nil, err
	}
	f, err := os.OpenFile(s.dbPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil && !os.IsExist(err) {
		return nil, err
	}
	if f != nil {
		_ = f.Close()
	}
	return s.openWrite()
}

// readDB opens the store for reading. A store that does not exist yet holds nothing, and a read
// does not create it, so ok is false and the caller answers empty: the dashboard and the MCP server
// only ever read, and the dashboard is read-only.
func (s *Store) readDB() (db *sql.DB, ok bool, err error) {
	if s.dbPath == "" {
		s.dbPath = storeFile
	}
	if _, err := os.Stat(s.dbPath); err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	db, err = sql.Open("sqlite", s.readDSN())
	if err != nil {
		return nil, false, err
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, false, err
	}
	var tables int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('evaluations', 'candidates', 'memories')`).Scan(&tables); err != nil {
		_ = db.Close()
		return nil, false, err
	}
	// An interrupted first write can leave an empty SQLite file. Reads treat any store without
	// the complete base schema as empty and never repair or create it.
	if tables != 3 {
		_ = db.Close()
		return nil, false, nil
	}
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		_ = db.Close()
		return nil, false, err
	}
	if version > storeSchemaVersion {
		_ = db.Close()
		return nil, false, fmt.Errorf("memory store schema %d is newer than this beacon supports (%d)", version, storeSchemaVersion)
	}
	return db, true, nil
}

func (s *Store) openWrite() (*sql.DB, error) {
	db, err := sql.Open("sqlite", s.dsn())
	if err != nil {
		return nil, err
	}
	if err := useWAL(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := ensureSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// walBusyWait is how long useWAL retries a switch to WAL that another connection holds up: the
// busy timeout the store's connections wait for a lock.
const walBusyWait = 5 * time.Second

// useWAL puts the store in WAL mode. Switching a store an older beacon left in rollback mode
// needs the database to itself, and SQLite answers SQLITE_BUSY at once rather than waiting on the
// busy timeout when another connection has it open, as several first opens of that store at once
// do. So a busy switch is retried until the busy timeout, and stops as soon as any connection has
// made it. A store already in WAL mode answers at once.
func useWAL(db *sql.DB) error {
	deadline := time.Now().Add(walBusyWait)
	for {
		_, err := db.Exec(`PRAGMA journal_mode=WAL`)
		if err == nil {
			return nil
		}
		var sqliteErr *sqlite.Error
		if !errors.As(err, &sqliteErr) || sqliteErr.Code()&0xff != sqlite3.SQLITE_BUSY || time.Now().After(deadline) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func ensureSchema(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := ensureSchemaTransaction(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ensureSchemaTransaction performs every schema change, the FTS backfill, and user_version
// update under the connection's immediate write transaction. Readers therefore see either the
// complete old schema or the complete new schema, and concurrent writers cannot double-backfill.
func ensureSchemaTransaction(db schemaDB) error {
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version > storeSchemaVersion {
		return fmt.Errorf("memory store schema %d is newer than this beacon supports (%d)", version, storeSchemaVersion)
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS evaluations (
			id TEXT PRIMARY KEY,
			project_id TEXT NOT NULL,
			trace_id TEXT NOT NULL,
			status TEXT NOT NULL,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			rubric_hash TEXT NOT NULL,
			evaluator TEXT NOT NULL,
			evaluation_json TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS evaluations_by_project_updated ON evaluations (project_id, updated_at DESC)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS evaluations_by_project_trace_rubric ON evaluations (project_id, trace_id, rubric_hash)`,
		`CREATE TABLE IF NOT EXISTS candidates (
			id TEXT PRIMARY KEY,
			project_id TEXT NOT NULL,
			state TEXT NOT NULL,
			kind TEXT NOT NULL,
			title TEXT NOT NULL,
			source_evaluation_id TEXT,
			memory_id TEXT,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			candidate_json TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS candidates_by_project_state_updated ON candidates (project_id, state, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS candidates_by_source_eval ON candidates (source_evaluation_id)`,
		`CREATE TABLE IF NOT EXISTS memories (
			id TEXT PRIMARY KEY,
			candidate_id TEXT NOT NULL,
			project_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			title TEXT NOT NULL,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			superseded_by TEXT,
			retired_at TEXT,
			memory_json TEXT NOT NULL,
			lineage_id TEXT,
			version INTEGER NOT NULL DEFAULT 1
		)`,
		`CREATE INDEX IF NOT EXISTS memories_by_project_updated ON memories (project_id, updated_at DESC)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	// Schema 2 added memories.retired_at, which a store created before it (user_version 1) lacks.
	// Ask the table rather than trusting only the version so a store left by an older interrupted
	// migration (column added but version not recorded) can still complete safely.
	if version < 2 {
		if err := addColumnIfMissing(db, "memories", "retired_at", "TEXT"); err != nil {
			return err
		}
	}
	// Schema 3 added memory versions: lineage_id and version, which a store created before it
	// lacks. An edited memory keeps its candidate, so a candidate now names one memory per version
	// rather than one memory, and the unique index on candidate_id gives way to one on
	// (candidate_id, version). A memory written before versions is version 1 of a lineage named
	// by its own ID. Each step tolerates another process having done it already.
	if version < 3 {
		if err := addColumnIfMissing(db, "memories", "lineage_id", "TEXT"); err != nil {
			return err
		}
		if err := addColumnIfMissing(db, "memories", "version", "INTEGER NOT NULL DEFAULT 1"); err != nil {
			return err
		}
	}
	// The backfill and the index drop run on every open, not only below schema 3: a schema-2 beacon
	// that read the version before this upgrade recorded 3 can still create memories_by_candidate
	// again, or insert a memory without a lineage, after these steps ran. Both are no-ops on a
	// store that needs neither.
	for _, stmt := range []string{
		`UPDATE memories SET lineage_id = id WHERE lineage_id IS NULL OR lineage_id = ''`,
		`DROP INDEX IF EXISTS memories_by_candidate`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	for _, stmt := range []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS memories_by_candidate_version ON memories (candidate_id, version)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS memories_by_lineage_version ON memories (lineage_id, version)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	ftsReady, err := hasMemoryFTS(db)
	if err != nil {
		return err
	}
	if !ftsReady {
		if err := ensureMemoryFTS(db); err != nil {
			return err
		}
	}
	if version != storeSchemaVersion {
		if _, err := db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, storeSchemaVersion)); err != nil {
			return err
		}
	}
	return nil
}

// ensureMemoryFTS creates and backfills the ranked memory index. Triggers keep every field that
// affects search in step with the canonical JSON record, including approval edits, superseding,
// retirement, and direct PutMemory updates.
func ensureMemoryFTS(db recordDB) error {
	for _, stmt := range memoryFTSStatements() {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// hasMemoryFTS treats the virtual table and all of its sync triggers as one migration marker.
// ensureSchema creates them in a transaction, so readers never observe a completed partial set;
// checking every object also lets a later writer repair a manually damaged or interrupted store.
func hasMemoryFTS(db schemaDB) (bool, error) {
	var count int
	err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE
		(type = 'table' AND name = 'memory_fts') OR
		(type = 'trigger' AND name IN ('memories_fts_insert', 'memories_fts_delete', 'memories_fts_update'))`).Scan(&count)
	return count == 4, err
}

func memoryFTSStatements() []string {
	applicability := fmt.Sprintf(`CASE json_extract(%%s.memory_json, '$.applicability')
			WHEN %s THEN '' WHEN %s THEN ''
			ELSE coalesce(json_extract(%%s.memory_json, '$.applicability'), '') END`,
		sqlString(defaultTaskApplicability), sqlString(defaultWorkflowApplicability))
	tags := fmt.Sprintf(`coalesce((SELECT group_concat(value, ' ') FROM json_each(%%s.memory_json, '$.tags')
			WHERE value <> %s AND value <> %%s.kind), '')`, sqlString(beaconTag))
	insertValues := func(prefix string) string {
		return fmt.Sprintf(`%s.rowid, %s.id, %s.project_id, %s.title,
			coalesce(json_extract(%s.memory_json, '$.body'), ''), %s, %s.kind, %s`,
			prefix, prefix, prefix, prefix, prefix,
			fmt.Sprintf(applicability, prefix, prefix), prefix,
			fmt.Sprintf(tags, prefix, prefix))
	}
	return []string{
		`CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
			memory_id UNINDEXED, project_id UNINDEXED, title, body, applicability, kind, tags,
			tokenize = 'unicode61'
		)`,
		fmt.Sprintf(`CREATE TRIGGER IF NOT EXISTS memories_fts_insert AFTER INSERT ON memories BEGIN
			INSERT INTO memory_fts(rowid, memory_id, project_id, title, body, applicability, kind, tags)
			VALUES (%s);
		END`, insertValues("new")),
		`CREATE TRIGGER IF NOT EXISTS memories_fts_delete AFTER DELETE ON memories BEGIN
			DELETE FROM memory_fts WHERE rowid = old.rowid;
		END`,
		fmt.Sprintf(`CREATE TRIGGER IF NOT EXISTS memories_fts_update AFTER UPDATE ON memories BEGIN
			DELETE FROM memory_fts WHERE rowid = old.rowid;
			INSERT INTO memory_fts(rowid, memory_id, project_id, title, body, applicability, kind, tags)
			VALUES (%s);
		END`, insertValues("new")),
		`DELETE FROM memory_fts`,
		fmt.Sprintf(`INSERT INTO memory_fts(rowid, memory_id, project_id, title, body, applicability, kind, tags)
			SELECT %s FROM memories`, insertValues("memories")),
	}
}

func sqlString(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func addColumnIfMissing(db schemaDB, table, column, typ string) error {
	if ok, err := hasColumn(db, table, column); err != nil || ok {
		return err
	}
	_, alterErr := db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column, typ))
	if alterErr == nil {
		return nil
	}
	if ok, err := hasColumn(db, table, column); err == nil && ok {
		return nil
	}
	return alterErr
}

func hasColumn(db schemaDB, table, column string) (bool, error) {
	rows, err := db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid       int
			name, typ string
			notNull   int
			dflt      sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// ResolveProject reads git metadata to describe the project at path. It is for
// operator-supplied paths only: the CLI's --project flag and the process
// working directory. A path that arrives in a request is resolved by
// Store.ProjectIDForPath instead, which does not touch the filesystem.
func ResolveProject(path string) (asymptoteobserve.LearningProjectV1, error) {
	if strings.TrimSpace(path) == "" {
		var err error
		path, err = os.Getwd()
		if err != nil {
			return asymptoteobserve.LearningProjectV1{}, err
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return asymptoteobserve.LearningProjectV1{}, err
	}
	root := findGitRoot(abs)
	if root == "" {
		root = abs
	}
	project := asymptoteobserve.LearningProjectV1{
		Path:      filepath.Clean(root),
		RemoteURL: readGitConfigValue(root, "remote \"origin\"", "url"),
		Branch:    readGitHeadBranch(root),
	}
	project.ID = ProjectID(project)
	return project, nil
}

// ProjectForTrace resolves the project a trace's memory belongs to. An explicit path
// wins. Otherwise the trace's own repository path is used when it recorded one, so
// memory lands with the repository the agent was working in rather than wherever the
// reviewer happened to run the command. With neither, it falls back to the working
// directory like ResolveProject.
func ProjectForTrace(path string, trace asymptoteobserve.TraceSummaryV1) (asymptoteobserve.LearningProjectV1, error) {
	if strings.TrimSpace(path) == "" && trace.Repository != nil {
		path = strings.TrimSpace(trace.Repository.Path)
	}
	return ResolveProject(path)
}

func ProjectID(project asymptoteobserve.LearningProjectV1) string {
	key := asymptoteobserve.FirstNonEmpty(project.RemoteURL, project.Path)
	if key == "" {
		key = "unknown"
	}
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.ToSlash(key))))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// KnownProjects returns the distinct projects this store holds records for.
func (s *Store) KnownProjects() ([]asymptoteobserve.LearningProjectV1, error) {
	db, ok, err := s.readDB()
	if err != nil || !ok {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(`
		SELECT project_id, json_extract(evaluation_json, '$.project.path') FROM evaluations
		UNION
		SELECT project_id, json_extract(candidate_json, '$.project.path') FROM candidates
		UNION
		SELECT project_id, json_extract(memory_json, '$.project.path') FROM memories`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []asymptoteobserve.LearningProjectV1
	for rows.Next() {
		var id string
		var path sql.NullString
		if err := rows.Scan(&id, &path); err != nil {
			return nil, err
		}
		if strings.TrimSpace(id) == "" {
			continue
		}
		out = append(out, asymptoteobserve.LearningProjectV1{ID: id, Path: strings.TrimSpace(path.String)})
	}
	return out, rows.Err()
}

// ProjectIDForPath maps a project path supplied by a relayed caller onto the
// ID of a project this store already holds records for, choosing the most
// specific known project that contains the path. It deliberately never touches
// the filesystem: the dashboard and the MCP server pass a value that arrives in
// a request, and such a value must not reach a path expression. A path no
// stored project covers resolves to the same deterministic ID a plain
// directory would get, which matches no rows, so an unknown project keeps
// scoping the query to nothing rather than widening it to every project.
func (s *Store) ProjectIDForPath(path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", nil
	}
	cleaned, err := filepath.Abs(trimmed)
	if err != nil {
		return "", err
	}
	projects, err := s.KnownProjects()
	if err != nil {
		return "", err
	}
	var best asymptoteobserve.LearningProjectV1
	for _, project := range projects {
		if project.Path == "" || !pathWithin(cleaned, project.Path) {
			continue
		}
		if len(project.Path) > len(best.Path) {
			best = project
		}
	}
	if best.ID != "" {
		return best.ID, nil
	}
	return ProjectID(asymptoteobserve.LearningProjectV1{Path: cleaned}), nil
}

// scopeQuery resolves a relayed ProjectPath into a project ID once, before any
// statement runs. A caller that already knows the ID keeps it.
func (s *Store) scopeQuery(query Query) (Query, error) {
	if strings.TrimSpace(query.ProjectID) != "" || strings.TrimSpace(query.ProjectPath) == "" {
		query.ProjectPath = ""
		return query, nil
	}
	id, err := s.ProjectIDForPath(query.ProjectPath)
	if err != nil {
		return Query{}, err
	}
	query.ProjectID = id
	query.ProjectPath = ""
	return query, nil
}

// pathWithin reports whether path is root or sits under it. Comparison is
// case-insensitive to match how ProjectID folds case when it hashes a path.
func pathWithin(path, root string) bool {
	path = filepath.ToSlash(filepath.Clean(path))
	root = filepath.ToSlash(filepath.Clean(root))
	if strings.EqualFold(path, root) {
		return true
	}
	if !strings.HasSuffix(root, "/") {
		root += "/"
	}
	return strings.HasPrefix(strings.ToLower(path), strings.ToLower(root))
}

func findGitRoot(path string) string {
	current := filepath.Clean(path)
	info, err := os.Stat(current)
	if err == nil && !info.IsDir() {
		current = filepath.Dir(current)
	}
	for {
		if _, err := os.Stat(filepath.Join(current, ".git")); err == nil {
			return current
		}
		next := filepath.Dir(current)
		if next == current {
			return ""
		}
		current = next
	}
}

// gitDirs returns the git directory for root and the common directory that holds its
// config. In a linked worktree, .git is a file naming a gitdir under the main
// repository's .git/worktrees/<name>, and that gitdir's commondir file points back at
// the shared .git. Without following both, a session recorded in a worktree would hash
// to a path-based project instead of the remote its checkout shares.
func gitDirs(root string) (gitDir, commonDir string) {
	dotGit := filepath.Join(root, ".git")
	info, err := os.Stat(dotGit)
	if err != nil {
		return "", ""
	}
	if info.IsDir() {
		return dotGit, dotGit
	}
	data, err := os.ReadFile(dotGit)
	if err != nil {
		return "", ""
	}
	text := strings.TrimSpace(string(data))
	const prefix = "gitdir:"
	if !strings.HasPrefix(text, prefix) {
		return "", ""
	}
	gitDir = strings.TrimSpace(strings.TrimPrefix(text, prefix))
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(root, gitDir)
	}
	gitDir = filepath.Clean(gitDir)
	commonDir = gitDir
	if data, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		common := strings.TrimSpace(string(data))
		if !filepath.IsAbs(common) {
			common = filepath.Join(gitDir, common)
		}
		commonDir = filepath.Clean(common)
	}
	return gitDir, commonDir
}

func readGitHeadBranch(root string) string {
	gitDir, _ := gitDirs(root)
	if gitDir == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return ""
	}
	text := strings.TrimSpace(string(data))
	const prefix = "ref: refs/heads/"
	if strings.HasPrefix(text, prefix) {
		return strings.TrimPrefix(text, prefix)
	}
	return ""
}

func readGitConfigValue(root, section, key string) string {
	_, commonDir := gitDirs(root)
	if commonDir == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(commonDir, "config"))
	if err != nil {
		return ""
	}
	var inSection bool
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inSection = strings.Trim(trimmed, "[]") == section
			continue
		}
		if !inSection || !strings.Contains(trimmed, "=") {
			continue
		}
		parts := strings.SplitN(trimmed, "=", 2)
		if strings.TrimSpace(parts[0]) == key {
			return strings.TrimSpace(parts[1])
		}
	}
	return ""
}

func (s *Store) Status() (asymptoteobserve.LearningStatusV1, error) {
	db, ok, err := s.readDB()
	if err != nil {
		return asymptoteobserve.LearningStatusV1{}, err
	}
	status := asymptoteobserve.LearningStatusV1{
		SchemaVersion: asymptoteobserve.LearningSchemaVersion,
		Path:          s.dbPath,
	}
	if !ok {
		return status, nil
	}
	defer db.Close()
	status.SizeBytes = fileSize(s.dbPath)
	_ = db.QueryRow(`SELECT COUNT(*) FROM evaluations`).Scan(&status.Evaluations)
	_ = db.QueryRow(`SELECT COUNT(*) FROM candidates`).Scan(&status.Candidates)
	_ = db.QueryRow(`SELECT COUNT(*) FROM memories WHERE (superseded_by IS NULL OR superseded_by = '') AND coalesce(json_extract(memory_json, '$.retired_at'), '') = ''`).Scan(&status.ApprovedMemories)
	return status, nil
}

func (s *Store) PutEvaluation(e asymptoteobserve.LearningEvaluationV1) error {
	db, err := s.db()
	if err != nil {
		return err
	}
	defer db.Close()
	return putEvaluation(db, e)
}

func putEvaluation(db recordDB, e asymptoteobserve.LearningEvaluationV1) error {
	if e.SchemaVersion == "" {
		e.SchemaVersion = asymptoteobserve.LearningSchemaVersion
	}
	now := nowString()
	if e.CreatedAt == "" {
		e.CreatedAt = now
	}
	e.UpdatedAt = now
	if e.ID == "" {
		e.ID = EvaluationID(e)
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	// The key is the project, trace and rubric, so a retry replaces the failure it retries. A
	// failure never replaces a completed evaluation: re-running a batch that fails partway must
	// not lose results it already had.
	_, err = db.Exec(`INSERT INTO evaluations (id, project_id, trace_id, status, created_at, updated_at, rubric_hash, evaluator, evaluation_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at, evaluator = excluded.evaluator, evaluation_json = excluded.evaluation_json
		WHERE excluded.status = ? OR evaluations.status <> ?`,
		e.ID, e.Project.ID, e.Trace.ID, e.Status, e.CreatedAt, e.UpdatedAt, e.RubricHash, e.Evaluator, string(data),
		asymptoteobserve.LearningEvaluationStatusCompleted, asymptoteobserve.LearningEvaluationStatusCompleted)
	return err
}

// PutEvaluationAndCandidate persists an evaluation and, when candidate is non-nil,
// inserts the generated candidate in one transaction so a candidate write fault cannot
// leave a completed evaluation behind without its candidate.
func (s *Store) PutEvaluationAndCandidate(e asymptoteobserve.LearningEvaluationV1, candidate *asymptoteobserve.LearningCandidateV1) (asymptoteobserve.LearningCandidateV1, bool, error) {
	db, err := s.db()
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, false, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, false, err
	}
	defer tx.Rollback()
	if err := putEvaluation(tx, e); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, false, err
	}
	var stored asymptoteobserve.LearningCandidateV1
	var hasCandidate bool
	if candidate != nil {
		stored, err = insertCandidate(tx, *candidate)
		if err != nil {
			return asymptoteobserve.LearningCandidateV1{}, false, err
		}
		hasCandidate = true
	}
	if err := tx.Commit(); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, false, err
	}
	return stored, hasCandidate, nil
}

func (s *Store) ListEvaluations(query Query) ([]asymptoteobserve.LearningEvaluationV1, error) {
	if err := checkFilter("status", query.State, EvaluationStatuses); err != nil {
		return nil, err
	}
	query, err := s.scopeQuery(query)
	if err != nil {
		return nil, err
	}
	where, args := queryWhere(query, "project_id", "status", "")
	return listJSON(s, query, `SELECT evaluation_json FROM evaluations`+where, args, func(e asymptoteobserve.LearningEvaluationV1) []string {
		return []string{e.ID, e.Trace.ID, e.Trace.Title, e.Evaluator, e.Status}
	}, nil)
}

func (s *Store) GetEvaluation(id string) (asymptoteobserve.LearningEvaluationV1, bool, error) {
	var raw string
	ok, err := s.getJSON(`SELECT evaluation_json FROM evaluations WHERE id = ?`, id, &raw)
	if err != nil || !ok {
		return asymptoteobserve.LearningEvaluationV1{}, ok, err
	}
	var value asymptoteobserve.LearningEvaluationV1
	return value, true, json.Unmarshal([]byte(raw), &value)
}

// GetEvaluationByTrace returns the persisted evaluation for one project, trace, and rubric hash.
func (s *Store) GetEvaluationByTrace(projectID, traceID, rubricHash string) (asymptoteobserve.LearningEvaluationV1, bool, error) {
	db, ok, err := s.readDB()
	if err != nil || !ok {
		return asymptoteobserve.LearningEvaluationV1{}, false, err
	}
	defer db.Close()
	var raw string
	err = db.QueryRow(
		`SELECT evaluation_json FROM evaluations WHERE project_id = ? AND trace_id = ? AND rubric_hash = ?`,
		projectID, traceID, rubricHash,
	).Scan(&raw)
	if err == sql.ErrNoRows {
		return asymptoteobserve.LearningEvaluationV1{}, false, nil
	}
	if err != nil {
		return asymptoteobserve.LearningEvaluationV1{}, false, err
	}
	var value asymptoteobserve.LearningEvaluationV1
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return asymptoteobserve.LearningEvaluationV1{}, false, err
	}
	return value, true, nil
}

func (s *Store) PutCandidate(c asymptoteobserve.LearningCandidateV1) error {
	db, err := s.db()
	if err != nil {
		return err
	}
	defer db.Close()
	return putCandidate(db, c)
}

func putCandidate(db recordDB, c asymptoteobserve.LearningCandidateV1) error {
	c, data, err := prepareCandidate(c)
	if err != nil {
		return err
	}
	_, err = db.Exec(`INSERT INTO candidates (id, project_id, state, kind, title, source_evaluation_id, memory_id, created_at, updated_at, candidate_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET state = excluded.state, kind = excluded.kind, title = excluded.title, memory_id = excluded.memory_id, updated_at = excluded.updated_at, candidate_json = excluded.candidate_json`,
		c.ID, c.Project.ID, c.State, c.Kind, c.Title, c.SourceEvaluationID, c.MemoryID, c.CreatedAt, c.UpdatedAt, string(data))
	return err
}

// InsertCandidate stores a generated candidate unless its ID already exists and
// returns the stored record, so regenerating never resets a completed review.
func (s *Store) InsertCandidate(c asymptoteobserve.LearningCandidateV1) (asymptoteobserve.LearningCandidateV1, error) {
	stored, _, err := s.InsertCandidateIfNew(c)
	return stored, err
}

// InsertCandidateIfNew stores c unless its ID already exists, returning the stored record and
// whether this call inserted a new row.
func (s *Store) InsertCandidateIfNew(c asymptoteobserve.LearningCandidateV1) (asymptoteobserve.LearningCandidateV1, bool, error) {
	db, err := s.db()
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, false, err
	}
	defer db.Close()
	return insertCandidateWithStatus(db, c)
}

func insertCandidate(db recordDB, c asymptoteobserve.LearningCandidateV1) (asymptoteobserve.LearningCandidateV1, error) {
	stored, _, err := insertCandidateWithStatus(db, c)
	return stored, err
}

func insertCandidateWithStatus(db recordDB, c asymptoteobserve.LearningCandidateV1) (asymptoteobserve.LearningCandidateV1, bool, error) {
	c, data, err := prepareCandidate(c)
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, false, err
	}
	res, err := db.Exec(`INSERT INTO candidates (id, project_id, state, kind, title, source_evaluation_id, memory_id, created_at, updated_at, candidate_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO NOTHING`, c.ID, c.Project.ID, c.State, c.Kind, c.Title, c.SourceEvaluationID, c.MemoryID, c.CreatedAt, c.UpdatedAt, string(data))
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, false, err
	}
	affected, _ := res.RowsAffected()
	stored, _, err := getCandidate(db, c.ID)
	return stored, affected > 0, err
}

func prepareCandidate(c asymptoteobserve.LearningCandidateV1) (asymptoteobserve.LearningCandidateV1, []byte, error) {
	if c.SchemaVersion == "" {
		c.SchemaVersion = asymptoteobserve.LearningSchemaVersion
	}
	now := nowString()
	if c.CreatedAt == "" {
		c.CreatedAt = now
	}
	c.UpdatedAt = now
	if c.State == "" {
		c.State = asymptoteobserve.LearningCandidateStateCandidate
	}
	if c.ID == "" {
		c.ID = CandidateID(c)
	}
	data, err := json.Marshal(c)
	return c, data, err
}

func (s *Store) ListCandidates(query Query) ([]asymptoteobserve.LearningCandidateV1, error) {
	if err := checkFilter("state", query.State, CandidateStates); err != nil {
		return nil, err
	}
	if err := checkFilter("kind", query.Kind, MemoryKinds); err != nil {
		return nil, err
	}
	query, err := s.scopeQuery(query)
	if err != nil {
		return nil, err
	}
	where, args := queryWhere(query, "project_id", "state", "kind")
	return listJSON(s, query, `SELECT candidate_json FROM candidates`+where, args, func(c asymptoteobserve.LearningCandidateV1) []string {
		return append(searchText(c.ID, c.Title, c.Body, c.Kind, c.Applicability, c.Tags), c.State, c.FailureSignature)
	}, func(c asymptoteobserve.LearningCandidateV1) []string {
		return c.Tags
	})
}

func (s *Store) GetCandidate(id string) (asymptoteobserve.LearningCandidateV1, bool, error) {
	db, ok, err := s.readDB()
	if err != nil || !ok {
		return asymptoteobserve.LearningCandidateV1{}, false, err
	}
	defer db.Close()
	return getCandidate(db, id)
}

func getCandidate(db recordDB, id string) (asymptoteobserve.LearningCandidateV1, bool, error) {
	var raw string
	ok, err := getJSON(db, `SELECT candidate_json FROM candidates WHERE id = ?`, id, &raw)
	if err != nil || !ok {
		return asymptoteobserve.LearningCandidateV1{}, ok, err
	}
	var value asymptoteobserve.LearningCandidateV1
	return value, true, json.Unmarshal([]byte(raw), &value)
}

func (s *Store) PutMemory(m asymptoteobserve.LearningMemoryV1) error {
	db, err := s.db()
	if err != nil {
		return err
	}
	defer db.Close()
	return putMemory(db, m)
}

func putMemory(db recordDB, m asymptoteobserve.LearningMemoryV1) error {
	if m.SchemaVersion == "" {
		m.SchemaVersion = asymptoteobserve.LearningSchemaVersion
	}
	now := nowString()
	if m.CreatedAt == "" {
		m.CreatedAt = now
	}
	m.UpdatedAt = now
	if m.ID == "" {
		m.ID = MemoryID(m)
	}
	lineageID, version := asymptoteobserve.LearningMemoryLineage(m)
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = db.Exec(`INSERT INTO memories (id, candidate_id, project_id, kind, title, created_at, updated_at, superseded_by, retired_at, memory_json, lineage_id, version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET candidate_id = excluded.candidate_id, project_id = excluded.project_id,
		kind = excluded.kind, title = excluded.title, updated_at = excluded.updated_at,
		superseded_by = excluded.superseded_by, retired_at = excluded.retired_at, memory_json = excluded.memory_json`,
		m.ID, m.CandidateID, m.Project.ID, m.Kind, m.Title, m.CreatedAt, m.UpdatedAt, m.SupersededBy, m.RetiredAt, string(data), lineageID, version)
	return err
}

func (s *Store) ListMemories(query Query) ([]asymptoteobserve.LearningMemoryV1, error) {
	if err := checkFilter("kind", query.Kind, MemoryKinds); err != nil {
		return nil, err
	}
	if err := checkFilter("match", query.Match, []string{MatchAny, MatchAll}); err != nil {
		return nil, err
	}
	query, err := s.scopeQuery(query)
	if err != nil {
		return nil, err
	}
	where, args := queryWhere(query, "memories.project_id", "", "memories.kind")
	// Read the canonical JSON so schema-1 stores, which predate the retired_at column, remain
	// readable without a write migration.
	active := `(superseded_by IS NULL OR superseded_by = '') AND coalesce(json_extract(memory_json, '$.retired_at'), '') = ''`
	if where == "" {
		where = ` WHERE ` + active
	} else {
		where += ` AND ` + active
	}
	if strings.TrimSpace(query.Q) != "" && query.Match != MatchAll {
		return s.searchMemoriesFTS(query, where, args)
	}
	return listJSON(s, query, `SELECT memory_json FROM memories`+where, args, func(m asymptoteobserve.LearningMemoryV1) []string {
		return searchText(m.ID, m.Title, m.Body, m.Kind, m.Applicability, m.Tags)
	}, func(m asymptoteobserve.LearningMemoryV1) []string {
		return m.Tags
	})
}

type rankedMemory struct {
	memory    asymptoteobserve.LearningMemoryV1
	bm25      float64
	updatedAt string
}

// memoryRank is the extension point for an additional ranking signal such as usage or measured
// effectiveness. It deliberately returns unmodified BM25 until such a signal has a defined source.
func memoryRank(bm25 float64, _ asymptoteobserve.LearningMemoryV1) float64 {
	return bm25
}

func (s *Store) searchMemoriesFTS(query Query, where string, args []interface{}) ([]asymptoteobserve.LearningMemoryV1, error) {
	out := []asymptoteobserve.LearningMemoryV1{}
	db, ok, err := s.readDB()
	if err != nil || !ok {
		return out, err
	}
	defer db.Close()
	ftsReady, err := hasMemoryFTS(db)
	if err != nil {
		return nil, err
	}
	// Reads of a store without the complete FTS marker must stay read-only. Preserve its current
	// all-word substring behavior until the next write performs the migration and backfill.
	if !ftsReady {
		return listJSON(s, query, `SELECT memory_json FROM memories`+where, args, func(m asymptoteobserve.LearningMemoryV1) []string {
			return searchText(m.ID, m.Title, m.Body, m.Kind, m.Applicability, m.Tags)
		}, func(m asymptoteobserve.LearningMemoryV1) []string { return m.Tags })
	}
	expression := ftsAnyExpression(query.Q)
	if expression == "" {
		return listJSON(s, query, `SELECT memory_json FROM memories`+where, args, func(m asymptoteobserve.LearningMemoryV1) []string {
			return searchText(m.ID, m.Title, m.Body, m.Kind, m.Applicability, m.Tags)
		}, func(m asymptoteobserve.LearningMemoryV1) []string { return m.Tags })
	}
	ftsWhere := " WHERE memory_fts MATCH ?"
	ftsArgs := []interface{}{expression}
	if where != "" {
		ftsWhere += " AND " + strings.TrimPrefix(where, " WHERE ")
		ftsArgs = append(ftsArgs, args...)
	}
	rows, err := db.Query(`SELECT memories.memory_json,
		bm25(memory_fts, 0.0, 0.0, 10.0, 5.0, 3.0, 1.0, 1.0), memories.updated_at
		FROM memory_fts JOIN memories ON memories.rowid = memory_fts.rowid`+ftsWhere, ftsArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	wantTags := normalizeTags(query.Tags)
	var ranked []rankedMemory
	seen := make(map[string]int)
	for rows.Next() {
		var raw string
		var item rankedMemory
		if err := rows.Scan(&raw, &item.bm25, &item.updatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &item.memory); err != nil {
			return nil, err
		}
		if !hasAllTags(item.memory.Tags, wantTags) {
			continue
		}
		ranked = append(ranked, item)
		seen[item.memory.ID] = len(ranked) - 1
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// unicode61 keeps an unbroken run of CJK (and similar scripts) as one token. Supplement FTS
	// with substring matches only for those query terms, preserving BM25 ranking for ordinary text
	// while retaining the legacy ability to find an inner word such as 数据库 in 修复数据库迁移失败.
	if terms := scriptSubstringTerms(query.Q); len(terms) > 0 {
		fallbackRows, err := db.Query(`SELECT memories.memory_json, memories.updated_at FROM memories`+where, args...)
		if err != nil {
			return nil, err
		}
		for fallbackRows.Next() {
			var raw string
			var item rankedMemory
			if err := fallbackRows.Scan(&raw, &item.updatedAt); err != nil {
				fallbackRows.Close()
				return nil, err
			}
			if err := json.Unmarshal([]byte(raw), &item.memory); err != nil {
				fallbackRows.Close()
				return nil, err
			}
			if _, ok := seen[item.memory.ID]; ok || !hasAllTags(item.memory.Tags, wantTags) ||
				!matchesAnySubstring(terms, searchText(item.memory.ID, item.memory.Title, item.memory.Body,
					item.memory.Kind, item.memory.Applicability, item.memory.Tags)...) {
				continue
			}
			ranked = append(ranked, item)
			seen[item.memory.ID] = len(ranked) - 1
		}
		if err := fallbackRows.Err(); err != nil {
			fallbackRows.Close()
			return nil, err
		}
		if err := fallbackRows.Close(); err != nil {
			return nil, err
		}
	}
	// The legacy search included IDs. Keep whole-query ID equality/prefix matching alongside FTS;
	// it also preserves IDs containing punctuation that the tokenizer splits or discards.
	idSQL := `SELECT memories.memory_json, memories.updated_at FROM memories` + where
	if where == "" {
		idSQL += ` WHERE `
	} else {
		idSQL += ` AND `
	}
	idSQL += `substr(lower(memories.id), 1, length(?)) = lower(?)`
	idArgs := append(append([]interface{}{}, args...), strings.TrimSpace(query.Q), strings.TrimSpace(query.Q))
	idRows, err := db.Query(idSQL, idArgs...)
	if err != nil {
		return nil, err
	}
	trimmedQuery := strings.TrimSpace(query.Q)
	lowerQuery := strings.ToLower(trimmedQuery)
	for idRows.Next() {
		var raw string
		var item rankedMemory
		if err := idRows.Scan(&raw, &item.updatedAt); err != nil {
			idRows.Close()
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &item.memory); err != nil {
			idRows.Close()
			return nil, err
		}
		if !hasAllTags(item.memory.Tags, wantTags) {
			continue
		}
		// FTS5 scores better matches with smaller values. Exact IDs and plausible generated-ID
		// prefixes are deliberately strongest. A query that only prefixes the generic "memory_"
		// prefix must neither boost nor surface an unseen ID-only match.
		boost := strings.EqualFold(item.memory.ID, trimmedQuery) || looksLikeMemoryIDPrefix(query.Q)
		if index, ok := seen[item.memory.ID]; ok {
			if boost {
				ranked[index].bm25 = -1e9
			}
		} else {
			if !boost && strings.HasPrefix("memory_", lowerQuery) {
				continue
			}
			if boost {
				item.bm25 = -1e9
			}
			ranked = append(ranked, item)
		}
	}
	if err := idRows.Close(); err != nil {
		return nil, err
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		ri, rj := memoryRank(ranked[i].bm25, ranked[i].memory), memoryRank(ranked[j].bm25, ranked[j].memory)
		if ri != rj {
			return ri < rj
		}
		if ranked[i].updatedAt != ranked[j].updatedAt {
			return ranked[i].updatedAt > ranked[j].updatedAt
		}
		return ranked[i].memory.ID < ranked[j].memory.ID
	})
	start := offset(query)
	if start >= len(ranked) {
		return out, nil
	}
	end := min(start+normalizeLimit(query.Limit), len(ranked))
	for _, item := range ranked[start:end] {
		out = append(out, item.memory)
	}
	return out, nil
}

func scriptSubstringTerms(q string) []string {
	terms := strings.FieldsFunc(strings.ToLower(q), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r)
	})
	out := terms[:0]
	for _, term := range terms {
		for _, r := range term {
			if unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul, unicode.Thai) {
				out = append(out, term)
				break
			}
		}
	}
	return out
}

func matchesAnySubstring(terms []string, values ...string) bool {
	haystack := strings.ToLower(strings.Join(values, "\n"))
	for _, term := range terms {
		if strings.Contains(haystack, term) {
			return true
		}
	}
	return false
}

func looksLikeMemoryIDPrefix(q string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	const prefix = "memory_"
	if !strings.HasPrefix(q, prefix) || len(q) < len(prefix)+3 {
		return false
	}
	for _, r := range q[len(prefix):] {
		if !('0' <= r && r <= '9') && !('a' <= r && r <= 'f') {
			return false
		}
	}
	return true
}

// ftsAnyExpression extracts the same letter-and-number tokens FTS indexes, then turns them into
// quoted terms joined only by an operator Beacon adds. Terms of at least three runes are prefix
// queries; shorter terms stay exact tokens so searches such as "a" and "go" do not match nearly
// every indexed word. Punctuation and user-typed FTS operators can therefore never become MATCH
// syntax. Deduplication and caps keep hostile or accidentally huge tasks within FTS5's expression
// limits without cutting a UTF-8 sequence.
func ftsAnyExpression(q string) string {
	terms := strings.FieldsFunc(q, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r)
	})
	quoted := make([]string, 0, min(len(terms), 64))
	seen := make(map[string]bool)
	for _, term := range terms {
		key := strings.ToLower(term)
		if seen[key] {
			continue
		}
		seen[key] = true
		runes := []rune(term)
		if len(runes) > 256 {
			term = string(runes[:256])
		}
		quotedTerm := `"` + term + `"`
		if len(runes) >= 3 {
			quotedTerm += "*"
		}
		quoted = append(quoted, quotedTerm)
		if len(quoted) == 64 {
			break
		}
	}
	return strings.Join(quoted, " OR ")
}

// listJSON runs selectSQL, a SELECT of one JSON column, newest first, and returns the requested
// page of decoded records. A text query is matched against text(record), and query.Tags against
// tags(record), after decoding, so the page counts matching records: paging in SQL would count rows
// the filter then drops, returning empty or shifted pages whenever newer non-matching records fill
// the SQL page. A nil tags func means the records carry no tags, and query.Tags is ignored.
func listJSON[T any](s *Store, query Query, selectSQL string, args []interface{}, text, tags func(T) []string) ([]T, error) {
	// Callers encode the result as JSON, so an empty result is always a non-nil slice: a store
	// that does not exist yet and a query that matches nothing both print [], never null.
	out := []T{}
	db, ok, err := s.readDB()
	if err != nil {
		return nil, err
	}
	if !ok {
		return out, nil
	}
	defer db.Close()
	limit, skip := normalizeLimit(query.Limit), offset(query)
	wantTags := normalizeTags(query.Tags)
	if tags == nil {
		wantTags = nil
	}
	filter := strings.TrimSpace(query.Q) != "" || len(wantTags) > 0
	selectSQL += ` ORDER BY updated_at DESC, id ASC`
	if !filter {
		selectSQL += ` LIMIT ? OFFSET ?`
		args = append(args, limit, skip)
	}
	rows, err := db.Query(selectSQL, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	matched := 0
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var value T
		if err := json.Unmarshal([]byte(raw), &value); err != nil {
			return nil, err
		}
		if filter {
			if !matchesText(query.Q, text(value)...) {
				continue
			}
			if len(wantTags) > 0 && !hasAllTags(tags(value), wantTags) {
				continue
			}
			if matched++; matched <= skip {
				continue
			}
		}
		out = append(out, value)
		if filter && len(out) >= limit {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) GetMemory(id string) (asymptoteobserve.LearningMemoryV1, bool, error) {
	db, ok, err := s.readDB()
	if err != nil || !ok {
		return asymptoteobserve.LearningMemoryV1{}, false, err
	}
	defer db.Close()
	return getMemory(db, id)
}

func getMemory(db recordDB, id string) (asymptoteobserve.LearningMemoryV1, bool, error) {
	var raw string
	ok, err := getJSON(db, `SELECT memory_json FROM memories WHERE id = ?`, id, &raw)
	if err != nil || !ok {
		return asymptoteobserve.LearningMemoryV1{}, ok, err
	}
	var value asymptoteobserve.LearningMemoryV1
	return value, true, json.Unmarshal([]byte(raw), &value)
}

// MemoryHistory returns every version of the memory id belongs to, oldest first. id may name
// any version. found is false when no memory has that ID.
func (s *Store) MemoryHistory(id string) (versions []asymptoteobserve.LearningMemoryV1, found bool, err error) {
	db, ok, err := s.readDB()
	if err != nil || !ok {
		return nil, false, err
	}
	defer db.Close()
	memory, ok, err := getMemory(db, id)
	if err != nil || !ok {
		return nil, ok, err
	}
	// Readers never migrate the store: one an older beacon last wrote may lack the version
	// columns, and then holds no edits, so the memory is its own history.
	if versioned, err := hasColumn(db, "memories", "lineage_id"); err != nil || !versioned {
		return []asymptoteobserve.LearningMemoryV1{memory}, true, err
	}
	lineageID, _ := asymptoteobserve.LearningMemoryLineage(memory)
	// Version 1 of a lineage is named by the lineage's ID; an older beacon writing after the
	// migration may have left its lineage_id empty until the next write backfills it.
	rows, err := db.Query(`SELECT memory_json FROM memories WHERE lineage_id = ? OR id = ? ORDER BY version ASC, created_at ASC, id ASC`, lineageID, lineageID)
	if err != nil {
		return nil, true, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, true, err
		}
		var value asymptoteobserve.LearningMemoryV1
		if err := json.Unmarshal([]byte(raw), &value); err != nil {
			return nil, true, err
		}
		versions = append(versions, value)
	}
	if err := rows.Err(); err != nil {
		return nil, true, err
	}
	if len(versions) == 0 {
		versions = []asymptoteobserve.LearningMemoryV1{memory}
	}
	return versions, true, nil
}

// MemoryVersionID names version n of a lineage. Version 1 keeps the ID approval gave it.
func MemoryVersionID(lineageID string, version int) string {
	return idFor("memory", lineageID, "version", strconv.Itoa(version))
}

func (s *Store) getJSON(query, id string, dest *string) (bool, error) {
	db, ok, err := s.readDB()
	if err != nil || !ok {
		return false, err
	}
	defer db.Close()
	return getJSON(db, query, id, dest)
}

func getJSON(db recordDB, query, id string, dest *string) (bool, error) {
	err := db.QueryRow(query, id).Scan(dest)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

func EvaluationID(e asymptoteobserve.LearningEvaluationV1) string {
	return idFor("eval", e.Project.ID, e.Trace.ID, e.RubricHash)
}

func CandidateID(c asymptoteobserve.LearningCandidateV1) string {
	var evidence []string
	for _, item := range c.Evidence {
		evidence = append(evidence, item.TraceID, strings.Join(item.EventIDs, ","))
	}
	return idFor("candidate", c.Project.ID, c.Kind, c.Title, c.Body, strings.Join(evidence, "|"))
}

func MemoryID(m asymptoteobserve.LearningMemoryV1) string {
	return idFor("memory", m.Project.ID, m.CandidateID, m.Kind, m.Title)
}

func idFor(prefix string, values ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(values, "\x00")))
	return prefix + "_" + hex.EncodeToString(sum[:16])
}

func queryWhere(query Query, projectColumn, stateColumn, kindColumn string) (string, []interface{}) {
	var clauses []string
	var args []interface{}
	projectID := strings.TrimSpace(query.ProjectID)
	if projectID != "" && projectColumn != "" {
		clauses = append(clauses, projectColumn+" = ?")
		args = append(args, projectID)
	}
	if query.State != "" && stateColumn != "" {
		clauses = append(clauses, stateColumn+" = ?")
		args = append(args, query.State)
	}
	if query.Kind != "" && kindColumn != "" {
		clauses = append(clauses, kindColumn+" = ?")
		args = append(args, query.Kind)
	}
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func normalizeLimit(limit int) int {
	if limit <= 0 {
		return 50
	}
	if limit > 500 {
		return 500
	}
	return limit
}

func offset(query Query) int {
	page := query.Page
	if page <= 1 {
		return 0
	}
	limit := normalizeLimit(query.Limit)
	// A very large page overflows (page-1)*limit and wraps to a negative offset, which
	// slices out of range in a search and reads as the first page in SQLite. Such a page
	// is past every row, so return an offset no list can reach.
	if page-1 > math.MaxInt/limit {
		return math.MaxInt
	}
	return (page - 1) * limit
}

func matchesText(q string, values ...string) bool {
	terms := strings.Fields(strings.ToLower(q))
	if len(terms) == 0 {
		return true
	}
	haystack := strings.ToLower(strings.Join(values, "\n"))
	for _, term := range terms {
		if !strings.Contains(haystack, term) {
			return false
		}
	}
	return true
}

// searchText is the free text a memory or candidate is found by. It leaves out what Beacon puts on
// nearly every record, which would let common words match everything: the default applicability
// sentences, the beacon tag, and a tag repeating the kind, which is searched as the kind. Every
// other tag is searched, whoever chose it, including the harness tag a record gets by default.
func searchText(id, title, body, kind, applicability string, tags []string) []string {
	values := append(make([]string, 0, 5+len(tags)), id, title, body, kind)
	if applicability != defaultTaskApplicability && applicability != defaultWorkflowApplicability {
		values = append(values, applicability)
	}
	for _, tag := range tags {
		if tag != beaconTag && tag != kind {
			values = append(values, tag)
		}
	}
	return values
}

// normalizeTags trims and lowercases tags, dropping empty and repeated ones.
func normalizeTags(tags []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, tag := range tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		out = append(out, tag)
	}
	return out
}

// hasAllTags reports whether have carries every tag in want. want must already be normalized.
func hasAllTags(have, want []string) bool {
	set := map[string]bool{}
	for _, tag := range have {
		set[strings.ToLower(strings.TrimSpace(tag))] = true
	}
	for _, tag := range want {
		if !set[tag] {
			return false
		}
	}
	return true
}

func fileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

func nowString() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}
