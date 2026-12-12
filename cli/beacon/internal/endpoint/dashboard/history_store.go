package dashboard

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sqliteuri"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/filelock"
)

// The local history store backs `beacon endpoint traces` once the user opts in to it.
//
// It replaces traces.db, which was a cache: dropped and rebuilt from whatever JSONL was on disk
// whenever the log changed, so it never held more than the rotation window, about a day or two on
// an active machine. history.db is appended to as the log grows, follows the log across rotation,
// and keeps what rotation deletes, up to a retention period and a size cap.
//
// It exists only after the user opts in: `beacon endpoint traces reindex` or the first-run prompt.
// Until then every trace read scans the JSONL, as it also does whenever the store cannot answer a
// query.
//
// The store must answer the same question the JSONL scan answers. Every line the scan reads is
// stored as a report, in log order, and placed into its phase as a read of the whole log would
// place it (asymptoteobserve.PhaseProjector, whose state the store keeps between catch-ups); each
// phase is an events row, projected by the same code (asymptoteobserve.TraceEventFromEvent and
// TraceBuilder), so trace membership, event numbers, summaries and search results match the JSONL
// path for the same log. Nothing derived is ever the only copy of what was read: a rebuild places
// the stored reports again, so a store written under older rules answers as the current ones do,
// without the log.

const (
	// historySchemaVersion is the table layout. A store of an older layout is migrated when it is
	// opened; one of a newer layout is not read, and every query falls back to the JSONL scan.
	// 3: reports.counts_tokens. 4: reports.session_id and scan_cache.
	historySchemaVersion = 4
	// historyDerivationVersion covers everything computed from a stored line beyond the action
	// layer's own rules (asymptoteobserve.ActionReducerVersion, which the store records beside it):
	// trace keys, event numbers, types, summaries and search text. Bump it when that projection
	// changes; the next catch-up recomputes it from the stored reports, so history survives the
	// change. A store derived by a newer Beacon is not rebuilt down: it is not read.
	historyDerivationVersion = 27 // 27: a trace event's type tells a call's invocation from its result by the action layer's rule (a tool.invoked that carries a result is a tool_result); an event's kind and the category of a line written without one come from the one action table; a trace event names its call (call_key), its approval's outcome (approval.outcome, a policy's block included) and whether it changed a file (file.written); 26: an event's runtime is EventHarness (a Devin Cloud line an older release named `devin` is devin_cloud, not Devin CLI), so trace keys, trace summary harness, and session and summary harness counts are canonical; 25: an event's kind is its category before the blocks it carries (an approval of a command is an approval); a trace id stamped from the event's own session under an older spelling of its harness is that session's trace; 24: a failed call's error.type comes from its outcome over every report; an event is titled by its label (EventLabel) and a trace by its first prompt (FirstPrompt); traces start and end at their earliest and latest timed events; an untimed event sorts after every timed one; the summary's token total is counted from the trace's reports (TraceTokenUsage); a session's start and end are noise; 23: a trace lists each phase merged from every capture path's report of it, under the trace its merged event projects to, and free text matches any report's text too; 22: every line is a report, placed into its phase by the action layer's projector, whose state the store keeps; 21: the repeat filter compares approvals too (but a reused call id's), so another capture path's report of an approval is set aside; 20: the repeat filter compares prompts too, so another capture path's report of a prompt is set aside; 19: the repeat filter compares a call's phase reports by repeat key, not event.id, the kept lines it compares are filed by call in call_lines, and a rebuild reads the stored lines through it again; 18: trace events and summaries carry the meeting block; 17: a tool.failed without an error of its own carries error.type tool_execution_failed; 16: retained browser role/text messages are readable; 15: completed assistant responses and plans retain their answer; 14: trace labels preserve UTF-8 at byte limits; 2: trace events carry the event's policy block; 3: and its error; 4: usage carries the 1h cache-write split; 5: agent.response is an agent message; 6: the summary names its project; 7-11 were the sharing-staleness steps on a parallel branch; 12: sharing goes stale on activity after what a share covered (shared_through), ignoring a share's own events and events the share projection skips, and carries a refresh command; 13: redaction recognizes more credential shapes, so trace text and search text change

	defaultHistoryRetentionDays = 90
	// maxHistoryRetentionDays is 100 years: a retention this long or longer means nothing expires.
	maxHistoryRetentionDays = 100 * 365
	defaultHistoryMaxBytes  = int64(1) << 30

	// historyLockWait bounds how long a reader waits for another process's catch-up.
	historyLockWait = 30 * time.Second
)

var (
	errHistoryNotEnabled     = errors.New("local history is not set up")
	errTraceStoreUnsupported = errors.New("local history does not support this query")
	// errHistoryNewer is a store written by a newer Beacon: it is left as it is, and read again
	// once this Beacon is updated.
	errHistoryNewer = errors.New("local history was written by a newer Beacon version; trace commands read the runtime log until this one is updated")
)

// historyTokenReportsIndex finds the reports of a phase a token total counts without reading the
// rest: a trace's total is recounted from these alone (traceTokenReports).
const historyTokenReportsIndex = `CREATE INDEX reports_tokens_by_event ON reports (event_row) WHERE counts_tokens = 1`

// historyReportsSchema is what the store holds of each line it read, and what placing lines into
// phases remembers between catch-ups.
//
// reports is every line, in log order: the row ID rises with every line read, oldest file first.
// event_row is the events row of the line's phase -- the line's own ID when it starts the phase --
// and repeat_key, action_id, kind and call where the projector placed it. counts_tokens marks a
// line a token total counts (countsTowardTokens), so a trace's total is recounted from those lines
// alone. line_no is the line's number in its file, unknown for a line a schema-1 store set aside.
// session_id is the line's session.id (reportSession), "" for a line of no session: the history
// scan judges a session's reports apart from the rest (ScanHistory).
//
// phase_keys holds, per repeat key, the capture path that reported it first and the events row of
// the phase it started; phase_calls the call counts of each action of a runtime whose call ids
// repeat; phase_deliveries the reports seen under each event.id of reports that name no action
// (asymptoteobserve.PhaseState).
var historyReportsSchema = []string{
	`CREATE TABLE reports (
		id INTEGER PRIMARY KEY,
		source_id INTEGER NOT NULL,
		file_key TEXT NOT NULL,
		offset INTEGER NOT NULL,
		line_no INTEGER,
		event_row INTEGER NOT NULL,
		repeat_key TEXT NOT NULL,
		action_id TEXT NOT NULL,
		kind TEXT NOT NULL,
		call INTEGER NOT NULL,
		line BLOB NOT NULL,
		-- The raw-key set the stored line kept (historyRawKeysVersion); a line stored before the
		-- token aggregator's raw keys were kept is 1.
		raw_keys_version INTEGER NOT NULL DEFAULT 1,
		counts_tokens INTEGER NOT NULL DEFAULT 0,
		session_id TEXT NOT NULL DEFAULT '',
		UNIQUE (source_id, file_key, offset)
	)`,
	`CREATE INDEX reports_by_event ON reports (event_row)`,
	historyTokenReportsIndex,
	historyReportsBySession,
	`CREATE TABLE phase_keys (
		source_id INTEGER NOT NULL,
		key TEXT NOT NULL,
		method TEXT NOT NULL,
		event_row INTEGER NOT NULL,
		PRIMARY KEY (source_id, key)
	)`,
	`CREATE INDEX phase_keys_by_event ON phase_keys (event_row)`,
	`CREATE TABLE phase_calls (
		source_id INTEGER NOT NULL,
		action_id TEXT NOT NULL,
		counts TEXT NOT NULL,
		PRIMARY KEY (source_id, action_id)
	)`,
	`CREATE TABLE phase_deliveries (
		source_id INTEGER NOT NULL,
		event_key TEXT NOT NULL,
		deliveries TEXT NOT NULL,
		PRIMARY KEY (source_id, event_key)
	)`,
}

// historyReportsBySession serves the history scan: a log's sessions with their newest report and
// report count, and one session's reports in log order.
const historyReportsBySession = `CREATE INDEX reports_by_session ON reports (source_id, session_id, id)`

// historyScanSchema is what the history scan keeps of each session (ScanHistory): what the rules
// found in it (a historyScanResult's JSON, compressed as a stored line is), under the session's
// newest report and report count and the versions it was judged under. A row that differs from the
// session's reports or from the current versions in any of them is judged again.
var historyScanSchema = []string{
	`CREATE TABLE scan_cache (
		source_id INTEGER NOT NULL,
		session_id TEXT NOT NULL,
		max_report INTEGER NOT NULL,
		report_count INTEGER NOT NULL,
		rules_digest TEXT NOT NULL,
		reducer_version INTEGER NOT NULL,
		derivation_version INTEGER NOT NULL,
		result BLOB NOT NULL,
		PRIMARY KEY (source_id, session_id)
	)`,
}

// historyEventsSchema is one row per phase. Its ID is its first report's, so rows sort in log
// order, and a rebuild that keeps a phase's first report keeps its row. record_id and idless are
// that report's; the rest is derived from the phase.
var historyEventsSchema = []string{
	`CREATE TABLE events (
		id INTEGER PRIMARY KEY,
		source_id INTEGER NOT NULL,
		record_id TEXT NOT NULL,
		idless INTEGER NOT NULL,
		trace_key TEXT NOT NULL,
		seq INTEGER NOT NULL,
		event_type TEXT NOT NULL,
		event_id TEXT NOT NULL,
		ts_ns INTEGER NOT NULL,
		ord_ts INTEGER NOT NULL,
		ord_seq INTEGER NOT NULL,
		span_id TEXT NOT NULL DEFAULT '',
		parent_span_id TEXT NOT NULL DEFAULT '',
		otel_trace_id TEXT NOT NULL DEFAULT '',
		span_name TEXT NOT NULL DEFAULT '',
		hay TEXT NOT NULL
	)`,
	`CREATE INDEX events_by_trace ON events (source_id, trace_key, seq)`,
	// Events the writer left without an ID are named by their place in the log, which moves when
	// the file rotates; this finds them.
	`CREATE INDEX events_idless ON events (source_id) WHERE idless = 1`,
}

// HistoryStatus is `beacon endpoint traces status`. The first seven fields keep the names the
// traces.db status used.
type HistoryStatus struct {
	Path          string `json:"path"`
	Traces        int    `json:"traces"`
	Events        int    `json:"events"`
	IndexRows     int    `json:"index_rows"`
	SizeBytes     int64  `json:"size_bytes"`
	WALBytes      int64  `json:"wal_bytes,omitempty"`
	IndexedAt     string `json:"indexed_at,omitempty"`
	Enabled       bool   `json:"enabled"`
	Source        string `json:"source,omitempty"`
	OldestEventAt string `json:"oldest_event_at,omitempty"`
	NewestEventAt string `json:"newest_event_at,omitempty"`
	Gaps          int    `json:"gaps,omitempty"`
	GapBytes      int64  `json:"gap_bytes,omitempty"`
	RetentionDays int64  `json:"retention_days,omitempty"`
	MaxBytes      int64  `json:"max_bytes,omitempty"`
}

// HistoryOptions configures EnableHistoryStore. Zero values keep the store's current settings.
type HistoryOptions struct {
	RetentionDays int
	MaxBytes      int64
	// Rebuild recomputes every derived column from the stored lines.
	Rebuild bool
	// Progress, when set, is called while a catch-up reads the log, with bytes read and total.
	Progress func(done, total int64)
}

// TraceStorePath is where the local history lives. The log path is accepted for the callers that
// predate history.db; the history is per user, not per log.
func TraceStorePath(string) string {
	return endpointconfig.HistoryStorePath()
}

// HistoryStoreEnabled reports whether the user has opted in to the local history.
func HistoryStoreEnabled() bool {
	_, err := os.Stat(endpointconfig.HistoryStorePath())
	return err == nil
}

// TraceStoreStatus reports on the local history for one log without creating it.
func TraceStoreStatus(logPath string) (HistoryStatus, error) {
	store, err := openHistoryStore(false)
	if errors.Is(err, errHistoryNotEnabled) {
		return HistoryStatus{Path: endpointconfig.HistoryStorePath()}, nil
	}
	if err != nil {
		return HistoryStatus{}, err
	}
	defer store.close()
	sourceID, err := store.catchUp(logPath, nil, false)
	if err != nil {
		return HistoryStatus{}, err
	}
	return store.status(sourceID)
}

// EnableHistoryStore creates the local history if needed, applies opts, and catches it up with the
// log. This is the opt-in: nothing else creates the store.
func EnableHistoryStore(logPath string, opts HistoryOptions) (HistoryStatus, error) {
	store, err := openHistoryStore(true)
	if err != nil {
		return HistoryStatus{}, err
	}
	defer store.close()
	if opts.RetentionDays > 0 {
		if err := store.setMeta("retention_days", strconv.Itoa(opts.RetentionDays)); err != nil {
			return HistoryStatus{}, err
		}
	}
	if opts.MaxBytes > 0 {
		if err := store.setMeta("max_bytes", strconv.FormatInt(opts.MaxBytes, 10)); err != nil {
			return HistoryStatus{}, err
		}
	}
	if opts.Rebuild {
		if err := store.setMeta("derivation_version", "0"); err != nil {
			return HistoryStatus{}, err
		}
	}
	removeLegacyTraceStore(logPath)
	sourceID, err := store.catchUp(logPath, opts.Progress, true)
	if err != nil {
		return HistoryStatus{}, err
	}
	return store.status(sourceID)
}

// ResetHistoryStore deletes the local history. The runtime log is untouched.
func ResetHistoryStore() error {
	path := endpointconfig.HistoryStorePath()
	var problems []string
	for _, suffix := range []string{"", "-wal", "-shm", ".lock"} {
		if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("remove local history: %s", strings.Join(problems, "; "))
	}
	return nil
}

// removeLegacyTraceStore deletes the traces.db cache history.db replaces. It sat beside the log
// directory; a system log's copy is root's and stays until the system install removes it.
func removeLegacyTraceStore(logPath string) {
	if strings.TrimSpace(logPath) == "" {
		return
	}
	dir := filepath.Dir(logPath)
	legacy := filepath.Join(dir, "traces.db")
	if filepath.Base(dir) == "logs" {
		legacy = filepath.Join(filepath.Dir(dir), "traces.db")
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		_ = os.Remove(legacy + suffix)
	}
}

type historyStore struct {
	path string
	db   *sql.DB
}

func openHistoryStore(create bool) (*historyStore, error) {
	path := endpointconfig.HistoryStorePath()
	if _, err := os.Stat(path); err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		if !create {
			return nil, errHistoryNotEnabled
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		// Created here rather than by SQLite so the mode is 0600 from the first byte: the store
		// holds the same prompts and command output the log does. SQLite gives the -wal and -shm
		// files the database file's mode.
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil && !os.IsExist(err) {
			return nil, err
		}
		if f != nil {
			_ = f.Close()
		}
	}
	db, err := sql.Open("sqlite", sqliteuri.File(path, url.Values{"_pragma": {"busy_timeout(10000)", "journal_mode(WAL)", "synchronous(NORMAL)"}}))
	if err != nil {
		return nil, err
	}
	store := &historyStore{path: path, db: db}
	if err := store.ensureSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func (s *historyStore) close() {
	_ = s.db.Close()
}

// ensureSchema creates the store's tables, migrates a store of an older layout, and refuses one of
// a newer layout (errHistoryNewer).
func (s *historyStore) ensureSchema() error {
	var tables int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'meta'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		return s.createSchema()
	}
	version, err := s.meta("schema_version")
	if err != nil {
		return err
	}
	if codec, err := s.meta("line_codec"); err != nil {
		return err
	} else if codec != historyLineCodec {
		return fmt.Errorf("local history line encoding %q is not supported by this Beacon version; run `beacon endpoint traces reset` to start over", codec)
	}
	switch number, _ := strconv.Atoi(version); {
	case number == historySchemaVersion:
		return nil
	case number == 1:
		return s.migrateSchema1()
	case number == 2:
		return s.migrateSchema2()
	case number == 3:
		return s.migrateSchema3()
	case number > historySchemaVersion:
		return errHistoryNewer
	}
	return fmt.Errorf("local history schema %q is not supported by this Beacon version; run `beacon endpoint traces reset` to start over", version)
}

// createSchema lays out an empty store. The tables and their settings are created in one
// transaction, so a store is either laid out whole or empty and laid out at its next open.
func (s *historyStore) createSchema() error {
	// auto_vacuum only takes effect before the first table exists. Incremental mode lets pruning
	// hand pages back to the file system, so the size cap is a real bound on disk use. The WAL
	// switch in the connection string has already written the database header, which fixes
	// auto_vacuum at none until a VACUUM rewrites the file; the store is empty, so that costs
	// nothing. One connection for both: auto_vacuum is a pending setting of the connection that
	// runs it.
	conn, err := s.db.Conn(context.Background())
	if err != nil {
		return err
	}
	defer conn.Close()
	for _, stmt := range []string{`PRAGMA auto_vacuum = INCREMENTAL`, `VACUUM`} {
		if _, err := conn.ExecContext(context.Background(), stmt); err != nil {
			return err
		}
	}
	tx, err := conn.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmts := []string{
		`CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		// A source is one runtime log path. Every query is scoped to the log it was asked about,
		// so `--log-path` and a user-mode/system-mode switch never mix two logs' traces.
		// gaps counts the times the log rotated past the store before it was read: a file that
		// was the live log at one catch-up and gone by the next took the lines written to it in
		// between. gap_bytes is what is known to be lost, a lower bound.
		`CREATE TABLE sources (
			id INTEGER PRIMARY KEY,
			path TEXT NOT NULL UNIQUE,
			gaps INTEGER NOT NULL DEFAULT 0,
			gap_bytes INTEGER NOT NULL DEFAULT 0
		)`,
		// files is the tail position in every log file seen: identity is the device, inode and
		// first line, so a rotated file is recognized under its new name and a new file that
		// reuses an inode is not mistaken for the old one.
		`CREATE TABLE files (
			source_id INTEGER NOT NULL,
			dev INTEGER NOT NULL,
			ino INTEGER NOT NULL,
			head TEXT NOT NULL,
			offset INTEGER NOT NULL,
			lines INTEGER NOT NULL,
			size INTEGER NOT NULL,
			archive INTEGER NOT NULL,
			PRIMARY KEY (source_id, dev, ino, head)
		)`,
		// traces keeps each trace's running aggregate, so a catch-up updates a summary with the new
		// events alone instead of rereading the trace.
		`CREATE TABLE traces (
			id INTEGER PRIMARY KEY,
			source_id INTEGER NOT NULL,
			trace_key TEXT NOT NULL,
			started_ns INTEGER NOT NULL,
			updated_ns INTEGER NOT NULL,
			retain_ns INTEGER NOT NULL,
			state TEXT NOT NULL,
			visibility TEXT NOT NULL,
			event_count INTEGER NOT NULL,
			aggregate TEXT NOT NULL,
			hay TEXT NOT NULL,
			UNIQUE (source_id, trace_key)
		)`,
		`CREATE INDEX traces_by_updated ON traces (source_id, updated_ns DESC, trace_key)`,
		// A trace's running aggregate every historyCheckpointEvery events, so a late event refolds
		// the summary from near where it lands.
		`CREATE TABLE trace_checkpoints (
			source_id INTEGER NOT NULL,
			trace_key TEXT NOT NULL,
			seq INTEGER NOT NULL,
			state TEXT NOT NULL,
			PRIMARY KEY (source_id, trace_key, seq)
		)`,
		`CREATE INDEX traces_by_retention ON traces (retain_ns)`,
		// Search runs over the same lowercased haystacks the JSONL path matches. The trigram
		// tokenizer makes a quoted term match exactly the rows containing it as a substring, so a
		// term of three or more characters needs no second check. case_sensitive 1 because the
		// text is lowercased before it is indexed, by the same strings.ToLower the JSONL matcher
		// uses, rather than by SQLite's own folding.
		`CREATE VIRTUAL TABLE event_fts USING fts5(hay, content='events', content_rowid='id', tokenize='trigram case_sensitive 1')`,
		`CREATE VIRTUAL TABLE trace_fts USING fts5(hay, content='traces', content_rowid='id', tokenize='trigram case_sensitive 1')`,
	}
	stmts = append(append(append(stmts, historyEventsSchema...), historyReportsSchema...), historyScanSchema...)
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	meta := map[string]string{
		"schema_version": strconv.Itoa(historySchemaVersion),
		"retention_days": strconv.Itoa(defaultHistoryRetentionDays),
		"max_bytes":      strconv.FormatInt(defaultHistoryMaxBytes, 10),
		"line_codec":     historyLineCodec,
		"created_at":     now,
	}
	for key, version := range historyDerivationVersions {
		meta[key] = strconv.FormatInt(version, 10)
	}
	for key, value := range meta {
		if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES (?, ?)`, key, value); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ensureSchema1RawKeysVersion adds raw_keys_version to a schema-1 store's events written before it,
// each row at 1: its line was stored before the token aggregator's raw keys were kept.
func (s *historyStore) ensureSchema1RawKeysVersion() error {
	rows, err := s.db.Query(`PRAGMA table_info(events)`)
	if err != nil {
		return err
	}
	hasColumn := false
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dfltValue sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		if name == "raw_keys_version" {
			hasColumn = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	if hasColumn {
		return nil
	}
	if _, err := s.db.Exec(`ALTER TABLE events ADD COLUMN raw_keys_version INTEGER NOT NULL DEFAULT 1`); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
		return err
	}
	return nil
}

func (s *historyStore) meta(key string) (string, error) {
	var value string
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return value, err
}

func (s *historyStore) setMeta(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *historyStore) metaInt(key string, fallback int64) int64 {
	value, err := s.meta(key)
	if err != nil {
		return fallback
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

// historyDerivationVersions are the versions of the rules a store's derived data is computed
// under, by meta key: the store's own projection (historyDerivationVersion) and the action layer's
// (asymptoteobserve.ActionReducerVersion), which places reports into phases and merges them.
var historyDerivationVersions = map[string]int64{
	"derivation_version":     historyDerivationVersion,
	"action_reducer_version": asymptoteobserve.ActionReducerVersion,
}

// derivationCurrent reports whether the store's derived data was computed under every one of this
// Beacon's rules (historyDerivationVersions), and refuses a store a newer Beacon derived
// (errHistoryNewer): it is not rebuilt down.
func (s *historyStore) derivationCurrent() (bool, error) {
	current := true
	for key, version := range historyDerivationVersions {
		stored := s.metaInt(key, 0)
		if stored > version {
			return false, errHistoryNewer
		}
		current = current && stored == version
	}
	return current, nil
}

// sourceID returns the source row for a log path, creating it when asked.
func (s *historyStore) sourceID(q queryer, logPath string, create bool) (int64, error) {
	key := traceSourceKey(logPath)
	var id int64
	err := q.QueryRow(`SELECT id FROM sources WHERE path = ?`, key).Scan(&id)
	if err == nil || err != sql.ErrNoRows || !create {
		return id, err
	}
	result, err := q.Exec(`INSERT INTO sources (path) VALUES (?)`, key)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

// traceSourceKey normalizes a log path so the same log reached by a relative and an absolute path
// is one source rather than two.
func traceSourceKey(logPath string) string {
	abs, err := filepath.Abs(logPath)
	if err != nil {
		return logPath
	}
	return filepath.Clean(abs)
}

type queryer interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
	Exec(query string, args ...any) (sql.Result, error)
}

func (s *historyStore) status(sourceID int64) (HistoryStatus, error) {
	status := HistoryStatus{
		Path:          s.path,
		Enabled:       true,
		SizeBytes:     fileSize(s.path),
		WALBytes:      fileSize(s.path + "-wal"),
		RetentionDays: s.metaInt("retention_days", defaultHistoryRetentionDays),
		MaxBytes:      s.metaInt("max_bytes", defaultHistoryMaxBytes),
	}
	var oldest, newest sql.NullInt64
	if err := s.db.QueryRow(`SELECT path, gaps, gap_bytes FROM sources WHERE id = ?`, sourceID).Scan(&status.Source, &status.Gaps, &status.GapBytes); err != nil {
		return HistoryStatus{}, err
	}
	// From the traces table alone: counting the events table would read every stored event.
	if err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(event_count), 0), MIN(NULLIF(started_ns, ?)), MAX(NULLIF(updated_ns, ?))
		FROM traces WHERE source_id = ?`, int64(math.MinInt64), int64(math.MinInt64), sourceID).Scan(&status.Traces, &status.Events, &oldest, &newest); err != nil {
		return HistoryStatus{}, err
	}
	// Rows searchable, counted the way traces.db counted them: one per trace and one per event.
	status.IndexRows = status.Traces + status.Events
	if oldest.Valid {
		status.OldestEventAt = time.Unix(0, oldest.Int64).UTC().Format(time.RFC3339Nano)
	}
	if newest.Valid {
		status.NewestEventAt = time.Unix(0, newest.Int64).UTC().Format(time.RFC3339Nano)
	}
	indexedAt, err := s.meta("indexed_at")
	if err != nil {
		return HistoryStatus{}, err
	}
	status.IndexedAt = indexedAt
	return status, nil
}

// lockExclusive serializes catch-ups across processes: the CLI, the dashboard and the MCP server can
// all hold the store open at once, and only one may append at a time. Readers never take it.
func (s *historyStore) lockExclusive() (func(), error) {
	f, err := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(historyLockWait)
	for {
		held, err := filelock.TryExclusive(f)
		if err == nil {
			return func() {
				_ = held.Release()
				_ = f.Close()
			}, nil
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("local history is busy: another Beacon process has been updating it for %s", historyLockWait)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func fileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

// timeKey turns a trace or event timestamp into an integer that sorts the way
// sortTraceSummaries orders the parsed times: later first, and an unparseable time after every
// valid one. A valid time is its asymptoteobserve.OrderTime.
func timeKey(value string) int64 {
	parsed, err := schema.ParseTimestamp(value)
	if err != nil || parsed.IsZero() {
		return math.MinInt64
	}
	return asymptoteobserve.OrderTime(parsed)
}
