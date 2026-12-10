package antigravitysession

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const maxLineBytes = 16*1024*1024 - 1

const (
	fullTranscriptName = "transcript_full.jsonl"
	transcriptName     = "transcript.jsonl"
	summariesDBName    = "conversation_summaries.db"
	summariesTable     = "conversation_summaries"
)

// Store reads Antigravity CLI conversations from a brain directory.
type Store struct {
	// BrainDir holds one directory per conversation, named by its conversationId.
	BrainDir string
	// DBPath is conversation_summaries.db, which sits beside the brain directory.
	DBPath string
}

// DefaultBrainDir is the first of Antigravity's default brain directories. NewStores reads
// ~/.gemini/antigravity-cli/brain, ~/.gemini/antigravity/brain and Orca's agy slots by default.
func DefaultBrainDir() string {
	return DefaultBrainDirs()[0]
}

// DefaultBrainDirs are the brain directories used by Antigravity CLI installations, followed by
// those of the agy conversations Orca's native chat runs (orcaBrainDirs).
func DefaultBrainDirs() []string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		home = "."
	}
	return append([]string{
		filepath.Join(home, ".gemini", "antigravity-cli", "brain"),
		filepath.Join(home, ".gemini", "antigravity", "brain"),
	}, orcaBrainDirs(home)...)
}

// orcaBrainDirs are the brain directories of the agy conversations Orca's native chat runs. Orca
// starts each chat's `agy acp` with an --app-data-dir slot of its own, <userData>/agy-sessions/<slot>
// (or <gemini dir>/sessions/<slot> on Windows when userData is on another drive), which holds the
// slot's brain directory and conversation_summaries.db. Only slots with a brain directory are
// listed, in slot-name order, so a conversation in two slots is read from the same one every sweep.
func orcaBrainDirs(home string) []string {
	var dirs []string
	for _, root := range []string{
		filepath.Join(orcaUserDataDir(home), "agy-sessions"),
		filepath.Join(home, ".gemini", "sessions"),
	} {
		entries, _ := sessionfs.ReadDir(root)
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			brain := filepath.Join(root, entry.Name(), "brain")
			if info, err := sessionfs.Stat(brain); err == nil && info.IsDir() {
				dirs = append(dirs, brain)
			}
		}
	}
	return dirs
}

// orcaUserDataDir is Orca's Electron userData directory, named after its app name, orca.
func orcaUserDataDir(home string) string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "orca")
	case "windows":
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			return filepath.Join(appData, "orca")
		}
		return filepath.Join(home, "AppData", "Roaming", "orca")
	default:
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
			return filepath.Join(xdg, "orca")
		}
		return filepath.Join(home, ".config", "orca")
	}
}

// NewStore reads dir as the brain directory, or DefaultBrainDir when dir is empty. The summaries
// database is looked for beside it, which is where Antigravity keeps it.
func NewStore(dir string) *Store {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultBrainDir()
	}
	return &Store{BrainDir: dir, DBPath: filepath.Join(filepath.Dir(dir), summariesDBName)}
}

// Stores reads conversations from every brain directory Antigravity may use.
type Stores []*Store

// NewStores reads an explicit brain directory, or every default brain directory when dir is empty.
func NewStores(dir string) Stores {
	if strings.TrimSpace(dir) != "" {
		return Stores{NewStore(dir)}
	}
	dirs := DefaultBrainDirs()
	stores := make(Stores, 0, len(dirs))
	for _, dir := range dirs {
		stores = append(stores, NewStore(dir))
	}
	return stores
}

// Dirs returns the brain directories these stores read, in search order.
func (s Stores) Dirs() []string {
	dirs := make([]string, 0, len(s))
	for _, store := range s {
		dirs = append(dirs, store.BrainDir)
	}
	return dirs
}

// List returns every conversation across the stores, oldest first. A conversation found in more
// than one brain directory is read from the first directory that has it, in search order, and only
// takes the summary or the conversation database of a later one when its own directory has none. The choice is fixed rather than
// by modification time because the collector's cursor is keyed by conversation id: a copy that
// changed from sweep to sweep would apply one file's line position to the other's lines.
func (s Stores) List() ([]SessionRef, error) {
	byID := map[string]SessionRef{}
	var errs []error
	for _, store := range s {
		refs, err := store.List()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", store.BrainDir, err))
		}
		for _, ref := range refs {
			first, ok := byID[ref.ID]
			if !ok {
				byID[ref.ID] = ref
				continue
			}
			if first.Summary == nil && ref.Summary != nil {
				first.Summary = ref.Summary
			}
			// The conversation database names the model whichever root keeps it.
			if first.GenerationsPath == "" && ref.GenerationsPath != "" {
				first.GenerationsPath = ref.GenerationsPath
			}
			byID[ref.ID] = first
		}
	}
	refs := make([]SessionRef, 0, len(byID))
	for _, ref := range byID {
		refs = append(refs, ref)
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].ModTimeUnixMS == refs[j].ModTimeUnixMS {
			return refs[i].ID < refs[j].ID
		}
		return refs[i].ModTimeUnixMS < refs[j].ModTimeUnixMS
	})
	return refs, errors.Join(errs...)
}

func (s *Store) Exists() bool {
	info, err := sessionfs.Stat(s.BrainDir)
	return err == nil && info.IsDir()
}

// List returns every conversation with a transcript, oldest first.
//
// A conversation without a summaries row, or a machine without the database, is listed with no
// Summary: the row only adds the working directory and title, and the transcript is collectable
// without them. A database that exists but cannot be read is the same, except that the error is
// returned alongside the conversations, as Cursor's and OpenCode's stores do with a store they
// could not read: the sweep reports it and still collects every transcript.
func (s *Store) List() ([]SessionRef, error) {
	entries, err := sessionfs.ReadDir(s.BrainDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var refs []SessionRef
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		sourcePath := filepath.Join(s.BrainDir, entry.Name())
		logs := filepath.Join(sourcePath, ".system_generated", "logs")
		ref := SessionRef{ID: entry.Name(), SourcePath: sourcePath}
		// The full transcript is preferred because its tool arguments are typed. transcript.jsonl
		// holds the same steps with every argument JSON-encoded as a string, and is read only when
		// the full one is not there.
		if info, err := sessionfs.Stat(filepath.Join(logs, fullTranscriptName)); err == nil && !info.IsDir() {
			ref.TranscriptPath, ref.Full, ref.ModTimeUnixMS = filepath.Join(logs, fullTranscriptName), true, info.ModTime().UnixMilli()
		} else if info, err := sessionfs.Stat(filepath.Join(logs, transcriptName)); err == nil && !info.IsDir() {
			ref.TranscriptPath, ref.ModTimeUnixMS = filepath.Join(logs, transcriptName), info.ModTime().UnixMilli()
		} else {
			continue
		}
		ref.GenerationsPath = generationsPath(s.BrainDir, ref.ID)
		refs = append(refs, ref)
	}
	if len(refs) == 0 {
		return nil, nil
	}
	summaries, summariesErr := s.readSummaries()
	for i := range refs {
		if summary, ok := summaries[refs[i].ID]; ok {
			summary := summary
			refs[i].Summary = &summary
		}
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].ModTimeUnixMS == refs[j].ModTimeUnixMS {
			return refs[i].ID < refs[j].ID
		}
		return refs[i].ModTimeUnixMS < refs[j].ModTimeUnixMS
	})
	return refs, summariesErr
}

// readSummaries reads the conversation_summaries rows, by conversation id.
//
// A missing database or table is not an error: it means no working directory or title, not a
// conversation that cannot be collected. The columns are looked up rather than assumed, so a
// column Antigravity drops reads as empty instead of failing every sweep; only conversation_id
// is required.
func (s *Store) readSummaries() (map[string]Summary, error) {
	if info, err := sessionfs.Stat(s.DBPath); err != nil || info.IsDir() {
		return nil, nil
	}
	db, err := sessionsync.OpenSQLite(s.DBPath, "busy_timeout(1000)")
	if err != nil {
		return nil, fmt.Errorf("open Antigravity conversation summaries: %w", err)
	}
	defer db.Close()

	columns, err := sessionsync.TableColumns(db, summariesTable)
	if err != nil {
		return nil, fmt.Errorf("read Antigravity conversation summaries: %w", err)
	}
	if !columns["conversation_id"] {
		return nil, nil
	}
	selected := []string{"conversation_id"}
	for _, column := range []string{"title", "workspace_uris", "project_id", "parent_conversation_id", "nesting_depth"} {
		if columns[column] {
			selected = append(selected, column)
		} else {
			selected = append(selected, "NULL")
		}
	}
	rows, err := db.Query("SELECT " + strings.Join(selected, ", ") + " FROM " + summariesTable)
	if err != nil {
		return nil, fmt.Errorf("read Antigravity conversation summaries: %w", err)
	}
	defer rows.Close()
	out := map[string]Summary{}
	for rows.Next() {
		var id, title, workspaces, project, parent sql.NullString
		var depth sql.NullInt64
		if err := rows.Scan(&id, &title, &workspaces, &project, &parent, &depth); err != nil {
			return nil, fmt.Errorf("read Antigravity conversation summaries: %w", err)
		}
		if strings.TrimSpace(id.String) == "" {
			continue
		}
		out[id.String] = Summary{
			Title:                strings.TrimSpace(title.String),
			WorkingDirectory:     firstWorkspacePath(workspaces.String),
			ProjectID:            strings.TrimSpace(project.String),
			ParentConversationID: strings.TrimSpace(parent.String),
			NestingDepth:         depth.Int64,
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read Antigravity conversation summaries: %w", err)
	}
	return out, nil
}

// firstWorkspacePath is the first entry of workspace_uris, a JSON array of file:// URIs, as a
// local path. The first workspace is the one Antigravity was started in.
func firstWorkspacePath(raw string) string {
	var uris []string
	if json.Unmarshal([]byte(raw), &uris) != nil || len(uris) == 0 {
		return ""
	}
	path := asymptoteobserve.FilePathFromURI(strings.TrimSpace(uris[0]))
	if path == "" {
		return ""
	}
	return filepath.FromSlash(path)
}

// Read parses the conversation's transcript.
func (s *Store) Read(ref SessionRef) (SessionData, Stats, error) {
	return readSession(ref)
}

func readSession(ref SessionRef) (SessionData, Stats, error) {
	data := SessionData{Ref: ref}
	steps, lines, malformed, err := readTranscript(ref.TranscriptPath, ref.Full)
	data.Steps, data.Lines = steps, lines
	if err == nil {
		// The model is an addition to what the transcript says, so a conversation database that
		// cannot be read leaves the events without one rather than failing the conversation, unless
		// a later sweep can expect to read it: then the conversation fails this sweep, with its
		// cursor untouched, rather than write its planner responses for good without a model.
		generations, genErr := readGenerations(ref.GenerationsPath)
		if genErr != nil && generationsRetryable(ref.GenerationsPath, genErr) {
			err = genErr
		}
		data.Generations = generations
	}
	return data, Stats{Malformed: malformed}, err
}

// readTranscript parses a transcript, returning the steps, the number of lines it scanned, how many
// did not parse, and whether the file could be read through.
//
// The line count is reported separately from len(steps) and the two are not interchangeable: the
// collector compares the count against its line cursor to notice a transcript rewritten shorter,
// and a single malformed line would otherwise read as a rewrite. A scan that stops on an error is a
// read failure rather than a short file for the same reason, so the session fails this sweep with
// its cursor untouched.
func readTranscript(path string, full bool) ([]Step, int, int, error) {
	f, err := sessionfs.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, 0, nil
		}
		return nil, 0, 0, fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()
	var out []Step
	malformed, lineNo := 0, 0
	br := bufio.NewReaderSize(f, 64*1024)
	for {
		raw, status, readErr := readLine(br, maxLineBytes)
		if status == lineEOF {
			break
		}
		if status == lineError {
			return out, lineNo, malformed, fmt.Errorf("read %s: %w", path, readErr)
		}
		// Physical line numbers, so a half-written line at the tail of a live conversation does
		// not renumber the lines after it once it lands.
		lineNo++
		if status == lineOversized {
			malformed++
			continue
		}
		line := strings.TrimSpace(string(raw))
		if line == "" {
			continue
		}
		var step Step
		if err := json.Unmarshal([]byte(line), &step); err != nil {
			malformed++
			continue
		}
		step.Line = lineNo
		for i := range step.ToolCalls {
			step.ToolCalls[i].Arguments = decodeArgs(step.ToolCalls[i].Args, !full)
		}
		out = append(out, step)
	}
	return out, lineNo, malformed, nil
}

// decodeArgs decodes a call's arguments. transcript.jsonl writes each value JSON-encoded as a
// string ("\"cat notes.txt\"", "5000"), so with encoded set each string that holds JSON is decoded
// once more; a string that does not is kept as written.
func decodeArgs(raw json.RawMessage, encoded bool) map[string]interface{} {
	if len(raw) == 0 {
		return nil
	}
	var args map[string]interface{}
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil
	}
	if !encoded {
		return args
	}
	for key, value := range args {
		text, ok := value.(string)
		if !ok {
			continue
		}
		var decoded interface{}
		if json.Unmarshal([]byte(text), &decoded) == nil {
			args[key] = decoded
		}
	}
	return args
}

type lineStatus int

const (
	lineOK        lineStatus = iota
	lineOversized            // longer than the limit, consumed and discarded
	lineEOF
	lineError
)

// readLine reads one line from br, as bufio.Scanner did, except that a line longer than limit is
// consumed without being held in memory and reported as oversized, so the lines after it are still
// read. An unterminated last line is returned like any other.
func readLine(br *bufio.Reader, limit int) ([]byte, lineStatus, error) {
	var buf []byte
	oversized := false
	for {
		chunk, err := br.ReadSlice('\n')
		if oversized || len(buf)+len(bytes.TrimSuffix(chunk, []byte("\n"))) > limit {
			oversized, buf = true, nil
		} else {
			buf = append(buf, chunk...)
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if oversized {
				return nil, lineOversized, nil
			}
			if len(buf) > 0 {
				return bytes.TrimSuffix(buf, []byte("\r")), lineOK, nil
			}
			return nil, lineEOF, nil
		case err != nil:
			return nil, lineError, err
		}
		if oversized {
			return nil, lineOversized, nil
		}
		return bytes.TrimSuffix(bytes.TrimSuffix(buf, []byte("\n")), []byte("\r")), lineOK, nil
	}
}
