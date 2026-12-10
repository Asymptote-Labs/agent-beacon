package claudesession

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/activesession"
)

const (
	MaxLineBytes = 8 * 1024 * 1024
)

type SessionRef struct {
	ID              string
	Path            string
	ProjectDir      string
	ProjectPath     string
	ModTimeUnixMS   int64
	SizeBytes       int64
	IsSidechain     bool
	ParentSessionID string
	Meta            *SubagentMeta
	Index           *IndexEntry
	// Head is the transcript head List read to find the workspace when the index did not name
	// it; nil when the index supplied the workspace and the head was not read.
	Head *Head
	// Recorded marks a transcript outside the projects directory that List found in the hooks'
	// record (Store.Record) rather than by walking the store; Read opens it only as a regular file
	// the reading account owns.
	Recorded bool
}

type Store struct {
	ProjectsDir string
	// Record is the active-session record whose transcript list names the Claude Code transcripts
	// Beacon's hooks saw outside ProjectsDir (activesession.Transcripts); empty reads none.
	// NewStore sets it for the default store, the one those hooks report on.
	Record string
}

type Stats struct {
	Lines       int
	Decoded     int
	Malformed   int
	PartialTail bool
	FirstError  error
}

// ConfigDir is Claude Code's config directory, asymptoteobserve.ClaudeConfigDir: CLAUDE_CONFIG_DIR,
// otherwise <home>/.claude, and empty when neither is known. settings.json, skills and projects
// live under it.
func ConfigDir(home string) string {
	return asymptoteobserve.ClaudeConfigDir(home)
}

// InstallConfigDir is ConfigDir for what Beacon's install writes and records. Orca, when it
// manages the Claude account, sets CLAUDE_CONFIG_DIR in every pane and chat to a profile home
// (ORCA_CLAUDE_INJECTED_CONFIG_DIR, the same value) that it rebuilds from the user's own config
// directory (ORCA_CLAUDE_USER_CONFIG_DIR, the value it replaced, empty for <home>/.claude), so
// Beacon's settings belong in that one. orca reports that Orca's value was passed over.
func InstallConfigDir(home string) (dir string, orca bool) {
	configured := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR"))
	injected := strings.TrimSpace(os.Getenv("ORCA_CLAUDE_INJECTED_CONFIG_DIR"))
	if configured == "" || injected == "" || filepath.Clean(configured) != filepath.Clean(injected) {
		return ConfigDir(home), false
	}
	if user := strings.TrimSpace(os.Getenv("ORCA_CLAUDE_USER_CONFIG_DIR")); user != "" {
		return user, true
	}
	if strings.TrimSpace(home) == "" {
		return "", true
	}
	return filepath.Join(home, ".claude"), true
}

// StateFile is Claude Code's user state file, the one `claude mcp add --scope user` writes:
// <home>/.claude.json, or .claude.json inside CLAUDE_CONFIG_DIR when that is set. Unlike the
// config directory's other files it sits beside .claude, not in it, by default. Empty under the
// same condition as ConfigDir.
func StateFile(home string) string {
	if dir := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); dir != "" {
		return filepath.Join(dir, ".claude.json")
	}
	if strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".claude.json")
}

// InstallStateFile is StateFile for what Beacon's install writes, resolved like InstallConfigDir:
// in a pane or chat on an account Orca manages it is the user's own state file, beside
// <home>/.claude by default or inside ORCA_CLAUDE_USER_CONFIG_DIR when Orca replaced that.
func InstallStateFile(home string) string {
	if _, orca := InstallConfigDir(home); !orca {
		return StateFile(home)
	}
	if user := strings.TrimSpace(os.Getenv("ORCA_CLAUDE_USER_CONFIG_DIR")); user != "" {
		return filepath.Join(user, ".claude.json")
	}
	if strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".claude.json")
}

// DefaultProjectsDir is where Claude Code keeps session transcripts: <config dir>/projects.
func DefaultProjectsDir() (string, error) {
	if strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")) != "" {
		// No home directory is needed when the config directory is named outright.
		return filepath.Join(ConfigDir(""), "projects"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	if strings.TrimSpace(home) == "" {
		return "", errors.New("home directory is empty")
	}
	return filepath.Join(ConfigDir(home), "projects"), nil
}

// NewStore is the store at dir, or with dir empty the default store: DefaultProjectsDir and the
// transcripts Beacon's hooks recorded outside it.
func NewStore(dir string) (*Store, error) {
	if strings.TrimSpace(dir) != "" {
		return &Store{ProjectsDir: dir}, nil
	}
	def, err := DefaultProjectsDir()
	if err != nil {
		return nil, err
	}
	return &Store{ProjectsDir: def, Record: activesession.DefaultPath()}, nil
}

func (s *Store) Exists() bool {
	info, err := sessionfs.Stat(s.ProjectsDir)
	return err == nil && info.IsDir()
}

// List is every transcript in the projects directory and every recorded one outside it, oldest
// first.
func (s *Store) List() ([]SessionRef, error) {
	refs, err := s.walk()
	if err != nil {
		return nil, err
	}
	refs = append(refs, s.recorded(time.Now())...)
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].ModTimeUnixMS != refs[j].ModTimeUnixMS {
			return refs[i].ModTimeUnixMS < refs[j].ModTimeUnixMS
		}
		return refs[i].Path < refs[j].Path
	})
	return refs, nil
}

// walk lists the transcripts in the projects directory.
func (s *Store) walk() ([]SessionRef, error) {
	entries, err := sessionfs.ReadDir(s.ProjectsDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read Claude projects directory: %w", err)
	}

	var refs []SessionRef
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		projectDir := filepath.Join(s.ProjectsDir, entry.Name())
		index := readIndex(projectDir)
		if err := sessionfs.WalkDir(projectDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if filepath.Ext(path) != ".jsonl" {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.IsDir() {
				return nil
			}
			refs = append(refs, newRef(sessionfs.Open, path, projectDir, projectPathFromDir(projectDir), info, index[path]))
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return refs, nil
}

// recorded lists the transcripts Beacon's hooks saw Claude Code write outside the projects
// directory. A session resumed from a transcript elsewhere (`claude --resume <file>`) keeps
// writing its own transcript beside that file, where the walk never looks, and every hook of the
// session names it. A recorded path is listed only when it is a .jsonl regular file the reading
// account owns and lies outside the projects directory, so the record can neither turn a sweep
// onto another account's file or a special file nor make it read a transcript of the store twice.
func (s *Store) recorded(now time.Time) []SessionRef {
	if s.Record == "" {
		return nil
	}
	data, err := readSmallFile(sessionfs.OpenOwned, s.Record)
	if err != nil {
		return nil
	}
	var refs []SessionRef
	for _, t := range activesession.Transcripts(data, Harness, now) {
		path := t.Path
		if filepath.Ext(path) != ".jsonl" || asymptoteobserve.ClaudeTranscriptInStore(s.ProjectsDir, path) {
			continue
		}
		info, err := ownedFileInfo(path)
		if err != nil {
			continue
		}
		projectDir := filepath.Dir(path)
		if filepath.Base(projectDir) == "subagents" {
			projectDir = filepath.Dir(filepath.Dir(projectDir))
		}
		ref := newRef(sessionfs.OpenOwned, path, projectDir, "", info, nil)
		ref.Recorded = true
		refs = append(refs, ref)
	}
	return refs
}

// ownedFileInfo describes path when sessionfs.OpenOwned admits it.
func ownedFileInfo(path string) (fs.FileInfo, error) {
	f, err := sessionfs.OpenOwned(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Stat()
}

// opener opens a session file for reading: sessionfs.Open for the store, sessionfs.OpenOwned for
// a recorded transcript outside it.
type opener func(string) (*os.File, error)

// newRef describes the transcript at path in projectDir, reading it and its subagent metadata
// through open. projectPath is the workspace the directory's name gives, if any; the index
// entry, then the transcript's head, override it.
func newRef(open opener, path, projectDir, projectPath string, info fs.FileInfo, idx *IndexEntry) SessionRef {
	ref := SessionRef{
		ID:            strings.TrimSuffix(filepath.Base(path), ".jsonl"),
		Path:          path,
		ProjectDir:    projectDir,
		ProjectPath:   projectPath,
		ModTimeUnixMS: info.ModTime().UnixMilli(),
		SizeBytes:     info.Size(),
	}
	if idx != nil {
		ref.Index = idx
		if idx.ProjectPath != "" {
			ref.ProjectPath = idx.ProjectPath
		}
		if idx.SessionID != "" {
			ref.ID = idx.SessionID
		}
		ref.IsSidechain = idx.IsSidechain
	}
	if ref.Index == nil || ref.Index.ProjectPath == "" {
		head := readHead(open, path)
		ref.Head = &head
		if head.CWD != "" {
			ref.ProjectPath = head.CWD
		}
	}
	if filepath.Base(filepath.Dir(path)) == "subagents" {
		ref.IsSidechain = true
		ref.ParentSessionID = filepath.Base(filepath.Dir(filepath.Dir(path)))
		ref.Meta = readSubagentMeta(open, strings.TrimSuffix(path, ".jsonl")+".meta.json")
	}
	return ref
}

func (s *Store) Read(ref SessionRef) ([]Record, Stats, error) {
	open := sessionfs.Open
	if ref.Recorded {
		open = sessionfs.OpenOwned
	}
	f, err := open(ref.Path)
	if err != nil {
		return nil, Stats{}, err
	}
	defer f.Close()
	return decodeRecords(f)
}

func decodeRecords(r io.Reader) ([]Record, Stats, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	var records []Record
	var stats Stats
	lineNo := 0
	for {
		line, status, readErr := readLine(br, MaxLineBytes)
		switch status {
		case lineEOF:
			return records, stats, nil
		case linePartial:
			stats.PartialTail = true
			return records, stats, nil
		case lineError:
			return records, stats, readErr
		case lineOversized:
			lineNo++
			stats.Lines = lineNo
			stats.Malformed++
			if stats.FirstError == nil {
				stats.FirstError = fmt.Errorf("claude session line exceeds %d bytes", MaxLineBytes)
			}
			continue
		}
		lineNo++
		stats.Lines = lineNo
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		entry, err := decodeEntry(line)
		if err != nil {
			stats.Malformed++
			if stats.FirstError == nil {
				stats.FirstError = err
			}
			continue
		}
		stats.Decoded++
		records = append(records, Record{Line: lineNo, Entry: *entry})
	}
}

type lineStatus int

const (
	lineOK        lineStatus = iota
	lineOversized            // consumed and discarded; too large
	linePartial              // unterminated trailing fragment
	lineEOF                  // clean end of stream
	lineError                // I/O error
)

// readLine reads one JSONL line of at most max bytes from br, handling oversized lines (consumed
// and discarded so later lines are still reachable) and partial tails (unterminated trailing
// fragments from a file still being written, returned with linePartial for a caller that wants
// them).
func readLine(br *bufio.Reader, max int) ([]byte, lineStatus, error) {
	var buf []byte
	oversized := false
	for {
		chunk, err := br.ReadSlice('\n')
		if oversized || len(buf)+len(chunk) > max {
			oversized = true
			buf = nil
		} else {
			buf = append(buf, chunk...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if oversized {
				return nil, lineOversized, nil
			}
			if len(buf) > 0 {
				return bytes.TrimSuffix(buf, []byte("\r")), linePartial, nil
			}
			return nil, lineEOF, nil
		}
		if err != nil {
			return nil, lineError, err
		}
		break
	}
	if oversized {
		return nil, lineOversized, nil
	}
	return bytes.TrimSuffix(bytes.TrimSuffix(buf, []byte("\n")), []byte("\r")), lineOK, nil
}

func readIndex(projectDir string) map[string]*IndexEntry {
	data, err := sessionfs.ReadFile(filepath.Join(projectDir, "sessions-index.json"))
	if err != nil {
		return nil
	}
	var index SessionIndex
	if err := json.Unmarshal(data, &index); err != nil {
		return nil
	}
	out := make(map[string]*IndexEntry, len(index.Entries))
	for i := range index.Entries {
		entry := index.Entries[i]
		if entry.FullPath == "" {
			continue
		}
		out[entry.FullPath] = &entry
	}
	return out
}

func readSubagentMeta(open opener, path string) *SubagentMeta {
	data, err := readSmallFile(open, path)
	if err != nil {
		return nil
	}
	var meta SubagentMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil
	}
	return &meta
}

// maxSmallFileBytes bounds the metadata files List reads whole: a subagent's .meta.json and the
// hooks' record. Either is a few kilobytes; a larger one is not what it claims to be.
const maxSmallFileBytes = 4 << 20

// readSmallFile reads a metadata file through open, refusing one past maxSmallFileBytes.
func readSmallFile(open opener, path string) ([]byte, error) {
	f, err := open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSmallFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSmallFileBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxSmallFileBytes)
	}
	return data, nil
}

func projectPathFromDir(projectDir string) string {
	base := filepath.Base(projectDir)
	if !strings.HasPrefix(base, "-") {
		return ""
	}
	return string(filepath.Separator) + strings.ReplaceAll(strings.TrimPrefix(base, "-"), "-", string(filepath.Separator))
}
