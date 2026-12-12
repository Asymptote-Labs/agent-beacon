package piformat

import (
	"bufio"
	"encoding/json"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonl"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
)

const (
	maxSessionFiles = 15000
	maxLineBytes    = 10 * 1024 * 1024
)

// The roots a transcript can come from: the runtime's sessions directory, or the directory of
// subagent transcripts a runtime with ArtifactsSubdir keeps beside it.
const (
	KindSession  = "session"
	KindArtifact = "artifact"
)

// Store reads a runtime's durable JSONL transcripts.
type Store struct {
	SessionsDir string
	// ArtifactsDir holds subagent transcripts, or is "" for a runtime that keeps none apart.
	ArtifactsDir string
}

// SessionRef is one JSONL transcript.
type SessionRef struct {
	ID        string
	Path      string
	Kind      string
	ModTimeMS int64
	SizeBytes int64
	Workspace string
	Header    map[string]interface{}
}

// Entry is one decoded line from a transcript.
type Entry struct {
	Line int
	Data map[string]interface{}
}

type ReadStats struct {
	Malformed   int
	MaxLine     int
	PartialTail bool
}

// NewStore reads the transcripts under sessionsDir and artifactsDir, either defaulting to the
// runtime's own directory under its agent directory. A runtime without ArtifactsSubdir has no
// second root unless artifactsDir names one.
func (r Runtime) NewStore(sessionsDir, artifactsDir string) (*Store, error) {
	if strings.TrimSpace(sessionsDir) == "" || (strings.TrimSpace(artifactsDir) == "" && r.ArtifactsSubdir != "") {
		agentDir, err := r.defaultAgentDir()
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(sessionsDir) == "" {
			sessionsDir = filepath.Join(agentDir, "sessions")
		}
		if strings.TrimSpace(artifactsDir) == "" && r.ArtifactsSubdir != "" {
			artifactsDir = filepath.Join(agentDir, r.ArtifactsSubdir)
		}
	}
	return &Store{SessionsDir: sessionsDir, ArtifactsDir: artifactsDir}, nil
}

// Exists reports whether either root is a directory.
func (s *Store) Exists() bool {
	return dirExists(s.SessionsDir) || dirExists(s.ArtifactsDir)
}

// List returns every transcript under both roots, oldest first.
func (s *Store) List() ([]SessionRef, error) {
	var refs []SessionRef
	for _, root := range []struct{ path, kind string }{
		{s.SessionsDir, KindSession},
		{s.ArtifactsDir, KindArtifact},
	} {
		items, err := listJSONL(root.path)
		if err != nil {
			return nil, err
		}
		for _, path := range items {
			info, err := sessionfs.Stat(path)
			if err != nil || info.IsDir() {
				continue
			}
			header := readHeader(path)
			id := stringValue(header["id"])
			if id == "" {
				id = sessionIDFromPath(path)
			}
			refs = append(refs, SessionRef{
				ID:        id,
				Path:      path,
				Kind:      root.kind,
				ModTimeMS: info.ModTime().UnixMilli(),
				SizeBytes: info.Size(),
				Workspace: stringValue(header["cwd"]),
				Header:    header,
			})
		}
	}
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].ModTimeMS != refs[j].ModTimeMS {
			return refs[i].ModTimeMS < refs[j].ModTimeMS
		}
		return refs[i].Path < refs[j].Path
	})
	return refs, nil
}

func listJSONL(root string) ([]string, error) {
	if root == "" || !dirExists(root) {
		return nil, nil
	}
	var out []string
	err := sessionfs.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if len(out) >= maxSessionFiles {
			return filepath.SkipAll
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type().IsRegular() && strings.EqualFold(filepath.Ext(entry.Name()), ".jsonl") {
			out = append(out, path)
		}
		return nil
	})
	return out, err
}

func dirExists(path string) bool {
	if path == "" {
		return false
	}
	info, err := sessionfs.Stat(path)
	return err == nil && info.IsDir()
}

func readHeader(path string) map[string]interface{} {
	file, err := sessionfs.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), maxLineBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var item map[string]interface{}
		if json.Unmarshal([]byte(line), &item) == nil && strings.EqualFold(stringValue(item["type"]), "session") {
			return item
		}
		return nil
	}
	return nil
}

// sessionIDFromPath is the session id of a transcript with no header to name it. Pi names a
// transcript <timestamp>_<session id>.jsonl, so the id is what follows the last underscore, or the
// whole name when there is none.
func sessionIDFromPath(path string) string {
	base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	if idx := strings.LastIndex(base, "_"); idx >= 0 && idx+1 < len(base) {
		return base[idx+1:]
	}
	return base
}

// Read decodes every complete line of the transcript. A line that is not JSON, or is longer than
// maxLineBytes, is counted as malformed and skipped, keeping its number so the lines after it keep
// theirs. An unterminated tail is a record the runtime is still writing: it is withheld, and read
// once it ends.
func (s *Store) Read(ref SessionRef) ([]Entry, ReadStats, error) {
	file, err := sessionfs.Open(ref.Path)
	if err != nil {
		return nil, ReadStats{}, err
	}
	defer file.Close()
	var entries []Entry
	read, err := jsonl.Decode(file, maxLineBytes, false, func(line []byte, n int) error {
		var item map[string]interface{}
		if err := json.Unmarshal(line, &item); err != nil {
			return err
		}
		entries = append(entries, Entry{Line: n, Data: item})
		return nil
	})
	return entries, ReadStats{Malformed: read.Malformed, MaxLine: read.Lines, PartialTail: read.PartialTail}, err
}
