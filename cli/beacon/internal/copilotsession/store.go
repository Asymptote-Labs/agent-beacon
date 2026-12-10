package copilotsession

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonl"

	"gopkg.in/yaml.v3"
)

type Store struct {
	CopilotDir      string
	SessionStateDir string
}

// DefaultCopilotDir is the Copilot CLI state directory: COPILOT_HOME when set, else ~/.copilot.
func DefaultCopilotDir() (string, error) {
	if override := strings.TrimSpace(os.Getenv("COPILOT_HOME")); override != "" {
		return override, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	if strings.TrimSpace(home) == "" {
		return "", errors.New("home directory is empty")
	}
	return filepath.Join(home, ".copilot"), nil
}

func NewStore(copilotDir string) (*Store, error) {
	root := strings.TrimSpace(copilotDir)
	if root == "" {
		def, err := DefaultCopilotDir()
		if err != nil {
			return nil, err
		}
		root = def
	}
	return &Store{CopilotDir: root, SessionStateDir: filepath.Join(root, "session-state")}, nil
}

func (s *Store) Exists() bool {
	info, err := sessionfs.Stat(s.SessionStateDir)
	return err == nil && info.IsDir()
}

func (s *Store) List() ([]SessionRef, error) {
	var refs []SessionRef
	entries, err := sessionfs.ReadDir(s.SessionStateDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read GitHub Copilot CLI session directory: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(s.SessionStateDir, entry.Name())
		path := filepath.Join(dir, EventsFile)
		info, err := sessionfs.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		ref := SessionRef{
			ID:            entry.Name(),
			Path:          path,
			Dir:           dir,
			CopilotDir:    s.CopilotDir,
			ModTimeUnixMS: info.ModTime().UnixMilli(),
			SizeBytes:     info.Size(),
		}
		if meta := readWorkspaceMeta(filepath.Join(dir, WorkspaceFile)); meta != nil {
			ref.Meta = meta
			if strings.TrimSpace(meta.ID) != "" {
				ref.ID = meta.ID
			}
		}
		refs = append(refs, ref)
	}
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].ModTimeUnixMS != refs[j].ModTimeUnixMS {
			return refs[i].ModTimeUnixMS < refs[j].ModTimeUnixMS
		}
		return refs[i].Path < refs[j].Path
	})
	return refs, nil
}

func (s *Store) Read(ref SessionRef) ([]Record, Stats, error) {
	f, err := sessionfs.Open(ref.Path)
	if err != nil {
		return nil, Stats{}, err
	}
	defer f.Close()
	return decodeRecords(f)
}

func decodeRecords(r io.Reader) ([]Record, Stats, error) {
	var records []Record
	read, err := jsonl.Decode(r, MaxLineBytes, false, func(line []byte, n int) error {
		record, err := decodeRecord(line, n)
		if err != nil {
			return err
		}
		records = append(records, *record)
		return nil
	})
	stats := Stats{Lines: read.Lines, Decoded: len(records), Malformed: read.Malformed, PartialTail: read.PartialTail, FirstError: read.FirstError}
	return records, stats, err
}

func decodeRecord(line []byte, lineNo int) (*Record, error) {
	var record Record
	if err := json.Unmarshal(line, &record); err != nil {
		return nil, fmt.Errorf("GitHub Copilot CLI event line %d: %w", lineNo, err)
	}
	if strings.TrimSpace(record.Type) == "" {
		return nil, fmt.Errorf("GitHub Copilot CLI event line %d: missing type", lineNo)
	}
	record.Line = lineNo
	record.Raw = append(record.Raw[:0], line...)
	if record.Data == nil {
		record.Data = map[string]interface{}{}
	}
	return &record, nil
}

func readWorkspaceMeta(path string) *WorkspaceMeta {
	data, err := sessionfs.ReadFile(path)
	if err != nil {
		return nil
	}
	var meta WorkspaceMeta
	if err := yaml.Unmarshal(data, &meta); err != nil {
		return nil
	}
	if meta.ID == "" && meta.CWD == "" && meta.GitRoot == "" && meta.Repository == "" && meta.Branch == "" && meta.Name == "" {
		return nil
	}
	return &meta
}
