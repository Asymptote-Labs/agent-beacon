// Package memoryinject holds the memory injection setting: whether the SessionStart hook adds a
// short list of the project's approved memories to a new session's context.
//
// It is off until a person runs `beacon memory inject enable`, which writes one user file,
// ~/.beacon/endpoint/memory-inject.json (0600 under 0700). No file means off, which is all the hook
// checks on a machine that never opted in. A repository has no say: nothing here is read from a
// project or from the hook's environment, either of which can come from a clone.
package memoryinject

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/accounthome"
)

const (
	// FileName is the settings file's name under ~/.beacon/endpoint.
	FileName = "memory-inject.json"
	// SchemaVersion is written into the file.
	SchemaVersion = "beacon.memory_inject.v1"
	// MaxBlockBytes bounds the block added to a session, about a thousand tokens. The CLI renders
	// within it and the hook refuses anything longer.
	MaxBlockBytes = 4096
	// BlockHeader is the first line of every block `beacon memory inject render` prints. The hook
	// accepts only output that starts with it, so whatever else the beacon it runs prints with
	// exit code 0 (an older release's help text for a subcommand it lacks) never reaches a session
	// as project memory.
	BlockHeader = "Beacon project memory: lessons from earlier agent sessions that a person approved for this project. The code may have changed since, so check one before relying on it.\n"
)

// Project is the choice made for one project, named by its memory project ID, so every clone and
// worktree of a repository shares it. Path is where it was made, for display.
type Project struct {
	Path    string `json:"path"`
	Enabled bool   `json:"enabled"`
}

// Settings is the user file.
type Settings struct {
	SchemaVersion string `json:"schema_version"`
	// CLI is the beacon executable the hook asks for the block. Hooks carry no SQLite driver.
	CLI string `json:"cli"`
	// Store is the memory.db the block is read from.
	Store string `json:"store"`
	// AllProjects turns injection on for every project without a choice of its own.
	AllProjects bool               `json:"all_projects"`
	Projects    map[string]Project `json:"projects,omitempty"`
}

// Path is the settings file of the account this process runs as, or "" without a home. It ignores
// $HOME, because a hook's environment can come from the repository it runs in.
func Path() string {
	home, err := accounthome.Dir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".beacon", "endpoint", FileName)
}

// Load reads the settings file. A missing file is an empty Settings, which enables nothing.
func Load(path string) (Settings, error) {
	var s Settings
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return Settings{}, err
	}
	return s, nil
}

// Enabled reports whether injection is on for a project: its own choice, else AllProjects.
func (s Settings) Enabled(projectID string) bool {
	if p, ok := s.Projects[projectID]; ok {
		return p.Enabled
	}
	return s.AllProjects
}

// AnyEnabled reports whether injection is on anywhere.
func (s Settings) AnyEnabled() bool {
	if s.AllProjects {
		return true
	}
	for _, p := range s.Projects {
		if p.Enabled {
			return true
		}
	}
	return false
}

// Save replaces the settings file atomically.
func Save(path string, s Settings) error {
	s.SchemaVersion = SchemaVersion
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// CreateTemp makes the file 0600.
	tmp, err := os.CreateTemp(dir, "."+FileName+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(data, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
