// Package piformat collects the session transcripts of Pi and of the runtimes forked from it. Pi
// keeps one JSONL transcript per session, opened by a header line that names the session, where it
// ran and its git branch, and its forks kept the format: Prime Agent writes the same records, adds
// a few of its own, and keeps the transcripts of the subagents it spawns in a second root.
//
// A fork differs from Pi in where it keeps its files and what it calls itself, never in how a
// record is read, so one reader and one mapper serve every runtime, each described by a Runtime.
// Reading a record the same way is what lets one runtime's events agree with another's, and with
// the live hook's record of the same call.
package piformat

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/homepath"
)

// Runtime is one runtime that writes Pi's transcript format: where it keeps its transcripts, and
// how its events and cursor file are named.
type Runtime struct {
	// Harness is the harness.name its events carry.
	Harness string
	// Name is how messages, errors and the cursor file name the runtime.
	Name string
	// RawKey is the key under raw that holds the runtime's own fields.
	RawKey string
	// IDNamespace is the namespace its event ids are derived under. It is a contract: changing it
	// renames every event the collector has written.
	IDNamespace [16]byte
	// StateFile is its cursor file's name in the endpoint state directory.
	StateFile string
	// AgentDirEnv is the environment variable through which the runtime moves its agent directory,
	// and HomeDir the directory under home that holds the default one, `agent` in it.
	AgentDirEnv string
	HomeDir     string
	// ArtifactsSubdir is the agent directory's second root of transcripts, those of the subagents
	// the runtime spawned, or "" when it keeps every transcript under sessions.
	ArtifactsSubdir string
}

// AgentDir resolves the runtime's user agent directory for home, the way the runtime does: its
// AgentDirEnv, trimmed and with a leading `~` expanded against home, or <home>/<HomeDir>/agent. The
// runtime keeps its sessions and its user extensions under it, so the session reader, the extension
// installer, discovery and inventory all resolve it here.
func (r Runtime) AgentDir(home string) (string, error) {
	if override := strings.TrimSpace(os.Getenv(r.AgentDirEnv)); override != "" {
		dir, err := homepath.ExpandTilde(override, home)
		if err != nil {
			return "", fmt.Errorf("resolve %s: %w", r.AgentDirEnv, err)
		}
		return dir, nil
	}
	if strings.TrimSpace(home) == "" {
		return "", errors.New("home directory is empty")
	}
	return filepath.Join(home, r.HomeDir, "agent"), nil
}

func (r Runtime) defaultAgentDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return r.AgentDir(home)
}

// DefaultStatePath is the runtime's cursor file under ~/.beacon/endpoint/state.
func (r Runtime) DefaultStatePath() string {
	base := filepath.Join(os.TempDir(), "beacon")
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		base = filepath.Join(home, ".beacon")
	}
	return filepath.Join(base, "endpoint", "state", r.StateFile)
}
