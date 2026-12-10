package sessionsync

import (
	"os"
	"path/filepath"
	"strings"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
)

// StateLocation is where a collector keeps its cursor file when no --state names one. A user
// sweep keeps it in the user's endpoint state directory, ~/.beacon/endpoint/state. A system sweep
// collects on behalf of the machine, so its cursor belongs with the system endpoint rather than in
// whichever home the operator ran from; older collectors keep it in the system state directory and
// newer ones beside the system runtime log. The names are data: a cursor file that moved would
// read every session again.
type StateLocation struct {
	// File is the file's name in the user's endpoint state directory, and for a system sweep in
	// the system state directory unless SystemFile names another.
	File string
	// SystemFile, when set, is the file a system sweep keeps beside the system runtime log.
	SystemFile string
}

// Path is the cursor file a sweep in the mode keeps when no path is given.
func (l StateLocation) Path(userMode bool) string {
	return filepath.Join(l.Dir(userMode), l.FileName(userMode))
}

// Resolve is override when it is not blank, and otherwise Path.
func (l StateLocation) Resolve(override string, userMode bool) string {
	if strings.TrimSpace(override) != "" {
		return override
	}
	return l.Path(userMode)
}

// FileName is the name Path gives the file in the mode, for a collector that derives its own name
// from it.
func (l StateLocation) FileName(userMode bool) string {
	if !userMode && l.SystemFile != "" && systemLogDir() != "" {
		return l.SystemFile
	}
	return l.File
}

// Dir is the directory Path keeps the file in, for a collector that names its file itself.
//
// A user's state directory falls back to the OS temp directory when there is no home: some cron
// and service environments have none, and a cursor somewhere volatile still beats none at all,
// which re-appends every session's whole history on every run. A system log with no usable
// directory leaves the file in the user's directory, as it always has.
func (l StateLocation) Dir(userMode bool) string {
	if !userMode {
		if l.SystemFile == "" {
			return filepath.Join(endpointconfig.BaseDir(false), "state")
		}
		if dir := systemLogDir(); dir != "" {
			return dir
		}
	}
	base := filepath.Join(os.TempDir(), "beacon")
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		base = filepath.Join(home, ".beacon")
	}
	return filepath.Join(base, "endpoint", "state")
}

// systemLogDir is the directory of the system runtime log: the one the system endpoint config
// names, or the writer's default without one. Empty when it has no directory of its own.
func systemLogDir() string {
	path := writer.DefaultPath(false)
	if cfg, err := endpointconfig.Load(false); err == nil {
		path = cfg.LogPath
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		return dir
	}
	return ""
}
