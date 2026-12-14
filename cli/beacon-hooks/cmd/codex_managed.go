package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// codexManagedHooksPath is Codex's system hooks file. Tests point it at a file of their own.
var codexManagedHooksPath = hookcmd.CodexManagedHooksPath

// duplicateOfManagedCodexHook reports whether this run is a person's own copy of a Beacon Codex
// hook that the machine's managed copy also runs. Codex runs every hook in a person's
// ~/.codex/hooks.json and in its system hooks file and dedupes neither, so a person whose own copy
// was installed and reviewed before the endpoint moved to managed hooks would record each session
// and reply twice. A system install takes that copy out for the people logged in at the time; this
// covers everyone else until they are configured.
//
// The managed entry must run the same subcommand for Codex through a hooks binary that is there,
// and that binary must not be this one: then this run came from the person's own file. It must also
// write to the same log with the same config as this run, so a person's user-mode endpoint beside
// the system one keeps its own hooks: the managed copy feeds only the system log. Only root writes
// the system file, so nothing a person can write makes their own hook stand down.
func duplicateOfManagedCodexHook(subcommand string) bool {
	path := codexManagedHooksPath()
	event := hookcmd.CodexEvents[subcommand]
	if path == "" || event == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var file struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if json.Unmarshal(data, &file) != nil {
		return false
	}
	for _, group := range file.Hooks[event] {
		for _, hook := range group.Hooks {
			if !hookcmd.Runs(hook.Command, "codex", subcommand) || entryRunsThisBinary(hook.Command) || !feedsThisEndpoint(hook.Command) {
				continue
			}
			if info, err := os.Stat(hookcmd.Executable(hook.Command)); err == nil && info.Mode().IsRegular() {
				return true
			}
		}
	}
	return false
}

// feedsThisEndpoint reports whether a hook command writes to the log, with the config, this run
// writes to (the --log and --config flags, which applyEndpointFlagsToEnv has put in the
// environment, or the variables an older env-prefixed command set). A run that names no log is
// not taken for the managed one's twin: a duplicate beats a lost event.
func feedsThisEndpoint(command string) bool {
	log := os.Getenv("BEACON_ENDPOINT_LOG")
	if log == "" || !samePath(hookcmd.FlagValue(command, "--log"), log) {
		return false
	}
	config := os.Getenv("BEACON_ENDPOINT_CONFIG")
	return config == "" || samePath(hookcmd.FlagValue(command, "--config"), config)
}

func samePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
