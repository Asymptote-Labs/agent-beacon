package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/state"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// copilotManagedHooksPath is Beacon's drop-in under Copilot CLI's policy.d directory. Tests point
// it at a temp file.
var copilotManagedHooksPath = hookcmd.CopilotManagedHooksPath

// Bounded grace window on SessionStart in case a non-managed Copilot hook races a sibling managed
// policy.d SessionStart. Copilot CLI executes policy hooks before user/repo hooks, so this loop
// normally never runs; it only protects against concurrent execution while keeping older Copilot
// CLIs (which never load policy.d) recording after a brief one-time wait on SessionStart.
var (
	copilotSessionStartGrace        = 250 * time.Millisecond
	copilotSessionStartPollInterval = 20 * time.Millisecond
)

// isManagedCopilotRun reports whether this process was invoked from Copilot CLI's
// administrator-managed policy.d drop-in rather than a user, repository, or VS Code hook file.
//
// System-mode per-person and repo hooks run the same binary as the managed drop-in
// (endpointHookBinaryPath(false)), so binary identity cannot distinguish them. Instead Beacon tags
// policy.d commands with --managed, and Copilot CLI also sets COPILOT_HOOK_DIR to the policy.d
// directory when spawning policy hooks. A managed run NEVER stands down — no user-writable hook
// file (such as ~/.copilot/hooks/beacon.json) or disableAllHooks setting can silence it.
func isManagedCopilotRun() bool {
	if !runsUnderCopilotRuntime() {
		return false
	}
	if managedFlag {
		return true
	}
	path := copilotManagedHooksPath()
	hookDir := strings.TrimSpace(os.Getenv("COPILOT_HOOK_DIR"))
	if path == "" || hookDir == "" {
		return false
	}
	return sameHookDirectory(hookDir, filepath.Dir(path))
}

// recordManagedCopilotRun records in the session's copilot state that an administrator-managed
// policy.d hook actually executed in this Copilot CLI session. Non-managed user/repo/VS Code runs
// require this marker before standing down so older Copilot CLI releases that do not load policy.d
// continue recording every event instead of silently dropping telemetry.
func recordManagedCopilotRun(subcommand string, input map[string]interface{}) {
	path := copilotManagedHooksPath()
	if path == "" || !ownedByAdministrators(path) {
		return
	}
	sessionID := resolveSessionID(input, "copilot")
	if sessionID == "" {
		return
	}
	event := copilotHookEventFor(subcommand, input)
	isSessionStart := event == "SessionStart"
	source := ""
	if isSessionStart {
		source = strings.TrimSpace(getFirstStr(input, "source"))
	}
	_ = state.NewSessionState(sessionID, "copilot").MarkManagedCopilotSeen(isSessionStart, source, time.Now())
}

func sameHookDirectory(a, b string) bool {
	cleanA := filepath.Clean(a)
	cleanB := filepath.Clean(b)
	if resolved, err := filepath.EvalSymlinks(cleanA); err == nil {
		cleanA = resolved
	}
	if resolved, err := filepath.EvalSymlinks(cleanB); err == nil {
		cleanB = resolved
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(cleanA, cleanB)
	}
	return cleanA == cleanB
}

// duplicateOfManagedCopilotHook reports whether this Copilot CLI hook run is a redundant user,
// repository or VS Code hook copy while the machine's administrator-owned policy.d drop-in already
// runs this subcommand feeding the same endpoint in this Copilot CLI session.
//
// Security invariant: the managed policy run NEVER stands down — isManagedCopilotRun() records the
// session marker and returns false before any user or repository file is consulted, only an
// administrator-owned policy.d file (ownedByAdministrators) can suppress a non-managed run, and
// only under the Copilot runtime (runsUnderCopilotRuntime) after the managed run has actually been observed in
// this session (so older Copilot CLIs that do not load policy.d, as well as VS Code's own
// ~/.copilot/hooks/beacon.json and beacon-copilot.json runs, are never suppressed).
func duplicateOfManagedCopilotHook(subcommand string, input map[string]interface{}) bool {
	if !runsUnderCopilotRuntime() {
		return false
	}
	if isManagedCopilotRun() {
		recordManagedCopilotRun(subcommand, input)
		return false
	}
	path := copilotManagedHooksPath()
	event := copilotHookEventFor(subcommand, input)
	if path == "" || event == "" || !ownedByAdministrators(path) {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var file struct {
		Hooks map[string][]struct {
			Command    string `json:"command"`
			Bash       string `json:"bash"`
			PowerShell string `json:"powershell"`
			Windows    string `json:"windows"`
			Matcher    string `json:"matcher"`
		} `json:"hooks"`
	}
	if json.Unmarshal(data, &file) != nil {
		return false
	}
	covered := false
	for _, ref := range file.Hooks[event] {
		if matcher := strings.TrimSpace(ref.Matcher); matcher != "" && matcher != "*" {
			continue
		}
		cmdText := copilotHookEntryCommand("copilot", ref.Command, ref.Bash, ref.PowerShell, ref.Windows)
		if cmdText == "" || !hookcmd.Runs(cmdText, "copilot", subcommand) {
			continue
		}
		if !feedsThisEndpoint(cmdText) {
			continue
		}
		if info, err := os.Stat(hookcmd.Executable(cmdText)); err == nil && info.Mode().IsRegular() {
			covered = true
			break
		}
	}
	if !covered {
		return false
	}
	sessionID := resolveSessionID(input, "copilot")
	if sessionID == "" {
		return false
	}
	st := state.NewSessionState(sessionID, "copilot")
	if event == "SessionStart" {
		source := strings.TrimSpace(getFirstStr(input, "source"))
		if st.BeginLegacyCopilotSessionStart(source, time.Now()) {
			return true
		}
		if copilotSessionStartGrace > 0 {
			deadline := time.Now().Add(copilotSessionStartGrace)
			for time.Now().Before(deadline) {
				time.Sleep(copilotSessionStartPollInterval)
				if st.HasManagedCopilotSessionStart(source, time.Now()) {
					return true
				}
			}
		}
		return false
	}
	return st.HasManagedCopilotSeen()
}
