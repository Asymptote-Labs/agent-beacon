// Package managedtelemetry pins Claude Code's and Codex's telemetry to a system endpoint's
// collector through each runtime's administrator layer, which a person's own settings, shell and
// command line cannot override:
//
//   - Claude Code reads `env` from its managed settings. Beacon writes one drop-in of its own,
//     beacon-telemetry.json in managed-settings.d. Claude Code merges `env` per variable across
//     every administrator source (2.1.223 and later), and an OTEL_EXPORTER_OTLP_* value there makes
//     it drop the person's conflicting endpoint, protocol and credential variables (2.1.217 and later).
//     The same drop-in carries Beacon's hooks (Settings.ClaudeHooks), which Claude Code runs for
//     every account and merges with each person's own: a home made after the per-person setup ran
//     is recorded from its first session, not only after the next scheduled run reaches it.
//   - Codex enforces an [otel] table in its system requirements.toml over the person's config.toml
//     and `-c` overrides (Codex 0.166 and later; earlier versions start normally and ignore it).
//     Beacon edits that file as text, owns the table only when it carries Beacon's marker, and
//     parses the result to prove nothing else changed.
//
// On Windows the same files live in %ProgramFiles%\ClaudeCode and %ProgramData%\OpenAI\Codex, and
// an administrator's registry policy takes the place of the macOS profiles: the Settings value of
// HKLM\SOFTWARE\Policies\ClaudeCode ranks above Claude Code's files, and the RequirementsPath value
// of HKLM\SOFTWARE\Policies\OpenAI\Codex moves Codex's requirements.toml elsewhere.
//
// It is opt-in: an endpoint writes these only when its administrator chose to (runtime_telemetry
// managed), and only for the runtimes it sets up for people.
//
// An administrator's own settings win. When another administrator source already sets a value
// Beacon would set differently, Beacon writes nothing for that runtime (and takes out what it wrote
// before) and reports the conflict: the OTLP forward, not a second exporter, is how a fleet sends
// this telemetry to another backend too. Claude Code's hooks are the exception: hooks merge across
// sources rather than override, so they are written whatever decides the telemetry.
//
// Each person's own settings keep being written as before: they serve runtimes too old to read the
// administrator layer, and an administrator source above Beacon's (server-managed Claude settings,
// cloud-managed Codex requirements) can replace it without Beacon being able to tell.
package managedtelemetry

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/systemfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// Runtime names, as reported.
const (
	RuntimeClaude = "claude"
	RuntimeCodex  = "codex"
)

// Runtimes are every runtime whose administrator settings Beacon writes, in the order reported.
var Runtimes = []string{RuntimeClaude, RuntimeCodex}

// ClaudeDropInName is the managed-settings.d file Beacon owns whole. The hook adapter reads it too
// (hookcmd), to tell its managed runs from a person's own.
const ClaudeDropInName = hookcmd.ClaudeManagedDropInName

// Paths are the administrator files Beacon reads and writes.
type Paths struct {
	// ClaudeDir is Claude Code's managed settings directory, which holds managed-settings.json and
	// managed-settings.d.
	ClaudeDir string
	// ClaudeManagedPrefs is the macOS managed preferences plist an MDM profile delivers for Claude
	// Code; empty elsewhere. Its env merges per variable above Beacon's drop-in.
	ClaudeManagedPrefs string
	// CodexRequirements is Codex's system requirements.toml.
	CodexRequirements string
	// ClaudePolicyKey is the HKLM registry key whose Settings value holds the Claude Code settings
	// an administrator's Windows policy delivers; empty elsewhere. Like the macOS profile, its env
	// ranks above Beacon's drop-in.
	ClaudePolicyKey string
	// CodexPolicyKey is the HKLM registry key whose RequirementsPath value, when an administrator's
	// Windows policy sets it, names the requirements file Codex reads instead of CodexRequirements;
	// empty elsewhere.
	CodexPolicyKey string
	// CodexManagedPrefs is the macOS managed preferences plist whose requirements_toml_base64 holds
	// requirements an MDM profile delivers for Codex, which rank above requirements.toml; empty
	// elsewhere.
	CodexManagedPrefs string
}

// ClaudeDropIn is the drop-in Beacon writes.
func (p Paths) ClaudeDropIn() string {
	return filepath.Join(p.ClaudeDir, "managed-settings.d", ClaudeDropInName)
}

// defaultPaths is DefaultPaths' answer; tests replace it (ReplaceDefaultPathsForTests), since the
// real files belong to the machine running them.
var defaultPaths = func() (Paths, bool) {
	switch runtime.GOOS {
	case "darwin":
		return Paths{
			ClaudeDir:          hookcmd.ClaudeManagedSettingsDir(),
			ClaudeManagedPrefs: hookcmd.ClaudeManagedPrefsPath(),
			CodexRequirements:  hookcmd.CodexRequirementsPath(),
			CodexManagedPrefs:  "/Library/Managed Preferences/com.openai.codex.plist",
		}, true
	case "linux":
		return Paths{
			ClaudeDir:         hookcmd.ClaudeManagedSettingsDir(),
			CodexRequirements: hookcmd.CodexRequirementsPath(),
		}, true
	case "windows":
		return Paths{
			ClaudeDir:         hookcmd.ClaudeManagedSettingsDir(),
			ClaudePolicyKey:   ClaudePolicyKey,
			CodexRequirements: hookcmd.CodexRequirementsPath(),
			CodexPolicyKey:    CodexPolicyKey,
		}, true
	}
	return Paths{}, false
}

// DefaultPaths are the files Claude Code and Codex read on this operating system, and whether
// Beacon writes them here: macOS, Linux and Windows.
func DefaultPaths() (Paths, bool) { return defaultPaths() }

// ReplaceDefaultPathsForTests makes DefaultPaths answer paths, ok until the returned function runs.
func ReplaceDefaultPathsForTests(paths Paths, ok bool) (restore func()) {
	previous := defaultPaths
	defaultPaths = func() (Paths, bool) { return paths, ok }
	return func() { defaultPaths = previous }
}

// Settings are what the endpoint pins each runtime to.
type Settings struct {
	// Endpoint is the collector's OTLP/gRPC endpoint, http://127.0.0.1:<port>.
	Endpoint string
	// CaptureModelContext is the --claude-capture-model-context opt-in.
	CaptureModelContext bool
	// OmitContent is --runtime-telemetry-content metadata: Claude Code exports no prompt text or tool
	// details, and Codex no prompt text. It wins over CaptureModelContext.
	OmitContent bool
	// MetricsTemporality replaces the delta temporality Claude Code is asked for ("cumulative");
	// empty keeps delta.
	MetricsTemporality string
	// Runtimes are the runtimes to pin (of Runtimes). Apply takes Beacon's settings out of the others.
	Runtimes []string
	// ClaudeHooks is the `hooks` object Claude Code's drop-in carries beside its env; nil writes none.
	ClaudeHooks json.RawMessage
	// Prepare, when set, runs before Apply writes a runtime's file, with the runtime and the folder
	// the file is in, and an error leaves that runtime's file alone. On Windows it gives the folder
	// an access list no other account can change files under, since every account runs what is there.
	Prepare func(runtime, dir string) error
}

func (s Settings) prepare(rt, dir string) error {
	if s.Prepare == nil {
		return nil
	}
	return s.Prepare(rt, dir)
}

func (s Settings) pins(rt string) bool {
	for _, r := range s.Runtimes {
		if r == rt {
			return true
		}
	}
	return false
}

// State is what one runtime's administrator file holds of Beacon's, or what happened to it.
type State string

const (
	// Apply and Remove.
	StateWritten   State = "written"   // Beacon's settings were written
	StateUnchanged State = "unchanged" // they were already in place
	StateRemoved   State = "removed"   // Beacon's settings were taken out
	StateAbsent    State = "absent"    // there was nothing of Beacon's (also reported by Status)
	// Status.
	StateCurrent State = "current" // Beacon's settings are in place, as this endpoint would write them
	StateStale   State = "stale"   // Beacon's settings are there, for another collector port or option
	// All three.
	StateConflict State = "conflict" // an administrator's own settings set the same values differently
	StateFailed   State = "failed"   // the file could not be read or written; Detail says why
)

// Result is one runtime's outcome.
type Result struct {
	Runtime string `json:"runtime"`
	Path    string `json:"path"`
	State   State  `json:"state"`
	// Conflicts name each administrator setting that stands in Beacon's way, as "<file>: <key>".
	Conflicts []string `json:"conflicts,omitempty"`
	Detail    string   `json:"detail,omitempty"`
}

// Apply pins the runtimes s names and takes Beacon's settings out of the others. One runtime
// failing does not stop the other.
func Apply(p Paths, s Settings) []Result {
	var claude, codex Result
	if s.pins(RuntimeClaude) {
		claude = applyClaude(p, s)
	} else {
		claude = removeClaude(p)
	}
	if s.pins(RuntimeCodex) {
		codex = applyCodex(p, s)
	} else {
		codex = removeCodex(p)
	}
	return []Result{claude, codex}
}

// isSymlink reports whether path is a symbolic link. Beacon never writes through one, so a link
// holds nothing Beacon wrote.
func isSymlink(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

// Written names the runtimes whose administrator files hold settings Beacon wrote, whatever they
// point at: what a user-mode endpoint on the same machine needs to know, since those runtimes then
// send to the system collector and not to it.
func Written(p Paths) []string {
	var written []string
	if _, exists, err := systemfile.Read(p.ClaudeDropIn()); err == nil && exists {
		written = append(written, RuntimeClaude)
	}
	if text, exists, err := systemfile.Read(p.CodexRequirements); err == nil && exists {
		if d, err := inspectCodex(text); err == nil && d.ours {
			written = append(written, RuntimeCodex)
		}
	}
	return written
}

// WrittenOmitsContent reports whether Beacon's own administrator settings, as written, export no
// prompt text: its Claude Code drop-in sets OTEL_LOG_USER_PROMPTS to "0", or its marked Codex
// [otel] table sets log_user_prompt to false. A repair whose config no longer loads reads the
// setting from them, so it does not turn prompt export back on.
func WrittenOmitsContent(p Paths) bool {
	if data, exists, err := systemfile.Read(p.ClaudeDropIn()); err == nil && exists {
		var doc struct {
			Env map[string]any `json:"env"`
		}
		if json.Unmarshal([]byte(data), &doc) == nil && fmt.Sprint(doc.Env["OTEL_LOG_USER_PROMPTS"]) == "0" {
			return true
		}
	}
	if text, exists, err := systemfile.Read(p.CodexRequirements); err == nil && exists {
		if _, keys, ours, err := withoutBeaconTable(text); err == nil && ours {
			if logUserPrompt, set := keys["log_user_prompt"].(bool); set && !logUserPrompt {
				return true
			}
		}
	}
	return false
}

// Remove takes Beacon's settings out of both runtimes' administrator files.
func Remove(p Paths) []Result {
	return []Result{removeClaude(p), removeCodex(p)}
}

// Status reads what both runtimes' administrator files hold of Beacon's, against what an endpoint
// with s would write, without changing anything. Any account may run it: the files are readable by
// every account, as the runtimes read them as each person.
func Status(p Paths, s Settings) []Result {
	return []Result{claudeStatus(p, s), codexStatus(p, s)}
}

func failed(rt, path string, err error) Result {
	return Result{Runtime: rt, Path: path, State: StateFailed, Detail: err.Error()}
}
