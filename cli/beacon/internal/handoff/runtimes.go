package handoff

import (
	"fmt"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/clinesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/codexsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/copilotsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/crushsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/cursorsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/dshsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/factorysession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/fxsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/groksession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/hermessession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/openclawsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/opencodesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pisession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/primesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/zedsession"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Runtime is everything handoff knows about one agent runtime. Adding a runtime is adding one entry
// to runtimes: how to name it, where its sessions are stored, and how to start its CLI.
type Runtime struct {
	// Harness is the name the endpoint event schema uses.
	Harness string
	// Aliases are the shorter names a person may type for the runtime, shown in messages
	// (RuntimeNames). Each is a spelling asymptoteobserve.NormalizeHarnessName resolves to Harness,
	// which is where --harness and --agent are resolved, so a log row and a flag name one runtime
	// alike.
	Aliases []string
	// NewSource builds the runtime's session source, reading its store from dir, or from the
	// runtime's default location when dir is empty. nil when Beacon reads no local store for the
	// runtime; its sessions can then still be exported from the runtime log.
	NewSource func(dir string) Source
	// Command starts the runtime's CLI. nil when Beacon cannot start the runtime.
	Command *runtimeCommand
}

// runtimeCommand is how Beacon starts one runtime's CLI. Every argument vector is checked against
// that CLI's own --help.
type runtimeCommand struct {
	Executable string
	// Resume returns the arguments that reopen session, or ok=false when this runtime's CLI cannot
	// reopen it. nil when the CLI has no way to reopen a session by id.
	Resume func(session Session) (args []string, ok bool)
	// NewSession returns the arguments that start an interactive session with prompt as its first
	// message.
	NewSession func(prompt string) []string
	// ResumesInSessionDir marks a CLI that finds a session by the directory it is started in, so
	// a native reopen from any other directory (--cwd) would not find it.
	ResumesInSessionDir bool
	// Env overrides the runtime's environment: a variable set to a value is set, one set to "" is
	// removed. It holds switches only, never credentials, because the plan prints it.
	Env map[string]string
}

// Harness names, as the endpoint event schema spells them.
const (
	HarnessClaude   = claudesession.Harness
	HarnessCodex    = codexsession.Harness
	HarnessOpenCode = opencodesession.Harness
	HarnessKiloCode = opencodesession.HarnessKilo
	HarnessCline    = clinesession.Harness
	HarnessPi       = pisession.Harness
	HarnessPrime    = primesession.Harness
	HarnessFactory  = factorysession.Harness
	HarnessCopilot  = copilotsession.Harness
	HarnessHermes   = hermessession.Harness
	HarnessDSH      = dshsession.Harness
	HarnessFx       = fxsession.Harness
	HarnessGrok     = groksession.Harness
	HarnessOpenClaw = openclawsession.Harness
	HarnessCursor   = cursorsession.Harness
	HarnessZed      = zedsession.Harness
	HarnessCrush    = crushsession.Harness

	// Runtimes Beacon starts but whose sessions it reads only from the runtime log.
	HarnessOhMyPi      = asymptoteobserve.HarnessOMP
	HarnessGemini      = asymptoteobserve.HarnessGeminiCLI
	HarnessQwen        = asymptoteobserve.HarnessQwenCode
	HarnessKiro        = asymptoteobserve.HarnessKiro
	HarnessAntigravity = asymptoteobserve.HarnessAntigravityCLI
	HarnessDevin       = asymptoteobserve.HarnessDevinCLI
	HarnessMuse        = asymptoteobserve.HarnessMuseCode
	HarnessOpenHands   = asymptoteobserve.HarnessOpenHands
	HarnessGoose       = asymptoteobserve.HarnessGoose
)

// runtimes lists every runtime handoff supports, in display order.
var runtimes = []Runtime{
	{
		Harness:   HarnessClaude,
		Aliases:   []string{"claude", "claude-code"},
		NewSource: func(dir string) Source { return &claudeSource{dir: dir} },
		Command: &runtimeCommand{
			Executable: "claude",
			Resume: func(s Session) ([]string, bool) {
				// A subagent transcript is a sidechain of its parent; `claude --resume` reopens
				// top-level sessions only.
				if s.Subagent {
					return nil, false
				}
				// A transcript outside the projects directory is not found by its id; Claude Code
				// resumes it by path.
				if s.Store == claudeStoreRecorded {
					return []string{"--resume", s.SourcePath}, true
				}
				return []string{"--resume", s.ID}, true
			},
			NewSession: func(prompt string) []string { return []string{prompt} },
		},
	},
	// The Codex desktop app keeps its rollouts in the same store, so a codex_desktop log row is a
	// session this entry already lists (asymptoteobserve.HarnessFamily).
	{
		Harness:   HarnessCodex,
		Aliases:   []string{"codex", "codex-cli"},
		NewSource: func(dir string) Source { return &codexSource{dir: dir} },
		Command: &runtimeCommand{
			Executable: "codex",
			Resume:     func(s Session) ([]string, bool) { return []string{"resume", s.ID}, true },
			NewSession: func(prompt string) []string { return []string{prompt} },
		},
	},
	{
		Harness:   HarnessOpenCode,
		NewSource: func(dir string) Source { return &openCodeSource{dir: dir} },
		Command: &runtimeCommand{
			Executable: "opencode",
			Resume:     func(s Session) ([]string, bool) { return []string{"--session", s.ID}, true },
			NewSession: func(prompt string) []string { return []string{"--prompt", prompt} },
		},
	},
	{
		Harness:   HarnessKiloCode,
		NewSource: func(dir string) Source { return &kiloSource{dir: dir} },
		Command: &runtimeCommand{
			Executable: "kilo",
			Resume:     func(s Session) ([]string, bool) { return []string{"--session", s.ID}, true },
			NewSession: func(prompt string) []string { return []string{"--prompt", prompt} },
		},
	},
	{
		Harness:   HarnessCline,
		NewSource: func(dir string) Source { return &clineSource{dir: dir} },
		// Cline approves every tool call unless told otherwise. A session Beacon starts never gains
		// that on Beacon's say-so; the user can still turn it on inside the TUI.
		Command: &runtimeCommand{
			Executable: "cline",
			Resume: func(s Session) ([]string, bool) {
				// `cline --id` reopens CLI sessions; the older task history and subagent threads are
				// not sessions it can load.
				if s.Store != clinesession.SourceMessages || s.Subagent {
					return nil, false
				}
				return []string{"--tui", "--auto-approve", "false", "--id", s.ID}, true
			},
			NewSession: func(prompt string) []string {
				return []string{"--tui", "--auto-approve", "false", prompt}
			},
		},
	},
	{
		Harness:   HarnessPi,
		Aliases:   []string{"pi", "pi-cli"},
		NewSource: func(dir string) Source { return &piSource{dir: dir} },
		Command: &runtimeCommand{
			Executable: "pi",
			// --session takes the transcript's path as well as its id; the path names it exactly,
			// wherever Pi's session directory is.
			Resume: func(s Session) ([]string, bool) { return []string{"--session", s.SourcePath}, true },
			// -- ends Pi's options, so the prompt is never read as one.
			NewSession: func(prompt string) []string { return []string{"--", prompt} },
		},
	},
	{
		Harness:   HarnessPrime,
		Aliases:   []string{"prime", "prime-agent"},
		NewSource: func(dir string) Source { return &primeSource{dir: dir} },
		Command: &runtimeCommand{
			Executable: "prime-agent",
			Resume: func(s Session) ([]string, bool) {
				// A subagent transcript belongs to the session that spawned it, not to one the CLI
				// reopens on its own.
				if s.Subagent {
					return nil, false
				}
				return []string{"--resume", s.SourcePath}, true
			},
			NewSession: func(prompt string) []string { return []string{"--", prompt} },
		},
	},
	{
		Harness:   HarnessFactory,
		Aliases:   []string{"droid", "factory-droid"},
		NewSource: func(dir string) Source { return &factorySource{dir: dir} },
		// Droid's interactive mode asks before it acts. Beacon never passes --auto, so a session it
		// starts keeps asking.
		Command: &runtimeCommand{
			Executable: "droid",
			Resume:     func(s Session) ([]string, bool) { return []string{"--resume", s.ID}, true },
			// The prompt is droid's positional argument. It starts with a word that is neither an
			// option nor one of droid's subcommands, so it is read as the prompt.
			NewSession: func(prompt string) []string { return []string{prompt} },
		},
	},
	{
		Harness:   HarnessCopilot,
		Aliases:   []string{"copilot", "copilot-cli"},
		NewSource: func(dir string) Source { return &copilotSource{dir: dir} },
		Command: &runtimeCommand{
			Executable: "copilot",
			// --resume takes an optional value, so the id is bound to it with = rather than left to
			// be read as the next argument.
			Resume: func(s Session) ([]string, bool) { return []string{"--resume=" + s.ID}, true },
			// -i starts the interactive TUI and sends the prompt as its first message.
			NewSession: func(prompt string) []string { return []string{"-i", prompt} },
			// Copilot asks before each tool call unless COPILOT_ALLOW_ALL=true, which also trusts the
			// directory, or COPILOT_PLAN_THEN_AUTOPILOT, which starts in plan mode and carries the plan
			// out without waiting. A session Beacon starts never inherits either.
			Env: map[string]string{"COPILOT_ALLOW_ALL": "", "COPILOT_PLAN_THEN_AUTOPILOT": ""},
		},
	},
	{
		Harness:   HarnessHermes,
		Aliases:   []string{"hermes-agent"},
		NewSource: func(path string) Source { return &hermesSource{path: path} },
		Command: &runtimeCommand{
			Executable: "hermes",
			Resume: func(s Session) ([]string, bool) {
				// A delegate subagent ran one task for its parent; reopening it alone reopens a fragment.
				if s.Subagent {
					return nil, false
				}
				// Hermes looks the id up in its state database, follows a compressed session on to its
				// latest continuation, and changes into the session's recorded directory itself.
				return []string{"--resume", s.ID}, true
			},
			// NewSession is nil: Hermes has no interactive start with a first message, only one-shot
			// runs (chat -q, -z), and -z bypasses approvals. It reopens its own sessions only.
			//
			// HERMES_YOLO_MODE, inherited from the shell, would bypass every dangerous-command approval.
			Env: map[string]string{"HERMES_YOLO_MODE": ""},
		},
	},
	{
		Harness:   HarnessDSH,
		Aliases:   []string{"dsh"},
		NewSource: func(dir string) Source { return &dshSource{dir: dir} },
		// dsh has no interactive terminal session to start: `--profile headless` answers one task
		// and exits, and `dsh web` is a browser UI. Its sessions continue in another runtime.
		// Bare "deepseek" is not an alias: it names the vendor and its models, and a runtime-log row
		// stamped with it came from a provider route, not from DeepSeek Harness.
	},
	{
		Harness:   HarnessZed,
		Aliases:   []string{"zed", "zed-agent", "zed agent"},
		NewSource: func(dir string) Source { return &zedSource{dir: dir} },
		// Zed's built-in agent has no CLI to reopen a thread or start one from a prompt (the `zed`
		// binary opens the editor, not an agent thread), so like DeepSeek Harness its sessions
		// continue in another runtime rather than being reopened in place.
	},
	{
		Harness:   HarnessFx,
		Aliases:   []string{"fx"},
		NewSource: func(dir string) Source { return &fxSource{dir: dir} },
		Command: &runtimeCommand{
			Executable: "fx",
			// fx looks a session id up within the workspace it runs in; the plan starts it in the
			// session's workspace root.
			Resume: func(s Session) ([]string, bool) { return []string{"--resume", s.ID}, true },
			// fx resumes only sessions of the workspace it is started in.
			ResumesInSessionDir: true,
			// No NewSession: fx has no interactive session that starts from a prompt (`fx ask` is
			// one-shot), so it reopens its own sessions but cannot pick one up from a brief.
		},
	},
	{
		Harness:   HarnessGrok,
		Aliases:   []string{"grok-build"},
		NewSource: func(dir string) Source { return &grokSource{dir: dir} },
		// Grok's configured permission mode can be always-approve. A session Beacon starts or
		// reopens runs in the mode that asks, whatever the config says; the user can still change
		// the mode inside the TUI.
		Command: &runtimeCommand{
			Executable: "grok",
			Resume: func(s Session) ([]string, bool) {
				// A subagent is a child of the session that spawned it, not one a person reopens.
				if s.Subagent {
					return nil, false
				}
				// Grok looks a session up under the directory it runs in, which is the session's own.
				return []string{"--permission-mode", "default", "--resume", s.ID}, true
			},
			NewSession: func(prompt string) []string { return []string{"--permission-mode", "default", prompt} },
			// Grok looks a session id up under the directory it is started in.
			ResumesInSessionDir: true,
		},
	},
	{
		Harness:   HarnessOpenClaw,
		Aliases:   []string{"openclaw", "openclaw-gateway"},
		NewSource: func(dir string) Source { return &openClawSource{dir: dir} },
		// The TUI is a client of the Gateway: it needs the Gateway running, and a conversation lives
		// on the Gateway under its session key, not its transcript id. --deliver stays off, so
		// replies are not sent out through the Gateway's chat channels.
		Command: &runtimeCommand{
			Executable: "openclaw",
			Resume: func(s Session) ([]string, bool) {
				if s.Key == "" {
					return nil, false
				}
				return []string{"tui", "--session", s.Key}, true
			},
			NewSession: func(prompt string) []string {
				return []string{"tui", "--session", openClawNewSessionKey(prompt), "--message", prompt}
			},
		},
	},
	{
		Harness:   HarnessCursor,
		NewSource: func(dir string) Source { return &cursorSource{dir: dir} },
		// cursor-agent asks before running commands unless given --force; Beacon never passes it.
		Command: &runtimeCommand{
			Executable: "cursor-agent",
			Resume: func(s Session) ([]string, bool) {
				// --resume takes a CLI chat id. IDE conversations and subagent transcripts are not
				// chats the CLI can load.
				if !cursorCLIChat(s) {
					return nil, false
				}
				return []string{"--resume", s.ID}, true
			},
			NewSession: func(prompt string) []string { return []string{prompt} },
			// cursor-agent looks a chat id up under a hash of the directory it is started in.
			ResumesInSessionDir: true,
		},
	},
	{
		Harness:   HarnessCrush,
		Aliases:   []string{"charm-crush"},
		NewSource: func(dir string) Source { return &crushSource{dir: dir} },
		// Crush's default_mode can be yolo or sysadmin; --normal pins interactive approvals on,
		// verified against crush v1.2.1 --help.
		Command: &runtimeCommand{
			Executable: "crush",
			Resume: func(s Session) ([]string, bool) {
				// A subagent session is a child of its parent, not one a person reopens natively.
				if s.Subagent {
					return nil, false
				}
				return []string{"--normal", "--session", s.ID}, true
			},
			// Crush stores sessions in each project's .crush/crush.db, so native reopen finds a
			// session only when started in that project's directory.
			ResumesInSessionDir: true,
			// No NewSession: interactive `crush` takes no initial prompt argument (`crush run` is
			// one-shot non-interactive and exits), so Crush reopens its own sessions natively but
			// does not start a new interactive session from a brief.
		},
	},

	// The runtimes below keep no session store Beacon reads. Their sessions come from Beacon's
	// runtime log, so they always continue from a brief; each can also be the runtime another
	// session continues in. Where a CLI lets its approval mode be set, the command pins the mode
	// that asks, so a user or project setting that approves everything does not carry over to a
	// session Beacon starts.
	{
		Harness: HarnessOhMyPi,
		Aliases: []string{"oh-my-pi"},
		// Oh My Pi approves every tool call by default (tools.approvalMode "yolo").
		Command: &runtimeCommand{
			Executable: "omp",
			NewSession: func(prompt string) []string { return []string{"--approval-mode=always-ask", prompt} },
		},
	},
	{
		Harness: HarnessGemini,
		Aliases: []string{"gemini", "gemini-cli"},
		Command: &runtimeCommand{
			Executable: "gemini",
			NewSession: func(prompt string) []string {
				return []string{"--approval-mode", "default", "--prompt-interactive", prompt}
			},
		},
	},
	{
		Harness: HarnessQwen,
		Aliases: []string{"qwen", "qwen-code"},
		// A positional prompt is one-shot in Qwen Code; --prompt-interactive keeps the session open.
		Command: &runtimeCommand{
			Executable: "qwen",
			NewSession: func(prompt string) []string {
				return []string{"--approval-mode", "default", "--prompt-interactive", prompt}
			},
		},
	},
	{
		Harness: HarnessKiro,
		Aliases: []string{"kiro-cli"},
		Command: &runtimeCommand{
			Executable: "kiro-cli",
			NewSession: func(prompt string) []string { return []string{"chat", prompt} },
		},
	},
	{
		Harness: HarnessAntigravity,
		Aliases: []string{"antigravity", "agy"},
		Command: &runtimeCommand{
			Executable: "agy",
			NewSession: func(prompt string) []string { return []string{"--prompt-interactive", prompt} },
		},
	},
	{
		Harness: HarnessDevin,
		// Beacon's Devin CLI hooks record "devin-cli"; hooks written by older versions recorded
		// "devin", which reaches this entry through its alias.
		Aliases: []string{"devin"},
		// DEVIN_PERMISSION_MODE can hold "dangerous", which approves every tool; the flag wins over
		// it. Devin reads a bare argument as a path to open, so the prompt follows --.
		Command: &runtimeCommand{
			Executable: "devin",
			NewSession: func(prompt string) []string { return []string{"--permission-mode", "auto", "--", prompt} },
		},
	},
	{
		Harness: HarnessMuse,
		Aliases: []string{"muse", "muse-code"},
		Command: &runtimeCommand{
			Executable: "muse",
			NewSession: func(prompt string) []string { return []string{"--approval-mode", "on-request", prompt} },
		},
	},
	{
		Harness: HarnessOpenHands,
		Command: &runtimeCommand{
			Executable: "openhands",
			NewSession: func(prompt string) []string { return []string{"--task", prompt} },
		},
	},
	{
		Harness: HarnessGoose,
		// goose approves every tool call by default and has no flag for its mode, only GOOSE_MODE.
		Command: &runtimeCommand{
			Executable: "goose",
			NewSession: func(prompt string) []string { return []string{"run", "--interactive", "--text", prompt} },
			Env:        map[string]string{"GOOSE_MODE": "approve"},
		},
	},
}

// Harnesses lists the runtimes handoff supports, in display order.
var Harnesses = func() []string {
	names := make([]string, 0, len(runtimes))
	for _, r := range runtimes {
		names = append(names, r.Harness)
	}
	return names
}()

// ReadsStore reports whether Beacon reads harness's own session store.
func ReadsStore(harness string) bool {
	r, ok := LookupRuntime(harness)
	return ok && r.NewSource != nil
}

// LookupRuntime returns the registry entry for harness.
func LookupRuntime(harness string) (Runtime, bool) {
	for _, r := range runtimes {
		if r.Harness == harness {
			return r, true
		}
	}
	return Runtime{}, false
}

// runtimeHarness is the harness of the runtime that lists sessions logged under the canonical
// harness name: the runtime itself, or the one it is a surface of (asymptoteobserve.HarnessFamily),
// whose store holds its sessions too. "" when handoff supports no such runtime.
func runtimeHarness(name string) string {
	for _, candidate := range []string{name, asymptoteobserve.HarnessFamily(name)} {
		if _, ok := LookupRuntime(candidate); ok {
			return candidate
		}
	}
	return ""
}

// logHarness is the harness a session logged under name is listed under: the runtime that lists
// it (runtimeHarness), or the canonical name itself for a runtime handoff does not read.
func logHarness(name string) string {
	if harness := runtimeHarness(name); harness != "" {
		return harness
	}
	return name
}

// ParseHarness resolves a user-supplied runtime name to its harness name: the canonical name the
// event schema normalises it to (asymptoteobserve.NormalizeHarnessName), when handoff supports
// that runtime. An empty name stays empty, meaning every runtime.
func ParseHarness(name string) (string, error) {
	normalized := asymptoteobserve.NormalizeHarnessName(name)
	if normalized == "" {
		return "", nil
	}
	if harness := runtimeHarness(normalized); harness != "" {
		return harness, nil
	}
	return "", fmt.Errorf("unsupported runtime %q (supported: %s)", strings.ToLower(strings.TrimSpace(name)), strings.Join(RuntimeNames(), ", "))
}

// RuntimeNames is the shortest name each runtime answers to, for messages.
func RuntimeNames() []string {
	names := make([]string, 0, len(runtimes))
	for _, r := range runtimes {
		name := r.Harness
		for _, alias := range r.Aliases {
			if len(alias) < len(name) {
				name = alias
			}
		}
		names = append(names, name)
	}
	return names
}

// RuntimeLabel is how a brief names a runtime to a reader: its display name, or the harness name
// for a runtime Beacon has no record of.
func RuntimeLabel(harness string) string {
	if label := asymptoteobserve.HarnessDisplayName(harness); label != "" {
		return label
	}
	return harness
}

// StoreDirs overrides where runtimes' session stores are read from, keyed by harness. A runtime
// with no entry reads its store from its default location.
type StoreDirs map[string]string

// DefaultSources returns a source for every runtime whose store Beacon reads.
func DefaultSources(dirs StoreDirs) []Source {
	var sources []Source
	for _, r := range runtimes {
		if r.NewSource != nil {
			sources = append(sources, r.NewSource(dirs[r.Harness]))
		}
	}
	return sources
}

func commandFor(harness string) (*runtimeCommand, bool) {
	r, ok := LookupRuntime(harness)
	if !ok || r.Command == nil {
		return nil, false
	}
	return r.Command, true
}
