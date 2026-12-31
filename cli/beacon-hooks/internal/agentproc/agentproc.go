// Package agentproc finds the program of the agent that ran this hook.
//
// Neither Claude Code nor Codex tells a hook where it is installed, but the hook is its descendant:
// the agent runs a shell, which runs the hook. The path of that ancestor says how the agent was
// installed (npm, a conda environment, an editor's extension) and which copy ran.
package agentproc

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// maxAncestors bounds the walk. The agent is one to three levels up: a shell, and a wrapper script
// when an administrator adds one.
const maxAncestors = 8

// process is one process: the path of its program, "" when it cannot be read, its arguments, nil
// where they are not read, its parent, and whether its program's file has been replaced since it
// started (an upgrade while it runs), so that the file at that path is not the one running.
type process struct {
	executable string
	args       []string
	parent     int
	replaced   bool
}

// system is the process table and environment a search reads.
type system struct {
	inspect func(pid int) (process, bool)
	// codex lists this account's processes whose name begins with "codex".
	codex func() []int
	// environ is another process's environment, nil when it cannot be read.
	environ func(pid int) []string
	getenv  func(string) string
}

var live = system{inspect: inspect, codex: codexProcesses, environ: environ, getenv: os.Getenv}

// Agent is the agent that ran this hook.
type Agent struct {
	// Path is the path of the agent's program with symbolic links resolved, or of its script when an
	// interpreter runs it, or "" when it is not known.
	Path string
	// Extension is the editor extension's copy of the agent that a wrapper at Path was handed, "" when
	// none was: an extension can start a wrapper in its own copy's place, and then the copy says
	// which editor ran it.
	Extension string
	// launcher is the process that started the agent, or the wrapper script that did: the extension
	// host when an editor's extension ran it. 0 when not known.
	launcher int
	// Environments read the environment the agent was started with. There is one, this hook's own
	// (with what a wrapper script took out of it put back from the script's shell), except when a
	// Codex background server shared by several terminals ran the hook: its environment is that of
	// the terminal that first started it, so there is one for each terminal it could be working for.
	Environments []func(string) string
}

var (
	mu    sync.Mutex
	found = map[string]Agent{}
)

// Find is the agent of harness that ran this hook. A hook writes several events, so the answer is
// kept.
func Find(harness string) Agent {
	mu.Lock()
	defer mu.Unlock()
	agent, ok := found[harness]
	if !ok {
		agent = live.find(harness, os.Getppid())
		found[harness] = agent
	}
	return agent
}

func (s system) find(harness string, pid int) Agent {
	own := []func(string) string{s.getenv}
	var ancestors []int
	var child *process
	daemon := false
	for i := 0; i < maxAncestors && pid > 1; i++ {
		p, ok := s.inspect(pid)
		if !ok {
			break
		}
		ancestors = append(ancestors, pid)
		if !daemon {
			if path := s.program(harness, p); path != "" {
				if harness != asymptoteobserve.HarnessCodexCLI || !asymptoteobserve.IsCodexDaemon(path) {
					return Agent{Path: path, launcher: p.parent, Environments: own}
				}
				daemon = true
			} else if path, extension := wrapped(harness, p, child); path != "" {
				return Agent{Path: path, Extension: extension, launcher: p.parent, Environments: []func(string) string{s.beforeWrapper(pid)}}
			}
		}
		child = &p
		pid = p.parent
	}
	if daemon {
		return s.codexClient(ancestors)
	}
	return Agent{Environments: own}
}

// beforeWrapper is the agent's environment with what the wrapper script run by shell took out of it
// put back. A wrapper can clear the variables that name the editor whose terminal started it (an
// editor's git askpass helper is a credential it may not want the agent to have), and the shell's
// own environment is the terminal's. What the agent's environment holds wins.
func (s system) beforeWrapper(shell int) func(string) string {
	terminal := lookup(s.environ(shell))
	return func(key string) string {
		if value := s.getenv(key); value != "" {
			return value
		}
		return terminal(key)
	}
}

// program is the path of p's program, or of the script its interpreter runs, when p is harness's
// agent, and "" when it is not.
func (s system) program(harness string, p process) string {
	if filepath.IsAbs(p.executable) {
		// The path a program was started by can be a link (Homebrew's bin, ~/.local/bin); what it
		// points at names the install. Either may be the one with a recognizable name.
		resolved := resolve(p.executable)
		if asymptoteobserve.IsHarnessExecutable(harness, p.executable) || asymptoteobserve.IsHarnessExecutable(harness, resolved) {
			return resolved
		}
		if !isInterpreter(p.executable) {
			return ""
		}
		for _, arg := range p.args {
			if script := agentFile(harness, arg); asymptoteobserve.IsHarnessScript(harness, script) {
				return script
			}
		}
	}
	// Two agents do not show their program: one whose program this account may not read the path of
	// (a file it may run but not read, a process that made itself private), and one run by an
	// interpreter that replaced its arguments with a title, as Claude Code does with "claude". Both
	// still name themselves in their first argument.
	if len(p.args) == 0 || !asymptoteobserve.IsHarnessExecutable(harness, p.args[0]) {
		return ""
	}
	if filepath.IsAbs(p.args[0]) {
		return agentFile(harness, p.args[0])
	}
	if p.args[0] != filepath.Base(p.args[0]) {
		return "" // relative to a directory that is not known
	}
	if p.executable != "" {
		// The command npm installs beside the interpreter, as in a conda environment.
		if file := agentFile(harness, filepath.Join(filepath.Dir(p.executable), p.args[0])); file != "" {
			return file
		}
	}
	if harness == asymptoteobserve.HarnessClaudeCode && asymptoteobserve.IsClaudeExtensionEntrypoint(s.getenv("CLAUDE_CODE_ENTRYPOINT")) {
		return claudeExtension(p.executable)
	}
	// The name was looked up on the PATH the agent was started with, which the hook inherits.
	for _, dir := range filepath.SplitList(s.getenv("PATH")) {
		if !filepath.IsAbs(dir) {
			continue
		}
		candidate := filepath.Join(dir, p.args[0])
		if info, err := os.Stat(candidate); err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			continue
		}
		// The first match is the one that runs; one that is not the agent's own is a wrapper.
		return agentFile(harness, candidate)
	}
	return ""
}

// wrapped is the program of child when p is a shell running a script named for harness's agent and
// child is what the script started, as a conda environment's bin/claude starts a wrapped binary of
// another name. A shell or an interpreter below the script names no install. extension is an
// argument of either that is an editor extension's copy of the agent, which an extension hands the
// wrapper it starts in that copy's place.
func wrapped(harness string, p process, child *process) (path, extension string) {
	if child == nil || !isShell(p.executable) || !filepath.IsAbs(child.executable) || isShell(child.executable) || isInterpreter(child.executable) {
		return "", ""
	}
	script := shellScript(p.args)
	if !filepath.IsAbs(script) || !asymptoteobserve.IsHarnessExecutable(harness, script) && !asymptoteobserve.IsHarnessExecutable(harness, resolve(script)) {
		return "", ""
	}
	for _, arg := range append(slices.Clone(p.args), child.args...) {
		if filepath.IsAbs(arg) && asymptoteobserve.IsExtensionCopy(harness, arg) {
			extension = arg
			break
		}
	}
	return resolve(child.executable), extension
}

// shellScript is the script a shell's arguments run: the first that is not an option, and "" when
// the shell runs a command line instead (-c).
func shellScript(args []string) string {
	for _, arg := range args[min(1, len(args)):] {
		switch {
		case strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg, "c"):
			return ""
		case strings.HasPrefix(arg, "-"):
		default:
			return arg
		}
	}
	return ""
}

// agentFile is file with symbolic links resolved when it exists and is harness's program or script.
func agentFile(harness, file string) string {
	if !filepath.IsAbs(file) {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(file)
	if err != nil {
		return ""
	}
	for _, p := range []string{file, resolved} {
		if asymptoteobserve.IsHarnessScript(harness, p) || asymptoteobserve.IsHarnessExecutable(harness, p) && !isScript(resolved) {
			return resolved
		}
	}
	return ""
}

// isScript reports a file that begins with "#!": a wrapper named for the agent, not the agent.
func isScript(file string) bool {
	f, err := os.Open(file)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 2)
	n, _ := f.Read(head)
	return n == 2 && string(head) == "#!"
}

// claudeExtension is the script of the Claude Code extension installed beside the editor server
// whose interpreter runs it (~/.vscode-server/bin/<commit>/node), when exactly one is.
func claudeExtension(interpreter string) string {
	for dir := filepath.Dir(interpreter); interpreter != "" && dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		scripts, _ := filepath.Glob(filepath.Join(escapeGlob(dir), "extensions", "anthropic.claude-code-*", "resources", "claude-code", "cli.js"))
		switch len(scripts) {
		case 0:
		case 1:
			return resolve(scripts[0])
		default:
			return ""
		}
	}
	return ""
}

// escapeGlob is dir as a literal in a filepath.Glob pattern. Windows patterns have no escape, and
// its paths cannot hold * or ?.
func escapeGlob(dir string) string {
	if os.PathSeparator != '/' {
		return dir
	}
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`).Replace(dir)
}

// codexClient is the Codex the background server that ran the hook was working for. The server does
// not say, and it outlives the terminal that started it, so this reads the account's running Codex
// terminals: their program when all of them run the same one, and nothing when they do not.
func (s system) codexClient(ancestors []int) Agent {
	agent := Agent{}
	several := false
	for _, pid := range s.codex() {
		p, ok := s.inspect(pid)
		if !ok || !isCodexTerminal(p) {
			continue
		}
		path := s.program(asymptoteobserve.HarnessCodexCLI, p)
		if path == "" || asymptoteobserve.IsCodexDaemon(path) || asymptoteobserve.IsHarnessScript(asymptoteobserve.HarnessCodexCLI, path) {
			continue
		}
		several = several || agent.Path != "" && agent.Path != path
		agent.Path = path
		if slices.Contains(ancestors, pid) {
			agent.Environments = append(agent.Environments, s.getenv)
		} else {
			agent.Environments = append(agent.Environments, lookup(s.environ(pid)))
		}
	}
	if several {
		agent.Path = ""
	}
	return agent
}

// isCodexTerminal reports whether p could be a client of the background server: not one of the
// commands that run their own.
func isCodexTerminal(p process) bool {
	for _, arg := range p.args[min(1, len(p.args)):] {
		switch arg {
		case "app-server", "exec", "e", "mcp-server", "exec-server", "review":
			return false
		}
	}
	return true
}

func lookup(environ []string) func(string) string {
	return func(key string) string {
		for _, entry := range environ {
			if value, ok := strings.CutPrefix(entry, key+"="); ok {
				return value
			}
		}
		return ""
	}
}

// Runner is the program and arguments of the process that ran this hook: the nearest ancestor that
// is not a shell. The program is "" when it cannot be read.
func Runner() (executable string, args []string) {
	return live.runner(os.Getppid())
}

func (s system) runner(pid int) (string, []string) {
	for i := 0; i < maxAncestors && pid > 1; i++ {
		p, ok := s.inspect(pid)
		if !ok {
			return "", nil
		}
		if !isShell(p.executable) {
			return p.executable, p.args
		}
		pid = p.parent
	}
	return "", nil
}

func isShell(executable string) bool {
	switch programName(executable) {
	case "sh", "bash", "dash", "ash", "zsh", "ksh", "fish", "busybox", "cmd", "powershell", "pwsh":
		return true
	}
	return false
}

func isInterpreter(executable string) bool {
	switch programName(executable) {
	case "node", "nodejs", "bun", "deno":
		return true
	}
	return false
}

// programName is the name of the program at p, lower case and without .exe.
func programName(p string) string {
	return strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(p, `\`, "/"))), ".exe")
}

func resolve(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}
