package agentproc

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestFindTakesTheNearestAgent(t *testing.T) {
	root := t.TempDir()
	at := func(parts ...string) string { return filepath.Join(append([]string{root}, parts...)...) }
	tree := map[int]process{
		10: {executable: at("bin", "sh"), parent: 11},
		11: {executable: at("env", "bin", "codex"), parent: 12},
		12: {executable: at("bin", "node"), parent: 13},
		13: {executable: at("other", "claude"), parent: 14},
		14: {executable: at("outer", "codex"), parent: 1},
		20: {parent: 11},
		30: {executable: "claude", parent: 1}, // not an absolute path: names no install
		40: {executable: at("bin", "sh"), parent: 40},
	}
	s := testSystem(tree, nil)
	for _, tc := range []struct {
		harness string
		pid     int
		want    string
	}{
		{asymptoteobserve.HarnessCodexCLI, 10, at("env", "bin", "codex")},
		{asymptoteobserve.HarnessClaudeCode, 10, at("other", "claude")},
		{asymptoteobserve.HarnessCodexCLI, 20, at("env", "bin", "codex")},
		{asymptoteobserve.HarnessClaudeCode, 30, ""},
		{asymptoteobserve.HarnessClaudeCode, 40, ""},
		{asymptoteobserve.HarnessClaudeCode, 99, ""},
	} {
		if got := s.find(tc.harness, tc.pid).Path; got != tc.want {
			t.Errorf("find(%s, %d) = %q, want %q", tc.harness, tc.pid, got, tc.want)
		}
	}
}

// A conda or Micromamba environment's bin/claude or bin/codex can be a script that starts a binary
// of another name; the shell running the script says which process below it is the agent.
func TestFindNamesTheProgramAWrapperScriptStarts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("arguments are not read on Windows")
	}
	root := tempRoot(t)
	env := filepath.Join(root, "envs")
	claudeScript := writeFile(t, filepath.Join(env, "claude-env", "bin", "claude"), "#!/bin/bash")
	claudeBinary := writeFile(t, filepath.Join(env, "claude-env", "share", "wrap", "claude-code", "bin", "wrap-claude.2.1.355"), "elf")
	codexScript := writeFile(t, filepath.Join(env, "codex-env", "share", "wrap", "codex", "bin", "codex"), "#!/bin/bash")
	codexLink := filepath.Join(env, "codex-env", "bin", "codex")
	if err := os.MkdirAll(filepath.Dir(codexLink), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "share", "wrap", "codex", "bin", "codex"), codexLink); err != nil {
		t.Fatal(err)
	}
	codexBinary := writeFile(t, filepath.Join(filepath.Dir(codexScript), "wrap-codex"), "elf")
	other := writeFile(t, filepath.Join(env, "claude-env", "bin", "setup"), "#!/bin/bash")
	const bash = "/bin/bash"

	for name, tc := range map[string]struct {
		harness string
		agent   process
		shell   process
		want    string
	}{
		"claude script":     {asymptoteobserve.HarnessClaudeCode, process{executable: claudeBinary, args: []string{claudeBinary, "--settings", "{}"}}, process{executable: bash, args: []string{bash, "--norc", claudeScript}}, claudeBinary},
		"codex script link": {asymptoteobserve.HarnessCodexCLI, process{executable: codexBinary, args: []string{codexBinary, "-c", "x", "--no-daemon"}}, process{executable: bash, args: []string{bash, "--norc", codexLink}}, codexBinary},
		"unrelated script":  {asymptoteobserve.HarnessClaudeCode, process{executable: claudeBinary}, process{executable: bash, args: []string{bash, other}}, ""},
		"another agent":     {asymptoteobserve.HarnessCodexCLI, process{executable: claudeBinary}, process{executable: bash, args: []string{bash, claudeScript}}, ""},
		"a command line":    {asymptoteobserve.HarnessClaudeCode, process{executable: claudeBinary}, process{executable: bash, args: []string{bash, "-c", claudeScript}}, ""},
		"a relative script": {asymptoteobserve.HarnessClaudeCode, process{executable: claudeBinary}, process{executable: bash, args: []string{bash, "bin/claude"}}, ""},
		"a shell below":     {asymptoteobserve.HarnessClaudeCode, process{executable: "/bin/sh"}, process{executable: bash, args: []string{bash, claudeScript}}, ""},
		"an interpreter":    {asymptoteobserve.HarnessClaudeCode, process{executable: "/usr/bin/node", args: []string{"node", "server.js"}}, process{executable: bash, args: []string{bash, claudeScript}}, ""},
		"unreadable below":  {asymptoteobserve.HarnessClaudeCode, process{}, process{executable: bash, args: []string{bash, claudeScript}}, ""},
	} {
		tc.agent.parent, tc.shell.parent = 12, 1
		tree := map[int]process{10: {executable: "/bin/sh", parent: 11}, 11: tc.agent, 12: tc.shell}
		if got := testSystem(tree, nil).find(tc.harness, 10).Path; got != tc.want {
			t.Errorf("%s: found %q, want %q", name, got, tc.want)
		}
	}

	// The Claude Code extension over Remote SSH, set to start the environment's script in place of its
	// own copy, hands that copy to the script.
	server := filepath.Join(root, ".vscode-server")
	extensionCopy := writeFile(t, filepath.Join(server, "extensions", "anthropic.claude-code-2.1.358-linux-x64", "resources", "native-binary", "claude"), "elf")
	host := filepath.Join(server, "cli", "servers", "Stable-abc", "server", "node")
	for name, tc := range map[string]struct {
		shellArgs, agentArgs []string
		want                 string
	}{
		"handed to the script":  {[]string{bash, "--norc", claudeScript, extensionCopy, "--output-format", "stream-json"}, []string{claudeBinary, "--settings", "{}"}, extensionCopy},
		"handed to the program": {[]string{bash, "--norc", claudeScript}, []string{claudeBinary, extensionCopy}, extensionCopy},
		"another argument":      {[]string{bash, "--norc", claudeScript, filepath.Join(server, "extensions", "anthropic.claude-code-2.1.358-linux-x64", "package.json")}, []string{claudeBinary}, ""},
	} {
		tree := map[int]process{
			10: {executable: "/bin/sh", parent: 11},
			11: {executable: claudeBinary, args: tc.agentArgs, parent: 12},
			12: {executable: bash, args: tc.shellArgs, parent: 13},
			13: {executable: host, args: []string{host}, parent: 1},
		}
		agent := testSystem(tree, nil).find(asymptoteobserve.HarnessClaudeCode, 10)
		if agent.Path != claudeBinary || agent.Extension != tc.want {
			t.Errorf("%s: found %q through %q, want %q through %q", name, agent.Path, agent.Extension, claudeBinary, tc.want)
		}
	}

	// A wrapper that clears the variables naming the editor whose terminal started it: they are read
	// from the script's shell, and what the agent's own environment holds wins.
	tree := map[int]process{
		10: {executable: "/bin/sh", parent: 11},
		11: {executable: claudeBinary, args: []string{claudeBinary}, parent: 12},
		12: {executable: bash, args: []string{bash, "--norc", claudeScript}, parent: 1},
	}
	s := testSystem(tree, map[string]string{"TERM_PROGRAM": "vscode", "X": "agent"})
	s.environ = func(pid int) []string {
		if pid != 12 {
			t.Errorf("read the environment of %d, want the script's shell", pid)
			return nil
		}
		return []string{"VSCODE_GIT_ASKPASS_NODE=/home/me/.cursor-server/bin/abc/node", "X=terminal"}
	}
	agent := s.find(asymptoteobserve.HarnessClaudeCode, 10)
	if len(agent.Environments) != 1 {
		t.Fatalf("wrapper environments: %d", len(agent.Environments))
	}
	getenv := agent.Environments[0]
	if got := getenv("VSCODE_GIT_ASKPASS_NODE"); got != "/home/me/.cursor-server/bin/abc/node" {
		t.Errorf("variable the wrapper cleared: %q", got)
	}
	if got, want := getenv("TERM_PROGRAM")+","+getenv("X"), "vscode,agent"; got != want {
		t.Errorf("agent's own variables: %q, want %q", got, want)
	}
	if got := asymptoteobserve.LaunchFor(asymptoteobserve.HarnessClaudeCode, agent.Path, getenv).UserAgent; got == nil || got.Name != "Cursor" {
		t.Errorf("IDE terminal through a wrapper: %+v", got)
	}

	// An agent recognized by its own name nearer the hook still wins.
	near := writeFile(t, filepath.Join(root, "native", "claude"), "elf")
	tree = map[int]process{
		10: {executable: near, parent: 11},
		11: {executable: claudeBinary, parent: 12},
		12: {executable: bash, args: []string{bash, claudeScript}, parent: 1},
	}
	if got := testSystem(tree, nil).find(asymptoteobserve.HarnessClaudeCode, 10).Path; got != near {
		t.Errorf("nearest agent: found %q, want %q", got, near)
	}
}

func testSystem(tree map[int]process, env map[string]string) system {
	return system{
		inspect: func(pid int) (process, bool) { p, ok := tree[pid]; return p, ok },
		codex:   func() []int { return nil },
		environ: func(int) []string { return nil },
		getenv:  func(key string) string { return env[key] },
	}
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func tempRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// Claude Code run by Node replaces its arguments with the title "claude", so only the interpreter,
// the PATH and the editor's directories say which copy runs.
func TestFindNamesTheAgentAnInterpreterRuns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("arguments are not read on Windows")
	}
	root := tempRoot(t)
	const script = "lib/node_modules/@anthropic-ai/claude-code/cli.js"
	install := func(env string) (node, cli string) {
		node = writeFile(t, filepath.Join(root, env, "bin", "node"), "elf")
		cli = writeFile(t, filepath.Join(root, env, script), "#!/usr/bin/env node")
		if err := os.Symlink(filepath.Join("..", script), filepath.Join(root, env, "bin", "claude")); err != nil {
			t.Fatal(err)
		}
		return node, cli
	}
	condaNode, condaCLI := install("envs/agents")
	_, otherCLI := install("other")
	bareNode := writeFile(t, filepath.Join(root, "node", "bin", "node"), "elf")
	wrapper := filepath.Dir(writeFile(t, filepath.Join(root, "wrapper", "claude"), "#!/bin/sh"))
	server := filepath.Join(root, ".vscode-server")
	serverNode := writeFile(t, filepath.Join(server, "bin", "abc", "node"), "elf")
	extensionCLI := writeFile(t, filepath.Join(server, "extensions", "anthropic.claude-code-2.0.10", "resources", "claude-code", "cli.js"), "x")
	otherBin := filepath.Join(root, "other", "bin")
	extension := map[string]string{"CLAUDE_CODE_ENTRYPOINT": "claude-vscode", "PATH": otherBin}

	for name, tc := range map[string]struct {
		p    process
		env  map[string]string
		want string
	}{
		"script argument":             {process{executable: bareNode, args: []string{"node", condaCLI, "-p", "hi"}}, nil, condaCLI},
		"beside the interpreter":      {process{executable: condaNode, args: []string{"claude"}}, map[string]string{"PATH": otherBin}, condaCLI},
		"on PATH":                     {process{executable: bareNode, args: []string{"claude"}}, map[string]string{"PATH": filepath.Join(root, "none") + ":" + otherBin}, otherCLI},
		"a wrapper on PATH":           {process{executable: bareNode, args: []string{"claude"}}, map[string]string{"PATH": wrapper + ":" + otherBin}, ""},
		"editor extension":            {process{executable: serverNode, args: []string{"claude"}}, extension, extensionCLI},
		"another program":             {process{executable: condaNode, args: []string{"node", "server.js"}}, map[string]string{"PATH": otherBin}, ""},
		"handed the script by a tool": {process{executable: filepath.Join(root, "vim"), args: []string{"vim", condaCLI}}, nil, ""},
	} {
		tc.p.parent = 1
		if got := testSystem(map[int]process{10: tc.p}, tc.env).find(asymptoteobserve.HarnessClaudeCode, 10).Path; got != tc.want {
			t.Errorf("%s: found %q, want %q", name, got, tc.want)
		}
	}

	// Two versions of the extension: nothing says which one runs.
	writeFile(t, filepath.Join(server, "extensions", "anthropic.claude-code-2.0.11", "resources", "claude-code", "cli.js"), "x")
	tree := map[int]process{10: {executable: serverNode, args: []string{"claude"}, parent: 1}}
	if got := testSystem(tree, extension).find(asymptoteobserve.HarnessClaudeCode, 10).Path; got != "" {
		t.Errorf("two extensions: found %q", got)
	}
}

// A program whose path this account may not read still names itself in its first argument.
func TestFindNamesAnAgentWhoseProgramIsNotReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("arguments are not read on Windows")
	}
	root := tempRoot(t)
	codex := writeFile(t, filepath.Join(root, "envs", "agents", "bin", "codex"), "elf")
	env := map[string]string{"PATH": filepath.Dir(codex)}
	for arg, want := range map[string]string{codex: codex, "codex": codex, "./codex": "", "bash": "", filepath.Join(root, "gone", "codex"): ""} {
		tree := map[int]process{10: {args: []string{arg}, parent: 1}}
		if got := testSystem(tree, env).find(asymptoteobserve.HarnessCodexCLI, 10).Path; got != want {
			t.Errorf("first argument %q: found %q, want %q", arg, got, want)
		}
	}
}

// Codex terminals share one background server, a copy of whichever Codex started it, and it runs
// their hooks. The install is the terminal's.
func TestFindNamesTheCodexTerminalBehindTheServer(t *testing.T) {
	root := tempRoot(t)
	server := filepath.Join(root, ".codex", "packages", "app-server-daemon", "releases", "0.180.0-x86_64-unknown-linux-musl", "bin", "codex")
	npm := filepath.Join(root, "node_modules", "@openai", "codex-linux-x64", "vendor", "x86_64-unknown-linux-musl", "bin", "codex")
	conda := filepath.Join(root, "envs", "agents", "bin", "codex")
	tree := map[int]process{
		10: {executable: filepath.Join(root, "bin", "sh"), parent: 11},
		11: {executable: server, args: []string{server, "app-server", "--listen", "unix://"}, parent: 20},
		12: {executable: server, args: []string{server, "app-server", "daemon"}, parent: 1},
		20: {executable: npm, args: []string{npm}, parent: 21},
		21: {executable: filepath.Join(root, "bin", "bash"), parent: 1},
		30: {executable: npm, args: []string{npm, "resume"}, parent: 1},
		40: {executable: conda, args: []string{"codex"}, parent: 1},
		50: {executable: conda, args: []string{"codex", "exec", "hi"}, parent: 1},
	}
	for name, tc := range map[string]struct {
		running []int
		orphan  bool
		want    string
		terms   []string
	}{
		"the terminal that started it": {[]int{11, 12, 20}, false, npm, []string{"starter"}},
		"a later terminal":             {[]int{11, 12, 40}, true, conda, []string{"term40"}},
		"two of one install":           {[]int{20, 30}, false, npm, []string{"starter", "term30"}},
		"two installs":                 {[]int{20, 40}, false, "", []string{"starter", "term40"}},
		"beside a codex exec":          {[]int{20, 50}, false, npm, []string{"starter"}},
		"no terminal":                  {[]int{11, 12}, true, "", nil},
	} {
		s := testSystem(tree, map[string]string{"TERM_PROGRAM": "starter"})
		if tc.orphan {
			inspect := s.inspect
			s.inspect = func(pid int) (process, bool) {
				p, ok := inspect(pid)
				if pid == 11 {
					p.parent = 1
				}
				return p, ok
			}
		}
		s.codex = func() []int { return tc.running }
		s.environ = func(pid int) []string { return []string{"X=1", "TERM_PROGRAM=term" + strconv.Itoa(pid)} }
		agent := s.find(asymptoteobserve.HarnessCodexCLI, 10)
		var terms []string
		for _, getenv := range agent.Environments {
			terms = append(terms, getenv("TERM_PROGRAM"))
		}
		if agent.Path != tc.want || !slices.Equal(terms, tc.terms) {
			t.Errorf("%s: found %q started in %q, want %q in %q", name, agent.Path, terms, tc.want, tc.terms)
		}
	}
}

func TestRunnerPassesOverShells(t *testing.T) {
	tree := map[int]process{
		10: {executable: "/usr/bin/dash", parent: 11},
		11: {executable: "/bin/bash", parent: 12},
		12: {executable: "/opt/copilot", args: []string{"copilot", "-p"}, parent: 1},
		20: {parent: 12},
	}
	s := testSystem(tree, nil)
	if program, args := s.runner(10); program != "/opt/copilot" || len(args) != 2 {
		t.Errorf("runner = %q %q", program, args)
	}
	// An unreadable program may be the runner, so the walk does not go past it.
	if program, _ := s.runner(20); program != "" {
		t.Errorf("runner past an unreadable program = %q", program)
	}
}

func TestParseProcArgs(t *testing.T) {
	buf := append([]byte{2, 0, 0, 0}, "/opt/codex\x00\x00\x00codex\x00resume\x00TERM=xterm\x00A=b\x00\x00ptr\x00"...)
	executable, args, env := parseProcArgs(buf, true)
	if executable != "/opt/codex" || !slices.Equal(args, []string{"codex", "resume"}) || !slices.Equal(env, []string{"TERM=xterm", "A=b"}) {
		t.Errorf("parsed %q %q %q", executable, args, env)
	}
	if _, _, env := parseProcArgs(buf, false); env != nil {
		t.Errorf("environment read unasked: %q", env)
	}
	for _, short := range [][]byte{nil, {1, 0, 0, 0}, {9, 0, 0, 0, 'x'}} {
		parseProcArgs(short, true)
	}
}

// The real process table: this test binary, copied under an agent's name and started through a
// link, starts a child that looks for it.
func TestExecutableReadsTheRunningAgent(t *testing.T) {
	const role = "BEACON_TEST_AGENTPROC"
	switch os.Getenv(role) {
	case "child":
		os.Stdout.WriteString("found:" + Find(asymptoteobserve.HarnessCodexCLI).Path + "\n")
		return
	case "agent":
		runAs(t, os.Getenv(role+"_CHILD"), role+"=child")
		return
	}
	switch runtime.GOOS {
	case "linux", "darwin", "windows":
	default:
		t.Skip("no process lookup on this platform")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	name := "codex"
	if runtime.GOOS == "windows" {
		name = "codex.exe"
	}
	agent := filepath.Join(dir, "env", name)
	copyProgram(t, self, agent)
	start := agent
	if runtime.GOOS != "windows" {
		start = filepath.Join(dir, "agent-link")
		if err := os.Symlink(agent, start); err != nil {
			t.Fatal(err)
		}
	}
	out := runAs(t, start, role+"=agent", role+"_CHILD="+self)
	if !strings.Contains(out, "found:"+agent) {
		t.Fatalf("child found %q, want %q", out, agent)
	}
}

func runAs(t *testing.T, program string, env ...string) string {
	t.Helper()
	cmd := exec.Command(program, "-test.run=^TestExecutableReadsTheRunningAgent$")
	cmd.Env = append(os.Environ(), env...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v\n%s", program, err, out)
	}
	os.Stdout.Write(out)
	return string(out)
}

func copyProgram(t *testing.T, from, to string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// Every platform with an inspect of its own reads a process's arguments, which is how an agent an
// interpreter runs is recognized.
func TestInspectReadsArguments(t *testing.T) {
	switch runtime.GOOS {
	case "linux", "darwin", "windows":
	default:
		t.Skip("no inspect on this platform")
	}
	if os.Getenv("BEACON_TEST_WAIT") == "1" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	long := strings.Repeat("a", 6000)
	cmd := exec.Command(os.Args[0], "-test.run=^TestInspectReadsArguments$", "--", `C:\a b\cli.js`, `say "hi"`, long)
	cmd.Env = append(os.Environ(), "BEACON_TEST_WAIT=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close(); _ = cmd.Wait() }()
	p, ok := inspect(cmd.Process.Pid)
	if !ok || !slices.Equal(p.args, cmd.Args) {
		t.Fatalf("inspect args = %.300q, %v; want %.300q", p.args, ok, cmd.Args)
	}
}
