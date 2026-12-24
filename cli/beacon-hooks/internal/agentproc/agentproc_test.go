package agentproc

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestFindTakesTheNearestAgent(t *testing.T) {
	root := t.TempDir()
	at := func(parts ...string) string { return filepath.Join(append([]string{root}, parts...)...) }
	tree := map[int]process{
		10: {at("bin", "sh"), 11},
		11: {at("env", "bin", "codex"), 12},
		12: {at("bin", "node"), 13},
		13: {at("other", "claude"), 14},
		14: {at("outer", "codex"), 1},
		20: {"", 11},
		30: {"claude", 1}, // not an absolute path: names no install
		40: {at("bin", "sh"), 40},
	}
	lookup := func(pid int) (process, bool) { p, ok := tree[pid]; return p, ok }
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
		if got := find(tc.harness, tc.pid, lookup); got != tc.want {
			t.Errorf("find(%s, %d) = %q, want %q", tc.harness, tc.pid, got, tc.want)
		}
	}
}

// The real process table: this test binary, copied under an agent's name and started through a
// link, starts a child that looks for it.
func TestExecutableReadsTheRunningAgent(t *testing.T) {
	const role = "BEACON_TEST_AGENTPROC"
	switch os.Getenv(role) {
	case "child":
		os.Stdout.WriteString("found:" + Executable(asymptoteobserve.HarnessCodexCLI) + "\n")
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
