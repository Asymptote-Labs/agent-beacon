package hooks

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// claudeHookEcho turns a copy of this test binary into a stand-in for the hooks binary: it prints
// its arguments and standard input and exits 2, the code a hook blocks with.
const claudeHookEcho = "BEACON_TEST_CLAUDE_HOOK_ECHO"

func init() {
	if os.Getenv(claudeHookEcho) == "" {
		return
	}
	input, _ := io.ReadAll(os.Stdin)
	fmt.Printf("%s|%s", strings.Join(os.Args[1:], "|"), strings.TrimSpace(string(input)))
	os.Exit(2)
}

func setClaudeHooksOnWindows(t *testing.T, value bool) {
	t.Helper()
	prev := claudeHooksOnWindows
	claudeHooksOnWindows = value
	t.Cleanup(func() { claudeHooksOnWindows = prev })
}

func TestClaudeWindowsHookCommands(t *testing.T) {
	setClaudeHooksOnWindows(t, true)
	for name, tc := range map[string]struct{ binary, log, want, shell string }{
		"runs in both shells": {
			binary: `C:\Users\dev\.beacon\endpoint\hooks\beacon-hooks.exe`,
			log:    `C:\Users\dev\.beacon\endpoint\logs\runtime.jsonl`,
			want:   `C:/Users/dev/.beacon/endpoint/hooks/beacon-hooks.exe --platform claude --log 'C:\Users\dev\.beacon\endpoint\logs\runtime.jsonl' stop; exit $LASTEXITCODE`,
		},
		"a space needs PowerShell": {
			binary: `C:\Users\Dev One\beacon-hooks.exe`,
			log:    `C:\Users\Dev One\runtime.jsonl`,
			want:   `& 'C:\Users\Dev One\beacon-hooks.exe' --platform claude --log 'C:\Users\Dev One\runtime.jsonl' stop; exit $LASTEXITCODE`,
			shell:  "powershell",
		},
		"an apostrophe in the log needs PowerShell": {
			binary: `C:\beacon\beacon-hooks.exe`,
			log:    `C:\o'brien\runtime.jsonl`,
			want:   `& 'C:\beacon\beacon-hooks.exe' --platform claude --log 'C:\o''brien\runtime.jsonl' stop; exit $LASTEXITCODE`,
			shell:  "powershell",
		},
	} {
		t.Run(name, func(t *testing.T) {
			hook := claudeHookGroups(claudeHookShellFor(tc.binary, tc.log, ""))["Stop"][0].Hooks[0]
			if hook.Command != tc.want || hook.Shell != tc.shell {
				t.Fatalf("hook = %q shell %q\nwant   %q shell %q", hook.Command, hook.Shell, tc.want, tc.shell)
			}
			if !hookcmd.Runs(hook.Command, "claude", "stop") {
				t.Fatalf("Beacon does not recognise its own hook %q", hook.Command)
			}
			if got := hookcmd.FlagValue(hook.Command, "--log"); got != tc.log {
				t.Fatalf("--log = %q, want %q", got, tc.log)
			}
			if got := strings.ReplaceAll(hookcmd.Executable(hook.Command), "/", `\`); got != tc.binary {
				t.Fatalf("executable = %q, want %q", got, tc.binary)
			}
		})
	}
}

// The hooks an older version wrote for bash alone are reported, and a reinstall replaces them.
func TestClaudeHooksQuotedForBashNeedReinstallOnWindows(t *testing.T) {
	withoutHookExtensions(t)
	path := filepath.Join(t.TempDir(), "settings.json")
	const binary, log = `C:\Users\dev\beacon-hooks.exe`, `C:\Users\dev\runtime.jsonl`

	setClaudeHooksOnWindows(t, false)
	if err := installClaudeSettings(path, binary, log, ""); err != nil {
		t.Fatal(err)
	}
	if claudeShellNeedsReinstall(path) {
		t.Fatal("reported a POSIX hook outside Windows")
	}
	claudeHooksOnWindows = true
	if !claudeShellNeedsReinstall(path) {
		t.Fatal("did not report hooks PowerShell cannot run")
	}
	if err := installClaudeSettings(path, binary, log, ""); err != nil {
		t.Fatal(err)
	}
	if claudeShellNeedsReinstall(path) {
		t.Fatal("still reported after a reinstall")
	}
	settings, err := readSettingsHooks(path)
	if err != nil {
		t.Fatal(err)
	}
	if groups := settings.hooks["Stop"]; len(groups) != 1 {
		t.Fatalf("Stop has %d groups after a reinstall, want 1", len(groups))
	}
	if removed, err := removeClaudeEndpointHooks(path); err != nil || !removed {
		t.Fatalf("remove = %t, %v", removed, err)
	}
	if isClaudeInstalledAt(path) {
		t.Fatal("hooks left behind by the uninstall")
	}
}

// Claude Code on Windows runs hooks through Git Bash, or PowerShell when Git Bash is missing. Each
// command has to start the binary, hand it its arguments and standard input, and pass its exit
// code on in every shell Claude Code may pick for it.
func TestClaudeWindowsHooksRunInBothShells(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs Windows' own shells")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	shells := map[string][]string{"powershell": {"powershell.exe", "-NoProfile", "-NonInteractive", "-Command"}}
	// Not a PATH lookup, which can find WSL's bash.
	gitBash := filepath.Join(os.Getenv("ProgramFiles"), "Git", "bin", "bash.exe")
	if _, err := os.Stat(gitBash); err == nil {
		shells["bash"] = []string{gitBash, "-c"}
	} else {
		t.Logf("Git Bash not found at %s; testing PowerShell only", gitBash)
	}
	for _, dir := range []string{"plain", "with space"} {
		binary := filepath.Join(t.TempDir(), dir, "beacon-hooks.exe")
		if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(binary, program, 0o755); err != nil {
			t.Fatal(err)
		}
		const log = `C:\some dir\runtime.jsonl`
		hook := claudeHookGroups(claudeHookShellFor(binary, log, ""))["Stop"][0].Hooks[0]
		if (dir == "plain") != (hook.Shell == "") {
			t.Fatalf("%s: shell = %q for %q", dir, hook.Shell, hook.Command)
		}
		for name, argv := range shells {
			if hook.Shell != "" && hook.Shell != name {
				continue
			}
			t.Run(dir+" in "+name, func(t *testing.T) {
				cmd := exec.Command(argv[0], append(argv[1:len(argv):len(argv)], hook.Command)...)
				cmd.Env = append(os.Environ(), claudeHookEcho+"=1")
				cmd.Stdin = strings.NewReader(`{"a":1}`)
				out, _ := cmd.CombinedOutput()
				if want := "--platform|claude|--log|" + log + `|stop|{"a":1}`; strings.TrimSpace(string(out)) != want {
					t.Fatalf("%s\nprinted %q\nwant    %q", hook.Command, out, want)
				}
				if code := cmd.ProcessState.ExitCode(); code != 2 {
					t.Fatalf("exit code = %d, want the hook's 2", code)
				}
			})
		}
	}
}
