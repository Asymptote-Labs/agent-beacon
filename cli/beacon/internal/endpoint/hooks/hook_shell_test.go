package hooks

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

func setHooksOnWindows(t *testing.T, value bool) {
	t.Helper()
	prev := hooksOnWindows
	hooksOnWindows = value
	t.Cleanup(func() { hooksOnWindows = prev })
}

// windowsShellRuntimes are the targets checksWindowsShell covers, with the shells each command has
// to run in when no path needs quoting and when one does.
var windowsShellRuntimes = map[string]struct {
	install         func(path, binaryPath, logPath, configPath string) error
	remove          func(path string) (bool, error)
	plain, quoted   []string
	stop, stopSpace string
	shellField      string
}{
	"vscode": {
		install: installVSCodeHooks, remove: removeVSCodeEndpointHooks,
		plain: []string{"powershell"}, quoted: []string{"powershell"},
		stop:      `& 'C:\b\beacon-hooks.exe' --platform vscode --log 'C:\b\r.jsonl' stop; exit $LASTEXITCODE`,
		stopSpace: `& 'C:\b c\beacon-hooks.exe' --platform vscode --log 'C:\b c\r.jsonl' stop; exit $LASTEXITCODE`,
	},
	"dsh": {
		install: writeDshHooksFile,
		remove:  func(path string) (bool, error) { return true, os.Remove(path) },
		plain:   []string{"powershell"}, quoted: []string{"powershell"},
		stop:      `& 'C:\b\beacon-hooks.exe' --platform dsh --log 'C:\b\r.jsonl' stop; exit $LASTEXITCODE`,
		stopSpace: `& 'C:\b c\beacon-hooks.exe' --platform dsh --log 'C:\b c\r.jsonl' stop; exit $LASTEXITCODE`,
	},
	"qwen": {
		install: installQwenSettings, remove: removeQwenEndpointHooks,
		plain: []string{"powershell"}, quoted: []string{"powershell"}, shellField: "powershell",
		stop:      `& 'C:\b\beacon-hooks.exe' --platform qwen --log 'C:\b\r.jsonl' stop; exit $LASTEXITCODE`,
		stopSpace: `& 'C:\b c\beacon-hooks.exe' --platform qwen --log 'C:\b c\r.jsonl' stop; exit $LASTEXITCODE`,
	},
	"factory": {
		install: installFactorySettings, remove: removeFactoryEndpointHooks,
		plain: []string{"cmd"}, quoted: []string{"cmd"},
		stop:      `"C:\b\beacon-hooks.exe" --platform factory --log "C:\b\r.jsonl" stop`,
		stopSpace: `"C:\b c\beacon-hooks.exe" --platform factory --log "C:\b c\r.jsonl" stop`,
	},
	"kiro": {
		install: installKiroHooks, remove: removeKiroHooks,
		plain: []string{"cmd"}, quoted: []string{"cmd"},
		stop:      `"C:\b\beacon-hooks.exe" --platform kiro --log "C:\b\r.jsonl" stop`,
		stopSpace: `"C:\b c\beacon-hooks.exe" --platform kiro --log "C:\b c\r.jsonl" stop`,
	},
	"openhands": {
		install: installOpenHandsHooks, remove: removeOpenHandsHooks,
		plain: []string{"cmd"}, quoted: []string{"cmd"},
		stop:      `"C:\b\beacon-hooks.exe" --platform openhands --log "C:\b\r.jsonl" stop`,
		stopSpace: `"C:\b c\beacon-hooks.exe" --platform openhands --log "C:\b c\r.jsonl" stop`,
	},
	"devin-cli": {
		install: installDevinCLIHooks, remove: removeDevinCLIEndpointHooks,
		plain: []string{"cmd", "powershell", "bash"}, quoted: []string{"powershell"},
		stop:      `C:/b/beacon-hooks.exe --platform devin-cli --log C:/b/r.jsonl stop`,
		stopSpace: `& 'C:\b c\beacon-hooks.exe' --platform devin-cli --log 'C:\b c\r.jsonl' stop; exit $LASTEXITCODE`,
	},
	"devin-desktop": {
		install: installDevinDesktopHooks, remove: removeDevinDesktopEndpointHooks,
		plain: []string{"cmd", "powershell", "bash"}, quoted: []string{"powershell"},
		stop:      `C:/b/beacon-hooks.exe --platform devin-desktop --log C:/b/r.jsonl prompt-submit`,
		stopSpace: `& 'C:\b c\beacon-hooks.exe' --platform devin-desktop --log 'C:\b c\r.jsonl' prompt-submit; exit $LASTEXITCODE`,
	},
}

// installedHooks returns every hook entry in a hooks file, as the file has it.
func installedHooks(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var config any
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	var found []map[string]any
	var walk func(any)
	walk = func(value any) {
		switch value := value.(type) {
		case []any:
			for _, item := range value {
				walk(item)
			}
		case map[string]any:
			if _, ok := value["command"].(string); ok {
				found = append(found, value)
				return
			}
			for _, item := range value {
				walk(item)
			}
		}
	}
	walk(config)
	if len(found) == 0 {
		t.Fatalf("no hooks in %s", data)
	}
	return found
}

// windowsCommand is the command of an entry its runtime runs on Windows.
func windowsCommand(hook map[string]any) string {
	if command, _ := hook["powershell"].(string); command != "" {
		return command
	}
	return hook["command"].(string)
}

func TestWindowsHookCommands(t *testing.T) {
	withoutHookExtensions(t)
	setHooksOnWindows(t, true)
	for name, rt := range windowsShellRuntimes {
		for dir, want := range map[string]string{`C:\b`: rt.stop, `C:\b c`: rt.stopSpace} {
			t.Run(name+" in "+dir, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "hooks.json")
				if err := rt.install(path, dir+`\beacon-hooks.exe`, dir+`\r.jsonl`, ""); err != nil {
					t.Fatal(err)
				}
				if !hookFilesWriteTo(path, dir+`\r.jsonl`) {
					t.Error("the installed hooks do not read as writing to their log")
				}
				seen := false
				for _, hook := range installedHooks(t, path) {
					command := windowsCommand(hook)
					seen = seen || command == want
					if !hookcmd.IsEndpointHook(command, name) {
						t.Errorf("Beacon does not recognise its own hook %q", command)
					}
					if got := strings.ReplaceAll(hookcmd.FlagValue(command, "--log"), "/", `\`); got != dir+`\r.jsonl` {
						t.Errorf("--log = %q in %q", got, command)
					}
					field, _ := hook["shell"].(string)
					if wantField := rt.shellField; field != wantField && !(name == "devin-cli" && dir == `C:\b c` && field == "powershell") {
						t.Errorf("shell = %q, want %q", field, wantField)
					}
				}
				if !seen {
					t.Errorf("no hook is %q in %v", want, installedHooks(t, path))
				}
			})
		}
	}
}

// Hooks an older version quoted for bash are reported, and a reinstall replaces them all.
func TestHooksQuotedForBashNeedReinstallOnWindows(t *testing.T) {
	withoutHookExtensions(t)
	for name, rt := range windowsShellRuntimes {
		for _, dir := range []string{`C:\b`, `C:\b c`} {
			t.Run(name+" in "+dir, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "hooks.json")
				install := func() {
					t.Helper()
					if err := rt.install(path, dir+`\beacon-hooks.exe`, dir+`\r.jsonl`, ""); err != nil {
						t.Fatal(err)
					}
				}
				setHooksOnWindows(t, false)
				install()
				before := len(installedHooks(t, path))
				if quotedForBash(path, name) {
					t.Fatal("reported a POSIX hook outside Windows")
				}
				hooksOnWindows = true
				if !quotedForBash(path, name) {
					t.Fatal("did not report hooks this runtime cannot run on Windows")
				}
				install()
				if quotedForBash(path, name) {
					t.Fatalf("still reported after a reinstall: %v", installedHooks(t, path))
				}
				if after := len(installedHooks(t, path)); after != before {
					t.Fatalf("%d hooks after a reinstall, want %d", after, before)
				}
				if removed, err := rt.remove(path); err != nil || !removed {
					t.Fatalf("remove = %t, %v", removed, err)
				}
				if data, err := os.ReadFile(path); err == nil && strings.Contains(string(data), "beacon-hooks") {
					t.Fatalf("hooks left behind by the uninstall: %s", data)
				}
			})
		}
	}
}

func TestTargetStatusReportsHooksQuotedForBash(t *testing.T) {
	setHooksOnWindows(t, true)
	path := filepath.Join(t.TempDir(), "hooks.json")
	for command, want := range map[string]bool{
		`'C:\b\beacon-hooks.exe' --platform kiro --log 'C:\b\r.jsonl' stop`: true,
		`"C:\b\beacon-hooks.exe" --platform kiro --log "C:\b\r.jsonl" stop`: false,
		`'C:\tools\mine.exe' --platform kiro --log 'C:\b\r.jsonl' stop`:     false,
	} {
		data, err := json.Marshal(map[string]any{"hooks": []any{map[string]any{"action": map[string]any{"command": command}}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		target := checksWindowsShell(Target{Name: "kiro", Label: "Kiro hooks", Status: func(RuntimeOptions) TargetStatus {
			return TargetStatus{Installed: true, Path: path}
		}})
		if got := target.Status(RuntimeOptions{}); got.NeedsReinstall != want {
			t.Errorf("%s: NeedsReinstall = %t, want %t", command, got.NeedsReinstall, want)
		}
		// The same hooks under a name an older version gave the platform.
		target = checksWindowsShell(Target{Name: "renamed", Status: func(RuntimeOptions) TargetStatus {
			return TargetStatus{Installed: true, Path: path}
		}}, "kiro")
		if got := target.Status(RuntimeOptions{}); got.NeedsReinstall != want {
			t.Errorf("%s as a legacy platform: NeedsReinstall = %t, want %t", command, got.NeedsReinstall, want)
		}
	}
	for name := range windowsShellRuntimes {
		if _, ok := LookupTarget(name); !ok {
			t.Errorf("%s is not a target", name)
		}
	}
}

// A person's own Cascade hooks keep the keys Beacon does not model.
func TestDevinDesktopInstallKeepsTheKeysOfOtherHooks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	const own = `{"hooks":{"pre_user_prompt":[{"powershell":"./mine.ps1","working_directory":"C:\\w"}]}}`
	if err := os.WriteFile(path, []byte(own), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installDevinDesktopHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := removeDevinDesktopEndpointHooks(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(own), &want); err != nil {
		t.Fatal(err)
	}
	gotJSON, _ := json.Marshal(got)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("file = %s\nwant   %s", gotJSON, wantJSON)
	}
}

// Every command Beacon installs has to start the binary, hand it its arguments and standard input,
// and pass its exit code on, in the shell its runtime runs hooks with on Windows.
func TestWindowsHooksRunInTheirRuntimesShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs Windows' own shells")
	}
	withoutHookExtensions(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	// Not a PATH lookup, which can find WSL's bash.
	gitBash := filepath.Join(os.Getenv("ProgramFiles"), "Git", "bin", "bash.exe")
	_, noGitBash := os.Stat(gitBash)
	for _, dir := range []string{"plain", "with space"} {
		binary := filepath.Join(t.TempDir(), dir, "beacon-hooks.exe")
		if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(binary, program, 0o755); err != nil {
			t.Fatal(err)
		}
		log := filepath.Join(filepath.Dir(binary), "runtime.jsonl")
		for name, rt := range windowsShellRuntimes {
			path := filepath.Join(t.TempDir(), "hooks.json")
			if err := rt.install(path, binary, log, ""); err != nil {
				t.Fatal(err)
			}
			command := windowsCommand(installedHooks(t, path)[0])
			fields := hookcmd.Fields(command)
			shells := rt.plain
			if dir != "plain" {
				shells = rt.quoted
			}
			for _, shell := range shells {
				t.Run(name+" "+dir+" in "+shell, func(t *testing.T) {
					var cmd *exec.Cmd
					switch shell {
					case "cmd":
						// As Node's and Python's shell: true run it.
						cmd = cmdExeCommand(command)
					case "powershell":
						cmd = exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command)
					case "bash":
						if noGitBash != nil {
							t.Skip("Git Bash is not installed")
						}
						cmd = exec.Command(gitBash, "-c", command)
					}
					cmd.Env = append(os.Environ(), claudeHookEcho+"=1")
					cmd.Stdin = strings.NewReader(`{"a":1}`)
					out, _ := cmd.CombinedOutput()
					want := "--platform|" + name + "|--log|" + log + "|" + fields[len(fields)-1] + `|{"a":1}`
					if got := strings.ReplaceAll(strings.TrimSpace(string(out)), "/", `\`); got != want {
						t.Fatalf("%s\nprinted %q\nwant    %q", command, out, want)
					}
					// PowerShell alone turns a program's failure into 1. The command that has to run in
					// all three shells cannot say `exit $LASTEXITCODE`, so there only failure is certain.
					code := cmd.ProcessState.ExitCode()
					if code != 2 && !(code == 1 && shell == "powershell" && len(shells) > 1) {
						t.Fatalf("exit code = %d, want the hook's 2", code)
					}
				})
			}
		}
	}
}
