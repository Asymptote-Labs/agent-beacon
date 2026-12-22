package hooks

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInstallClaudeStatusLineLeavesAnExistingCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	existing := "{\n  \"theme\": \"dark\",\n  \"statusLine\": {\"type\": \"command\", \"command\": \"my-status\"},\n  \"hooks\": {\"Stop\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"echo keep\"}]}]}\n}\n"
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := InstallClaudeStatusLine(path, "/usr/local/bin/beacon")
	if err != nil {
		t.Fatal(err)
	}
	if result.Changed {
		t.Fatal("install changed a settings file that already had a statusLine")
	}
	if !strings.Contains(result.Message, "left it unchanged") {
		t.Fatalf("message = %q", result.Message)
	}
	if !strings.Contains(result.Message, `printf '%s' "$input"`) {
		t.Fatalf("hint does not forward the status JSON: %q", result.Message)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != existing {
		t.Fatalf("settings changed:\n%s", got)
	}
}

func TestInstallAndUninstallClaudeStatusLine(t *testing.T) {
	setHooksOnWindows(t, false) // checks the POSIX commands
	dir := t.TempDir()
	path := filepath.Join(dir, ".claude", "settings.json")
	existing := `{"theme":"dark","hooks":{"Stop":[{"hooks":[{"type":"command","command":"echo keep"}]}]}}`
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := `/tmp/it's/beacon`
	result, err := InstallClaudeStatusLine(path, exe)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Changed {
		t.Fatalf("install did not write: %+v", result)
	}
	var doc map[string]any
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("settings json: %v\n%s", err, data)
	}
	if doc["theme"] != "dark" {
		t.Fatalf("theme = %v", doc["theme"])
	}
	status, _ := doc["statusLine"].(map[string]any)
	command, _ := status["command"].(string)
	if !isBeaconStatusline(command, exe) {
		t.Fatalf("command = %q", command)
	}
	if !strings.Contains(string(data), "echo keep") {
		t.Fatalf("user hook was dropped:\n%s", data)
	}
	again, err := InstallClaudeStatusLine(path, exe)
	if err != nil {
		t.Fatal(err)
	}
	if again.Changed {
		t.Fatal("second install rewrote an existing Beacon statusLine")
	}

	removed, err := UninstallClaudeStatusLine(path, exe)
	if err != nil {
		t.Fatal(err)
	}
	if !removed.Changed {
		t.Fatal("uninstall did not remove Beacon's statusLine")
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "statusLine") {
		t.Fatalf("statusLine still present:\n%s", data)
	}
	if !strings.Contains(string(data), "echo keep") || !strings.Contains(string(data), "dark") {
		t.Fatalf("uninstall dropped other settings:\n%s", data)
	}
}

func TestUninstallClaudeStatusLineLeavesAForeignCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	body := `{"statusLine":{"type":"command","command":"my-status"}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := UninstallClaudeStatusLine(path, "/usr/local/bin/beacon")
	if err != nil {
		t.Fatal(err)
	}
	if result.Changed {
		t.Fatal("uninstall removed a statusLine it did not write")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != body {
		t.Fatalf("settings = %s", got)
	}
}

func TestStatuslineCommandRoundTrip(t *testing.T) {
	command := hookCommandQuote(`/tmp/it's/beacon`) + " statusline"
	if !isBeaconStatusline(command, `/tmp/it's/beacon`) {
		t.Fatalf("not recognized: %s", command)
	}
	if isBeaconStatusline(command+" --extra", `/tmp/it's/beacon`) {
		t.Fatal("a command with extra arguments was treated as Beacon's")
	}
}

func TestClaudeStatusLineOnWindows(t *testing.T) {
	for exe, want := range map[string]string{
		`C:\b\beacon.exe`:   `C:/b/beacon.exe statusline`,
		`C:\b c\beacon.exe`: `powershell -NoProfile -Command "& 'C:/b c/beacon.exe' statusline"`,
	} {
		path := filepath.Join(t.TempDir(), "settings.json")
		command := func() string {
			t.Helper()
			settings, err := readSettingsHooks(path)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := statusLineCommand(settings.values["statusLine"])
			return got
		}
		// The command an older version wrote runs in Git Bash alone; an install rewrites it.
		setHooksOnWindows(t, false)
		if _, err := InstallClaudeStatusLine(path, exe); err != nil {
			t.Fatal(err)
		}
		hooksOnWindows = true
		// The old command's path has backslashes, which only Windows splits on; the name still ends it.
		if result, err := InstallClaudeStatusLine(path, exe); err != nil || !result.Changed || command() != want {
			t.Fatalf("install = %+v, %v; command %q, want %q", result, err, command(), want)
		}
		if result, err := InstallClaudeStatusLine(path, exe); err != nil || result.Changed {
			t.Fatalf("second install = %+v, %v", result, err)
		}
		if result, err := UninstallClaudeStatusLine(path, exe); err != nil || !result.Changed || command() != "" {
			t.Fatalf("uninstall = %+v, %v; command %q", result, err, command())
		}
	}
}

// Both shells expand `$` inside double quotes, so such a path keeps the form Git Bash runs.
func TestClaudeStatusLineOnWindowsKeepsADollarPathLiteral(t *testing.T) {
	setHooksOnWindows(t, true)
	path, exe := filepath.Join(t.TempDir(), "settings.json"), `C:\a$b\beacon.exe`
	if got, want := beaconStatuslineCommand(exe), `'C:\a$b\beacon.exe' statusline`; got != want {
		t.Fatalf("command = %q, want %q", got, want)
	}
	for i, want := range []bool{true, false} {
		if result, err := InstallClaudeStatusLine(path, exe); err != nil || result.Changed != want {
			t.Fatalf("install %d = %+v, %v; want changed %t", i, result, err, want)
		}
	}
}

func TestClaudeStatusLineRunsInBothWindowsShells(t *testing.T) {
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
	for _, dir := range []string{"plain", "with space"} {
		binary := filepath.Join(t.TempDir(), dir, "beacon.exe")
		if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(binary, program, 0o755); err != nil {
			t.Fatal(err)
		}
		command := beaconStatuslineCommand(binary)
		for _, argv := range [][]string{
			{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command"},
			{filepath.Join(os.Getenv("ProgramFiles"), "Git", "bin", "bash.exe"), "-c"},
		} {
			t.Run(dir+" in "+filepath.Base(argv[0]), func(t *testing.T) {
				if _, err := exec.LookPath(argv[0]); err != nil {
					t.Skip(err)
				}
				cmd := exec.Command(argv[0], append(argv[1:len(argv):len(argv)], command)...)
				cmd.Env = append(os.Environ(), claudeHookEcho+"=1")
				cmd.Stdin = strings.NewReader(`{"a":1}`)
				out, _ := cmd.CombinedOutput()
				if got := strings.TrimSpace(string(out)); got != `statusline|{"a":1}` {
					t.Fatalf("%s printed %q", command, got)
				}
			})
		}
	}
}
