package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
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
