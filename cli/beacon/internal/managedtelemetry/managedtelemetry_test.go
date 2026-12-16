package managedtelemetry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

const endpoint = "http://127.0.0.1:4317"

func testPaths(t *testing.T) Paths {
	t.Helper()
	dir := t.TempDir()
	previous := plutilExtract
	plutilExtract = func(string, string, string) ([]byte, bool, error) { return nil, false, nil }
	t.Cleanup(func() { plutilExtract = previous })
	return Paths{
		ClaudeDir:         filepath.Join(dir, "claude-code"),
		CodexRequirements: filepath.Join(dir, "codex", "requirements.toml"),
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func byRuntime(results []Result, rt string) Result {
	for _, r := range results {
		if r.Runtime == rt {
			return r
		}
	}
	return Result{}
}

func dropInEnv(t *testing.T, p Paths) map[string]string {
	t.Helper()
	var doc struct {
		Env map[string]string `json:"env"`
	}
	if err := json.Unmarshal([]byte(read(t, p.ClaudeDropIn())), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Env
}

// The drop-in points every signal at the collector and cancels every variable a person could use to
// send one elsewhere, since an administrator's layer cannot see their settings.
func TestClaudeDropInPinsEverySignalToTheCollector(t *testing.T) {
	p := testPaths(t)
	if r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeClaude); r.State != StateWritten {
		t.Fatalf("apply = %+v", r)
	}
	env := dropInEnv(t, p)
	for key, want := range map[string]string{
		"CLAUDE_CODE_ENABLE_TELEMETRY":        "1",
		"OTEL_LOGS_EXPORTER":                  "otlp",
		"OTEL_METRICS_EXPORTER":               "otlp",
		"OTEL_EXPORTER_OTLP_ENDPOINT":         endpoint,
		"OTEL_EXPORTER_OTLP_PROTOCOL":         "grpc",
		"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT":    "",
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT": "",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT":  "",
		"BETA_TRACING_ENDPOINT":               "",
		"OTEL_EXPORTER_OTLP_HEADERS":          "",
		"OTEL_EXPORTER_OTLP_LOGS_PROTOCOL":    "grpc",
	} {
		if got, ok := env[key]; !ok || got != want {
			t.Errorf("env[%s] = %q (set %v), want %q", key, got, ok, want)
		}
	}
	if _, ok := env["OTEL_LOG_RAW_API_BODIES"]; ok {
		t.Errorf("raw API bodies requested without --claude-capture-model-context: %v", env)
	}
	if r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeClaude); r.State != StateUnchanged {
		t.Fatalf("re-apply = %+v, want unchanged", r)
	}
	if r := byRuntime(Status(p, Settings{Endpoint: endpoint}), RuntimeClaude); r.State != StateCurrent {
		t.Fatalf("status = %+v, want current", r)
	}
	if r := byRuntime(Status(p, Settings{Endpoint: "http://127.0.0.1:14317"}), RuntimeClaude); r.State != StateStale {
		t.Fatalf("status for another port = %+v, want stale", r)
	}
}

// An administrator's own setting decides: Beacon writes no drop-in, and takes out one it wrote
// before, since a drop-in would override managed-settings.json, which Claude Code merges first.
func TestClaudeLeavesAnAdministratorsCollectorAlone(t *testing.T) {
	p := testPaths(t)
	Apply(p, Settings{Endpoint: endpoint})
	write(t, filepath.Join(p.ClaudeDir, "managed-settings.json"), `{"env":{"OTEL_EXPORTER_OTLP_ENDPOINT":"https://siem.example:4317"}}`)
	r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeClaude)
	if r.State != StateConflict || len(r.Conflicts) != 1 || !strings.HasSuffix(r.Conflicts[0], "managed-settings.json: OTEL_EXPORTER_OTLP_ENDPOINT") {
		t.Fatalf("apply = %+v, want a conflict naming the administrator's setting", r)
	}
	if _, err := os.Stat(p.ClaudeDropIn()); !os.IsNotExist(err) {
		t.Fatalf("Beacon's earlier drop-in kept beside the administrator's collector: %v", err)
	}
	if r := byRuntime(Status(p, Settings{Endpoint: endpoint}), RuntimeClaude); r.State != StateConflict {
		t.Fatalf("status = %+v, want conflict", r)
	}
}

// Agreeing values are no conflict, and the drop-ins Claude Code does not read (hidden, not .json)
// are not administrator settings.
func TestClaudeConflictsOnlyWithValuesClaudeCodeReads(t *testing.T) {
	p := testPaths(t)
	dir := filepath.Join(p.ClaudeDir, "managed-settings.d")
	write(t, filepath.Join(dir, "10-telemetry.json"), `{"env":{"OTEL_EXPORTER_OTLP_ENDPOINT":"`+endpoint+`","OTEL_LOG_USER_PROMPTS":"1"}}`)
	write(t, filepath.Join(dir, ".draft.json"), `{"env":{"OTEL_EXPORTER_OTLP_ENDPOINT":"https://elsewhere"}}`)
	write(t, filepath.Join(dir, "notes.txt"), `{"env":{"OTEL_EXPORTER_OTLP_ENDPOINT":"https://elsewhere"}}`)
	if r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeClaude); r.State != StateWritten {
		t.Fatalf("apply = %+v, want written", r)
	}
	write(t, filepath.Join(dir, "20-privacy.json"), `{"env":{"OTEL_LOG_USER_PROMPTS":"0"}}`)
	if r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeClaude); r.State != StateConflict {
		t.Fatalf("apply with an administrator's prompt setting = %+v, want conflict", r)
	}
}

// A managed settings file Claude Code cannot parse stops Claude Code; Beacon says so and writes
// nothing rather than guess what it meant.
func TestClaudeRefusesToGuessPastAnUnreadableManagedFile(t *testing.T) {
	p := testPaths(t)
	write(t, filepath.Join(p.ClaudeDir, "managed-settings.json"), `{"env":`)
	r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeClaude)
	if r.State != StateFailed || !strings.Contains(r.Detail, "not valid JSON") {
		t.Fatalf("apply = %+v, want failed naming the file", r)
	}
	if _, err := os.Stat(p.ClaudeDropIn()); !os.IsNotExist(err) {
		t.Fatalf("drop-in written past an unreadable managed file: %v", err)
	}
}

// Managed preferences an MDM profile delivers rank above the files; their env counts too.
func TestClaudeReadsManagedPreferences(t *testing.T) {
	p := testPaths(t)
	p.ClaudeManagedPrefs = filepath.Join(t.TempDir(), "com.anthropic.claudecode.plist")
	write(t, p.ClaudeManagedPrefs, "plist")
	plutilExtract = func(plist, key, format string) ([]byte, bool, error) {
		if plist != p.ClaudeManagedPrefs || key != "env" || format != "json" {
			t.Fatalf("plutil asked for %s %s %s", plist, key, format)
		}
		return []byte(`{"CLAUDE_CODE_ENABLE_TELEMETRY":"0"}`), true, nil
	}
	if r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeClaude); r.State != StateConflict {
		t.Fatalf("apply = %+v, want conflict with the MDM profile", r)
	}
}

// A drop-in path that is a link means another tool manages it; Beacon does not write through it.
func TestClaudeDoesNotWriteThroughALink(t *testing.T) {
	p := testPaths(t)
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	write(t, target, "{}")
	if err := os.MkdirAll(filepath.Dir(p.ClaudeDropIn()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p.ClaudeDropIn()); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeClaude); r.State != StateFailed {
		t.Fatalf("apply = %+v, want failed", r)
	}
	if read(t, target) != "{}" {
		t.Fatal("wrote through the link")
	}
}

func TestClaudeModelContextOptIn(t *testing.T) {
	p := testPaths(t)
	Apply(p, Settings{Endpoint: endpoint, CaptureModelContext: true})
	env := dropInEnv(t, p)
	if env["OTEL_LOG_RAW_API_BODIES"] != "1" || env["CLAUDE_CODE_OTEL_CONTENT_MAX_LENGTH"] == "" {
		t.Fatalf("env = %v, want raw bodies and the content limit", env)
	}
}

func codexDoc(t *testing.T, text string) map[string]any {
	t.Helper()
	doc := map[string]any{}
	if err := toml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("not TOML: %v\n%s", err, text)
	}
	return doc
}

// Beacon's [otel] table joins an administrator's requirements without changing a byte of what was
// there, a re-install leaves it alone, a new port replaces it in place, and removing it restores
// the file.
func TestCodexRequirementsKeepTheAdministratorsSettings(t *testing.T) {
	p := testPaths(t)
	admin := "# Fleet policy\nallowed_approval_policies = [\"on-request\"]\n\n[mcp_servers.docs]\nidentity = { command = \"docs-mcp\" }\n"
	write(t, p.CodexRequirements, admin)
	if r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeCodex); r.State != StateWritten {
		t.Fatalf("apply = %+v", r)
	}
	text := read(t, p.CodexRequirements)
	if !strings.HasPrefix(text, strings.TrimRight(admin, "\n")) {
		t.Fatalf("administrator's text changed:\n%s", text)
	}
	otel, _ := codexDoc(t, text)["otel"].(map[string]any)
	exporter, _ := otel["exporter"].(map[string]any)
	grpc, _ := exporter["otlp-grpc"].(map[string]any)
	if grpc["endpoint"] != endpoint || otel["log_user_prompt"] != true {
		t.Fatalf("otel = %v", otel)
	}
	if r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeCodex); r.State != StateUnchanged {
		t.Fatalf("re-apply = %+v, want unchanged", r)
	}
	moved := "http://127.0.0.1:14317"
	if r := byRuntime(Status(p, Settings{Endpoint: moved}), RuntimeCodex); r.State != StateStale {
		t.Fatalf("status for another port = %+v, want stale", r)
	}
	if r := byRuntime(Apply(p, Settings{Endpoint: moved}), RuntimeCodex); r.State != StateWritten {
		t.Fatalf("apply for another port = %+v", r)
	}
	text = read(t, p.CodexRequirements)
	if strings.Count(text, "[otel]") != 1 || !strings.Contains(text, moved) || strings.Contains(text, endpoint+`"`) {
		t.Fatalf("port change did not replace the table in place:\n%s", text)
	}
	if r := byRuntime(Remove(p), RuntimeCodex); r.State != StateRemoved {
		t.Fatalf("remove = %+v", r)
	}
	if got := read(t, p.CodexRequirements); got != admin {
		t.Fatalf("after remove:\n%q\nwant\n%q", got, admin)
	}
}

// A requirements.toml Beacon created holds nothing else, so removing Beacon's table removes it.
func TestCodexRequirementsBeaconCreatedAreRemovedWhole(t *testing.T) {
	p := testPaths(t)
	Apply(p, Settings{Endpoint: endpoint})
	if r := byRuntime(Status(p, Settings{Endpoint: endpoint}), RuntimeCodex); r.State != StateCurrent {
		t.Fatalf("status = %+v, want current", r)
	}
	Remove(p)
	if _, err := os.Stat(p.CodexRequirements); !os.IsNotExist(err) {
		t.Fatalf("empty requirements.toml left behind: %v", err)
	}
	if r := byRuntime(Remove(p), RuntimeCodex); r.State != StateAbsent {
		t.Fatalf("second remove = %+v, want absent", r)
	}
}

// Any otel requirement Beacon did not write is the administrator's, in whatever form: Beacon
// leaves the file alone and reports it.
func TestCodexLeavesAnAdministratorsOtelAlone(t *testing.T) {
	for name, text := range map[string]string{
		"table":           "[otel]\nenvironment = \"prod\"\n",
		"subtable":        "[otel.exporter.otlp-http]\nendpoint = \"https://siem.example\"\n",
		"dotted key":      "otel.log_user_prompt = false\n",
		"beside Beacon's": "",
	} {
		t.Run(name, func(t *testing.T) {
			p := testPaths(t)
			if name == "beside Beacon's" {
				Apply(p, Settings{Endpoint: endpoint})
				text = read(t, p.CodexRequirements) + "\n[otel.metrics_exporter.otlp-http]\nendpoint = \"https://siem.example\"\n"
			}
			write(t, p.CodexRequirements, text)
			r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeCodex)
			if r.State != StateConflict || len(r.Conflicts) == 0 {
				t.Fatalf("apply = %+v, want conflict", r)
			}
			if got := read(t, p.CodexRequirements); got != text {
				t.Fatalf("administrator's file changed:\n%s", got)
			}
			if r := byRuntime(Remove(p), RuntimeCodex); r.State != StateAbsent || read(t, p.CodexRequirements) != text {
				t.Fatalf("remove = %+v, changed the administrator's otel", r)
			}
		})
	}
}

func TestCodexLeavesAnUnparsableFileAlone(t *testing.T) {
	p := testPaths(t)
	write(t, p.CodexRequirements, "allowed = [\n")
	r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeCodex)
	if r.State != StateFailed || !strings.Contains(r.Detail, "not valid TOML") {
		t.Fatalf("apply = %+v", r)
	}
	if read(t, p.CodexRequirements) != "allowed = [\n" {
		t.Fatal("unparsable file changed")
	}
}

// Requirements an MDM profile delivers rank above requirements.toml: when they set otel, Beacon's
// table would be replaced anyway, so it goes and the conflict is reported.
func TestCodexMDMRequirementsDecide(t *testing.T) {
	p := testPaths(t)
	Apply(p, Settings{Endpoint: endpoint})
	p.CodexManagedPrefs = filepath.Join(t.TempDir(), "com.openai.codex.plist")
	write(t, p.CodexManagedPrefs, "plist")
	plutilExtract = func(_, key, _ string) ([]byte, bool, error) {
		if key != "requirements_toml_base64" {
			return nil, false, nil
		}
		// [otel]\nenvironment = "prod"\n
		return []byte("W290ZWxdCmVudmlyb25tZW50ID0gInByb2QiCg==\n"), true, nil
	}
	r := byRuntime(Apply(p, Settings{Endpoint: endpoint}), RuntimeCodex)
	if r.State != StateConflict || !strings.Contains(strings.Join(r.Conflicts, " "), "requirements_toml_base64") {
		t.Fatalf("apply = %+v", r)
	}
	if _, err := os.Stat(p.CodexRequirements); !os.IsNotExist(err) {
		t.Fatalf("Beacon's table kept under MDM otel requirements: %v", err)
	}
}

// A failure for one runtime does not stop the other.
func TestOneRuntimeFailingDoesNotStopTheOther(t *testing.T) {
	p := testPaths(t)
	write(t, p.CodexRequirements, "not = [toml\n")
	results := Apply(p, Settings{Endpoint: endpoint})
	if byRuntime(results, RuntimeCodex).State != StateFailed || byRuntime(results, RuntimeClaude).State != StateWritten {
		t.Fatalf("results = %+v", results)
	}
}
