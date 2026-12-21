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
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateWritten {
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
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateUnchanged {
		t.Fatalf("re-apply = %+v, want unchanged", r)
	}
	if r := byRuntime(Status(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateCurrent {
		t.Fatalf("status = %+v, want current", r)
	}
	if r := byRuntime(Status(p, Settings{Runtimes: Runtimes, Endpoint: "http://127.0.0.1:14317"}), RuntimeClaude); r.State != StateStale {
		t.Fatalf("status for another port = %+v, want stale", r)
	}
}

// An administrator's own setting decides: Beacon writes no drop-in, and takes out one it wrote
// before, since a drop-in would override managed-settings.json, which Claude Code merges first.
func TestClaudeLeavesAnAdministratorsCollectorAlone(t *testing.T) {
	p := testPaths(t)
	Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint})
	write(t, filepath.Join(p.ClaudeDir, "managed-settings.json"), `{"env":{"OTEL_EXPORTER_OTLP_ENDPOINT":"https://siem.example:4317"}}`)
	r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude)
	if r.State != StateConflict || len(r.Conflicts) != 1 || !strings.HasSuffix(r.Conflicts[0], "managed-settings.json: OTEL_EXPORTER_OTLP_ENDPOINT") {
		t.Fatalf("apply = %+v, want a conflict naming the administrator's setting", r)
	}
	if _, err := os.Stat(p.ClaudeDropIn()); !os.IsNotExist(err) {
		t.Fatalf("Beacon's earlier drop-in kept beside the administrator's collector: %v", err)
	}
	if r := byRuntime(Status(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateConflict {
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
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateWritten {
		t.Fatalf("apply = %+v, want written", r)
	}
	write(t, filepath.Join(dir, "20-privacy.json"), `{"env":{"OTEL_LOG_USER_PROMPTS":"0"}}`)
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateConflict {
		t.Fatalf("apply with an administrator's prompt setting = %+v, want conflict", r)
	}
}

// A managed settings file Claude Code cannot parse stops Claude Code; Beacon says so and writes
// nothing rather than guess what it meant.
func TestClaudeRefusesToGuessPastAnUnreadableManagedFile(t *testing.T) {
	p := testPaths(t)
	write(t, filepath.Join(p.ClaudeDir, "managed-settings.json"), `{"env":`)
	r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude)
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
		if plist != p.ClaudeManagedPrefs {
			t.Fatalf("plutil asked about %s", plist)
		}
		switch {
		case key == "env" && format == "json":
			return []byte(`{"CLAUDE_CODE_ENABLE_TELEMETRY":"0"}`), true, nil
		case key == "otelHeadersHelper" && format == "raw":
			return nil, false, nil
		case key == "managedSourcesBehavior" && format == "raw":
			return []byte("merge\n"), true, nil
		}
		t.Fatalf("plutil asked for %s %s", key, format)
		return nil, false, nil
	}
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateConflict {
		t.Fatalf("apply = %+v, want conflict with the MDM profile", r)
	}
}

// Claude Code takes the telemetry unit (exporter endpoints, content toggles, logs exporter) from the
// highest administrator source that sets any of it. An MDM profile ranks above the managed settings
// files, so one variable of the unit there replaces everything Beacon's drop-in sets, even one Beacon
// does not set; the files are merged per variable with Beacon's drop-in, so only a different value
// there stands in Beacon's way. An otelHeadersHelper in any administrator source claims the unit.
func TestClaudeTelemetryUnit(t *testing.T) {
	for _, tc := range []struct {
		name          string
		profileEnv    string
		profileHelper bool
		file          string
		settings      Settings
		want          State
	}{
		{name: "profile sets a content toggle Beacon does not", profileEnv: `{"OTEL_LOG_TOOL_CONTENT":"1"}`, want: StateConflict},
		// Only Beacon's endpoint: the profile still supplies the rest of the unit (protocol,
		// exporters, cancels), which it leaves unset.
		{name: "profile sets only Beacon's endpoint", profileEnv: `{"OTEL_EXPORTER_OTLP_ENDPOINT":"` + endpoint + `"}`, want: StateConflict},
		{name: "profile sets the whole unit as Beacon does", profileEnv: wholeUnit(t, Settings{Endpoint: endpoint}), want: StateWritten},
		// The whole unit plus a unit variable Beacon does not write: the profile decides that one.
		{name: "profile sets the whole unit and a content toggle Beacon does not", profileEnv: strings.TrimSuffix(wholeUnit(t, Settings{Endpoint: endpoint}), "}") + `,"OTEL_LOG_TOOL_CONTENT":"1"}`, want: StateConflict},
		{name: "profile sets only the temporality Beacon chose", settings: Settings{MetricsTemporality: "cumulative"}, profileEnv: `{"OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE":"cumulative"}`, want: StateConflict},
		{name: "profile sets the whole unit with the temporality Beacon chose", settings: Settings{MetricsTemporality: "cumulative"}, profileEnv: wholeUnit(t, Settings{Endpoint: endpoint, MetricsTemporality: "cumulative"}), want: StateWritten},
		{name: "managed settings file sets only the temporality Beacon chose", settings: Settings{MetricsTemporality: "cumulative"}, file: `{"env":{"OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE":"cumulative"}}`, want: StateWritten},
		{name: "profile sets only Beacon's content toggles", settings: Settings{OmitContent: true}, profileEnv: `{"OTEL_LOG_USER_PROMPTS":"0","OTEL_LOG_TOOL_DETAILS":"0"}`, want: StateConflict},
		{name: "profile sets the whole metadata unit as Beacon does", settings: Settings{OmitContent: true}, profileEnv: wholeUnit(t, Settings{Endpoint: endpoint, OmitContent: true}), want: StateWritten},
		{name: "profile sets a variable outside the unit", profileEnv: `{"HTTPS_PROXY":"http://proxy:3128"}`, want: StateWritten},
		{name: "profile sets otelHeadersHelper", profileHelper: true, want: StateConflict},
		{name: "managed settings file sets a content toggle Beacon does not", file: `{"env":{"OTEL_LOG_TOOL_CONTENT":"1"}}`, want: StateWritten},
		{name: "managed settings file sets otelHeadersHelper", file: `{"otelHeadersHelper":"/usr/local/bin/otel-headers"}`, want: StateConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testPaths(t)
			if tc.file != "" {
				write(t, filepath.Join(p.ClaudeDir, "managed-settings.json"), tc.file)
			}
			if tc.profileEnv != "" || tc.profileHelper {
				p.ClaudeManagedPrefs = filepath.Join(t.TempDir(), "com.anthropic.claudecode.plist")
				write(t, p.ClaudeManagedPrefs, "plist")
				plutilExtract = func(_, key, _ string) ([]byte, bool, error) {
					switch {
					case key == "env" && tc.profileEnv != "":
						return []byte(tc.profileEnv), true, nil
					case key == "otelHeadersHelper" && tc.profileHelper:
						return []byte("/usr/local/bin/otel-headers"), true, nil
					case key == "managedSourcesBehavior":
						return []byte("merge\n"), true, nil
					}
					return nil, false, nil
				}
			}
			s := tc.settings
			s.Runtimes, s.Endpoint = Runtimes, endpoint
			if r := byRuntime(Apply(p, s), RuntimeClaude); r.State != tc.want {
				t.Fatalf("apply = %+v, want %s", r, tc.want)
			}
		})
	}
}

// wholeUnit is a profile env that sets every telemetry-unit variable Beacon's drop-in sets for s,
// to the same values.
func wholeUnit(t *testing.T, s Settings) string {
	t.Helper()
	unit := map[string]string{}
	for key, value := range claudeEnv(s) {
		if telemetryUnit(key) {
			unit[key] = value
		}
	}
	data, err := json.Marshal(unit)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A configuration profile that sets any Claude Code setting makes Claude Code ignore the managed
// settings files, Beacon's drop-in included, unless it sets managedSourcesBehavior to "merge". Such
// a profile decides Claude Code's telemetry and hooks, so Beacon says so rather than report them
// pinned.
func TestClaudeProfileWithoutMergeDecides(t *testing.T) {
	for _, tc := range []struct {
		name     string
		behavior string
		set      bool
		want     State
	}{
		{name: "no managedSourcesBehavior", want: StateConflict},
		{name: "another behavior", behavior: "replace", set: true, want: StateConflict},
		{name: "merge", behavior: "merge", set: true, want: StateWritten},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testPaths(t)
			p.ClaudeManagedPrefs = filepath.Join(t.TempDir(), "com.anthropic.claudecode.plist")
			write(t, p.ClaudeManagedPrefs, "plist")
			plutilExtract = func(_, key, _ string) ([]byte, bool, error) {
				if key == "managedSourcesBehavior" && tc.set {
					return []byte(tc.behavior + "\n"), true, nil
				}
				return nil, false, nil
			}
			r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude)
			if r.State != tc.want {
				t.Fatalf("apply = %+v, want %s", r, tc.want)
			}
			if tc.want == StateConflict && !strings.Contains(strings.Join(r.Conflicts, " "), "managedSourcesBehavior") {
				t.Fatalf("conflicts %v do not name managedSourcesBehavior", r.Conflicts)
			}
			if s := byRuntime(Status(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); (s.State == StateConflict) != (tc.want == StateConflict) {
				t.Fatalf("status = %+v", s)
			}
		})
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
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateFailed {
		t.Fatalf("apply = %+v, want failed", r)
	}
	if read(t, target) != "{}" {
		t.Fatal("wrote through the link")
	}
}

func TestClaudeModelContextOptIn(t *testing.T) {
	p := testPaths(t)
	Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint, CaptureModelContext: true})
	env := dropInEnv(t, p)
	if env["OTEL_LOG_RAW_API_BODIES"] != "1" || env["CLAUDE_CODE_OTEL_CONTENT_MAX_LENGTH"] == "" {
		t.Fatalf("env = %v, want raw bodies and the content limit", env)
	}
}

// With OmitContent the drop-in turns prompt text and tool details off, wins over the model-context
// opt-in, and an administrator's own drop-in that turns prompts off agrees with it rather than
// conflicting, so the telemetry and hooks stay pinned.
func TestClaudeOmitContent(t *testing.T) {
	p := testPaths(t)
	s := Settings{Runtimes: Runtimes, Endpoint: endpoint, OmitContent: true, CaptureModelContext: true}
	if r := byRuntime(Apply(p, s), RuntimeClaude); r.State != StateWritten {
		t.Fatalf("apply = %+v", r)
	}
	env := dropInEnv(t, p)
	if env["OTEL_LOG_USER_PROMPTS"] != "0" || env["OTEL_LOG_TOOL_DETAILS"] != "0" {
		t.Fatalf("env = %v, want prompts and tool details off", env)
	}
	if _, ok := env["OTEL_LOG_RAW_API_BODIES"]; ok {
		t.Fatalf("env = %v, raw API bodies requested with content left out", env)
	}
	write(t, filepath.Join(p.ClaudeDir, "managed-settings.d", "20-privacy.json"), `{"env":{"OTEL_LOG_USER_PROMPTS":"0","OTEL_LOG_TOOL_DETAILS":"0"}}`)
	if r := byRuntime(Apply(p, s), RuntimeClaude); r.State != StateUnchanged {
		t.Fatalf("apply beside an administrator's matching privacy setting = %+v, want unchanged", r)
	}
	if r := byRuntime(Status(p, s), RuntimeClaude); r.State != StateCurrent {
		t.Fatalf("status = %+v, want current", r)
	}
	if r := byRuntime(Status(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateConflict {
		t.Fatalf("status with content on beside that setting = %+v, want conflict", r)
	}
}

// With OmitContent Codex's table turns prompt logging off, and switching it is a rewrite in place.
func TestCodexOmitContent(t *testing.T) {
	p := testPaths(t)
	s := Settings{Runtimes: Runtimes, Endpoint: endpoint, OmitContent: true}
	if r := byRuntime(Apply(p, s), RuntimeCodex); r.State != StateWritten {
		t.Fatalf("apply = %+v", r)
	}
	otel, _ := codexDoc(t, read(t, p.CodexRequirements))["otel"].(map[string]any)
	if otel["log_user_prompt"] != false {
		t.Fatalf("otel = %v, want log_user_prompt false", otel)
	}
	if r := byRuntime(Status(p, s), RuntimeCodex); r.State != StateCurrent {
		t.Fatalf("status = %+v, want current", r)
	}
	if r := byRuntime(Status(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex); r.State != StateStale {
		t.Fatalf("status with content on = %+v, want stale", r)
	}
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex); r.State != StateWritten {
		t.Fatalf("apply with content on = %+v", r)
	}
	if text := read(t, p.CodexRequirements); strings.Count(text, "[otel]") != 1 || !strings.Contains(text, "log_user_prompt = true") {
		t.Fatalf("switching content did not replace the table in place:\n%s", text)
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
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex); r.State != StateWritten {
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
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex); r.State != StateUnchanged {
		t.Fatalf("re-apply = %+v, want unchanged", r)
	}
	moved := "http://127.0.0.1:14317"
	if r := byRuntime(Status(p, Settings{Runtimes: Runtimes, Endpoint: moved}), RuntimeCodex); r.State != StateStale {
		t.Fatalf("status for another port = %+v, want stale", r)
	}
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: moved}), RuntimeCodex); r.State != StateWritten {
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
	Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint})
	if r := byRuntime(Status(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex); r.State != StateCurrent {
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
		"table":      "[otel]\nenvironment = \"prod\"\n",
		"subtable":   "[otel.exporter.otlp-http]\nendpoint = \"https://siem.example\"\n",
		"dotted key": "otel.log_user_prompt = false\n",
	} {
		t.Run(name, func(t *testing.T) {
			p := testPaths(t)
			write(t, p.CodexRequirements, text)
			r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex)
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

// An administrator who adds an [otel.*] subtable beside Beacon's [otel] table gets theirs kept and
// Beacon's taken out, by an uninstall as by the next install: only the lines of Beacon's own table
// go, never a subtable, so Codex is not left enforcing a collector that is gone.
func TestCodexTakesOnlyItsOwnTableFromBesideAnAdministratorsSubtable(t *testing.T) {
	const before = "# Fleet policy\nallowed_approval_policies = [\"on-request\"]\n"
	const subtable = "[otel.metrics_exporter.otlp-http]\nendpoint = \"https://siem.example\"\n"
	setup := func(t *testing.T) Paths {
		p := testPaths(t)
		write(t, p.CodexRequirements, before)
		Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint})
		write(t, p.CodexRequirements, read(t, p.CodexRequirements)+"\n"+subtable)
		return p
	}

	t.Run("uninstall", func(t *testing.T) {
		p := setup(t)
		if r := byRuntime(Remove(p), RuntimeCodex); r.State != StateRemoved {
			t.Fatalf("remove = %+v, want Beacon's table removed", r)
		}
		if got, want := read(t, p.CodexRequirements), before+"\n"+subtable; got != want {
			t.Fatalf("after remove:\n%s\nwant:\n%s", got, want)
		}
	})
	t.Run("install", func(t *testing.T) {
		p := setup(t)
		r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex)
		if r.State != StateConflict || !strings.Contains(r.Detail, "removed Beacon's") {
			t.Fatalf("apply = %+v, want a conflict that took Beacon's table out", r)
		}
		if got := read(t, p.CodexRequirements); strings.Contains(got, codexMarker) || !strings.Contains(got, subtable) {
			t.Fatalf("after apply:\n%s", got)
		}
		if r := byRuntime(Status(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex); r.State != StateConflict {
			t.Fatalf("status = %+v, want conflict", r)
		}
	})
}

// Apply pins only the runtimes it is given and takes Beacon's settings out of the others, so an
// administrator who sets up only one of them for people does not get the other monitored.
func TestApplyPinsOnlyTheSelectedRuntimes(t *testing.T) {
	p := testPaths(t)
	Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint})
	results := Apply(p, Settings{Runtimes: []string{RuntimeCodex}, Endpoint: endpoint})
	if byRuntime(results, RuntimeClaude).State != StateRemoved || byRuntime(results, RuntimeCodex).State != StateUnchanged {
		t.Fatalf("results = %+v", results)
	}
	if got := Written(p); len(got) != 1 || got[0] != RuntimeCodex {
		t.Fatalf("Written = %v, want codex only", got)
	}
}

// Every system install that does not pin telemetry runs the removal, so a file Beacon cannot have
// written must read as absent and stay untouched: a link, or a file without Beacon's marker that
// Beacon could not parse. Only a marked file it cannot take its table out of is a failure.
func TestRemoveLeavesFilesBeaconCannotHaveWritten(t *testing.T) {
	link := func(t *testing.T, path, content string) string {
		t.Helper()
		target := filepath.Join(t.TempDir(), "managed-by-config-management")
		write(t, target, content)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		return target
	}
	t.Run("requirements.toml is a link", func(t *testing.T) {
		p := testPaths(t)
		target := link(t, p.CodexRequirements, "[otel]\nenvironment = \"prod\"\n")
		if r := byRuntime(Remove(p), RuntimeCodex); r.State != StateAbsent {
			t.Fatalf("remove = %+v, want absent", r)
		}
		if got := read(t, target); got != "[otel]\nenvironment = \"prod\"\n" {
			t.Fatalf("link target changed: %q", got)
		}
	})
	t.Run("requirements.toml does not parse and is not Beacon's", func(t *testing.T) {
		p := testPaths(t)
		write(t, p.CodexRequirements, "allowed = [\n")
		if r := byRuntime(Remove(p), RuntimeCodex); r.State != StateAbsent || read(t, p.CodexRequirements) != "allowed = [\n" {
			t.Fatalf("remove = %+v, want absent and the file untouched", r)
		}
	})
	t.Run("requirements.toml with Beacon's table no longer parses", func(t *testing.T) {
		p := testPaths(t)
		Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint})
		write(t, p.CodexRequirements, read(t, p.CodexRequirements)+"allowed = [\n")
		if r := byRuntime(Remove(p), RuntimeCodex); r.State != StateFailed {
			t.Fatalf("remove = %+v, want failed: Beacon's table is there and cannot be taken out safely", r)
		}
	})
	t.Run("Claude Code drop-in path is a link", func(t *testing.T) {
		p := testPaths(t)
		link(t, p.ClaudeDropIn(), `{"env":{}}`)
		if r := byRuntime(Remove(p), RuntimeClaude); r.State != StateAbsent {
			t.Fatalf("remove = %+v, want absent", r)
		}
		if !isSymlink(p.ClaudeDropIn()) {
			t.Fatal("the link was removed")
		}
	})
}

func TestCodexLeavesAnUnparsableFileAlone(t *testing.T) {
	p := testPaths(t)
	write(t, p.CodexRequirements, "allowed = [\n")
	r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex)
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
	Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint})
	p.CodexManagedPrefs = filepath.Join(t.TempDir(), "com.openai.codex.plist")
	write(t, p.CodexManagedPrefs, "plist")
	plutilExtract = func(_, key, _ string) ([]byte, bool, error) {
		if key != "requirements_toml_base64" {
			return nil, false, nil
		}
		// [otel]\nenvironment = "prod"\n
		return []byte("W290ZWxdCmVudmlyb25tZW50ID0gInByb2QiCg==\n"), true, nil
	}
	r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex)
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
	results := Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint})
	if byRuntime(results, RuntimeCodex).State != StateFailed || byRuntime(results, RuntimeClaude).State != StateWritten {
		t.Fatalf("results = %+v", results)
	}
}

const testHooks = `{"SessionStart":[{"hooks":[{"type":"command","command":"/opt/beacon/hooks/beacon-hooks --platform claude session-start"}]}]}`

func dropInHooks(t *testing.T, p Paths) json.RawMessage {
	t.Helper()
	var doc struct {
		Hooks json.RawMessage `json:"hooks"`
	}
	if err := json.Unmarshal([]byte(read(t, p.ClaudeDropIn())), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Hooks
}

// The drop-in carries Beacon's hooks beside the env, and a change to them is a stale drop-in that a
// re-apply rewrites.
func TestClaudeDropInCarriesBeaconsHooks(t *testing.T) {
	p := testPaths(t)
	s := Settings{Runtimes: Runtimes, Endpoint: endpoint, ClaudeHooks: json.RawMessage(testHooks)}
	if r := byRuntime(Apply(p, s), RuntimeClaude); r.State != StateWritten {
		t.Fatalf("apply = %+v", r)
	}
	var got, want any
	if err := json.Unmarshal(dropInHooks(t, p), &got); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal([]byte(testHooks), &want)
	if !sameValue(got, want) {
		t.Fatalf("hooks = %v, want %v", got, want)
	}
	if env := dropInEnv(t, p); env["OTEL_EXPORTER_OTLP_ENDPOINT"] != endpoint {
		t.Fatalf("env = %v, want the collector beside the hooks", env)
	}
	if r := byRuntime(Apply(p, s), RuntimeClaude); r.State != StateUnchanged {
		t.Fatalf("re-apply = %+v, want unchanged", r)
	}
	if r := byRuntime(Status(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateStale {
		t.Fatalf("status without the hooks = %+v, want stale", r)
	}
	if r := byRuntime(Status(p, s), RuntimeClaude); r.State != StateCurrent {
		t.Fatalf("status = %+v, want current", r)
	}
	// An uninstall takes the hooks out with the env: they are one file.
	if r := byRuntime(Remove(p), RuntimeClaude); r.State != StateRemoved {
		t.Fatalf("remove = %+v", r)
	}
}

// An administrator's own collector decides the telemetry, but hooks merge across Claude Code's
// settings rather than override, so Beacon's are still written, without its env.
func TestClaudeHooksStayWhenAnAdministratorDecidesTheTelemetry(t *testing.T) {
	p := testPaths(t)
	s := Settings{Runtimes: Runtimes, Endpoint: endpoint, ClaudeHooks: json.RawMessage(testHooks)}
	Apply(p, s)
	write(t, filepath.Join(p.ClaudeDir, "managed-settings.json"), `{"env":{"OTEL_EXPORTER_OTLP_ENDPOINT":"https://siem.example:4317"}}`)
	r := byRuntime(Apply(p, s), RuntimeClaude)
	if r.State != StateConflict || r.Detail == "" {
		t.Fatalf("apply = %+v, want a conflict that says the hooks were written", r)
	}
	if env := dropInEnv(t, p); env != nil {
		t.Fatalf("env = %v, want none beside an administrator's collector", env)
	}
	if len(dropInHooks(t, p)) == 0 {
		t.Fatal("hooks taken out with the env")
	}
	if r := byRuntime(Apply(p, s), RuntimeClaude); r.State != StateConflict || r.Detail != "" {
		t.Fatalf("re-apply = %+v, want the conflict with nothing rewritten", r)
	}
	if got := Written(p); len(got) == 0 || got[0] != RuntimeClaude {
		t.Fatalf("Written = %v, want claude, so a repair still reads the setting as managed", got)
	}
}

// What Beacon wrote says whether it was asked for metadata content, so a repair whose config no
// longer loads can keep it.
func TestWrittenOmitsContent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		runtime string
		omit    bool
	}{
		{"claude full", RuntimeClaude, false},
		{"claude metadata", RuntimeClaude, true},
		{"codex full", RuntimeCodex, false},
		{"codex metadata", RuntimeCodex, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testPaths(t)
			if WrittenOmitsContent(p) {
				t.Fatal("nothing written, yet reported as omitting content")
			}
			Apply(p, Settings{Runtimes: []string{tc.runtime}, Endpoint: endpoint, OmitContent: tc.omit})
			if got := WrittenOmitsContent(p); got != tc.omit {
				t.Fatalf("WrittenOmitsContent = %v, want %v", got, tc.omit)
			}
		})
	}
}

// The drop-in asks for the temporality the endpoint was set up with, and a drop-in written for the
// other one is stale.
func TestClaudeDropInCarriesTheMetricsTemporality(t *testing.T) {
	p := testPaths(t)
	cumulative := Settings{Runtimes: Runtimes, Endpoint: endpoint, MetricsTemporality: "cumulative"}
	if r := byRuntime(Apply(p, cumulative), RuntimeClaude); r.State != StateWritten {
		t.Fatalf("apply = %+v", r)
	}
	if got := dropInEnv(t, p)["OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE"]; got != "cumulative" {
		t.Fatalf("temporality = %q, want cumulative", got)
	}
	if r := byRuntime(Status(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateStale {
		t.Fatalf("status for delta = %+v, want stale", r)
	}
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateWritten {
		t.Fatalf("apply delta = %+v", r)
	}
	if got := dropInEnv(t, p)["OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE"]; got != "delta" {
		t.Fatalf("temporality = %q, want delta by default", got)
	}
}

// An administrator's own temporality differs from Beacon's: their setting decides.
func TestClaudeTemporalityOfAnAdministratorDecides(t *testing.T) {
	p := testPaths(t)
	write(t, filepath.Join(p.ClaudeDir, "managed-settings.json"), `{"env":{"OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE":"cumulative"}}`)
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude); r.State != StateConflict {
		t.Fatalf("apply delta over an administrator's cumulative = %+v, want conflict", r)
	}
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint, MetricsTemporality: "cumulative"}), RuntimeClaude); r.State == StateConflict {
		t.Fatalf("apply cumulative beside an administrator's cumulative = %+v, want no conflict", r)
	}
}
