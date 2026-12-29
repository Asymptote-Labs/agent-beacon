package logging

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/agentproc"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/version"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestRegularLogDoesNotWriteEndpointEventByDefault(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("pre-tool", "test")
	logger.Info("diagnostic only")

	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("generic logger wrote endpoint event by default, stat err=%v", err)
	}
}

func TestEndpointEventCompactsOversizedRetainedContent(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	large := make([]interface{}, 40)
	for i := range large {
		large[i] = strings.Repeat("x", 4096)
	}
	fields := &asymptoteobserve.Event{
		Raw:     map[string]interface{}{"extra": large},
		Session: &asymptoteobserve.SessionInfo{ID: "ses_large"},
		GenAI: &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{
			Name: "read",
			Call: &asymptoteobserve.GenAIToolCallInfo{ID: "call_large", Result: large},
		}},
		Content: &asymptoteobserve.ContentInfo{Retention: "full", Included: true, Bytes: 163840},
	}

	logger := NewLoggerForPlatform("opencode-event", "opencode")
	if err := logger.EndpointEvent("tool.completed", "info", "opencode tool completed", fields); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 64*1024 {
		t.Fatalf("event size = %d", len(data))
	}
	var event map[string]interface{}
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatal(err)
	}
	if event["field_truncated"] != true {
		t.Fatalf("field_truncated = %#v", event["field_truncated"])
	}
	content := event["content"].(map[string]interface{})
	if content["included"] != false || content["truncated"] != true {
		t.Fatalf("content = %#v", content)
	}
}

func TestEndpointEventAddsCloudRunMetadataFromEnvironment(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ORIGIN", "cloud")
	t.Setenv("BEACON_RUN_PROVIDER", "claude_code_web")
	t.Setenv("CLAUDE_CODE_REMOTE_SESSION_ID", "cse_123")
	t.Setenv("BEACON_RUN_REPOSITORY", "asymptote-labs/agent-beacon")
	t.Setenv("BEACON_RUN_BRANCH", "main")
	t.Setenv("BEACON_RUN_ACTOR", "alice@example.com")
	t.Setenv("BEACON_RUN_EPHEMERAL", "true")
	t.Setenv("BEACON_CLOUD_USER_ID_HASH", "user-hash")

	logger := NewLoggerForPlatform("session-start", "claude")
	if err := logger.EndpointEvent("session.started", "info", "Session started", nil); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read endpoint log: %v", err)
	}
	var event map[string]interface{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &event); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	if got := event["origin"]; got != "cloud" {
		t.Fatalf("origin = %q, want cloud", got)
	}
	run := event["run"].(map[string]interface{})
	if run["provider"] != "claude_code_web" || run["run_id"] != "cse_123" || run["repository"] != "asymptote-labs/agent-beacon" || run["branch"] != "main" || run["actor"] != "alice@example.com" || run["ephemeral"] != true {
		t.Fatalf("run metadata = %#v", run)
	}
	user := event["user"].(map[string]interface{})
	if user["uid"] != "user-hash" {
		t.Fatalf("user uid = %q, want user-hash", user["uid"])
	}
}

func TestEndpointEventPrefersCloudUserHash(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CLOUD_USER_ID", "raw-user")
	t.Setenv("BEACON_CLOUD_USER_ID_HASH", "hashed-user")

	logger := NewLoggerForPlatform("session-start", "claude")
	if err := logger.EndpointEvent("session.started", "info", "Session started", nil); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read endpoint log: %v", err)
	}
	var event map[string]interface{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &event); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	user := event["user"].(map[string]interface{})
	if user["uid"] != "hashed-user" {
		t.Fatalf("user uid = %q, want hashed-user", user["uid"])
	}
}

// An agent Orca launched names Orca as its user agent on every hook event, and nothing else of
// Orca's environment, which holds tokens, reaches the event.
func TestEndpointEventNamesOrcaAsUserAgent(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("TERM_PROGRAM", "Orca")
	t.Setenv("TERM_PROGRAM_VERSION", "1.4.2")
	t.Setenv("ORCA_APP_VERSION", "1.5.0")
	t.Setenv("ORCA_AGENT_HOOK_TOKEN", "orca-hook-secret")

	logger := NewLoggerForPlatform("session-start", "claude")
	if err := logger.EndpointEvent("session.started", "info", "Session started", nil); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}
	event := decodeSingleEndpointEvent(t, logPath)
	if name, _ := nestedString(t, event, "user_agent", "name"); name != "Orca" {
		t.Fatalf("user_agent.name = %q, want Orca", name)
	}
	if version, _ := nestedString(t, event, "user_agent", "version"); version != "1.5.0" {
		t.Fatalf("user_agent.version = %q, want 1.5.0", version)
	}
	if harness, _ := nestedString(t, event, "harness", "name"); harness != "claude_code" {
		t.Fatalf("harness.name = %q, want claude_code", harness)
	}
	if data, _ := os.ReadFile(logPath); strings.Contains(string(data), "orca-hook-secret") {
		t.Fatalf("event carries Orca's hook token: %s", data)
	}

	// A user_agent the caller reports wins over the environment's.
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	fields := &asymptoteobserve.Event{UserAgent: &asymptoteobserve.UserAgentInfo{Name: "Brave"}}
	if err := logger.EndpointEvent("session.started", "info", "Session started", fields); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}
	if name, _ := nestedString(t, decodeSingleEndpointEvent(t, logPath), "user_agent", "name"); name != "Brave" {
		t.Fatalf("user_agent.name = %q, want the caller's Brave", name)
	}
}

// Claude Code and Codex events carry where the agent was started, the IDE and the agent's own
// program. A runtime that is its own surface carries none of them.
func TestEndpointEventCarriesLaunch(t *testing.T) {
	previous := FindAgent
	t.Cleanup(func() { FindAgent = previous })
	executable := "/home/a/.cursor/extensions/openai.chatgpt-26.1.0/bin/linux-x86_64/codex"
	FindAgent = func(harness string) agentproc.Agent {
		agent := agentproc.Agent{Environments: []func(string) string{os.Getenv}}
		if harness == asymptoteobserve.HarnessCodexCLI {
			agent.Path = executable
		}
		return agent
	}
	t.Setenv("TERM_PROGRAM", "iTerm.app")
	for platform, want := range map[string][3]string{
		"codex":  {"ide_extension", executable, "Cursor"},
		"claude": {"terminal", "", ""},
		"cursor": {"", "", ""},
	} {
		logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
		t.Setenv("BEACON_ENDPOINT_LOG", logPath)
		if err := NewLoggerForPlatform("session-start", platform).EndpointEvent("session.started", "info", "Session started", nil); err != nil {
			t.Fatalf("EndpointEvent returned error: %v", err)
		}
		event := decodeSingleEndpointEvent(t, logPath)
		surface, _ := nestedString(t, event, "harness", "launch_surface")
		path, _ := nestedString(t, event, "harness", "executable_path")
		ide := ""
		if event["user_agent"] != nil {
			ide, _ = nestedString(t, event, "user_agent", "name")
		}
		if got := [3]string{surface, path, ide}; got != want {
			t.Errorf("%s: launch surface, executable, IDE = %q, want %q", platform, got, want)
		}
	}
}

// A wrapper the extension started in its own copy's place is the program, and the copy names the
// editor.
func TestEndpointEventNamesTheEditorOfAWrappedExtension(t *testing.T) {
	previous := FindAgent
	t.Cleanup(func() { FindAgent = previous })
	const (
		wrapper   = "/home/a/envs/agents/share/wrap/claude-code/bin/wrap-claude.2.1.355"
		extension = "/home/a/.vscode-server/extensions/anthropic.claude-code-2.1.358-linux-x64/resources/native-binary/claude"
	)
	FindAgent = func(string) agentproc.Agent {
		return agentproc.Agent{Path: wrapper, Extension: extension, Environments: []func(string) string{os.Getenv}}
	}
	previousVersion := FindEditorVersion
	t.Cleanup(func() { FindEditorVersion = previousVersion })
	FindEditorVersion = func(_, ide string) string {
		if ide != "VS Code" {
			t.Errorf("version asked of %q", ide)
		}
		return "1.151.1"
	}
	t.Setenv("CLAUDE_CODE_ENTRYPOINT", "claude-vscode")
	for _, name := range []string{"VSCODE_GIT_ASKPASS_NODE", "VSCODE_GIT_ASKPASS_MAIN", "CURSOR_TRACE_ID", "__CFBundleIdentifier", "TERM_PROGRAM"} {
		t.Setenv(name, "")
	}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	if err := NewLoggerForPlatform("session-start", "claude").EndpointEvent("session.started", "info", "Session started", nil); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}
	event := decodeSingleEndpointEvent(t, logPath)
	surface, _ := nestedString(t, event, "harness", "launch_surface")
	path, _ := nestedString(t, event, "harness", "executable_path")
	ide, _ := nestedString(t, event, "user_agent", "name")
	version, _ := nestedString(t, event, "user_agent", "version")
	if got := [4]string{surface, path, ide, version}; got != [4]string{"ide_extension", wrapper, "VS Code", "1.151.1"} {
		t.Errorf("launch surface, executable, IDE, version = %q", got)
	}
}

// A hook a shared server ran could belong to any of the terminals it serves: only what all of them
// say is recorded.
func TestLaunchOfKeepsWhatEveryEnvironmentSays(t *testing.T) {
	env := func(pairs map[string]string) func(string) string {
		return func(key string) string { return pairs[key] }
	}
	iterm := env(map[string]string{"TERM_PROGRAM": "iTerm.app"})
	kitty := env(map[string]string{"KITTY_WINDOW_ID": "1"})
	zed := env(map[string]string{"TERM_PROGRAM": "zed"})
	for name, tc := range map[string]struct {
		environments []func(string) string
		surface, ide string
	}{
		"none":             {nil, "", ""},
		"one":              {[]func(string) string{zed}, "ide_terminal", "Zed"},
		"two alike":        {[]func(string) string{zed, zed}, "ide_terminal", "Zed"},
		"two terminals":    {[]func(string) string{iterm, kitty}, "terminal", ""},
		"terminal and IDE": {[]func(string) string{iterm, zed}, "", ""},
		"one unreadable":   {[]func(string) string{zed, env(nil)}, "", ""},
	} {
		launch := launchOf(asymptoteobserve.HarnessCodexCLI, "/usr/bin/codex", "", tc.environments)
		ide := ""
		if launch.UserAgent != nil {
			ide = launch.UserAgent.Name
		}
		if launch.Surface != tc.surface || ide != tc.ide {
			t.Errorf("%s: surface %q, IDE %q, want %q, %q", name, launch.Surface, ide, tc.surface, tc.ide)
		}
	}
}

// Every hook event names the Beacon release that wrote it, so a destination shows what is running
// rather than the version of the last install or update event. A version the caller set wins.
func TestEndpointEventCarriesAgentVersion(t *testing.T) {
	previous := version.Version
	version.Version = "1.2.3"
	t.Cleanup(func() { version.Version = previous })
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("session-start", "claude")
	if err := logger.EndpointEvent("session.started", "info", "Session started", nil); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}
	if got, _ := nestedString(t, decodeSingleEndpointEvent(t, logPath), "endpoint", "agent_version"); got != "1.2.3" {
		t.Fatalf("endpoint.agent_version = %q, want 1.2.3", got)
	}

	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	fields := &asymptoteobserve.Event{Endpoint: asymptoteobserve.EndpointInfo{Hostname: "h", AgentVersion: "9.9.9"}}
	if err := logger.EndpointEvent("session.started", "info", "Session started", fields); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}
	if got, _ := nestedString(t, decodeSingleEndpointEvent(t, logPath), "endpoint", "agent_version"); got != "9.9.9" {
		t.Fatalf("endpoint.agent_version = %q, want the caller's 9.9.9", got)
	}
}

func TestEndpointEventHasNoUserAgentOutsideOrca(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("TERM_PROGRAM", "iTerm.app")

	logger := NewLoggerForPlatform("session-start", "claude")
	if err := logger.EndpointEvent("session.started", "info", "Session started", nil); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}
	if agent, ok := decodeSingleEndpointEvent(t, logPath)["user_agent"]; ok {
		t.Fatalf("user_agent = %#v outside Orca, want none", agent)
	}
}

func TestEndpointEventDoesNotInventCloudRunID(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ORIGIN", "cloud")
	t.Setenv("BEACON_RUN_PROVIDER", "claude_code_web")
	t.Setenv("BEACON_CLOUD_GCS_BUCKET", "bucket")
	t.Setenv("BEACON_CLOUD_GCS_CREDENTIALS_B64", "credentials")
	// cloudRunFields falls back to this env var; clear it so the test stays
	// hermetic when it runs inside a Claude Code remote session.
	t.Setenv("CLAUDE_CODE_REMOTE_SESSION_ID", "")

	logger := NewLoggerForPlatform("session-start", "claude")
	if err := logger.EndpointEvent("session.started", "info", "Session started", nil); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read endpoint log: %v", err)
	}
	var event map[string]interface{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &event); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	run := event["run"].(map[string]interface{})
	if _, ok := run["run_id"]; ok {
		t.Fatalf("run_id should be omitted when provider did not expose a run id: %#v", run)
	}
}

func TestEndpointEventRotatesRuntimeLog(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(logPath, []byte("old log contents"), 0644); err != nil {
		t.Fatalf("write existing log: %v", err)
	}

	if err := appendEndpointJSONL(logPath, []byte("{\"message\":\"new event\"}\n"), 1, 2); err != nil {
		t.Fatalf("appendEndpointJSONL returned error: %v", err)
	}

	if rotated, err := os.ReadFile(logPath + ".1"); err != nil || string(rotated) != "old log contents" {
		t.Fatalf("expected rotated archive, data=%q err=%v", string(rotated), err)
	}
	if current, err := os.ReadFile(logPath); err != nil || !strings.Contains(string(current), "new event") {
		t.Fatalf("expected current log to contain new event, data=%q err=%v", string(current), err)
	}
}

func TestAppendEndpointJSONLDedupesRuntimeEvents(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	existing := []byte(`{"timestamp":"2026-06-18T21:11:24Z","event":{"action":"mcp.tool_invoked"},"harness":{"name":"cursor"},"session":{"id":"s1"},"mcp":{"server":"clickhouse","tool":"execute_sql"},"message":"Tool execution observed"}` + "\n")
	candidate := []byte(`{"timestamp":"2026-06-18T21:11:25Z","event":{"action":"mcp.tool_invoked"},"harness":{"name":"claude"},"session":{"id":"s1"},"mcp":{"server":"clickhouse","tool":"execute_sql"},"message":"Tool execution observed"}` + "\n")

	if err := appendEndpointJSONL(logPath, existing, defaultEndpointRotateBytes, defaultEndpointRotateArchives); err != nil {
		t.Fatalf("first appendEndpointJSONL returned error: %v", err)
	}
	if err := appendEndpointJSONL(logPath, candidate, defaultEndpointRotateBytes, defaultEndpointRotateArchives); err != nil {
		t.Fatalf("second appendEndpointJSONL returned error: %v", err)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read endpoint log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected duplicate event to be suppressed, got %d lines: %s", len(lines), string(data))
	}
}

// --- ordering: timestamp precision and per-invocation sequence ---

func TestEndpointEventStampsSubSecondTimestamp(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("pre-tool", "cursor")
	if err := logger.EndpointEvent("tool.started", "info", "observed", nil); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}

	event := readEndpointEvents(t, logPath)[0]
	timestamp, _ := event["timestamp"].(string)
	if _, err := asymptoteobserve.ParseTimestamp(timestamp); err != nil {
		t.Fatalf("timestamp %q does not parse: %v", timestamp, err)
	}
	if !strings.Contains(timestamp, ".") {
		t.Fatalf("timestamp = %q, want sub-second precision", timestamp)
	}
}

func TestEndpointEventNumbersEventsWithinOneHookInvocation(t *testing.T) {
	// A post-tool hook records the tool result, the file edit and the command in one
	// process. On a coarse clock those can land on the same timestamp, and the sequence
	// is what still says which came first.
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("post-tool", "cursor")
	for _, action := range []string{"tool.completed", "file.edited", "command.executed"} {
		if err := logger.EndpointEvent(action, "info", action, nil); err != nil {
			t.Fatalf("EndpointEvent(%s) returned error: %v", action, err)
		}
	}

	var previous float64
	for i, event := range readEndpointEvents(t, logPath) {
		sequence, ok := event["sequence"].(float64)
		if !ok {
			t.Fatalf("event %d has no sequence: %v", i, event)
		}
		if sequence < 1 {
			t.Fatalf("event %d sequence = %v, want at least 1 (0 means unsequenced)", i, sequence)
		}
		if i > 0 && sequence <= previous {
			t.Fatalf("event %d sequence = %v, want greater than %v", i, sequence, previous)
		}
		previous = sequence
	}
}

// readEndpointEvents decodes every event written to the runtime log.
func readEndpointEvents(t *testing.T, path string) []map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var events []map[string]interface{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var event map[string]interface{}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("decode %q: %v", line, err)
		}
		events = append(events, event)
	}
	if len(events) == 0 {
		t.Fatalf("no events written to %s", path)
	}
	return events
}

// --- provenance: harness.collection_method and event.fidelity ---

func decodeSingleEndpointEvent(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read endpoint log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("endpoint log has %d lines, want 1", len(lines))
	}
	var event map[string]interface{}
	if err := json.Unmarshal([]byte(lines[0]), &event); err != nil {
		t.Fatalf("unmarshal endpoint event: %v", err)
	}
	return event
}

func nestedString(t *testing.T, event map[string]interface{}, block, key string) (string, bool) {
	t.Helper()
	inner, ok := event[block].(map[string]interface{})
	if !ok {
		t.Fatalf("event has no %q block: %#v", block, event)
	}
	value, present := inner[key]
	if !present {
		return "", false
	}
	text, ok := value.(string)
	if !ok {
		t.Fatalf("%s.%s = %#v, want a string", block, key, value)
	}
	return text, true
}

// One plugin platform, because the plugin case is the one a future integration gets wrong: the
// default is hook, so a plugin-shaped runtime that is not enumerated silently reports the wrong
// method.
func TestEndpointEventRecordsPluginCollectionMethod(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("cline-event", "cline")
	if err := logger.EndpointEvent("prompt.submitted", "info", "Prompt observed", nil); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}

	event := decodeSingleEndpointEvent(t, logPath)
	if method, ok := nestedString(t, event, "harness", "collection_method"); !ok || method != "plugin" {
		t.Fatalf("harness.collection_method = %q (present=%v), want plugin", method, ok)
	}
}

// This path builds raw maps rather than the shared Event struct, so it gets no `omitempty` for
// free. An empty string written into either field is worse than an absent one: a consumer would
// have to treat "" as a third case.
func TestEndpointEventOmitsProvenanceRatherThanWritingEmpty(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("pre-tool", "")
	if err := logger.EndpointEventWithFidelity("tool.invoked", "info", "no platform", "", nil); err != nil {
		t.Fatalf("EndpointEventWithFidelity returned error: %v", err)
	}

	event := decodeSingleEndpointEvent(t, logPath)
	if _, present := nestedString(t, event, "harness", "collection_method"); present {
		t.Fatal("harness.collection_method written for an empty platform, want the key omitted")
	}
	if _, present := nestedString(t, event, "event", "fidelity"); present {
		t.Fatal("event.fidelity written when unset, want the key omitted")
	}
}

// EndpointEvent is the ordinary path and means "the runtime named this action", so it must not
// require every existing caller to opt in to being trusted. A hook runtime reports the hook
// collection method.
func TestEndpointEventDefaultsToObservedFidelity(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("post-tool", "claude")
	if err := logger.EndpointEvent("command.executed", "info", "Command observed", nil); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}

	event := decodeSingleEndpointEvent(t, logPath)
	if fidelity, ok := nestedString(t, event, "event", "fidelity"); !ok || fidelity != "observed" {
		t.Fatalf("event.fidelity = %q (present=%v), want observed", fidelity, ok)
	}
	if method, ok := nestedString(t, event, "harness", "collection_method"); !ok || method != "hook" {
		t.Fatalf("harness.collection_method = %q (present=%v), want hook", method, ok)
	}
}

func TestEndpointEventCarriesExplicitInferredFidelity(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("pre-tool", "cursor")
	if err := logger.EndpointEventWithFidelity("approval.allowed", "info", "Pre-tool observed", "inferred", nil); err != nil {
		t.Fatalf("EndpointEventWithFidelity returned error: %v", err)
	}

	event := decodeSingleEndpointEvent(t, logPath)
	if fidelity, ok := nestedString(t, event, "event", "fidelity"); !ok || fidelity != "inferred" {
		t.Fatalf("event.fidelity = %q (present=%v), want inferred", fidelity, ok)
	}
}

// The provider prefix that canonicalizing removes is kept rather than dropped: it moves to
// gen_ai.provider.name, where a provider belongs and stays queryable.
func TestEndpointEventKeepsTheStrippedProviderPrefix(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("post-tool", "test")
	if err := logger.EndpointEvent("tool.completed", "info", "done", &asymptoteobserve.Event{
		Model: "openrouter/anthropic/claude-sonnet-4-5",
	}); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}

	events := readEndpointEvents(t, logPath)
	genAI, _ := events[0]["gen_ai"].(map[string]interface{})
	provider, _ := genAI["provider"].(map[string]interface{})
	if got, _ := provider["name"].(string); got != "openrouter/anthropic" {
		t.Fatalf("gen_ai.provider.name = %q, want the whole stripped prefix", got)
	}
}

// A runtime that names its own provider is the better source; a prefix parsed out of a model
// string must never overwrite it.
func TestEndpointEventDoesNotOverwriteAReportedProvider(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("post-tool", "test")
	if err := logger.EndpointEvent("tool.completed", "info", "done", &asymptoteobserve.Event{
		Model: "anthropic/claude-sonnet-4-5",
		GenAI: &asymptoteobserve.GenAIInfo{Provider: &asymptoteobserve.GenAIProviderInfo{Name: "gateway"}},
	}); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}

	events := readEndpointEvents(t, logPath)
	genAI, _ := events[0]["gen_ai"].(map[string]interface{})
	provider, _ := genAI["provider"].(map[string]interface{})
	if got, _ := provider["name"].(string); got != "gateway" {
		t.Fatalf("gen_ai.provider.name = %q, want the runtime's own reported provider", got)
	}
	if got, _ := events[0]["model"].(string); got != "claude-sonnet-4-5" {
		t.Fatalf("model = %q, want it canonicalized regardless", got)
	}
}

func TestEndpointEventDerivesTraceFromSessionAndToolCall(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("post-tool", "claude")
	if err := logger.EndpointEvent("command.executed", "info", "done", &asymptoteobserve.Event{
		Session: &asymptoteobserve.SessionInfo{ID: "s1"},
		GenAI:   &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Call: &asymptoteobserve.GenAIToolCallInfo{ID: "toolu_1"}}},
	}); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}

	event := decodeSingleEndpointEvent(t, logPath)
	trace, _ := event["trace"].(map[string]interface{})
	if trace["id"] != "session:claude_code:s1" || trace["span_id"] != "toolu_1" {
		t.Fatalf("trace = %#v, want session trace id and tool span id", trace)
	}
}

func TestEndpointEventKeepsReportedTrace(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("post-tool", "claude")
	if err := logger.EndpointEvent("command.executed", "info", "done", &asymptoteobserve.Event{
		Session: &asymptoteobserve.SessionInfo{ID: "s1"},
		Trace:   &asymptoteobserve.TraceInfo{ID: "trace-1", SpanID: "span-1"},
		GenAI:   &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Call: &asymptoteobserve.GenAIToolCallInfo{ID: "toolu_1"}}},
	}); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}

	event := decodeSingleEndpointEvent(t, logPath)
	trace, _ := event["trace"].(map[string]interface{})
	if trace["id"] != "trace-1" || trace["span_id"] != "span-1" {
		t.Fatalf("trace = %#v, want reported trace preserved", trace)
	}
}

// An event with no model must not gain an empty one, and must not gain a gen_ai block it had no
// reason to have.
func TestEndpointEventWithoutAModelIsUntouched(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	logger := NewLoggerForPlatform("post-tool", "test")
	if err := logger.EndpointEvent("command.executed", "info", "ls", nil); err != nil {
		t.Fatalf("EndpointEvent returned error: %v", err)
	}

	events := readEndpointEvents(t, logPath)
	if _, ok := events[0]["model"]; ok {
		t.Fatal("an event with no model gained one")
	}
	if _, ok := events[0]["gen_ai"]; ok {
		t.Fatal("an event with no model gained a gen_ai block")
	}
}
