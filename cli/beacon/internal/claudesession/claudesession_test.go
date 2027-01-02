package claudesession

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestListFindsClaudeSessionsAndSubagents(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "-tmp-repo")
	mainPath := filepath.Join(project, "sess-1.jsonl")
	writeFile(t, mainPath, userLine("sess-1", "u1", "ship it")+"\n")
	writeFile(t, filepath.Join(project, "sessions-index.json"), `{"version":1,"entries":[{"sessionId":"sess-1","fullPath":`+quote(mainPath)+`,"projectPath":"/tmp/repo","gitBranch":"main"}]}`)

	subPath := filepath.Join(project, "sess-1", "subagents", "agent-a.jsonl")
	writeFile(t, subPath, userLine("sess-1", "su1", "inspect")+"\n")
	writeFile(t, strings.TrimSuffix(subPath, ".jsonl")+".meta.json", `{"agentType":"Explore","description":"inspect files","toolUseId":"toolu_sub"}`)

	store := &Store{ProjectsDir: root}
	refs, err := store.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(refs) != 2 {
		t.Fatalf("List returned %d refs, want 2: %+v", len(refs), refs)
	}
	if refs[0].ProjectPath != "/tmp/repo" {
		t.Fatalf("project path = %q, want index value", refs[0].ProjectPath)
	}
	if !refs[1].IsSidechain || refs[1].ParentSessionID != "sess-1" || refs[1].Meta == nil || refs[1].Meta.AgentType != "Explore" {
		t.Fatalf("subagent ref not populated: %+v", refs[1])
	}
}

func TestMapClaudeTranscriptProducesEndpointEvents(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/sess-1.jsonl", ProjectPath: "/tmp/repo"}
	records := decodeFixture(t, []string{
		userLine("sess-1", "u1", "add a health endpoint"),
		assistantLine("sess-1", "a1"),
		toolResultLine("sess-1", "r1", "toolu_bash", "ok", false),
	})

	mapped := MapSession(ref, records, MapOptions{})
	got := actions(mapped)
	want := []string{"session.started", "prompt.submitted", "tool.invoked", "token.usage", "agent.message", "command.executed"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("actions = %v, want %v", got, want)
	}
	for _, item := range mapped {
		ev := item.Event
		if ev.Harness.Name != Harness || ev.Harness.CollectionMethod != schema.CollectionMethodPoll {
			t.Fatalf("%s harness = %+v, want Claude poll", ev.Event.Action, ev.Harness)
		}
		if ev.Origin != schema.OriginLocal {
			t.Fatalf("%s origin = %q, want local", ev.Event.Action, ev.Origin)
		}
		if ev.Event.ID == "" {
			t.Fatalf("%s missing deterministic event id", ev.Event.Action)
		}
		if err := ev.Validate(); err != nil {
			t.Fatalf("%s failed validation: %v", ev.Event.Action, err)
		}
	}
	command := findAction(t, mapped, "command.executed")
	if command.Command == nil || command.Command.Command != "npm test" || command.Command.Output != "ok" {
		t.Fatalf("command = %+v, want npm test with output", command.Command)
	}
	usage := findAction(t, mapped, "token.usage")
	if usage.GenAI == nil || usage.GenAI.Usage == nil || usage.GenAI.Usage.InputTokens == nil || *usage.GenAI.Usage.InputTokens != 10 {
		t.Fatalf("usage = %+v, want input tokens", usage.GenAI)
	}
}

func TestMapClaudeBashResultMarkers(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/sess-1.jsonl", ProjectPath: "/tmp/repo"}
	call := assistantLine(ref.ID, "a1")
	result := toolResultLine(ref.ID, "r1", "toolu_bash", "partial", false)
	foreground := findAction(t, MapSession(ref, decodeFixture(t, []string{call, result}), MapOptions{}), "command.executed")

	for _, tc := range []struct {
		name, tool, input, resultFields string
		isError                         bool
		want                            map[string]interface{}
	}{
		{name: "requested in input", tool: "Bash", input: `,"run_in_background":true`,
			resultFields: `{"interrupted":false}`, want: map[string]interface{}{"claude_background": true}},
		{name: "reported in result", tool: "Bash", input: `,"run_in_background":false`,
			resultFields: `{"backgroundTaskId":"b123","interrupted":false}`, want: map[string]interface{}{"claude_background": true}},
		{name: "reported without interrupted", tool: "Bash", input: `,"run_in_background":false`,
			resultFields: `{"backgroundTaskId":"b123"}`, want: map[string]interface{}{"claude_background": true}},
		{name: "structured result error", tool: "Bash", resultFields: `{"interrupted":false,"is_error":true}`},
		{name: "interrupted", tool: "Bash",
			resultFields: `{"interrupted":true}`, want: map[string]interface{}{"claude_interrupted": true}},
		{name: "both signals", tool: "Bash",
			resultFields: `{"backgroundTaskId":"b123","interrupted":true}`, want: map[string]interface{}{"claude_background": true, "claude_interrupted": true}},
		{name: "foreground", tool: "Bash", resultFields: `{"backgroundTaskId":"","interrupted":false}`,
			want: map[string]interface{}{"claude_completed": true}},
		{name: "failed foreground", tool: "Bash", resultFields: `{"interrupted":false}`, isError: true},
		{name: "missing interrupted", tool: "Bash", resultFields: `{}`},
		{name: "malformed fields", tool: "Bash", resultFields: `{"backgroundTaskId":{},"interrupted":"true"}`},
		{name: "string false", tool: "Bash", resultFields: `{"interrupted":"false"}`},
		{name: "non-object result", tool: "Bash", resultFields: `[]`},
		{name: "PowerShell", tool: "PowerShell", input: `,"run_in_background":true`,
			resultFields: `{"backgroundTaskId":"b123","interrupted":true}`},
		{name: "PowerShell foreground", tool: "PowerShell", resultFields: `{"interrupted":false}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assistant := strings.Replace(call, `"name":"Bash","input":{"command":"npm test"}`,
				`"name":`+quote(tc.tool)+`,"input":{"command":"npm test"`+tc.input+`}`, 1)
			user := toolResultLine(ref.ID, "r1", "toolu_bash", "partial", tc.isError)
			user = strings.TrimSuffix(user, "}") + `,"toolUseResult":` + tc.resultFields + "}"
			mapped := MapSession(ref, decodeFixture(t, []string{assistant, user}), MapOptions{})
			invoked := findAction(t, mapped, "tool.invoked")
			if invoked.Raw != nil {
				t.Fatalf("invocation raw = %#v, want absent", invoked.Raw)
			}
			action := "command.executed"
			if tc.isError {
				action = "tool.failed"
			}
			event := findAction(t, mapped, action)
			if !reflect.DeepEqual(event.Raw, tc.want) {
				t.Fatalf("result raw = %#v, want %#v", event.Raw, tc.want)
			}
			if !tc.isError && event.Event.ID != foreground.Event.ID {
				t.Fatalf("result event id = %q, want %q", event.Event.ID, foreground.Event.ID)
			}
			if !tc.isError && tc.input == "" && tc.tool == "Bash" {
				event.Raw = nil
				if !reflect.DeepEqual(event, foreground) {
					t.Fatal("structured result changed fields other than raw")
				}
			}
		})
	}
}

// The skill_listing line is a Claude Code 2.1.291 transcript entry recorded by a beacon-oracle
// c01-presence run, trimmed to two skills: the index is one string in `content`, and `rendered`
// is the system-role text the model was sent.
func TestMapSkillListingAttachmentAsSystemContext(t *testing.T) {
	const session = "2cf4b751-7e9a-420d-81c6-99a7dd772fab"
	ref := SessionRef{ID: session, Path: "/tmp/" + session + ".jsonl", ProjectPath: "/home/agent/project"}
	listing := "- oracle-index: Lists the repository conventions. Skill index marker BCN-3WH4ST-C01I.\n- oracle-probe: Runs the repository probe procedure."
	records := decodeFixture(t, []string{
		`{"type":"attachment","attachment":{"type":"environment","snapshot":{"workingDirectory":"/home/agent/project"}},"uuid":"a0","timestamp":"2026-10-06T20:20:49.000Z","sessionId":"` + session + `","cwd":"/home/agent/project"}`,
		`{"parentUuid":"cb3d1f0e-5d1b-44c8-8ed1-60b2e7922da2","isSidechain":false,"attachment":{"type":"skill_listing","content":"- oracle-index: Lists the repository conventions. Skill index marker BCN-3WH4ST-C01I.\n- oracle-probe: Runs the repository probe procedure.","skillCount":2,"isInitial":true,"names":["oracle-index","oracle-probe"]},"type":"attachment","uuid":"f9b0a9f9-1240-4592-b7f7-3a0654c21ed4","timestamp":"2026-10-06T20:20:49.170Z","rendered":[{"content":"<system-reminder>\nThe following skills are available for use with the Skill tool:\n\n- oracle-index: Lists the repository conventions. Skill index marker BCN-3WH4ST-C01I.\n- oracle-probe: Runs the repository probe procedure.\n</system-reminder>"}],"renderedRole":"system","userType":"external","entrypoint":"sdk-cli","cwd":"/home/agent/project","sessionId":"` + session + `","version":"2.1.291","gitBranch":"master"}`,
		`{"type":"user","isMeta":true,"message":{"role":"user","content":"skill body"},"uuid":"u1","timestamp":"2026-10-06T20:20:50.000Z","sessionId":"` + session + `"}`,
	})

	mapped := MapSession(ref, records, MapOptions{})
	if got, want := strings.Join(actions(mapped), ","), "session.started,session.context"; got != want {
		t.Fatalf("actions = %q, want %q", got, want)
	}
	ev := findAction(t, mapped, "session.context")
	if ev.GenAI == nil {
		t.Fatal("session.context carries no gen_ai block")
	}
	parts := asymptoteobserve.GenAIText(ev.GenAI.SystemInstructions, "", asymptoteobserve.GenAIPartTypeText)
	if want := strings.Split(listing, "\n"); !slices.Equal(parts, want) {
		t.Fatalf("gen_ai.system_instructions parts = %q, want one per skill %q", parts, want)
	}
	if ev.Prompt != nil || ev.GenAI.Input != nil {
		t.Fatalf("the listing was recorded as operator input: prompt=%+v gen_ai.input=%+v", ev.Prompt, ev.GenAI.Input)
	}
	wantContext := &schema.SystemContextInfo{
		Kind:   asymptoteobserve.SystemContextSkillListing,
		Source: asymptoteobserve.SystemContextSourceTranscript,
		Skills: []schema.SkillRefInfo{
			{SkillName: "oracle-index", SkillNameHash: asymptoteobserve.SkillNameHash("oracle-index")},
			{SkillName: "oracle-probe", SkillNameHash: asymptoteobserve.SkillNameHash("oracle-probe")},
		},
	}
	if !reflect.DeepEqual(ev.SystemContext, wantContext) {
		t.Fatalf("system_context = %+v, want %+v", ev.SystemContext, wantContext)
	}
	if ev.Content == nil || !ev.Content.Included || ev.Content.Bytes != len(listing) {
		t.Fatalf("content = %+v, want the retained listing's marker", ev.Content)
	}
	provenance, _ := ev.Raw["claude_attachment"].(map[string]interface{})
	if provenance["type"] != "skill_listing" || provenance["is_initial"] != true || provenance["skill_count"] != float64(2) {
		t.Fatalf("raw.claude_attachment = %#v, want the attachment's type, isInitial and skillCount", ev.Raw["claude_attachment"])
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("context event failed validation: %v", err)
	}
}

// A subagent transcript starts its events with gen_ai.agent already set, so the listing has to be
// recorded alongside it; and a listing written as text blocks, without names, reads the same as a
// string.
func TestMapSkillListingOnSubagentTranscriptWithBlockContent(t *testing.T) {
	ref := SessionRef{ID: "agent-a", Path: "/tmp/sess-1/subagents/agent-a.jsonl", ProjectPath: "/tmp/repo", IsSidechain: true, ParentSessionID: "sess-1"}
	records := decodeFixture(t, []string{
		`{"type":"attachment","isSidechain":true,"attachment":{"type":"skill_listing","content":[{"type":"text","text":"- deploy: Deploy applications."},{"type":"text","text":"- review: Review a diff."}]},"uuid":"a1","timestamp":"2026-09-19T22:00:01.000Z","sessionId":"sess-1","cwd":"/tmp/repo"}`,
	})

	ev := findAction(t, MapSession(ref, records, MapOptions{}), "session.context")
	if ev.GenAI == nil || ev.GenAI.Agent == nil {
		t.Fatalf("gen_ai = %+v, want the subagent's agent info", ev.GenAI)
	}
	want := []string{"- deploy: Deploy applications.", "- review: Review a diff."}
	if got := asymptoteobserve.GenAIText(ev.GenAI.SystemInstructions, "", asymptoteobserve.GenAIPartTypeText); !slices.Equal(got, want) {
		t.Fatalf("subagent gen_ai.system_instructions = %q, want %q", got, want)
	}
	if ev.SystemContext == nil || len(ev.SystemContext.Skills) != 2 {
		t.Fatalf("subagent system_context = %+v, want both skills named", ev.SystemContext)
	}
}

// `beacon endpoint claude sync --print` runs the collector with Print, an Out writer and nothing
// to write or save. The collector has to hand Print to its sink: without it the sweep maps every
// event and prints none, and the dry run a user runs to see what sync would ship shows nothing.
func TestPrintSweepShowsEveryEventAndLeavesTheSessionForSync(t *testing.T) {
	dir := t.TempDir()
	projects := filepath.Join(dir, "projects")
	writeFile(t, filepath.Join(projects, "-tmp-repo", "sess-1.jsonl"), userLine("sess-1", "u1", "first")+"\n")

	var printed strings.Builder
	summary, err := CollectOnce(CollectOptions{Options: sessionsync.Options{Print: true, Out: &printed}, ProjectsDir: projects})
	if err != nil {
		t.Fatalf("print CollectOnce: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(printed.String()), "\n")
	if summary.EventsEmitted == 0 || printed.Len() == 0 || len(lines) != summary.EventsEmitted {
		t.Fatalf("printed %d lines for %d events:\n%s", len(lines), summary.EventsEmitted, printed.String())
	}
	var sawPrompt bool
	for _, line := range lines {
		var ev schema.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("print output is not one event per line: %v\n%s", err, line)
		}
		sawPrompt = sawPrompt || (ev.Event.Action == "prompt.submitted" && ev.Prompt != nil && ev.Prompt.Text == "first")
	}
	if !sawPrompt {
		t.Fatalf("print output has no prompt.submitted for the session's prompt:\n%s", printed.String())
	}

	logPath := filepath.Join(dir, "runtime.jsonl")
	real, err := CollectOnce(CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(dir, "state", "claude.json"), LogPath: logPath, Write: true, UserMode: true}, ProjectsDir: projects})
	if err != nil {
		t.Fatalf("sync after print: %v", err)
	}
	if real.EventsEmitted != summary.EventsEmitted || len(readLog(t, logPath)) != summary.EventsEmitted {
		t.Fatalf("sync after --print wrote %d events, want the %d the dry run showed", real.EventsEmitted, summary.EventsEmitted)
	}
}

func decodeFixture(t *testing.T, lines []string) []Record {
	t.Helper()
	records, stats, err := decodeRecords(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("decodeRecords: %v", err)
	}
	if stats.Malformed != 0 {
		t.Fatalf("malformed fixture: %+v", stats)
	}
	return records
}

func actions(mapped []MappedEvent) []string {
	out := make([]string, 0, len(mapped))
	for _, item := range mapped {
		out = append(out, item.Event.Event.Action)
	}
	return out
}

func findAction(t *testing.T, mapped []MappedEvent, action string) schema.Event {
	t.Helper()
	for _, item := range mapped {
		if item.Event.Event.Action == action {
			return item.Event
		}
	}
	t.Fatalf("no %s in %v", action, actions(mapped))
	return schema.Event{}
}

func readLog(t *testing.T, path string) []schema.Event {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []schema.Event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var ev schema.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("decode log line: %v", err)
		}
		out = append(out, ev)
	}
	return out
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func userLine(sessionID, uuid, text string) string {
	return `{"parentUuid":null,"isSidechain":false,"type":"user","message":{"role":"user","content":` + quote(text) + `},"uuid":` + quote(uuid) + `,"timestamp":"2026-09-19T22:00:00.000Z","cwd":"/tmp/repo","sessionId":` + quote(sessionID) + `,"version":"2.1.154","gitBranch":"main"}`
}

func assistantLine(sessionID, uuid string) string {
	return `{"parentUuid":"u1","isSidechain":false,"type":"assistant","message":{"model":"claude-sonnet-4-5","id":"msg_1","role":"assistant","content":[{"type":"text","text":"I'll run tests."},{"type":"tool_use","id":"toolu_bash","name":"Bash","input":{"command":"npm test"}}],"usage":{"input_tokens":10,"output_tokens":4,"cache_read_input_tokens":2}},"uuid":` + quote(uuid) + `,"timestamp":"2026-09-19T22:00:01.000Z","cwd":"/tmp/repo","sessionId":` + quote(sessionID) + `,"version":"2.1.154","gitBranch":"main"}`
}

func toolResultLine(sessionID, uuid, toolUseID, output string, isError bool) string {
	return `{"parentUuid":"a1","isSidechain":false,"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":` + quote(toolUseID) + `,"content":` + quote(output) + `,"is_error":` + boolString(isError) + `}]},"uuid":` + quote(uuid) + `,"timestamp":"2026-09-19T22:00:02.000Z","cwd":"/tmp/repo","sessionId":` + quote(sessionID) + `,"version":"2.1.154","gitBranch":"main"}`
}

func quote(s string) string {
	data, _ := json.Marshal(s)
	return string(data)
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func TestListUsesRecordedWorkspaceWhenIndexDoesNotNameIt(t *testing.T) {
	for _, tc := range []struct{ name, cwd, indexed, want string }{
		{"recorded hyphenated workspace", "/work/my-project", "", "/work/my-project"},
		{"index remains authoritative", "/work/my-project", "/indexed/project", "/indexed/project"},
		{"older record without cwd", "", "", filepath.FromSlash("/work/my/project")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			project := filepath.Join(root, "-work-my-project")
			path := filepath.Join(project, "sess-1.jsonl")
			row := map[string]interface{}{"type": "user", "sessionId": "sess-1", "uuid": "u1", "message": map[string]interface{}{"role": "user", "content": "Review the project."}}
			if tc.cwd != "" {
				row["cwd"] = tc.cwd
			}
			data, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, path, `{ "type":"file-history-snapshot", "snapshot":{} }`+"\n"+string(data)+"\n")
			if tc.indexed != "" {
				index, err := json.Marshal(map[string]interface{}{"version": 1, "entries": []interface{}{map[string]interface{}{"sessionId": "sess-1", "fullPath": path, "projectPath": tc.indexed}}})
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(project, "sessions-index.json"), string(index))
			}
			store, err := NewStore(root)
			if err != nil {
				t.Fatal(err)
			}
			refs, err := store.List()
			if err != nil {
				t.Fatal(err)
			}
			if len(refs) != 1 || refs[0].ProjectPath != tc.want {
				t.Fatalf("refs=%+v, want workspace %q", refs, tc.want)
			}
		})
	}
}

func TestDefaultProjectsDirFollowsClaudeConfigDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	t.Setenv("CLAUDE_CONFIG_DIR", "")
	got, err := DefaultProjectsDir()
	if err != nil {
		t.Fatalf("DefaultProjectsDir: %v", err)
	}
	if want := filepath.Join(home, ".claude", "projects"); got != want {
		t.Fatalf("default projects dir = %q, want %q", got, want)
	}

	config := filepath.Join(t.TempDir(), "claude-alt")
	t.Setenv("CLAUDE_CONFIG_DIR", config)
	got, err = DefaultProjectsDir()
	if err != nil {
		t.Fatalf("DefaultProjectsDir with CLAUDE_CONFIG_DIR: %v", err)
	}
	if want := filepath.Join(config, "projects"); got != want {
		t.Fatalf("projects dir with CLAUDE_CONFIG_DIR = %q, want %q", got, want)
	}

	// An explicit directory still wins over the environment.
	explicit := t.TempDir()
	store, err := NewStore(explicit)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if store.ProjectsDir != explicit {
		t.Fatalf("explicit dir = %q, want %q", store.ProjectsDir, explicit)
	}

	// With no explicit directory the store reads sessions from the relocated config directory.
	project := filepath.Join(config, "projects", "-tmp-repo")
	writeFile(t, filepath.Join(project, "sess-1.jsonl"), userLine("sess-1", "u1", "ship it")+"\n")
	store, err = NewStore("")
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	refs, err := store.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(refs) != 1 || refs[0].ID != "sess-1" {
		t.Fatalf("List under CLAUDE_CONFIG_DIR = %+v, want sess-1", refs)
	}
}

// Orca's native Claude chat runs Claude Code with entrypoint "orca", and every event of its
// transcript names Orca as the user agent; harness.name stays claude_code.
func TestMapOrcaTranscriptNamesOrcaAsUserAgent(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/sess-1.jsonl", ProjectPath: "/tmp/repo"}
	orca := func(line string) string {
		return strings.Replace(line, `{"parentUuid"`, `{"entrypoint":"orca","parentUuid"`, 1)
	}
	mapped := MapSession(ref, decodeFixture(t, []string{
		orca(userLine("sess-1", "u1", "add a health endpoint")),
		orca(assistantLine("sess-1", "a1")),
		orca(toolResultLine("sess-1", "r1", "toolu_bash", "ok", false)),
	}), MapOptions{})
	if len(mapped) == 0 {
		t.Fatal("no events mapped")
	}
	for _, item := range mapped {
		if item.Event.UserAgent == nil || item.Event.UserAgent.Name != "Orca" || item.Event.Harness.Name != Harness {
			t.Fatalf("%s: user_agent = %#v, harness = %q, want Orca on %s", item.Event.Event.Action, item.Event.UserAgent, item.Event.Harness.Name, Harness)
		}
	}
	for _, item := range MapSession(ref, decodeFixture(t, []string{userLine("sess-1", "u1", "hi")}), MapOptions{}) {
		if item.Event.UserAgent != nil {
			t.Fatalf("%s: user_agent = %#v outside Orca, want none", item.Event.Event.Action, item.Event.UserAgent)
		}
	}
}

// The editor extension's transcript records entrypoint "claude-vscode" in every VS Code based
// editor, so its events say the extension ran them and name no editor.
func TestMapExtensionTranscriptCarriesLaunchSurface(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/sess-1.jsonl", ProjectPath: "/tmp/repo"}
	for entrypoint, want := range map[string]string{"claude-vscode": "ide_extension", "cli": ""} {
		line := strings.Replace(userLine("sess-1", "u1", "hi"), `{"parentUuid"`, `{"entrypoint":"`+entrypoint+`","parentUuid"`, 1)
		mapped := MapSession(ref, decodeFixture(t, []string{line}), MapOptions{})
		if len(mapped) == 0 {
			t.Fatal("no events mapped")
		}
		for _, item := range mapped {
			if got := item.Event.Harness.LaunchSurface; got != want || item.Event.UserAgent != nil {
				t.Errorf("%s %s: launch surface = %q, user_agent = %#v, want %q and none", entrypoint, item.Event.Event.Action, got, item.Event.UserAgent, want)
			}
		}
	}
}

// Orca sets CLAUDE_CONFIG_DIR in its panes to a profile it rebuilds from the user's own config
// directory, so what Beacon's install writes goes to the user's, and the user's own
// CLAUDE_CONFIG_DIR is never mistaken for Orca's.
func TestInstallConfigDirPassesOverOrcasProfile(t *testing.T) {
	home := t.TempDir()
	profile := filepath.Join(t.TempDir(), "claude-profiles", "id", "home")
	user := filepath.Join(t.TempDir(), "my-claude")
	for _, tc := range []struct {
		name, configured, injected, userDir string
		want                                string
		orca                                bool
	}{
		{name: "no orca", want: filepath.Join(home, ".claude")},
		{name: "own config dir without orca", configured: user, want: user},
		{name: "orca profile over own dir", configured: profile, injected: profile, userDir: user, want: user, orca: true},
		{name: "orca profile over default", configured: profile + string(filepath.Separator), injected: profile, want: filepath.Join(home, ".claude"), orca: true},
		{name: "own dir set after orca", configured: user, injected: profile, userDir: user, want: user},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CLAUDE_CONFIG_DIR", tc.configured)
			t.Setenv("ORCA_CLAUDE_INJECTED_CONFIG_DIR", tc.injected)
			t.Setenv("ORCA_CLAUDE_USER_CONFIG_DIR", tc.userDir)
			got, orca := InstallConfigDir(home)
			if got != tc.want || orca != tc.orca {
				t.Fatalf("InstallConfigDir = %q, %v; want %q, %v", got, orca, tc.want, tc.orca)
			}
		})
	}
}

func TestInstallStateFilePassesOverOrcasProfile(t *testing.T) {
	home := t.TempDir()
	profile := filepath.Join(t.TempDir(), "claude-profiles", "id", "home")
	user := filepath.Join(t.TempDir(), "my-claude")
	for _, tc := range []struct {
		name, configured, injected, userDir string
		want                                string
	}{
		{name: "no orca", want: filepath.Join(home, ".claude.json")},
		{name: "own config dir without orca", configured: user, want: filepath.Join(user, ".claude.json")},
		{name: "orca profile over own dir", configured: profile, injected: profile, userDir: user, want: filepath.Join(user, ".claude.json")},
		// Beside ~/.claude, not in it, as Claude Code keeps it by default.
		{name: "orca profile over default", configured: profile, injected: profile, want: filepath.Join(home, ".claude.json")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CLAUDE_CONFIG_DIR", tc.configured)
			t.Setenv("ORCA_CLAUDE_INJECTED_CONFIG_DIR", tc.injected)
			t.Setenv("ORCA_CLAUDE_USER_CONFIG_DIR", tc.userDir)
			if got := InstallStateFile(home); got != tc.want {
				t.Fatalf("InstallStateFile = %q, want %q", got, tc.want)
			}
		})
	}
}
