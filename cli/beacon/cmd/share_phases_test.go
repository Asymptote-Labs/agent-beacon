package cmd

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// A session shared from the runtime log carries each prompt and each phase of a call once, merged
// from every capture path's report under the id of the one written first, and every call of a tool
// call id its runtime reuses.
func TestShareFromTheLogCarriesEachPhaseOnceWithEveryPathsReports(t *testing.T) {
	env := newShareEnv(t)
	// Paths go into the lines JSON-encoded: a Windows path's backslashes are escapes otherwise.
	quoted := func(s string) string {
		data, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	line := func(ts, harness, method, id, action, session, rest string) string {
		return `{"timestamp":"` + ts + `","schema_version":"1","vendor":"asymptote","product":"beacon","severity":"info","event":{"id":"` + id + `","action":"` + action + `"},"harness":{"name":"` + harness + `","collection_method":"` + method + `"},"session":{"id":"` + session + `","working_directory":` + quoted(env.projectDir) + `}` + rest + `}`
	}
	bash := `,"gen_ai":{"tool":{"name":"Bash","call":{"id":"toolu_1"}}},"tool":{"name":"Bash"}`
	read := `,"gen_ai":{"tool":{"name":"read","call":{"id":"read_12"}}},"tool":{"name":"read"},"file":{"path":` + quoted(env.projectDir+"/a.go") + `}`
	lines := []string{
		line("2026-10-01T10:00:00Z", "claude_code", "hook", "e-prompt", "prompt.submitted", "log-paths", `,"prompt":{"id":"p1","text":"run the tests"}`),
		line("2026-10-01T10:00:01Z", "claude_code", "otlp", "e-prompt", "prompt.submitted", "log-paths", `,"prompt":{"id":"p1"}`),
		line("2026-10-01T10:00:02Z", "claude_code", "hook", "e-call", "tool.invoked", "log-paths", bash+`,"command":{"command":"go test ./..."}`),
		line("2026-10-01T10:00:03Z", "claude_code", "hook", "e-result", "command.executed", "log-paths", bash+`,"command":{"command":"go test ./...","output":"ok","exit_code":0}`),
		line("2026-10-01T10:00:07Z", "claude_code", "otlp", "e-result", "command.executed", "log-paths", bash+`,"command":{"command":"go test ./...","duration_ms":812}`),
		line("2026-10-01T11:00:01Z", "omp", "plugin", "call-read_12", "tool.invoked", "log-reused", read),
		line("2026-10-01T11:00:02Z", "omp", "plugin", "read-read_12", "file.read", "log-reused", read),
		line("2026-10-01T11:00:03Z", "omp", "plugin", "call-read_12", "tool.invoked", "log-reused", read),
		line("2026-10-01T11:00:04Z", "omp", "plugin", "read-read_12", "file.read", "log-reused", read),
	}
	if err := os.WriteFile(env.logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	share := func(session string) sharePayload {
		t.Helper()
		stdout, _, err := runShareCommand(t, "--session", session, "--print", "--log-path", env.logPath)
		if err != nil {
			t.Fatalf("share --session %s: %v", session, err)
		}
		var payload sharePayload
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("payload is not JSON: %v\n%s", err, stdout)
		}
		return payload
	}

	paths := share("log-paths").Events
	if len(paths) != 3 || paths[0].ID != "e-prompt" || paths[1].ID != "e-call" || paths[2].ID != "e-result" {
		t.Fatalf("events = %+v, want the prompt, the call and its result, each once under its first line's id", paths)
	}
	if got := strings.Join(paths[0].CollectionMethods, ","); got != "hook,otlp" {
		t.Fatalf("prompt reported by %s, want both paths", got)
	}
	result := paths[2]
	if result.Command == nil || result.Command.Output == nil || result.Command.Output.Text != "ok" || result.Command.DurationMS != 812 ||
		strings.Join(result.CollectionMethods, ",") != "hook,otlp" || result.EndedAt != "2026-10-01T10:00:07Z" {
		t.Fatalf("result = %+v, want the hook's output beside the export's duration", result)
	}
	if result.ActionID == "" || result.ActionID != paths[1].ActionID {
		t.Fatalf("call and result actions = %q %q, want one action", paths[1].ActionID, result.ActionID)
	}

	reused := share("log-reused").Events
	if len(reused) != 4 {
		t.Fatalf("events = %+v, want both calls of read_12 and their results", reused)
	}
	ids := map[string]bool{}
	for _, event := range reused {
		ids[event.ID] = true
	}
	if len(ids) != 4 || reused[0].ActionID == reused[2].ActionID || reused[2].ActionID != reused[3].ActionID {
		t.Fatalf("events = %+v, want four ids and each call its own action", reused)
	}
}
