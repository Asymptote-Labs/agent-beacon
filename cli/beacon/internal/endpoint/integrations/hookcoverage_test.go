package integrations

import (
	"os"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
)

// Coverage can sit several rotations back, so every archive of the local view counts; an archive
// past it, kept only for forwarding, is not read.
func TestHookCoverageReadsTheArchivesOfTheLocalView(t *testing.T) {
	logPath := t.TempDir() + "/runtime.jsonl"
	paths := writer.RetainedLogPaths(logPath)
	hookLine := func(session string) string {
		return `{"timestamp":"2026-05-13T16:20:40Z","event":{"action":"prompt.submitted"},"harness":{"name":"devin","collection_method":"hook"},"session":{"id":"` + session + `"},"content":{"hash":"h-` + session + `"}}` + "\n"
	}
	for archive, session := range map[int]string{writer.LocalViewArchives: "in-view", writer.LocalViewArchives + 1: "past-view"} {
		if err := os.WriteFile(paths[archive], []byte(hookLine(session)), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	coverage := HookCoverage(logPath, "devin", "devin")
	if _, ok := coverage.From["in-view"]; !ok || !coverage.Prompts["in-view"]["h-in-view"] {
		t.Fatalf("coverage %+v lacks the session in archive .%d", coverage, writer.LocalViewArchives)
	}
	if _, ok := coverage.From["past-view"]; ok || coverage.Prompts["past-view"] != nil {
		t.Fatalf("coverage %+v read archive .%d, past the local view", coverage, writer.LocalViewArchives+1)
	}
}

// A hook reply is kept apart from a hook prompt: a collector asks RecordedReply for the one and
// RecordedPrompt for the other, and neither answers for the other's text.
func TestHookCoverageKeepsRepliesApartFromPrompts(t *testing.T) {
	logPath := t.TempDir() + "/runtime.jsonl"
	lines := `{"timestamp":"2026-12-09T10:00:00Z","event":{"action":"prompt.submitted"},"harness":{"name":"crush","collection_method":"hook"},"session":{"id":"s"},"content":{"hash":"h-prompt"}}
{"timestamp":"2026-12-09T10:00:05Z","event":{"action":"agent.message"},"harness":{"name":"crush","collection_method":"hook"},"session":{"id":"s"},"content":{"hash":"h-reply"}}
{"timestamp":"2026-12-09T10:00:06Z","event":{"action":"agent.message"},"harness":{"name":"crush","collection_method":"poll"},"session":{"id":"s"},"content":{"hash":"h-polled"}}
`
	if err := os.WriteFile(logPath, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	coverage := HookCoverage(logPath, "crush", "crush")
	if !coverage.RecordedReply("s", "h-reply") || coverage.RecordedReply("s", "h-prompt") {
		t.Fatalf("replies = %v, want only the hook reply", coverage.Replies)
	}
	if coverage.RecordedPrompt("s", "h-reply") {
		t.Fatalf("a reply's hash answered as a recorded prompt: %v", coverage.Prompts)
	}
	if coverage.RecordedReply("s", "h-polled") {
		t.Fatal("a poll event counted as hook coverage")
	}
}
