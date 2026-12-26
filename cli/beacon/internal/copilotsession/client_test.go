package copilotsession

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// VS Code's Agent Host keeps its chats in Copilot CLI's session store, and workspace.yaml names the
// program that made each session. Both products' sessions are recorded under their own names.
func TestSessionIsNamedForTheProgramThatMadeIt(t *testing.T) {
	for client, want := range map[string]string{
		"vscode-agent-host": asymptoteobserve.HarnessVSCodeCopilot,
		"github/cli":        asymptoteobserve.HarnessCopilotCLI,
		"sdk":               asymptoteobserve.HarnessCopilotCLI,
		"":                  asymptoteobserve.HarnessCopilotCLI,
	} {
		root := t.TempDir()
		dir := filepath.Join(root, "session-state", "s1")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		files := map[string]string{
			WorkspaceFile: "id: s1\ncwd: /repo\nclient_name: " + client + "\n",
			EventsFile: `{"type":"session.start","id":"a","timestamp":"2026-12-01T10:00:00Z","data":{"sessionId":"s1"}}` + "\n" +
				`{"type":"user.message","id":"b","timestamp":"2026-12-01T10:00:01Z","data":{"content":"list the files","interactionId":"i1"}}` + "\n" +
				`{"type":"tool.execution_start","id":"c","timestamp":"2026-12-01T10:00:02Z","data":{"toolCallId":"call_1","toolName":"bash","arguments":{"command":"ls"}}}` + "\n" +
				`{"type":"tool.execution_complete","id":"d","timestamp":"2026-12-01T10:00:03Z","data":{"toolCallId":"call_1","success":true,"result":{"content":"a"}}}` + "\n",
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		store, err := NewStore(root)
		if err != nil {
			t.Fatal(err)
		}
		refs, err := store.List()
		if err != nil || len(refs) != 1 {
			t.Fatalf("refs = %v, %v", refs, err)
		}
		records, _, err := store.Read(refs[0])
		if err != nil {
			t.Fatal(err)
		}
		mapped := MapSession(refs[0], records, MapOptions{})
		if len(mapped) != 4 {
			t.Fatalf("client %q: %d events, want 4", client, len(mapped))
		}
		label := asymptoteobserve.HarnessDisplayName(want)
		for _, m := range mapped {
			if m.Event.Harness.Name != want || !strings.HasPrefix(m.Event.Message, label+" ") {
				t.Errorf("client %q: %s recorded as %s, %q", client, m.Event.Event.Action, m.Event.Harness.Name, m.Event.Message)
			}
		}
	}
}
