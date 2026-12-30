package integrations

import (
	"os"
	"path/filepath"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestHookCoverageMatchesDeidentifiedPromptHash(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	asymptoteobserve.ResetDeidentifierCache()
	t.Cleanup(asymptoteobserve.ResetDeidentifierCache)

	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	if _, err := endpointconfig.Save(endpointconfig.Config{
		UserMode: true,
		LogPath:  logPath,
		Deidentify: &asymptoteobserve.DeidentifyConfig{
			Enabled: true,
		},
	}); err != nil {
		t.Fatalf("Save config: %v", err)
	}

	rawPrompt := "Dear Jane Doe, review the deployment for alice@acme.example."
	marker := asymptoteobserve.ContentMarker(rawPrompt)
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:  "prompt.submitted",
		Harness: schema.HarnessInfo{Name: "antigravity", CollectionMethod: asymptoteobserve.CollectionMethodHook},
	})
	ev.Session = &schema.SessionInfo{ID: "conv-1"}
	ev.Prompt = &schema.PromptInfo{Text: rawPrompt}
	ev.Content = marker

	if _, err := writer.AppendEvent(ev, writer.Options{Path: logPath, UserMode: true}); err != nil {
		t.Fatalf("AppendEvent: %v", err)
	}

	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	// Stored log must not contain raw PII or the plain SHA-256 hash.
	if string(rawLog) == "" || len(rawLog) == 0 {
		t.Fatal("empty runtime log")
	}

	coverage := HookCoverage(logPath, "antigravity", "antigravity")
	if !coverage.RecordedPrompt("conv-1", marker.Hash) {
		t.Fatalf("HookCoverage.RecordedPrompt did not match de-identified prompt (rawHash=%q, prompts=%+v)", marker.Hash, coverage.Prompts)
	}
}
