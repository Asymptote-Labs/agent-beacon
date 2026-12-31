package writer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestAppendEventAppliesDeidentifierWithSessionStability(t *testing.T) {
	d, err := asymptoteobserve.NewDeidentifier(asymptoteobserve.DeidentifyConfig{
		Enabled: true,
		CustomTerms: []asymptoteobserve.DeidentifyTerm{
			{Label: "PROJECT", Term: "Project Aurora"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	makeEvent := func(text string) schema.Event {
		ev := schema.NewEvent(schema.NewEventOptions{
			Action:  "prompt.submitted",
			Harness: schema.HarnessInfo{Name: "claude_code"},
		})
		ev.Session = &schema.SessionInfo{ID: "writer-sess"}
		ev.Prompt = &schema.PromptInfo{Text: text}
		ev.Content = &schema.ContentInfo{Retention: schema.ContentRetentionFull, Included: true}
		return ev
	}

	if _, err := AppendEvent(makeEvent("Dear Jane Doe, email alice@acme.example about Project Aurora."), Options{
		Path:         logPath,
		UserMode:     true,
		Deidentifier: d,
	}); err != nil {
		t.Fatalf("AppendEvent 1: %v", err)
	}
	if _, err := AppendEvent(makeEvent("Follow up with Jane Doe and alice@acme.example on $4,200."), Options{
		Path:         logPath,
		UserMode:     true,
		Deidentifier: d,
	}); err != nil {
		t.Fatalf("AppendEvent 2: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2", len(lines))
	}
	for i, line := range lines {
		var ev schema.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %d unmarshal: %v", i, err)
		}
		if ev.Content == nil || ev.Content.Retention != schema.ContentRetentionDeidentified || !ev.Content.Redacted {
			t.Fatalf("line %d content = %+v, want deidentified", i, ev.Content)
		}
		for _, leaked := range []string{"Jane Doe", "alice@acme.example", "Project Aurora", "$4,200"} {
			if strings.Contains(line, leaked) {
				t.Errorf("line %d leaked %q: %s", i, leaked, line)
			}
		}
	}

	var ev1, ev2 schema.Event
	_ = json.Unmarshal([]byte(lines[0]), &ev1)
	_ = json.Unmarshal([]byte(lines[1]), &ev2)
	if !strings.Contains(ev1.Prompt.Text, "[PERSON_1]") || !strings.Contains(ev2.Prompt.Text, "[PERSON_1]") {
		t.Errorf("placeholders not stable across writes:\n1: %s\n2: %s", ev1.Prompt.Text, ev2.Prompt.Text)
	}
	if !strings.Contains(ev1.Prompt.Text, "[EMAIL_1]") || !strings.Contains(ev2.Prompt.Text, "[EMAIL_1]") {
		t.Errorf("email placeholders not stable across writes:\n1: %s\n2: %s", ev1.Prompt.Text, ev2.Prompt.Text)
	}
}
