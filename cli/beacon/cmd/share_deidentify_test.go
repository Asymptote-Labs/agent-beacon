package cmd

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/handoff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestSharePlanPayloadDeidentify(t *testing.T) {
	prevOpts := shareOpts
	prevDeid := shareDeidentifyConfig
	t.Cleanup(func() {
		shareOpts = prevOpts
		shareDeidentifyConfig = prevDeid
	})

	shareOpts = shareOptions{deidentify: true}
	shareDeidentifyConfig = func() asymptoteobserve.DeidentifyConfig {
		return asymptoteobserve.DeidentifyConfig{
			CustomTerms: []asymptoteobserve.DeidentifyTerm{
				{Label: "CLIENT", Term: "Northwind"},
			},
		}
	}

	e1 := asymptoteobserve.NewEvent(asymptoteobserve.NewEventOptions{
		Action:  "prompt.submitted",
		Harness: asymptoteobserve.HarnessInfo{Name: "claude_code"},
		Message: "User prompt",
	})
	e1.Timestamp = "2026-04-12T10:00:01Z"
	e1.Session = &asymptoteobserve.SessionInfo{ID: "share-deid-1", WorkingDirectory: "/Users/dev/app"}
	e1.Prompt = &asymptoteobserve.PromptInfo{Text: "Dear Jane Doe, review Northwind contract for $18,000."}
	e1.Content = &asymptoteobserve.ContentInfo{Retention: asymptoteobserve.ContentRetentionFull, Included: true}

	e2 := asymptoteobserve.NewEvent(asymptoteobserve.NewEventOptions{
		Action:  "prompt.submitted",
		Harness: asymptoteobserve.HarnessInfo{Name: "claude_code"},
		Message: "Follow-up",
	})
	e2.Timestamp = "2026-04-12T10:00:05Z"
	e2.Session = &asymptoteobserve.SessionInfo{ID: "share-deid-1", WorkingDirectory: "/Users/dev/app"}
	e2.Prompt = &asymptoteobserve.PromptInfo{Text: "Send Jane Doe's approval to alice@northwind.example."}
	e2.Content = &asymptoteobserve.ContentInfo{Retention: asymptoteobserve.ContentRetentionFull, Included: true}

	plan := sharePlan{
		subject: shareSubject{
			session: handoff.Session{
				Harness:   "claude_code",
				ID:        "share-deid-1",
				Directory: "/Users/dev/app",
				Title:     "Dear Jane Doe, review Northwind contract",
			},
		},
		events: []asymptoteobserve.Event{e1, e2},
	}

	payload, err := plan.payload()
	if err != nil {
		t.Fatalf("payload(): %v", err)
	}
	if payload.Trace.Summary.Content.Retention != asymptoteobserve.ContentRetentionDeidentified {
		t.Fatalf("Summary.Content.Retention = %q, want %q", payload.Trace.Summary.Content.Retention, asymptoteobserve.ContentRetentionDeidentified)
	}
	if strings.Contains(payload.Trace.Title, "Jane Doe") || strings.Contains(payload.Trace.Title, "Northwind") {
		t.Errorf("Trace.Title leaked PII: %q", payload.Trace.Title)
	}
	if !strings.Contains(payload.Trace.Title, "[PERSON_1]") || !strings.Contains(payload.Trace.Title, "[CLIENT_1]") {
		t.Errorf("Trace.Title = %q, want [PERSON_1] and [CLIENT_1]", payload.Trace.Title)
	}

	blob, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	text := string(blob)
	for _, leaked := range []string{"Jane Doe", "Northwind", "$18,000", "alice@northwind.example"} {
		if strings.Contains(text, leaked) {
			t.Errorf("serialized share payload leaked %q", leaked)
		}
	}
}
