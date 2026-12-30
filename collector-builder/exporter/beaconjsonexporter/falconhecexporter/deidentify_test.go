package falconhecexporter

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/beaconevent"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestFalconLineWriterDeidentifiesRetainedContent(t *testing.T) {
	d, err := asymptoteobserve.NewDeidentifier(asymptoteobserve.DeidentifyConfig{
		Enabled:     true,
		CustomTerms: []asymptoteobserve.DeidentifyTerm{{Label: "CLIENT", Term: "Northwind"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	w := newLineWriterWithDeidentifier("1.0.0", d)
	base := asymptoteobserve.NewEvent(asymptoteobserve.NewEventOptions{
		Action:  "prompt.submitted",
		Harness: asymptoteobserve.HarnessInfo{Name: "claude_code"},
	})
	base.Session = &asymptoteobserve.SessionInfo{ID: "falcon-sess"}
	base.Prompt = &asymptoteobserve.PromptInfo{Text: "Dear Jane Doe, send Northwind invoice to alice@northwind.example for $5,000."}
	base.Content = &asymptoteobserve.ContentInfo{Retention: asymptoteobserve.ContentRetentionFull, Included: true}

	line, err := w.Line(beaconevent.Event{Base: base})
	if err != nil {
		t.Fatalf("Line(): %v", err)
	}
	text := string(line)
	for _, leaked := range []string{"Jane Doe", "Northwind", "alice@northwind.example", "$5,000"} {
		if strings.Contains(text, leaked) {
			t.Errorf("falcon HEC line leaked %q: %s", leaked, text)
		}
	}
	var decoded asymptoteobserve.Event
	if err := json.Unmarshal(line, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Content == nil || decoded.Content.Retention != asymptoteobserve.ContentRetentionDeidentified {
		t.Fatalf("Content = %+v, want retention=deidentified", decoded.Content)
	}
}
