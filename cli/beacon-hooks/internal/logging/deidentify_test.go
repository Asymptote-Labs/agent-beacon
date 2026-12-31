package logging

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestEncodeEndpointLineUsesDeidentifyConfig(t *testing.T) {
	asymptoteobserve.ResetDeidentifierCache()
	t.Cleanup(asymptoteobserve.ResetDeidentifierCache)

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	cfgBody := `{"user_mode":true,"deidentify":{"enabled":true,"custom_terms":[{"label":"CLIENT","term":"Northwind"}]}}`
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)

	ev := asymptoteobserve.NewEvent(asymptoteobserve.NewEventOptions{
		Action:  "prompt.submitted",
		Harness: asymptoteobserve.HarnessInfo{Name: "claude_code"},
		Message: "Submitted prompt",
	})
	ev.Session = &asymptoteobserve.SessionInfo{ID: "hook-sess"}
	ev.Prompt = &asymptoteobserve.PromptInfo{Text: "Dear Jane Doe, send Northwind invoice to alice@northwind.example for $7,500."}
	ev.Content = &asymptoteobserve.ContentInfo{Retention: asymptoteobserve.ContentRetentionFull, Included: true}

	line, err := encodeEndpointLine(&ev)
	if err != nil {
		t.Fatalf("encodeEndpointLine: %v", err)
	}
	text := string(line)
	for _, leaked := range []string{"Jane Doe", "Northwind", "alice@northwind.example", "$7,500"} {
		if strings.Contains(text, leaked) {
			t.Errorf("encoded hook line leaked %q: %s", leaked, text)
		}
	}

	var decoded asymptoteobserve.Event
	if err := json.Unmarshal(line, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Content == nil || decoded.Content.Retention != asymptoteobserve.ContentRetentionDeidentified || !decoded.Content.Redacted {
		t.Fatalf("Content = %+v, want retention=deidentified redacted=true", decoded.Content)
	}
}

func TestEncodeEndpointLineCompatRetentionForOlderCollector(t *testing.T) {
	d, err := asymptoteobserve.NewDeidentifier(asymptoteobserve.DeidentifyConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	ev := asymptoteobserve.NewEvent(asymptoteobserve.NewEventOptions{
		Action:  "prompt.submitted",
		Harness: asymptoteobserve.HarnessInfo{Name: "claude_code"},
		Message: "Submitted prompt",
	})
	ev.Session = &asymptoteobserve.SessionInfo{ID: "compat-sess"}
	ev.Prompt = &asymptoteobserve.PromptInfo{Text: "Dear Jane Doe, email alice@northwind.example."}
	ev.Content = asymptoteobserve.ContentMarker(ev.Prompt.Text)

	line, err := encodeEndpointLineWith(&ev, d, true)
	if err != nil {
		t.Fatalf("encodeEndpointLineWith: %v", err)
	}
	text := string(line)
	if strings.Contains(text, "Jane Doe") || strings.Contains(text, "alice@northwind.example") {
		t.Fatalf("compat-retention line leaked PII: %s", text)
	}
	var decoded asymptoteobserve.Event
	if err := json.Unmarshal(line, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Content == nil || decoded.Content.Retention != asymptoteobserve.ContentRetentionRedacted || !decoded.Content.Redacted {
		t.Fatalf("Content = %+v, want retention=redacted redacted=true for older collector compatibility", decoded.Content)
	}
	if decoded.Content.Hash != "" {
		t.Fatalf("Content.Hash = %q, want cleared when ephemeral key changed prompt", decoded.Content.Hash)
	}
}
