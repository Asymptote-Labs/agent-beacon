package cmd

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/handoff"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestSharePlanPayloadDeidentify(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	prevOpts := shareOpts
	prevDeid := shareDeidentifyConfig
	t.Cleanup(func() {
		shareOpts = prevOpts
		shareDeidentifyConfig = prevDeid
	})

	shareOpts = shareOptions{deidentify: true}
	shareDeidentifyConfig = func() (asymptoteobserve.DeidentifyConfig, error) {
		return asymptoteobserve.DeidentifyConfig{
			CustomTerms: []asymptoteobserve.DeidentifyTerm{
				{Label: "CLIENT", Term: "Northwind"},
			},
		}, nil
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
		events:     []asymptoteobserve.Event{e1, e2},
		deidentify: true,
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

func TestRecordShareDeidentifyPersistsAcrossRefreshes(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	prevOpts := shareOpts
	prevDeid := shareDeidentifyConfig
	t.Cleanup(func() {
		shareOpts = prevOpts
		shareDeidentifyConfig = prevDeid
	})

	const extID = "claude_code:persist-deid-1"
	if err := recordShareDeidentify(extID); err != nil {
		t.Fatalf("recordShareDeidentify: %v", err)
	}
	// Key recording must not wipe the deidentify flag, and deidentify must not require a key.
	key, err := recordedShareKey(extID)
	if err != nil || key != nil {
		t.Fatalf("recordedShareKey = (%v, %v), want (nil, nil)", key, err)
	}
	deid, err := recordedShareDeidentify(extID)
	if err != nil || !deid {
		t.Fatalf("recordedShareDeidentify = (%v, %v), want (true, nil)", deid, err)
	}

	// Simulate a subsequent refresh / --follow / pre-push run WITHOUT --deidentify set.
	shareOpts = shareOptions{deidentify: false}
	shareDeidentifyConfig = func() (asymptoteobserve.DeidentifyConfig, error) {
		return asymptoteobserve.DeidentifyConfig{}, nil
	}
	ev := asymptoteobserve.NewEvent(asymptoteobserve.NewEventOptions{
		Action:  "prompt.submitted",
		Harness: asymptoteobserve.HarnessInfo{Name: "claude_code"},
	})
	ev.Timestamp = "2026-04-12T10:00:01Z"
	ev.Session = &asymptoteobserve.SessionInfo{ID: "persist-deid-1", WorkingDirectory: "/Users/dev/app"}
	ev.Prompt = &asymptoteobserve.PromptInfo{Text: "Email alice@acme.example about $5,000."}
	ev.Content = &asymptoteobserve.ContentInfo{Retention: asymptoteobserve.ContentRetentionFull, Included: true}

	plan := sharePlan{
		subject: shareSubject{
			session: handoff.Session{Harness: "claude_code", ID: "persist-deid-1", Directory: "/Users/dev/app"},
		},
		events:     []asymptoteobserve.Event{ev},
		deidentify: deid,
	}
	payload, err := plan.payload()
	if err != nil {
		t.Fatalf("payload(): %v", err)
	}
	if payload.Trace.Summary.Content.Retention != asymptoteobserve.ContentRetentionDeidentified {
		t.Fatalf("retention = %q, want deidentified", payload.Trace.Summary.Content.Retention)
	}
	blob, _ := json.Marshal(payload)
	if strings.Contains(string(blob), "alice@acme.example") || strings.Contains(string(blob), "$5,000") {
		t.Fatalf("subsequent upload without --deidentify leaked PII: %s", string(blob))
	}
}

func TestDeidentifyShareKeysEventIDsAndClearsRawPromptHash(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	prevOpts := shareOpts
	prevDeid := shareDeidentifyConfig
	t.Cleanup(func() {
		shareOpts = prevOpts
		shareDeidentifyConfig = prevDeid
	})

	shareOpts = shareOptions{deidentify: true}
	shareDeidentifyConfig = func() (asymptoteobserve.DeidentifyConfig, error) {
		return asymptoteobserve.DeidentifyConfig{}, nil
	}

	const extID = "claude_code:keyed-deid-1"
	key, err := proposedShareKey(extID, shareForwarding{}, true)
	if err != nil || len(key) == 0 {
		t.Fatalf("proposedShareKey(..., keyIDs=true) = (%q, %v), want minted key", key, err)
	}

	rawPrompt := "Dear Jane Doe, email alice@acme.example."
	ev := asymptoteobserve.NewEvent(asymptoteobserve.NewEventOptions{
		Action:  "prompt.submitted",
		Harness: asymptoteobserve.HarnessInfo{Name: "claude_code"},
	})
	ev.Timestamp = "2026-04-12T10:00:01Z"
	ev.Session = &asymptoteobserve.SessionInfo{ID: "keyed-deid-1", WorkingDirectory: "/Users/dev/app"}
	ev.Prompt = &asymptoteobserve.PromptInfo{Text: rawPrompt}
	ev.Content = asymptoteobserve.ContentMarker(rawPrompt)

	plan := sharePlan{
		subject: shareSubject{
			session: handoff.Session{Harness: "claude_code", ID: "keyed-deid-1", Directory: "/Users/dev/app"},
		},
		events:     []asymptoteobserve.Event{ev},
		key:        key,
		deidentify: true,
	}
	payload, err := plan.payload()
	if err != nil {
		t.Fatalf("payload(): %v", err)
	}
	if len(payload.Events) != 1 {
		t.Fatalf("len(Events) = %d, want 1", len(payload.Events))
	}
	if !shareKeyedIDShape(payload.Events[0].ID) {
		t.Fatalf("de-identified share event ID = %q, want keyed UUID v8 shape", payload.Events[0].ID)
	}
	if payload.Events[0].Content != nil && payload.Events[0].Content.Hash != "" {
		t.Fatalf("de-identified share prompt leaked raw Content.Hash = %q", payload.Events[0].Content.Hash)
	}
}

func TestAlignShareRefusesPlainIDTraceUnderDeidentify(t *testing.T) {
	testenv.SetHome(t, t.TempDir())

	ev := asymptoteobserve.NewEvent(asymptoteobserve.NewEventOptions{
		Action:  "prompt.submitted",
		Harness: asymptoteobserve.HarnessInfo{Name: "claude_code"},
	})
	ev.Timestamp = "2026-04-12T10:00:01Z"
	ev.Session = &asymptoteobserve.SessionInfo{ID: "plain-to-deid-1", WorkingDirectory: "/Users/dev/app"}
	ev.Prompt = &asymptoteobserve.PromptInfo{Text: "Dear Jane Doe, email alice@acme.example."}
	ev.Content = &asymptoteobserve.ContentInfo{Retention: asymptoteobserve.ContentRetentionFull, Included: true}

	// Simulate an existing remote trace previously shared with plain IDs (key=nil).
	plainIDs := asymptoteobserve.ShareEventIDs([]asymptoteobserve.Event{ev})
	if len(plainIDs) != 1 || plainIDs[0] == "" {
		t.Fatalf("ShareEventIDs = %v, want 1 plain ID", plainIDs)
	}
	plainLastID := plainIDs[0]

	const extID = "claude_code:plain-to-deid-1"
	mintedKey, err := proposedShareKey(extID, shareForwarding{}, true)
	if err != nil || len(mintedKey) == 0 {
		t.Fatalf("proposedShareKey: (%v, %v)", mintedKey, err)
	}

	plan := sharePlan{
		subject: shareSubject{
			session: handoff.Session{Harness: "claude_code", ID: "plain-to-deid-1", Directory: "/Users/dev/app"},
			fromLog: true,
		},
		events:     []asymptoteobserve.Event{ev},
		key:        mintedKey,
		deidentify: true,
	}
	_, _, err = alignShare(plan, extID, &asymptoteobserve.ShareTraceStateV1{LastEventID: plainLastID})
	if err == nil {
		t.Fatal("alignShare allowed continuing a plain-ID remote trace under de-identification; want refusal error")
	}
	if !strings.Contains(err.Error(), "plain ids") || !strings.Contains(err.Error(), "de-identified") {
		t.Fatalf("alignShare error = %q, want mention of plain ids and de-identified", err.Error())
	}
}
