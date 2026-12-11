package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/handoff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// feedbackShareFixture is a feedback environment whose API host also serves the shared-trace API,
// as api.beacon.sh does, with a signed-in session that can do both.
type feedbackShareFixture struct {
	*feedbackEnv
	share *fakeShareServer
	url   string
}

func newFeedbackShareFixture(t *testing.T, scopes ...string) *feedbackShareFixture {
	t.Helper()
	t.Setenv(account.APIURLEnv, "")
	newShareEnv(t)
	fake := newFakeShareServer(t)
	fe := newFeedbackEnv(t)
	feedbackTarget, _ := url.Parse(fe.server.URL)
	traceTarget, _ := url.Parse(fake.server.URL)
	toFeedback, toTraces := httputil.NewSingleHostReverseProxy(feedbackTarget), httputil.NewSingleHostReverseProxy(traceTarget)
	combined := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == account.FeedbackPath {
			toFeedback.ServeHTTP(w, r)
			return
		}
		toTraces.ServeHTTP(w, r)
	}))
	t.Cleanup(combined.Close)
	// The share uploads go through beacon share's client (restored by newShareEnv's cleanup).
	shareHTTPClient = &http.Client{Timeout: 5 * time.Second}
	delete(fe.env, account.APIURLEnv)
	if len(scopes) == 0 {
		scopes = []string{account.ScopeFeedbackWrite, account.ScopeTracesWrite}
	}
	feedbackAccountLoad = func() (*account.Session, error) {
		return &account.Session{BaseURL: combined.URL, AccessToken: feedbackCmdToken, TokenType: "Bearer", User: account.User{ID: "u1", Email: "ada@example.com"}, Scopes: scopes, ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	fe.response = `{"id":"11111111-2222-3333-4444-555555555555","attributed":true,"shared_trace_id":"k3xabc","duplicate":false}`
	return &feedbackShareFixture{feedbackEnv: fe, share: fake, url: combined.URL}
}

func (f *feedbackShareFixture) uploaded() (requests int, events int) {
	f.share.mu.Lock()
	defer f.share.mu.Unlock()
	return len(f.share.requests), len(f.share.events)
}

func (f *feedbackShareFixture) attach(opts feedbackOptions) feedbackOptions {
	opts.attachShare = true
	opts.shareSession = shareTestSession
	if opts.file == "" {
		opts.file = f.bugDraft()
	}
	return opts
}

func sentSharedTrace(t *testing.T, body []byte) string {
	t.Helper()
	var wire struct {
		SharedTrace *struct {
			ExternalID string `json:"external_id"`
		} `json:"shared_trace"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.SharedTrace == nil {
		return ""
	}
	return wire.SharedTrace.ExternalID
}

func TestFeedbackAttachSharePrintNamesTheSessionAndSendsNothing(t *testing.T) {
	f := newFeedbackShareFixture(t)
	out, _, err := f.run(f.attach(feedbackOptions{print: true}))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Would first share claude_code session " + shareTestSession + " (4 events) to " + f.url, "Attached shared trace: claude_code:" + shareTestSession, "as Beacon sign-in ada@example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("--print lacks %q:\n%s", want, out)
		}
	}
	if requests, _ := f.uploaded(); requests != 0 || len(f.sent()) != 0 {
		t.Fatalf("--print reached the network: %d trace requests, %d reports", requests, len(f.sent()))
	}

	out, _, err = f.run(f.attach(feedbackOptions{print: true, json: true}))
	if err != nil {
		t.Fatal(err)
	}
	var printed struct {
		Share   *feedbackShareSummary `json:"share"`
		Payload json.RawMessage       `json:"payload"`
	}
	if err := json.Unmarshal([]byte(out), &printed); err != nil {
		t.Fatal(err)
	}
	if printed.Share == nil || printed.Share.ExternalID != "claude_code:"+shareTestSession || printed.Share.Events != 4 || sentSharedTrace(t, printed.Payload) != printed.Share.ExternalID {
		t.Fatalf("printed = %s", out)
	}
}

func TestFeedbackAttachShareSharesThenSendsTheLinkedReport(t *testing.T) {
	f := newFeedbackShareFixture(t)
	out, _, err := f.run(f.attach(feedbackOptions{yes: true}))
	if err != nil {
		t.Fatal(err)
	}
	if _, events := f.uploaded(); events != 4 {
		t.Fatalf("shared %d events", events)
	}
	if f.share.trace.Visibility != "direct" {
		t.Fatalf("visibility = %q", f.share.trace.Visibility)
	}
	sent := f.sent()
	if len(sent) != 1 || sent[0].auth != "Bearer "+feedbackCmdToken || sentSharedTrace(t, sent[0].body) != "claude_code:"+shareTestSession {
		t.Fatalf("report = %+v", sent)
	}
	if !strings.Contains(out, "Shared the session: https://beacon.sh/s/k3xabc") {
		t.Fatalf("out = %q", out)
	}

	// Sending again re-shares nothing new and the report is the same report.
	if _, _, err := f.run(f.attach(feedbackOptions{yes: true, file: ""})); err != nil {
		t.Fatal(err)
	}
	if _, events := f.uploaded(); events != 4 {
		t.Fatalf("re-send duplicated events: %d", events)
	}
}

// A session shared before its runtime's name had one spelling is still under that spelling on
// beacon.sh. The share updates that trace, and the report must link it rather than refusing the id
// the share went to.
func TestFeedbackAttachShareLinksTheTraceAnEarlierSpellingWasSharedAs(t *testing.T) {
	f := newFeedbackShareFixture(t)
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	previous := shareOpts.logPath
	shareOpts.logPath = logPath
	t.Cleanup(func() { shareOpts.logPath = previous })
	const session = "agent-session-1"
	for _, event := range shareFixtureEvents(t.TempDir()) {
		event.Harness = schema.HarnessInfo{Name: "MyAgent", CollectionMethod: schema.CollectionMethodHook}
		event.Session.ID = session
		if _, err := writer.AppendEvent(event, writer.Options{Path: logPath, UserMode: true}); err != nil {
			t.Fatal(err)
		}
	}
	f.share.id, f.share.trace, f.share.created = "MyAgent:"+session, &asymptoteobserve.ShareTraceV1{Visibility: "direct"}, "2026-09-01T00:00:00Z"

	opts := f.attach(feedbackOptions{yes: true})
	opts.shareSession = session
	if _, stderr, err := f.run(opts); err != nil {
		t.Fatalf("feedback: %v\n%s", err, stderr)
	}
	if f.share.id != "MyAgent:"+session || len(f.share.events) == 0 {
		t.Fatalf("trace %q holds %d events, want the earlier trace updated", f.share.id, len(f.share.events))
	}
	if sent := f.sent(); len(sent) != 1 || sentSharedTrace(t, sent[0].body) != "MyAgent:"+session {
		t.Fatalf("report = %+v, want it linked to MyAgent:%s", sent, session)
	}
}

func TestFeedbackAttachShareKeepsAnExistingTracesVisibility(t *testing.T) {
	f := newFeedbackShareFixture(t)
	if _, _, err := f.run(f.attach(feedbackOptions{yes: true})); err != nil {
		t.Fatal(err)
	}
	f.share.mu.Lock()
	f.share.trace.Visibility = "private"
	f.share.mu.Unlock()
	if _, _, err := f.run(f.attach(feedbackOptions{yes: true})); err != nil {
		t.Fatal(err)
	}
	if f.share.trace.Visibility != "private" {
		t.Fatalf("visibility changed to %q", f.share.trace.Visibility)
	}
}

func TestFeedbackAttachShareNeedsBothPermissions(t *testing.T) {
	cases := map[string][]string{
		"no feedback:write": {account.ScopeTracesWrite},
		"no traces:write":   {account.ScopeFeedbackWrite},
	}
	for name, scopes := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFeedbackShareFixture(t, scopes...)
			for _, print := range []bool{true, false} {
				_, _, err := f.run(f.attach(feedbackOptions{yes: !print, print: print}))
				if err == nil || !strings.HasPrefix(err.Error(), "--attach-share") {
					t.Fatalf("print=%v: err = %v", print, err)
				}
			}
			if requests, _ := f.uploaded(); requests != 0 || len(f.sent()) != 0 {
				t.Fatal("reached the network")
			}
		})
	}
	t.Run("--anonymous", func(t *testing.T) {
		f := newFeedbackShareFixture(t)
		if _, _, err := f.run(f.attach(feedbackOptions{yes: true, anonymous: true})); err == nil {
			t.Fatal("attached a trace to an anonymous report")
		}
		if requests, _ := f.uploaded(); requests != 0 || len(f.sent()) != 0 {
			t.Fatal("reached the network")
		}
	})
}

func TestFeedbackAttachShareNeverUsesAnAPIKeyFromTheEnvironment(t *testing.T) {
	f := newFeedbackShareFixture(t, account.ScopeFeedbackWrite)
	f.env[account.APIKeyEnv] = "bcn_api_someoneelse"
	// The key would go to the same service as the report, so only the refusal to take a credential
	// from the environment stands between it and the trace API.
	f.env[account.BaseURLEnv] = f.url
	t.Setenv(account.BaseURLEnv, f.url)
	if _, _, err := f.run(f.attach(feedbackOptions{yes: true})); err == nil {
		t.Fatal("shared with an API key from the environment")
	}
	if requests, _ := f.uploaded(); requests != 0 {
		t.Fatal("reached the trace API")
	}
}

func TestFeedbackAttachShareAsksSeparatelyAtATerminal(t *testing.T) {
	cases := []struct {
		name     string
		answers  string
		uploaded bool
		sent     bool
	}{
		{"yes to both", "y\ny\n", true, true},
		{"no to the share", "n\ny\n", false, false},
		{"yes to the share, no to the report", "y\nn\n", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFeedbackShareFixture(t)
			feedbackIsTTY = func() bool { return true }
			feedbackStdin = strings.NewReader(tc.answers)
			_, errOut, err := f.run(f.attach(feedbackOptions{}))
			if (err == nil) != tc.sent {
				t.Fatalf("err = %v", err)
			}
			if !strings.Contains(errOut, "Share claude_code session "+shareTestSession) {
				t.Fatalf("no share question:\n%s", errOut)
			}
			if _, events := f.uploaded(); (events > 0) != tc.uploaded {
				t.Fatalf("uploaded %d events", events)
			}
			if (len(f.sent()) == 1) != tc.sent {
				t.Fatalf("sent %d reports", len(f.sent()))
			}
		})
	}
}

func TestFeedbackAttachShareFailureSendsNoReport(t *testing.T) {
	f := newFeedbackShareFixture(t)
	f.share.failBatches = true
	_, _, err := f.run(f.attach(feedbackOptions{yes: true}))
	if err == nil || !strings.Contains(err.Error(), "nothing was sent to the feedback API") {
		t.Fatalf("err = %v", err)
	}
	if len(f.sent()) != 0 {
		t.Fatal("sent the report although the share failed")
	}
}

func TestFeedbackAttachShareIsRefusedWhenTelemetryIsOff(t *testing.T) {
	f := newFeedbackShareFixture(t)
	f.env["DO_NOT_TRACK"] = "1"
	if _, _, err := f.run(f.attach(feedbackOptions{yes: true})); err == nil {
		t.Fatal("sent with telemetry off")
	}
	if requests, _ := f.uploaded(); requests != 0 {
		t.Fatal("shared with telemetry off")
	}
}

func TestFeedbackShareFlagsNeedAttachShare(t *testing.T) {
	f := newFeedbackShareFixture(t)
	for _, opts := range []feedbackOptions{{shareSession: shareTestSession}, {shareHarness: "claude"}} {
		opts.file, opts.yes = f.bugDraft(), true
		if _, _, err := f.run(opts); err == nil || !strings.Contains(err.Error(), "--attach-share") {
			t.Fatalf("%+v: err = %v", opts, err)
		}
	}
	if requests, _ := f.uploaded(); requests != 0 || len(f.sent()) != 0 {
		t.Fatal("reached the network")
	}
}

func TestFeedbackAttachShareRefusesAnUnknownSession(t *testing.T) {
	f := newFeedbackShareFixture(t)
	opts := f.attach(feedbackOptions{yes: true})
	opts.shareSession = "ffffffff-0000-0000-0000-000000000000"
	if _, _, err := f.run(opts); err == nil {
		t.Fatal("attached an unknown session")
	}
	opts.shareSession, opts.shareHarness = shareTestSession, "nonsense"
	if _, _, err := f.run(opts); err == nil || !strings.Contains(err.Error(), "--share-harness") {
		t.Fatalf("err = %v", err)
	}
	if requests, _ := f.uploaded(); requests != 0 || len(f.sent()) != 0 {
		t.Fatal("reached the network")
	}
}

func TestFeedbackAttachShareRefusesATraceOnAnotherServiceThanTheReport(t *testing.T) {
	f := newFeedbackShareFixture(t)
	// The report goes where BEACON_API_URL says (here, the feedback server alone); the trace would
	// go to the sign-in's own API. A report that names a trace beacon.sh does not hold is refused,
	// so it must not be sent at all.
	f.env[account.APIURLEnv] = f.server.URL
	_, _, err := f.run(f.attach(feedbackOptions{yes: true}))
	if err == nil || !strings.Contains(err.Error(), "the trace would go to") {
		t.Fatalf("err = %v", err)
	}
	if requests, _ := f.uploaded(); requests != 0 || len(f.sent()) != 0 {
		t.Fatal("reached the network")
	}
}

// growingStdin answers the share question, and before the answer arrives the session records
// another turn, as the agent session a report is sent from keeps doing.
type growingStdin struct {
	r    io.Reader
	grow func()
	once sync.Once
}

func (g *growingStdin) Read(p []byte) (int, error) {
	g.once.Do(g.grow)
	return g.r.Read(p)
}

// The person agrees to share "N events": the upload sends those N, not what the session holds by
// the time it runs.
func TestFeedbackAttachShareUploadsOnlyWhatWasShown(t *testing.T) {
	f := newFeedbackShareFixture(t)
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, "src", "app")
	events := shareFixtureEvents(dir)
	later := events[len(events)-1]
	later.Timestamp = "2026-10-01T10:05:00.000000000Z"
	later.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages("Sent the report.")}}
	feedbackIsTTY = func() bool { return true }
	feedbackStdin = &growingStdin{r: strings.NewReader("y\ny\n"), grow: func() {
		handoffSources = func(handoff.StoreDirs) []handoff.Source {
			return []handoff.Source{stubHandoffSource{
				harness: handoff.HarnessClaude,
				sessions: []handoff.Session{{Harness: handoff.HarnessClaude, ID: shareTestSession, Directory: dir,
					SourcePath: filepath.Join(home, "store", shareTestSession+".jsonl"), UpdatedAt: time.Now()}},
				events: append(append([]schema.Event(nil), events...), later),
			}}
		}
	}}
	_, errOut, err := f.run(f.attach(feedbackOptions{}))
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	if !strings.Contains(errOut, "(4 events)") {
		t.Fatalf("the question did not name 4 events:\n%s", errOut)
	}
	if _, uploaded := f.uploaded(); uploaded != 4 {
		t.Fatalf("uploaded %d events, the person agreed to 4", uploaded)
	}
}

// A report sent without the session and sent again with --attach-share is a new report that links
// the trace; sending that one again is stored once.
func TestFeedbackAttachShareAfterAPlainSendIsANewReport(t *testing.T) {
	f := newFeedbackShareFixture(t)
	draft := f.bugDraft()
	if _, _, err := f.run(feedbackOptions{file: draft, yes: true}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, _, err := f.run(f.attach(feedbackOptions{file: draft, yes: true})); err != nil {
			t.Fatal(err)
		}
	}
	ids := sentReportIDs(t, f.feedbackEnv)
	if len(ids) != 3 || ids[0] == ids[1] || ids[1] != ids[2] {
		t.Fatalf("report ids = %v", ids)
	}
	if sentSharedTrace(t, f.sent()[0].body) != "" || sentSharedTrace(t, f.sent()[1].body) == "" {
		t.Fatal("the shared trace is not on the second report alone")
	}
}

// While the person reads the review, another upload (--follow, the pre-push hook) carries the
// trace past what they were shown. The trace already holds everything they agreed to share, so
// nothing more is uploaded and the report is sent, linked to it.
func TestFeedbackAttachShareWhenTheTraceMovedOnDuringTheReview(t *testing.T) {
	f := newFeedbackShareFixture(t)
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, "src", "app")
	events := shareFixtureEvents(dir)
	later := events[len(events)-1]
	later.Timestamp = "2026-10-01T10:05:00.000000000Z"
	later.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages("Sent the report.")}}
	feedbackIsTTY = func() bool { return true }
	feedbackStdin = &growingStdin{r: strings.NewReader("y\ny\n"), grow: func() {
		handoffSources = func(handoff.StoreDirs) []handoff.Source {
			return []handoff.Source{stubHandoffSource{
				harness: handoff.HarnessClaude,
				sessions: []handoff.Session{{Harness: handoff.HarnessClaude, ID: shareTestSession, Directory: dir,
					SourcePath: filepath.Join(home, "store", shareTestSession+".jsonl"), UpdatedAt: time.Now()}},
				events: append(append([]schema.Event(nil), events...), later),
			}}
		}
		// Another uploader shares the grown session.
		subject, err := resolveShareSubject(handoff.HarnessClaude, shareTestSession)
		if err != nil {
			t.Fatal(err)
		}
		payload := sharePayloadOf(t, subject)
		trace := payload.Trace
		f.share.mu.Lock()
		f.share.trace, f.share.events, f.share.created = &trace, append([]asymptoteobserve.TraceEventV1(nil), payload.Events...), "2026-10-01T10:06:00Z"
		f.share.mu.Unlock()
	}}
	_, errOut, err := f.run(f.attach(feedbackOptions{}))
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	if _, events := f.uploaded(); events != 5 {
		t.Fatalf("the trace holds %d events, want the other upload's 5 and nothing more", events)
	}
	if len(f.sent()) != 1 || sentSharedTrace(t, f.sent()[0].body) == "" {
		t.Fatal("the report was not sent linked to the trace")
	}
}
