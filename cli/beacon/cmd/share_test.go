package cmd

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/pflag"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/handoff"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedprivacy"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const shareTestSession = "5f0c1d2e-aaaa-4bbb-8ccc-000000000001"

// shareEnv isolates one share test: a home, a runtime log, a stub Claude Code store holding one
// session in projectDir, and seams that fail the test on any network use unless a test opts in.
type shareEnv struct {
	home       string
	projectDir string
	logPath    string
}

func newShareEnv(t *testing.T) *shareEnv {
	t.Helper()
	home := t.TempDir()
	testenv.SetHome(t, home)
	env := &shareEnv{home: home, projectDir: filepath.Join(home, "src", "app"), logPath: filepath.Join(home, "runtime.jsonl")}
	if err := os.MkdirAll(env.projectDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stubHandoffSources(t, stubHandoffSource{
		harness: handoff.HarnessClaude,
		sessions: []handoff.Session{{
			Harness: handoff.HarnessClaude, ID: shareTestSession, Title: "Fix the login test",
			Directory: env.projectDir, SourcePath: filepath.Join(home, "store", shareTestSession+".jsonl"),
			UpdatedAt: time.Now(),
		}},
		events: shareFixtureEvents(env.projectDir),
	})
	prevLoad, prevClient, prevTTY, prevStdin, prevGetenv, prevRemote := shareAccountLoad, shareHTTPClient, shareIsTTY, shareStdin, shareGetenv, shareGitRemote
	shareAccountLoad = func() (*account.Session, error) { return nil, account.ErrNotSignedIn }
	shareHTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected network request: %s %s", r.Method, r.URL)
		return nil, errors.New("no network in tests")
	})}
	shareIsTTY = func() bool { return false }
	shareStdin = strings.NewReader("")
	shareGetenv = func(string) string { return "" }
	shareGitRemote = func(string) string { return "" }
	t.Cleanup(func() {
		shareAccountLoad, shareHTTPClient, shareIsTTY, shareStdin, shareGetenv, shareGitRemote = prevLoad, prevClient, prevTTY, prevStdin, prevGetenv, prevRemote
	})
	return env
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func shareFixtureEvents(dir string) []schema.Event {
	base := func(ts, action, category string) schema.Event {
		e := schema.NewEvent(schema.NewEventOptions{Action: action, Category: category, Harness: schema.HarnessInfo{Name: handoff.HarnessClaude, CollectionMethod: schema.CollectionMethodPoll}})
		e.Timestamp = ts
		e.Session = &schema.SessionInfo{ID: shareTestSession, WorkingDirectory: dir}
		return e
	}
	prompt := base("2026-10-01T10:00:00.000000000Z", "prompt.submitted", "prompt")
	prompt.Prompt = &schema.PromptInfo{Text: "Fix the login test in " + dir + "/login_test.go"}
	call := base("2026-10-01T10:00:01.000000000Z", "tool.invoked", "tool")
	call.Tool = &schema.ToolInfo{Name: "Bash", Command: "go test ./..."}
	call.GenAI = &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Name: "Bash", Call: &schema.GenAIToolCallInfo{ID: "toolu_1", Arguments: map[string]interface{}{"command": "go test ./..."}}}}
	done := base("2026-10-01T10:00:02.000000000Z", "command.executed", "command")
	done.Tool = &schema.ToolInfo{Name: "Bash", Command: "go test ./..."}
	done.Command = &schema.CommandInfo{Command: "go test ./...", Output: "ok"}
	done.GenAI = &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Name: "Bash", Call: &schema.GenAIToolCallInfo{ID: "toolu_1"}}}
	answer := base("2026-10-01T10:00:03.000000000Z", "agent.message", "agent")
	answer.Model = "claude-sonnet-5-5"
	answer.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages("Fixed.")}}
	return []schema.Event{prompt, call, done, answer}
}

func runShareCommand(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	shareOpts = shareOptions{}
	for _, cmd := range []*pflag.FlagSet{shareCmd.Flags(), shareRefreshCmd.Flags()} {
		cmd.VisitAll(func(f *pflag.Flag) {
			if slice, ok := f.Value.(pflag.SliceValue); ok {
				_ = slice.Replace(nil)
				f.Changed = false
				return
			}
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	}
	var stdout, stderr bytes.Buffer
	rootCmd.SetOut(&stdout)
	rootCmd.SetErr(&stderr)
	rootCmd.SetArgs(append([]string{"share"}, args...))
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})
	err := rootCmd.Execute()
	return stdout.String(), stderr.String(), err
}

func TestShareFlagValidation(t *testing.T) {
	env := newShareEnv(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--visibility", "everyone"}, "--visibility must be"},
		{[]string{"--session", "abc", "--cwd", env.projectDir}, "none of the others can be"},
		{[]string{"--list", "--session", shareTestSession}, "--list shows candidates"},
		{[]string{"--list", "--print"}, "cannot be combined"},
		{[]string{"--harness", "notaruntime", "--print"}, "unsupported runtime"},
	} {
		_, _, err := runShareCommand(t, append(tc.args, "--log-path", env.logPath)...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("share %v: err = %v, want %q", tc.args, err, tc.want)
		}
	}
}

func TestShareDryRunPrintsThePayloadWithoutNetwork(t *testing.T) {
	env := newShareEnv(t)
	stdout, _, err := runShareCommand(t, "--cwd", env.projectDir, "--print", "--log-path", env.logPath)
	if err != nil {
		t.Fatalf("share --print: %v", err)
	}
	var payload sharePayload
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("payload is not JSON: %v\n%s", err, stdout)
	}
	if payload.ExternalID != "claude_code:"+shareTestSession || payload.Trace.Summary.Harness.Name != "claude_code" {
		t.Fatalf("identity = %q %q", payload.ExternalID, payload.Trace.Summary.Harness.Name)
	}
	if payload.Trace.SchemaVersion != asymptoteobserve.TraceSchemaVersion || payload.Trace.Title != "Fix the login test" || payload.Trace.Visibility != "" ||
		payload.Trace.Summary.Project == nil || payload.Trace.Summary.Project.Name != "app" {
		t.Fatalf("trace = %+v", payload.Trace)
	}
	if len(payload.Events) != 4 {
		t.Fatalf("events = %d: %s", len(payload.Events), stdout)
	}
	for i, event := range payload.Events {
		if event.Number != i+1 || event.ID == "" {
			t.Fatalf("event %d = %+v", i, event)
		}
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &raw); err != nil || raw["trace"] == nil || raw["events"] == nil {
		t.Fatalf("payload keys = %v (err %v)", raw, err)
	}
	if strings.Contains(stdout, env.home) {
		t.Fatalf("the payload names the local home directory:\n%s", stdout)
	}
	if !strings.Contains(stdout, "./login_test.go") {
		t.Fatalf("the prompt path was not made relative:\n%s", stdout)
	}
	if _, err := os.Stat(env.logPath); !os.IsNotExist(err) {
		t.Fatalf("a dry run wrote the runtime log: %v", err)
	}
	// --dry-run is the same, and --session takes a prefix.
	again, _, err := runShareCommand(t, "--session", shareTestSession[:8], "--dry-run", "--log-path", env.logPath)
	var second sharePayload
	if err != nil || json.Unmarshal([]byte(again), &second) != nil {
		t.Fatalf("--dry-run --session prefix: %v\n%s", err, again)
	}
	// Only the generation time differs between two runs.
	payload.Trace.Provenance.GeneratedAt, second.Trace.Provenance.GeneratedAt = "", ""
	first, _ := json.Marshal(payload)
	repeat, _ := json.Marshal(second)
	if string(first) != string(repeat) {
		t.Fatalf("--dry-run --session prefix differs:\n%s\n%s", first, repeat)
	}
}

func TestShareResolvesSessionsBySourcePathAndFromTheLog(t *testing.T) {
	env := newShareEnv(t)
	source := filepath.Join(env.home, "store", shareTestSession+".jsonl")
	if err := os.MkdirAll(filepath.Dir(source), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := runShareCommand(t, "--source-path", source, "--print", "--log-path", env.logPath)
	if err != nil || !strings.Contains(stdout, shareTestSession) {
		t.Fatalf("--source-path: err=%v out=%s", err, stdout)
	}

	// A Gemini CLI session exists only in the runtime log, in another directory.
	other := filepath.Join(env.home, "src", "tool")
	prompt := schema.NewEvent(schema.NewEventOptions{Action: "prompt.submitted", Category: "prompt", Harness: schema.HarnessInfo{Name: "gemini_cli", CollectionMethod: schema.CollectionMethodHook}})
	prompt.Session = &schema.SessionInfo{ID: "gem-session-1", WorkingDirectory: other}
	prompt.Prompt = &schema.PromptInfo{Text: "Add a flag"}
	if _, err := writer.AppendEvent(prompt, writer.Options{Path: env.logPath, UserMode: true}); err != nil {
		t.Fatal(err)
	}
	stdout, _, err = runShareCommand(t, "--cwd", other, "--print", "--log-path", env.logPath)
	if err != nil {
		t.Fatalf("--cwd from log: %v", err)
	}
	var payload sharePayload
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil || payload.ExternalID != "gemini_cli:gem-session-1" || len(payload.Events) != 1 {
		t.Fatalf("log payload = %+v (err %v)", payload, err)
	}

	list, _, err := runShareCommand(t, "--list", "--cwd", env.home, "--json", "--log-path", env.logPath)
	if err != nil {
		t.Fatal(err)
	}
	var listed struct {
		OK   bool `json:"ok"`
		Data struct {
			Sessions []handoff.Session `json:"sessions"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(list), &listed); err != nil || !listed.OK || len(listed.Data.Sessions) != 2 {
		t.Fatalf("list = %s (err %v)", list, err)
	}

	_, _, err = runShareCommand(t, "--cwd", filepath.Join(env.home, "empty"), "--print", "--log-path", env.logPath)
	if err == nil || !strings.Contains(err.Error(), "no agent session found") {
		t.Fatalf("empty dir: err = %v", err)
	}
}

// fakeShareServer is beacon.sh's shared-trace API, in memory, holding one trace under the external
// id it was created as.
type fakeShareServer struct {
	mu       sync.Mutex
	server   *httptest.Server
	id       string
	trace    *asymptoteobserve.ShareTraceV1
	events   []asymptoteobserve.TraceEventV1
	created  string
	requests []string
	auth     map[string]bool
	// failBatches makes every event upload fail, as an outage would.
	failBatches bool
}

func newFakeShareServer(t *testing.T) *fakeShareServer {
	f := &fakeShareServer{auth: map[string]bool{}}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		f.auth[r.Header.Get("Authorization")] = true
		id := strings.TrimPrefix(r.URL.Path, "/v1/traces/")
		switch {
		case r.Method == http.MethodPut:
			var trace asymptoteobserve.ShareTraceV1
			_ = json.NewDecoder(r.Body).Decode(&trace)
			created := f.trace == nil
			if !created && trace.Visibility == "" {
				trace.Visibility = f.trace.Visibility
			}
			if !created && trace.Title == "" {
				trace.Title = f.trace.Title
			}
			if trace.Visibility == "" {
				trace.Visibility = "direct"
			}
			if created {
				// beacon.sh stamps the trace when it creates it; the test clock stands in for it.
				f.created = shareNow().UTC().Format(time.RFC3339)
				f.id = id
			}
			f.trace = &trace
			fmt.Fprintf(w, `{"id":"k3xabc","external_id":%q,"url":"https://beacon.sh/s/k3xabc","visibility":%q,"event_count":%d,"created":%v}`, id, trace.Visibility, len(f.events), created)
		case r.Method == http.MethodPost && strings.HasSuffix(id, "/events/batch"):
			if f.failBatches {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, "want gzip", 400)
				return
			}
			data, _ := io.ReadAll(zr)
			var batch asymptoteobserve.ShareEventsBatchV1
			_ = json.Unmarshal(data, &batch)
			// As beacon.sh places events: an event with no number keeps the place stored under
			// its id, or goes after every stored event. The fake keeps that place in Number.
			for _, e := range batch.Events {
				at, last := -1, 0
				for i := range f.events {
					if f.events[i].ID == e.ID {
						at = i
					}
					last = max(last, f.events[i].Number)
				}
				switch {
				case e.Number == 0 && at >= 0:
					e.Number = f.events[at].Number
				case e.Number == 0:
					e.Number = last + 1
				}
				if at >= 0 {
					f.events[at] = e
				} else {
					f.events = append(f.events, e)
				}
			}
			fmt.Fprintf(w, `{"upserted":%d,"event_count":%d}`, len(batch.Events), len(f.events))
		case r.Method == http.MethodGet:
			if f.trace == nil || id != f.id {
				writeShareAPINotFound(w)
				return
			}
			last, maxNumber := "", 0
			for _, e := range f.events {
				if e.Number > maxNumber {
					last, maxNumber = e.ID, e.Number
				}
			}
			fmt.Fprintf(w, `{"id":"k3xabc","url":"https://beacon.sh/s/k3xabc","visibility":%q,"event_count":%d,"last_event_id":%q,"max_number":%d,"created_at":%q}`, f.trace.Visibility, len(f.events), last, maxNumber, f.created)
		default:
			writeShareAPINotFound(w)
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

// writeShareAPINotFound answers as beacon.sh's API does for a trace it does not have: a JSON 404.
func writeShareAPINotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	fmt.Fprintln(w, `{"error":"trace not found","detail":"trace not found"}`)
}

func (f *fakeShareServer) signIn(scopes ...string) {
	session := &account.Session{BaseURL: f.server.URL, AccessToken: "bcn_cli_secret_token", TokenType: "Bearer", User: account.User{ID: "u1", Email: "dev@example.com"}, Scopes: scopes}
	shareAccountLoad = func() (*account.Session, error) { return session, nil }
	shareHTTPClient = f.server.Client()
}

func TestShareUploadsAndRecordsTheShareLocally(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)

	stdout, stderr, err := runShareCommand(t, "--cwd", env.projectDir, "--json", "--log-path", env.logPath)
	if err != nil {
		t.Fatalf("share: %v\n%s", err, stderr)
	}
	var result struct {
		OK   bool        `json:"ok"`
		Data shareResult `json:"data"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || !result.OK {
		t.Fatalf("output = %s (err %v)", stdout, err)
	}
	want := shareResult{TraceID: "k3xabc", ExternalID: "claude_code:" + shareTestSession, SharedURL: "https://beacon.sh/s/k3xabc", Visibility: "direct", Harness: "claude_code", EventCount: 4, Uploaded: 4, SelectedBy: "recent"}
	if result.Data != want {
		t.Fatalf("result = %+v, want %+v", result.Data, want)
	}
	if strings.Contains(stdout+stderr, "bcn_cli_secret_token") {
		t.Fatal("the account token reached the output")
	}
	if !srv.auth["Bearer bcn_cli_secret_token"] || len(srv.events) != 4 || srv.trace.SchemaVersion != asymptoteobserve.TraceSchemaVersion {
		t.Fatalf("server saw auth=%v events=%d trace=%+v", srv.auth, len(srv.events), srv.trace)
	}
	if srv.trace.Visibility != "" && srv.trace.Visibility != "direct" {
		t.Fatalf("visibility sent = %q", srv.trace.Visibility)
	}

	// The local trace list now shows the session as shared.
	list, err := dashboard.ReadTraceList(env.logPath, dashboard.TraceQuery{State: "shared"})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Traces) != 1 || list.Traces[0].Sharing.URL != "https://beacon.sh/s/k3xabc" || list.Traces[0].Sharing.Visibility != "direct" || list.Traces[0].Sharing.SharedAt == "" {
		t.Fatalf("shared traces = %+v", list.Traces)
	}
	data, err := os.ReadFile(env.logPath)
	if err != nil {
		t.Fatal(err)
	}
	var event schema.Event
	if err := json.Unmarshal(bytes.TrimSpace(data), &event); err != nil {
		t.Fatal(err)
	}
	if event.Event.Action != asymptoteobserve.ActionSessionShared || event.Event.Fidelity != asymptoteobserve.FidelityInferred || event.Harness.CollectionMethod != "" || event.Session.ID != shareTestSession {
		t.Fatalf("session.shared event = %+v", event)
	}

	// Sharing again updates the same trace: nothing duplicates and the visibility is kept.
	if _, _, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatal(err)
	}
	if len(srv.events) != 4 {
		t.Fatalf("re-share duplicated events: %d", len(srv.events))
	}

	// A refresh sends what the server does not have, plus the call it holds without a result
	// (the prompt and the Bash call are on the server; the call is re-sent with its result).
	srv.mu.Lock()
	srv.events = srv.events[:2]
	srv.mu.Unlock()
	stdout, _, err = runShareCommand(t, "refresh", "claude_code:"+shareTestSession, "--json", "--log-path", env.logPath)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || result.Data.Uploaded != 3 || result.Data.EventCount != 4 {
		t.Fatalf("refresh result = %s (err %v)", stdout, err)
	}
}

func TestSharePublicNeedsConfirmation(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)

	_, _, err := runShareCommand(t, "--cwd", env.projectDir, "--visibility", "public", "--log-path", env.logPath)
	if err == nil || !strings.Contains(err.Error(), "--yes") || len(srv.requests) != 0 {
		t.Fatalf("non-terminal public share: err = %v, requests = %v", err, srv.requests)
	}

	shareIsTTY = func() bool { return true }
	for _, key := range []string{"CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TEAMCITY_VERSION"} {
		t.Setenv(key, "")
	}
	shareStdin = strings.NewReader("n\n")
	_, stderr, err := runShareCommand(t, "--cwd", env.projectDir, "--visibility", "public", "--log-path", env.logPath)
	if err == nil || !strings.Contains(stderr, "publicly?") || len(srv.requests) != 0 {
		t.Fatalf("declined public share: err = %v, requests = %v, stderr = %s", err, srv.requests, stderr)
	}

	shareStdin = strings.NewReader("y\n")
	if _, _, err := runShareCommand(t, "--cwd", env.projectDir, "--visibility", "public", "--log-path", env.logPath); err != nil {
		t.Fatalf("confirmed public share: %v", err)
	}
	if srv.trace == nil || srv.trace.Visibility != "public" {
		t.Fatalf("trace = %+v", srv.trace)
	}

	shareIsTTY = func() bool { return false }
	if _, _, err := runShareCommand(t, "--cwd", env.projectDir, "--visibility", "public", "--yes", "--log-path", env.logPath); err != nil {
		t.Fatalf("--yes public share: %v", err)
	}
}

func TestShareNeedsTheTracesWriteScope(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeProfileRead, account.ScopeMCPTokenCreate)
	stdout, _, err := runShareCommand(t, "--cwd", env.projectDir, "--json", "--log-path", env.logPath)
	if !errors.Is(err, account.ErrTracesWriteScope) || len(srv.requests) != 0 {
		t.Fatalf("err = %v, requests = %v", err, srv.requests)
	}
	if !strings.Contains(stdout, `"ok":false`) || !strings.Contains(stdout, "beacon login") {
		t.Fatalf("json error = %s", stdout)
	}

	// An API key stands in for the sign-in.
	shareGetenv = func(name string) string {
		if name == account.APIKeyEnv {
			return "bcn_api_test_key"
		}
		return ""
	}
	t.Setenv(account.BaseURLEnv, srv.server.URL)
	if _, _, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatalf("share with API key: %v", err)
	}
	if !srv.auth["Bearer bcn_api_test_key"] {
		t.Fatalf("auth = %v", srv.auth)
	}
}

func TestShareRefreshParsesExternalIDs(t *testing.T) {
	cases := map[string]struct {
		harness, session string
		ok               bool
	}{
		"claude_code:abc-123":        {handoff.HarnessClaude, "abc-123", true},
		"codex:rollout:1":            {handoff.HarnessCodex, "rollout:1", true},
		"cursor:sha256-0123456789ab": {"", "", false},
		"abc-123":                    {"", "", false},
		"nope:abc":                   {"", "", false},
	}
	for in, want := range cases {
		h, s, ok := parseShareExternalID(in)
		if ok != want.ok || h != want.harness || s != want.session {
			t.Errorf("parseShareExternalID(%q) = %q %q %v, want %+v", in, h, s, ok, want)
		}
	}
}

func TestShareLeavesALocalGitRemoteOut(t *testing.T) {
	env := newShareEnv(t)
	for _, remote := range []string{filepath.Join(env.home, "mirrors", "app.git"), "file://" + filepath.Join(env.home, "mirrors", "app.git")} {
		shareGitRemote = func(string) string { return remote }
		stdout, _, err := runShareCommand(t, "--cwd", env.projectDir, "--print", "--log-path", env.logPath)
		if err != nil {
			t.Fatalf("share --print: %v", err)
		}
		var payload sharePayload
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatal(err)
		}
		if payload.Trace.Summary.Repository != nil || strings.Contains(stdout, env.home) {
			t.Fatalf("remote %q leaked into the payload: %+v", remote, payload.Trace)
		}
	}
	shareGitRemote = func(string) string { return "https://tok@github.com/acme/app.git" }
	stdout, _, err := runShareCommand(t, "--cwd", env.projectDir, "--print", "--log-path", env.logPath)
	if err != nil || !strings.Contains(stdout, `"remote_url": "https://github.com/acme/app.git"`) {
		t.Fatalf("network remote: err=%v\n%s", err, stdout)
	}
}

func TestShareRefreshRefusesToDuplicateFromAnotherSource(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	if _, stderr, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatalf("share: %v\n%s", err, stderr)
	}

	// The store loses the session (its transcript was deleted); the runtime log still has it, as
	// hook events whose ids differ from the store's.
	stubHandoffSources(t, stubHandoffSource{
		harness: handoff.HarnessClaude,
		sessions: []handoff.Session{{
			Harness: handoff.HarnessClaude, ID: shareTestSession, Directory: env.projectDir, UpdatedAt: time.Now(),
		}},
		eventsErr: handoff.ErrNotFound,
	})
	for _, event := range shareFixtureEvents(env.projectDir) {
		event.Harness.CollectionMethod = schema.CollectionMethodHook
		if _, err := writer.AppendEvent(event, writer.Options{Path: env.logPath, UserMode: true}); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := runShareCommand(t, "refresh", "claude_code:"+shareTestSession, "--log-path", env.logPath)
	if err == nil || !strings.Contains(err.Error(), "duplicate every event") {
		t.Fatalf("refresh err = %v", err)
	}
	if len(srv.events) != 4 {
		t.Fatalf("server holds %d events after a refused refresh", len(srv.events))
	}
}

func TestShareRefreshKeepsATitleSetEarlier(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	if _, stderr, err := runShareCommand(t, "--cwd", env.projectDir, "--title", "Login fix", "--log-path", env.logPath); err != nil {
		t.Fatalf("share: %v\n%s", err, stderr)
	}
	if _, _, err := runShareCommand(t, "refresh", "claude_code:"+shareTestSession, "--log-path", env.logPath); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if _, _, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatalf("re-share: %v", err)
	}
	if srv.trace.Title != "Login fix" {
		t.Fatalf("title = %q, want the one set with --title", srv.trace.Title)
	}
	if _, _, err := runShareCommand(t, "--cwd", env.projectDir, "--title", "Renamed", "--log-path", env.logPath); err != nil {
		t.Fatal(err)
	}
	if srv.trace.Title != "Renamed" {
		t.Fatalf("an explicit --title did not apply: %q", srv.trace.Title)
	}
}

// A session shared before its runtime's name had one spelling keeps updating the trace it was
// shared as: an unknown runtime that writes its name in capitals was shared under them, and its
// trace is found there rather than created again under the lower-case name.
func TestShareKeepsTheTraceAnEarlierSpellingWasSharedAs(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	const session = "agent-session-1"
	for _, event := range shareFixtureEvents(env.projectDir) {
		event.Harness = schema.HarnessInfo{Name: "MyAgent", CollectionMethod: schema.CollectionMethodHook}
		event.Session.ID = session
		if _, err := writer.AppendEvent(event, writer.Options{Path: env.logPath, UserMode: true}); err != nil {
			t.Fatal(err)
		}
	}
	srv.id, srv.trace, srv.created = "MyAgent:"+session, &asymptoteobserve.ShareTraceV1{Visibility: "direct"}, "2026-09-01T00:00:00Z"

	if _, stderr, err := runShareCommand(t, "--session", session, "--log-path", env.logPath); err != nil {
		t.Fatalf("share: %v\n%s", err, stderr)
	}
	for _, request := range srv.requests {
		if strings.HasPrefix(request, "PUT ") && request != "PUT /v1/traces/MyAgent:"+session {
			t.Fatalf("requests = %v, want the trace shared as MyAgent:%s updated", srv.requests, session)
		}
	}
	if srv.id != "MyAgent:"+session || len(srv.events) == 0 {
		t.Fatalf("trace %q holds %d events, want the earlier trace updated", srv.id, len(srv.events))
	}
}

// pathMatchingSource is a store that, like the real ones, finds a session's events only by the
// store path it listed the session with.
type pathMatchingSource struct{ stubHandoffSource }

func (s pathMatchingSource) Events(session handoff.Session) ([]schema.Event, error) {
	if len(s.sessions) == 0 || session.SourcePath != s.sessions[0].SourcePath {
		return nil, handoff.ErrNotFound
	}
	return s.events, nil
}

func TestShareAlignSwitchesFromTheLogToTheStore(t *testing.T) {
	env := newShareEnv(t)
	storeSession := handoff.Session{Harness: handoff.HarnessClaude, ID: shareTestSession, Directory: env.projectDir, SourcePath: filepath.Join(env.home, "store", shareTestSession+".jsonl"), UpdatedAt: time.Now()}
	stubHandoffSources(t, pathMatchingSource{stubHandoffSource{harness: handoff.HarnessClaude, sessions: []handoff.Session{storeSession}, events: shareFixtureEvents(env.projectDir)}})
	shareOpts = shareOptions{logPath: env.logPath}

	storePlan, err := prepareShare(shareSubject{session: storeSession})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := storePlan.payload()
	if err != nil {
		t.Fatal(err)
	}
	var logEvents []schema.Event
	for _, event := range shareFixtureEvents(env.projectDir) {
		event.Harness.CollectionMethod = schema.CollectionMethodHook
		logEvents = append(logEvents, event)
	}
	// Found in the log: no store path.
	logSubject := shareSubject{session: handoff.Session{Harness: handoff.HarnessClaude, ID: shareTestSession, Directory: env.projectDir}, fromLog: true, logEvents: logEvents}
	logPlan, err := prepareShare(logSubject)
	if err != nil {
		t.Fatal(err)
	}
	last := stored.Events[len(stored.Events)-1].ID
	aligned, changed, err := alignShare(logPlan, "claude_code:"+shareTestSession, &asymptoteobserve.ShareTraceStateV1{LastEventID: last})
	if err != nil {
		t.Fatalf("align: %v", err)
	}
	payload, err := aligned.payload()
	if err != nil {
		t.Fatal(err)
	}
	if !changed || aligned.subject.fromLog || !slices.ContainsFunc(payload.Events, func(e asymptoteobserve.TraceEventV1) bool { return e.ID == last }) {
		t.Fatalf("did not switch to the store copy: changed=%v fromLog=%v", changed, aligned.subject.fromLog)
	}
}

// alternateSource is a store whose runtime Beacon has read two ways, as it has Grok 1.x sessions
// (handoff.AlternateEventSource): alternate is the session's events named the other way.
type alternateSource struct {
	pathMatchingSource
	alternate []schema.Event
}

func (s alternateSource) AlternateEvents(session handoff.Session) ([]schema.Event, bool, error) {
	if _, err := s.Events(session); err != nil {
		return nil, false, err
	}
	return s.alternate, true, nil
}

// A trace shared while Beacon read the session's store the other way (a Grok session shared
// before Beacon read updates.jsonl) is continued under the ids it holds, not refused as another
// copy, and later uploads keep reading the store that way.
func TestShareAlignContinuesATraceTheStoreNamedTheOtherWay(t *testing.T) {
	env := newShareEnv(t)
	storeSession := handoff.Session{Harness: handoff.HarnessClaude, ID: shareTestSession, Directory: env.projectDir, SourcePath: filepath.Join(env.home, "store", shareTestSession+".jsonl"), UpdatedAt: time.Now()}
	var renamed []schema.Event
	for i, event := range shareFixtureEvents(env.projectDir) {
		event.Event.ID = fmt.Sprintf("5a1e0000-0000-5000-8000-%012d", i)
		renamed = append(renamed, event)
	}
	stubHandoffSources(t, alternateSource{pathMatchingSource{stubHandoffSource{harness: handoff.HarnessClaude, sessions: []handoff.Session{storeSession}, events: shareFixtureEvents(env.projectDir)}}, renamed})
	shareOpts = shareOptions{logPath: env.logPath}

	shared := sharePayloadOf(t, shareSubject{session: storeSession, alternate: true})
	last := shared.Events[len(shared.Events)-1].ID
	holds := func(payload sharePayload) bool {
		return slices.ContainsFunc(payload.Events, func(e asymptoteobserve.TraceEventV1) bool { return e.ID == last })
	}
	plan, err := prepareShare(shareSubject{session: storeSession})
	if err != nil {
		t.Fatal(err)
	}
	if holds(sharePlanPayload(t, plan)) {
		t.Fatal("the store's own naming already names the trace's last event")
	}
	aligned, changed, err := alignShare(plan, "claude_code:"+shareTestSession, &asymptoteobserve.ShareTraceStateV1{LastEventID: last})
	if err != nil {
		t.Fatalf("align: %v", err)
	}
	if !changed || !aligned.subject.alternate || aligned.subject.fromLog || !holds(sharePlanPayload(t, aligned)) {
		t.Fatalf("did not continue under the other naming: changed=%v alternate=%v fromLog=%v", changed, aligned.subject.alternate, aligned.subject.fromLog)
	}
	if !holds(sharePayloadOf(t, aligned.subject)) {
		t.Fatal("a later upload of the aligned session reads the store's own naming again")
	}
}

// sharePayloadOf is the payload an upload of subject would send now.
func sharePayloadOf(t *testing.T, subject shareSubject) sharePayload {
	t.Helper()
	plan, err := prepareShare(subject)
	if err != nil {
		t.Fatal(err)
	}
	return sharePlanPayload(t, plan)
}

func sharePlanPayload(t *testing.T, plan sharePlan) sharePayload {
	t.Helper()
	payload, err := plan.payload()
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// A session read from the runtime log that another upload carried on while the person reviewed it
// is already covered: the log is read again to see that, rather than the copy the review was built
// from, which never holds the newer last event. The other upload's events are found under the
// trace's naming, also when the trace is keyed and the endpoint's key changed since.
func TestShareUploadOfALogSessionTheTraceMovedOnFrom(t *testing.T) {
	for _, keyed := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "keyed"}[keyed], func(t *testing.T) {
			env := newShareEnv(t)
			srv := newFakeShareServer(t)
			srv.signIn(account.ScopeTracesWrite)
			denied := fmt.Errorf("open store: %w", os.ErrPermission)
			stubHandoffSources(t, stubHandoffSource{harness: handoff.HarnessClaude, err: denied, eventsErr: denied})
			shareFixtureInLog(t, env)
			prevOpts := shareOpts
			shareOpts = shareOptions{logPath: env.logPath}
			t.Cleanup(func() { shareOpts = prevOpts })
			keyPath := filepath.Join(t.TempDir(), "metadata-hash-key")
			if keyed {
				prevCloud, prevHash := shareAutoCloud, shareMetadataHash
				t.Cleanup(func() { shareAutoCloud, shareMetadataHash = prevCloud, prevHash })
				shareAutoCloud = func() (bool, string) { return true, managedprivacy.MetadataOnly }
				shareKeyFile(t, keyPath, shareTestKey)
				shareMetadataHash = func() (string, string) { return asymptoteobserve.MetadataHashKeyed, keyPath }
			}

			subject, err := resolveShareSubject(handoff.HarnessClaude, shareTestSession)
			if err != nil || !subject.fromLog {
				t.Fatalf("subject fromLog=%v err=%v", subject.fromLog, err)
			}
			reviewedPlan, err := prepareShare(subject)
			if err != nil {
				t.Fatal(err)
			}
			reviewed := sharePlanPayload(t, reviewedPlan)

			// The session goes on, and another uploader shares it as it is now.
			later := shareFixtureEvents(env.projectDir)[3]
			later.Harness.CollectionMethod = schema.CollectionMethodHook
			later.Timestamp = "2026-10-01T10:05:00.000000000Z"
			later.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages("Sent the report.")}}
			if _, err := writer.AppendEvent(later, writer.Options{Path: env.logPath, UserMode: true}); err != nil {
				t.Fatal(err)
			}
			grown, err := resolveShareLog(subject.session)
			if err != nil {
				t.Fatal(err)
			}
			current := sharePayloadOf(t, grown)
			if len(current.Events) <= len(reviewed.Events) {
				t.Fatalf("the grown session has %d events, the reviewed %d", len(current.Events), len(reviewed.Events))
			}
			trace := current.Trace
			srv.mu.Lock()
			srv.trace, srv.events, srv.created = &trace, append([]asymptoteobserve.TraceEventV1(nil), current.Events...), "2026-10-01T10:06:00Z"
			srv.mu.Unlock()
			if keyed {
				// The endpoint gets a new key before the reviewed upload goes out.
				shareKeyFile(t, keyPath, shareTestOtherKey)
			}

			client, err := newShareClient()
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := shareUpload(context.Background(), client, subject, shareUploadOptions{Prepared: &reviewedPlan, PreparedAt: time.Now()}); err != nil {
				t.Fatalf("upload: %v", err)
			}
			srv.mu.Lock()
			defer srv.mu.Unlock()
			if len(srv.events) != len(current.Events) {
				t.Fatalf("the trace holds %d events, want the other upload's %d and nothing more", len(srv.events), len(current.Events))
			}
		})
	}
}

// The session.shared record says what the upload covered: shared_through is when the session was
// read, which precedes the record's own timestamp (taken after the upload). Share, refresh and the
// non-interactive upload path all write it.
func TestShareRecordCarriesSharedThrough(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	base := time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC)
	calls := 0
	shareNow = func() time.Time { calls++; return base.Add(time.Duration(calls) * time.Minute) }
	t.Cleanup(func() { shareNow = time.Now })

	check := func(what string) {
		t.Helper()
		data, err := os.ReadFile(env.logPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		var event schema.Event
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &event); err != nil {
			t.Fatal(err)
		}
		through, _ := event.Raw["shared_through"].(string)
		readAt, err := time.Parse(time.RFC3339Nano, through)
		if err != nil {
			t.Fatalf("%s: shared_through %q: %v", what, through, err)
		}
		recorded, err := time.Parse(time.RFC3339Nano, event.Timestamp)
		if err != nil || !readAt.Before(recorded) {
			t.Fatalf("%s: shared_through %s, record at %s: want the read before the record", what, through, event.Timestamp)
		}
	}
	if _, stderr, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatalf("share: %v\n%s", err, stderr)
	}
	check("share")
	if _, _, err := runShareCommand(t, "refresh", "claude_code:"+shareTestSession, "--log-path", env.logPath); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	check("refresh")
	prevOpts := shareOpts
	shareOpts = shareOptions{logPath: env.logPath}
	t.Cleanup(func() { shareOpts = prevOpts })
	subject, err := resolveShareSubject(handoff.HarnessClaude, shareTestSession)
	if err != nil {
		t.Fatal(err)
	}
	client, err := newShareClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := shareUpload(context.Background(), client, subject, shareUploadOptions{Record: true}); err != nil {
		t.Fatalf("upload: %v", err)
	}
	check("upload")
}

func TestSharePayloadRelatesAHandoff(t *testing.T) {
	env := newShareEnv(t)
	events := shareFixtureEvents(env.projectDir)
	handoffEvent := events[0]
	handoffEvent.Event.Action = "session.handoff"
	handoffEvent.Event.Category = "session"
	handoffEvent.Prompt = nil
	handoffEvent.Handoff = &schema.HandoffInfo{SourceHarness: "codex", SourceSessionID: "rollout-1"}
	stubHandoffSources(t, stubHandoffSource{
		harness:  handoff.HarnessClaude,
		sessions: []handoff.Session{{Harness: handoff.HarnessClaude, ID: shareTestSession, Directory: env.projectDir, UpdatedAt: time.Now()}},
		events:   append([]schema.Event{handoffEvent}, events...),
	})
	stdout, _, err := runShareCommand(t, "--cwd", env.projectDir, "--print", "--log-path", env.logPath)
	if err != nil {
		t.Fatal(err)
	}
	var payload sharePayload
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Trace.RelatedTo != asymptoteobserve.ShareExternalID("codex", "rollout-1") || payload.Trace.RelationshipType != asymptoteobserve.ShareRelationshipHandoff {
		t.Fatalf("relation = %q %q", payload.Trace.RelatedTo, payload.Trace.RelationshipType)
	}
}

// shareFixtureInLog writes the fixture session to the runtime log as hook events.
func shareFixtureInLog(t *testing.T, env *shareEnv) {
	t.Helper()
	for _, event := range shareFixtureEvents(env.projectDir) {
		event.Harness.CollectionMethod = schema.CollectionMethodHook
		if _, err := writer.AppendEvent(event, writer.Options{Path: env.logPath, UserMode: true}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestShareReadsTheLogWhenTheStoreCannotBeRead(t *testing.T) {
	env := newShareEnv(t)
	denied := fmt.Errorf("open store: %w", os.ErrPermission)
	// The store cannot even list its sessions; the log has the session.
	stubHandoffSources(t, stubHandoffSource{harness: handoff.HarnessClaude, err: denied, eventsErr: denied})
	shareFixtureInLog(t, env)
	for _, args := range [][]string{
		{"--cwd", env.projectDir},
		{"--session", shareTestSession},
		{"refresh", shareTestSession},
	} {
		stdout, _, err := runShareCommand(t, append(args, "--print", "--log-path", env.logPath)...)
		if err != nil {
			t.Fatalf("share %v: %v", args, err)
		}
		var payload sharePayload
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil || len(payload.Events) != 4 {
			t.Fatalf("share %v: payload = %s (err %v)", args, stdout, err)
		}
	}

	// The store lists the session but cannot read it: the log copy is shared.
	stubHandoffSources(t, stubHandoffSource{
		harness:   handoff.HarnessClaude,
		sessions:  []handoff.Session{{Harness: handoff.HarnessClaude, ID: shareTestSession, Directory: env.projectDir, UpdatedAt: time.Now()}},
		eventsErr: denied,
	})
	if _, _, err := runShareCommand(t, "--cwd", env.projectDir, "--print", "--log-path", env.logPath); err != nil {
		t.Fatalf("listed but unreadable: %v", err)
	}

	// With nothing in the log either, the store's error is the one reported.
	empty := filepath.Join(env.home, "empty.jsonl")
	_, _, err := runShareCommand(t, "--cwd", env.projectDir, "--print", "--log-path", empty)
	if err == nil || !strings.Contains(err.Error(), "permission") {
		t.Fatalf("err = %v, want the store's permission error", err)
	}
	stubHandoffSources(t, stubHandoffSource{harness: handoff.HarnessClaude, err: denied, eventsErr: denied})
	_, _, err = runShareCommand(t, "--session", shareTestSession, "--print", "--log-path", empty)
	if err == nil || !strings.Contains(err.Error(), "permission") {
		t.Fatalf("--session err = %v, want the store's permission error", err)
	}
}

func TestShareRefusesAnAmbiguousPrefix(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	twin := shareTestSession[:8] + "-ffff-4fff-8fff-000000000002"
	stubHandoffSources(t, stubHandoffSource{
		harness: handoff.HarnessClaude,
		sessions: []handoff.Session{
			{Harness: handoff.HarnessClaude, ID: shareTestSession, Directory: env.projectDir, UpdatedAt: time.Now()},
			{Harness: handoff.HarnessClaude, ID: twin, Directory: env.projectDir, UpdatedAt: time.Now()},
		},
		events: shareFixtureEvents(env.projectDir),
	})
	// Only one of the two is in the runtime log.
	shareFixtureInLog(t, env)
	for _, args := range [][]string{
		{"--session", shareTestSession[:8]},
		{"refresh", shareTestSession[:8]},
	} {
		_, _, err := runShareCommand(t, append(args, "--log-path", env.logPath)...)
		var ambiguous *handoff.AmbiguousError
		if !errors.As(err, &ambiguous) {
			t.Fatalf("share %v: err = %v, want the ambiguity", args, err)
		}
	}
	if len(srv.requests) != 0 {
		t.Fatalf("requests = %v", srv.requests)
	}
}

func TestShareAgainKeepsTheShareDate(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	first := time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC)
	shareNow = func() time.Time { return first }
	t.Cleanup(func() { shareNow = time.Now })
	if _, stderr, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatalf("share: %v\n%s", err, stderr)
	}
	later := first.Add(3 * time.Hour)
	shareNow = func() time.Time { return later }
	if _, stderr, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatalf("share again: %v\n%s", err, stderr)
	}
	list, err := dashboard.ReadTraceList(env.logPath, dashboard.TraceQuery{State: "shared"})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Traces) != 1 {
		t.Fatalf("shared traces = %+v", list.Traces)
	}
	sharing := list.Traces[0].Sharing
	if sharing.SharedAt != first.Format(time.RFC3339) || sharing.LastRefreshedAt != later.Format(time.RFC3339) {
		t.Fatalf("sharing = %+v, want shared_at %s and last_refreshed_at %s", sharing, first.Format(time.RFC3339), later.Format(time.RFC3339))
	}
	data, err := os.ReadFile(env.logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var second schema.Event
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &second); err != nil {
		t.Fatal(err)
	}
	if second.Raw["shared_at"] != first.Format(time.RFC3339) || !strings.Contains(second.Message, "refreshed") {
		t.Fatalf("second record = %q %+v", second.Message, second.Raw)
	}
}

// An endpoint that forwards to Beacon Cloud in Metadata-only mode shares no more than forwarding
// sends: no prompt, answer, output or derived title, and the same event ids a full share uses.
func TestShareFromAMetadataOnlyEndpointLeavesContentOut(t *testing.T) {
	env := newShareEnv(t)
	full, _, err := runShareCommand(t, "--cwd", env.projectDir, "--print", "--log-path", env.logPath)
	if err != nil {
		t.Fatalf("share --print: %v", err)
	}
	var fullPayload sharePayload
	if err := json.Unmarshal([]byte(full), &fullPayload); err != nil {
		t.Fatal(err)
	}

	prev := shareAutoCloud
	shareAutoCloud = func() (bool, string) { return true, managedprivacy.MetadataOnly }
	t.Cleanup(func() { shareAutoCloud = prev })
	stdout, _, err := runShareCommand(t, "--cwd", env.projectDir, "--print", "--log-path", env.logPath)
	if err != nil {
		t.Fatalf("share --print: %v", err)
	}
	var payload sharePayload
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("payload is not JSON: %v\n%s", err, stdout)
	}
	if payload.Trace.Title != "" {
		t.Fatalf("title = %q, want none: the session's title is its first prompt", payload.Trace.Title)
	}
	for _, content := range []string{"Fix the login test", "login_test.go", "Fixed.", `"output"`, `"arguments"`} {
		if strings.Contains(stdout, content) {
			t.Errorf("the metadata-only payload carries %q:\n%s", content, stdout)
		}
	}
	if len(payload.Events) != len(fullPayload.Events) {
		t.Fatalf("events = %d, a full share has %d", len(payload.Events), len(fullPayload.Events))
	}
	for i, event := range payload.Events {
		if event.ID != fullPayload.Events[i].ID {
			t.Errorf("event %d id = %s, a full share names it %s", i, event.ID, fullPayload.Events[i].ID)
		}
		if event.Content != nil && event.Content.Text != "" {
			t.Errorf("event %d carries text %q", i, event.Content.Text)
		}
	}
	if !strings.Contains(stdout, "go test ./...") {
		t.Errorf("the command line, which Metadata-only keeps, is missing:\n%s", stdout)
	}

	// A title the person typed is theirs to send.
	stdout, _, err = runShareCommand(t, "--cwd", env.projectDir, "--print", "--title", "Login fix", "--log-path", env.logPath)
	if err != nil || json.Unmarshal([]byte(stdout), &payload) != nil || payload.Trace.Title != "Login fix" {
		t.Fatalf("--title: err=%v title=%q", err, payload.Trace.Title)
	}

	// Standard forwarding shares the content, as before.
	shareAutoCloud = func() (bool, string) { return true, managedprivacy.Standard }
	stdout, _, err = runShareCommand(t, "--cwd", env.projectDir, "--print", "--log-path", env.logPath)
	if err != nil || json.Unmarshal([]byte(stdout), &payload) != nil || payload.Trace.Title != "Fix the login test" || !strings.Contains(stdout, "Fixed.") {
		t.Fatalf("standard: err=%v title=%q\n%s", err, payload.Trace.Title, stdout)
	}
}

// shareKeyFile writes a metadata hash key file and returns its path.
func shareKeyFile(t *testing.T, path, key string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// eventIDs is the ids of the events the fake beacon.sh holds, in its order.
func (f *fakeShareServer) eventIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]string, len(f.events))
	for i, e := range f.events {
		ids[i] = e.ID
	}
	return ids
}

// writesSince lists the requests after the first n that change something on beacon.sh.
func (f *fakeShareServer) writesSince(n int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var writes []string
	for _, r := range f.requests[n:] {
		if !strings.HasPrefix(r, http.MethodGet+" ") {
			writes = append(writes, r)
		}
	}
	return writes
}

// dropTail leaves beacon.sh holding only the first two events, as before the session went on.
func (f *fakeShareServer) dropTail() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = f.events[:2]
}

const (
	shareTestKey      = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	shareTestOtherKey = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
)

// A trace shared from an endpoint whose Metadata-only forwarding keys ids is named under the
// forwarding key it had then, so its ids are the ones forwarding sends. Every later upload (re-share,
// refresh, the --follow and pre-push path) keeps that naming after the endpoint gets a new key:
// nothing is refused and nothing is uploaded twice. Without the local record, the trace is still
// continued while the endpoint holds the key its ids are named under, and refused, saying why, when
// nothing here holds it.
func TestSharedTraceKeepsItsEventIDsWhenTheEndpointKeyChanges(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	plainOut, _, err := runShareCommand(t, "--cwd", env.projectDir, "--print", "--log-path", env.logPath)
	if err != nil {
		t.Fatal(err)
	}
	var plain sharePayload
	if err := json.Unmarshal([]byte(plainOut), &plain); err != nil {
		t.Fatal(err)
	}

	prevCloud, prevHash := shareAutoCloud, shareMetadataHash
	t.Cleanup(func() { shareAutoCloud, shareMetadataHash = prevCloud, prevHash })
	shareAutoCloud = func() (bool, string) { return true, managedprivacy.MetadataOnly }
	keyPath := shareKeyFile(t, filepath.Join(t.TempDir(), "metadata-hash-key"), shareTestKey)
	shareMetadataHash = func() (string, string) { return asymptoteobserve.MetadataHashKeyed, keyPath }
	forwarding, err := asymptoteobserve.NewMetadataDigest(asymptoteobserve.MetadataHashKeyed, []byte(shareTestKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, stderr, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatalf("share: %v\n%s", err, stderr)
	}
	shared := srv.eventIDs()
	if len(shared) != len(plain.Events) {
		t.Fatalf("shared %d events, the session has %d", len(shared), len(plain.Events))
	}
	for i, id := range shared {
		if want := forwarding.EventID(plain.Events[i].ID); id != want {
			t.Errorf("event %d is %s, want %s, the id forwarding sends", i, id, want)
		}
	}
	unchanged := func(step string) {
		t.Helper()
		if got := srv.eventIDs(); !slices.Equal(got, shared) {
			t.Fatalf("%s: beacon.sh holds %v, want %v", step, got, shared)
		}
	}

	// The endpoint gets a new key (a repair, or a disconnect and reconnect).
	shareKeyFile(t, keyPath, shareTestOtherKey)
	srv.dropTail()
	if _, _, err := runShareCommand(t, "refresh", "claude_code:"+shareTestSession, "--log-path", env.logPath); err != nil {
		t.Fatalf("refresh after the key changed: %v", err)
	}
	unchanged("refresh")
	if _, _, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatalf("re-share after the key changed: %v", err)
	}
	unchanged("re-share")
	srv.dropTail()
	subject, err := resolveShareSubject(handoff.HarnessClaude, shareTestSession)
	if err != nil {
		t.Fatal(err)
	}
	client, err := newShareClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := shareUpload(context.Background(), client, subject, shareUploadOptions{}); err != nil {
		t.Fatalf("upload after the key changed: %v", err)
	}
	unchanged("upload")

	// Without the record (another machine, a new home), the trace's key is nowhere here.
	if err := os.Remove(filepath.Join(env.home, ".beacon", "endpoint", shareKeysFileName)); err != nil {
		t.Fatal(err)
	}
	srv.dropTail()
	before := len(srv.requests)
	_, _, err = runShareCommand(t, "refresh", "claude_code:"+shareTestSession, "--log-path", env.logPath)
	if err == nil || !strings.Contains(err.Error(), "names its events under a key Beacon does not hold here") {
		t.Fatalf("refresh without the trace's key: %v", err)
	}
	if writes := srv.writesSince(before); len(writes) != 0 {
		t.Fatalf("a refused refresh wrote %v", writes)
	}

	// The endpoint's own key names the trace (as it names a trace Beacon Cloud built from the
	// forwarded events): it is continued under that key, and keeps it once the endpoint's changes.
	shareKeyFile(t, keyPath, shareTestKey)
	if _, _, err := runShareCommand(t, "refresh", "claude_code:"+shareTestSession, "--log-path", env.logPath); err != nil {
		t.Fatalf("refresh under the endpoint's key: %v", err)
	}
	unchanged("refresh under the endpoint's key")
	shareKeyFile(t, keyPath, shareTestOtherKey)
	srv.dropTail()
	if _, _, err := runShareCommand(t, "refresh", "claude_code:"+shareTestSession, "--log-path", env.logPath); err != nil {
		t.Fatalf("refresh after the key changed again: %v", err)
	}
	unchanged("refresh after the key changed again")
}

// Someone who cannot read the endpoint's key (a restricted system log) still shares from a keyed
// or omit endpoint: the trace is named under a key of its own, so no event carries a plain id, and
// every later upload keeps that naming, also once that person can read the endpoint's key.
func TestShareWithoutTheEndpointKeyNamesEventsUnderTheTracesOwnKey(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	plainOut, _, err := runShareCommand(t, "--cwd", env.projectDir, "--print", "--log-path", env.logPath)
	if err != nil {
		t.Fatal(err)
	}
	var plain sharePayload
	if err := json.Unmarshal([]byte(plainOut), &plain); err != nil {
		t.Fatal(err)
	}

	prevCloud, prevHash := shareAutoCloud, shareMetadataHash
	t.Cleanup(func() { shareAutoCloud, shareMetadataHash = prevCloud, prevHash })
	shareAutoCloud = func() (bool, string) { return true, managedprivacy.MetadataOnly }
	unreadable := filepath.Join(t.TempDir(), "metadata-hash-key")
	shareMetadataHash = func() (string, string) { return asymptoteobserve.MetadataHashOmit, unreadable }
	if _, stderr, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatalf("share without the endpoint's key: %v\n%s", err, stderr)
	}
	shared := srv.eventIDs()
	if len(shared) != len(plain.Events) {
		t.Fatalf("shared %d events, the session has %d", len(shared), len(plain.Events))
	}
	for i, id := range shared {
		if id == plain.Events[i].ID || !shareKeyedIDShape(id) {
			t.Errorf("event %d is named %s, not by a keyed id", i, id)
		}
	}

	if _, _, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatalf("re-share: %v", err)
	}
	if got := srv.eventIDs(); !slices.Equal(got, shared) {
		t.Fatalf("re-share: beacon.sh holds %v, want %v", got, shared)
	}

	keyPath := shareKeyFile(t, unreadable, shareTestKey)
	shareMetadataHash = func() (string, string) { return asymptoteobserve.MetadataHashKeyed, keyPath }
	srv.dropTail()
	if _, _, err := runShareCommand(t, "refresh", "claude_code:"+shareTestSession, "--log-path", env.logPath); err != nil {
		t.Fatalf("refresh once the endpoint's key is readable: %v", err)
	}
	if got := srv.eventIDs(); !slices.Equal(got, shared) {
		t.Fatalf("refresh: beacon.sh holds %v, want %v", got, shared)
	}
}

// A trace named by plain ids is not added to once the endpoint's Metadata-only forwarding keys
// ids, since every event added would carry a plain id; the refusal says so and nothing is written.
// Forwarding that keeps plain ids continues it.
func TestSharePlainTraceIsNotContinuedOnceForwardingKeysIDs(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	if _, stderr, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatalf("share: %v\n%s", err, stderr)
	}
	shared := srv.eventIDs()

	prevCloud, prevHash := shareAutoCloud, shareMetadataHash
	t.Cleanup(func() { shareAutoCloud, shareMetadataHash = prevCloud, prevHash })
	shareAutoCloud = func() (bool, string) { return true, managedprivacy.MetadataOnly }
	keyPath := shareKeyFile(t, filepath.Join(t.TempDir(), "metadata-hash-key"), shareTestKey)
	shareMetadataHash = func() (string, string) { return asymptoteobserve.MetadataHashKeyed, keyPath }
	before := len(srv.requests)
	for _, args := range [][]string{{"refresh", "claude_code:" + shareTestSession}, {"--cwd", env.projectDir}} {
		_, _, err := runShareCommand(t, append(args, "--log-path", env.logPath)...)
		if err == nil || !strings.Contains(err.Error(), "names its events by their plain ids") {
			t.Fatalf("%v once forwarding keys ids: %v", args, err)
		}
	}
	if writes := srv.writesSince(before); len(writes) != 0 {
		t.Fatalf("a refused upload wrote %v", writes)
	}

	shareMetadataHash = func() (string, string) { return asymptoteobserve.MetadataHashPlain, "" }
	srv.dropTail()
	if _, _, err := runShareCommand(t, "refresh", "claude_code:"+shareTestSession, "--log-path", env.logPath); err != nil {
		t.Fatalf("refresh with plain hashes: %v", err)
	}
	if got := srv.eventIDs(); !slices.Equal(got, shared) {
		t.Fatalf("refresh: beacon.sh holds %v, want %v", got, shared)
	}
}

// The diagnostics bundle names lines by keyed digests on a keyed endpoint and by none when hashes
// are omitted, since a plain digest of a line confirms a guessed line.
func TestEventSummariesFollowTheMetadataHashMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	if err := os.WriteFile(logPath, []byte(`{"timestamp":"2026-11-30T10:00:00Z","event":{"action":"prompt.submitted"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := []byte("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	for mode, want := range map[string]string{asymptoteobserve.MetadataHashKeyed: `"hash": "hmac:`, asymptoteobserve.MetadataHashOmit: ""} {
		digest, err := asymptoteobserve.NewMetadataDigest(mode, key)
		if err != nil {
			t.Fatal(err)
		}
		out := t.TempDir()
		if err := writeEventBundleFiles(out, logPath, false, digest.Hash); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(filepath.Join(out, "event-summaries.json"))
		if (want == "" && strings.Contains(string(data), `"hash"`)) || (want != "" && !strings.Contains(string(data), want)) {
			t.Errorf("%s summaries:\n%s", mode, data)
		}
	}
}

// A service with no trace API at the URL used answers with a web 404 page. The share stops there
// with that error instead of reading it as "not shared yet" and going on to create the trace.
func TestShareStopsWhenTheServiceHasNoTraceAPI(t *testing.T) {
	env := newShareEnv(t)
	var mu sync.Mutex
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "<!DOCTYPE html><html><body>404: This page could not be found.</body></html>")
	}))
	t.Cleanup(server.Close)
	session := &account.Session{BaseURL: server.URL, AccessToken: "bcn_cli_secret_token", TokenType: "Bearer", User: account.User{ID: "u1", Email: "dev@example.com"}, Scopes: []string{account.ScopeTracesWrite}}
	shareAccountLoad = func() (*account.Session, error) { return session, nil }
	shareHTTPClient = server.Client()

	_, _, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath)
	if err == nil || !strings.Contains(err.Error(), server.URL+" has no trace API (HTTP 404: endpoint not found)") {
		t.Fatalf("err = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 1 || requests[0] != "GET /v1/traces/claude_code:"+shareTestSession {
		t.Fatalf("requests = %v, want only the read", requests)
	}
	if _, err := os.Stat(env.logPath); !os.IsNotExist(err) {
		t.Fatalf("a failed share recorded itself in the runtime log: %v", err)
	}
}

func TestShareListDoesNotReintroduceStoredSubagent(t *testing.T) {
	env := newShareEnv(t)
	stubHandoffSources(t, stubHandoffSource{harness: handoff.HarnessClaude, sessions: []handoff.Session{{Harness: handoff.HarnessClaude, ID: "child", Subagent: true}}})
	prev := shareOpts
	t.Cleanup(func() { shareOpts = prev })
	shareOpts.logPath = handoffLog(t, "claude_code", "child", "child prompt")
	candidates, err := shareCandidates(handoffSources(handoff.StoreDirs{}), "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 0 {
		t.Fatalf("hidden child reappeared: %+v", candidates)
	}
	if err := shareNoSessionError(handoffSources(handoff.StoreDirs{}), "", env.projectDir); strings.Contains(err.Error(), "child") {
		t.Fatalf("hidden child in suggestions: %v", err)
	}
}

func TestShareListSkipsUnreadableStoreWhenEmpty(t *testing.T) {
	newShareEnv(t)
	sentinel := errors.New("synthetic unreadable store")
	stubHandoffSources(t, stubHandoffSource{harness: handoff.HarnessClaude, err: sentinel})
	previous := shareOpts
	t.Cleanup(func() { shareOpts = previous })
	shareOpts.logPath = filepath.Join(t.TempDir(), "absent.jsonl")
	got, err := shareCandidates(handoffSources(handoff.StoreDirs{}), "", "", 0)
	if len(got) != 0 || err != nil {
		t.Fatalf("got=%+v err=%v", got, err)
	}
}

func TestShareListLogErrorCompatibility(t *testing.T) {
	newShareEnv(t)
	previous := shareOpts
	t.Cleanup(func() { shareOpts = previous })
	shareOpts.logPath = t.TempDir() // a directory cannot be read as JSONL
	_, err := shareCandidates(nil, "", "", 0)
	var logErr *handoff.LogReadError
	if !errors.As(err, &logErr) {
		t.Fatalf("err = %v, want LogReadError", err)
	}
	source := stubHandoffSource{harness: handoff.HarnessClaude, sessions: []handoff.Session{{Harness: handoff.HarnessClaude, ID: "store-only"}}}
	got, err := shareCandidates([]handoff.Source{source}, "", "", 0)
	if err != nil || len(got) != 1 || got[0].FromLog {
		t.Fatalf("got=%+v err=%v", got, err)
	}
}

func TestShareCandidatesKeepPromptlessLogSessions(t *testing.T) {
	newShareEnv(t)
	dir := t.TempDir()
	stored := handoff.Session{Harness: handoff.HarnessClaude, ID: "older", Title: "older prompt", Directory: dir, UpdatedAt: time.Date(2026, 9, 25, 8, 0, 0, 0, time.UTC)}
	stubHandoffSources(t, stubHandoffSource{harness: handoff.HarnessClaude, sessions: []handoff.Session{stored}})
	prev := shareOpts
	t.Cleanup(func() { shareOpts = prev })
	// A newer session whose prompt the log no longer holds (rotated away, or recorded before
	// Beacon was installed) is still the most recent one here; it must not be taken for a subagent.
	shareOpts.logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	line := `{"timestamp":"2026-09-25T09:00:00Z","harness":{"name":"omp"},"session":{"id":"newer","working_directory":` + strconv.Quote(dir) + `},"event":{"action":"tool.invoked"}}`
	if err := os.WriteFile(shareOpts.logPath, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := shareCandidates(handoffSources(handoff.StoreDirs{}), "", dir, 1)
	if err != nil || len(got) != 1 || got[0].ID != "newer" || !got[0].FromLog {
		t.Fatalf("got=%+v err=%v; want the newer log-only session", got, err)
	}
}
