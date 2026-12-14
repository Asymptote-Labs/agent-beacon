package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/feedback"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

const feedbackCmdToken = "bcn_cli_feedbackcmdtoken"

// feedbackEnv stubs every seam of `beacon feedback` and records what reaches the server.
type feedbackEnv struct {
	t        *testing.T
	home     string
	server   *httptest.Server
	env      map[string]string
	mu       sync.Mutex
	requests []feedbackRequest
	status   int
	response string
}

type feedbackRequest struct {
	auth string
	body []byte
}

func newFeedbackEnv(t *testing.T) *feedbackEnv {
	t.Helper()
	e := &feedbackEnv{t: t, home: t.TempDir(), env: map[string]string{}, status: http.StatusCreated, response: `{"id":"11111111-2222-3333-4444-555555555555","attributed":false,"duplicate":false}`}
	e.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		e.mu.Lock()
		e.requests = append(e.requests, feedbackRequest{auth: r.Header.Get("Authorization"), body: body})
		status, response := e.status, e.response
		e.mu.Unlock()
		if r.URL.Path != account.FeedbackPath || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(e.server.Close)
	e.env[account.APIURLEnv] = e.server.URL

	prev := struct {
		opts    feedbackOptions
		load    func() (*account.Session, error)
		client  *http.Client
		getenv  func(string) string
		tty     func() bool
		stdin   io.Reader
		home    func() (string, error)
		environ func() feedback.Environment
	}{feedbackOpts, feedbackAccountLoad, feedbackHTTPClient, feedbackGetenv, feedbackIsTTY, feedbackStdin, feedbackHome, feedbackEnvironment}
	feedbackOpts = feedbackOptions{}
	feedbackAccountLoad = func() (*account.Session, error) { return nil, account.ErrNotSignedIn }
	feedbackHTTPClient = &http.Client{Timeout: 5 * time.Second}
	feedbackGetenv = func(key string) string { return e.env[key] }
	feedbackIsTTY = func() bool { return false }
	feedbackStdin = strings.NewReader("")
	feedbackHome = func() (string, error) { return e.home, nil }
	feedbackEnvironment = func() feedback.Environment {
		return feedback.Environment{BeaconVersion: "1.2.3", OS: "linux", Arch: "amd64", Endpoint: "installed", Destination: "local", Harnesses: []string{"codex", "claude"}}
	}
	t.Cleanup(func() {
		feedbackOpts, feedbackAccountLoad, feedbackHTTPClient, feedbackGetenv = prev.opts, prev.load, prev.client, prev.getenv
		feedbackIsTTY, feedbackStdin, feedbackHome, feedbackEnvironment = prev.tty, prev.stdin, prev.home, prev.environ
	})
	return e
}

func (e *feedbackEnv) draft(content string) string {
	e.t.Helper()
	path := filepath.Join(e.t.TempDir(), "draft.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return path
}

func (e *feedbackEnv) bugDraft() string {
	// The home path goes in JSON-encoded: on Windows it is full of backslashes.
	trying, _ := json.Marshal("beacon scan in " + e.home + "/src/app")
	return e.draft(`{"kind":"bug","summary":"scan crashes on an empty log","trying":` + string(trying) + `,"expected":"no findings","actual":"panic: token=abc123"}`)
}

func (e *feedbackEnv) run(opts feedbackOptions) (string, string, error) {
	feedbackOpts = opts
	var out, errOut bytes.Buffer
	err := runFeedbackSend(context.Background(), &out, &errOut)
	return out.String(), errOut.String(), err
}

func (e *feedbackEnv) sent() []feedbackRequest {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]feedbackRequest(nil), e.requests...)
}

func signedInWith(scopes ...string) func() (*account.Session, error) {
	return func() (*account.Session, error) {
		return &account.Session{BaseURL: account.DefaultBaseURL, AccessToken: feedbackCmdToken, User: account.User{Email: "ada@example.com"}, Scopes: scopes, ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
}

func TestFeedbackPrintSendsNothingAndShowsTheReport(t *testing.T) {
	e := newFeedbackEnv(t)
	out, _, err := e.run(feedbackOptions{file: e.bugDraft(), print: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.sent()) != 0 {
		t.Fatal("--print sent the report")
	}
	for _, want := range []string{"Bug report for the Beacon team", "scan crashes on an empty log", "beacon scan in ~/src/app", "token=[REDACTED]", "beacon_version: 1.2.3", "harnesses: claude,codex", "signed_in: no", e.server.URL + account.FeedbackPath, "not signed in to Beacon", "Nothing was sent."} {
		if !strings.Contains(out, want) {
			t.Errorf("--print output lacks %q:\n%s", want, out)
		}
	}
	for _, leak := range []string{"abc123", e.home} {
		if strings.Contains(out, leak) {
			t.Errorf("--print output shows %q", leak)
		}
	}
}

func TestFeedbackPrintJSONIsExactlyWhatIsSent(t *testing.T) {
	e := newFeedbackEnv(t)
	draft := e.bugDraft()
	out, _, err := e.run(feedbackOptions{file: draft, print: true, json: true})
	if err != nil {
		t.Fatal(err)
	}
	var printed struct {
		Destination string          `json:"destination"`
		Review      string          `json:"review"`
		Payload     json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal([]byte(out), &printed); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if printed.Destination != e.server.URL+account.FeedbackPath || printed.Review == "" {
		t.Fatalf("printed = %+v", printed)
	}
	if _, _, err := e.run(feedbackOptions{file: draft, yes: true}); err != nil {
		t.Fatal(err)
	}
	sent := e.sent()
	if len(sent) != 1 {
		t.Fatalf("%d requests", len(sent))
	}
	var a, b any
	if err := json.Unmarshal(printed.Payload, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(sent[0].body, &b); err != nil {
		t.Fatal(err)
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if !bytes.Equal(ja, jb) {
		t.Fatalf("--print showed\n%s\nbut sent\n%s", ja, jb)
	}
}

func TestFeedbackYesSendsAnonymouslyWithoutASignIn(t *testing.T) {
	e := newFeedbackEnv(t)
	out, _, err := e.run(feedbackOptions{file: e.bugDraft(), yes: true})
	if err != nil {
		t.Fatal(err)
	}
	sent := e.sent()
	if len(sent) != 1 || sent[0].auth != "" {
		t.Fatalf("requests = %+v", sent)
	}
	var body map[string]any
	if err := json.Unmarshal(sent[0].body, &body); err != nil {
		t.Fatal(err)
	}
	if body["schema"] != feedback.SchemaVersion || body["kind"] != "bug" {
		t.Fatalf("body = %v", body)
	}
	if env := body["environment"].(map[string]any); env["signed_in"] != "no" {
		t.Fatalf("environment = %v", env)
	}
	if strings.Contains(string(sent[0].body), "abc123") || strings.Contains(string(sent[0].body), e.home) {
		t.Fatalf("sent a secret or the home directory: %s", sent[0].body)
	}
	if !strings.Contains(out, "anonymously") {
		t.Fatalf("out = %q", out)
	}
}

func TestFeedbackSignsWithAScopedSignIn(t *testing.T) {
	e := newFeedbackEnv(t)
	// The sign-in is for the service the test server stands in for: the account token goes only to
	// a host of the service that issued it (account.APIBelongsToService).
	feedbackAccountLoad = func() (*account.Session, error) {
		return &account.Session{BaseURL: e.server.URL, AccessToken: feedbackCmdToken, User: account.User{Email: "ada@example.com"}, Scopes: []string{account.ScopeTracesWrite, account.ScopeFeedbackWrite}, ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	e.env[account.APIURLEnv] = e.server.URL
	e.response = `{"id":"11111111-2222-3333-4444-555555555555","attributed":true,"duplicate":false}`
	out, _, err := e.run(feedbackOptions{file: e.bugDraft(), yes: true})
	if err != nil {
		t.Fatal(err)
	}
	sent := e.sent()
	if len(sent) != 1 || sent[0].auth != "Bearer "+feedbackCmdToken {
		t.Fatalf("auth = %q", sent[0].auth)
	}
	if !strings.Contains(string(sent[0].body), `"signed_in":"yes"`) {
		t.Fatalf("body = %s", sent[0].body)
	}
	if !strings.Contains(out, "signed as ada@example.com") || strings.Contains(out, feedbackCmdToken) {
		t.Fatalf("out = %q", out)
	}
}

func TestFeedbackWithoutTheScopeOrWithAnonymousSendsNoToken(t *testing.T) {
	for name, setup := range map[string]func(*feedbackEnv) feedbackOptions{
		"sign-in without the scope": func(e *feedbackEnv) feedbackOptions {
			feedbackAccountLoad = signedInWith(account.ScopeTracesWrite)
			return feedbackOptions{file: e.bugDraft(), yes: true}
		},
		"--anonymous": func(e *feedbackEnv) feedbackOptions {
			feedbackAccountLoad = signedInWith(account.ScopeFeedbackWrite)
			return feedbackOptions{file: e.bugDraft(), yes: true, anonymous: true}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newFeedbackEnv(t)
			if _, _, err := e.run(setup(e)); err != nil {
				t.Fatal(err)
			}
			if sent := e.sent(); len(sent) != 1 || sent[0].auth != "" {
				t.Fatalf("requests = %+v", sent)
			}
		})
	}
}

func TestFeedbackIsNotSentWhenTelemetryIsOff(t *testing.T) {
	for _, env := range []map[string]string{{"BEACON_TELEMETRY": "0"}, {"BEACON_TELEMETRY": "off"}, {"DO_NOT_TRACK": "1"}} {
		e := newFeedbackEnv(t)
		for k, v := range env {
			e.env[k] = v
		}
		_, _, err := e.run(feedbackOptions{file: e.bugDraft(), yes: true})
		if err == nil || !strings.Contains(err.Error(), feedbackIssuesURL) {
			t.Fatalf("%v: err = %v", env, err)
		}
		if len(e.sent()) != 0 {
			t.Fatalf("%v: sent with telemetry off", env)
		}
		// --print still shows the report, and says it will not be sent.
		out, _, err := e.run(feedbackOptions{file: e.bugDraft(), print: true})
		if err != nil || !strings.Contains(out, "will not be sent") {
			t.Fatalf("%v: --print = %q, %v", env, out, err)
		}
	}
}

func TestFeedbackAsksBeforeSending(t *testing.T) {
	cases := []struct {
		name   string
		tty    bool
		env    map[string]string
		stdin  string
		file   string
		sent   bool
		errHas string
	}{
		{name: "no terminal", tty: false, errHas: "--print"},
		{name: "CI", tty: true, env: map[string]string{"CI": "true"}, stdin: "y\n", errHas: "--print"},
		{name: "draft on standard input", tty: true, file: "-", stdin: `{"kind":"general","feedback":"nice"}`, errHas: "--print"},
		{name: "terminal says no", tty: true, stdin: "n\n", errHas: "not sent"},
		{name: "terminal says nothing", tty: true, stdin: "", errHas: "not sent"},
		{name: "terminal says yes", tty: true, stdin: "yes\n", sent: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newFeedbackEnv(t)
			for k, v := range tc.env {
				e.env[k] = v
			}
			feedbackIsTTY = func() bool { return tc.tty }
			feedbackStdin = strings.NewReader(tc.stdin)
			file := tc.file
			if file == "" {
				file = e.bugDraft()
			}
			_, errOut, err := e.run(feedbackOptions{file: file})
			if tc.errHas != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errHas) {
					t.Fatalf("err = %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if got := len(e.sent()) == 1; got != tc.sent {
				t.Fatalf("sent = %v", got)
			}
			if tc.tty && tc.errHas != "--print" && !strings.Contains(errOut, "Send this report to") {
				t.Fatalf("no question asked:\n%s", errOut)
			}
		})
	}
}

func TestFeedbackPrintAndYesTogetherIsRefused(t *testing.T) {
	e := newFeedbackEnv(t)
	if _, _, err := e.run(feedbackOptions{file: e.bugDraft(), print: true, yes: true}); err == nil {
		t.Fatal("accepted --print --yes")
	}
	if len(e.sent()) != 0 {
		t.Fatal("sent")
	}
}

func TestFeedbackRefusesABadDraftNamingTheKey(t *testing.T) {
	cases := map[string]string{
		`{"kind":"bug","summary":"x","trying":"x","expected":"x"}`:                           `"actual"`,
		`{"kind":"bug","summary":"x","trying":"x","expected":"x","actual":"x","rating":"5"}`: `"rating"`,
		`{"kind":"general","feedback":"hi\u001b[2Jthere"}`:                                   `"feedback"`,
		`not json`: "draft",
	}
	for content, want := range cases {
		e := newFeedbackEnv(t)
		_, _, err := e.run(feedbackOptions{file: e.draft(content), yes: true})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: err = %v, want %s", content, err, want)
		}
		if len(e.sent()) != 0 {
			t.Fatalf("%s: sent", content)
		}
	}
}

func TestFeedbackDraftFileChecks(t *testing.T) {
	e := newFeedbackEnv(t)
	if _, _, err := e.run(feedbackOptions{file: filepath.Join(e.home, "missing.json"), yes: true}); err == nil {
		t.Fatal("read a missing draft")
	}
	if _, _, err := e.run(feedbackOptions{file: e.home, yes: true}); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("directory: err = %v", err)
	}
	big := e.draft(`{"kind":"general","feedback":"` + strings.Repeat("a", feedbackMaxDraftBytes) + `"}`)
	if _, _, err := e.run(feedbackOptions{file: big, yes: true}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("big: err = %v", err)
	}
	if len(e.sent()) != 0 {
		t.Fatal("sent")
	}
}

func TestFeedbackResendUsesTheSameReportID(t *testing.T) {
	e := newFeedbackEnv(t)
	draft := e.bugDraft()
	for i := 0; i < 2; i++ {
		if _, _, err := e.run(feedbackOptions{file: draft, yes: true}); err != nil {
			t.Fatal(err)
		}
	}
	other := e.draft(`{"kind":"general","feedback":"something else"}`)
	if _, _, err := e.run(feedbackOptions{file: other, yes: true}); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, 3)
	for _, r := range e.sent() {
		var body struct {
			ReportID string `json:"report_id"`
		}
		if err := json.Unmarshal(r.body, &body); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, body.ReportID)
	}
	if len(ids) != 3 || ids[0] != ids[1] || ids[0] == ids[2] {
		t.Fatalf("report ids = %v", ids)
	}
}

func TestFeedbackReportsADuplicateAndServerErrors(t *testing.T) {
	e := newFeedbackEnv(t)
	e.status, e.response = http.StatusOK, `{"id":"11111111-2222-3333-4444-555555555555","duplicate":true}`
	out, _, err := e.run(feedbackOptions{file: e.bugDraft(), yes: true})
	if err != nil || !strings.Contains(out, "already has this report") {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	e.status, e.response = http.StatusTooManyRequests, `{"error":"too many reports"}`
	_, _, err = e.run(feedbackOptions{file: e.bugDraft(), yes: true})
	var limit *account.FeedbackRateLimitError
	if !errors.As(err, &limit) {
		t.Fatalf("err = %v", err)
	}
}

func TestFeedbackSendJSON(t *testing.T) {
	e := newFeedbackEnv(t)
	draft := e.bugDraft()
	out, _, err := e.run(feedbackOptions{file: draft, yes: true, json: true})
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		ID       string `json:"id"`
		ReportID string `json:"report_id"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if result.ID == "" || result.ReportID == "" || result.ReportID != sentReportIDs(t, e)[0] {
		t.Fatalf("result = %+v", result)
	}
}

func sentReportIDs(t *testing.T, e *feedbackEnv) []string {
	t.Helper()
	var ids []string
	for _, r := range e.sent() {
		var body struct {
			ReportID string `json:"report_id"`
		}
		if err := json.Unmarshal(r.body, &body); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, body.ReportID)
	}
	return ids
}

// The report id is keyed with a secret kept on this machine, so the same words from two people are
// two reports, and it is taken over the redacted answers, so it says nothing about what redaction
// took out.
func TestFeedbackReportIDIsKeyedAndOverWhatIsSent(t *testing.T) {
	e := newFeedbackEnv(t)
	same := e.draft(`{"kind":"general","feedback":"love it"}`)
	if _, _, err := e.run(feedbackOptions{file: same, yes: true}); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(e.home, filepath.FromSlash(feedbackReportIDKeyName))
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("no key was kept: %v", err)
	}
	if testenv.HasPOSIXFileModes() && info.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %v", info.Mode().Perm())
	}
	// Another person: another home, another key.
	firstHome := e.home
	e.home = t.TempDir()
	if _, _, err := e.run(feedbackOptions{file: same, yes: true}); err != nil {
		t.Fatal(err)
	}
	e.home = firstHome
	// Two drafts that differ only in a secret redaction removes, and in how home is spelled.
	for _, text := range []string{
		`export GITHUB_TOKEN=ghp_0123456789abcdefghijklmnopqrstuvwxyzAB in ` + filepath.ToSlash(firstHome) + `/x`,
		`export GITHUB_TOKEN=ghp_ZYXWVUTSRQPONMLKJIHGFEDCBA9876543210ab in ~/x`,
	} {
		data, _ := json.Marshal(map[string]string{"kind": "general", "feedback": text})
		if _, _, err := e.run(feedbackOptions{file: e.draft(string(data)), yes: true}); err != nil {
			t.Fatal(err)
		}
	}
	ids := sentReportIDs(t, e)
	if len(ids) != 4 || ids[0] == ids[1] {
		t.Fatalf("the same words from two machines got one id: %v", ids)
	}
	if ids[2] != ids[3] {
		t.Fatalf("the id depends on text redaction removed: %v", ids)
	}
	// A broken key is never replaced behind the person's back; the report still goes, once.
	if err := os.WriteFile(keyPath, []byte("not hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, errOut, err := e.run(feedbackOptions{file: same, yes: true})
	if err != nil || !strings.Contains(errOut, "one-time id") {
		t.Fatalf("errOut = %q, err = %v", errOut, err)
	}
	if data, _ := os.ReadFile(keyPath); string(data) != "not hex\n" {
		t.Fatal("the broken key was replaced")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestFeedbackSchemaJSONMatchesThePackage(t *testing.T) {
	prev := feedbackOpts
	t.Cleanup(func() { feedbackOpts = prev })
	feedbackOpts = feedbackOptions{json: true}
	var out bytes.Buffer
	if err := runFeedbackSchema(&out); err != nil {
		t.Fatal(err)
	}
	var schema feedbackSchema
	if err := json.Unmarshal(out.Bytes(), &schema); err != nil {
		t.Fatal(err)
	}
	if schema.Schema != feedback.SchemaVersion || len(schema.Kinds) != len(feedback.Kinds) {
		t.Fatalf("schema = %+v", schema)
	}
	for _, kind := range schema.Kinds {
		fields, err := feedback.Fields(kind.Kind)
		if err != nil || len(fields) != len(kind.Fields) {
			t.Fatalf("%s: %d fields, %v", kind.Kind, len(kind.Fields), err)
		}
		for i, f := range fields {
			got := kind.Fields[i]
			if got.Name != f.Name || got.Required != f.Required || got.MaxChars != f.MaxRunes || got.SingleLine != f.SingleLine {
				t.Fatalf("%s field %d = %+v, want %+v", kind.Kind, i, got, f)
			}
		}
	}
	feedbackOpts = feedbackOptions{kind: "nope"}
	if err := runFeedbackSchema(io.Discard); err == nil {
		t.Fatal("accepted an unknown kind")
	}
	feedbackOpts = feedbackOptions{kind: "general"}
	out.Reset()
	if err := runFeedbackSchema(&out); err != nil || strings.Contains(out.String(), "summary") || !strings.Contains(out.String(), "feedback") {
		t.Fatalf("--kind general: %v\n%s", err, out.String())
	}
}

func TestCurrentFeedbackEnvironmentReadsTheUserEndpoint(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	env := currentFeedbackEnvironment()
	if env.BeaconVersion == "" || env.OS == "" || env.Arch == "" {
		t.Fatalf("env = %+v", env)
	}
	// With no user config the system one may or may not exist on the test machine; only check the
	// user endpoint's values once one is written.
	cfg := endpointconfig.Default(true, filepath.Join(home, "runtime.jsonl"))
	cfg.Harnesses = []string{"claude", "cursor"}
	cfg.ManagedIngest = &endpointconfig.ManagedIngest{Enabled: true, DeviceID: "device-secret-id", OrganizationID: "org-id"}
	path := endpointconfig.ConfigPath(true)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	env = currentFeedbackEnvironment()
	if env.Endpoint != "installed" || env.Destination != "cloud" || env.LogAccess != "" || strings.Join(env.Harnesses, ",") != "claude,cursor" {
		t.Fatalf("env = %+v", env)
	}
	for _, entry := range env.Entries() {
		if strings.Contains(entry.Value, "device-secret-id") || strings.Contains(entry.Value, "org-id") || strings.Contains(entry.Value, home) {
			t.Fatalf("environment carries %s=%s", entry.Key, entry.Value)
		}
	}
}

// A system config that holds a HEC token is root-only; an ordinary account still reports the
// endpoint as installed, with what it cannot read as unknown.
func TestCurrentFeedbackEnvironmentUnreadableSystemConfig(t *testing.T) {
	prev := feedbackLoadEndpointConfig
	t.Cleanup(func() { feedbackLoadEndpointConfig = prev })
	feedbackLoadEndpointConfig = func(userMode bool) (endpointconfig.Config, error) {
		if userMode {
			return endpointconfig.Config{}, fs.ErrNotExist
		}
		return endpointconfig.Config{}, &fs.PathError{Op: "open", Path: "/etc/beacon/endpoint/config.json", Err: fs.ErrPermission}
	}
	env := currentFeedbackEnvironment()
	if env.Endpoint != "installed" || env.Destination != "unknown" || env.LogAccess != "unknown" {
		t.Fatalf("env = %+v", env)
	}
	feedbackLoadEndpointConfig = func(bool) (endpointconfig.Config, error) { return endpointconfig.Config{}, fs.ErrNotExist }
	if env := currentFeedbackEnvironment(); env.Endpoint != "not_installed" || env.Destination != "" {
		t.Fatalf("env = %+v", env)
	}
}
