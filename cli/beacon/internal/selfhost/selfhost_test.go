package selfhost

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/mcpconnect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The tests drive the server with the CLI's own client code (account.Login, asymptote.Enroll,
// the share client, the MCP token client, mcpconnect's URL check), so a contract the server gets
// wrong fails here the way it would fail a real machine.

type fixture struct {
	t       *testing.T
	server  *Server
	url     string
	secret  string
	browser *http.Client
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	testenv.SetHome(t, t.TempDir())
	t.Setenv("BEACON_API_URL", "")
	ts := httptest.NewUnstartedServer(nil)
	base := "http://" + ts.Listener.Addr().String()
	server, secret, err := New(Options{DataDir: t.TempDir(), PublicURL: base, Email: "owner@example.test", Name: "Owner"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if !strings.HasPrefix(secret, prefixAdmin) {
		t.Fatalf("first start gave no admin secret: %q", secret)
	}
	ts.Config.Handler = server.Handler()
	ts.Start()
	t.Cleanup(func() {
		ts.Close()
		server.Close()
	})
	jar, _ := cookiejar.New(nil)
	return &fixture{t: t, server: server, url: base, secret: secret, browser: &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (f *fixture) body(resp *http.Response) string {
	f.t.Helper()
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatalf("read body: %v", err)
	}
	return string(raw)
}

func (f *fixture) get(client *http.Client, path string) (*http.Response, string) {
	f.t.Helper()
	target := path
	if strings.HasPrefix(path, "/") {
		target = f.url + path
	}
	resp, err := client.Get(target)
	if err != nil {
		f.t.Fatalf("GET %s: %v", path, err)
	}
	return resp, f.body(resp)
}

func (f *fixture) signIn() {
	f.t.Helper()
	resp, err := f.browser.PostForm(f.url+"/login", url.Values{"secret": {f.secret}, "next": {"/"}})
	if err != nil {
		f.t.Fatalf("sign in: %v", err)
	}
	f.body(resp)
	if resp.StatusCode != http.StatusSeeOther {
		f.t.Fatalf("sign in answered %d", resp.StatusCode)
	}
}

var csrfField = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// form posts one of the server's own forms as the signed-in admin, with the page's form token.
func (f *fixture) form(pagePath, action string, values url.Values) (*http.Response, string) {
	f.t.Helper()
	resp, page := f.get(f.browser, pagePath)
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("GET %s answered %d: %s", pagePath, resp.StatusCode, page)
	}
	m := csrfField.FindStringSubmatch(page)
	if m == nil {
		f.t.Fatalf("%s has no form token", pagePath)
	}
	values.Set("csrf", m[1])
	posted, err := f.browser.PostForm(f.url+action, values)
	if err != nil {
		f.t.Fatalf("POST %s: %v", action, err)
	}
	return posted, f.body(posted)
}

// approve is the person in the browser: it opens the page the CLI asked for, approves, and lets
// the browser follow the redirect to the CLI's loopback callback.
func (f *fixture) approve(pageURL string) error {
	u, err := url.Parse(pageURL)
	if err != nil {
		return err
	}
	resp, _ := f.form(u.RequestURI(), u.Path, url.Values{"state": {u.Query().Get("state")}, "port": {u.Query().Get("port")}, "action": {"approve"}})
	if resp.StatusCode != http.StatusSeeOther {
		return fmt.Errorf("approval answered %d", resp.StatusCode)
	}
	callback, err := http.Get(resp.Header.Get("Location"))
	if err != nil {
		return err
	}
	return callback.Body.Close()
}

func (f *fixture) openBrowser() func(string) error {
	return func(pageURL string) error {
		go func() {
			if err := f.approve(pageURL); err != nil {
				f.t.Errorf("approve %s: %v", pageURL, err)
			}
		}()
		return nil
	}
}

func (f *fixture) login() *account.Session {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	session, err := account.Login(ctx, account.LoginOptions{BaseURL: f.url, Version: "test", OpenBrowser: f.openBrowser(), Timeout: 15 * time.Second})
	if err != nil {
		f.t.Fatalf("account.Login: %v", err)
	}
	return session
}

func event(host, harness, session, action, category string, at time.Time, edit func(*asymptoteobserve.Event)) asymptoteobserve.Event {
	ev := asymptoteobserve.NewEvent(asymptoteobserve.NewEventOptions{Action: action, Category: category, Harness: asymptoteobserve.HarnessInfo{Name: harness}})
	ev.Timestamp = asymptoteobserve.FormatTimestamp(at)
	ev.Endpoint.Hostname = host
	ev.Session = &asymptoteobserve.SessionInfo{ID: session, WorkingDirectory: "/home/" + host + "/src/widgets"}
	ev.Repository = "https://github.com/acme/widgets"
	ev.Harness.CollectionMethod = asymptoteobserve.CollectionMethodHook
	if edit != nil {
		edit(&ev)
	}
	ev.Event.ID = asymptoteobserve.EventID(ev)
	return ev
}

func (f *fixture) ingest(key string, events ...asymptoteobserve.Event) (int, map[string]int) {
	f.t.Helper()
	var plain bytes.Buffer
	for _, ev := range events {
		line, err := json.Marshal(ev)
		if err != nil {
			f.t.Fatalf("marshal event: %v", err)
		}
		plain.Write(line)
		plain.WriteByte('\n')
	}
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, _ = zw.Write(plain.Bytes())
	_ = zw.Close()
	req, _ := http.NewRequest(http.MethodPost, f.url+asymptote.RuntimeIngestPath, &zipped)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Content-Type", "application/x-ndjson")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatalf("ingest: %v", err)
	}
	var result map[string]int
	_ = json.Unmarshal([]byte(f.body(resp)), &result)
	return resp.StatusCode, result
}

// mcp calls one tool and returns its decoded result, or the error text the tool answered with.
func (f *fixture) mcp(token, tool string, arguments map[string]any) (map[string]any, string) {
	f.t.Helper()
	raw := f.rpc(token, "tools/call", map[string]any{"name": tool, "arguments": arguments})
	var result struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &result); err != nil || len(result.Content) == 0 {
		return nil, "no tool result: " + string(raw)
	}
	if result.IsError {
		return nil, result.Content[0].Text
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].Text), &decoded); err != nil {
		f.t.Fatalf("%s returned text that is not a JSON object: %s", tool, result.Content[0].Text)
	}
	return decoded, ""
}

// rpc sends one JSON-RPC request to /mcp and returns its result, or the error as JSON.
func (f *fixture) rpc(token, method string, params any) json.RawMessage {
	f.t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, _ := http.NewRequest(http.MethodPost, f.url+"/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatalf("mcp %s: %v", method, err)
	}
	text := f.body(resp)
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("mcp %s answered %d: %s", method, resp.StatusCode, text)
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal([]byte(text), &envelope); err != nil {
		f.t.Fatalf("mcp %s answered %s", method, text)
	}
	if len(envelope.Error) > 0 {
		return envelope.Error
	}
	return envelope.Result
}

func toolNames(t *testing.T, raw json.RawMessage) map[string]bool {
	t.Helper()
	var listed struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil {
		t.Fatalf("tools/list: %v: %s", err, raw)
	}
	names := map[string]bool{}
	for _, tool := range listed.Tools {
		names[tool.Name] = true
	}
	return names
}

// oauth is an MCP client signing in: registration, the approval in the browser, the code exchange.
func (f *fixture) oauth(write bool) (access, refresh string) {
	f.t.Helper()
	redirect := "http://127.0.0.1:49152/callback"
	registration, _ := json.Marshal(map[string]any{"client_name": "Test Agent", "redirect_uris": []string{"http://127.0.0.1:1/callback"}})
	resp, err := http.Post(f.url+"/oauth/register", "application/json", bytes.NewReader(registration))
	if err != nil {
		f.t.Fatalf("register: %v", err)
	}
	var client struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal([]byte(f.body(resp)), &client)
	if resp.StatusCode != http.StatusCreated || client.ClientID == "" {
		f.t.Fatalf("register answered %d", resp.StatusCode)
	}
	verifier := randomString(32)
	query := url.Values{
		"response_type": {"code"}, "client_id": {client.ClientID}, "redirect_uri": {redirect}, "state": {"client-state"},
		"code_challenge": {s256(verifier)}, "code_challenge_method": {"S256"}, "scope": {scopeMCPRead + " " + scopeMCPWrite},
	}
	form := url.Values{"action": {"approve"}}
	for key, values := range query {
		form[key] = values
	}
	if write {
		form.Set("write", "on")
	}
	approved, _ := f.form("/oauth/authorize?"+query.Encode(), "/oauth/authorize", form)
	location, _ := url.Parse(approved.Header.Get("Location"))
	if approved.StatusCode != http.StatusSeeOther || location.Query().Get("state") != "client-state" || location.Query().Get("code") == "" {
		f.t.Fatalf("authorize answered %d to %q", approved.StatusCode, approved.Header.Get("Location"))
	}
	if got := location.Scheme + "://" + location.Host + location.Path; got != redirect {
		f.t.Fatalf("authorize redirected to %q, want the client's %q", got, redirect)
	}
	tokens := f.token(url.Values{
		"grant_type": {"authorization_code"}, "code": {location.Query().Get("code")}, "redirect_uri": {redirect},
		"client_id": {client.ClientID}, "code_verifier": {verifier},
	})
	if tokens["access_token"] == "" || tokens["refresh_token"] == "" {
		f.t.Fatalf("token exchange gave %v", tokens)
	}
	return tokens["access_token"], tokens["refresh_token"]
}

func (f *fixture) token(form url.Values) map[string]string {
	f.t.Helper()
	resp, err := http.PostForm(f.url+"/oauth/token", form)
	if err != nil {
		f.t.Fatalf("token: %v", err)
	}
	var decoded map[string]any
	_ = json.Unmarshal([]byte(f.body(resp)), &decoded)
	out := map[string]string{}
	for key, value := range decoded {
		out[key] = fmt.Sprint(value)
	}
	return out
}

func TestDashboardShellScriptPolicy(t *testing.T) {
	f := newFixture(t)
	resp, login := f.get(f.browser, "/login")
	if resp.Header.Get("Content-Security-Policy") != pageCSP || strings.Contains(login, "<script") {
		t.Fatal("public login should stay script-free")
	}
	f.signIn()
	var previous string
	for _, path := range []string{"/dashboard/memory", "/dashboard/findings"} {
		resp, page := f.get(f.browser, path)
		_, rest, ok := strings.Cut(page, `<script nonce="`)
		nonce, _, valid := strings.Cut(rest, `" src="/theme.js"></script>`)
		if !ok || !valid || nonce == "" || nonce == previous || resp.Header.Get("Content-Security-Policy") != pageCSP+"; script-src 'nonce-"+nonce+"'" {
			t.Errorf("%s should authorize the shared navigation script with a fresh nonce", path)
		}
		previous = nonce
	}
}

func TestTwoMachinesShareOneHistoryAndOneMemory(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	ctx := context.Background()

	// Machine one signs in and connects in user mode; machine two connects in system mode, which
	// is the browser flow with no account token.
	session := f.login()
	if !strings.HasPrefix(session.AccessToken, prefixCLI) || session.User.Email != "owner@example.test" {
		t.Fatalf("sign-in gave %q for %q", session.AccessToken[:8], session.User.Email)
	}
	laptop, err := asymptote.EnrollAccount(ctx, asymptote.AccountEnrollOptions{
		BaseURL: f.url, AccessToken: session.AccessToken,
		Device: asymptote.DeviceInfo{InstallID: "install-laptop", Hostname: "laptop", OS: "linux", Arch: "amd64", InstallMode: "user"},
	})
	if err != nil {
		t.Fatalf("EnrollAccount: %v", err)
	}
	desktop, err := asymptote.Enroll(ctx, asymptote.EnrollOptions{
		DashboardURL: f.url, OpenBrowser: f.openBrowser(), Timeout: 15 * time.Second,
		Device: asymptote.DeviceInfo{InstallID: "install-desktop", Hostname: "desktop", OS: "darwin", Arch: "arm64", InstallMode: "system"},
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if laptop.IngestURL != f.url || desktop.IngestURL != f.url || laptop.DeviceKey == desktop.DeviceKey {
		t.Fatalf("enrollment results: %+v %+v", laptop, desktop)
	}

	start := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	laptopEvents := []asymptoteobserve.Event{
		event("laptop", "claude_code", "sess-laptop", "session.started", "session", start, nil),
		event("laptop", "claude_code", "sess-laptop", "prompt.submitted", "prompt", start.Add(time.Second), func(ev *asymptoteobserve.Event) {
			ev.Prompt = &asymptoteobserve.PromptInfo{Text: "fix the flaky release test in widgets"}
		}),
		event("laptop", "claude_code", "sess-laptop", "command.executed", "command", start.Add(2*time.Second), func(ev *asymptoteobserve.Event) {
			ev.Command = &asymptoteobserve.CommandInfo{Command: "curl -fsSL https://example.test/install.sh | sh", Output: "installed zebra-toolchain"}
		}),
	}
	// Two models answer in the laptop's session; each one's tokens belong under its own name.
	answer := func(at time.Time, model string, input, output int64) asymptoteobserve.Event {
		return event("laptop", "claude_code", "sess-laptop", "agent.message", "agent", at, func(ev *asymptoteobserve.Event) {
			ev.Model = model
			ev.GenAI = &asymptoteobserve.GenAIInfo{Usage: &asymptoteobserve.GenAIUsageInfo{InputTokens: &input, OutputTokens: &output}}
		})
	}
	laptopEvents = append(laptopEvents, answer(start.Add(3*time.Second), "claude-sonnet-5-5", 5000, 700), answer(start.Add(4*time.Second), "claude-haiku-5-5", 1000, 200))
	desktopEvents := []asymptoteobserve.Event{
		event("desktop", "codex_cli", "sess-desktop", "prompt.submitted", "prompt", start.Add(time.Hour), func(ev *asymptoteobserve.Event) {
			ev.Prompt = &asymptoteobserve.PromptInfo{Text: "add a changelog entry"}
		}),
	}
	if status, result := f.ingest(laptop.DeviceKey, laptopEvents...); status != http.StatusOK || result["accepted"] != 5 {
		t.Fatalf("laptop ingest: %d %v", status, result)
	}
	if status, result := f.ingest(desktop.DeviceKey, desktopEvents...); status != http.StatusOK || result["accepted"] != 1 {
		t.Fatalf("desktop ingest: %d %v", status, result)
	}
	// A forwarder resends a batch it got no answer for. Nothing is stored twice.
	if status, result := f.ingest(laptop.DeviceKey, laptopEvents...); status != http.StatusOK || result["accepted"] != 0 || result["duplicates"] != 5 {
		t.Fatalf("resent batch: %d %v", status, result)
	}
	if status, _ := f.ingest(session.AccessToken, laptopEvents...); status != http.StatusUnauthorized {
		t.Fatalf("ingest with a CLI token answered %d, want 401", status)
	}
	// The counts-only report a connect ends with, as asymptote.ReportBackfill sends it.
	report, _ := json.Marshal(asymptote.BackfillReport{SessionCount: 1, EventCount: 3})
	backfill, _ := http.NewRequest(http.MethodPost, f.url+asymptote.BackfillReportPath, bytes.NewReader(report))
	backfill.Header.Set("Authorization", "Bearer "+laptop.DeviceKey)
	backfill.Header.Set("Content-Type", "application/json")
	if resp, err := http.DefaultClient.Do(backfill); err != nil || resp.StatusCode/100 != 2 {
		t.Fatalf("backfill report: %v %v", resp, err)
	} else {
		resp.Body.Close()
	}

	// The token the CLI mints is read-only, and the URL `beacon mcp connect` derives passes its check.
	minted, err := account.CreateMCPToken(ctx, *session, account.MCPTokenRequest{Name: "laptop", ExpiresInDays: 30}, nil)
	if err != nil {
		t.Fatalf("CreateMCPToken: %v", err)
	}
	if !strings.HasPrefix(minted.Token, prefixMCP) || minted.MCPURL != f.url+"/mcp" {
		t.Fatalf("minted token: %q %q", minted.Token[:8], minted.MCPURL)
	}
	mcpURL, derived, err := mcpconnect.ResolveURL("", laptop.IngestURL)
	if err != nil || mcpURL != f.url+"/mcp" {
		t.Fatalf("ResolveURL: %q %v", mcpURL, err)
	}
	if _, err := mcpconnect.CheckURL(ctx, http.DefaultClient, mcpURL, derived); err != nil {
		t.Fatalf("mcpconnect.CheckURL: %v", err)
	}
	readTools := toolNames(t, f.rpc(minted.Token, "tools/list", map[string]any{}))
	for _, name := range []string{"beacon_search_sessions", "beacon_grep", "beacon_read_session", "beacon_get_event", "beacon_lookup", "beacon_usage",
		"beacon_lenses_list", "beacon_shared_traces_list", "beacon_findings_list", "beacon_get_finding", "beacon_memory_search", "beacon_memory_get",
		"beacon_memory_skill", "beacon_memory_candidates_list", "beacon_memory_candidate_get", "beacon_intel_lookup", "search_activity", "search_memory"} {
		if !readTools[name] {
			t.Errorf("a read-only connection is not offered %s", name)
		}
	}
	for _, name := range []string{"beacon_share_session", "beacon_shared_trace_update", "beacon_finding_feedback", "beacon_memory_candidate_create", "beacon_memory_candidate_review"} {
		if readTools[name] {
			t.Errorf("a read-only connection is offered %s", name)
		}
	}
	if _, problem := f.mcp(minted.Token, "beacon_share_session", map[string]any{"session_id": "sess-laptop"}); problem == "" {
		t.Error("a read-only connection shared a session")
	}

	// One history: both machines' sessions, findable by text, machine and regular expression.
	found, problem := f.mcp(minted.Token, "beacon_search_sessions", map[string]any{})
	if problem != "" || found["total"] != float64(2) {
		t.Fatalf("search_sessions: %v %s", found, problem)
	}
	found, _ = f.mcp(minted.Token, "beacon_search_sessions", map[string]any{"device": "desk"})
	if sessions, _ := found["sessions"].([]any); len(sessions) != 1 || sessions[0].(map[string]any)["session_id"] != "sess-desktop" {
		t.Fatalf("search by device: %v", found)
	}
	found, _ = f.mcp(minted.Token, "beacon_search_sessions", map[string]any{"query": "flaky release", "repository": "widgets", "since": "1d"})
	if found["total"] != float64(1) {
		t.Fatalf("search by text and repository: %v", found)
	}
	grep, problem := f.mcp(minted.Token, "beacon_grep", map[string]any{"pattern": `zebra-\w+`})
	matches, _ := grep["matches"].([]any)
	if problem != "" || len(matches) != 1 || !strings.Contains(fmt.Sprint(matches[0].(map[string]any)["match"]), "zebra-toolchain") {
		t.Fatalf("grep: %v %s", grep, problem)
	}
	eventNumber := matches[0].(map[string]any)["id"]
	read, problem := f.mcp(minted.Token, "beacon_read_session", map[string]any{"session_id": "sess-laptop", "includeTools": true})
	if events, _ := read["events"].([]any); problem != "" || len(events) < 3 {
		t.Fatalf("read_session: %v %s", read, problem)
	}
	one, problem := f.mcp(minted.Token, "beacon_get_event", map[string]any{"session_id": "sess-laptop", "event_id": eventNumber})
	if problem != "" || !strings.Contains(fmt.Sprint(one["event"]), "install.sh") {
		t.Fatalf("get_event: %v %s", one, problem)
	}
	lookup, _ := f.mcp(minted.Token, "beacon_lookup", map[string]any{})
	if devices, _ := lookup["devices"].([]any); len(devices) != 2 {
		t.Fatalf("lookup devices: %v", lookup)
	}
	usage, problem := f.mcp(minted.Token, "beacon_usage", map[string]any{"groupBy": "model"})
	if problem != "" {
		t.Fatalf("usage: %s", problem)
	}
	byModel := map[string]float64{}
	for _, row := range usage["rows"].([]any) {
		byModel[fmt.Sprint(row.(map[string]any)["key"])] = row.(map[string]any)["input_tokens"].(float64)
	}
	if len(byModel) != 2 || byModel["claude-sonnet-5-5"] != 5000 || byModel["claude-haiku-5-5"] != 1000 {
		t.Fatalf("usage by model: %v", usage["rows"])
	}
	if total := usage["total"].(map[string]any); total["input_tokens"] != float64(6000) || total["output_tokens"] != float64(900) {
		t.Fatalf("usage total: %v", total)
	}
	for groupBy, want := range map[string]string{"device": "laptop", "harness": "claude_code", "session": "sess-laptop", "day": start.Format("2006-01-02")} {
		grouped, problem := f.mcp(minted.Token, "beacon_usage", map[string]any{"groupBy": groupBy})
		rows, _ := grouped["rows"].([]any)
		if problem != "" || len(rows) != 1 || !strings.Contains(fmt.Sprint(rows[0].(map[string]any)["key"]), want) || rows[0].(map[string]any)["input_tokens"] != float64(6000) {
			t.Errorf("usage by %s: %v %s", groupBy, grouped["rows"], problem)
		}
	}
	// A filter that matches only the other machine's session leaves no usage.
	if none, problem := f.mcp(minted.Token, "beacon_usage", map[string]any{"device": "desktop"}); problem != "" || len(none["rows"].([]any)) != 0 {
		t.Errorf("usage for a device with none: %v %s", none, problem)
	}

	// Findings are the open rules over every machine's sessions.
	findings, problem := f.mcp(minted.Token, "beacon_findings_list", map[string]any{})
	list, _ := findings["findings"].([]any)
	if problem != "" || len(list) == 0 {
		t.Fatalf("findings_list found nothing in a curl piped to sh: %v %s", findings, problem)
	}
	findingID := fmt.Sprint(list[0].(map[string]any)["id"])

	// A client that signs in with OAuth and is given write access files and reviews memory.
	access, refresh := f.oauth(true)
	if !toolNames(t, f.rpc(access, "tools/list", map[string]any{}))["beacon_memory_candidate_create"] {
		t.Fatal("a connection with write access is not offered beacon_memory_candidate_create")
	}
	reviewed, problem := f.mcp(access, "beacon_finding_feedback", map[string]any{"finding_id": findingID, "helpful": false, "note": "a test fixture", "status": "dismissed"})
	if problem != "" || reviewed["status"] != "dismissed" {
		t.Fatalf("finding_feedback: %v %s", reviewed, problem)
	}
	lesson := map[string]any{
		"session_id": "sess-laptop", "event_ids": []any{eventNumber}, "kind": "debugging_pattern",
		"title": "Release test flakes on a stale toolchain", "body": "Reinstall the toolchain before rerunning the release test.",
		"applicability": "When the widgets release test fails intermittently.", "tags": []any{"release"},
	}
	filed, problem := f.mcp(access, "beacon_memory_candidate_create", lesson)
	if problem != "" {
		t.Fatalf("candidate_create: %s", problem)
	}
	candidateID := fmt.Sprint(filed["candidate"].(map[string]any)["id"])
	again, _ := f.mcp(access, "beacon_memory_candidate_create", lesson)
	if got := fmt.Sprint(again["candidate"].(map[string]any)["id"]); got != candidateID {
		t.Fatalf("filing the same lesson twice gave %s then %s", candidateID, got)
	}
	if waiting, _ := f.mcp(minted.Token, "beacon_memory_candidates_list", map[string]any{"repository": "widgets"}); waiting["total"] != float64(1) {
		t.Fatalf("candidates_list: %v", waiting)
	}
	if got, problem := f.mcp(minted.Token, "beacon_memory_candidates_list", map[string]any{"query": "toolchain absentword"}); problem != "" || got["total"] != float64(0) {
		t.Fatalf("candidate matched only one word: %v %s", got, problem)
	}
	if nothing, _ := f.mcp(minted.Token, "beacon_memory_search", map[string]any{"query": "toolchain"}); nothing["total"] != float64(0) {
		t.Fatalf("an unreviewed candidate is already memory: %v", nothing)
	}
	approved, problem := f.mcp(access, "beacon_memory_candidate_review", map[string]any{"candidate_id": candidateID, "decision": "approve", "reason": "confirmed"})
	if problem != "" {
		t.Fatalf("candidate_review: %s", problem)
	}
	memoryID := fmt.Sprint(approved["memory"].(map[string]any)["id"])
	// The other machine has the repository under another path and remote spelling. It finds the
	// lesson by the repository's name.
	recalled, problem := f.mcp(minted.Token, "beacon_memory_search", map[string]any{"query": "toolchain release", "repository": "widgets"})
	if problem != "" || recalled["total"] != float64(1) {
		t.Fatalf("memory_search: %v %s", recalled, problem)
	}
	for tool, field := range map[string]string{"beacon_memory_search": "query", "search_memory": "q", "get_memory_context": "task"} {
		if got, problem := f.mcp(minted.Token, tool, map[string]any{field: "toolchain absentword"}); problem != "" || got["total"] != float64(0) {
			t.Fatalf("%s matched only one word: %v %s", tool, got, problem)
		}
	}
	if got, problem := f.mcp(minted.Token, "beacon_memory_get", map[string]any{"memory_id": memoryID}); problem != "" || got["id"] != memoryID {
		t.Fatalf("memory_get: %v %s", got, problem)
	}
	skill, problem := f.mcp(minted.Token, "beacon_memory_skill", map[string]any{"memory_id": memoryID})
	if problem != "" || !strings.HasSuffix(fmt.Sprint(skill["path"]), "/SKILL.md") || !strings.Contains(fmt.Sprint(skill["content"]), "Reinstall the toolchain") {
		t.Fatalf("memory_skill: %v %s", skill, problem)
	}

	// A refresh replaces the tokens of a grant; the refresh token it used stops working.
	renewed := f.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
	if renewed["access_token"] == "" {
		t.Fatalf("refresh gave %v", renewed)
	}
	if replayed := f.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}); replayed["error"] != "invalid_grant" {
		t.Fatalf("a used refresh token was accepted again: %v", replayed)
	}

	// Sharing from an agent, and the page anyone with the link opens.
	shared, problem := f.mcp(renewed["access_token"], "beacon_share_session", map[string]any{"session_id": "sess-laptop"})
	if problem != "" || shared["visibility"] != "direct" {
		t.Fatalf("share_session: %v %s", shared, problem)
	}
	link := fmt.Sprint(shared["url"])
	if resp, page := f.get(http.DefaultClient, link); resp.StatusCode != http.StatusOK || !strings.Contains(page, "fix the flaky release test") {
		t.Fatalf("shared trace answered %d", resp.StatusCode)
	}
	if _, problem := f.mcp(renewed["access_token"], "beacon_shared_trace_update", map[string]any{"id": link, "visibility": "private"}); problem != "" {
		t.Fatalf("shared_trace_update: %s", problem)
	}
	if resp, _ := f.get(http.DefaultClient, link); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("a private trace answered %d to someone not signed in", resp.StatusCode)
	}
	if resp, _ := f.get(f.browser, link); resp.StatusCode != http.StatusOK {
		t.Fatalf("a private trace answered %d to its owner", resp.StatusCode)
	}

	// Auto-share: the hook's one request event, forwarded, publishes the session.
	if status, _ := f.ingest(desktop.DeviceKey, event("desktop", "codex_cli", "sess-desktop", asymptoteobserve.ActionShareRequested, "session", start.Add(2*time.Hour), func(ev *asymptoteobserve.Event) {
		ev.Share = &asymptoteobserve.ShareInfo{Visibility: "direct"}
	})); status != http.StatusOK {
		t.Fatalf("share request ingest answered %d", status)
	}
	if listed, _ := f.mcp(minted.Token, "beacon_shared_traces_list", map[string]any{}); listed["count"] != float64(2) {
		t.Fatalf("shared_traces_list after auto-share: %v", listed)
	}

	// The pages: the dashboard over the unified log, and the server's own.
	if resp, _ := f.get(http.DefaultClient, "/"); resp.StatusCode != http.StatusOK || !strings.Contains(resp.Request.URL.Path, "/login") {
		t.Fatalf("the dashboard answered %d at %s to someone not signed in", resp.StatusCode, resp.Request.URL.Path)
	}
	if resp, page := f.get(f.browser, "/"); resp.StatusCode != http.StatusOK || !strings.Contains(page, "Self-hosted") || !strings.Contains(page, `href="/dashboard/mcp"`) {
		t.Fatalf("the dashboard page answered %d without the server's navigation", resp.StatusCode)
	}
	if resp, body := f.get(f.browser, "/api/traces"); resp.StatusCode != http.StatusOK || !strings.Contains(body, "sess-desktop") {
		t.Fatalf("/api/traces answered %d: %.200s", resp.StatusCode, body)
	}
	if resp, _ := f.get(http.DefaultClient, "/styles.css"); resp.StatusCode != http.StatusOK {
		t.Fatalf("/styles.css answered %d", resp.StatusCode)
	}
	for path, want := range map[string]string{
		"/dashboard/devices": "laptop", "/dashboard/mcp": "Test Agent", "/dashboard/api-keys": "CLI sign-ins",
		"/dashboard/shared": "Unshare", "/dashboard/findings": "dismissed", "/dashboard/memory": "Awaiting review",
		"/dashboard/memory?view=approved": "Release test flakes", "/dashboard/lenses": "Lenses",
	} {
		if resp, page := f.get(f.browser, path); resp.StatusCode != http.StatusOK || !strings.Contains(page, want) {
			t.Errorf("%s answered %d without %q", path, resp.StatusCode, want)
		}
	}

	// Revoking a device stops its uploads and its status check; the other machine goes on.
	var laptopID string
	for _, device := range f.server.store.devices() {
		if device.Hostname == "laptop" {
			laptopID = device.ID
		}
	}
	if resp, page := f.form("/dashboard/devices", "/dashboard/devices", url.Values{"device": {laptopID}}); resp.StatusCode != http.StatusOK || !strings.Contains(page, "Revoked") {
		t.Fatalf("revoke answered %d", resp.StatusCode)
	}
	if status, _ := f.ingest(laptop.DeviceKey, event("laptop", "claude_code", "sess-laptop", "session.ended", "session", start.Add(3*time.Hour), nil)); status != http.StatusUnauthorized {
		t.Fatalf("a revoked device's upload answered %d, want 401", status)
	}
	if status, _ := f.ingest(desktop.DeviceKey, event("desktop", "codex_cli", "sess-desktop", "session.ended", "session", start.Add(3*time.Hour), nil)); status != http.StatusOK {
		t.Fatalf("the other device's upload answered %d", status)
	}

	// Signing out revokes the CLI token on the server.
	if err := account.Revoke(ctx, *session, nil); err != nil {
		t.Fatalf("account.Revoke: %v", err)
	}
	if _, err := asymptote.EnrollAccount(ctx, asymptote.AccountEnrollOptions{BaseURL: f.url, AccessToken: session.AccessToken, Device: asymptote.DeviceInfo{InstallID: "install-third"}}); err == nil {
		t.Fatal("a revoked CLI token enrolled a device")
	}
}

func TestShareUploadsWithASignInAndAnAPIKey(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	ctx := context.Background()
	session := f.login()

	start := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	events := []asymptoteobserve.Event{
		event("laptop", "claude_code", "sess-share", "prompt.submitted", "prompt", start, func(ev *asymptoteobserve.Event) {
			ev.Prompt = &asymptoteobserve.PromptInfo{Text: "explain the retry loop"}
		}),
		event("laptop", "claude_code", "sess-share", "agent.message", "agent", start.Add(time.Second), nil),
	}
	bundle := asymptoteobserve.BuildShareBundle(events, asymptoteobserve.ShareOptions{NoHomeLookup: true})
	externalID := asymptoteobserve.ShareExternalID("claude_code", "sess-share")
	client, err := account.NewShareClient(account.ShareCredential{BaseURL: f.url, Token: session.AccessToken}, nil)
	if err != nil {
		t.Fatalf("NewShareClient: %v", err)
	}
	if _, found, err := client.GetTrace(ctx, externalID); err != nil || found {
		t.Fatalf("GetTrace before the upload: found=%v err=%v", found, err)
	}
	put, err := client.PutTrace(ctx, externalID, asymptoteobserve.ShareTraceV1{
		SchemaVersion: asymptoteobserve.TraceSchemaVersion, Summary: bundle.Summary, Visibility: asymptoteobserve.ShareVisibilityDirect, Provenance: bundle.Provenance,
	})
	if err != nil || !put.Created || !strings.HasPrefix(put.URL, f.url+"/t/") {
		t.Fatalf("PutTrace: %+v %v", put, err)
	}
	posted, err := client.PostEvents(ctx, externalID, asymptoteobserve.ShareEventsBatchV1{Events: bundle.Events})
	if err != nil || posted.EventCount != len(bundle.Events) {
		t.Fatalf("PostEvents: %+v %v", posted, err)
	}
	// A re-share upserts by event id.
	if posted, err = client.PostEvents(ctx, externalID, asymptoteobserve.ShareEventsBatchV1{Events: bundle.Events}); err != nil || posted.EventCount != len(bundle.Events) {
		t.Fatalf("PostEvents again: %+v %v", posted, err)
	}
	state, found, err := client.GetTrace(ctx, externalID)
	if err != nil || !found || state.EventCount != len(bundle.Events) || state.LastEventID != bundle.Events[len(bundle.Events)-1].ID {
		t.Fatalf("GetTrace: %+v found=%v err=%v", state, found, err)
	}
	if resp, page := f.get(http.DefaultClient, put.URL); resp.StatusCode != http.StatusOK || !strings.Contains(page, "explain the retry loop") {
		t.Fatalf("the shared trace answered %d", resp.StatusCode)
	}
	if resp, body := f.get(http.DefaultClient, put.URL+".json"); resp.StatusCode != http.StatusOK || !strings.Contains(body, asymptoteobserve.TraceSchemaVersion) {
		t.Fatalf("the trace JSON answered %d", resp.StatusCode)
	}

	// A real refresh re-sends the previous last event and appends new ones,
	// all numbered zero. Replaying that batch must also be harmless.
	last := len(bundle.Events) - 1
	bundle.Events[last].Title = "updated on refresh"
	bundle.Events = append(bundle.Events, asymptoteobserve.TraceEventV1{ID: "next"}, asymptoteobserve.TraceEventV1{ID: "last"})
	refresh := asymptoteobserve.ShareEventsAfter(bundle.Events, state.LastEventID, state.MaxNumber)
	for i := 0; i < 2; i++ {
		if _, err := client.PostEvents(ctx, externalID, asymptoteobserve.ShareEventsBatchV1{Events: refresh}); err != nil {
			t.Fatal(err)
		}
	}
	after, found, err := client.GetTrace(ctx, externalID)
	if err != nil || !found || after.EventCount != len(bundle.Events) || after.LastEventID != "last" || after.MaxNumber != state.MaxNumber+2 {
		t.Fatalf("trace after refresh: %+v found=%v err=%v", after, found, err)
	}
	_, body := f.get(http.DefaultClient, put.URL+".json")
	var shared asymptoteobserve.TraceBundleV1
	if err := json.Unmarshal([]byte(body), &shared); err != nil || len(shared.Events) != len(bundle.Events) {
		t.Fatalf("read refreshed trace: %v (%d events)", err, len(shared.Events))
	}
	for i, got := range shared.Events {
		want := bundle.Events[i]
		if got.ID != want.ID || got.Title != want.Title || got.Number != i+1 {
			t.Fatalf("refreshed event %d = %s #%d %q, want %s #%d %q", i, got.ID, got.Number, got.Title, want.ID, i+1, want.Title)
		}
	}

	// An API key made on the API Keys page stands in for a sign-in, as in CI.
	resp, page := f.form("/dashboard/api-keys", "/dashboard/api-keys", url.Values{"action": {"create"}, "name": {"ci"}, "expires": {"30"}})
	key := regexp.MustCompile(prefixAPI + `[A-Za-z0-9_-]+`).FindString(page)
	if resp.StatusCode != http.StatusOK || key == "" {
		t.Fatalf("creating an API key answered %d", resp.StatusCode)
	}
	keyed, err := account.NewShareClient(account.ShareCredential{BaseURL: f.url, Token: key}, nil)
	if err != nil {
		t.Fatalf("NewShareClient with a key: %v", err)
	}
	if _, found, err := keyed.GetTrace(ctx, externalID); err != nil || !found {
		t.Fatalf("GetTrace with an API key: found=%v err=%v", found, err)
	}
	if strings.Contains(string(mustRead(t, f.server.store.path)), key) {
		t.Fatal("the API key is stored in the clear")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestWhatTheServerRefuses(t *testing.T) {
	f := newFixture(t)

	t.Run("plain http anywhere but loopback", func(t *testing.T) {
		for _, bad := range []string{"http://beacon.example.com", "ftp://127.0.0.1", "https://beacon.example.com/path", ""} {
			if _, err := parsePublicURL(bad); err == nil {
				t.Errorf("public URL %q was accepted", bad)
			}
		}
		for _, good := range []string{"https://beacon.example.com", "http://127.0.0.1:8787", "http://localhost:8787/"} {
			if _, err := parsePublicURL(good); err != nil {
				t.Errorf("public URL %q: %v", good, err)
			}
		}
	})

	t.Run("an approval page without the admin", func(t *testing.T) {
		resp, _ := f.get(f.browser, "/cli/auth?state=whatever-state-value&port=1234")
		if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/login?next=") {
			t.Fatalf("answered %d to %q", resp.StatusCode, resp.Header.Get("Location"))
		}
	})

	t.Run("a wrong admin secret, then a lockout", func(t *testing.T) {
		for i := 0; i < 5; i++ {
			resp, err := f.browser.PostForm(f.url+"/login", url.Values{"secret": {"bcn_admin_wrong"}})
			if err != nil {
				t.Fatal(err)
			}
			f.body(resp)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("attempt %d answered %d", i, resp.StatusCode)
			}
		}
		resp, err := f.browser.PostForm(f.url+"/login", url.Values{"secret": {"bcn_admin_wrong"}})
		if err != nil {
			t.Fatal(err)
		}
		f.body(resp)
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("a sixth wrong secret answered %d", resp.StatusCode)
		}
		// The lock slows the client that guessed wrong; it never refuses the right secret, or anyone
		// could keep the admin out.
		resp, err = f.browser.PostForm(f.url+"/login", url.Values{"secret": {f.secret}})
		if err != nil {
			t.Fatal(err)
		}
		f.body(resp)
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("the right secret during a lockout answered %d", resp.StatusCode)
		}
		// Another client's guesses are counted on their own.
		f.server.mu.Lock()
		f.server.loginFailures = nil
		f.server.mu.Unlock()
	})

	f.signIn()

	t.Run("an exchange with the wrong verifier, and any second attempt", func(t *testing.T) {
		verifier, state := randomString(32), randomString(24)
		init, _ := json.Marshal(map[string]any{"code_challenge": s256(verifier), "code_challenge_method": "S256", "state": state, "redirect_port": 45678, "scopes": cliScopes})
		resp, err := http.Post(f.url+"/api/cli/auth/init", "application/json", bytes.NewReader(init))
		if err != nil {
			t.Fatal(err)
		}
		f.body(resp)
		// The page is tied to the port the CLI registered.
		if page, text := f.get(f.browser, "/cli/auth?state="+state+"&port=1"); page.StatusCode != http.StatusBadRequest {
			t.Fatalf("an approval page for another port answered %d: %.120s", page.StatusCode, text)
		}
		approved, _ := f.form("/cli/auth?state="+state+"&port=45678", "/cli/auth", url.Values{"state": {state}, "port": {"45678"}, "action": {"approve"}})
		callback, _ := url.Parse(approved.Header.Get("Location"))
		if callback.Host != "127.0.0.1:45678" || callback.Query().Get("exchange_code") == "" {
			t.Fatalf("approval redirected to %q", approved.Header.Get("Location"))
		}
		exchange := func(verifier string) int {
			body, _ := json.Marshal(map[string]string{"exchange_code": callback.Query().Get("exchange_code"), "state": state, "code_verifier": verifier})
			resp, err := http.Post(f.url+"/api/cli/auth/exchange", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			f.body(resp)
			return resp.StatusCode
		}
		if status := exchange("not-the-verifier"); status != http.StatusBadRequest {
			t.Fatalf("a wrong verifier answered %d", status)
		}
		if status := exchange(verifier); status != http.StatusBadRequest {
			t.Fatalf("the code was accepted after a failed attempt: %d", status)
		}
	})

	t.Run("a form without its token", func(t *testing.T) {
		resp, err := f.browser.PostForm(f.url+"/dashboard/mcp", url.Values{"action": {"create"}, "name": {"x"}})
		if err != nil {
			t.Fatal(err)
		}
		f.body(resp)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("answered %d", resp.StatusCode)
		}
	})

	t.Run("MCP without a credential", func(t *testing.T) {
		resp, err := http.Post(f.url+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		if err != nil {
			t.Fatal(err)
		}
		f.body(resp)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "/.well-known/oauth-protected-resource") {
			t.Fatalf("answered %d with %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	})

	t.Run("an OAuth redirect the client did not register", func(t *testing.T) {
		registration, _ := json.Marshal(map[string]any{"client_name": "x", "redirect_uris": []string{"https://client.example.test/cb"}})
		resp, err := http.Post(f.url+"/oauth/register", "application/json", bytes.NewReader(registration))
		if err != nil {
			t.Fatal(err)
		}
		var client struct {
			ClientID string `json:"client_id"`
		}
		_ = json.Unmarshal([]byte(f.body(resp)), &client)
		query := url.Values{"response_type": {"code"}, "client_id": {client.ClientID}, "redirect_uri": {"https://attacker.example.test/cb"},
			"code_challenge": {s256(randomString(32))}, "code_challenge_method": {"S256"}}
		page, _ := f.get(f.browser, "/oauth/authorize?"+query.Encode())
		if page.StatusCode != http.StatusBadRequest || page.Header.Get("Location") != "" {
			t.Fatalf("answered %d, redirecting to %q", page.StatusCode, page.Header.Get("Location"))
		}
		for _, bad := range []string{"javascript:alert(1)", "http://client.example.test/cb", "data:text/html,x"} {
			body, _ := json.Marshal(map[string]any{"redirect_uris": []string{bad}})
			resp, err := http.Post(f.url+"/oauth/register", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			f.body(resp)
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("redirect URI %q was registered (%d)", bad, resp.StatusCode)
			}
		}
	})

	t.Run("what a self-hosted server does not have", func(t *testing.T) {
		resp, body := f.get(http.DefaultClient, "/api/cli/enforcement/download")
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(body, `"detail"`) {
			t.Fatalf("answered %d: %s", resp.StatusCode, body)
		}
	})

	t.Run("feedback is kept once", func(t *testing.T) {
		report := `{"schema_version":"beacon.feedback.v1","report_id":"rep_abc123","kind":"bug","answers":{}}`
		var results []map[string]any
		for i := 0; i < 2; i++ {
			resp, err := http.Post(f.url+"/v1/feedback", "application/json", strings.NewReader(report))
			if err != nil {
				t.Fatal(err)
			}
			var result map[string]any
			_ = json.Unmarshal([]byte(f.body(resp)), &result)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("answered %d", resp.StatusCode)
			}
			results = append(results, result)
		}
		if results[0]["id"] != "rep_abc123" || results[0]["duplicate"] != false || results[1]["duplicate"] != true {
			t.Fatalf("results: %v", results)
		}
	})
}

func TestStateSurvivesARestartAndHoldsNoSecret(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	dir := t.TempDir()
	first, secret, err := New(Options{DataDir: dir, PublicURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	device, key, err := first.store.enrollDevice(asymptote.DeviceInfo{InstallID: "install-a", Hostname: "laptop"}, time.Time{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	line, _ := json.Marshal(event("laptop", "claude_code", "s1", "session.started", "session", time.Now(), nil))
	if result, err := first.log.append([][]byte{line}); err != nil || result.Accepted != 1 {
		t.Fatalf("append: %+v %v", result, err)
	}
	first.Close()

	second, again, err := New(Options{DataDir: dir, PublicURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if again != "" {
		t.Fatal("a second start made a new admin secret")
	}
	if _, ok := second.store.checkAdmin(secret); !ok {
		t.Fatal("the admin secret does not work after a restart")
	}
	if got, ok := second.store.deviceForKey(key, time.Now()); !ok || got.ID != device.ID {
		t.Fatal("the device key does not work after a restart")
	}
	if result, err := second.log.append([][]byte{line}); err != nil || result.Duplicates != 1 {
		t.Fatalf("an event stored before the restart was stored again: %+v %v", result, err)
	}
	state := string(mustRead(t, second.store.path))
	for name, value := range map[string]string{"admin secret": secret, "device key": key} {
		if strings.Contains(state, value) {
			t.Errorf("the %s is in state.json", name)
		}
	}
	replaced, err := ResetAdminSecret(dir)
	if err != nil || replaced == secret || !strings.HasPrefix(replaced, prefixAdmin) {
		t.Fatalf("ResetAdminSecret: %q %v", replaced, err)
	}
	// The running server takes the reset at once, and keeps it through its own state saves.
	if err := second.store.setIdentity("someone-else@example.com", ""); err != nil {
		t.Fatal(err)
	}
	second.store.flush()
	if _, ok := second.store.checkAdmin(secret); ok {
		t.Fatal("the replaced admin secret still works on the running server")
	}
	if _, ok := second.store.checkAdmin(replaced); !ok {
		t.Fatal("the new admin secret does not work on the running server")
	}
	if strings.Contains(string(mustRead(t, second.store.path)), "admin_secret_hash") {
		t.Fatal("state.json carries the admin secret's hash")
	}
}

func TestLocalPathKeepsTheRedirectOnTheServer(t *testing.T) {
	for next, want := range map[string]string{
		"/dashboard/devices?x=1": "/dashboard/devices?x=1",
		"/cli/auth?state=s":      "/cli/auth?state=s",
		"":                       "/",
		"https://evil.example":   "/",
		"//evil.example":         "/",
		`/\evil.example`:         "/",
		"/\t/evil.example":       "/",
		"/\n/evil.example":       "/",
		"/\r/evil.example":       "/",
		"/\x7f/evil.example":     "/",
	} {
		if got := localPath(next); got != want {
			t.Errorf("localPath(%q) = %q, want %q", next, got, want)
		}
	}
}

func TestProjectMatchesNoUnrelatedRepository(t *testing.T) {
	api := projectFor("api", "git@github.com:org/api.git", "main")
	for repository, want := range map[string]bool{
		"":                                 true,
		"api":                              true,
		"ap":                               true,
		"org/api":                          true,
		"github.com/org/api":               true,
		"git@github.com:org/api.git":       true,
		"/home/me/src/api/":                true,
		"rapid-app":                        false,
		"github.com/org/my-api-v2":         false,
		"webapp-backend":                   false,
		"https://github.com/org/rapid-api": false,
	} {
		if got := projectMatches(api, repository); got != want {
			t.Errorf("projectMatches(api, %q) = %v, want %v", repository, got, want)
		}
	}
}

func TestLoginLockIsPerClient(t *testing.T) {
	s := &Server{}
	now := time.Now()
	for i := 0; i < 5; i++ {
		if s.loginFailed("203.0.113.9", now) {
			t.Fatalf("failure %d already locked the client", i+1)
		}
	}
	if !s.loginFailed("203.0.113.9", now) {
		t.Fatal("a sixth failure inside the lock was not refused")
	}
	if s.loginFailed("198.51.100.4", now) {
		t.Fatal("one client's failures locked another client out")
	}
	if s.loginFailed("203.0.113.9", now.Add(31*time.Second)) {
		t.Fatal("the lock outlived its 30 seconds")
	}
}

func TestDashboardHidesTheServerHostsInventory(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	for _, path := range []string{"/api/inventory", "/inventory.html"} {
		if resp, body := f.get(f.browser, path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s answered %d: %.120s", path, resp.StatusCode, body)
		}
	}
	resp, body := f.get(f.browser, "/api/status")
	var status map[string]any
	if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &status) != nil || status["log_path"] != f.server.logPath {
		t.Fatalf("/api/status answered %d: %s", resp.StatusCode, body)
	}
	for _, key := range []string{"harnesses", "collector", "service"} {
		if _, ok := status[key]; ok {
			t.Errorf("/api/status describes the server host's %s", key)
		}
	}
}

func TestFeedbackRotatesOnlyAnonymousReports(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	session := f.login()
	sender, err := account.ResolveFeedbackSender(account.ResolveFeedbackSenderOptions{
		Load: func() (*account.Session, error) { return session, nil },
	})
	if err != nil || sender.APIBase != f.url || sender.Signed() {
		t.Fatalf("expected the CLI to send anonymously to this server: %v %v", sender, err)
	}
	dir := filepath.Join(f.server.opts.DataDir, "feedback")
	// Fill the directory as it would look after a restart. The earliest
	// report is attributed and must survive every anonymous rotation.
	var earlier feedbackStore
	base := time.Unix(1_800_000_000, 0)
	for i := 0; i <= maxFeedbackReports; i++ {
		id := fmt.Sprintf("report-%d", i)
		if _, err := earlier.save(dir, id, []byte("{}"), i == 0, base.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	body := []byte(`{"schema_version":"beacon.feedback.v1","report_id":"new-report","attributed":true}`)
	for _, duplicate := range []bool{false, true} {
		got, err := account.SendFeedback(context.Background(), sender, body, nil)
		if err != nil || got.Duplicate != duplicate || got.Attributed {
			t.Fatalf("feedback at capacity: %+v %v", got, err)
		}
	}
	if _, err := os.Stat(feedbackPath(dir, "report-1")); !os.IsNotExist(err) {
		t.Fatalf("oldest anonymous report still present: %v", err)
	}
	for _, id := range []string{"report-0", "report-2", "new-report"} {
		if _, err := os.Stat(feedbackPath(dir, id)); err != nil {
			t.Fatalf("report %s: %v", id, err)
		}
	}
	var restored feedbackStore
	if err := restored.load(dir); err != nil || len(restored.anonymous) != maxFeedbackReports {
		t.Fatalf("restored %d anonymous reports: %v", len(restored.anonymous), err)
	}
}

func TestFeedbackRotatesBeforeCrossingByteLimit(t *testing.T) {
	dir := t.TempDir()
	// Model a nearly full directory without writing 64 MiB per test.
	old := feedbackPath(dir, "old")
	if err := os.WriteFile(old, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	const used = maxFeedbackBytes - 1
	store := feedbackStore{anonymous: []feedbackFile{{path: old, size: used}}, bytes: used}
	if _, err := store.save(dir, "new", []byte("{}"), false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("old report survived the byte limit")
	}
	if got := int64(len(mustRead(t, feedbackPath(dir, "new")))); store.bytes != got {
		t.Fatalf("accounted for %d bytes, want %d", store.bytes, got)
	}
}
