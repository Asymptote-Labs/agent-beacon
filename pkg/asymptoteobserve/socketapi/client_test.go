package socketapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
)

const testToken = "sktsec_test_token_value_0123456789"

func TestPURL(t *testing.T) {
	for _, tc := range []struct {
		in    shellcmd.PackageInstall
		purl  string
		exact bool
		ok    bool
	}{
		{shellcmd.PackageInstall{Ecosystem: "npm", Name: "lodash", Version: "4.17.21", Source: "registry"}, "pkg:npm/lodash@4.17.21", true, true},
		{shellcmd.PackageInstall{Ecosystem: "npm", Name: "@types/node", Version: "20.1.0", Source: "registry"}, "pkg:npm/%40types/node@20.1.0", true, true},
		{shellcmd.PackageInstall{Ecosystem: "npm", Name: "@types/node", Version: "^20", Source: "registry"}, "pkg:npm/%40types/node", false, true},
		{shellcmd.PackageInstall{Ecosystem: "npm", Name: "express", Version: "latest", Source: "registry"}, "pkg:npm/express", false, true},
		{shellcmd.PackageInstall{Ecosystem: "npm", Name: "express", Source: "registry"}, "pkg:npm/express", false, true},
		{shellcmd.PackageInstall{Ecosystem: "npm", Name: "a", Version: "=1.0.0-rc.1", Source: "registry"}, "pkg:npm/a@1.0.0-rc.1", true, true},
		{shellcmd.PackageInstall{Ecosystem: "pypi", Name: "flask-login", Version: "==0.6.3", Source: "registry"}, "pkg:pypi/flask-login@0.6.3", true, true},
		{shellcmd.PackageInstall{Ecosystem: "pypi", Name: "requests", Version: "2.31.0", Source: "registry"}, "pkg:pypi/requests@2.31.0", true, true},
		{shellcmd.PackageInstall{Ecosystem: "pypi", Name: "django", Version: ">=4.2,<5", Source: "registry"}, "pkg:pypi/django", false, true},
		{shellcmd.PackageInstall{Ecosystem: "pypi", Name: "x", Version: "==2.*", Source: "registry"}, "pkg:pypi/x", false, true},
		{shellcmd.PackageInstall{Ecosystem: "pypi", Name: "x", Version: "~2.31", Source: "registry"}, "pkg:pypi/x", false, true},
		// cargo: only =X.Y.Z is exact; a bare X.Y.Z is cargo add's caret requirement.
		{shellcmd.PackageInstall{Ecosystem: "cargo", Name: "ripgrep", Version: "=14.1.0", Source: "registry"}, "pkg:cargo/ripgrep@14.1.0", true, true},
		{shellcmd.PackageInstall{Ecosystem: "cargo", Name: "serde", Version: "1.0.200", Source: "registry"}, "pkg:cargo/serde", false, true},
		{shellcmd.PackageInstall{Ecosystem: "cargo", Name: "serde", Version: "1.0", Source: "registry"}, "pkg:cargo/serde", false, true},
		// Go: the module, with the package's path inside it as the subpath.
		{shellcmd.PackageInstall{Ecosystem: "golang", Name: "github.com/pkg/errors", Version: "v0.9.1", Source: "registry"}, "pkg:golang/github.com/pkg/errors@v0.9.1", true, true},
		{shellcmd.PackageInstall{Ecosystem: "golang", Name: "github.com/golangci/golangci-lint/cmd/golangci-lint", Version: "v1.59.1", Source: "registry"},
			"pkg:golang/github.com/golangci/golangci-lint@v1.59.1#cmd/golangci-lint", true, true},
		{shellcmd.PackageInstall{Ecosystem: "golang", Name: "golang.org/x/tools/gopls", Version: "latest", Source: "registry"}, "pkg:golang/golang.org/x/tools#gopls", false, true},
		{shellcmd.PackageInstall{Ecosystem: "golang", Name: "github.com/go-chi/chi/v5/middleware", Version: "v5.0.12", Source: "registry"},
			"pkg:golang/github.com/go-chi/chi/v5@v5.0.12#middleware", true, true},
		{shellcmd.PackageInstall{Ecosystem: "golang", Name: "gopkg.in/yaml.v3", Version: "v3.0.1", Source: "registry"}, "pkg:golang/gopkg.in/yaml.v3@v3.0.1", true, true},
		{shellcmd.PackageInstall{Ecosystem: "golang", Name: "gopkg.in/src-d/go-git.v4/plumbing", Version: "v4.13.1", Source: "registry"},
			"pkg:golang/gopkg.in/src-d/go-git.v4@v4.13.1#plumbing", true, true},
		{shellcmd.PackageInstall{Ecosystem: "golang", Name: "github.com/org/repo/...", Version: "v1.0.0", Source: "registry"}, "pkg:golang/github.com/org/repo@v1.0.0", true, true},
		{shellcmd.PackageInstall{Ecosystem: "golang", Name: "example.com/deep/mod/pkg", Version: "v1.2.3", Source: "registry"}, "pkg:golang/example.com/deep/mod/pkg@v1.2.3", true, true},
		// A registry other than the public one: the name is never handed to Socket.
		{shellcmd.PackageInstall{Ecosystem: "npm", Name: "@corp/tool", Version: "1.2.3", Source: "registry", Registry: "https://npm.corp.example"}, "", false, false},
		{shellcmd.PackageInstall{Ecosystem: "npm", Name: "lodash", Version: "4.17.21", Source: "registry", Registry: "https://registry.npmjs.org/"}, "pkg:npm/lodash@4.17.21", true, true},
		{shellcmd.PackageInstall{Ecosystem: "npm", Name: "lodash", Source: "registry", Registry: "https://registry.yarnpkg.com"}, "pkg:npm/lodash", false, true},
		{shellcmd.PackageInstall{Ecosystem: "npm", Name: "lodash", Source: "registry", Registry: "https://registry.npmjs.org.evil.test"}, "", false, false},
		{shellcmd.PackageInstall{Ecosystem: "pypi", Name: "internal-lib", Version: "==2.0", Source: "registry", Registry: "https://pypi.corp/simple"}, "", false, false},
		{shellcmd.PackageInstall{Ecosystem: "pypi", Name: "requests", Version: "==2.32.3", Source: "registry", Registry: "https://pypi.org/simple/"}, "pkg:pypi/requests@2.32.3", true, true},
		{shellcmd.PackageInstall{Ecosystem: "pypi", Name: "requests", Source: "registry", Registry: "https://pypi.python.org/simple"}, "pkg:pypi/requests", false, true},
		{shellcmd.PackageInstall{Ecosystem: "pypi", Name: "requests", Source: "registry", Registry: "pypi=https://pypi.org/simple"}, "pkg:pypi/requests", false, true},
		{shellcmd.PackageInstall{Ecosystem: "pypi", Name: "torch", Source: "registry", Registry: "pytorch=https://download.pytorch.org/whl"}, "", false, false},
		{shellcmd.PackageInstall{Ecosystem: "cargo", Name: "tool", Source: "registry", Registry: "my-registry"}, "", false, false},
		{shellcmd.PackageInstall{Ecosystem: "npm", Source: "git", Spec: "github:u/r"}, "", false, false},
		{shellcmd.PackageInstall{Ecosystem: "pypi", Name: "lib", Source: "url"}, "", false, false},
		{shellcmd.PackageInstall{Ecosystem: "gem", Name: "rails", Source: "registry"}, "", false, false},
	} {
		purl, exact, ok := PURL(tc.in)
		if purl != tc.purl || exact != tc.exact || ok != tc.ok {
			t.Errorf("PURL(%+v) = %q, %v, %v; want %q, %v, %v", tc.in, purl, exact, ok, tc.purl, tc.exact, tc.ok)
		}
	}
}

// PURL reads what shellcmd lists for real install lines.
func TestPURLOfParsedInstalls(t *testing.T) {
	line := shellcmd.Read("npm i @scope/pkg@1.2.3 && pip install 'Flask_Login==0.6.3' && go install golang.org/x/tools/gopls@v0.16.1")
	var got []string
	for _, installs := range line.Installs {
		for _, p := range installs {
			if purl, exact, ok := PURL(p); ok && exact {
				got = append(got, purl)
			}
		}
	}
	want := []string{"pkg:npm/%40scope/pkg@1.2.3", "pkg:pypi/flask-login@0.6.3", "pkg:golang/golang.org/x/tools@v0.16.1#gopls"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("purls %q, want %q", got, want)
	}
}

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{EnvToken: " tok ", EnvOrg: "acme", EnvURL: ""}
	cfg := ConfigFromEnv(func(k string) string { return env[k] })
	if cfg.Token != "tok" || cfg.Org != "acme" || cfg.BaseURL != DefaultBaseURL || cfg.Disabled {
		t.Fatalf("cfg = %+v", cfg)
	}
	for _, off := range []string{"0", "false", "OFF", "no"} {
		env[EnvDisable] = off
		if cfg := ConfigFromEnv(func(k string) string { return env[k] }); !cfg.Disabled {
			t.Errorf("%s=%q did not disable", EnvDisable, off)
		}
		if _, err := New(ConfigFromEnv(func(k string) string { return env[k] }), "", nil); !errors.Is(err, ErrDisabled) {
			t.Errorf("New with %s=%q: %v", EnvDisable, off, err)
		}
	}
	delete(env, EnvDisable)
	env[EnvURL] = "http://socket.example.test"
	if _, err := New(ConfigFromEnv(func(k string) string { return env[k] }), "", nil); err == nil {
		t.Fatal("plain http to a non-loopback host was accepted")
	}
	env[EnvURL] = "http://127.0.0.1:9999"
	if c, err := New(ConfigFromEnv(func(k string) string { return env[k] }), "", nil); err != nil || c.baseURL != "http://127.0.0.1:9999" {
		t.Fatalf("loopback http: %v", err)
	}
	if _, err := New(Config{BaseURL: DefaultBaseURL, Token: testToken}, "", nil); err == nil || strings.Contains(err.Error(), testToken) {
		t.Fatalf("a token without an organization: %v", err)
	}
	if _, err := New(Config{BaseURL: DefaultBaseURL, Token: testToken, Org: "acme/../x"}, "", nil); err == nil {
		t.Fatal("an organization that is not a slug was accepted")
	}
}

// socketServer answers like Socket's API: the organization route with lines, the malware route
// with malware, recording each request.
type socketServer struct {
	t        *testing.T
	server   *httptest.Server
	requests []recorded
	// orgLines answers one organization request's purls.
	orgLines func(purls []string) string
	malware  func(purls []string) string
	status   int
	header   http.Header
	body     string
}

type recorded struct {
	path, query, auth, ua string
	purls                 []string
	rawBody               string
}

func newSocketServer(t *testing.T) *socketServer {
	s := &socketServer{t: t}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Components []struct{ PURL string } `json:"components"`
			Packages   []struct{ PURL string } `json:"packages"`
		}
		_ = json.Unmarshal(raw, &body)
		rec := recorded{path: r.URL.Path, query: r.URL.RawQuery, auth: r.Header.Get("Authorization"), ua: r.Header.Get("User-Agent"), rawBody: string(raw)}
		for _, c := range append(body.Components, body.Packages...) {
			rec.purls = append(rec.purls, c.PURL)
		}
		s.requests = append(s.requests, rec)
		for k, vs := range s.header {
			w.Header()[k] = vs
		}
		if s.status != 0 {
			w.WriteHeader(s.status)
			fmt.Fprint(w, s.body)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/v0/orgs/"):
			w.Header().Set("Content-Type", "application/x-ndjson")
			fmt.Fprint(w, s.orgLines(rec.purls))
		case r.URL.Path == "/v1/packages/malware/checks":
			fmt.Fprint(w, s.malware(rec.purls))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.server.Close)
	return s
}

func (s *socketServer) client(t *testing.T, token bool) *Client {
	cfg := Config{BaseURL: s.server.URL}
	if token {
		cfg.Token, cfg.Org = testToken, "acme"
	}
	c, err := New(cfg, "beacon/test", s.server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const (
	malwareLine = `{"type":"npm","name":"evil-pkg","version":"1.0.0","inputPurl":"pkg:npm/evil-pkg@1.0.0","publishedAt":"2026-12-06T10:00:00Z","alerts":[{"key":"k1","type":"malware","severity":"critical","category":"supplyChainRisk","action":"error"},{"key":"k2","type":"installScripts","severity":"middle","category":"supplyChainRisk","action":"warn"}],"score":{"overall":0.1}}`
	cveLine     = `{"type":"pypi","name":"django","version":"3.2.0","inputPurl":"pkg:pypi/django@3.2.0","publishedAt":"2021-04-06T00:00:00Z","alerts":[{"key":"k3","type":"criticalCVE","severity":"critical","category":"vulnerability","action":"warn","props":{"cveId":"CVE-2021-35042","ghsaId":"GHSA-xpfp-f569-q3p2","title":"SQL injection"}},{"key":"k4","type":"mediumCVE","severity":"middle","category":"vulnerability","action":"monitor","props":{"cveId":"not-an-id\u001b[31m"}}]}`
	pendingLine = `{"type":"npm","namespace":"@scope","name":"fresh","version":"0.0.1","inputPurl":"pkg:npm/%40scope/fresh@0.0.1","alerts":[{"type":"pendingScan","severity":"low","category":"other","action":"ignore"}]}`
	missingLine = `{"type":"cargo","name":"nothing","version":"9.9.9","inputPurl":"pkg:cargo/nothing@9.9.9","alerts":[{"type":"notFound","severity":"low","category":"other"}]}`
	errorLine   = `{"_type":"purlError","value":{"error":"Malformed \u001b]8;;x\u0007 purl","inputPurl":"pkg:bad","retryable":false}}`
	summaryLine = `{"_type":"summary","value":{"purl_input":5,"resolved":4,"errors":{"purl_malformed":1,"purl_ecosystem_unsupported":0,"purl_ecosystem_not_enabled":0,"package_not_found":0}}}`
)

func TestCheckReadsEveryRecordShape(t *testing.T) {
	s := newSocketServer(t)
	s.orgLines = func([]string) string {
		return strings.Join([]string{malwareLine, cveLine, pendingLine, missingLine, errorLine, summaryLine, ""}, "\n")
	}
	c := s.client(t, true)
	purls := []string{"pkg:npm/evil-pkg@1.0.0", "pkg:pypi/django@3.2.0", "pkg:npm/%40scope/fresh@0.0.1", "pkg:cargo/nothing@9.9.9", "pkg:bad", "pkg:npm/unanswered@1.0.0"}
	got, err := c.Check(context.Background(), purls)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(purls) {
		t.Fatalf("got %d verdicts", len(got))
	}
	evil := got[0]
	if evil.Status != StatusFound || !evil.Malware || evil.Action != ActionError || evil.Name != "evil-pkg" || evil.Version != "1.0.0" ||
		evil.Ecosystem != "npm" || len(evil.Alerts) != 2 || !evil.PublishedAt.Equal(time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("malware verdict = %+v", evil)
	}
	django := got[1]
	if django.Malware || django.Action != ActionWarn || len(django.Vulnerabilities) != 2 ||
		django.Vulnerabilities[0] != (Vulnerability{CVE: "CVE-2021-35042", GHSA: "GHSA-xpfp-f569-q3p2", Severity: "critical"}) ||
		django.Vulnerabilities[1].CVE != "" {
		t.Fatalf("CVE verdict = %+v", django)
	}
	if got[2].Status != StatusPending || got[2].Name != "@scope/fresh" || len(got[2].Alerts) != 0 {
		t.Fatalf("pending verdict = %+v", got[2])
	}
	if got[3].Status != StatusNotFound || len(got[3].Alerts) != 0 {
		t.Fatalf("not found verdict = %+v", got[3])
	}
	if got[4].Status != StatusError || strings.ContainsAny(got[4].Error, "\x1b\x07") || !strings.Contains(got[4].Error, "Malformed") {
		t.Fatalf("purl error verdict = %+v", got[4])
	}
	if got[5].Status != StatusNotFound || got[5].PURL != "pkg:npm/unanswered@1.0.0" {
		t.Fatalf("unanswered verdict = %+v", got[5])
	}
	r := s.requests[0]
	if r.path != "/v0/orgs/acme/purl" || r.query != "alerts=true&compact=true&purlErrors=true&summary=true" || r.auth != "Bearer "+testToken || r.ua != "beacon/test" {
		t.Fatalf("request = %+v", r)
	}
}

// A request carries the package URLs and nothing else.
func TestRequestsCarryOnlyPackageURLs(t *testing.T) {
	s := newSocketServer(t)
	s.orgLines = func([]string) string { return "" }
	s.malware = func([]string) string { return `{"results":[]}` }
	c := s.client(t, true)
	if _, err := c.Check(context.Background(), []string{"pkg:npm/a@1.0.0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CheckMalware(context.Background(), []string{"pkg:npm/a@1.0.0"}); err != nil {
		t.Fatal(err)
	}
	if got := s.requests[0].rawBody; got != `{"components":[{"purl":"pkg:npm/a@1.0.0"}]}` {
		t.Fatalf("organization body %s", got)
	}
	if got := s.requests[1].rawBody; got != `{"packages":[{"purl":"pkg:npm/a@1.0.0"}]}` {
		t.Fatalf("malware body %s", got)
	}
	if s.requests[1].auth != "" {
		t.Fatal("the anonymous route was sent the token")
	}
}

func TestCheckSplitsBatches(t *testing.T) {
	s := newSocketServer(t)
	s.orgLines = func(purls []string) string {
		var lines []string
		for _, p := range purls {
			lines = append(lines, fmt.Sprintf(`{"type":"npm","name":"x","version":"1.0.0","inputPurl":%q,"alerts":[]}`, p))
		}
		return strings.Join(lines, "\n")
	}
	purls := make([]string, MaxCheckBatch+5)
	for i := range purls {
		purls[i] = fmt.Sprintf("pkg:npm/p%d@1.0.0", i)
	}
	got, err := s.client(t, true).Check(context.Background(), purls)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.requests) != 2 || len(s.requests[0].purls) != MaxCheckBatch || len(s.requests[1].purls) != 5 {
		t.Fatalf("batches %d", len(s.requests))
	}
	for i, v := range got {
		if v.Status != StatusFound || v.PURL != purls[i] {
			t.Fatalf("verdict %d = %+v", i, v)
		}
	}
}

func TestCheckMalware(t *testing.T) {
	s := newSocketServer(t)
	s.malware = func(purls []string) string {
		statuses := map[string]string{
			"pkg:npm/evil@1.0.0":        "confirmed_malware",
			"pkg:npm/fine@2.0.0":        "no_known_malware",
			"pkg:npm/%40s/maybe@0.1.0":  "unknown",
			"pkg:npm/broken@1.0.0":      "error",
			"pkg:npm/unsupported@1.0.0": "unsupported",
		}
		var results []string
		for i, p := range purls {
			if statuses[p] == "" {
				continue // sent, never answered
			}
			results = append(results, fmt.Sprintf(`{"index":%d,"inputPurl":%q,"canonicalPurl":%q,"status":%q,"reasonCodes":[],"findings":[]}`, i, p, p, statuses[p]))
		}
		// An answer for a package the request did not name is ignored.
		results = append(results, `{"index":0,"inputPurl":"pkg:npm/other@1.0.0","status":"confirmed_malware"}`)
		return `{"context":{"mode":"public-malware"},"results":[` + strings.Join(results, ",") + `]}`
	}
	c := s.client(t, false)
	purls := []string{"pkg:npm/evil@1.0.0", "pkg:npm/fine@2.0.0", "pkg:npm/%40s/maybe@0.1.0", "pkg:npm/broken@1.0.0", "pkg:npm/unsupported@1.0.0", "pkg:pypi/django@3.2.0", "pkg:npm/express", "pkg:npm/silent@1.0.0"}
	got, err := c.CheckMalware(context.Background(), purls)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"found:true", "found:false", "unknown:false", "error:false", "unsupported:false", "unsupported:false", "unsupported:false", "not_found:false"}
	for i, v := range got {
		if s := fmt.Sprintf("%s:%v", v.Status, v.Malware); s != want[i] {
			t.Errorf("%s = %s, want %s", purls[i], s, want[i])
		}
	}
	if got[5].Ecosystem != "pypi" {
		t.Errorf("ecosystem %q", got[5].Ecosystem)
	}
	if len(s.requests) != 1 || len(s.requests[0].purls) != 6 {
		t.Fatalf("sent %v: a package the route does not answer for was sent", s.requests)
	}
	if _, err := c.Check(context.Background(), purls); err == nil {
		t.Fatal("Check without a token did not refuse")
	}
}

func TestCheckMalwareSplitsBatches(t *testing.T) {
	s := newSocketServer(t)
	s.malware = func([]string) string { return `{"results":[]}` }
	purls := make([]string, MaxMalwareBatch*2+1)
	for i := range purls {
		purls[i] = fmt.Sprintf("pkg:npm/p%d@1.0.0", i)
	}
	if _, err := s.client(t, false).CheckMalware(context.Background(), purls); err != nil {
		t.Fatal(err)
	}
	if len(s.requests) != 3 || len(s.requests[2].purls) != 1 {
		t.Fatalf("%d requests", len(s.requests))
	}
}

func TestErrorsAreTypedAndNeverCarryTheToken(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		header http.Header
		body   string
		check  func(error) bool
	}{
		{"rate limit", 429, http.Header{"Retry-After": {"120"}}, `{"error":{"message":"quota"}}`, func(err error) bool {
			var rl *RateLimitError
			return errors.As(err, &rl) && rl.RetryAfter == 2*time.Minute
		}},
		{"rate limit without a delay", 429, nil, "", func(err error) bool {
			var rl *RateLimitError
			return errors.As(err, &rl) && rl.RetryAfter == 0
		}},
		{"unauthorized", 401, nil, `{"error":{"message":"bad token ` + testToken + `"}}`, func(err error) bool {
			var ae *AuthError
			return errors.As(err, &ae) && ae.StatusCode == 401 && strings.Contains(err.Error(), "[REDACTED]")
		}},
		{"forbidden", 403, nil, `{"error":"Insufficient max_quota for API method","code":"missing_scope"}`, func(err error) bool {
			var ae *AuthError
			return errors.As(err, &ae) && ae.StatusCode == 403 && strings.Contains(err.Error(), "packages:list")
		}},
		{"server error", 500, nil, "<html>\x1b[2Jboom</html>", func(err error) bool {
			var api *APIError
			return errors.As(err, &api) && api.StatusCode == 500 && api.Message == ""
		}},
		{"redirect", 302, http.Header{"Location": {"https://elsewhere.example.test/v0/orgs/acme/purl"}}, "", func(err error) bool {
			var api *APIError
			return errors.As(err, &api) && api.StatusCode == 302
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSocketServer(t)
			s.status, s.header, s.body = tc.status, tc.header, tc.body
			_, err := s.client(t, true).Check(context.Background(), []string{"pkg:npm/a@1.0.0"})
			if err == nil || !tc.check(err) {
				t.Fatalf("err = %v (%T)", err, err)
			}
			if strings.Contains(err.Error(), testToken) {
				t.Fatalf("the error carries the token: %v", err)
			}
			if len(s.requests) != 1 {
				t.Fatalf("%d requests: the client retried or followed a redirect", len(s.requests))
			}
		})
	}
}

func TestAnswersAreCapped(t *testing.T) {
	s := newSocketServer(t)
	big := strings.Repeat(`{"type":"npm","name":"x","version":"1.0.0","inputPurl":"pkg:npm/x@1.0.0","alerts":[]}`+"\n", maxResponseBytes/60)
	s.orgLines = func([]string) string { return big }
	_, err := s.client(t, true).Check(context.Background(), []string{"pkg:npm/x@1.0.0"})
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v", err)
	}
}

func TestAMalformedStreamIsAnError(t *testing.T) {
	s := newSocketServer(t)
	s.orgLines = func([]string) string { return "<html>not ndjson</html>" }
	if _, err := s.client(t, true).Check(context.Background(), []string{"pkg:npm/x@1.0.0"}); err == nil {
		t.Fatal("a body that is not NDJSON was accepted")
	}
}

func TestPackageURLsAreValidatedBeforeAnyRequest(t *testing.T) {
	s := newSocketServer(t)
	c := s.client(t, true)
	for _, bad := range [][]string{nil, {"npm:lodash"}, {"pkg:npm/a b@1.0.0"}, {"pkg:npm/" + strings.Repeat("a", MaxPURL)}} {
		if _, err := c.Check(context.Background(), bad); err == nil {
			t.Errorf("Check(%q) was accepted", bad)
		}
		if _, err := c.CheckMalware(context.Background(), bad); err == nil {
			t.Errorf("CheckMalware(%q) was accepted", bad)
		}
	}
	if len(s.requests) != 0 {
		t.Fatalf("%d requests for invalid input", len(s.requests))
	}
}
