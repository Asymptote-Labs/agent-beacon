package supplychain

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/socketapi"
)

func TestFromLine(t *testing.T) {
	line := FromLine(`npm install left-pad@1.3.0 express && pip install --index-url https://pypi.corp.example/simple internal-tool `+
		`&& pip install git+https://github.com/o/r.git ./local && cargo add serde@=1.0.200`, cleanEnvironment(t))
	if line.Incomplete {
		t.Fatal("the line was read to its end")
	}
	type want struct {
		spec, purl, skipped string
		exact               bool
	}
	wants := []want{
		{"left-pad@1.3.0", "pkg:npm/left-pad@1.3.0", "", true},
		{"express", "pkg:npm/express", "", false},
		{"internal-tool", "", SkipPrivateRegistry, false},
		{"git+https://github.com/o/r.git", "", SkipGit, false},
		{"./local", "", SkipPath, false},
		{"serde@=1.0.200", "pkg:cargo/serde@1.0.200", "", true},
	}
	if len(line.Packages) != len(wants) {
		t.Fatalf("packages = %+v, want %d", line.Packages, len(wants))
	}
	for i, w := range wants {
		p := line.Packages[i]
		if p.Spec != w.spec || p.PURL != w.purl || p.Skipped != w.skipped || p.Exact != w.exact {
			t.Errorf("package %d = %+v, want %+v", i, p, w)
		}
	}
	if line.Packages[0].Command == line.Packages[2].Command {
		t.Error("packages of different commands should name different commands")
	}
}

func TestFromLineManifestInstallListsNothing(t *testing.T) {
	for _, cmd := range []string{"npm ci", "npm install", "pip install -r requirements.txt", "ls -la", ""} {
		if got := FromLine(cmd, cleanEnvironment(t)).Packages; len(got) != 0 {
			t.Errorf("%q: packages = %+v, want none", cmd, got)
		}
	}
}

// fakeSocket serves Socket's two routes and records every request body.
type fakeSocket struct {
	mu     sync.Mutex
	paths  []string
	bodies []string
	// org answers the organization route with NDJSON lines for the package URLs asked.
	org func(purls []string) string
	// malware is the malware route's status for each package URL asked.
	malware map[string]string
}

func startFakeSocket(t *testing.T) (*fakeSocket, string) {
	t.Helper()
	f := &fakeSocket{malware: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.paths = append(f.paths, r.URL.Path)
		f.bodies = append(f.bodies, string(body))
		f.mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/v0/orgs/"):
			var req struct {
				Components []struct{ PURL string } `json:"components"`
			}
			_ = json.Unmarshal(body, &req)
			var purls []string
			for _, c := range req.Components {
				purls = append(purls, c.PURL)
			}
			_, _ = io.WriteString(w, f.org(purls))
		case r.URL.Path == "/v1/packages/malware/checks":
			var req struct {
				Packages []struct{ PURL string } `json:"packages"`
			}
			_ = json.Unmarshal(body, &req)
			type result struct {
				Index     int    `json:"index"`
				InputPURL string `json:"inputPurl"`
				Status    string `json:"status"`
			}
			var res []result
			for i, p := range req.Packages {
				status := f.malware[p.PURL]
				if status == "" {
					status = "no_known_malware"
				}
				res = append(res, result{i, p.PURL, status})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": res})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv.URL
}

func newClient(t *testing.T, base string, token bool) *socketapi.Client {
	t.Helper()
	cfg := socketapi.Config{BaseURL: base}
	if token {
		cfg.Org, cfg.Token = "acme", "sktsec_test_token"
	}
	c, err := socketapi.New(cfg, "beacon-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const (
	malwareLine = `{"type":"npm","name":"evil-pkg","version":"1.0.0","inputPurl":"pkg:npm/evil-pkg@1.0.0","alerts":[{"type":"malware","severity":"critical","category":"supplyChainRisk","action":"error"}]}`
	cveLine     = `{"type":"pypi","name":"django","version":"3.2.0","inputPurl":"pkg:pypi/django@3.2.0","publishedAt":"2021-04-06T00:00:00Z","alerts":[{"type":"criticalCVE","severity":"critical","category":"vulnerability","action":"monitor","props":{"cveId":"CVE-2021-35042","ghsaId":"GHSA-xpfp-f569-q3p2"}}]}`
	warnLine    = `{"type":"npm","name":"scripty","version":"2.0.0","inputPurl":"pkg:npm/scripty@2.0.0","alerts":[{"type":"installScripts","severity":"middle","category":"supplyChainRisk","action":"warn"}]}`
	cleanLine   = `{"type":"npm","name":"left-pad","version":"1.3.0","inputPurl":"pkg:npm/left-pad@1.3.0","alerts":[]}`
)

func TestCheckOrganizationRoute(t *testing.T) {
	f, base := startFakeSocket(t)
	f.org = func([]string) string {
		return strings.Join([]string{malwareLine, cveLine, warnLine, cleanLine}, "\n") + "\n"
	}
	line := FromLine("npm i evil-pkg@1.0.0 scripty@2.0.0 left-pad@1.3.0 left-pad@1.3.0 ghost@9.9.9 && pip install django==3.2.0 "+
		"&& pip install --index-url https://pypi.corp.example/simple secret-internal-name", cleanEnvironment(t))
	report, err := Check(context.Background(), newClient(t, base, true), line.Packages)
	if err != nil {
		t.Fatal(err)
	}
	if report.Route != RouteOrganization {
		t.Errorf("route = %q", report.Route)
	}
	levels := map[string]string{}
	for _, r := range report.Results {
		levels[r.Spec] = r.Level
	}
	for spec, want := range map[string]string{
		"evil-pkg@1.0.0":       LevelMalware,
		"scripty@2.0.0":        LevelWarn,
		"left-pad@1.3.0":       LevelOK,
		"ghost@9.9.9":          LevelUnchecked,
		"django==3.2.0":        LevelVulnerable,
		"secret-internal-name": LevelUnchecked,
	} {
		if levels[spec] != want {
			t.Errorf("%s: level %q, want %q", spec, levels[spec], want)
		}
	}
	if len(f.bodies) != 1 {
		t.Fatalf("requests = %d, want one", len(f.bodies))
	}
	if strings.Count(f.bodies[0], "left-pad") != 1 {
		t.Errorf("a package URL asked twice should be sent once: %s", f.bodies[0])
	}
	if strings.Contains(f.bodies[0], "secret-internal-name") || strings.Contains(f.bodies[0], "corp.example") {
		t.Errorf("a private registry's package reached Socket: %s", f.bodies[0])
	}
	for _, r := range report.Results {
		if r.Spec == "django==3.2.0" && (len(r.Vulnerabilities) != 1 || r.Vulnerabilities[0].CVE != "CVE-2021-35042" || r.PublishedAt == nil) {
			t.Errorf("django result = %+v", r)
		}
	}
}

func TestCheckMalwareRouteWithoutToken(t *testing.T) {
	f, base := startFakeSocket(t)
	f.malware["pkg:npm/evil-pkg@1.0.0"] = "confirmed_malware"
	line := FromLine("npm i evil-pkg@1.0.0 left-pad@1.3.0 express && pip install requests==2.31.0", cleanEnvironment(t))
	report, err := Check(context.Background(), newClient(t, base, false), line.Packages)
	if err != nil {
		t.Fatal(err)
	}
	if report.Route != RouteMalware {
		t.Errorf("route = %q", report.Route)
	}
	got := map[string]string{}
	for _, r := range report.Results {
		got[r.Spec] = r.Level
	}
	want := map[string]string{"evil-pkg@1.0.0": LevelMalware, "left-pad@1.3.0": LevelOK, "express": LevelUnchecked, "requests==2.31.0": LevelUnchecked}
	for spec, level := range want {
		if got[spec] != level {
			t.Errorf("%s: level %q, want %q", spec, got[spec], level)
		}
	}
	for _, p := range f.paths {
		if strings.HasPrefix(p, "/v0/") {
			t.Errorf("the organization route was asked without a token: %s", p)
		}
	}
}

func TestCheckSendsNothingWithoutPackageURLs(t *testing.T) {
	f, base := startFakeSocket(t)
	report, err := Check(context.Background(), newClient(t, base, true), FromLine("pip install git+https://x/y.git ./here", cleanEnvironment(t)).Packages)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.paths) != 0 || report.Route != "" {
		t.Errorf("requests = %v, route %q; want none", f.paths, report.Route)
	}
	for _, r := range report.Results {
		if r.Level != LevelUnchecked || r.Status != StatusSkipped {
			t.Errorf("result = %+v", r)
		}
	}
}

func TestGate(t *testing.T) {
	malware := Result{Level: LevelMalware}
	errorPolicy := Result{Level: LevelError}
	warn := Result{Level: LevelWarn}
	vuln := Result{Level: LevelVulnerable, Vulnerabilities: []Vulnerability{{CVE: "CVE-1", Severity: "middle"}}}
	oddVuln := Result{Level: LevelVulnerable, Vulnerabilities: []Vulnerability{{GHSA: "GHSA-x", Severity: "severe"}}}
	unchecked := Result{Level: LevelUnchecked, Package: Package{Skipped: SkipGit}}
	ok := Result{Level: LevelOK}
	cases := []struct {
		gate Gate
		r    Result
		fail bool
	}{
		{Gate{Level: LevelMalware}, malware, true},
		{Gate{Level: LevelMalware}, errorPolicy, false},
		{Gate{Level: LevelError}, errorPolicy, true},
		{Gate{Level: LevelError}, malware, true},
		{Gate{Level: LevelError}, warn, false},
		{Gate{Level: LevelWarn}, warn, true},
		{Gate{Level: LevelWarn}, vuln, false},
		{Gate{Severity: "medium"}, vuln, true},
		{Gate{Severity: "high"}, vuln, false},
		{Gate{Severity: "critical"}, oddVuln, true},
		{Gate{Level: LevelMalware}, unchecked, false},
		{Gate{Strict: true}, unchecked, true},
		{Gate{Level: LevelWarn, Severity: "low", Strict: true}, ok, false},
	}
	for i, c := range cases {
		if got := c.gate.Fails(c.r) != ""; got != c.fail {
			t.Errorf("case %d: %+v on %s fails = %v, want %v", i, c.gate, c.r.Level, got, c.fail)
		}
	}
}

func TestParseFlags(t *testing.T) {
	for _, v := range []string{"malware", "error", "warn", "none", ""} {
		if _, err := ParseLevel(v); err != nil {
			t.Errorf("ParseLevel(%q): %v", v, err)
		}
	}
	if _, err := ParseLevel("high"); err == nil {
		t.Error("ParseLevel(high) should fail")
	}
	for _, v := range []string{"critical", "high", "medium", "low", "none", ""} {
		if _, err := ParseSeverity(v); err != nil {
			t.Errorf("ParseSeverity(%q): %v", v, err)
		}
	}
	if _, err := ParseSeverity("middle"); err == nil {
		t.Error("ParseSeverity(middle) should fail")
	}
}

func TestCheckNamesAnUnavailableMalwareRoute(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"statusCode":404,"error":"Not Found","message":"Route not found"}`)
	}))
	t.Cleanup(srv.Close)
	_, err := Check(context.Background(), newClient(t, srv.URL, false), FromLine("npm i left-pad@1.3.0", cleanEnvironment(t)).Packages)
	if !errors.Is(err, ErrMalwareRouteUnavailable) || !strings.Contains(err.Error(), socketapi.EnvToken) {
		t.Fatalf("err = %v, want ErrMalwareRouteUnavailable naming %s", err, socketapi.EnvToken)
	}
}
