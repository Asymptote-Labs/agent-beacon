package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/supplychain"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/launchpkg"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/socketapi"
)

// fakeSocketOrg serves Socket's organization route with canned NDJSON lines, and records bodies.
type fakeSocketOrg struct {
	mu     sync.Mutex
	bodies []string
	lines  []string
}

func startFakeSocketOrg(t *testing.T, lines ...string) *fakeSocketOrg {
	t.Helper()
	f := &fakeSocketOrg{lines: lines}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.bodies = append(f.bodies, string(body))
		f.mu.Unlock()
		if r.URL.Path != "/v0/orgs/acme/purl" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, strings.Join(f.lines, "\n")+"\n")
	}))
	t.Cleanup(srv.Close)
	t.Setenv(socketapi.EnvURL, srv.URL)
	t.Setenv(socketapi.EnvOrg, "acme")
	t.Setenv(socketapi.EnvToken, "sktsec_test_token")
	t.Setenv(socketapi.EnvDisable, "")
	return f
}

func (f *fakeSocketOrg) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.bodies...)
}

func runPackages(t *testing.T, args ...string) (string, error) {
	t.Helper()
	packagesOpts.command, packagesOpts.failOn, packagesOpts.failOnVuln, packagesOpts.strict, packagesOpts.json = "", "malware", "", false, false
	var reset func(*cobra.Command)
	reset = func(c *cobra.Command) {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
		for _, sub := range c.Commands() {
			reset(sub)
		}
	}
	reset(packagesCmd)
	home := t.TempDir()
	previous := packagesEnvironment
	packagesEnvironment = func() supplychain.Environment {
		return supplychain.Environment{Registries: launchpkg.RegistryEnv{Home: home}}
	}
	t.Cleanup(func() { packagesEnvironment = previous })
	var out, errOut bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errOut)
	rootCmd.SetArgs(append([]string{"packages"}, args...))
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})
	err := rootCmd.Execute()
	return out.String(), err
}

const (
	pkgMalwareLine = `{"type":"npm","name":"evil-pkg","version":"1.0.0","inputPurl":"pkg:npm/evil-pkg@1.0.0","alerts":[{"type":"malware","severity":"critical","category":"supplyChainRisk","action":"error"}]}`
	pkgCVELine     = `{"type":"pypi","name":"django","version":"3.2.0","inputPurl":"pkg:pypi/django@3.2.0","alerts":[{"type":"criticalCVE","severity":"critical","category":"vulnerability","action":"monitor","props":{"cveId":"CVE-2021-35042"}}]}`
	pkgCleanLine   = `{"type":"npm","name":"left-pad","version":"1.3.0","inputPurl":"pkg:npm/left-pad@1.3.0","alerts":[]}`
	pkgHostileLine = `{"type":"npm","name":"evil\u001b[2Jname","version":"6.6.6","inputPurl":"pkg:npm/hostile@6.6.6","alerts":[{"type":"bad\u001b]8;;x\u0007type","severity":"high","category":"supplyChainRisk","action":"warn"}]}`
)

func TestPackagesCheckFailsOnMalwareByDefault(t *testing.T) {
	f := startFakeSocketOrg(t, pkgMalwareLine, pkgCleanLine)
	out, err := runPackages(t, "check", "--", "npm", "install", "evil-pkg@1.0.0", "left-pad@1.3.0")
	if !errors.Is(err, errPackagesCheckFailed) || !strings.Contains(err.Error(), "evil-pkg@1.0.0") {
		t.Fatalf("err = %v, want a failed check naming evil-pkg", err)
	}
	for _, want := range []string{"malware", "evil-pkg", "known malware", "left-pad", "ok"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if len(f.requests()) != 1 {
		t.Errorf("requests = %d, want one", len(f.requests()))
	}
}

func TestPackagesCheckGates(t *testing.T) {
	startFakeSocketOrg(t, pkgCVELine, pkgCleanLine)
	if _, err := runPackages(t, "check", "--command", "pip install django==3.2.0"); err != nil {
		t.Fatalf("a vulnerability should not fail the default gate: %v", err)
	}
	if _, err := runPackages(t, "check", "--fail-on-vuln", "high", "--command", "pip install django==3.2.0"); !errors.Is(err, errPackagesCheckFailed) {
		t.Fatalf("--fail-on-vuln high on a critical CVE: err = %v", err)
	}
	if _, err := runPackages(t, "check", "--command", "pip install git+https://x/y.git"); err != nil {
		t.Fatalf("an unchecked package should pass without --strict: %v", err)
	}
	if _, err := runPackages(t, "check", "--strict", "--command", "pip install git+https://x/y.git"); !errors.Is(err, errPackagesCheckFailed) {
		t.Fatalf("--strict on an unchecked package: err = %v", err)
	}
	if _, err := runPackages(t, "check", "--fail-on", "high", "--", "npm", "i", "x"); err == nil || !strings.Contains(err.Error(), "--fail-on") {
		t.Fatalf("--fail-on high: err = %v, want a flag error", err)
	}
}

func TestPackagesCheckJSON(t *testing.T) {
	startFakeSocketOrg(t, pkgCVELine)
	out, err := runPackages(t, "check", "--json", "--command", "pip install django==3.2.0 && npm ci")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Route    string `json:"route"`
		Packages []struct {
			Spec            string `json:"spec"`
			PURL            string `json:"purl"`
			Level           string `json:"level"`
			Vulnerabilities []struct {
				CVE string `json:"cve"`
			} `json:"vulnerabilities"`
		} `json:"packages"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got.Route != "organization" || len(got.Packages) != 1 || got.Packages[0].Level != "vulnerable" ||
		got.Packages[0].PURL != "pkg:pypi/django@3.2.0" || len(got.Packages[0].Vulnerabilities) != 1 || got.Packages[0].Vulnerabilities[0].CVE != "CVE-2021-35042" {
		t.Errorf("json = %+v", got)
	}
}

func TestPackagesCheckNothingToCheckSendsNothing(t *testing.T) {
	f := startFakeSocketOrg(t)
	out, err := runPackages(t, "check", "--", "npm", "ci")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "nothing to check") || len(f.requests()) != 0 {
		t.Errorf("output %q, requests %d", out, len(f.requests()))
	}
}

func TestPackagesCheckSendsOnlyPublicPackageURLs(t *testing.T) {
	f := startFakeSocketOrg(t, pkgCleanLine)
	out, err := runPackages(t, "check", "--command",
		"NPM_TOKEN=hunter2 npm i left-pad@1.3.0 && npm i --registry https://npm.corp.example/ @corp/secret-thing ./vendor/pkg")
	if err != nil {
		t.Fatal(err)
	}
	bodies := strings.Join(f.requests(), "\n")
	for _, leak := range []string{"hunter2", "corp", "secret-thing", "vendor", "NPM_TOKEN"} {
		if strings.Contains(bodies, leak) {
			t.Errorf("request carried %q: %s", leak, bodies)
		}
	}
	if !strings.Contains(out, "not sent: from https://npm.corp.example/") {
		t.Errorf("output should say the private package was not sent:\n%s", out)
	}
}

func TestPackagesCheckOutputIsTerminalSafe(t *testing.T) {
	startFakeSocketOrg(t, pkgHostileLine)
	out, err := runPackages(t, "check", "--fail-on", "none", "--", "npm", "i", "hostile@6.6.6")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Errorf("output carries control characters: %q", out)
	}
}

func TestPackagesCheckCommandLine(t *testing.T) {
	cases := []struct {
		command string
		args    []string
		want    string
		err     bool
	}{
		{args: []string{"npm", "i", "a b"}, want: "npm i 'a b'"},
		{args: []string{"npm i left-pad"}, want: "npm i left-pad"},
		{command: "pip install x", want: "pip install x"},
		{command: "pip install x", args: []string{"npm"}, err: true},
		{err: true},
	}
	for _, c := range cases {
		packagesOpts.command = c.command
		got, err := packagesCommandLine(c.args)
		if (err != nil) != c.err || got != c.want {
			t.Errorf("%q %v: got %q, %v", c.command, c.args, got, err)
		}
	}
	packagesOpts.command = ""
}

func TestPackagesCheckStrictFailsOnALineNotReadToItsEnd(t *testing.T) {
	startFakeSocketOrg(t, `{"type":"npm","name":"left-pad","version":"1.3.0","alerts":[],"score":{}}`)
	for _, line := range []string{"echo 'unterminated", "npm i left-pad@1.3.0 && echo 'unterminated"} {
		if _, err := runPackages(t, "check", "--command", line); err != nil {
			t.Errorf("%q without --strict: %v", line, err)
		}
		_, err := runPackages(t, "check", "--strict", "--command", line)
		if !errors.Is(err, errPackagesCheckFailed) || !strings.Contains(err.Error(), "not read to its end") {
			t.Errorf("%q with --strict: err = %v, want a failure naming the unread line", line, err)
		}
		_, err = runPackages(t, "check", "--strict", "--json", "--command", line)
		if !errors.Is(err, errPackagesCheckFailed) {
			t.Errorf("%q with --strict --json: err = %v, want a failure", line, err)
		}
	}
}

func TestPackagesCheckRefusesGatesTheAnonymousRouteCannotAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request to %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Setenv(socketapi.EnvURL, srv.URL)
	t.Setenv(socketapi.EnvOrg, "")
	t.Setenv(socketapi.EnvToken, "")
	t.Setenv(socketapi.EnvDisable, "")
	for _, args := range [][]string{{"--fail-on-vuln", "high"}, {"--fail-on", "warn"}, {"--fail-on", "error"}} {
		_, err := runPackages(t, append(append([]string{"check"}, args...), "--", "npm", "i", "left-pad@1.3.0")...)
		if err == nil || !strings.Contains(err.Error(), socketapi.EnvToken) || !strings.Contains(err.Error(), args[0]) {
			t.Errorf("%v: err = %v, want a refusal naming the flag and %s", args, err, socketapi.EnvToken)
		}
	}
}
