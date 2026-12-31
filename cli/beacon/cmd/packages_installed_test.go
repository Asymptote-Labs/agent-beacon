package cmd

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/launchpkg"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/socketapi"
)

const installedSecret = "ghp_supersecrettoken123"

// installedHome writes MCP servers and skills into a temporary home and points the inventory seam
// at a scan of it, with no launcher config of the machine's own.
func installedHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	testenv.SetHome(t, home)
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".claude.json"), `{"mcpServers": {
		"pinned": {"command": "npx", "args": ["-y", "evil-pkg@1.0.0", "--token", "`+installedSecret+`"], "env": {"TOKEN": "`+installedSecret+`"}},
		"latest": {"command": "npx", "args": ["-y", "left-pad@latest"]},
		"fetch": {"command": "uvx", "args": ["django==3.2.0"]},
		"billing": {"command": "npx", "args": ["--registry=https://npm.acme.internal", "-y", "@acme/billing-mcp@2.0.0"]},
		"internal-db": {"command": "node", "args": ["/home/me/company/secret-server.js"]},
		"remote": {"url": "https://mcp.internal.example/`+installedSecret+`"}
	}}`)
	agents := filepath.Join(home, ".agents", "skills")
	write(filepath.Join(agents, "frontend-design", "SKILL.md"), "# frontend-design")
	write(filepath.Join(agents, "my-private-skill", "SKILL.md"), "# mine")
	write(filepath.Join(home, ".agents", ".skill-lock.json"), `{"version": 3, "skills": {
		"frontend-design": {"source": "anthropics/skills", "sourceType": "github"}
	}}`)
	old := packagesInventory
	packagesInventory = func(bool) inventory.Result {
		return inventory.Scan(inventory.Options{HomeDir: home, SkipProjectScope: true, Runtimes: []string{"claude_code", "agent_skills"}, LauncherEnv: &launchpkg.RegistryEnv{}})
	}
	t.Cleanup(func() { packagesInventory = old })
	packagesInstalledOpts.includePrivateNames, packagesInstalledOpts.noProject, packagesInstalledOpts.dryRun = false, false, false
}

const installedIntelJSON = `{"api":"intel.v1","results":[
{"q":"skill:anthropics/skills#frontend-design","matched_by":"key","status":"matched","risk":"medium","coverage":"complete","guidance":"Show the findings.","matches":[{"entity_key":"skill:anthropics/skills#frontend-design","risk":"medium"}]}],
"counts":{"medium":1},"note":"n"}`

func TestPackagesInstalledSplitsServersAndSkills(t *testing.T) {
	installedHome(t)
	socket := startFakeSocketOrg(t, pkgMalwareLine, pkgCVELine,
		`{"type":"npm","name":"left-pad","inputPurl":"pkg:npm/left-pad","alerts":[]}`)
	intelAPI := startFakeIntel(t)
	intelAPI.answer("/api/v1/check", 200, installedIntelJSON)

	out, err := runPackages(t, "installed")
	if !errors.Is(err, errPackagesCheckFailed) || !strings.Contains(err.Error(), "evil-pkg") {
		t.Fatalf("err = %v, want the malware server to fail the default gate", err)
	}
	for _, want := range []string{"socket", "intel", "evil-pkg", "malware", "claude_code:pinned", "django", "vulnerable",
		"left-pad", "latest (not exact)", "skill:anthropics/skills#frontend-design", "medium", "Not checked:", "--include-private-names"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	sent := strings.Join(socket.requests(), "\n")
	for _, want := range []string{"pkg:npm/evil-pkg@1.0.0", "pkg:pypi/django@3.2.0", `"pkg:npm/left-pad"`} {
		if !strings.Contains(sent, want) {
			t.Errorf("Socket was not asked about %s: %s", want, sent)
		}
	}
	intelAPI.mu.Lock()
	intelSent := strings.Join(intelAPI.bodies, "\n")
	intelAPI.mu.Unlock()
	if !strings.Contains(intelSent, "skill:anthropics/skills#frontend-design") {
		t.Errorf("Beacon Intel was not asked about the skill: %s", intelSent)
	}
	for _, body := range []string{sent, intelSent} {
		for _, leak := range []string{installedSecret, "acme", "billing", "secret-server", "internal-db", "my-private-skill", "pinned", "mcp.internal"} {
			if strings.Contains(body, leak) {
				t.Errorf("a request carried %q: %s", leak, body)
			}
		}
	}
	if strings.Contains(intelSent, "evil-pkg") || strings.Contains(intelSent, "django") {
		t.Errorf("a server's public package went to Beacon Intel instead of Socket: %s", intelSent)
	}
}

func TestPackagesInstalledIntelGate(t *testing.T) {
	installedHome(t)
	startFakeSocketOrg(t, pkgCleanLine)
	intelAPI := startFakeIntel(t)
	intelAPI.answer("/api/v1/check", 200, installedIntelJSON)
	// Only the skill matters here: every server package comes back not_found, which is unchecked
	// and fails only --strict.
	if _, err := runPackages(t, "installed", "--fail-on", "error"); err != nil {
		t.Fatalf("an Intel medium should not fail --fail-on error: %v", err)
	}
	_, err := runPackages(t, "installed", "--fail-on", "warn")
	if !errors.Is(err, errPackagesCheckFailed) || !strings.Contains(err.Error(), "intel risk medium") {
		t.Fatalf("--fail-on warn on an Intel medium: err = %v", err)
	}
	if _, err := runPackages(t, "installed", "--fail-on", "none", "--strict"); !errors.Is(err, errPackagesCheckFailed) {
		t.Fatalf("--strict with server packages Socket has no record of: err = %v", err)
	}
}

func TestPackagesInstalledIncludePrivateNamesReachesOnlyIntel(t *testing.T) {
	installedHome(t)
	socket := startFakeSocketOrg(t)
	intelAPI := startFakeIntel(t)
	intelAPI.handlers["/api/v1/check"] = func(w http.ResponseWriter, r *http.Request, body string) {
		var req struct {
			Artifacts []struct{ Q string } `json:"artifacts"`
		}
		_ = json.Unmarshal([]byte(body), &req)
		var results []string
		for _, item := range req.Artifacts {
			q, _ := json.Marshal(item.Q)
			results = append(results, `{"q":`+string(q)+`,"matched_by":"text","status":"not_found","risk":null,"matches":[]}`)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"api":"intel.v1","results":[` + strings.Join(results, ",") + `],"counts":{},"note":"n"}`))
	}
	if _, err := runPackages(t, "installed", "--include-private-names", "--fail-on", "none"); err != nil {
		t.Fatal(err)
	}
	intelAPI.mu.Lock()
	intelSent := strings.Join(intelAPI.bodies, "\n")
	intelAPI.mu.Unlock()
	for _, want := range []string{"npm:@acme/billing-mcp", "internal-db", "my-private-skill"} {
		if !strings.Contains(intelSent, want) {
			t.Errorf("--include-private-names did not send %q to Beacon Intel: %s", want, intelSent)
		}
	}
	if sent := strings.Join(socket.requests(), "\n"); strings.Contains(sent, "acme") || strings.Contains(sent, "billing") {
		t.Errorf("a private package reached Socket: %s", sent)
	}
	if strings.Contains(intelSent, installedSecret) || strings.Contains(intelSent, "secret-server.js") {
		t.Errorf("a secret or path reached Beacon Intel: %s", intelSent)
	}
}

func TestPackagesInstalledDryRunSendsNothing(t *testing.T) {
	installedHome(t)
	socket := startFakeSocketOrg(t)
	intelAPI := startFakeIntel(t)
	out, err := runPackages(t, "installed", "--dry-run", "--json")
	if err != nil {
		t.Fatal(err)
	}
	if len(socket.requests()) != 0 || intelAPI.requests() != 0 {
		t.Fatalf("a dry run sent requests: socket %d, intel %d", len(socket.requests()), intelAPI.requests())
	}
	var got installedReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := []string{"pkg:npm/evil-pkg@1.0.0", "pkg:npm/left-pad", "pkg:pypi/django@3.2.0"}
	if strings.Join(got.SentSocket, " ") != strings.Join(want, " ") || len(got.SentIntel) != 1 || got.SentIntel[0].Q != "skill:anthropics/skills#frontend-design" {
		t.Errorf("dry run = socket %v, intel %+v", got.SentSocket, got.SentIntel)
	}
}

func TestPackagesInstalledKeepsIntelWhenSocketFails(t *testing.T) {
	installedHome(t)
	t.Setenv(socketapi.EnvDisable, "0")
	intelAPI := startFakeIntel(t)
	intelAPI.answer("/api/v1/check", 200, installedIntelJSON)
	out, err := runPackages(t, "installed", "--fail-on", "none")
	if !errors.Is(err, socketapi.ErrDisabled) {
		t.Fatalf("err = %v, want Socket's error returned", err)
	}
	if !strings.Contains(out, "skill:anthropics/skills#frontend-design") || !strings.Contains(out, "unchecked") {
		t.Errorf("Beacon Intel's rows and the unchecked servers should still print:\n%s", out)
	}
}

func TestPackagesInstalledDryRunListsOnlyWhatTheRouteSends(t *testing.T) {
	installedHome(t)
	startFakeSocketOrg(t)
	t.Setenv(socketapi.EnvToken, "")
	t.Setenv(socketapi.EnvOrg, "")
	startFakeIntel(t)
	out, err := runPackages(t, "installed", "--dry-run", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got installedReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// The anonymous route sends exact npm releases only: not PyPI, not an unpinned npm package.
	if strings.Join(got.SentSocket, " ") != "pkg:npm/evil-pkg@1.0.0" {
		t.Errorf("sent_socket = %v, want only the exact npm release", got.SentSocket)
	}

	t.Setenv(socketapi.EnvDisable, "0")
	out, err = runPackages(t, "installed", "--dry-run", "--json")
	if err != nil {
		t.Fatal(err)
	}
	got = installedReport{}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(got.SentSocket) != 0 {
		t.Errorf("with Socket off, sent_socket = %v, want none", got.SentSocket)
	}
}

func TestPackagesInstalledStrictFailsOnWhatWasNotChecked(t *testing.T) {
	installedHome(t)
	startFakeSocketOrg(t, pkgCleanLine)
	intelAPI := startFakeIntel(t)
	intelAPI.answer("/api/v1/check", 200, installedIntelJSON)
	if _, err := runPackages(t, "installed", "--fail-on", "none"); err != nil {
		t.Fatalf("without --strict: %v", err)
	}
	_, err := runPackages(t, "installed", "--fail-on", "none", "--strict")
	if !errors.Is(err, errPackagesCheckFailed) {
		t.Fatalf("err = %v, want --strict to fail on servers and skills never checked", err)
	}
	for _, name := range []string{"internal-db", "remote", "billing", "my-private-skill"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("the failure does not name %s: %v", name, err)
		}
	}
}

func TestPackagesInstalledRefusesAGateTheAnonymousRouteCannotAnswer(t *testing.T) {
	installedHome(t)
	socket := startFakeSocketOrg(t)
	t.Setenv(socketapi.EnvToken, "")
	t.Setenv(socketapi.EnvOrg, "")
	intelAPI := startFakeIntel(t)
	for _, args := range [][]string{{"--fail-on-vuln", "high"}, {"--fail-on", "error"}, {"--fail-on", "warn"}} {
		_, err := runPackages(t, append([]string{"installed"}, args...)...)
		if err == nil || errors.Is(err, errPackagesCheckFailed) || !strings.Contains(err.Error(), socketapi.EnvToken) {
			t.Errorf("%v without a token: err = %v, want a refusal naming %s", args, err, socketapi.EnvToken)
		}
	}
	if len(socket.requests()) != 0 || intelAPI.requests() != 0 {
		t.Errorf("a refused gate sent requests: socket %d, intel %d", len(socket.requests()), intelAPI.requests())
	}
}

func TestPackagesInstalledGateErrorCarriesNoEscapes(t *testing.T) {
	installedHome(t)
	startFakeSocketOrg(t, pkgCleanLine)
	intelAPI := startFakeIntel(t)
	intelAPI.answer("/api/v1/check", 200, `{"api":"intel.v1","results":[
{"q":"skill:anthropics/skills#frontend-design","matched_by":"key","status":"matched","risk":"\u001b]8;;x\u0007bad","coverage":"complete"}],"counts":{},"note":"n"}`)
	_, err := runPackages(t, "installed", "--fail-on", "malware")
	if !errors.Is(err, errPackagesCheckFailed) || !strings.Contains(err.Error(), "not recognized") {
		t.Fatalf("an unrecognized risk should fail closed: err = %v", err)
	}
	if strings.ContainsAny(err.Error(), "\x1b\x07") {
		t.Errorf("the gate error carries control characters: %q", err.Error())
	}
}
