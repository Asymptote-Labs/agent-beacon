package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/supplychain"
)

// writePackagesScanLog writes a runtime log of command events and returns its path.
func writePackagesScanLog(t *testing.T, lines ...map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	var b strings.Builder
	for _, l := range lines {
		raw, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func commandEvent(ts, harness, session, call, command string) map[string]any {
	e := map[string]any{
		"timestamp":      ts,
		"vendor":         "asymptote",
		"product":        "beacon",
		"schema_version": "1",
		"event":          map[string]any{"action": "command.executed", "category": "process"},
		"harness":        map[string]any{"name": harness},
		"session":        map[string]any{"id": session, "working_directory": os.TempDir()},
		"command":        map[string]any{"command": command},
	}
	if call != "" {
		e["gen_ai"] = map[string]any{"tool": map[string]any{"call": map[string]any{"id": call}}}
	}
	return e
}

func runPackagesScanCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	packagesScanOpts.logPath, packagesScanOpts.since, packagesScanOpts.until, packagesScanOpts.harness, packagesScanOpts.session = "", "", "", "", ""
	packagesScanOpts.userMode, packagesScanOpts.systemMode = true, false
	packagesScanNow = func() time.Time { return time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { packagesScanNow = time.Now })
	return runPackages(t, append([]string{"scan"}, args...)...)
}

func scanTestLog(t *testing.T) string {
	return writePackagesScanLog(t,
		commandEvent("2026-11-01T10:00:00Z", "codex", "old", "", "npm i evil-pkg@1.0.0"),
		commandEvent("2026-12-07T10:00:00Z", "claude_code", "s1", "call-1", "npm install left-pad@1.3.0"),
		// The same tool call's second record: counted once.
		commandEvent("2026-12-07T10:00:01Z", "claude_code", "s1", "call-1", "npm install left-pad@1.3.0"),
		// A shell line reads a backslash as an escape, so the directory is written with slashes (Windows takes either).
		commandEvent("2026-12-07T11:00:00Z", "cursor", "s2", "", "cd "+filepath.ToSlash(os.TempDir())+" && npm i left-pad@1.3.0 && pip install django==3.2.0"),
		commandEvent("2026-12-07T12:00:00Z", "cursor", "s2", "", "pip install --index-url https://pypi.corp.example/simple secret-internal-tool"),
		commandEvent("2026-12-07T13:00:00Z", "cursor", "s2", "", "git status"),
	)
}

func TestPackagesScanChecksEachRecordedPackageOnce(t *testing.T) {
	f := startFakeSocketOrg(t, pkgMalwareLine, pkgCleanLine, pkgCVELine)
	out, err := runPackagesScanCmd(t, "--log-path", scanTestLog(t), "--json")
	if !errors.Is(err, errPackagesCheckFailed) {
		t.Fatalf("err = %v, want the malware install in the log to fail the scan", err)
	}
	var got struct {
		Route    string `json:"route"`
		Commands int    `json:"commands"`
		Packages []struct {
			Spec     string `json:"spec"`
			Level    string `json:"level"`
			Skipped  string `json:"skipped"`
			Installs int    `json:"installs"`
			LastSeen struct {
				Harness string `json:"harness"`
				Session string `json:"session"`
			} `json:"last_seen"`
			FirstSeen struct {
				Session string `json:"session"`
			} `json:"first_seen"`
		} `json:"packages"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got.Route != "organization" || got.Commands != 5 {
		t.Errorf("route %q, commands %d; want organization, 5", got.Route, got.Commands)
	}
	bySpec := map[string]int{}
	for i, p := range got.Packages {
		bySpec[p.Spec] = i
	}
	lp := got.Packages[bySpec["left-pad@1.3.0"]]
	if lp.Installs != 2 || lp.FirstSeen.Session != "s1" || lp.LastSeen.Harness != "cursor" || lp.Level != "ok" {
		t.Errorf("left-pad = %+v", lp)
	}
	if p := got.Packages[bySpec["evil-pkg@1.0.0"]]; p.Level != "malware" {
		t.Errorf("evil-pkg = %+v", p)
	}
	if p := got.Packages[bySpec["secret-internal-tool"]]; p.Skipped != "private_registry" {
		t.Errorf("private package = %+v", p)
	}
	reqs := f.requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want one", len(reqs))
	}
	if strings.Count(reqs[0], "left-pad") != 1 {
		t.Errorf("left-pad should be sent once: %s", reqs[0])
	}
	for _, leak := range []string{"secret-internal-tool", "corp.example", os.TempDir(), filepath.ToSlash(os.TempDir()), "s1", "cursor"} {
		if strings.Contains(reqs[0], leak) {
			t.Errorf("request carried %q: %s", leak, reqs[0])
		}
	}
}

func TestPackagesScanFilters(t *testing.T) {
	startFakeSocketOrg(t, pkgCleanLine, pkgCVELine)
	log := scanTestLog(t)
	out, err := runPackagesScanCmd(t, "--log-path", log, "--since", "7d")
	if err != nil {
		t.Fatalf("--since 7d leaves the malware install out, so the scan should pass: %v\n%s", err, out)
	}
	if strings.Contains(out, "evil-pkg") || !strings.Contains(out, "left-pad") || !strings.Contains(out, "LAST INSTALLED") {
		t.Errorf("--since output:\n%s", out)
	}
	out, err = runPackagesScanCmd(t, "--log-path", log, "--harness", "claude_code", "--json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "django") || !strings.Contains(out, "left-pad") {
		t.Errorf("--harness output:\n%s", out)
	}
	if _, err := runPackagesScanCmd(t, "--log-path", log, "--since", "7d", "--fail-on-vuln", "critical"); !errors.Is(err, errPackagesCheckFailed) {
		t.Errorf("--fail-on-vuln critical on django: err = %v", err)
	}
}

func TestPackagesScanWithoutInstallsSendsNothing(t *testing.T) {
	f := startFakeSocketOrg(t)
	log := writePackagesScanLog(t, commandEvent("2026-12-07T10:00:00Z", "codex", "s", "", "npm ci && go build ./..."))
	out, err := runPackagesScanCmd(t, "--log-path", log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "No recorded command installed a package") || len(f.requests()) != 0 {
		t.Errorf("output %q, requests %d", out, len(f.requests()))
	}
}

func TestPackagesScanLeavesOutDeniedCalls(t *testing.T) {
	f := startFakeSocketOrg(t, pkgMalwareLine, pkgCleanLine)
	denied := func(ts, session, call, command string) map[string]any {
		e := commandEvent(ts, "claude_code", session, call, command)
		e["event"] = map[string]any{"action": "approval.denied", "category": "approval"}
		e["approval"] = map[string]any{"required": true, "decision": "deny"}
		e["policy"] = map[string]any{"decision": "deny", "enforcement": "enforce"}
		return e
	}
	requested := commandEvent("2026-12-07T09:59:59Z", "claude_code", "s1", "", "npm i evil-pkg@1.0.0")
	requested["event"] = map[string]any{"action": "approval.requested", "category": "approval"}
	log := writePackagesScanLog(t,
		// A call the policy denied, named by the runtime: its pre-tool record and its denial.
		commandEvent("2026-12-07T10:00:00Z", "claude_code", "s1", "call-9", "npm i evil-pkg@1.0.0"),
		denied("2026-12-07T10:00:00Z", "s1", "call-9", "npm i evil-pkg@1.0.0"),
		// A call with no id the person denied a few seconds after its pre-tool record.
		requested,
		commandEvent("2026-12-07T11:00:00Z", "cursor", "s2", "", "npm i evil-pkg@1.0.0"),
		denied("2026-12-07T11:00:05Z", "s2", "", "npm i evil-pkg@1.0.0"),
		// An allowed call.
		commandEvent("2026-12-07T12:00:00Z", "claude_code", "s1", "call-10", "npm i left-pad@1.3.0"),
	)
	out, err := runPackagesScanCmd(t, "--log-path", log, "--json")
	if err != nil {
		t.Fatalf("a denied install must not fail the scan: %v\n%s", err, out)
	}
	if strings.Contains(out, "evil-pkg") {
		t.Errorf("a denied install was reported:\n%s", out)
	}
	for _, req := range f.requests() {
		if strings.Contains(req, "evil-pkg") {
			t.Errorf("a denied install was sent: %s", req)
		}
	}
	if !strings.Contains(out, "left-pad") {
		t.Errorf("the allowed install is missing:\n%s", out)
	}
}

func TestLimitScanPackagesCountsOnlyWhatTheRouteSends(t *testing.T) {
	var recorded []supplychain.Recorded
	for i := 0; i < maxScanPackages+10; i++ {
		recorded = append(recorded, supplychain.Recorded{Package: supplychain.Package{Ecosystem: "pypi", PURL: fmt.Sprintf("pkg:pypi/p%d@1.0", i), Exact: true}})
	}
	npm := supplychain.Package{Ecosystem: "npm", PURL: "pkg:npm/left-pad@1.3.0", Exact: true}
	recorded = append(recorded, supplychain.Recorded{Package: npm}, supplychain.Recorded{Package: npm})

	anonymous := limitScanPackages(recorded, false)
	for i, p := range anonymous {
		if p.Skipped == supplychain.SkipLimit {
			t.Fatalf("anonymous route: package %d (%s) hit the limit, but the route sends only exact npm releases", i, p.PURL)
		}
	}
	organization := limitScanPackages(recorded, true)
	limited := 0
	for _, p := range organization {
		if p.Skipped == supplychain.SkipLimit {
			limited++
		}
	}
	if limited != 12 {
		t.Errorf("organization route: %d packages limited, want 12", limited)
	}
	// One package URL recorded twice counts once.
	twice := limitScanPackages(recorded[maxScanPackages-1:], true)
	for _, p := range twice {
		if p.Skipped == supplychain.SkipLimit {
			t.Errorf("a repeated package URL was counted twice: %+v", p)
		}
	}
}
