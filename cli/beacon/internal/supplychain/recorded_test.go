package supplychain

import (
	"strings"
	"testing"
	"time"
)

func TestRecorderDedupesAndKeepsFirstAndLast(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	r := NewRecorder(cleanEnvironment(t))
	r.Add("npm i left-pad@1.3.0", "", Sighting{Time: t0, Harness: "claude_code", Session: "s1"}, "s1\x00call-1")
	// The same call's result event: counted once.
	r.Add("npm i left-pad@1.3.0", "", Sighting{Time: t0.Add(time.Second), Harness: "claude_code", Session: "s1"}, "s1\x00call-1")
	r.Add("npm install left-pad@1.3.0 express", "", Sighting{Time: t0.Add(time.Hour), Harness: "cursor", Session: "s2"}, "")
	r.Add("pip install --index-url https://pypi.corp.example/simple tool && pip install tool", "", Sighting{Time: t0.Add(2 * time.Hour)}, "")
	r.Add("ls", "", Sighting{Time: t0}, "")

	if r.Commands != 4 {
		t.Errorf("commands = %d, want 4 (a repeated call is not read again)", r.Commands)
	}
	got := map[string]Recorded{}
	for _, rec := range r.Recorded() {
		got[rec.Package.Spec+"|"+rec.Package.Registry] = rec
	}
	if len(got) != 4 {
		t.Fatalf("recorded = %+v, want left-pad, express and tool from two registries", got)
	}
	lp := got["left-pad@1.3.0|"]
	if lp.Installs != 2 || lp.First.Session != "s1" || lp.Last.Harness != "cursor" || !lp.Last.Time.Equal(t0.Add(time.Hour)) {
		t.Errorf("left-pad = %+v", lp)
	}
	if got["tool|https://pypi.corp.example/simple"].Package.Skipped != SkipPrivateRegistry || got["tool|"].Package.PURL != "pkg:pypi/tool" {
		t.Errorf("a private and a public package of one name should stay apart: %+v", got)
	}
	if first := r.Recorded()[0]; first.Package.Ecosystem != "pypi" {
		t.Errorf("most recently installed should come first, got %+v", first)
	}
}

func TestCheckLeavesSkippedPackageURLsUnsent(t *testing.T) {
	f, base := startFakeSocket(t)
	f.org = func([]string) string { return cleanLine + "\n" }
	pkgs := FromLine("npm i left-pad@1.3.0 express@4.18.2", cleanEnvironment(t)).Packages
	pkgs[1].Skipped = SkipLimit
	report, err := Check(t.Context(), newClient(t, base, true), pkgs)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.bodies) != 1 || strings.Contains(f.bodies[0], "express") {
		t.Errorf("a skipped package was sent: %v", f.bodies)
	}
	if report.Results[1].Level != LevelUnchecked || report.Results[1].Status != StatusSkipped {
		t.Errorf("skipped result = %+v", report.Results[1])
	}
}

func TestRecorderMergesSpellingsOfThePublicRegistry(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	r := NewRecorder(cleanEnvironment(t))
	r.Add("npm i left-pad@1.3.0", "", Sighting{Time: t0}, "")
	r.Add("npm i --registry https://registry.npmjs.org/ left-pad@1.3.0", "", Sighting{Time: t0.Add(time.Hour)}, "")
	got := r.Recorded()
	if len(got) != 1 || got[0].Installs != 2 || !got[0].Last.Time.Equal(t0.Add(time.Hour)) {
		t.Errorf("recorded = %+v, want one left-pad entry with two installs", got)
	}
}
