package netd

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata/commands.golden from what the commands now run")

// recorder logs, in order, every command Enable, Disable, Reconcile and ReadStatus run (with what
// each is given on its standard input) and every call they make of the launchd job.
type recorder struct {
	root  string
	lines []string
}

var (
	trustExport = regexp.MustCompile(`\S*beacon-trust-[0-9]+\.plist`)
	rootPath    = regexp.MustCompile(`\$ROOT[^\s}]*`)
)

func (r *recorder) add(line string) {
	line = strings.ReplaceAll(line, r.root, "$ROOT")
	// Paths under the root are written with forward slashes, so the golden holds on Windows too.
	line = rootPath.ReplaceAllStringFunc(line, filepath.ToSlash)
	line = trustExport.ReplaceAllString(line, "$$TMP/beacon-trust.plist")
	r.lines = append(r.lines, line)
}

func (r *recorder) step(name string) { r.lines = append(r.lines, "", "== "+name) }

func (r *recorder) result(v any, err error) {
	if err != nil {
		r.add(fmt.Sprintf("-> error: %v", err))
		return
	}
	r.add(fmt.Sprintf("-> %+v", v))
}

// loggedService logs each call of the job before passing it on.
type loggedService struct {
	daemonService
	r *recorder
}

func (s loggedService) WriteUnit(bin, config string) (string, error) {
	s.r.add("service write-unit " + bin + " " + config)
	return s.daemonService.WriteUnit(bin, config)
}
func (s loggedService) UnitCurrent(bin, config string) (bool, error) {
	s.r.add("service unit-current")
	return s.daemonService.UnitCurrent(bin, config)
}
func (s loggedService) Load() error    { s.r.add("service load"); return s.daemonService.Load() }
func (s loggedService) Restart() error { s.r.add("service restart"); return s.daemonService.Restart() }
func (s loggedService) Stop() error    { s.r.add("service stop"); return s.daemonService.Stop() }
func (s loggedService) Unload() error  { s.r.add("service unload"); return s.daemonService.Unload() }
func (s loggedService) RemoveUnits()   { s.r.add("service remove-units"); s.daemonService.RemoveUnits() }
func (s loggedService) Status() service.Status {
	s.r.add("service status")
	return s.daemonService.Status()
}

// record routes the fixture's commands and launchd job through a recorder.
func record(t *testing.T, f *fixture) *recorder {
	t.Helper()
	r := &recorder{root: filepath.Dir(f.dir)}
	macRun, macRunInput := run, runInput
	run = func(name string, args ...string) (string, error) {
		r.add("run " + strings.Join(append([]string{name}, args...), " "))
		return macRun(name, args...)
	}
	runInput = func(input, name string, args ...string) (string, error) {
		r.add("run " + strings.Join(append([]string{name}, args...), " ") + " <<< " + fmt.Sprintf("%q", input))
		return macRunInput(input, name, args...)
	}
	newService = func() daemonService { return loggedService{f.svc, r} }
	return r
}

// TestCommandsRun pins the exact commands each operation runs on macOS, and that FreeBSD runs none
// (Windows runs no commands: winproxy_test.go holds its registry and certificate store changes).
// It was recorded before the macOS operations went behind the platform interface, so the refactor
// is held to running byte for byte what it ran before.
func TestCommandsRun(t *testing.T) {
	var out []string

	// A first enable, enabling again, reconciling, status, a disable that cannot remove the CA's
	// trust, and the disable that finishes.
	f := newFixture(t)
	r := record(t, f)
	r.step("enable (fresh)")
	r.result(Enable(EnableOptions{LogPath: f.log}))
	r.step("enable again")
	r.result(Enable(EnableOptions{LogPath: f.log}))
	r.step("reconcile (restart)")
	r.result(Reconcile(ReconcileOptions{LogPath: f.log, Restart: true}))
	r.step("reconcile (nothing changed)")
	r.result(Reconcile(ReconcileOptions{LogPath: f.log}))
	r.step("reconcile (job rewritten, not started)")
	f.svc.unit = "stale"
	r.result(Reconcile(ReconcileOptions{LogPath: f.log, NoStart: true}))
	r.step("reconcile (after one that did not start)")
	r.result(Reconcile(ReconcileOptions{LogPath: f.log}))
	r.step("reconcile (a service lost the PAC file)")
	f.mac.proxies["Thunderbolt Bridge"].autoEnabled = false
	r.result(Reconcile(ReconcileOptions{LogPath: f.log}))
	f.mac.proxies["Thunderbolt Bridge"].autoEnabled = true
	r.step("status")
	st := ReadStatus()
	r.add(fmt.Sprintf("-> enabled=%v trusted=%v answering=%v services=%+v", st.Enabled, st.CATrusted, st.Answering, st.Services))
	r.step("disable (trust cannot be removed)")
	f.mac.failUntrust = true
	r.add(fmt.Sprintf("-> %v", Disable()))
	r.step("reconcile (after a half-done disable)")
	r.result(Reconcile(ReconcileOptions{LogPath: f.log, Restart: true}))
	r.step("disable (again, finishing)")
	f.mac.failUntrust = false
	r.add(fmt.Sprintf("-> %v", Disable()))
	r.step("disable (not enabled)")
	r.add(fmt.Sprintf("-> %v", Disable()))
	out = append(out, r.lines...)

	// A clean disable, with one service refusing the configuration and an address left behind.
	f = newFixture(t)
	f.mac.services = append(f.mac.services, "VPN")
	f.mac.proxies["VPN"] = &proxySettings{}
	f.mac.refuse["VPN"] = true
	r = record(t, f)
	r.step("enable (a service refuses)")
	r.result(Enable(EnableOptions{LogPath: f.log}))
	r.step("enable again (other apps, new CA)")
	f.mac.sha = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"
	r.result(Enable(EnableOptions{LogPath: f.log, Apps: []string{"claude", "granola"}}))
	r.step("disable")
	r.add(fmt.Sprintf("-> %v", Disable()))
	out = append(out, r.lines...)

	// FreeBSD runs nothing, even with a state on disk.
	for _, other := range []string{"freebsd"} {
		f = newFixture(t)
		f.enable(t)
		r = record(t, f)
		goos = other
		r.step("enable on " + other)
		r.result(Enable(EnableOptions{LogPath: f.log}))
		r.step("disable on " + other)
		r.add(fmt.Sprintf("-> %v", Disable()))
		r.step("reconcile on " + other)
		r.result(Reconcile(ReconcileOptions{LogPath: f.log}))
		out = append(out, r.lines...)
	}

	got := strings.Join(out, "\n") + "\n"
	path := filepath.Join("testdata", "commands.golden")
	if *updateGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("commands differ from %s (rerun with -update only for an intended change):\n%s", path, lineDiff(string(want), got))
	}
}

// lineDiff shows the first lines where want and got part.
func lineDiff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var wl, gl string
		if i < len(w) {
			wl = w[i]
		}
		if i < len(g) {
			gl = g[i]
		}
		if wl != gl {
			return fmt.Sprintf("line %d:\nwant %s\ngot  %s", i+1, wl, gl)
		}
	}
	return ""
}
