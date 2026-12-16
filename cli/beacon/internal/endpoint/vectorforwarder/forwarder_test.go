package vectorforwarder

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sysacl"
)

type fakeService struct {
	supported         bool
	installed         bool
	startsWhenStopped bool
	unitCurrent       bool
	running           bool
	unitPath          string
	writtenBin        string
	writtenCfg        string
	writeCalls        int
	loadCalls         int
	restartCalls      int
	unloadCalls       int
	removeCalls       int
	loadErr           error
	restartErr        error
	failNextLoad      bool
}

func (f *fakeService) Supported() bool           { return f.supported }
func (f *fakeService) UnsupportedReason() string { return "no service manager" }
func (f *fakeService) Installed() bool           { return f.installed || f.writeCalls > 0 }
func (f *fakeService) StartsWhenStopped() bool   { return f.startsWhenStopped }
func (f *fakeService) WriteUnit(bin, cfg string) (string, error) {
	f.writeCalls++
	f.installed = true
	f.writtenBin = bin
	f.writtenCfg = cfg
	if f.unitPath == "" {
		f.unitPath = "/etc/systemd/system/beacon-vector-forwarder.service"
	}
	return f.unitPath, nil
}
func (f *fakeService) UnitCurrent(bin, cfg string) (bool, error) {
	return f.unitCurrent && f.writtenBin == bin && f.writtenCfg == cfg, nil
}
func (f *fakeService) Load() error {
	f.loadCalls++
	if f.failNextLoad {
		f.failNextLoad = false
		return errors.New("service failed to start")
	}
	if f.loadErr != nil {
		return f.loadErr
	}
	f.running = true
	return nil
}
func (f *fakeService) Restart() error {
	f.restartCalls++
	if f.restartErr != nil {
		return f.restartErr
	}
	f.running = true
	return nil
}
func (f *fakeService) Unload() error {
	f.unloadCalls++
	f.running = false
	return nil
}
func (f *fakeService) RemoveUnits() {
	f.removeCalls++
	f.installed = false
	f.writeCalls = 0
}
func (f *fakeService) Status() service.Status {
	return service.Status{
		Label:   ForwarderSpec().SystemdUnit,
		Loaded:  f.Installed(),
		Running: f.running,
	}
}

func stubSeams(t *testing.T, svc *fakeService, validateFn func(bin, cfg string) error) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "custom")
	oldSvc := newForwarderService
	oldFind := findVector
	oldVal := validateVector
	oldCheck := checkSystemProgram
	oldDir := ForwarderDir
	oldNow := now
	newForwarderService = func(bool) forwarderService { return svc }
	findVector = func(explicit string) (asymptote.VectorInfo, error) {
		if explicit != "" {
			return asymptote.VectorInfo{Path: explicit, Version: "0.56.0"}, nil
		}
		return asymptote.VectorInfo{Path: "/opt/beacon/bin/vector", Version: "0.56.0"}, nil
	}
	if validateFn == nil {
		validateFn = func(string, string) error { return nil }
	}
	validateVector = validateFn
	checkSystemProgram = func(bool, string) error { return nil }
	ForwarderDir = func(bool) string { return dir }
	now = func() time.Time { return time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC) }
	t.Cleanup(func() {
		newForwarderService = oldSvc
		findVector = oldFind
		validateVector = oldVal
		checkSystemProgram = oldCheck
		ForwarderDir = oldDir
		now = oldNow
	})
	return dir
}

func writeSampleConfig(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := sysacl.WriteUserSecretFile(path, []byte(body)); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInstallWritesConfigValidatesAndStartsService(t *testing.T) {
	svc := &fakeService{supported: true}
	var validatedPath string
	dir := stubSeams(t, svc, func(_ string, cfg string) error {
		validatedPath = cfg
		return nil
	})
	body := "data_dir = \"/var/lib/vector\"\n[sources.in]\ntype = \"demo_logs\"\n"
	src := writeSampleConfig(t, t.TempDir(), "my-vector.toml", body)

	res, err := Install(InstallOptions{UserMode: false, ConfigPath: src})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !strings.HasSuffix(validatedPath, ".toml") {
		t.Fatalf("preflight validated %q, want .toml extension", validatedPath)
	}
	wantCfg := filepath.Join(dir, "vector.toml")
	if res.Config != wantCfg {
		t.Fatalf("Config = %q, want %q", res.Config, wantCfg)
	}
	gotBytes, err := os.ReadFile(wantCfg)
	if err != nil || string(gotBytes) != body {
		t.Fatalf("stored config = %q, err=%v; want exact copy", string(gotBytes), err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(wantCfg)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("stored config mode = %v, err=%v; want 0600", info.Mode().Perm(), err)
		}
	}
	if svc.writeCalls != 1 || svc.loadCalls != 1 || !res.Service.Running {
		t.Fatalf("service state = %+v, calls write=%d load=%d", res.Service, svc.writeCalls, svc.loadCalls)
	}
	settings, err := ReadSettings(false)
	if err != nil {
		t.Fatalf("ReadSettings: %v", err)
	}
	if settings.ConfigFile != "vector.toml" || settings.SourcePath != src {
		t.Fatalf("settings = %+v", settings)
	}
}

func TestInstallNoStartRegistersWithoutLoading(t *testing.T) {
	svc := &fakeService{supported: true}
	stubSeams(t, svc, nil)
	src := writeSampleConfig(t, t.TempDir(), "custom.toml", "[sources.in]\ntype = \"demo_logs\"\n")

	res, err := Install(InstallOptions{UserMode: false, ConfigPath: src, NoStart: true})
	if err != nil {
		t.Fatalf("Install(--no-start): %v", err)
	}
	if !res.NotStarted || svc.writeCalls != 1 || svc.loadCalls != 0 {
		t.Fatalf("res=%+v write=%d load=%d", res, svc.writeCalls, svc.loadCalls)
	}
}

func TestInstallRejectedConfigLeavesExistingForwarderUntouched(t *testing.T) {
	svc := &fakeService{supported: true}
	reject := false
	dir := stubSeams(t, svc, func(string, string) error {
		if reject {
			return errors.New("syntax error in custom config")
		}
		return nil
	})
	tmp := t.TempDir()
	goodBody := "# good v1\n[sources.in]\ntype = \"demo_logs\"\n"
	goodSrc := writeSampleConfig(t, tmp, "v1.toml", goodBody)
	if _, err := Install(InstallOptions{ConfigPath: goodSrc}); err != nil {
		t.Fatalf("initial install: %v", err)
	}

	reject = true
	badSrc := writeSampleConfig(t, tmp, "v2.toml", "not valid toml [[[")
	if _, err := Install(InstallOptions{ConfigPath: badSrc}); err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("bad install = %v, want syntax error", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "vector.toml"))
	if err != nil || string(got) != goodBody {
		t.Fatalf("live config was modified on rejected install: %q, %v", got, err)
	}
	if svc.loadCalls != 1 || svc.unloadCalls != 0 {
		t.Fatalf("running service was disturbed: load=%d unload=%d", svc.loadCalls, svc.unloadCalls)
	}
}

func TestInstallSupportsYAMLAndRemovesOldFormatOnSwitch(t *testing.T) {
	svc := &fakeService{supported: true}
	dir := stubSeams(t, svc, nil)
	tmp := t.TempDir()

	yamlSrc := writeSampleConfig(t, tmp, "custom.yaml", "sources:\n  in:\n    type: demo_logs\n")
	if _, err := Install(InstallOptions{ConfigPath: yamlSrc}); err != nil {
		t.Fatalf("yaml install: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "vector.yaml")); err != nil {
		t.Fatalf("vector.yaml missing: %v", err)
	}

	tomlSrc := writeSampleConfig(t, tmp, "custom.toml", "[sources.in]\ntype = \"demo_logs\"\n")
	if _, err := Install(InstallOptions{ConfigPath: tomlSrc}); err != nil {
		t.Fatalf("toml install: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "vector.toml")); err != nil {
		t.Fatalf("vector.toml missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "vector.yaml")); !os.IsNotExist(err) {
		t.Fatalf("old vector.yaml was left behind: %v", err)
	}
}

func TestInstallRefusesBadExtensionsEmptyAndWritableFiles(t *testing.T) {
	svc := &fakeService{supported: true}
	stubSeams(t, svc, nil)
	tmp := t.TempDir()

	txtSrc := writeSampleConfig(t, tmp, "config.txt", "hello")
	if _, err := Install(InstallOptions{ConfigPath: txtSrc}); err == nil || !strings.Contains(err.Error(), ".toml") {
		t.Fatalf("bad extension = %v", err)
	}
	emptySrc := writeSampleConfig(t, tmp, "empty.toml", "   \n")
	if _, err := Install(InstallOptions{ConfigPath: emptySrc}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty file = %v", err)
	}
	if runtime.GOOS != "windows" {
		openSrc := writeSampleConfig(t, tmp, "open.toml", "[sources.in]\n")
		if err := os.Chmod(openSrc, 0o666); err != nil {
			t.Fatal(err)
		}
		if _, err := Install(InstallOptions{ConfigPath: openSrc}); err == nil || !strings.Contains(err.Error(), "writable by other accounts") {
			t.Fatalf("world-writable file = %v", err)
		}
	}
}

func TestReconcilePreservesCustomConfigAndHandlesRejection(t *testing.T) {
	svc := &fakeService{supported: true}
	reject := false
	dir := stubSeams(t, svc, func(string, string) error {
		if reject {
			return errors.New("unknown sink option")
		}
		return nil
	})
	body := "# customer's custom VRL\n[sources.in]\ntype = \"demo_logs\"\n"
	src := writeSampleConfig(t, t.TempDir(), "custom.toml", body)
	if _, err := Install(InstallOptions{ConfigPath: src}); err != nil {
		t.Fatalf("Install: %v", err)
	}

	svc.unitCurrent = true
	res, err := Reconcile(ReconcileOptions{Restart: false})
	if err != nil || !res.Unchanged {
		t.Fatalf("unchanged reconcile = %+v, %v", res, err)
	}
	res, err = Reconcile(ReconcileOptions{Restart: true})
	if err != nil || !res.Restarted {
		t.Fatalf("restart reconcile = %+v, %v", res, err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "vector.toml"))
	if string(got) != body {
		t.Fatalf("reconcile modified custom config: %q", got)
	}

	// If a new Vector version rejects the stored config, reconcile warns and does not restart.
	reject = true
	prevLoads := svc.loadCalls
	res, err = Reconcile(ReconcileOptions{Restart: true})
	if err != nil || res.Warning == "" || svc.loadCalls != prevLoads {
		t.Fatalf("rejected reconcile = %+v, err=%v, loads=%d (prev %d)", res, err, svc.loadCalls, prevLoads)
	}
}

func TestRemoveWithAndWithoutKeepStateAndStatus(t *testing.T) {
	svc := &fakeService{supported: true}
	dir := stubSeams(t, svc, nil)

	// Not installed: Remove is a no-op, ReadStatus reports Installed=false.
	if err := Remove(false, false); err != nil {
		t.Fatalf("Remove when absent: %v", err)
	}
	if st := ReadStatus(false); st.Installed {
		t.Fatalf("ReadStatus when absent = %+v", st)
	}

	src := writeSampleConfig(t, t.TempDir(), "custom.toml", "[sources.in]\ntype = \"demo_logs\"\n")
	if _, err := Install(InstallOptions{ConfigPath: src}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if st := ReadStatus(false); !st.Installed || st.ConfigPath != filepath.Join(dir, "vector.toml") || !st.Service.Running {
		t.Fatalf("ReadStatus = %+v", st)
	}

	// KeepState keeps the stored config (for MSI upgrades) while removing the service.
	if err := Remove(false, true); err != nil {
		t.Fatalf("Remove(keepState=true): %v", err)
	}
	if svc.unloadCalls != 1 || svc.removeCalls != 1 {
		t.Fatalf("unload=%d remove=%d", svc.unloadCalls, svc.removeCalls)
	}
	if _, err := os.Stat(filepath.Join(dir, "vector.toml")); err != nil {
		t.Fatalf("config removed despite keepState=true: %v", err)
	}

	// Full removal deletes the directory too.
	if err := Remove(false, false); err != nil {
		t.Fatalf("Remove(keepState=false): %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("forwarder dir survived full Remove: %v", err)
	}
}

func TestInstallRestoresPreviousConfigAndServiceOnLoadFailure(t *testing.T) {
	svc := &fakeService{supported: true}
	dir := stubSeams(t, svc, nil)
	tmp := t.TempDir()

	bodyA := "sources:\n  in:\n    type: demo_logs\n"
	srcA := writeSampleConfig(t, tmp, "config-a.yaml", bodyA)
	if _, err := Install(InstallOptions{ConfigPath: srcA}); err != nil {
		t.Fatalf("install A: %v", err)
	}

	// Config B has a different extension and passes validation, but Load fails.
	// Config A, forwarder.json, unit, and running state must all be restored.
	bodyB := "[sources.in]\ntype = \"demo_logs\"\n"
	srcB := writeSampleConfig(t, tmp, "config-b.toml", bodyB)
	svc.failNextLoad = true
	_, err := Install(InstallOptions{ConfigPath: srcB})
	if err == nil || !strings.Contains(err.Error(), "restored the previous") {
		t.Fatalf("install B = %v, want rollback error", err)
	}
	gotA, err := os.ReadFile(filepath.Join(dir, "vector.yaml"))
	if err != nil || string(gotA) != bodyA {
		t.Fatalf("previous vector.yaml not restored: %q, err=%v", gotA, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "vector.toml")); !os.IsNotExist(err) {
		t.Fatalf("failed vector.toml was left behind: %v", err)
	}
	settings, err := ReadSettings(false)
	if err != nil || settings.ConfigFile != "vector.yaml" || settings.SourcePath != srcA {
		t.Fatalf("previous settings not restored: %+v, err=%v", settings, err)
	}
	if svc.writtenCfg != filepath.Join(dir, "vector.yaml") || !svc.running {
		t.Fatalf("previous unit/running state not restored: cfg=%q running=%t", svc.writtenCfg, svc.running)
	}
}

func TestReconcileDoesNotStartOperatorStoppedForwarder(t *testing.T) {
	svc := &fakeService{supported: true}
	stubSeams(t, svc, nil)
	src := writeSampleConfig(t, t.TempDir(), "custom.toml", "[sources.in]\ntype = \"demo_logs\"\n")
	if _, err := Install(InstallOptions{ConfigPath: src}); err != nil {
		t.Fatalf("Install: %v", err)
	}

	// Operator stops the service.
	svc.running = false
	svc.unitCurrent = true
	prevLoads, prevRestarts := svc.loadCalls, svc.restartCalls

	res, err := Reconcile(ReconcileOptions{Restart: true})
	if err != nil || !res.Unchanged || !res.Stopped || res.Restarted {
		t.Fatalf("reconcile of stopped forwarder = %+v, err=%v", res, err)
	}
	if svc.loadCalls != prevLoads || svc.restartCalls != prevRestarts || svc.running {
		t.Fatalf("reconcile started an operator-stopped forwarder: loads=%d/%d restarts=%d/%d running=%t",
			svc.loadCalls, prevLoads, svc.restartCalls, prevRestarts, svc.running)
	}

	// A running forwarder with an unchanged unit uses Restart() rather than Load().
	svc.running = true
	res, err = Reconcile(ReconcileOptions{Restart: true})
	if err != nil || !res.Restarted || svc.restartCalls != prevRestarts+1 || svc.loadCalls != prevLoads {
		t.Fatalf("reconcile of running forwarder = %+v, err=%v restarts=%d loads=%d", res, err, svc.restartCalls, svc.loadCalls)
	}
}

func TestReconcileStartsStagedNoStartWindowsRestoredAndSupervisedForwarders(t *testing.T) {
	// 1. Staged with --no-start (e.g. macOS .pkg postinstall): follow-up Reconcile starts it once.
	svc := &fakeService{supported: true}
	stubSeams(t, svc, nil)
	src := writeSampleConfig(t, t.TempDir(), "custom.toml", "[sources.in]\ntype = \"demo_logs\"\n")
	if _, err := Install(InstallOptions{ConfigPath: src, NoStart: true}); err != nil {
		t.Fatalf("Install(--no-start): %v", err)
	}
	svc.unitCurrent = true
	res, err := Reconcile(ReconcileOptions{Restart: true})
	if err != nil || !res.Restarted || !svc.running {
		t.Fatalf("reconcile after --no-start = %+v, err=%v running=%t", res, err, svc.running)
	}
	// Now if the operator stops it, the start-pending marker is gone so Reconcile leaves it stopped.
	svc.running = false
	res, err = Reconcile(ReconcileOptions{Restart: true})
	if err != nil || !res.Stopped || svc.running {
		t.Fatalf("reconcile after stop = %+v, err=%v running=%t", res, err, svc.running)
	}

	// 2. Unit removed by `uninstall --keep-config` on Linux/macOS or MSI upgrade on Windows:
	//    Reconcile re-registers and starts it again.
	if err := Remove(false, true); err != nil {
		t.Fatalf("Remove(keepState=true): %v", err)
	}
	res, err = Reconcile(ReconcileOptions{Restart: true})
	if err != nil || !res.Restarted || !svc.running || !svc.Installed() {
		t.Fatalf("keep-config restore reconcile = %+v, err=%v running=%t installed=%t", res, err, svc.running, svc.Installed())
	}

	// 2b. Reinstall after `uninstall --keep-config` via macOS .pkg (install --no-start then postinstall reconcile).
	if err := Remove(false, true); err != nil {
		t.Fatalf("Remove(keepState=true) for no-start: %v", err)
	}
	res, err = Reconcile(ReconcileOptions{NoStart: true})
	if err != nil || !res.NotStarted || !svc.Installed() || svc.running {
		t.Fatalf("keep-config no-start restore = %+v, err=%v installed=%t running=%t", res, err, svc.Installed(), svc.running)
	}
	svc.unitCurrent = true
	res, err = Reconcile(ReconcileOptions{Restart: true})
	if err != nil || !res.Restarted || !svc.running {
		t.Fatalf("postinstall reconcile after keep-config restore = %+v, err=%v running=%t", res, err, svc.running)
	}

	// 2c. macOS .pkg upgrade where plist changed during `install --no-start`: follow-up
	//     `vector reconcile` must call Load() (bootout+bootstrap), not Restart() (kickstart -k),
	//     when running, and still must NOT start an operator-stopped forwarder.
	svc.running = true
	svc.unitCurrent = false
	prevLoads, prevRestarts := svc.loadCalls, svc.restartCalls
	res, err = Reconcile(ReconcileOptions{NoStart: true})
	if err != nil || !res.NotStarted {
		t.Fatalf("upgrade no-start unit rewrite = %+v, err=%v", res, err)
	}
	svc.unitCurrent = true
	res, err = Reconcile(ReconcileOptions{Restart: true})
	if err != nil || !res.Restarted || svc.loadCalls != prevLoads+1 || svc.restartCalls != prevRestarts {
		t.Fatalf("postinstall reload after unit rewrite = %+v, err=%v loads=%d/%d restarts=%d/%d",
			res, err, svc.loadCalls, prevLoads+1, svc.restartCalls, prevRestarts)
	}
	// Same unit-rewrite path when operator had stopped the service: stays stopped.
	svc.running = false
	svc.unitCurrent = false
	prevLoads = svc.loadCalls
	if _, err := Reconcile(ReconcileOptions{NoStart: true}); err != nil {
		t.Fatalf("stopped upgrade no-start unit rewrite: %v", err)
	}
	svc.unitCurrent = true
	res, err = Reconcile(ReconcileOptions{Restart: true})
	if err != nil || !res.Stopped || svc.running || svc.loadCalls != prevLoads {
		t.Fatalf("postinstall reload of stopped service = %+v, err=%v running=%t loads=%d/%d",
			res, err, svc.running, svc.loadCalls, prevLoads)
	}

	// 3. Windows user-mode supervised forwarder (StartsWhenStopped=true).
	svc.startsWhenStopped = true
	svc.running = false
	svc.unitCurrent = true
	res, err = Reconcile(ReconcileOptions{Restart: true})
	if err != nil || !res.Restarted || !svc.running {
		t.Fatalf("supervised reconcile = %+v, err=%v running=%t", res, err, svc.running)
	}
}
