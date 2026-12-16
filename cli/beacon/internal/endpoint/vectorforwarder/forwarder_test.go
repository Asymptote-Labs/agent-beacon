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
	supported   bool
	unitCurrent bool
	running     bool
	unitPath    string
	writtenBin  string
	writtenCfg  string
	writeCalls  int
	loadCalls   int
	unloadCalls int
	removeCalls int
	loadErr     error
}

func (f *fakeService) Supported() bool           { return f.supported }
func (f *fakeService) UnsupportedReason() string { return "no service manager" }
func (f *fakeService) WriteUnit(bin, cfg string) (string, error) {
	f.writeCalls++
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
	if f.loadErr != nil {
		return f.loadErr
	}
	f.running = true
	return nil
}
func (f *fakeService) Unload() error {
	f.unloadCalls++
	f.running = false
	return nil
}
func (f *fakeService) RemoveUnits() { f.removeCalls++ }
func (f *fakeService) Status() service.Status {
	return service.Status{
		Label:   ForwarderSpec().SystemdUnit,
		Loaded:  f.writeCalls > 0,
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
