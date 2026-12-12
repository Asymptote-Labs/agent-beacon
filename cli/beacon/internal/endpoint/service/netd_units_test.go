package service_test

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/netd"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sentinel"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
)

// The beacon-netd launchd job is what every Mac that enabled the proxy has loaded, and
// UnitCurrent compares it byte for byte: a change would reload the job on the next upgrade.
// testdata/netd.plist was recorded before the spec gained its Windows service, so adding that
// cannot have changed the plist.
func TestNetdLaunchdPlistIsUnchanged(t *testing.T) {
	got := service.ForwarderPlistForTest(netd.Spec(), netd.PackagedBinaryPath,
		"/Library/Application Support/Beacon/Endpoint/netd/netd.json",
		"/Library/Logs/Beacon/com.beacon.endpoint.netd.out.log",
		"/Library/Logs/Beacon/com.beacon.endpoint.netd.err.log")
	golden := filepath.Join("testdata", "netd.plist")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("netd plist changed:\n%s\nwant:\n%s", got, want)
	}
}

// On Windows beacon-netd is a system service registered like the forwarders: its own program with
// its settings file, as LocalSystem, started automatically and restarted when it fails. Unlike
// them it starts without the boot-time delay: until it runs, apps bypass recording.
func TestNetdWindowsServiceRegistration(t *testing.T) {
	const (
		program = `C:\Program Files\Beacon\bin\beacon-netd.exe`
		config  = `C:\ProgramData\Beacon\Endpoint\netd\netd.json`
	)
	m := service.ForwarderManager{Kind: service.KindWindowsService, Spec: netd.Spec()}
	reg := service.ForwarderRegistrationForTest(m, program, config)
	if reg.Name != "BeaconNetd" || reg.DisplayName != "Beacon network proxy (beacon-netd)" || reg.Description != reg.DisplayName {
		t.Fatalf("name = %q, display name = %q, description = %q", reg.Name, reg.DisplayName, reg.Description)
	}
	if reg.Program != program || !slices.Equal(reg.Args, []string{"--config", config}) || len(reg.Env) != 0 {
		t.Fatalf("command = %q %q, env = %q", reg.Program, reg.Args, reg.Env)
	}
	if reg.Account != "LocalSystem" || reg.StartType != "automatic" || reg.DelayedAutoStart {
		t.Fatalf("account = %q, start type = %q, delayed = %v", reg.Account, reg.StartType, reg.DelayedAutoStart)
	}
	wantRecovery := []time.Duration{5 * time.Second, 15 * time.Second, 60 * time.Second}
	if !slices.Equal(reg.RecoveryDelays, wantRecovery) || reg.RecoveryReset != 24*time.Hour {
		t.Fatalf("recovery = %v reset after %v", reg.RecoveryDelays, reg.RecoveryReset)
	}
	// The same settings as a forwarder's registration, apart from what names the program.
	forwarder := service.ForwarderRegistrationForTest(service.ForwarderManager{Kind: service.KindWindowsService}, program, config)
	if forwarder.Account != reg.Account || forwarder.StartType != reg.StartType ||
		!slices.Equal(forwarder.RecoveryDelays, reg.RecoveryDelays) || forwarder.RecoveryReset != reg.RecoveryReset {
		t.Fatalf("netd registration %+v differs from a forwarder's %+v", reg, forwarder)
	}
}

// beacon-netd is a Windows service only for a system endpoint: Windows has no per-user service
// manager, and the spec offers no supervised process.
func TestNetdSupportedOnWindowsOnlyInSystemMode(t *testing.T) {
	system := service.ForwarderManager{Kind: service.KindWindowsService, Spec: netd.Spec()}
	user := service.ForwarderManager{Kind: service.KindWindowsService, Spec: netd.Spec(), UserMode: true}
	if got, want := system.Supported(), runtime.GOOS == "windows"; got != want {
		t.Fatalf("system mode Supported = %v, want %v (%s)", got, want, system.UnsupportedReason())
	}
	if user.Supported() {
		t.Fatal("user mode Supported = true, want false")
	}
	if runtime.GOOS == "windows" {
		if got := system.Label(); got != "BeaconNetd" {
			t.Fatalf("Label = %q", got)
		}
	}
}

func TestNetdSystemdSocket(t *testing.T) {
	spec := netd.Spec()
	if spec.SystemdUnit != "beacon-netd.service" || spec.SystemdSocket != "beacon-netd.socket" {
		t.Fatalf("netd spec %+v", spec)
	}
}

// Turning off the delayed start for beacon-netd leaves every other Beacon service's registration
// as it was: the Asymptote and Sentinel forwarders keep DelayedAutoStart.
func TestOnlyNetdStartsWithoutDelay(t *testing.T) {
	const program, config = `C:\Program Files\Beacon\bin\vector.exe`, `C:\ProgramData\Beacon\Endpoint\vector.toml`
	for name, spec := range map[string]service.ForwarderSpec{
		"asymptote": service.AsymptoteForwarderSpec(),
		"sentinel":  sentinel.ForwarderSpec(""),
	} {
		reg := service.ForwarderRegistrationForTest(service.ForwarderManager{Kind: service.KindWindowsService, Spec: spec}, program, config)
		if !reg.DelayedAutoStart {
			t.Errorf("%s: DelayedAutoStart = false", name)
		}
	}
}
