package lifecycle

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestReconcileNotifyJobIsOffByDefaultAndSystemNeverEnables(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	for _, body := range []string{"", `{"user_mode":true}`, `{"user_mode":true,"notify":{"enabled":false}}`} {
		if body != "" {
			writeInventoryConfig(t, true, body)
		}
		calls := &[]string{}
		result, err := reconcileNotifyJobWith(
			recordingInventoryJob{calls: calls, supported: true, unitPath: "/fake/notify.plist"},
			NotifyJobOptions{UserMode: true, Program: "/bin/beacon", Load: true},
		)
		if err != nil {
			t.Fatal(err)
		}
		if result.Enabled || !result.Removed || !reflect.DeepEqual(*calls, []string{"unload", "remove"}) {
			t.Fatalf("config %q: result %+v calls %v, want removed", body, result, *calls)
		}
	}

	// System-mode reconcile never touches or enables desktop notifications.
	calls := &[]string{}
	result, err := reconcileNotifyJobWith(
		recordingInventoryJob{calls: calls, supported: true, unitPath: "/fake/notify.plist"},
		NotifyJobOptions{UserMode: false, Program: "/bin/beacon", Load: true},
	)
	if err != nil || result.Enabled || len(*calls) != 0 {
		t.Fatalf("system mode reconcile: result=%+v err=%v calls=%v", result, err, *calls)
	}
}

func TestBuildConfigCarriesNotifyInUserModeOnly(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","notify":{"enabled":true,"events":{"session_idle":true,"finding":false},"dashboard_url":"http://127.0.0.1:8787"}}`)

	cfg := buildConfig(InstallOptions{UserMode: true})
	if !endpointconfig.NotifyEnabled(cfg) {
		t.Fatalf("buildConfig dropped notify.enabled: %+v", cfg.Notify)
	}
	events := endpointconfig.NotifyEventsConfig(cfg)
	if !events.Approval || !events.LongTask || !events.SessionIdle || events.Finding {
		t.Fatalf("buildConfig did not preserve notify.events: %+v", events)
	}
	if cfg.Notify.DashboardURL != "http://127.0.0.1:8787" {
		t.Fatalf("buildConfig dropped notify.dashboard_url: %+v", cfg.Notify)
	}

	// System-mode config never enables notifications even if a notify block is present.
	sysCfg := endpointconfig.Config{UserMode: false, Notify: &endpointconfig.Notify{Enabled: true}}
	if endpointconfig.NotifyEnabled(sysCfg) {
		t.Fatal("NotifyEnabled must always be false in system mode")
	}
}

func TestSetNotifyPreservesOtherKeysAndEventPreferences(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	const body = `{"user_mode":true,"log_path":"/l/runtime.jsonl","harnesses":["claude"],` +
		`"notify":{"enabled":false,"events":{"session_idle":true},"dashboard_url":"http://127.0.0.1:8787"},` +
		`"not_yet_known":{"kept":true}}`
	writeInventoryConfig(t, true, body)

	calls := &[]string{}
	old := newNotifyJob
	newNotifyJob = func(service.Kind) service.ScheduledJob {
		return recordingInventoryJob{calls: calls, supported: true, unitPath: "/fake/notify.plist"}
	}
	t.Cleanup(func() { newNotifyJob = old })

	res, err := SetNotify(NotifyJobOptions{UserMode: true, Program: "/bin/beacon", Load: true}, true)
	if err != nil || !res.Enabled || !res.Loaded || res.UnitPath != "/fake/notify.plist" {
		t.Fatalf("enable: res=%+v err=%v", res, err)
	}
	if want := []string{"write /bin/beacon /l/runtime.jsonl", "load"}; !reflect.DeepEqual(*calls, want) {
		t.Fatalf("enable calls = %v, want %v", *calls, want)
	}

	data, err := os.ReadFile(endpointconfig.ConfigPath(true))
	if err != nil {
		t.Fatal(err)
	}
	var after map[string]any
	if err := json.Unmarshal(data, &after); err != nil {
		t.Fatal(err)
	}
	notifyRaw, _ := after["notify"].(map[string]any)
	if notifyRaw["enabled"] != true || notifyRaw["dashboard_url"] != "http://127.0.0.1:8787" {
		t.Fatalf("notify block after enable = %v", notifyRaw)
	}
	eventsRaw, _ := notifyRaw["events"].(map[string]any)
	if eventsRaw["session_idle"] != true {
		t.Fatalf("notify.events was not preserved: %v", notifyRaw)
	}
	if _, ok := after["not_yet_known"]; !ok {
		t.Fatalf("SetNotify dropped unrelated config key: %v", after)
	}

	*calls = nil
	res, err = SetNotify(NotifyJobOptions{UserMode: true, Program: "/bin/beacon", Load: true}, false)
	if err != nil || res.Enabled || !res.Removed {
		t.Fatalf("disable: res=%+v err=%v", res, err)
	}
	if want := []string{"unload", "remove"}; !reflect.DeepEqual(*calls, want) {
		t.Fatalf("disable calls = %v, want %v", *calls, want)
	}

	// System mode must be rejected.
	if _, err := SetNotify(NotifyJobOptions{UserMode: false, Program: "/bin/beacon"}, true); err == nil || !strings.Contains(err.Error(), "user-mode only") {
		t.Fatalf("system mode SetNotify err = %v, want user-mode only", err)
	}
}

func TestInstallRollbackUnloadsNewAndReloadsRemovedNotifyJob(t *testing.T) {
	// Case 1: Install loaded a notify watcher that was not previously loaded -> Rollback unloads it.
	loadedCalls := &[]string{}
	txLoaded := newInstallRollback(service.Manager{})
	txLoaded.NotifyJob = recordingInventoryJob{calls: loadedCalls, supported: true, unitPath: "/fake/notify.plist"}
	txLoaded.NotifyLoaded = true
	txLoaded.NotifyWasLoaded = false
	txLoaded.Rollback(Manifest{})
	if !reflect.DeepEqual(*loadedCalls, []string{"unload"}) {
		t.Fatalf("rollback of newly loaded notify job called %v, want [unload]", *loadedCalls)
	}

	// Case 2: Install removed a notify watcher that WAS previously loaded -> Rollback reloads it.
	removedCalls := &[]string{}
	txRemoved := newInstallRollback(service.Manager{})
	txRemoved.NotifyJob = recordingInventoryJob{calls: removedCalls, supported: true, unitPath: "/fake/notify.plist", scheduled: true}
	txRemoved.NotifyRemoved = true
	txRemoved.NotifyWasLoaded = true
	txRemoved.Rollback(Manifest{})
	if !reflect.DeepEqual(*removedCalls, []string{"load"}) {
		t.Fatalf("rollback of removed previously-loaded notify job called %v, want [load]", *removedCalls)
	}

	// Case 3: Reinstall re-loaded an already-loaded notify watcher -> Rollback restores it via Load, not Unload.
	reinstallCalls := &[]string{}
	txReinstall := newInstallRollback(service.Manager{})
	txReinstall.NotifyJob = recordingInventoryJob{calls: reinstallCalls, supported: true, unitPath: "/fake/notify.plist", scheduled: true}
	txReinstall.NotifyLoaded = true
	txReinstall.NotifyWasLoaded = true
	txReinstall.Rollback(Manifest{})
	if !reflect.DeepEqual(*reinstallCalls, []string{"load"}) {
		t.Fatalf("rollback of reinstalled notify job called %v, want [load]", *reinstallCalls)
	}
}
