package service

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNetdKitJobAppliesTheKitEveryMinute(t *testing.T) {
	args := netdKitSpec.args(false, "/var/log/beacon-agent/runtime.jsonl")
	if got := strings.Join(args, " "); got != "endpoint proxy apply-kit --system" {
		t.Fatalf("args = %q", got)
	}
	plist := jobPlist(NetdKitLabel, "/opt/beacon/bin/beacon", args, netdKitSpec.interval(), netdKitSpec.runAtLoad, "/l.out", "/l.err", nil)
	for _, want := range []string{
		"<string>com.beacon.endpoint.netd-kit</string>",
		"<string>endpoint</string>\n    <string>proxy</string>\n    <string>apply-kit</string>\n    <string>--system</string>",
		"<key>RunAtLoad</key>\n  <false/>",
		"<key>StartInterval</key>\n  <integer>60</integer>",
	} {
		if !strings.Contains(plist, want) {
			t.Fatalf("plist missing %q:\n%s", want, plist)
		}
	}
	if netdKitSpec.interval() != time.Minute {
		t.Fatalf("interval %s", netdKitSpec.interval())
	}
	for _, other := range []jobSpec{inventorySpec, sessionSyncSpec} {
		if other.label == netdKitSpec.label || other.timerUnit == netdKitSpec.timerUnit || other.serviceUnit == netdKitSpec.serviceUnit || other.taskName == netdKitSpec.taskName {
			t.Fatalf("the kit job reuses a name of %s", other.name)
		}
	}
	if path, err := (NetdKitManager{}).UnitPath(); err != nil || filepath.ToSlash(path) != "/Library/LaunchDaemons/com.beacon.endpoint.netd-kit.plist" {
		t.Fatalf("unit path = %q, %v", path, err)
	}
}
