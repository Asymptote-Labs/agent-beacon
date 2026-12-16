package service

import "time"

const (
	// NetdKitLabel is the launchd label of the LaunchDaemon that moves beacon-netd onto a staged
	// MDM kit once macOS trusts the kit's CA. It exists only while a kit waits for its profile.
	NetdKitLabel = "com.beacon.endpoint.netd-kit"
	// netdKitInterval is short because the wait it ends is an admin's profile rollout: a minute
	// after the profile arrives, the apps meet the CA it trusts.
	netdKitInterval = time.Minute
)

var netdKitSpec = jobSpec{
	label:       NetdKitLabel,
	serviceUnit: "beacon-netd-kit.service",
	timerUnit:   "beacon-netd-kit.timer",
	taskName:    "BeaconNetdKit",
	description: "beacon-netd MDM kit switch",
	name:        "beacon-netd MDM kit job",
	docs:        "https://docs.asymptotelabs.ai/runtimes/network-proxy-mdm",
	manualHint:  "Run `sudo beacon endpoint proxy enable --system --managed --yes` once the new kit's profile is installed.",
	interval:    func() time.Duration { return netdKitInterval },
	args: func(bool, string) []string {
		return []string{"endpoint", "proxy", "apply-kit", "--system"}
	},
}

// NetdKitManager manages that job, a system LaunchDaemon. See scheduledJob for how it is
// installed, loaded and reported.
type NetdKitManager struct{}

func (m NetdKitManager) job() scheduledJob { return scheduledJob{spec: netdKitSpec, kind: KindLaunchd} }

func (m NetdKitManager) UnitPath() (string, error) { return m.job().UnitPath() }
func (m NetdKitManager) RemoveUnits()              { m.job().RemoveUnits() }
func (m NetdKitManager) Load() error               { return m.job().Load() }
func (m NetdKitManager) Unload() error             { return m.job().Unload() }
func (m NetdKitManager) WriteUnit(program string) (string, error) {
	return m.job().WriteUnit(program, "")
}
