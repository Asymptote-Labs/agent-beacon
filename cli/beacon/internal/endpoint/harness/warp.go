package harness

import (
	"fmt"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/warpsession"
)

// WarpName is the canonical harness name for Warp's agent, matching what
// asymptoteobserve.NormalizeHarnessName resolves Warp's spellings to.
const WarpName = warpsession.Harness

// DiscoverWarp reports whether Warp has agent conversations on this machine and whether Beacon has
// collected them. Like fx, Warp has nothing Beacon installs into, so its capability is
// "session_log" and "telemetry enabled" means a sweep has read the conversations, not that Warp is
// present.
//
// Detection is the database, not an executable: the Linux package's binary is warp-terminal, the
// macOS app is not on PATH, and a "warp" or "warp-cli" on PATH is as likely to be Cloudflare's WARP
// client. A warp.sqlite in one of Warp's own state directories is Warp's.
func DiscoverWarp() Harness {
	h := Harness{Name: WarpName, DisplayName: "Warp", Capability: "session_log"}
	detectExecutable(&h, "warp-terminal")
	paths := warpsession.DefaultDBPaths()
	if len(paths) > 0 {
		h.Detected = true
		h.ConfigPath = paths[0]
	}
	h.TelemetryStatus, h.Message = warpCollectionStatus(paths, warpsession.DefaultStatePath())
	return h
}

// warpCollectionStatus classifies what Beacon has collected from the given databases: none to
// collect, conversations present and never swept, some collected, or every one collected.
// Conversations Warp delegated to another agent's CLI are not Warp's to collect and are not counted.
func warpCollectionStatus(paths []string, statePath string) (TelemetryStatus, string) {
	if len(paths) == 0 {
		return TelemetryMissing, "Warp has no agent conversation database on this machine"
	}
	refs, err := warpsession.NewStores(paths...).List()
	if err != nil && len(refs) == 0 {
		return TelemetryMissing, "Warp conversations could not be read: " + err.Error()
	}
	state, err := warpsession.LoadState(statePath)
	if err != nil {
		return TelemetryMisconfigured, "Warp collector state could not be read: " + err.Error()
	}
	own, collected := 0, 0
	for _, ref := range refs {
		if ref.DelegatedHarness() != "" || ref.Data.IsRemoteChild {
			continue
		}
		own++
		if cursor := state.Sessions[ref.ID]; cursor != nil && len(cursor.Emitted) > 0 && !cursor.Pending &&
			ref.ModTimeUnixMS > 0 && ref.ModTimeUnixMS <= cursor.UpdatedAtMS {
			collected++
		}
	}
	switch {
	case own == 0:
		return TelemetryMissing, "Warp has no agent conversations on this machine"
	case collected == 0:
		return TelemetryDisabled, fmt.Sprintf("%d Warp conversation(s) present and none collected; run `beacon endpoint warp sync`", own)
	case collected < own:
		return TelemetryEnabled, fmt.Sprintf("Warp telemetry collected for %d of %d conversation(s); run `beacon endpoint warp sync` to catch up", collected, own)
	default:
		return TelemetryEnabled, fmt.Sprintf("Warp telemetry collected for all %d conversation(s)", own)
	}
}
