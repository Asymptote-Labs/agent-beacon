package harness

import (
	"fmt"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/zedsession"
)

// ZedName is the canonical harness name for Zed's built-in agent, matching what
// asymptoteobserve.NormalizeHarnessName resolves every Zed spelling to.
const ZedName = zedsession.Harness

// DiscoverZed reports whether Zed is present and how much of its built-in agent's thread history
// Beacon has read.
//
// Its capability is "session_store", like fx: Zed's built-in agent exposes no hook, plugin, or
// OpenTelemetry surface, so there is nothing to install or to check for a marker. The only evidence
// that telemetry is flowing is that a sweep has actually read the threads on this machine, so that
// is what this reports rather than the mere presence of Zed, which would claim coverage nobody has
// collected.
func DiscoverZed() Harness {
	h := Harness{Name: ZedName, DisplayName: "Zed Agent", Capability: "session_store"}
	detectExecutable(&h, "zed")

	store := zedsession.NewStore("")
	h.ConfigPath = store.DBPath

	// Zed installed outside the inherited PATH (a release archive, a version manager) still writes
	// its data directory, so that directory is evidence the runtime is present, the same fallback
	// the fx, opencode, Cursor, Hermes and Pi probes make.
	if !h.Detected && dirExists(store.DataDir) {
		h.Detected = true
	}

	h.TelemetryStatus, h.Message = zedCollectionStatus(store)
	return h
}

// zedCollectionStatus classifies what Beacon has collected from Zed's thread store, the same four
// distinct cases the fx probe uses so the remedy is never ambiguous.
func zedCollectionStatus(store *zedsession.Store) (TelemetryStatus, string) {
	if !store.Exists() {
		return TelemetryMissing, "Zed has written no agent threads on this machine"
	}
	refs, err := store.List()
	if err != nil {
		return TelemetryMissing, "Zed thread store could not be read: " + err.Error()
	}
	if len(refs) == 0 {
		return TelemetryMissing, "Zed has written no agent threads on this machine"
	}

	state, err := zedsession.LoadState(zedsession.CursorFile.Path(true))
	if err != nil {
		return TelemetryMisconfigured, "Zed collector state could not be read: " + err.Error()
	}

	collected := 0
	for _, ref := range refs {
		cursor := state.Sessions[ref.ID]
		if cursor != nil && cursor.Started && cursor.UpdatedAtMS >= ref.ModTimeUnixMS {
			collected++
		}
	}

	switch {
	case collected == 0:
		return TelemetryDisabled, fmt.Sprintf("%d Zed thread(s) present and none collected; run `beacon endpoint zed sync`", len(refs))
	case collected < len(refs):
		return TelemetryEnabled, fmt.Sprintf("Zed thread telemetry collected for %d of %d thread(s); run `beacon endpoint zed sync` to catch up", collected, len(refs))
	default:
		return TelemetryEnabled, fmt.Sprintf("Zed thread telemetry collected for all %d thread(s)", len(refs))
	}
}
