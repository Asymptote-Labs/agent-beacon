package lifecycle

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedtelemetry"
)

// ManagedTelemetryStatus is what Claude Code's and Codex's administrator settings hold of Beacon's
// (managedtelemetry). On a system endpoint, Mode is its runtime_telemetry setting and Runtimes what
// the file of each runtime it pins holds; Runtimes is empty when the setting is "user", when the
// endpoint sets up neither runtime for people, and where Beacon does not write those settings
// (Unsupported). On a user-mode endpoint, PinnedBySystem names the runtimes a
// system endpoint on the machine pinned to its own collector, which this endpoint then receives no
// OTLP from.
type ManagedTelemetryStatus struct {
	Mode           string                    `json:"mode"`
	Runtimes       []managedtelemetry.Result `json:"runtimes,omitempty"`
	Unsupported    bool                      `json:"unsupported,omitempty"`
	PinnedBySystem []string                  `json:"pinned_by_system,omitempty"`
}

// ManagedTelemetryRuntimes names the runtimes (of managedtelemetry.Runtimes) a system endpoint pins
// when runtime_telemetry is "managed": those its user_hooks setting sets up for people, so a
// runtime the administrator left out is not monitored through the back door. The command layer,
// which resolves the runtime names a user_hooks list may spell, sets it; this default reads only
// off, auto and all.
var ManagedTelemetryRuntimes = func(cfg endpointconfig.Config) []string {
	if cfg.UserHooksSelection() == endpointconfig.UserHooksOff {
		return nil
	}
	return managedtelemetry.Runtimes
}

// managedClaudeHooks renders Beacon's Claude Code hooks for the managed drop-in, first putting the
// root-owned hooks binary they run in place when install is set. A seam: tests must not write the
// machine's system base directory.
var managedClaudeHooks = func(logPath string, install bool) (json.RawMessage, error) {
	if install {
		if err := endpointhooks.WriteManagedHookBinary(); err != nil {
			return nil, err
		}
	}
	return endpointhooks.ClaudeManagedHooks(logPath)
}

// prepareManagedTelemetryFolder secures a runtime's administrator folder before Beacon writes it
// (managedtelemetry.Settings.Prepare). A seam: tests must not change the machine's folders.
var prepareManagedTelemetryFolder = func(logPath string) func(runtime, dir string) error {
	return func(runtime, dir string) error {
		return endpointhooks.SecureManagedSettingsFolder(runtime, dir, logPath)
	}
}

// managedTelemetrySettings are what cfg pins. When it pins Claude Code, the drop-in carries its
// hooks too; hooksErr says why they could not be, and the telemetry is pinned without them.
func managedTelemetrySettings(cfg endpointconfig.Config, install bool) (settings managedtelemetry.Settings, hooksErr error) {
	settings = managedtelemetry.Settings{
		Endpoint:            fmt.Sprintf("http://127.0.0.1:%d", cfg.Collector.GRPCPort),
		CaptureModelContext: cfg.ClaudeCaptureModelContext,
		OmitContent:         cfg.RuntimeTelemetryOmitsContent(),
		MetricsTemporality:  cfg.ClaudeMetricsTemporalityMode(),
		Runtimes:            ManagedTelemetryRuntimes(cfg),
	}
	if slices.Contains(settings.Runtimes, managedtelemetry.RuntimeClaude) {
		settings.ClaudeHooks, hooksErr = managedClaudeHooks(cfg.LogPath, install)
	}
	return settings, hooksErr
}

// ReconcileManagedTelemetry brings a system endpoint's administrator settings in line with cfg: with
// runtime_telemetry "managed", Beacon's are written for the runtimes ManagedTelemetryRuntimes names
// and taken out for the others; with "user", the default, they are taken out wherever an earlier
// install wrote them. Run it once the install succeeded, since those settings point every account's
// runtimes at this collector. It never fails: what could not be written is in the results. Nil for a
// user-mode endpoint, or where Beacon does not write these settings.
func ReconcileManagedTelemetry(cfg endpointconfig.Config) []managedtelemetry.Result {
	paths, ok := managedtelemetry.DefaultPaths()
	if cfg.UserMode || !ok {
		return nil
	}
	if cfg.RuntimeTelemetryMode() != endpointconfig.RuntimeTelemetryManaged {
		return managedtelemetry.Remove(paths)
	}
	settings, hooksErr := managedTelemetrySettings(cfg, true)
	settings.Prepare = prepareManagedTelemetryFolder(cfg.LogPath)
	results := managedtelemetry.Apply(paths, settings)
	if hooksErr != nil {
		for i := range results {
			if results[i].Runtime == managedtelemetry.RuntimeClaude {
				results[i].Detail = strings.TrimPrefix(results[i].Detail+"; ", "; ") + "hooks not written: " + hooksErr.Error()
			}
		}
	}
	return results
}

// managedTelemetryMarked reports whether Beacon's own administrator telemetry settings are there,
// which only runtime_telemetry "managed" leaves: what a repair reads the setting from when
// config.json does not load.
func managedTelemetryMarked() bool {
	paths, ok := managedtelemetry.DefaultPaths()
	return ok && len(managedtelemetry.Written(paths)) > 0
}

// managedTelemetryOmitsContent reports whether Beacon's own administrator telemetry settings, as
// written, export no prompt text, which they do only for runtime_telemetry_content metadata.
func managedTelemetryOmitsContent() bool {
	paths, ok := managedtelemetry.DefaultPaths()
	return ok && managedtelemetry.WrittenOmitsContent(paths)
}

// removeManagedTelemetry takes Beacon's settings out of the runtimes' administrator files.
func removeManagedTelemetry() error {
	paths, ok := managedtelemetry.DefaultPaths()
	if !ok {
		return nil
	}
	var problems []string
	for _, result := range managedtelemetry.Remove(paths) {
		if result.State == managedtelemetry.StateFailed {
			problems = append(problems, result.Path+": "+result.Detail)
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return nil
}

// managedTelemetryStatusFor reads the administrator settings. A system endpoint gets its mode and,
// when it pins telemetry, what the file of each runtime it pins holds against what it would write. A
// user-mode endpoint gets the runtimes a system endpoint pinned, or nil when there are none.
func managedTelemetryStatusFor(cfg endpointconfig.Config) *ManagedTelemetryStatus {
	paths, ok := managedtelemetry.DefaultPaths()
	if cfg.UserMode {
		if !ok {
			return nil
		}
		pinned := managedtelemetry.Written(paths)
		if len(pinned) == 0 {
			return nil
		}
		return &ManagedTelemetryStatus{Mode: endpointconfig.RuntimeTelemetryUser, PinnedBySystem: pinned}
	}
	status := &ManagedTelemetryStatus{Mode: cfg.RuntimeTelemetryMode(), Unsupported: !ok}
	if ok && status.Mode == endpointconfig.RuntimeTelemetryManaged {
		settings, _ := managedTelemetrySettings(cfg, false)
		for _, result := range managedtelemetry.Status(paths, settings) {
			for _, rt := range settings.Runtimes {
				if result.Runtime == rt {
					status.Runtimes = append(status.Runtimes, result)
				}
			}
		}
	}
	return status
}

// SystemPinnedRuntimes names the runtimes a system endpoint on this machine pinned to its own
// collector, for a user-mode install to warn that it will receive none of their OTLP.
func SystemPinnedRuntimes() []string {
	paths, ok := managedtelemetry.DefaultPaths()
	if !ok {
		return nil
	}
	return managedtelemetry.Written(paths)
}
