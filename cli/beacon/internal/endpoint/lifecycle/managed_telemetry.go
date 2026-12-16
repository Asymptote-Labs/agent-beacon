package lifecycle

import (
	"fmt"
	"strings"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedtelemetry"
)

// ManagedTelemetryStatus is what Claude Code's and Codex's administrator settings hold of a system
// endpoint's (managedtelemetry). Mode is the endpoint's runtime_telemetry setting; Runtimes is empty
// where Beacon does not write those settings (Windows, for now).
type ManagedTelemetryStatus struct {
	Mode     string                    `json:"mode"`
	Runtimes []managedtelemetry.Result `json:"runtimes,omitempty"`
}

func managedTelemetrySettings(cfg endpointconfig.Config) managedtelemetry.Settings {
	return managedtelemetry.Settings{
		Endpoint:            fmt.Sprintf("http://127.0.0.1:%d", cfg.Collector.GRPCPort),
		CaptureModelContext: cfg.ClaudeCaptureModelContext,
	}
}

// reconcileManagedTelemetry brings a system endpoint's administrator settings in line with its
// runtime_telemetry setting: Beacon's written when "managed", taken out when "user". It never fails
// the install; what could not be written is in the results.
func reconcileManagedTelemetry(cfg endpointconfig.Config) []managedtelemetry.Result {
	paths, ok := managedtelemetry.DefaultPaths()
	if cfg.UserMode || !ok {
		return nil
	}
	if cfg.RuntimeTelemetryMode() != endpointconfig.RuntimeTelemetryManaged {
		return managedtelemetry.Remove(paths)
	}
	return managedtelemetry.Apply(paths, managedTelemetrySettings(cfg))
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

// managedTelemetryStatusFor reads the administrator settings for a system endpoint; nil in user mode.
func managedTelemetryStatusFor(cfg endpointconfig.Config) *ManagedTelemetryStatus {
	if cfg.UserMode {
		return nil
	}
	status := &ManagedTelemetryStatus{Mode: cfg.RuntimeTelemetryMode()}
	if paths, ok := managedtelemetry.DefaultPaths(); ok && status.Mode == endpointconfig.RuntimeTelemetryManaged {
		status.Runtimes = managedtelemetry.Status(paths, managedTelemetrySettings(cfg))
	}
	return status
}
