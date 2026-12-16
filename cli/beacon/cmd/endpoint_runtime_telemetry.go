package cmd

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedtelemetry"
)

const runtimeTelemetryUsage = "Where a system install (--system) pins Claude Code's and Codex's telemetry to its collector: " +
	"managed (the default), in each runtime's administrator settings as well as each person's own, so a person cannot send it elsewhere, " +
	"or user, in each person's own settings only; empty keeps the recorded setting"

func registerRuntimeTelemetryFlag(c *cobra.Command) {
	c.Flags().StringVar(&endpointOpts.runtimeTelemetry, "runtime-telemetry", "", runtimeTelemetryUsage)
}

// runtimeTelemetryOption turns --runtime-telemetry into the install option: "" when not given, so
// repair and package upgrades keep the recorded setting.
func runtimeTelemetryOption() (string, error) {
	mode, err := endpointconfig.ParseRuntimeTelemetryMode(endpointOpts.runtimeTelemetry)
	if err != nil {
		return "", err
	}
	if mode != "" && endpointUserMode() {
		return "", fmt.Errorf("--runtime-telemetry %s applies to a system install; add --system (a user-mode endpoint writes only your own runtimes' settings)", mode)
	}
	return mode, nil
}

// runtimeDisplayName is how a managedtelemetry runtime is named to a person.
func runtimeDisplayName(runtime string) string {
	switch runtime {
	case managedtelemetry.RuntimeClaude:
		return "Claude Code"
	case managedtelemetry.RuntimeCodex:
		return "Codex"
	}
	return runtime
}

// reportManagedTelemetry prints what an install or repair did to the runtimes' administrator
// settings. A conflict or failure goes to errOut: the install succeeded, but that runtime's
// telemetry is left to settings Beacon did not write.
func reportManagedTelemetry(out, errOut io.Writer, results []managedtelemetry.Result) {
	for _, r := range results {
		name := runtimeDisplayName(r.Runtime)
		switch r.State {
		case managedtelemetry.StateWritten, managedtelemetry.StateUnchanged:
			fmt.Fprintf(out, "%s telemetry pinned to this collector in its administrator settings: %s (a person's own settings cannot redirect it)\n", name, r.Path)
		case managedtelemetry.StateRemoved:
			fmt.Fprintf(out, "Removed Beacon's %s telemetry settings from %s (runtime_telemetry is %q)\n", name, r.Path, endpointconfig.RuntimeTelemetryUser)
		case managedtelemetry.StateConflict:
			fmt.Fprintf(errOut, "Warning: %s telemetry is not pinned to this collector: an administrator's own settings already set it (%s), and Beacon leaves them alone. Point them at this collector, or send to another backend with --otlp-forward-endpoint.%s\n",
				name, strings.Join(r.Conflicts, "; "), detailSuffix(r.Detail))
		case managedtelemetry.StateFailed:
			fmt.Fprintf(errOut, "Warning: could not pin %s telemetry in %s: %s\n", name, r.Path, r.Detail)
		}
	}
}

func detailSuffix(detail string) string {
	if detail == "" {
		return ""
	}
	return " (" + detail + ")"
}

// managedTelemetryStatusLine is the status line for the runtimes' administrator settings; "" when
// there is nothing to report (user mode).
func managedTelemetryStatusLine(st *lifecycle.ManagedTelemetryStatus) string {
	if st == nil {
		return ""
	}
	if st.Mode != endpointconfig.RuntimeTelemetryManaged {
		return "Runtime telemetry: each person's own settings (runtime_telemetry is user)"
	}
	if len(st.Runtimes) == 0 {
		return "Runtime telemetry: each person's own settings (administrator settings are not written on this platform)"
	}
	parts := make([]string, 0, len(st.Runtimes))
	for _, r := range st.Runtimes {
		parts = append(parts, fmt.Sprintf("%s %s", runtimeDisplayName(r.Runtime), r.State))
	}
	return "Runtime telemetry pinned in administrator settings: " + strings.Join(parts, ", ")
}

// managedTelemetryCheck is doctor's view of the runtimes' administrator settings, for a system
// endpoint that writes them.
func managedTelemetryCheck(st *lifecycle.ManagedTelemetryStatus) (diagnostics.Check, bool) {
	if st == nil || st.Mode != endpointconfig.RuntimeTelemetryManaged || len(st.Runtimes) == 0 {
		return diagnostics.Check{}, false
	}
	check := diagnostics.Check{Name: "managed_runtime_telemetry"}
	var conflicts, missing, unreadable []string
	for _, r := range st.Runtimes {
		name := runtimeDisplayName(r.Runtime)
		switch r.State {
		case managedtelemetry.StateConflict:
			conflicts = append(conflicts, name+" ("+strings.Join(r.Conflicts, "; ")+")")
		case managedtelemetry.StateAbsent, managedtelemetry.StateStale:
			missing = append(missing, fmt.Sprintf("%s (%s: %s)", name, r.State, r.Path))
		case managedtelemetry.StateFailed:
			unreadable = append(unreadable, name+": "+r.Detail)
		}
	}
	switch {
	case len(unreadable) > 0:
		check.Status, check.Severity, check.Evidence = diagnostics.StatusUnknown, diagnostics.SeverityLow, "managed_telemetry_unreadable"
		check.Message = "could not read the runtimes' administrator settings: " + strings.Join(unreadable, "; ")
	case len(conflicts) > 0:
		check.Status, check.Severity, check.Evidence = diagnostics.StatusWarn, diagnostics.SeverityMedium, "managed_telemetry_conflict"
		check.Message = "an administrator's own settings decide where this telemetry goes, so Beacon does not pin it: " + strings.Join(conflicts, ", ")
		check.Action = "point those settings at this collector, or remove their OTEL settings and run " + doctorRepairCommand(false)
	case len(missing) > 0:
		check.Status, check.Severity, check.Evidence = diagnostics.StatusWarn, diagnostics.SeverityMedium, "managed_telemetry_missing"
		check.Message = "Beacon's administrator settings are not as this endpoint writes them, so a person can send this telemetry elsewhere: " + strings.Join(missing, ", ")
		check.Action = doctorRepairCommand(false)
	default:
		check.Status, check.Severity, check.Evidence = diagnostics.StatusOK, diagnostics.SeverityInfo, "managed_telemetry_current"
		check.Message = "Claude Code's and Codex's telemetry is pinned to this collector in their administrator settings"
	}
	return check, true
}
