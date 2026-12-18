package cmd

import (
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedtelemetry"
)

const runtimeTelemetryUsage = "Where a system install (--system) points Claude Code's and Codex's telemetry at its collector: " +
	"user (the default), in each person's own settings only, or managed, in each runtime's administrator settings as well, " +
	"which a person's own settings do not override; empty keeps the recorded setting"

func registerRuntimeTelemetryFlag(c *cobra.Command) {
	c.Flags().StringVar(&endpointOpts.runtimeTelemetry, "runtime-telemetry", "", runtimeTelemetryUsage)
}

func init() {
	lifecycle.ManagedTelemetryRuntimes = managedTelemetryRuntimes
}

// managedTelemetryRuntimes names the runtimes a system endpoint with runtime_telemetry managed pins:
// those its user_hooks setting sets up for people, as the managed Codex hooks follow it. A runtime
// the administrator left out of the list is not monitored through its administrator settings.
func managedTelemetryRuntimes(cfg endpointconfig.Config) []string {
	switch selection := cfg.UserHooksSelection(); selection {
	case endpointconfig.UserHooksOff:
		return nil
	case endpointconfig.UserHooksAuto, endpointconfig.UserHooksAll:
		return managedtelemetry.Runtimes
	default:
		listed := map[string]bool{}
		for _, value := range splitCSV(selection) {
			if target, ok := normalizeEndpointTarget(value); ok {
				listed[target.Name] = true
			}
		}
		var runtimes []string
		for _, rt := range managedtelemetry.Runtimes {
			if listed[rt] {
				runtimes = append(runtimes, rt)
			}
		}
		return runtimes
	}
}

// reconcileManagedTelemetry runs after a successful install or repair. A system endpoint brings the
// runtimes' administrator settings in line with its config and reports what changed; a user-mode
// endpoint warns when a system endpoint pinned the runtimes to its own collector, since this one
// then receives none of their OTLP.
func reconcileManagedTelemetry(out, errOut io.Writer) {
	if endpointUserMode() {
		if pinned := lifecycle.SystemPinnedRuntimes(); len(pinned) > 0 {
			fmt.Fprintf(errOut, "Warning: %s\n", pinnedBySystemMessage(pinned))
		}
		return
	}
	cfg, err := endpointconfig.Load(false)
	if err != nil {
		fmt.Fprintf(errOut, "Warning: could not read the endpoint config to update the runtimes' administrator telemetry settings: %v\n", err)
		return
	}
	var pinned []string
	if cfg.RuntimeTelemetryMode() == endpointconfig.RuntimeTelemetryManaged {
		pinned = managedTelemetryRuntimes(cfg)
	}
	reportManagedTelemetry(out, errOut, lifecycle.ReconcileManagedTelemetry(cfg), pinned)
	if codexHooksPrivileged() && endpointhooks.ClaudeManagedHooksCover(cfg.LogPath) {
		removeReplacedClaudeHooks(out, cfg.LogPath)
	}
}

// removeReplacedClaudeHooks takes Beacon's own Claude Code hooks out of every local account whose
// settings still have a copy writing to logPath, the log the managed hooks write to. That copy runs
// the hooks binary in the person's home and the managed one the system's, so Claude Code runs both;
// an account the per-person setup does not reach (one not logged in) would keep recording twice.
// Each account's file is read through userfile and changed by a child running as that account,
// never by root. Failures are reported, never fatal: the managed hooks are already in place.
func removeReplacedClaudeHooks(report io.Writer, logPath string) {
	names, err := localAccountNames()
	if err != nil {
		fmt.Fprintf(report, "Warning: could not list this machine's accounts to remove their own copies of Beacon's Claude Code hooks: %v\n", err)
		return
	}
	for _, name := range names {
		info, ok, err := lookupConsoleUser(name)
		if err != nil || !ok {
			continue
		}
		path := filepath.Join(info.HomeDir, ".claude", "settings.json")
		if !endpointhooks.ClaudeUserHooksWriteTo(path, logPath) {
			continue
		}
		if err := runHookRepairAsUser(info, "endpoint", "hooks", "uninstall", "--harness", "claude", "--level", string(endpointhooks.LevelUser)); err != nil {
			fmt.Fprintf(report, "Warning: could not remove Beacon's Claude Code hooks from %s, which the managed hooks replace: %v\n", path, err)
			continue
		}
		fmt.Fprintf(report, "Removed Beacon's Claude Code hooks from %s; the managed hooks replace them\n", path)
	}
}

// pinnedBySystemMessage tells a user-mode endpoint which runtimes send to the system collector.
func pinnedBySystemMessage(runtimes []string) string {
	names := make([]string, 0, len(runtimes))
	for _, rt := range runtimes {
		names = append(names, runtimeDisplayName(rt))
	}
	return fmt.Sprintf("this machine's administrator settings point %s telemetry at the system Beacon endpoint's collector, so this user-mode endpoint receives none of that OTLP (hooks still record here)",
		strings.Join(names, " and "))
}

// runtimeMinimumVersion is the first release of a runtime that honors the administrator settings
// Beacon writes; earlier ones ignore them and use each person's own settings.
func runtimeMinimumVersion(runtime string) string {
	switch runtime {
	case managedtelemetry.RuntimeClaude:
		return "2.1.223"
	case managedtelemetry.RuntimeCodex:
		return "0.166.0"
	}
	return ""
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
// settings; pinned names the runtimes it set out to pin, the rest it took Beacon's settings out of.
// A conflict or failure goes to errOut: the install succeeded, but that runtime's telemetry is left
// to settings Beacon did not write.
func reportManagedTelemetry(out, errOut io.Writer, results []managedtelemetry.Result, pinned []string) {
	for _, r := range results {
		name := runtimeDisplayName(r.Runtime)
		switch r.State {
		case managedtelemetry.StateWritten, managedtelemetry.StateUnchanged:
			what := "telemetry"
			if r.Runtime == managedtelemetry.RuntimeClaude {
				// The drop-in carries Beacon's hooks too, which Claude Code runs for every account.
				what = "telemetry and hooks"
			}
			fmt.Fprintf(out, "%s %s pinned to this collector in its administrator settings: %s (%s %s and later honor it over a person's own settings)%s\n",
				name, what, r.Path, name, runtimeMinimumVersion(r.Runtime), detailSuffix(r.Detail))
		case managedtelemetry.StateRemoved:
			fmt.Fprintf(out, "Removed Beacon's %s administrator telemetry settings from %s; each person's own settings decide it again\n", name, r.Path)
		case managedtelemetry.StateConflict:
			fmt.Fprintf(errOut, "Warning: %s telemetry is not pinned to this collector: an administrator's own settings already set it (%s), and Beacon leaves them alone. Point them at this collector, or send to another backend with --otlp-forward-endpoint.%s\n",
				name, strings.Join(r.Conflicts, "; "), detailSuffix(r.Detail))
		case managedtelemetry.StateFailed:
			if slices.Contains(pinned, r.Runtime) {
				fmt.Fprintf(errOut, "Warning: could not pin %s telemetry in %s: %s\n", name, r.Path, r.Detail)
			} else {
				fmt.Fprintf(errOut, "Warning: could not remove Beacon's %s telemetry settings from %s: %s\n", name, r.Path, r.Detail)
			}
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
// there is nothing to report (a user-mode endpoint no system endpoint affects).
func managedTelemetryStatusLine(st *lifecycle.ManagedTelemetryStatus) string {
	switch {
	case st == nil:
		return ""
	case len(st.PinnedBySystem) > 0:
		return "Runtime telemetry: " + pinnedBySystemMessage(st.PinnedBySystem)
	case st.Mode != endpointconfig.RuntimeTelemetryManaged:
		return "Runtime telemetry: each person's own settings"
	case st.Unsupported:
		return "Runtime telemetry: each person's own settings (administrator settings are not written on this platform)"
	case len(st.Runtimes) == 0:
		return "Runtime telemetry: each person's own settings (user_hooks sets up neither Claude Code nor Codex)"
	}
	parts := make([]string, 0, len(st.Runtimes))
	for _, r := range st.Runtimes {
		parts = append(parts, fmt.Sprintf("%s %s", runtimeDisplayName(r.Runtime), r.State))
	}
	return "Runtime telemetry pinned in administrator settings: " + strings.Join(parts, ", ")
}

// managedTelemetryCheck is doctor's view of the runtimes' administrator settings: for a system
// endpoint that writes them, whether they are as it writes them; for a user-mode endpoint, whether a
// system endpoint's take the runtimes' OTLP away from it.
func managedTelemetryCheck(st *lifecycle.ManagedTelemetryStatus) (diagnostics.Check, bool) {
	if st != nil && len(st.PinnedBySystem) > 0 {
		return diagnostics.Check{
			Name:     "managed_runtime_telemetry",
			Status:   diagnostics.StatusWarn,
			Severity: diagnostics.SeverityMedium,
			Evidence: "managed_telemetry_pinned_by_system",
			Message:  pinnedBySystemMessage(st.PinnedBySystem),
			Action:   "use the system endpoint, or ask the administrator to run `sudo beacon endpoint repair --system --runtime-telemetry user`",
		}, true
	}
	if st == nil || st.Mode != endpointconfig.RuntimeTelemetryManaged || len(st.Runtimes) == 0 {
		return diagnostics.Check{}, false
	}
	check := diagnostics.Check{Name: "managed_runtime_telemetry"}
	var conflicts, missing, unreadable, pinned []string
	for _, r := range st.Runtimes {
		name := runtimeDisplayName(r.Runtime)
		pinned = append(pinned, name)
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
		check.Message = strings.Join(pinned, " and ") + " telemetry is pinned to this collector in their administrator settings"
	}
	return check, true
}
