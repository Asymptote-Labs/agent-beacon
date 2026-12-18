package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

// isManagedOnlyHookStatus reports whether a hook status reflects only a machine-wide managed
// policy drop-in with no per-user hook file in the current account's home. Per-person repair
// sweeps skip such targets so they do not create per-user hook files in accounts that never
// installed the runtime.
func isManagedOnlyHookStatus(raw any) bool {
	cs, ok := raw.(endpointhooks.CopilotStatus)
	return ok && cs.Managed && !cs.UserInstalled
}

// copilotManagedNeedsUserHook reports whether a managed Copilot status still needs InstallCopilot
// during an OnlyMissing periodic refresh:
//   - managed-only without ~/.copilot/hooks/beacon.json (so beacon-copilot.json gets created for
//     VS Code Copilot Chat), or
//   - a kept per-user beacon-copilot.json whose hooks binary is stale (pre-upgrade binary without
//     policy.d runtime deduplication).
func copilotManagedNeedsUserHook(raw any) bool {
	cs, ok := raw.(endpointhooks.CopilotStatus)
	if !ok || !cs.Managed {
		return false
	}
	if cs.UserInstalled {
		return endpointhooks.CopilotUserHooksBinaryStale(cs.BinaryPath)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return true
	}
	return !endpointhooks.VSCodeUserHooksWriteTo(filepath.Join(home, ".copilot", "hooks", "beacon.json"), cs.LogPath)
}

// writesManagedCopilotHooks reports whether this run installs or removes Beacon's GitHub Copilot
// CLI hooks in Copilot CLI's machine-wide policy.d directory rather than in a person's own home:
// a privileged system-mode run at user level on a platform with a policy.d path.
func writesManagedCopilotHooks(cfg endpointconfig.Config) bool {
	return !cfg.UserMode &&
		os.Getenv("BEACON_INTERNAL_PROFILE_REPAIR") != "1" &&
		endpointhooks.Level(endpointOpts.hookLevel) != endpointhooks.LevelProject &&
		endpointhooks.CopilotManagedSupported() &&
		codexHooksPrivileged()
}

// installCopilotHooksForSystem writes Beacon's Copilot CLI hooks into Copilot CLI's policy.d
// drop-in and removes redundant per-person copies from local accounts that feed the same log.
func installCopilotHooksForSystem(report io.Writer, cfg endpointconfig.Config) (bool, error) {
	status, err := endpointhooks.InstallCopilotManaged(cfg.LogPath)
	if err != nil {
		return true, err
	}
	fmt.Fprintf(report, "GitHub Copilot CLI managed policy hooks installed: %s (Copilot CLI runs them for every account; users cannot disable them)\n", status.HooksPath)
	removeReplacedCopilotHooks(report, status.LogPath)
	return true, nil
}

// removeReplacedCopilotHooks takes Beacon's per-person Copilot CLI hook file out of every local
// account whose ~/.copilot/hooks/beacon-copilot.json writes to logPath, running as that account
// rather than root. Non-fatal on failure because the managed policy hooks are already in place and
// beacon-hooks suppresses any duplicate user run at runtime.
func removeReplacedCopilotHooks(report io.Writer, logPath string) {
	names, err := localAccountNames()
	if err != nil {
		fmt.Fprintf(report, "Warning: could not list this machine's accounts to remove their own copies of Beacon's Copilot CLI hooks: %v\n", err)
		return
	}
	for _, name := range names {
		info, ok, err := lookupConsoleUser(name)
		if err != nil || !ok {
			continue
		}
		path := filepath.Join(info.HomeDir, ".copilot", "hooks", "beacon-copilot.json")
		vscodePath := filepath.Join(info.HomeDir, ".copilot", "hooks", "beacon.json")
		if !endpointhooks.CopilotUserHooksWriteTo(path, logPath) {
			continue
		}
		if endpointhooks.VSCodeUserHooksWriteTo(vscodePath, logPath) {
			if err := runHookRepairAsUser(info, "endpoint", "hooks", "uninstall", "--harness", "copilot", "--level", string(endpointhooks.LevelUser)); err != nil {
				fmt.Fprintf(report, "Warning: could not remove Beacon's Copilot CLI hooks from %s, which the managed policy hooks replace: %v\n", path, err)
				continue
			}
			fmt.Fprintf(report, "Removed Beacon's Copilot CLI hooks from %s; the managed policy hooks replace them\n", path)
			continue
		}
		// Kept for VS Code Copilot Chat because ~/.copilot/hooks/beacon.json does not cover
		// logPath: refresh the per-user copy and its hooks binary so it has policy.d runtime
		// deduplication and does not double-log Copilot CLI events after an upgrade.
		if err := runHookRepairAsUser(info, "endpoint", "hooks", "install", "--harness", "copilot", "--level", string(endpointhooks.LevelUser), "--log-path", logPath); err != nil {
			fmt.Fprintf(report, "Warning: could not refresh kept Copilot hooks at %s: %v\n", path, err)
			continue
		}
		fmt.Fprintf(report, "Refreshed Beacon's Copilot hooks at %s for VS Code Copilot Chat alongside managed policy hooks\n", path)
	}
}
