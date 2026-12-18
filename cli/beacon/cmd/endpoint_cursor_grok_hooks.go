package cmd

import (
	"fmt"
	"io"
	"path/filepath"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

// writesManagedCursorHooks reports whether this run installs or removes Beacon's Cursor hooks in
// Cursor's enterprise hooks.json rather than in a person's ~/.cursor/hooks.json.
func writesManagedCursorHooks(cfg endpointconfig.Config) bool {
	return !cfg.UserMode &&
		endpointhooks.Level(endpointOpts.hookLevel) != endpointhooks.LevelProject &&
		endpointhooks.CursorManagedSupported() &&
		codexHooksPrivileged()
}

func installCursorHooksForSystem(report io.Writer, cfg endpointconfig.Config) (bool, error) {
	status, err := endpointhooks.InstallCursorManaged(cfg.LogPath)
	if err != nil {
		return true, err
	}
	fmt.Fprintf(report, "Cursor managed enterprise hooks installed: %s (Cursor runs them for every account; users cannot delete them)\n", status.HooksJSONPath)
	removeReplacedCursorHooks(report, status.LogPath)
	return true, nil
}

func removeReplacedCursorHooks(report io.Writer, logPath string) {
	names, err := localAccountNames()
	if err != nil {
		fmt.Fprintf(report, "Warning: could not list this machine's accounts to remove their own copies of Beacon's Cursor hooks: %v\n", err)
		return
	}
	for _, name := range names {
		info, ok, err := lookupConsoleUser(name)
		if err != nil || !ok {
			continue
		}
		path := filepath.Join(info.HomeDir, ".cursor", "hooks.json")
		if !endpointhooks.CursorUserHooksWriteTo(path, logPath) {
			continue
		}
		if err := runHookRepairAsUser(info, "endpoint", "hooks", "uninstall", "--harness", "cursor", "--level", string(endpointhooks.LevelUser)); err != nil {
			fmt.Fprintf(report, "Warning: could not remove Beacon's Cursor hooks from %s, which the managed hooks replace: %v\n", path, err)
			continue
		}
		fmt.Fprintf(report, "Removed Beacon's Cursor hooks from %s; the managed enterprise hooks replace them\n", path)
	}
}

// writesManagedGrokHooks reports whether this run installs or removes Beacon's Grok Build CLI
// hooks in /etc/grok/managed_config.toml rather than in a person's ~/.grok/hooks/.
func writesManagedGrokHooks(cfg endpointconfig.Config) bool {
	return !cfg.UserMode &&
		endpointhooks.Level(endpointOpts.hookLevel) != endpointhooks.LevelProject &&
		endpointhooks.GrokManagedSupported() &&
		codexHooksPrivileged()
}

func installGrokHooksForSystem(report io.Writer, cfg endpointconfig.Config) (bool, error) {
	status, err := endpointhooks.InstallGrokManaged(cfg.LogPath)
	if err != nil {
		return true, err
	}
	fmt.Fprintf(report, "Grok Build CLI managed hooks installed: %s (Grok enforces them for every account; users cannot disable them)\n", status.HooksPath)
	removeReplacedGrokHooks(report, status.LogPath)
	return true, nil
}

func removeReplacedGrokHooks(report io.Writer, logPath string) {
	names, err := localAccountNames()
	if err != nil {
		fmt.Fprintf(report, "Warning: could not list this machine's accounts to remove their own copies of Beacon's Grok hooks: %v\n", err)
		return
	}
	for _, name := range names {
		info, ok, err := lookupConsoleUser(name)
		if err != nil || !ok {
			continue
		}
		path := filepath.Join(info.HomeDir, ".grok", "hooks", "beacon-endpoint.json")
		if !endpointhooks.GrokUserHooksWriteTo(path, logPath) {
			continue
		}
		if err := runHookRepairAsUser(info, "endpoint", "hooks", "uninstall", "--harness", "grok", "--level", string(endpointhooks.LevelUser)); err != nil {
			fmt.Fprintf(report, "Warning: could not remove Beacon's Grok hooks from %s, which the managed hooks replace: %v\n", path, err)
			continue
		}
		fmt.Fprintf(report, "Removed Beacon's Grok hooks from %s; the managed hooks replace them\n", path)
	}
}
