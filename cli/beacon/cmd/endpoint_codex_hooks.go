package cmd

import (
	"fmt"
	"io"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/spf13/cobra"
)

const codexHooksUsage = "Where a system install (--system) writes Beacon's Codex hooks: managed (the default), " +
	"in Codex's system hooks file, which Codex runs for every account without asking each person to review it, " +
	"or user, in each person's ~/.codex/hooks.json; empty keeps the recorded setting"

func registerCodexHooksFlag(c *cobra.Command) {
	c.Flags().StringVar(&endpointOpts.codexHooks, "codex-hooks", "", codexHooksUsage)
}

// codexHooksOption turns --codex-hooks into the install option: "" when not given, so repair and
// package upgrades keep the recorded setting.
func codexHooksOption() (string, error) {
	mode, err := endpointconfig.ParseCodexHooksMode(endpointOpts.codexHooks)
	if err != nil {
		return "", err
	}
	if mode != "" && endpointUserMode() {
		return "", fmt.Errorf("--codex-hooks %s applies to a system install; add --system (a user-mode endpoint writes only your own ~/.codex/hooks.json)", mode)
	}
	return mode, nil
}

// codexHooksPrivileged is whether this process may write Codex's system hooks file. A seam for tests.
var codexHooksPrivileged = lifecycle.HasSystemPrivileges

// writesManagedCodexHooks reports whether this run installs or removes the Codex hooks in Codex's
// system hooks file rather than in a person's own: a system endpoint, run with the privileges to
// write it, at user level, where Beacon writes managed hooks. The per-person runs a system install
// starts are not privileged; they find the managed hooks in place and take their own copy out
// (endpointhooks.InstallCodex).
func writesManagedCodexHooks(cfg endpointconfig.Config) bool {
	return !cfg.UserMode &&
		endpointhooks.Level(endpointOpts.hookLevel) != endpointhooks.LevelProject &&
		endpointhooks.CodexManagedSupported() &&
		codexHooksPrivileged()
}

// installCodexHooksForSystem installs a privileged system run's Codex hooks where the endpoint's
// setting says. It reports false when the setting is "user": the managed copy is taken out, so the
// per-person installs that follow write their own, and the caller goes on with a user-level install.
func installCodexHooksForSystem(report io.Writer, cfg endpointconfig.Config) (bool, error) {
	if cfg.CodexHooksMode() != endpointconfig.CodexHooksManaged {
		if _, err := endpointhooks.UninstallCodexManaged(); err != nil {
			return false, fmt.Errorf("remove Beacon's managed Codex hooks (codex_hooks is %q): %w", endpointconfig.CodexHooksUser, err)
		}
		return false, nil
	}
	status, err := endpointhooks.InstallCodexManaged(cfg.LogPath)
	if err != nil {
		return true, err
	}
	fmt.Fprintf(report, "Codex CLI managed hooks installed: %s (Codex runs them for every account, with no review)\n", status.HooksPath)
	return true, nil
}
