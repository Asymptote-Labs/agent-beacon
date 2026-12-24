package cmd

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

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

const codexOTLPProtocolUsage = "The OTLP exporter Beacon writes into each person's Codex config.toml: " +
	"http (the default), otlp-http to the collector's HTTP port, or grpc, otlp-grpc to its gRPC port. " +
	"Codex merges codex -c overrides into config.toml, so a wrapper can override only the kind Beacon writes; " +
	"choose grpc when your wrappers override otel.exporter.otlp-grpc. Empty keeps the recorded setting"

func registerCodexOTLPProtocolFlag(c *cobra.Command) {
	c.Flags().StringVar(&endpointOpts.codexOTLPProtocol, "codex-otlp-protocol", "", codexOTLPProtocolUsage)
}

// codexOTLPProtocolOption turns --codex-otlp-protocol into the install option: "" when not given,
// so repair and package upgrades keep the recorded setting. It applies to a user-mode endpoint too,
// which writes its person's own config.toml.
func codexOTLPProtocolOption() (string, error) {
	return endpointconfig.ParseCodexOTLPProtocol(endpointOpts.codexOTLPProtocol)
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
	removeReplacedCodexHooks(report, status.LogPath)
	return true, nil
}

// removeReplacedCodexHooks takes Beacon's own Codex hooks out of every local account that still has
// a copy writing to logPath, the log the managed copy that replaces it writes to. Codex would run both, and
// an account the per-person configuration does not reach (one not logged in during an upgrade)
// keeps a hooks binary from before the duplicate guard, so only removing the copy keeps its sessions
// from being recorded twice. Each account's file is read through userfile and changed by a child
// running as that account, never by root. Failures are reported, never fatal: the managed hooks
// are already in place.
func removeReplacedCodexHooks(report io.Writer, logPath string) {
	names, err := localAccountNames()
	if err != nil {
		fmt.Fprintf(report, "Warning: could not list this machine's accounts to remove their own copies of Beacon's Codex hooks: %v\n", err)
		return
	}
	for _, name := range names {
		info, ok, err := lookupConsoleUser(name)
		if err != nil || !ok {
			continue
		}
		path := filepath.Join(info.HomeDir, ".codex", "hooks.json")
		if !endpointhooks.CodexUserHooksWriteTo(path, logPath) {
			continue
		}
		if err := runHookRepairAsUser(info, "endpoint", "hooks", "uninstall", "--harness", "codex", "--level", string(endpointhooks.LevelUser)); err != nil {
			fmt.Fprintf(report, "Warning: could not remove Beacon's Codex hooks from %s, which the managed hooks replace: %v\n", path, err)
			continue
		}
		fmt.Fprintf(report, "Removed Beacon's Codex hooks from %s; the managed hooks replace them\n", path)
	}
}

// localAccountNames lists the machine's login accounts: on macOS those with a UniqueID of 500 or
// more that are not a service account (named with a leading underscore), and on Linux those from
// getent with a UID of 1000 or more, other than nobody. A seam for tests.
var localAccountNames = defaultLocalAccountNames

func defaultLocalAccountNames() ([]string, error) {
	switch runtime.GOOS {
	case "darwin":
		out, err := exec.Command("dscl", ".", "-list", "/Users", "UniqueID").Output()
		if err != nil {
			return nil, err
		}
		return accountsAtOrAbove(string(out), 500, func(line string) (string, string, bool) {
			fields := strings.Fields(line)
			if len(fields) != 2 || strings.HasPrefix(fields[0], "_") {
				return "", "", false
			}
			return fields[0], fields[1], true
		}), nil
	case "linux":
		out, err := exec.Command("getent", "passwd").Output()
		if err != nil {
			if out, err = os.ReadFile("/etc/passwd"); err != nil {
				return nil, err
			}
		}
		return accountsAtOrAbove(string(out), 1000, func(line string) (string, string, bool) {
			fields := strings.Split(line, ":")
			if len(fields) < 3 || fields[2] == "65534" {
				return "", "", false
			}
			return fields[0], fields[2], true
		}), nil
	default:
		return nil, nil
	}
}

// accountsAtOrAbove returns the names of the lines' accounts whose numeric id is at least min.
func accountsAtOrAbove(text string, min int, parse func(line string) (name, id string, ok bool)) []string {
	var names []string
	for _, line := range strings.Split(text, "\n") {
		name, id, ok := parse(strings.TrimSpace(line))
		if !ok {
			continue
		}
		if n, err := strconv.Atoi(id); err == nil && n >= min {
			names = append(names, name)
		}
	}
	return names
}
