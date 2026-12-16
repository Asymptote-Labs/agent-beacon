package lifecycle

import (
	"os"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cliaccess"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
)

// CLIAccessResult is what a system install did to who may run its CLI. Unsupported says the
// setting is recorded but not applied on this platform (Windows, for now); Error says why the
// requested mode could not be applied, which leaves the install in place. ProgramClosed says the
// setting is "shared" but something other than Beacon (an administrator's chmod) made the CLI
// unrunnable by other accounts, so the steps a system install runs as each person fail.
type CLIAccessResult struct {
	Mode          string `json:"mode"`
	Changed       bool   `json:"changed,omitempty"`
	Program       string `json:"program,omitempty"`
	Helper        string `json:"helper,omitempty"`
	Unsupported   bool   `json:"unsupported,omitempty"`
	ProgramClosed bool   `json:"program_closed,omitempty"`
	Error         string `json:"error,omitempty"`
}

// CLIAccessStatus is a system endpoint's cli_access setting and what the CLI's and the helper's
// files are (cliaccess.Status).
type CLIAccessStatus struct {
	Mode string `json:"mode"`
	cliaccess.Status
}

// reconcileCLIAccessFn and shareCLIAccessFn apply and undo restricted CLI access. Tests point
// cliaccess's paths away (cliaccess.ReplaceDefaultPathsForTests) rather than replace them.
var (
	reconcileCLIAccessFn = reconcileCLIAccess
	shareCLIAccessFn     = shareCLIAccess
)

// reconcileCLIAccess brings who may run the CLI in line with cfg: "restricted" writes the helper and
// makes the package's CLI root's alone; "shared", the default, undoes that when Beacon did it, and
// otherwise leaves the CLI's mode as it finds it. Nil for a user-mode endpoint, and for the default
// where restriction is not supported, so a default Windows install reports nothing.
func reconcileCLIAccess(cfg endpointconfig.Config) *CLIAccessResult {
	if cfg.UserMode {
		return nil
	}
	mode := cfg.CLIAccessMode()
	paths, ok := cliaccess.DefaultPaths()
	if !ok {
		if mode == endpointconfig.CLIAccessShared {
			return nil
		}
		return &CLIAccessResult{Mode: mode, Unsupported: true}
	}
	result := &CLIAccessResult{Mode: mode, Program: paths.Program, Helper: paths.Helper}
	var err error
	if mode == endpointconfig.CLIAccessRestricted {
		result.Changed, err = cliaccess.Restrict(paths)
	} else {
		result.Changed, err = cliaccess.Share(paths)
	}
	if err != nil {
		result.Error = err.Error()
	}
	if mode == endpointconfig.CLIAccessShared && !result.Changed && result.Error == "" {
		st := cliaccess.Inspect(paths, false)
		if !st.ProgramPresent || st.ProgramOpen {
			return nil
		}
		result.ProgramClosed = true
	}
	return result
}

// cliAccessMarked reports whether the per-person helper is there, which only a restricted install
// leaves: what a repair reads the setting from when config.json does not load.
func cliAccessMarked() bool {
	paths, ok := cliaccess.DefaultPaths()
	if !ok {
		return false
	}
	_, err := os.Lstat(paths.Helper)
	return err == nil
}

// shareCLIAccess undoes restricted CLI access on uninstall.
func shareCLIAccess() error {
	paths, ok := cliaccess.DefaultPaths()
	if !ok {
		return nil
	}
	_, err := cliaccess.Share(paths)
	return err
}

// cliAccessStatusFor reads a system endpoint's CLI access; compare also checks the helper is a copy
// of the CLI, which reads both whole.
func cliAccessStatusFor(cfg endpointconfig.Config, compare bool) *CLIAccessStatus {
	if cfg.UserMode {
		return nil
	}
	paths, ok := cliaccess.DefaultPaths()
	if !ok {
		return nil
	}
	return &CLIAccessStatus{Mode: cfg.CLIAccessMode(), Status: cliaccess.Inspect(paths, compare)}
}

// CLIAccessStatusFor is cliAccessStatusFor for doctor, which compares the helper with the CLI.
func CLIAccessStatusFor(cfg endpointconfig.Config) *CLIAccessStatus {
	return cliAccessStatusFor(cfg, true)
}
