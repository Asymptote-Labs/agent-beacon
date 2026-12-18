package hooks

import (
	"encoding/json"
	"fmt"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/embedded"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
)

// Managed Claude Code hooks.
//
// A person's ~/.claude/settings.json gets Beacon's hooks only when the per-person setup reaches
// them: at install, at a package upgrade, or at the next scheduled inventory run, so a home made
// after those runs records no hooks for up to six hours. Claude Code also reads hooks from its
// managed settings, runs them for every account, and lets no other settings file remove them. A
// system endpoint that pins Claude Code's telemetry (runtime_telemetry managed) therefore puts its
// hooks in the same managed drop-in (managedtelemetry).
//
// They run the root-owned hooks binary in the system base directory with the system log and config,
// which is what a system endpoint's per-person hooks run too. Claude Code runs a handler defined in
// more than one settings file once, so a person's own copy beside the managed one records nothing
// twice.

// ClaudeManagedHooks is the `hooks` object of Claude Code's managed settings for a system endpoint
// whose log is logPath. It writes nothing; WriteManagedHookBinary puts the binary it names in place.
// Nil when managed hooks are turned off (tests).
func ClaudeManagedHooks(logPath string) (json.RawMessage, error) {
	binaryPath, err := managedHookBinaryPath()
	if err != nil || binaryPath == "" {
		return nil, err
	}
	if logPath == "" {
		logPath = defaultLogPath(false)
	}
	return json.Marshal(claudeHookGroups(endpointCommandPrefix("claude", binaryPath, logPath, endpointconfig.ConfigPath(false))))
}

// WriteManagedHookBinary installs the root-owned hooks binary that managed hooks run, readable and
// runnable by every account.
func WriteManagedHookBinary() error {
	if path, err := managedHookBinaryPath(); err != nil || path == "" {
		return err
	}
	if !embedded.HasEmbeddedBinary() {
		return fmt.Errorf("no hooks binary embedded; run make build-hooks-current")
	}
	if err := embedded.ValidateArchitecture(); err != nil {
		return fmt.Errorf("embedded hooks binary is not usable on this host: %w", err)
	}
	_, err := writeManagedHookBinary()
	return err
}
