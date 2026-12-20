package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

const (
	grokManagedHookFileName = "beacon-endpoint.json"
	grokManagedHookMarker   = "beacon-managed-grok-hooks:v1"
)

type GrokOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type GrokStatus struct {
	Installed bool `json:"installed"`
	// Managed is true when HooksPath is Grok Build CLI's /etc/grok/managed_config.toml.
	Managed    bool   `json:"managed,omitempty"`
	BinaryPath string `json:"binary_path,omitempty"`
	HooksPath  string `json:"hooks_path,omitempty"`
	// LogPath is the log the managed hooks write to.
	LogPath string `json:"log_path,omitempty"`
	Message string `json:"message,omitempty"`
}

type grokHooksFile struct {
	Description string                     `json:"description,omitempty"`
	Beacon      string                     `json:"beacon,omitempty"`
	Hooks       map[string][]grokHookGroup `json:"hooks"`
}

type grokHookGroup struct {
	Matcher string        `json:"matcher,omitempty"`
	Hooks   []grokHookRef `json:"hooks"`
}

type grokHookRef struct {
	Type    string            `json:"type"`
	Command string            `json:"command"`
	Timeout int               `json:"timeout,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

var grokRuntime = hookRuntime{
	displayName: "Grok",
	configPath:  grokHooksPath,
	install:     installGrokHooks,
	uninstall:   removeGrokHooks,
	isInstalled: isGrokInstalledAt,
}

func InstallGrok(opts GrokOptions) (GrokStatus, error) {
	if managed, ok := managedGrokHooksCover(opts); ok {
		return removeUserGrokHooksUnderManaged(opts, managed)
	}
	status, err := installRuntimeHooks(grokRuntime, RuntimeOptions(opts))
	if err != nil {
		return GrokStatus{}, err
	}
	return grokProjectTrustMessage(grokStatusFromRuntime(status), opts.Level), nil
}

func removeUserGrokHooksUnderManaged(opts GrokOptions, managed GrokStatus) (GrokStatus, error) {
	userPath, err := grokHooksPath(opts.Level)
	if err != nil {
		return GrokStatus{}, err
	}
	removed, err := removeGrokHooks(userPath)
	if err != nil {
		return GrokStatus{}, fmt.Errorf("remove Beacon's Grok hooks from %s, which %s already runs: %w", userPath, managed.HooksPath, err)
	}
	managed.Message = fmt.Sprintf("Grok Build CLI runs Beacon's hooks from the machine's managed %s, for every account", managed.HooksPath)
	if removed {
		managed.Message += fmt.Sprintf("; removed Beacon's copy from %s", userPath)
	}
	return managed, nil
}

func UninstallGrok(opts GrokOptions) (GrokStatus, error) {
	status, err := uninstallRuntimeHooks(grokRuntime, RuntimeOptions(opts))
	if err != nil {
		return GrokStatus{}, err
	}
	return grokStatusFromRuntime(status), nil
}

func GrokHookStatus(opts GrokOptions) GrokStatus {
	if managed, ok := managedGrokHooksCover(opts); ok {
		return managed
	}
	return grokProjectTrustMessage(grokStatusFromRuntime(runtimeHookStatus(grokRuntime, RuntimeOptions(opts))), opts.Level)
}

func IsGrokInstalled(opts GrokOptions) bool {
	if opts.Level != LevelProject {
		if _, ok := activeGrokManagedHooks(); ok {
			return true
		}
	}
	return isRuntimeInstalled(grokRuntime, RuntimeOptions(opts))
}

func managedGrokHooksCover(opts GrokOptions) (GrokStatus, bool) {
	if opts.Level == LevelProject {
		return GrokStatus{}, false
	}
	logPath := opts.LogPath
	if logPath == "" {
		logPath = defaultLogPath(opts.UserMode)
	}
	managed, ok := activeGrokManagedHooks()
	if !ok || !sameHookPath(managed.LogPath, logPath) {
		return GrokStatus{}, false
	}
	return managed, true
}

func grokStatusFromRuntime(status runtimeStatus) GrokStatus {
	return GrokStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		HooksPath:  status.ConfigPath,
		Message:    status.Message,
	}
}

// grokHookTimeouts is each subcommand's timeout in seconds; zero leaves Grok's default, which is
// 5 seconds except for Stop, SubagentStop and PostToolUse, where it is 600. SubagentStop is a gate
// that holds the subagent's turn open while its hooks run, and Beacon only records it, so it gets
// post-tool's bound rather than ten minutes.
var grokHookTimeouts = map[string]int{
	"prompt-submit": 30,
	"pre-tool":      10,
	"post-tool":     10,
	"stop":          45,
	"subagent-stop": 10,
}

// installGrokHooks writes one matcher-less group per event in hookcmd.GrokEvents. The hooks binary
// relies on both: it trusts a Beacon Grok entry for a subcommand only under that subcommand's
// events and with no narrowing matcher, when deciding that Grok's run of Beacon's Claude Code hook
// for the same event is a duplicate.
func installGrokHooks(path, binaryPath, logPath, configPath string) error {
	prefix := endpointCommandPrefix("grok", binaryPath, logPath, configPath)
	hooks := grokHooksFile{
		Description: "Beacon managed Grok endpoint telemetry hooks.",
		Beacon:      grokManagedHookMarker,
		Hooks:       map[string][]grokHookGroup{},
	}
	for subcommand, events := range hookcmd.GrokEvents {
		for _, event := range events {
			hooks.Hooks[event] = []grokHookGroup{{Hooks: []grokHookRef{{
				Type:    "command",
				Command: prefix + " " + subcommand,
				Timeout: grokHookTimeouts[subcommand],
			}}}}
		}
	}
	data, err := json.MarshalIndent(hooks, "", "  ")
	if err != nil {
		return err
	}
	return userfile.WriteFile(path, data, 0644)
}

func removeGrokHooks(path string) (bool, error) {
	data, err := userfile.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if !isGrokManagedHookFile(data) {
		return false, nil
	}
	return true, userfile.Remove(path)
}

func isGrokInstalledAt(path string) bool {
	data, err := userfile.ReadFile(path)
	if err != nil {
		return false
	}
	return isGrokManagedHookFile(data)
}

func isGrokManagedHookFile(data []byte) bool {
	var hooks grokHooksFile
	if err := json.Unmarshal(data, &hooks); err != nil {
		return false
	}
	if hooks.Beacon != grokManagedHookMarker {
		return false
	}
	for _, groups := range hooks.Hooks {
		for _, group := range groups {
			for _, hook := range group.Hooks {
				if hookcmd.IsEndpointHook(hook.Command, "grok") {
					return true
				}
			}
		}
	}
	return false
}

func grokHooksPath(level Level) (string, error) {
	dir, err := grokHooksDir(level)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, grokManagedHookFileName), nil
}

func grokHooksDir(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".grok", "hooks"), nil
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".grok", "hooks"), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}

func grokProjectTrustMessage(status GrokStatus, level Level) GrokStatus {
	if level == LevelProject && status.Message != "" && !strings.Contains(status.Message, "/hooks-trust") {
		status.Message += "; run /hooks-trust in Grok before project hooks execute"
	}
	return status
}
