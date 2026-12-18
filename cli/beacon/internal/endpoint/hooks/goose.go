package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
	"gopkg.in/yaml.v3"
)

// goose (Block) discovers plugins as immediate subdirectories of its plugins directory --
// `~/.agents/plugins/<name>/` at user scope (or `$GOOSE_PATH_ROOT/.agents/plugins/<name>/` when
// GOOSE_PATH_ROOT is an absolute path) and `<project>/.agents/plugins/<name>/` at project scope --
// and loads `<plugin-root>/hooks/hooks.json` from every enabled plugin.
//
// Because goose loads every plugin directory it finds, Beacon owns the directory `beacon-endpoint/`
// and writes only `hooks/hooks.json` inside it, never reading, modifying, or removing any sibling
// plugin. Unlike Kiro, where hook files merge across scopes, goose deduplicates plugins by name
// with project scope first: installing the same `beacon-endpoint` directory name at both scopes
// means a project install replaces the user install for that repository rather than firing every
// hook twice.
//
// Two properties of the emitted `hooks.json` are load-bearing:
//
//   - No `matcher`. goose tests `matcher` as a regex against `matcher_context`, which is the tool
//     name on tool events and the prompt text on `UserPromptSubmit`. Omitting it matches every
//     occurrence of all seven events.
//
//   - Explicit second-based timeouts. goose reads `timeout` in seconds (default 30), whereas
//     similar-looking files on runtimes like Qwen Code use milliseconds. `Stop` and `SessionEnd`
//     get 45 seconds so cloud telemetry flushes can finish; prompt submission gets 30 seconds;
//     session start and tool events get 10 seconds.
const (
	goosePlatform     = "goose"
	goosePluginName   = "beacon-endpoint"
	gooseHookDirName  = "hooks"
	gooseHookFileName = "hooks.json"
	goosePathRootEnv  = "GOOSE_PATH_ROOT"
)

// goose hook timeouts in seconds (goose's own default is 30 seconds).
const (
	gooseSessionStartTimeoutSeconds = 10
	goosePromptSubmitTimeoutSeconds = 30
	gooseToolTimeoutSeconds         = 10
	gooseStopTimeoutSeconds         = 45
	gooseSessionEndTimeoutSeconds   = 45
)

type gooseEvent struct {
	name       string
	subcommand string
	timeout    int
}

// gooseEvents are the seven lifecycle events Beacon registers out of goose's twelve.
//
// `PostToolUse` and `PostToolUseFailure` both bind to `post-tool`: goose sends identical payloads
// for both and identifies a failed tool call solely by the `event` field.
//
// `BeforeReadFile`, `AfterFileEdit`, `BeforeShellExecution` and `AfterShellExecution` are omitted
// because they duplicate `PreToolUse`/`PostToolUse` without `tool_call_id`. `PreToolUseResult`
// is deferred because it fires on every tool call and would double event volume.
var gooseEvents = []gooseEvent{
	{"SessionStart", "session-start", gooseSessionStartTimeoutSeconds},
	{"UserPromptSubmit", "prompt-submit", goosePromptSubmitTimeoutSeconds},
	{"PreToolUse", "pre-tool", gooseToolTimeoutSeconds},
	{"PostToolUse", "post-tool", gooseToolTimeoutSeconds},
	{"PostToolUseFailure", "post-tool", gooseToolTimeoutSeconds},
	{"Stop", "stop", gooseStopTimeoutSeconds},
	{"SessionEnd", "session-end", gooseSessionEndTimeoutSeconds},
}

type GooseOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type GooseStatus struct {
	Installed  bool   `json:"installed"`
	Disabled   bool   `json:"disabled,omitempty"`
	DisabledIn string `json:"disabled_in,omitempty"`
	ShadowedBy string `json:"shadowed_by,omitempty"`
	BinaryPath string `json:"binary_path,omitempty"`
	HooksPath  string `json:"hooks_path,omitempty"`
	Message    string `json:"message,omitempty"`
}

// gooseHooksFile models the exact Open Plugins hooks schema goose loads.
//
// `matcher` and `on_failure` are omitted by construction: omitting `matcher` matches all events
// (including arbitrary prompt text on UserPromptSubmit), and `on_failure` defaults to `allow` on
// `PreToolUse` and is ignored elsewhere.
type gooseHooksFile struct {
	Hooks map[string][]gooseHookRule `json:"hooks"`
}

type gooseHookRule struct {
	Hooks []gooseHookAction `json:"hooks"`
}

type gooseHookAction struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout,omitempty"`
}

var gooseRuntime = hookRuntime{
	displayName: "goose",
	configPath:  GoosePluginPath,
	install:     installGooseHooks,
	uninstall:   removeGooseHooks,
	isInstalled: isGooseInstalledAt,
}

func InstallGoose(opts GooseOptions) (GooseStatus, error) {
	// Verify ownership before installRuntimeHooks creates parent directories, so an unmanaged
	// `beacon-endpoint/` directory (for example one with `plugin.json` and no `hooks/` subdir)
	// is never mutated by creating an empty `hooks/` directory inside it.
	path, err := GoosePluginPath(opts.Level)
	if err != nil {
		return GooseStatus{}, err
	}
	if err := goosePluginDirIsBeacons(path); err != nil {
		return GooseStatus{}, err
	}
	status, err := installRuntimeHooks(gooseRuntime, RuntimeOptions(opts))
	if err != nil {
		return GooseStatus{}, err
	}
	return gooseStatusFromRuntime(status, opts.Level), nil
}

func UninstallGoose(opts GooseOptions) (GooseStatus, error) {
	status, err := uninstallRuntimeHooks(gooseRuntime, RuntimeOptions(opts))
	if err != nil {
		return GooseStatus{}, err
	}
	return GooseStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		HooksPath:  status.ConfigPath,
		Message:    status.Message,
	}, nil
}

func GooseHookStatus(opts GooseOptions) GooseStatus {
	return gooseStatusFromRuntime(runtimeHookStatus(gooseRuntime, RuntimeOptions(opts)), opts.Level)
}

func IsGooseInstalled(opts GooseOptions) bool {
	return isRuntimeInstalled(gooseRuntime, RuntimeOptions(opts))
}

func gooseStatusFromRuntime(status runtimeStatus, level Level) GooseStatus {
	out := GooseStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		HooksPath:  status.ConfigPath,
		Message:    status.Message,
	}
	if !out.Installed || out.HooksPath == "" {
		return out
	}

	pluginDir := goosePluginRootFromHooksPath(out.HooksPath)
	if disabled, source := goosePluginDisabled(pluginDir, level); disabled {
		out.Disabled = true
		out.DisabledIn = source
		out.Message = fmt.Sprintf("goose endpoint hooks are installed, but the %s plugin is disabled in %s", goosePluginName, source)
	}

	if level == "" || level == LevelUser {
		if projectPath, err := GoosePluginPath(LevelProject); err == nil {
			projectDir := goosePluginRootFromHooksPath(projectPath)
			if !sameGooseDir(pluginDir, projectDir) && gooseDirExists(projectDir) {
				out.ShadowedBy = projectDir
				if !out.Disabled && !isGooseInstalledAt(projectPath) {
					out.Message = fmt.Sprintf("goose endpoint hooks are installed, but shadowed by project plugin at %s", projectDir)
				}
			}
		}
	}

	return out
}

// Condition names why goose will not run Beacon's installed hooks: "disabled" by a disabledPlugins
// entry, or "shadowed" by a project plugin of the same name that is not Beacon's. Empty means
// nothing stands in their way. Shadowed is read off the message because gooseStatusFromRuntime
// writes that message only once it has ruled out disabled and a project copy of Beacon's own.
func (s GooseStatus) Condition() string {
	switch {
	case !s.Installed:
		return ""
	case s.Disabled:
		return "disabled"
	case s.ShadowedBy != "" && strings.Contains(s.Message, "shadowed"):
		return "shadowed"
	}
	return ""
}

func goosePluginRootFromHooksPath(hooksPath string) string {
	return filepath.Dir(filepath.Dir(hooksPath))
}

// installGooseHooks writes Beacon's goose plugin hooks.json wholesale.
func installGooseHooks(path, binaryPath, logPath, configPath string) error {
	if err := goosePluginDirIsBeacons(path); err != nil {
		return err
	}
	prefix := endpointCommandPrefix(goosePlatform, binaryPath, logPath, configPath)
	file := gooseHooksFile{
		Hooks: make(map[string][]gooseHookRule, len(gooseEvents)),
	}
	for _, event := range gooseEvents {
		file.Hooks[event.name] = []gooseHookRule{
			{
				Hooks: []gooseHookAction{
					{
						Type:    "command",
						Command: prefix + " " + event.subcommand,
						Timeout: event.timeout,
					},
				},
			},
		}
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	if err := userfile.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	// 0644 so a project-scope plugin committed to a repository is readable by other contributors.
	return userfile.WriteFile(path, data, 0644)
}

// goosePluginDirIsBeacons reports whether Beacon owns the `beacon-endpoint/` directory holding
// hooksPath and may overwrite or remove it.
//
// Beacon owns the directory only when it does not exist yet, or when it is a real directory
// containing nothing besides `hooks/hooks.json` where every declared hook is a Beacon goose hook
// (or an empty hooks file with no foreign keys). A symlink, an extra file (such as `plugin.json`
// or `skills/`), an unparseable non-empty `hooks.json`, or any non-Beacon hook is refused so
// somebody else's `beacon-endpoint` plugin is never overwritten or deleted. Files an OS or an
// editor leaves behind on its own (`.DS_Store`, `hooks.json~`, ...) are not a sign of another
// plugin, so they are ignored; see gooseIgnorableEntry.
func goosePluginDirIsBeacons(hooksPath string) error {
	hooksDir := filepath.Dir(hooksPath)
	pluginDir := filepath.Dir(hooksDir)

	info, err := userfile.Lstat(pluginDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%s already exists and is not a Beacon-owned plugin directory; refusing to modify it", pluginDir)
	}

	entries, err := userfile.ReadDir(pluginDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != gooseHookDirName && !gooseIgnorableEntry(entry) {
			return fmt.Errorf(
				"%s already exists and contains %q, which Beacon did not write; Beacon owns the %s plugin directory name, so it will not overwrite or remove it",
				pluginDir, entry.Name(), goosePluginName)
		}
	}

	hooksDirInfo, err := userfile.Lstat(hooksDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if hooksDirInfo.Mode()&os.ModeSymlink != 0 || !hooksDirInfo.IsDir() {
		return fmt.Errorf("%s already exists and is not a Beacon-owned hooks directory; refusing to modify it", hooksDir)
	}

	hookEntries, err := userfile.ReadDir(hooksDir)
	if err != nil {
		return err
	}
	for _, entry := range hookEntries {
		if entry.Name() != gooseHookFileName && !gooseIgnorableEntry(entry) {
			return fmt.Errorf(
				"%s already contains %q, which Beacon did not write; refusing to modify it",
				hooksDir, entry.Name())
		}
	}

	hooksFileInfo, err := userfile.Lstat(hooksPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if hooksFileInfo.Mode()&os.ModeSymlink != 0 || hooksFileInfo.IsDir() {
		return fmt.Errorf("%s already exists and is not a regular file; refusing to modify it", hooksPath)
	}

	return gooseHookFileIsBeacons(hooksPath)
}

func gooseHookFileIsBeacons(path string) error {
	data, err := userfile.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("%s is not valid JSON; refusing to overwrite or remove a plugin file Beacon cannot verify as its own: %w", path, err)
	}
	for key := range raw {
		if key != "hooks" {
			return fmt.Errorf(
				"%s has top-level key %q that Beacon does not write; refusing to overwrite or remove a plugin file Beacon did not create",
				path, key)
		}
	}
	var file gooseHooksFile
	if err := json.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("%s has an unexpected hooks schema; refusing to overwrite or remove it: %w", path, err)
	}
	for eventName, rules := range file.Hooks {
		for _, rule := range rules {
			for _, action := range rule.Hooks {
				if (action.Type != "" && action.Type != "command") || !hookcmd.IsEndpointHook(action.Command, goosePlatform) {
					return fmt.Errorf(
						"%s already defines a hook on %s that Beacon did not write; Beacon owns the %s plugin directory, so it will not overwrite or remove it",
						path, eventName, goosePluginName)
				}
			}
		}
	}
	return nil
}

// removeGooseHooks removes Beacon's plugin hooks file and its enclosing `hooks/` and
// `beacon-endpoint/` directories only when Beacon owns them.
func removeGooseHooks(path string) (bool, error) {
	if _, err := userfile.Lstat(path); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := goosePluginDirIsBeacons(path); err != nil {
		return false, err
	}
	if !isGooseInstalledAt(path) {
		return false, nil
	}
	if err := userfile.Remove(path); err != nil {
		return false, err
	}
	hooksDir := filepath.Dir(path)
	pluginDir := filepath.Dir(hooksDir)
	removeGooseIgnorableEntries(hooksDir)
	_ = userfile.Remove(hooksDir)
	removeGooseIgnorableEntries(pluginDir)
	_ = userfile.Remove(pluginDir)
	return true, nil
}

// removeGooseIgnorableEntries deletes the OS and editor leftovers gooseIgnorableEntry accepts, so
// uninstall can remove a Beacon plugin directory that Finder or an editor wrote into.
func removeGooseIgnorableEntries(dir string) {
	entries, err := userfile.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if gooseIgnorableEntry(entry) {
			_ = userfile.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

func isGooseInstalledAt(path string) bool {
	data, err := userfile.ReadFile(path)
	if err != nil {
		return false
	}
	var file gooseHooksFile
	if err := json.Unmarshal(data, &file); err != nil {
		return false
	}
	for _, rules := range file.Hooks {
		for _, rule := range rules {
			for _, action := range rule.Hooks {
				if hookcmd.IsEndpointHook(action.Command, goosePlatform) {
					return true
				}
			}
		}
	}
	return false
}

// GoosePluginPath returns the hooks.json path Beacon manages inside its goose plugin directory.
func GoosePluginPath(level Level) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		// Pass an empty home and let GoosePluginPathForHome decide: project scope never needs
		// one, and user scope can still resolve when GOOSE_PATH_ROOT is an absolute path.
		return GoosePluginPathForHome("", level)
	}
	return GoosePluginPathForHome(home, level)
}

// GoosePluginPathForHome resolves Beacon's goose plugin hooks.json against a caller-supplied home
// directory, honoring an absolute GOOSE_PATH_ROOT at user scope and ignoring relative values,
// matching goose's own Paths::validated_path_root.
func GoosePluginPathForHome(home string, level Level) (string, error) {
	dir, err := goosePluginDirForHome(home, level)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, gooseHookDirName, gooseHookFileName), nil
}

func goosePluginDirForHome(home string, level Level) (string, error) {
	switch level {
	case "", LevelUser:
		if root := goosePathRoot(); root != "" {
			return filepath.Join(root, ".agents", "plugins", goosePluginName), nil
		}
		if home == "" {
			return "", fmt.Errorf("home directory is required to resolve the goose plugin path")
		}
		return filepath.Join(home, ".agents", "plugins", goosePluginName), nil
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".agents", "plugins", goosePluginName), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}

// gooseIgnorableEntry reports whether a directory entry is a regular file that an OS or an editor
// writes on its own: Finder's `.DS_Store` and `._*` AppleDouble files, Windows Explorer's
// `Thumbs.db` and `desktop.ini`, and editor or merge backups (`*~`, `*.bak`, `*.orig`, `*.swp`).
// None of them is part of an Open Plugins plugin, so their presence does not make a
// `beacon-endpoint/` directory someone else's.
func gooseIgnorableEntry(entry os.DirEntry) bool {
	if !entry.Type().IsRegular() {
		return false
	}
	name := entry.Name()
	switch name {
	case ".DS_Store", "Thumbs.db", "desktop.ini":
		return true
	}
	if strings.HasPrefix(name, "._") || strings.HasSuffix(name, "~") {
		return true
	}
	switch filepath.Ext(name) {
	case ".bak", ".orig", ".swp":
		return true
	}
	return false
}

// goosePathRoot returns GOOSE_PATH_ROOT when it is set to an absolute path, or "" otherwise.
// goose ignores empty and relative values rather than resolving them against the working directory.
func goosePathRoot() string {
	raw := os.Getenv(goosePathRootEnv)
	if raw == "" || !filepath.IsAbs(raw) {
		return ""
	}
	return filepath.Clean(raw)
}

// GooseConfigPathForHome returns the goose config.yaml path for a given home directory, honoring
// an absolute GOOSE_PATH_ROOT (`$GOOSE_PATH_ROOT/config/config.yaml`).
func GooseConfigPathForHome(home string) string {
	if root := goosePathRoot(); root != "" {
		return filepath.Join(root, "config", "config.yaml")
	}
	if home == "" {
		return ""
	}
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "Block", "goose", "config", "config.yaml")
		}
		return filepath.Join(home, "AppData", "Roaming", "Block", "goose", "config", "config.yaml")
	}
	return filepath.Join(home, ".config", "goose", "config.yaml")
}

func gooseUserSettingsPathForHome(home string) string {
	if root := goosePathRoot(); root != "" {
		return filepath.Join(root, ".config", "goose", "settings.json")
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "goose", "settings.json")
}

// goosePluginDisabled reports whether goose would skip the `beacon-endpoint` plugin because of
// `disabledPlugins` in settings.json (checked in goose's scope order: project local, project, user)
// or `plugins.<pluginDir>.enabled: false` in config.yaml.
func goosePluginDisabled(pluginDir string, level Level) (bool, string) {
	home, _ := os.UserHomeDir()

	// 1. Check config.yaml's `plugins` map keyed by the plugin root directory path.
	if configPath := GooseConfigPathForHome(home); configPath != "" {
		if goosePluginDisabledInConfigYAML(configPath, pluginDir) {
			return true, configPath
		}
	}

	// 2. Check Open Plugins settings files in goose's precedence order:
	// local (.config/goose/settings.local.json) -> project (.config/goose/settings.json) ->
	// user (~/.config/goose/settings.json or $GOOSE_PATH_ROOT/.config/goose/settings.json).
	var settingsPaths []string
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		settingsPaths = append(settingsPaths,
			filepath.Join(cwd, ".config", "goose", "settings.local.json"),
			filepath.Join(cwd, ".config", "goose", "settings.json"),
		)
	}
	if userSettings := gooseUserSettingsPathForHome(home); userSettings != "" {
		settingsPaths = append(settingsPaths, userSettings)
	}

	for _, settingsPath := range settingsPaths {
		disabled, enabled := readGoosePluginSetting(settingsPath, goosePluginName)
		if disabled {
			return true, settingsPath
		}
		if enabled {
			return false, ""
		}
	}
	return false, ""
}

func goosePluginDisabledInConfigYAML(configPath, pluginDir string) bool {
	data, err := userfile.ReadFile(configPath)
	if err != nil || len(strings.TrimSpace(string(data))) == 0 {
		return false
	}
	var doc struct {
		Plugins map[string]struct {
			Enabled *bool `yaml:"enabled"`
		} `yaml:"plugins"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return false
	}
	for key, entry := range doc.Plugins {
		if entry.Enabled != nil && !*entry.Enabled && sameGooseDir(key, pluginDir) {
			return true
		}
	}
	return false
}

func readGoosePluginSetting(path, pluginName string) (disabled, enabled bool) {
	data, err := userfile.ReadFile(path)
	if err != nil {
		return false, false
	}
	var settings struct {
		EnabledPlugins  []string `json:"enabledPlugins"`
		DisabledPlugins []string `json:"disabledPlugins"`
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		return false, false
	}
	for _, name := range settings.DisabledPlugins {
		if name == pluginName {
			return true, false
		}
	}
	for _, name := range settings.EnabledPlugins {
		if name == pluginName {
			return false, true
		}
	}
	return false, false
}

func gooseDirExists(path string) bool {
	info, err := userfile.Stat(path)
	return err == nil && info.IsDir()
}

func sameGooseDir(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	if infoA, errA := userfile.Stat(a); errA == nil {
		if infoB, errB := userfile.Stat(b); errB == nil && os.SameFile(infoA, infoB) {
			return true
		}
	}
	if evalA, errA := filepath.EvalSymlinks(a); errA == nil {
		if evalB, errB := filepath.EvalSymlinks(b); errB == nil && filepath.Clean(evalA) == filepath.Clean(evalB) {
			return true
		}
	}
	return false
}
