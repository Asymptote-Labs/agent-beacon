package harness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudeotel"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/codexsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/devinsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/integrations/cowork"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/rootexec"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/hermessession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tomledit"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
	toml "github.com/pelletier/go-toml/v2"
	"gopkg.in/yaml.v3"
)

type TelemetryStatus string

const (
	TelemetryEnabled       TelemetryStatus = "enabled"
	TelemetryDisabled      TelemetryStatus = "disabled"
	TelemetryMissing       TelemetryStatus = "missing"
	TelemetryMisconfigured TelemetryStatus = "misconfigured"
)

type Harness struct {
	Name            string          `json:"name"`
	DisplayName     string          `json:"display_name"`
	Detected        bool            `json:"detected"`
	Version         string          `json:"version,omitempty"`
	ExecutablePath  string          `json:"executable_path,omitempty"`
	ConfigPath      string          `json:"config_path,omitempty"`
	TelemetryStatus TelemetryStatus `json:"telemetry_status"`
	Capability      string          `json:"capability,omitempty"`
	Message         string          `json:"message,omitempty"`
}

// known is the detection row of a runtime in Beacon's harness registry, named as the registry names
// it, so the endpoint shows a runtime under the same name and title as every other reader.
func known(name, capability string) Harness {
	return Harness{Name: name, DisplayName: asymptoteobserve.HarnessDisplayName(name), Capability: capability}
}

type ConfigureOptions struct {
	Endpoint string
	UserMode bool
	// CaptureModelContext has Claude Code log its API bodies so the collector can keep the context
	// Claude Code gives the model that no other event reports: the pages WebFetch fetches and the
	// MCP tool descriptions the model is shown.
	// Off removes an inline setting a previous install wrote.
	CaptureModelContext bool
	// OmitContent is --runtime-telemetry-content metadata: Claude Code exports no prompt text or tool
	// details and Codex no prompt text. It wins over CaptureModelContext, whose API bodies hold the
	// whole conversation. Off writes them on again.
	OmitContent bool
	// MetricsTemporality replaces the delta temporality Claude Code is asked for ("cumulative");
	// empty keeps delta.
	MetricsTemporality string
	// CodexGRPC has ConfigureCodex write otlp-grpc exporters, Endpoint then being the collector's
	// gRPC address, instead of otlp-http to its HTTP one (endpointconfig.CodexOTLPGRPC).
	CodexGRPC bool
}

type ValidationResult struct {
	Harness string          `json:"harness"`
	Status  TelemetryStatus `json:"status"`
	Message string          `json:"message"`
}

func DiscoverAll() []Harness {
	return []Harness{
		DiscoverClaude(),
		DiscoverCodex(),
		DiscoverGemini(),
		DiscoverAntigravity(),
		DiscoverCopilotCLI(),
		DiscoverOpenCode(),
		DiscoverKilo(),
		DiscoverCline(),
		DiscoverPi(),
		DiscoverOmp(),
		DiscoverOpenClaw(),
		DiscoverGrok(),
		DiscoverPrime(),
		DiscoverOmo(),
		DiscoverAmp(),
		DiscoverFx(),
		DiscoverZed(),
		DiscoverWarp(),
		DiscoverDsh(),
		DiscoverQwen(),
		DiscoverKimi(),
		DiscoverCortex(),
		DiscoverAuggie(),
		DiscoverVibe(),
		DiscoverJunie(),
		DiscoverCrush(),
		DiscoverKiro(),
		DiscoverGoose(),
		DiscoverMuse(),
		DiscoverOpenHands(),
		DiscoverHermes(),
		DiscoverFactory(),
		DiscoverVSCode(),
		DiscoverCursor(),
		DiscoverDevin(),
		DiscoverDevinDesktop(),
		DiscoverClaudeCowork(),
	}
}

func DiscoverAntigravity() Harness {
	h := known(asymptoteobserve.HarnessAntigravityCLI, "hooks")
	detectExecutable(&h, "antigravity", "antigravity-cli", "agy")
	home, _ := os.UserHomeDir()
	userConfig := filepath.Join(home, ".gemini", "config", "hooks.json")
	projectConfig := filepath.Join(".agents", "hooks.json")
	h.ConfigPath = userConfig
	level := hooks.LevelUser
	if fileExists(projectConfig) {
		h.ConfigPath = projectConfig
		level = hooks.LevelProject
	}
	if !h.Detected && (dirExists(filepath.Join(home, ".gemini", "config")) || dirExists(".agents")) {
		h.Detected = true
	}
	if fileExists(h.ConfigPath) {
		status, msg := antigravityStatus(h.ConfigPath, level)
		h.TelemetryStatus = status
		h.Message = msg
	} else {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Antigravity hooks.json was not found"
	}
	return h
}

func DiscoverClaude() Harness {
	h := known(asymptoteobserve.HarnessClaudeCode, "otel_env")
	detectExecutable(&h, "claude")
	home, _ := os.UserHomeDir()
	// The settings ConfigureClaude writes, which in an Orca pane are the user's own rather than the
	// profile copy Orca rebuilds; detection still counts the directory Claude Code runs with.
	configDir, _ := claudesession.InstallConfigDir(home)
	runtimeDir := claudesession.ConfigDir(home)
	userConfig := ""
	if configDir != "" {
		userConfig = filepath.Join(configDir, "settings.json")
	}
	managedConfig := "/Library/Application Support/ClaudeCode/managed-settings.json"
	if fileExists(managedConfig) {
		h.ConfigPath = managedConfig
		status, msg := claudeStatus(managedConfig)
		h.TelemetryStatus = status
		h.Message = msg
	} else if userConfig != "" && fileExists(userConfig) {
		h.ConfigPath = userConfig
		status, msg := claudeStatus(userConfig)
		h.TelemetryStatus = status
		h.Message = msg
	} else {
		h.ConfigPath = userConfig
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Claude settings file was not found"
	}
	if !h.Detected && ((configDir != "" && dirExists(configDir)) || (runtimeDir != "" && dirExists(runtimeDir))) {
		h.Detected = true
	}
	return h
}

func DiscoverCodex() Harness {
	h := known(asymptoteobserve.HarnessCodexCLI, "otel_config")
	detectExecutable(&h, "codex")
	home, _ := os.UserHomeDir()
	// The config ConfigureCodex writes: in an Orca pane, the user's own home.
	dir, _, err := codexsession.InstallHomeDir(home)
	if err != nil {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Codex home directory could not be resolved: " + err.Error()
		return h
	}
	h.ConfigPath = filepath.Join(dir, "config.toml")
	if fileExists(h.ConfigPath) {
		status, msg := codexStatus(h.ConfigPath)
		h.TelemetryStatus = status
		h.Message = msg
	} else {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Codex config file was not found"
	}
	return h
}

func DiscoverFactory() Harness {
	h := known(asymptoteobserve.HarnessFactory, "otel_env")
	detectExecutable(&h, "droid")
	home, _ := os.UserHomeDir()
	h.ConfigPath = factoryProfilePath(home)
	if fileExists(h.ConfigPath) {
		status, msg := factoryStatus(h.ConfigPath)
		h.TelemetryStatus = status
		h.Message = msg
	} else {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Factory Droid telemetry is configured by the launch environment; set OTEL_TELEMETRY_ENDPOINT to the local OTLP HTTP receiver"
	}
	return h
}

func DiscoverOpenCode() Harness {
	h := known(asymptoteobserve.HarnessOpenCode, "plugin")
	detectExecutable(&h, "opencode")
	home, _ := os.UserHomeDir()
	configDir, dirErr := hooks.OpenCodeConfigDir(home)
	pluginPath := filepath.Join(configDir, "plugins", "beacon.ts")
	if dirErr != nil {
		pluginPath = filepath.Join(".config", "opencode", "plugins", "beacon.ts")
	}
	h.ConfigPath = pluginPath
	if !h.Detected && dirErr == nil && dirExists(configDir) {
		h.Detected = true
	}
	if fileExists(pluginPath) {
		data, _ := os.ReadFile(pluginPath)
		if strings.Contains(string(data), "beacon-managed-opencode-plugin:v1") {
			h.TelemetryStatus = TelemetryEnabled
			h.Message = "Beacon opencode plugin is configured"
		} else {
			h.TelemetryStatus = TelemetryDisabled
			h.Message = "opencode plugin file exists but Beacon endpoint plugin was not found"
		}
	} else {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Beacon opencode plugin was not found"
	}
	return h
}

// DiscoverCline reports whether Cline is present and whether Beacon's plugin is installed for it.
//
// Unlike every other hook runtime, Cline cannot be found by looking for an executable. It runs as a
// VS Code extension, a JetBrains plugin, and a CLI over one agent core, and the two IDE hosts ship
// no `cline` binary at all -- so a binary probe reports "not detected" on the majority of real
// installs. The ~/.cline directory is what every host shares, and the CLI binary is treated as an
// extra signal rather than the deciding one.
func DiscoverCline() Harness {
	h := known(asymptoteobserve.HarnessCline, "plugin")
	detectExecutable(&h, "cline")
	// The guard below is the point: Cline's project install is ".cline/plugins/beacon.ts", the user
	// layout with the home prefix removed, so an unresolved home directory does not merely produce a
	// useless path -- it produces exactly the path a project install occupies. Discovery would read
	// a repository's own plugin and report Cline detected with telemetry enabled for the machine, on
	// the strength of a file in whatever directory the command ran from. DiscoverPi guards the same
	// way.
	//
	// The path comes from the installer rather than being rebuilt here so there is one definition of
	// where the plugin lives; two copies is how discovery comes to report on a file the installer
	// does not write.
	pluginPath, err := hooks.ClinePluginPath(hooks.LevelUser)
	if err != nil {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Cline plugin directory could not be resolved: " + err.Error()
		return h
	}
	h.ConfigPath = pluginPath
	if !h.Detected && dirExists(filepath.Dir(filepath.Dir(pluginPath))) {
		h.Detected = true
	}
	if fileExists(pluginPath) {
		data, _ := os.ReadFile(pluginPath)
		if strings.Contains(string(data), "beacon-managed-cline-plugin:v1") {
			h.TelemetryStatus = TelemetryEnabled
			h.Message = "Beacon Cline plugin is configured"
		} else {
			h.TelemetryStatus = TelemetryDisabled
			h.Message = "Cline plugin file exists but Beacon endpoint plugin was not found"
		}
	} else {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Beacon Cline plugin was not found"
	}
	return h
}

func DiscoverHermes() Harness {
	h := known(asymptoteobserve.HarnessHermes, "hooks")
	detectExecutable(&h, "hermes")
	home, _ := os.UserHomeDir()
	dir, err := hermessession.HomeDir(home)
	if err != nil {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Hermes home directory could not be resolved: " + err.Error()
		return h
	}
	h.ConfigPath = filepath.Join(dir, "config.yaml")
	if !h.Detected && dirExists(dir) {
		h.Detected = true
	}
	if fileExists(h.ConfigPath) {
		status, msg := hermesStatus(h.ConfigPath)
		h.TelemetryStatus = status
		h.Message = msg
	} else {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Hermes config.yaml was not found"
	}
	return h
}

func DiscoverCursor() Harness {
	h := known(asymptoteobserve.HarnessCursor, "hooks")
	detectExecutable(&h, "cursor")
	home, _ := os.UserHomeDir()
	h.ConfigPath = filepath.Join(home, ".cursor", "hooks.json")
	if !h.Detected && dirExists(filepath.Join(home, ".cursor")) {
		h.Detected = true
	}
	userHooksExist := fileExists(h.ConfigPath)
	if userHooksExist {
		data, _ := os.ReadFile(h.ConfigPath)
		if configured, _ := hooks.ConfigHasEndpointHook(data, "cursor"); configured {
			h.TelemetryStatus = TelemetryEnabled
			h.Message = "Cursor endpoint hooks are configured"
			return h
		}
	}
	if managed := hooks.CursorManagedHookStatus(); managed.Installed {
		h.ConfigPath = managed.HooksJSONPath
		h.TelemetryStatus = TelemetryEnabled
		h.Message = "Cursor managed enterprise hooks are configured"
		return h
	}
	if userHooksExist {
		h.TelemetryStatus = TelemetryDisabled
		h.Message = "Cursor hooks exist but endpoint hooks were not found"
	} else {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Cursor hooks.json was not found"
	}
	return h
}

// devinDesktopAppPath is the macOS Devin Desktop application bundle. Tests override it so host
// installations do not bleed into isolated discovery checks.
var devinDesktopAppPath = "/Applications/Devin.app"

func DiscoverDevin() Harness {
	h := known(asymptoteobserve.HarnessDevinCLI, "hooks")
	detectExecutable(&h, "devin")
	home, _ := os.UserHomeDir()
	userConfig := filepath.Join(home, ".config", "devin", "config.json")
	projectConfig := filepath.Join(".devin", "hooks.v1.json")
	h.ConfigPath = userConfig
	if fileExists(projectConfig) {
		h.ConfigPath = projectConfig
	}
	if !h.Detected && (dirExists(filepath.Join(home, ".config", "devin")) || dirExists(".devin")) {
		h.Detected = true
	}
	// Devin Desktop 3.16+ runs Devin Local via its bundled Devin CLI binary and loads user hooks
	// from ~/.config/devin/config.json, so detecting Devin Desktop here lets `beacon endpoint install`
	// wire devin-cli hooks on Desktop-only machines before a first session creates ~/.config/devin.
	bundledCLI := filepath.Join(devinDesktopAppPath, "Contents", "Resources", "app", "extensions", "windsurf", "devin", "bin", "devin")
	if fileExists(bundledCLI) {
		h.Detected = true
		if h.ExecutablePath == "" {
			h.ExecutablePath = bundledCLI
		}
	} else if !h.Detected && (fileExists(filepath.Join(devinDesktopAppPath, "Contents", "Info.plist")) || dirExists(filepath.Join(home, "Library", "Application Support", "Devin"))) {
		h.Detected = true
	}
	if dbPath := devinsession.DefaultDBPath(); fileExists(dbPath) {
		h.Detected = true
		h.Message = fmt.Sprintf(" Session history found at %s; read it with beacon endpoint devin sync.", dbPath)
	}
	if fileExists(h.ConfigPath) {
		status, msg := devinStatus(h.ConfigPath, "devin", "devin-cli")
		h.TelemetryStatus = status
		h.Message = msg + h.Message
	} else {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Devin CLI endpoint hooks were not found" + h.Message
	}
	return h
}

func DiscoverDevinDesktop() Harness {
	h := known(asymptoteobserve.HarnessDevinDesktop, "hooks")
	home, _ := os.UserHomeDir()
	appSupport := filepath.Join(home, "Library", "Application Support", "Devin")
	appPath := devinDesktopAppPath
	if dirExists(appSupport) {
		h.Detected = true
		h.ExecutablePath = appSupport
	}
	if fileExists(filepath.Join(appPath, "Contents", "Info.plist")) {
		h.Detected = true
		h.ExecutablePath = appPath
	}
	userConfig := filepath.Join(home, ".codeium", "windsurf", "hooks.json")
	projectConfig := filepath.Join(".windsurf", "hooks.json")
	h.ConfigPath = userConfig
	if fileExists(projectConfig) {
		h.ConfigPath = projectConfig
	}
	if !h.Detected && (dirExists(filepath.Join(home, ".codeium", "windsurf")) || dirExists(".windsurf")) {
		h.Detected = true
	}
	if fileExists(h.ConfigPath) {
		status, msg := windsurfCascadeStatus(h.ConfigPath, "devin-desktop")
		h.TelemetryStatus = status
		if status == TelemetryEnabled {
			h.Message = msg + "; generate a Devin Desktop event and check the Beacon runtime log to validate hook execution"
		} else {
			h.Message = msg
		}
	} else {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Devin Desktop Cascade/Windsurf hooks.json was not found"
	}
	return h
}

func DiscoverClaudeCowork() Harness {
	h := known(asymptoteobserve.HarnessClaudeCowork, "admin_otel")
	// Detection asks the cowork package where Claude Desktop lives, rather than keeping a second copy
	// of that list here. The two answers were allowed to drift and did: this one knew only the macOS
	// path, so a Windows machine with Claude Desktop installed reported it as absent -- and an operator
	// could not tell that from a machine that genuinely does not have it.
	for _, path := range cowork.DesktopPathsForOS(runtime.GOOS) {
		if dirExists(path) {
			h.Detected = true
			h.ExecutablePath = path
			break
		}
	}
	h.TelemetryStatus = TelemetryMissing
	h.Message = "Claude Cowork telemetry is configured in Claude organization settings"
	return h
}

func ConfigureClaude(opts ConfigureOptions) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir, _ := claudesession.InstallConfigDir(home)
	path := filepath.Join(dir, "settings.json")
	settings, err := readSettingsForUpdate("Claude", path)
	if err != nil {
		return "", err
	}
	env, _ := settings["env"].(map[string]interface{})
	if env == nil {
		env = map[string]interface{}{}
	}
	// Claude Code runs with the user's shell environment, and a value in settings.json replaces the
	// same variable from there. The routing a session would otherwise get is both, as far as Beacon
	// can see the shell from here.
	caller := map[string]string{}
	for _, entry := range os.Environ() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			caller[key] = value
		}
	}
	for key, value := range env {
		caller[key] = fmt.Sprint(value)
	}
	want := claudeotel.OTLPEnv(opts.Endpoint, caller)
	if opts.OmitContent {
		claudeotel.OmitContent(want)
		opts.CaptureModelContext = false
	}
	for key, value := range want {
		env[key] = value
	}
	if opts.MetricsTemporality != "" {
		env[claudeotel.MetricsTemporalityKey] = opts.MetricsTemporality
	}
	// Inline API bodies carry the page WebFetch sends to its summarizer model and the
	// MCP tool definitions the model is shown, the only place Claude Code reports
	// either, and also the system prompt and the whole conversation. The collector's
	// claude_api_body processor keeps only that context, but Claude Code is asked for
	// them only on opt-in. Neither branch overrides 0, file:<dir> or a user's own
	// limit; without the opt-in an inline value goes, so opting out works.
	rawBodies, configured := env["OTEL_LOG_RAW_API_BODIES"]
	switch {
	case opts.CaptureModelContext && !configured:
		env["OTEL_LOG_RAW_API_BODIES"] = "1"
	case !opts.CaptureModelContext && claudeotel.InlineRawBodies(fmt.Sprint(rawBodies)):
		delete(env, "OTEL_LOG_RAW_API_BODIES")
	}
	contentLimit, limited := env["CLAUDE_CODE_OTEL_CONTENT_MAX_LENGTH"]
	switch {
	case opts.CaptureModelContext && !limited && claudeotel.InlineRawBodies(fmt.Sprint(env["OTEL_LOG_RAW_API_BODIES"])):
		env["CLAUDE_CODE_OTEL_CONTENT_MAX_LENGTH"] = claudeotel.ModelContextContentLimit
	case !opts.CaptureModelContext && fmt.Sprint(contentLimit) == claudeotel.ModelContextContentLimit:
		delete(env, "CLAUDE_CODE_OTEL_CONTENT_MAX_LENGTH")
	}
	settings["env"] = env
	if err := userfile.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return "", err
	}
	if err := userfile.WriteFile(path, data, 0600); err != nil {
		return path, err
	}
	recordWrittenContent(home, "claude", opts.Endpoint, opts.OmitContent)
	return path, nil
}

func ConfigureCodex(opts ConfigureOptions) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir, _, err := codexsession.InstallHomeDir(home)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "config.toml")
	var existing string
	if data, err := userfile.ReadFile(path); err == nil {
		existing = string(data)
		if err := backup(path, data); err != nil {
			return "", err
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	updated := mergeCodexOTELBlock(existing, codexOTELBlock(opts.Endpoint, !opts.OmitContent, opts.CodexGRPC))
	if err := userfile.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return "", err
	}
	if err := userfile.WriteFile(path, []byte(updated), 0600); err != nil {
		return path, err
	}
	recordWrittenContent(home, "codex", opts.Endpoint, opts.OmitContent)
	recordWrittenCodexOTEL(home, updated)
	return path, nil
}

// writtenCodexOTELPath records the digest of the [otel] table Beacon last wrote into this person's
// config.toml, so a refresh can tell its own table from one an administrator pushed.
func writtenCodexOTELPath(home string) string {
	return filepath.Join(home, ".beacon", "endpoint", "state", "codex-otel-written.json")
}

// codexOTELDigest is the digest of a config.toml's decoded [otel] table, "" when the text does not
// parse or has none. It is taken over the decoded table, so formatting does not change it.
func codexOTELDigest(text string) string {
	var doc map[string]any
	if err := toml.Unmarshal([]byte(text), &doc); err != nil {
		return ""
	}
	otel, ok := doc["otel"].(map[string]any)
	if !ok {
		return ""
	}
	data, err := json.Marshal(otel)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// recordWrittenCodexOTEL notes the [otel] table just written into config.toml. Like
// recordWrittenContent it writes nothing as root on macOS and Linux, and a record that cannot be
// written costs only that the refresh leaves the file to the next install or repair.
func recordWrittenCodexOTEL(home, text string) {
	if userfile.Privileged() && runtime.GOOS != "windows" {
		return
	}
	digest := codexOTELDigest(text)
	if digest == "" {
		return
	}
	data, err := json.Marshal(map[string]string{"sha256": digest})
	if err != nil {
		return
	}
	path := writtenCodexOTELPath(home)
	if err := userfile.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return
	}
	_ = userfile.WriteFile(path, data, 0600)
}

// WrittenCodexOTELIsBeacons reports whether the [otel] table in this person's config.toml is the
// one Beacon last wrote there, as recorded by ConfigureCodex. False when there is no record (an
// earlier release wrote none) or the table has changed since, whoever changed it.
func WrittenCodexOTELIsBeacons() bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	recordData, err := userfile.ReadFileLimit(writtenCodexOTELPath(home), 4096)
	if err != nil {
		return false
	}
	var record map[string]string
	if json.Unmarshal(recordData, &record) != nil || record["sha256"] == "" {
		return false
	}
	path := writtenSettingsPath("codex")
	if path == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return codexOTELDigest(string(data)) == record["sha256"]
}

// writtenContentPath records, per runtime and per collector endpoint, the content setting Beacon
// last wrote into this person's own settings, so a later switch back to full content rewrites only
// files that endpoint itself turned content off in, never a person's own opt-out or another
// endpoint's choice (a user-mode endpoint beside a system one).
func writtenContentPath(home string) string {
	return filepath.Join(home, ".beacon", "endpoint", "state", "runtime-telemetry-content.json")
}

// recordWrittenContent notes the content setting just written for target through endpoint. A record
// that cannot be written is left as it was: the cost is that a later switch back to full content
// does not reach this file until the next install or repair, never that a person's opt-out is
// undone. Root on macOS and Linux writes none: userfile keeps the owner of nothing it creates, so
// the record and any missing ~/.beacon folders would be root's, closed to the person. The
// per-person setup runs as each person and records there.
func recordWrittenContent(home, target, endpoint string, omitContent bool) {
	if userfile.Privileged() && runtime.GOOS != "windows" {
		return
	}
	key := writtenContentKey(target, endpoint)
	path := writtenContentPath(home)
	record := map[string]string{}
	if data, err := userfile.ReadFileLimit(path, 4096); err == nil {
		_ = json.Unmarshal(data, &record)
	}
	mode := "full"
	if omitContent {
		mode = "metadata"
	}
	if record[key] == mode {
		return
	}
	record[key] = mode
	data, err := json.Marshal(record)
	if err != nil {
		return
	}
	if err := userfile.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return
	}
	_ = userfile.WriteFile(path, data, 0600)
}

// writtenContentKey names target's record for the collector at endpoint.
func writtenContentKey(target, endpoint string) string {
	return target + " " + strings.TrimRight(strings.TrimSpace(endpoint), "/")
}

// WrittenContentWasMetadata reports whether Beacon's last write of target's settings for this
// person, through the collector at endpoint, turned content off.
func WrittenContentWasMetadata(target, endpoint string) bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	data, err := userfile.ReadFileLimit(writtenContentPath(home), 4096)
	if err != nil {
		return false
	}
	record := map[string]string{}
	if json.Unmarshal(data, &record) != nil {
		return false
	}
	return record[writtenContentKey(target, endpoint)] == "metadata"
}

// WrittenEndpoint is the collector endpoint the file Beacon writes for target ("claude" or "codex")
// sends to, or "" when it names none.
func WrittenEndpoint(target string) string {
	switch target {
	case "claude":
		return WrittenClaudeEnv()["OTEL_EXPORTER_OTLP_ENDPOINT"]
	case "codex":
		return codexExporterEndpoint(WrittenCodexOTEL())
	}
	return ""
}

// SameEndpoint reports whether two collector endpoints are the same, ignoring a trailing slash.
func SameEndpoint(a, b string) bool {
	return strings.TrimRight(strings.TrimSpace(a), "/") == strings.TrimRight(strings.TrimSpace(b), "/")
}

// WrittenTelemetryStatus is the telemetry status of the file ConfigureClaude, ConfigureCodex,
// ConfigureGemini, ConfigureVSCode or ConfigureCopilotCLI writes for target ("claude", "codex",
// "gemini", "vscode" or "copilot"), which is not always the file discovery reports: a Claude Code
// managed-settings.json, when one exists, is what discovery reads, and writing the user's settings
// never changes it. A caller deciding whether a write is still needed asks this, so a write that
// has been made counts as made. False for any other target.
func WrittenTelemetryStatus(target string, expectedEndpoint ...string) (TelemetryStatus, bool) {
	home, err := os.UserHomeDir()
	if err != nil {
		return TelemetryMissing, true
	}
	var path string
	var status func(string) (TelemetryStatus, string)
	switch target {
	case "claude":
		dir, _ := claudesession.InstallConfigDir(home)
		path, status = filepath.Join(dir, "settings.json"), claudeStatus
	case "codex":
		dir, _, err := codexsession.InstallHomeDir(home)
		if err != nil {
			return TelemetryMissing, true
		}
		path, status = filepath.Join(dir, "config.toml"), codexStatus
	case "gemini":
		path, status = GeminiSettingsPath(home), geminiStatus
	case "copilot":
		expected := asymptoteobserve.FirstNonEmpty(expectedEndpoint...)
		profilePath, skipReason := copilotPrimaryProfilePath(home)
		if copilotGOOS == "windows" || skipReason != "" {
			env := copilotEnvFromProcess()
			if !env.configured() {
				return TelemetryMissing, true
			}
			got, _ := copilotStatusFromEnv(env, expected)
			if got == TelemetryEnabled && !copilotSettingsCaptureContentEnabled() {
				return TelemetryDisabled, true
			}
			return got, true
		}
		if !fileExists(profilePath) {
			return TelemetryMissing, true
		}
		got, _ := copilotStatus(profilePath, expected)
		if got == TelemetryEnabled && !copilotSettingsCaptureContentEnabled() {
			return TelemetryDisabled, true
		}
		return got, true
	case "vscode":
		p, err := VSCodeUserSettingsPath()
		if err != nil {
			return TelemetryMissing, true
		}
		expected := asymptoteobserve.FirstNonEmpty(expectedEndpoint...)
		path, status = p, func(filePath string) (TelemetryStatus, string) {
			return VSCodeOTelStatus(filePath, expected)
		}
	default:
		return "", false
	}
	if !fileExists(path) {
		return TelemetryMissing, true
	}
	got, _ := status(path)
	return got, true
}

// writtenSettingsPath is the file ConfigureClaude ("claude") or ConfigureCodex ("codex") writes,
// the same file WrittenTelemetryStatus reads; "" when it cannot be named.
func writtenSettingsPath(target string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	switch target {
	case "claude":
		dir, _ := claudesession.InstallConfigDir(home)
		return filepath.Join(dir, "settings.json")
	case "codex":
		dir, _, err := codexsession.InstallHomeDir(home)
		if err != nil {
			return ""
		}
		return filepath.Join(dir, "config.toml")
	}
	return ""
}

// WrittenClaudeEnv is the env object of the settings file ConfigureClaude writes, each value as
// text; nil when the file is missing or unreadable. A caller deciding whether a write is still
// needed compares the values it would write with these.
func WrittenClaudeEnv() map[string]string {
	path := writtenSettingsPath("claude")
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	settings, err := decodeSettings("Claude", path, data)
	if err != nil {
		return nil
	}
	env, _ := settings["env"].(map[string]interface{})
	out := make(map[string]string, len(env))
	for key, value := range env {
		out[key] = fmt.Sprint(value)
	}
	return out
}

// WrittenCodexOTEL is the [otel] table of the config.toml ConfigureCodex writes, as decoded; nil
// when the file is missing, does not parse, or has no such table.
func WrittenCodexOTEL() map[string]any {
	path := writtenSettingsPath("codex")
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil
	}
	otel, _ := doc["otel"].(map[string]any)
	return otel
}

func ValidateConfigured(endpoint string) []ValidationResult {
	claude := DiscoverClaude()
	codex := DiscoverCodex()
	gemini := DiscoverGemini()
	copilot := discoverCopilotCLI(endpoint)
	factory := DiscoverFactory()
	vscode := discoverVSCode(endpoint)
	return []ValidationResult{
		{
			Harness: claude.Name,
			Status:  claude.TelemetryStatus,
			Message: validateEndpointMessage(claude.TelemetryStatus, claude.Message, endpoint),
		},
		{
			Harness: codex.Name,
			Status:  codex.TelemetryStatus,
			Message: validateEndpointMessage(codex.TelemetryStatus, codex.Message, endpoint),
		},
		{
			Harness: gemini.Name,
			Status:  gemini.TelemetryStatus,
			Message: validateEndpointMessage(gemini.TelemetryStatus, gemini.Message, endpoint),
		},
		{
			Harness: copilot.Name,
			Status:  copilot.TelemetryStatus,
			Message: validateEndpointMessage(copilot.TelemetryStatus, copilot.Message, endpoint),
		},
		{
			Harness: factory.Name,
			Status:  factory.TelemetryStatus,
			Message: validateEndpointMessage(factory.TelemetryStatus, factory.Message, endpoint),
		},
		{
			Harness: vscode.Name,
			Status:  vscode.TelemetryStatus,
			Message: validateEndpointMessage(vscode.TelemetryStatus, vscode.Message, endpoint),
		},
	}
}

func mergeCodexOTEL(existing, endpoint string) string {
	return mergeCodexOTELBlock(existing, codexOTELBlock(endpoint, true, false))
}

// mergeCodexOTELBlock replaces every [otel] and [otel.*] table with block's lines, appended at the
// end of the document.
func mergeCodexOTELBlock(existing string, block []string) string {
	eol := tomledit.LineEnding(existing, "\n")
	stripped, _ := tomledit.RemoveTable(existing, "otel")
	return tomledit.Append(stripped, strings.Join(block, eol)+eol, eol)
}

// codexOTELBlock is Beacon's [otel] table for a person's config.toml, sending to the collector at
// endpoint (scheme, host and port). By default it is OTLP/HTTP, to the HTTP receiver, because Codex
// deep-merges `-c` overrides into config.toml table by table: over an `otlp-grpc` table, a
// wrapper's `-c otel.exporter.otlp-http...` leaves both exporter kinds and Codex refuses the
// config, while over `otlp-http` the same override replaces Beacon's values. grpc writes otlp-grpc
// to the gRPC receiver instead, for wrappers that override that kind. Codex does not derive a
// trace URL from a /v1/logs one, so each HTTP exporter names its own path.
func codexOTELBlock(endpoint string, logUserPrompt, grpc bool) []string {
	base := strings.TrimRight(endpoint, "/")
	if grpc {
		return []string{
			"[otel]",
			"environment = \"dev\"",
			fmt.Sprintf("log_user_prompt = %t", logUserPrompt),
			"",
			"[otel.exporter.\"otlp-grpc\"]",
			fmt.Sprintf("endpoint = %q", base),
			"",
			"[otel.trace_exporter.\"otlp-grpc\"]",
			fmt.Sprintf("endpoint = %q", base),
		}
	}
	return []string{
		"[otel]",
		"environment = \"dev\"",
		fmt.Sprintf("log_user_prompt = %t", logUserPrompt),
		"",
		"[otel.exporter.\"otlp-http\"]",
		fmt.Sprintf("endpoint = %q", base+codexLogsPath),
		"protocol = \"binary\"",
		"",
		// Codex's completed-turn trace carries thread, turn, model, and token
		// fields together. The histogram exporter omits thread identity, so
		// Beacon uses traces as the one live source and avoids double-counting
		// the same turn through both channels.
		"[otel.trace_exporter.\"otlp-http\"]",
		fmt.Sprintf("endpoint = %q", base+codexTracesPath),
		"protocol = \"binary\"",
	}
}

const (
	codexLogsPath   = "/v1/logs"
	codexTracesPath = "/v1/traces"
)

// codexExporterEndpoint is the collector endpoint an [otel] table's log exporter sends to: an
// `otlp-http` endpoint without its /v1/logs path, or an `otlp-grpc` one (what Beacon wrote before
// it switched to OTLP/HTTP) as written; "" when it names neither.
func codexExporterEndpoint(otel map[string]any) string {
	exporter, _ := otel["exporter"].(map[string]any)
	if http, ok := exporter["otlp-http"].(map[string]any); ok {
		endpoint, _ := http["endpoint"].(string)
		return strings.TrimSuffix(strings.TrimRight(endpoint, "/"), codexLogsPath)
	}
	grpc, _ := exporter["otlp-grpc"].(map[string]any)
	endpoint, _ := grpc["endpoint"].(string)
	return endpoint
}

func claudeStatus(path string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return TelemetryMissing, err.Error()
	}
	settings, err := decodeSettings("Claude", path, data)
	if err != nil {
		return TelemetryMisconfigured, err.Error()
	}
	env, _ := settings["env"].(map[string]interface{})
	if env == nil {
		return TelemetryDisabled, "Claude telemetry env is missing"
	}
	if fmt.Sprint(env["CLAUDE_CODE_ENABLE_TELEMETRY"]) != "1" {
		return TelemetryDisabled, "CLAUDE_CODE_ENABLE_TELEMETRY is not enabled"
	}
	if !localOTLPEndpoint(env["OTEL_EXPORTER_OTLP_ENDPOINT"]) {
		return TelemetryMisconfigured, "OTLP endpoint does not point to localhost"
	}
	for _, key := range claudeotel.RedirectKeys() {
		if value, set := env[key]; set && strings.TrimSpace(fmt.Sprint(value)) != "" && !localOTLPEndpoint(value) {
			return TelemetryMisconfigured, key + " sends Claude telemetry away from localhost"
		}
	}
	return TelemetryEnabled, "Claude telemetry is configured for local OTLP"
}

// WrittenValuesMatch reports whether the settings file Beacon writes for target holds each of want's
// values, so a change to a setting Beacon chooses (Claude Code's metrics temporality) counts as not
// yet written. Only Claude Code's env is compared; any other target, or an empty want, matches. A
// file whose OTLP endpoint is not endpoint was written by another Beacon endpoint on this machine
// (a user-mode endpoint beside a system one) and matches too, so the two never rewrite each other's
// choice on every refresh.
func WrittenValuesMatch(target, endpoint string, want map[string]string) bool {
	if len(want) == 0 || target != "claude" {
		return true
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	dir, _ := claudesession.InstallConfigDir(home)
	path := filepath.Join(dir, "settings.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	settings, err := decodeSettings("Claude", path, data)
	if err != nil {
		return false
	}
	env, _ := settings["env"].(map[string]interface{})
	if written := fmt.Sprint(env["OTEL_EXPORTER_OTLP_ENDPOINT"]); strings.TrimRight(written, "/") != strings.TrimRight(endpoint, "/") {
		return true
	}
	for key, value := range want {
		got, ok := env[key]
		if !ok || fmt.Sprint(got) != value {
			return false
		}
	}
	return true
}

func localOTLPEndpoint(value interface{}) bool {
	endpoint := fmt.Sprint(value)
	return strings.Contains(endpoint, "127.0.0.1") || strings.Contains(endpoint, "localhost")
}

func codexStatus(path string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return TelemetryMissing, err.Error()
	}
	text := string(data)
	if !strings.Contains(text, "[otel]") {
		return TelemetryDisabled, "Codex [otel] config is missing"
	}
	if !strings.Contains(text, "otlp-grpc") && !strings.Contains(text, "otlp-http") {
		return TelemetryDisabled, "Codex OTEL exporter is not configured"
	}
	if !strings.Contains(text, "127.0.0.1") && !strings.Contains(text, "localhost") {
		return TelemetryMisconfigured, "Codex OTLP endpoint does not point to localhost"
	}
	return TelemetryEnabled, "Codex telemetry is configured for local OTLP"
}

func factoryStatus(path string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return TelemetryMissing, err.Error()
	}
	text := string(data)
	endpoint := shellExportValue(text, "OTEL_TELEMETRY_ENDPOINT")
	if endpoint == "" {
		return TelemetryDisabled, "Factory Droid OTEL_TELEMETRY_ENDPOINT is not configured"
	}
	if !strings.Contains(endpoint, "127.0.0.1") && !strings.Contains(endpoint, "localhost") {
		return TelemetryMisconfigured, "Factory Droid OTEL endpoint does not point to localhost"
	}
	return TelemetryEnabled, "Factory Droid telemetry is configured for local OTLP HTTP"
}

func devinStatus(path string, platforms ...string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return TelemetryMissing, err.Error()
	}
	if hasBeaconDevinHooks, err := hasBeaconDevinHooks(data, platforms...); err != nil {
		return TelemetryMisconfigured, "Devin hooks JSON is invalid"
	} else if hasBeaconDevinHooks {
		return TelemetryEnabled, "Devin endpoint hooks are configured"
	}
	return TelemetryDisabled, "Devin hooks exist but endpoint hooks were not found"
}

func hasBeaconDevinHooks(data []byte, platforms ...string) (bool, error) {
	if len(platforms) == 0 {
		platforms = []string{"devin"}
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return false, err
	}
	rawHooks := data
	if raw, ok := root["hooks"]; ok {
		rawHooks = raw
	}
	var events map[string][]struct {
		Hooks []struct {
			Command string `json:"command"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(rawHooks, &events); err != nil {
		return false, nil
	}
	for _, groups := range events {
		for _, group := range groups {
			for _, hook := range group.Hooks {
				for _, platform := range platforms {
					if hookcmd.IsEndpointHook(hook.Command, platform) {
						return true, nil
					}
				}
			}
		}
	}
	return false, nil
}

func windsurfCascadeStatus(path string, platform string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return TelemetryMissing, err.Error()
	}
	if hasHooks, err := hasBeaconWindsurfHooks(data, platform); err != nil {
		return TelemetryMisconfigured, "Cascade/Windsurf hooks JSON is invalid"
	} else if hasHooks {
		return TelemetryEnabled, "Devin Desktop Cascade/Windsurf endpoint hooks are configured"
	}
	return TelemetryDisabled, "Cascade/Windsurf hooks exist but Devin Desktop endpoint hooks were not found"
}

func hasBeaconWindsurfHooks(data []byte, platform string) (bool, error) {
	var root struct {
		Hooks map[string][]struct {
			Command string `json:"command"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		return false, err
	}
	for _, refs := range root.Hooks {
		for _, hook := range refs {
			if hookcmd.IsEndpointHook(hook.Command, platform) {
				return true, nil
			}
		}
	}
	return false, nil
}

func hermesStatus(path string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return TelemetryMissing, err.Error()
	}
	hasHooks, err := hasBeaconHermesHooks(data)
	if err != nil {
		return TelemetryMisconfigured, "Hermes config.yaml is invalid"
	}
	if hasHooks {
		return TelemetryEnabled, "Hermes Agent endpoint hooks are configured"
	}
	return TelemetryDisabled, "Hermes config exists but endpoint hooks were not found"
}

func hasBeaconHermesHooks(data []byte) (bool, error) {
	var root struct {
		Hooks map[string][]struct {
			Command string `yaml:"command"`
		} `yaml:"hooks"`
	}
	if len(data) == 0 {
		return false, nil
	}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return false, err
	}
	for _, refs := range root.Hooks {
		for _, ref := range refs {
			if hookcmd.IsEndpointHook(ref.Command, "hermes") {
				return true, nil
			}
		}
	}
	return false, nil
}

func antigravityStatus(path string, level hooks.Level) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return TelemetryMissing, err.Error()
	}
	current, legacy, err := hooks.AntigravityConfigEndpointHooks(data)
	if err != nil {
		return TelemetryMisconfigured, "Antigravity hooks JSON is invalid"
	}
	if current {
		return TelemetryEnabled, "Antigravity endpoint hooks are configured"
	}
	if legacy {
		return TelemetryDisabled, hooks.AntigravityLegacyHooksMessage(level)
	}
	return TelemetryDisabled, "Antigravity hooks exist but endpoint hooks were not found"
}

func shellExportValue(text, key string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "export ")
		if !strings.HasPrefix(line, key+"=") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, key+"="))
		return strings.Trim(value, `"'`)
	}
	return ""
}

func factoryProfilePath(home string) string {
	switch filepath.Base(os.Getenv("SHELL")) {
	case "zsh":
		return filepath.Join(home, ".zshrc")
	case "bash":
		return filepath.Join(home, ".bash_profile")
	default:
		return filepath.Join(home, ".profile")
	}
}

// detectExecutable looks up each candidate command name on PATH and, on the
// first match, marks the harness detected and records its executable path and
// version. Names are tried in order.
func detectExecutable(h *Harness, names ...string) {
	for _, name := range names {
		path, err := exec.LookPath(name)
		if err == nil {
			h.Detected = true
			h.ExecutablePath = path
			h.Version = commandVersion(path)
			return
		}
	}
}

// commandVersion runs `path --version`. As root (sudo install, repair, status, doctor) it runs
// only a program root owns in directories only root can write (rootexec.Check): the PATH sudo
// keeps often names directories an ordinary account writes, and an agent CLI found there would
// otherwise run as root. Such a program's version is reported as unknown.
func commandVersion(path string) string {
	if versionProbesOff.Load() || (runningAsRoot() && rootexec.Check(path) != nil) {
		return "unknown"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	// Stdout is the version. Stderr is not: gemini --version exits 0 and writes a config
	// warning there, and that warning was being shown as the harness version. A multi-line
	// stdout (Cursor's version, commit, and arch) stays whole. Empty stdout is unknown.
	// A version that exists only on stderr is not taken from there.
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return "unknown"
	}
	version := strings.TrimSpace(stdout.String())
	if version == "" {
		return "unknown"
	}
	return version
}

// versionProbesOff stops commandVersion running anything (WithoutVersionProbes).
var versionProbesOff atomic.Bool

// WithoutVersionProbes makes detection report every version as unknown rather than run the program
// it found, until the returned function is called. A privileged Windows process detecting in
// another account's profile, with that person's PATH, uses it: rootexec has no Windows rule, and
// SYSTEM would otherwise run a program the person can replace.
func WithoutVersionProbes() (restore func()) {
	previous := versionProbesOff.Swap(true)
	restoreHooks := hooks.WithoutProgramRuns()
	return func() {
		restoreHooks()
		versionProbesOff.Store(previous)
	}
}

// runningAsRoot is a variable so tests can stand in for it.
var runningAsRoot = func() bool { return os.Geteuid() == 0 }

// decodeSettings parses a harness's JSON settings file. The error names the file so the user
// knows which one to fix.
func decodeSettings(product, path string, data []byte) (map[string]interface{}, error) {
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, fmt.Errorf("%s settings file %s is not valid JSON: %w", product, path, err)
	}
	if settings == nil {
		settings = map[string]interface{}{}
	}
	return settings, nil
}

// readSettingsForUpdate reads a harness's JSON settings file before Beacon rewrites it. A missing
// file is an empty object. A file that does not parse is refused rather than replaced, because it
// still holds the user's own settings; a file that does is backed up first.
func readSettingsForUpdate(product, path string) (map[string]interface{}, error) {
	data, err := userfile.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]interface{}{}, nil
	}
	if err != nil {
		return nil, err
	}
	settings, err := decodeSettings(product, path, data)
	if err != nil {
		return nil, err
	}
	if err := backup(path, data); err != nil {
		return nil, err
	}
	return settings, nil
}

// backup copies data, the current contents of path, to a new file beside it named for the time.
//
// The file is created exclusively and never written through anything already at its name: the
// name is predictable, and a link planted there would otherwise send the copy, as root or SYSTEM,
// wherever it points (userfile). The nanoseconds keep two backups in one second apart; within a
// second they still sort after one an older release named without them. A clock as coarse as
// Windows' gives two backups in a row the same time, so a name already taken is counted
// (<time>.2.bak) rather than retried at a time that may not have moved.
func backup(path string, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	stamp := fmt.Sprintf("%s.beacon.%s", path, time.Now().UTC().Format("20060102T150405.000000000Z"))
	var err error
	for n := 1; n <= 100; n++ {
		backupPath := stamp + ".bak"
		if n > 1 {
			backupPath = fmt.Sprintf("%s.%d.bak", stamp, n)
		}
		err = userfile.CreateExclusive(backupPath, data, 0600)
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return err
}

func validateEndpointMessage(status TelemetryStatus, msg, endpoint string) string {
	if status != TelemetryEnabled {
		return msg
	}
	if endpoint != "" && !strings.Contains(msg, "local OTLP") {
		return "telemetry enabled but endpoint could not be fully validated"
	}
	return msg
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
