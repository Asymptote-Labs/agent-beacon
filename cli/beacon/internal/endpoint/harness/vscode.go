package harness

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/jsonc"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type VSCodeConfigOptions struct {
	Endpoint               string
	CaptureContent         bool
	PreserveCaptureContent bool
	WorkspacePath          string
}

func DiscoverVSCode() Harness {
	return discoverVSCode("")
}

func discoverVSCode(expectedEndpoint string) Harness {
	h := known(asymptoteobserve.HarnessVSCodeCopilot, "otel_hooks")
	detectExecutable(&h, "code")
	settingsPath, err := VSCodeUserSettingsPath()
	if err == nil {
		h.ConfigPath = settingsPath
	}
	if !h.Detected {
		for _, candidate := range vscodeUserDataDirs() {
			if dirExists(candidate) {
				h.Detected = true
				break
			}
		}
	}
	status, msg := VSCodeOTelStatus(h.ConfigPath, expectedEndpoint)
	h.TelemetryStatus = status
	h.Message = msg
	return h
}

func VSCodeUserSettingsPath() (string, error) {
	return vscodeUserSettingsPath(runtime.GOOS)
}

func vscodeUserSettingsPath(goos string) (string, error) {
	dirs := vscodeUserDataDirsForOS(goos)
	if len(dirs) == 0 {
		return "", fmt.Errorf("unsupported operating system %q", goos)
	}
	return filepath.Join(dirs[0], "User", "settings.json"), nil
}

func vscodeUserDataDirs() []string {
	return vscodeUserDataDirsForOS(runtime.GOOS)
}

func vscodeUserDataDirsForOS(goos string) []string {
	switch goos {
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		return []string{filepath.Join(home, "Library", "Application Support", "Code")}
	case "linux":
		base := os.Getenv("XDG_CONFIG_HOME")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil
			}
			base = filepath.Join(home, ".config")
		}
		return []string{filepath.Join(base, "Code")}
	case "windows":
		base := os.Getenv("APPDATA")
		if base == "" {
			return nil
		}
		return []string{filepath.Join(base, "Code")}
	default:
		return nil
	}
}

func VSCodeWorkspaceSettingsPath(workspacePath string) (string, error) {
	if workspacePath == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		workspacePath = cwd
	}
	return filepath.Join(workspacePath, ".vscode", "settings.json"), nil
}

func ConfigureVSCode(opts VSCodeConfigOptions) (string, error) {
	if opts.Endpoint == "" {
		opts.Endpoint = "http://127.0.0.1:4318"
	}
	path, err := VSCodeUserSettingsPath()
	if opts.WorkspacePath != "" {
		path, err = VSCodeWorkspaceSettingsPath(opts.WorkspacePath)
	}
	if err != nil {
		return "", err
	}
	// settings.json is JSONC that people edit by hand. Each key is set in place so the rest of the
	// file, comments included, stays exactly as it was.
	text := ""
	var existing map[string]any
	if data, err := userfile.ReadFile(path); err == nil {
		text = string(data)
		existing, err = jsonc.Decode(text)
		if err != nil {
			return "", fmt.Errorf("VS Code settings JSON is invalid: %w", err)
		}
		if err := backup(path, data); err != nil {
			return "", err
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	beaconSettings := jsonc.Ordered{
		{Key: "github.copilot.chat.otel.enabled", Value: true},
		{Key: "github.copilot.chat.otel.exporterType", Value: "otlp-http"},
		{Key: "github.copilot.chat.otel.otlpEndpoint", Value: opts.Endpoint},
	}
	legacyCapture, hasLegacyCapture := existing["github.copilot.chat.otel.captureContent"].(bool)
	if !opts.PreserveCaptureContent || !hasLegacyCapture {
		beaconSettings = append(beaconSettings, jsonc.Field{Key: "github.copilot.chat.otel.captureContent", Value: opts.CaptureContent})
	}
	beaconSettings = append(beaconSettings,
		jsonc.Field{Key: "github.copilot.chat.otel.maxAttributeSizeChars", Value: 8192},
		// VS Code 1.151+ runs Copilot Agent Mode in the built-in Agent Host, which reads
		// chat.agentHost.otel.* rather than the legacy github.copilot.chat.otel.* settings.
		jsonc.Field{Key: "chat.agentHost.otel.enabled", Value: true},
		jsonc.Field{Key: "chat.agentHost.otel.exporterType", Value: "otlp-http"},
		jsonc.Field{Key: "chat.agentHost.otel.otlpEndpoint", Value: opts.Endpoint},
	)
	if _, hasAgentHostCapture := existing["chat.agentHost.otel.captureContent"].(bool); !opts.PreserveCaptureContent || !hasAgentHostCapture {
		agentHostCapture := opts.CaptureContent
		if opts.PreserveCaptureContent && hasLegacyCapture {
			agentHostCapture = legacyCapture
		}
		beaconSettings = append(beaconSettings, jsonc.Field{Key: "chat.agentHost.otel.captureContent", Value: agentHostCapture})
	}
	for _, f := range beaconSettings {
		if text, err = jsonc.SetMember(text, nil, f.Key, f.Value); err != nil {
			return "", fmt.Errorf("cannot update VS Code settings %s: %w", path, err)
		}
	}
	for _, outfileKey := range []string{"github.copilot.chat.otel.outfile", "chat.agentHost.otel.outfile"} {
		if text, err = jsonc.RemoveMember(text, nil, outfileKey, 0); err != nil {
			return "", fmt.Errorf("cannot update VS Code settings %s: %w", path, err)
		}
	}
	if err := userfile.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return "", err
	}
	return path, userfile.WriteFile(path, []byte(text), 0600)
}

func VSCodeOTelStatus(path, expectedEndpoint string) (TelemetryStatus, string) {
	if path == "" {
		return TelemetryMissing, "VS Code settings path could not be resolved"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return TelemetryMissing, "VS Code settings.json was not found"
		}
		return TelemetryMissing, err.Error()
	}
	settings, err := jsonc.Decode(string(data))
	if err != nil {
		return TelemetryMisconfigured, "VS Code settings JSON is invalid"
	}
	agentHostStatus, agentHostMsg := vscodeOTelGroupStatus(settings, "chat.agentHost.otel.", expectedEndpoint)
	legacyStatus, legacyMsg := vscodeOTelGroupStatus(settings, "github.copilot.chat.otel.", expectedEndpoint)
	if agentHostStatus == TelemetryMisconfigured {
		return agentHostStatus, agentHostMsg
	}
	if legacyStatus == TelemetryMisconfigured {
		return legacyStatus, legacyMsg
	}
	if agentHostStatus == TelemetryEnabled {
		return agentHostStatus, agentHostMsg
	}
	if legacyStatus == TelemetryEnabled {
		return legacyStatus, "VS Code Copilot OTel is configured for local OTLP HTTP via legacy github.copilot.chat.otel.* settings; re-run `beacon endpoint integrations vscode setup` to also enable chat.agentHost.otel.* for VS Code 1.151+"
	}
	return TelemetryDisabled, "VS Code Copilot OTel is not enabled"
}

func vscodeOTelGroupStatus(settings map[string]interface{}, prefix, expectedEndpoint string) (TelemetryStatus, string) {
	if vscodeSettingString(settings, prefix+"exporterType") == "file" ||
		vscodeSettingString(settings, prefix+"outfile") != "" {
		return TelemetryMisconfigured, "VS Code Copilot OTel file exporter is configured and will bypass local OTLP"
	}
	enabled := truthySetting(vscodeSettingString(settings, prefix+"enabled"))
	endpoint := vscodeSettingString(settings, prefix+"otlpEndpoint")
	if !enabled && endpoint == "" {
		return TelemetryDisabled, "VS Code Copilot OTel is not enabled"
	}
	if endpoint == "" {
		endpoint = "http://localhost:4318"
	}
	if !localVSCodeOTLPEndpointMatches(endpoint, expectedEndpoint) {
		return TelemetryMisconfigured, "VS Code Copilot OTLP endpoint does not point to the local Beacon HTTP receiver"
	}
	return TelemetryEnabled, "VS Code Copilot OTel is configured for local OTLP HTTP"
}

func vscodeSettingString(settings map[string]interface{}, key string) string {
	value, ok := settings[key]
	if !ok || value == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func localVSCodeOTLPEndpointMatches(endpoint, expectedEndpoint string) bool {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "127.0.0.1" && host != "localhost" {
		return false
	}
	if expectedEndpoint == "" {
		return true
	}
	expected, err := url.Parse(expectedEndpoint)
	if err != nil || expected.Port() == "" {
		return true
	}
	return parsed.Port() == expected.Port()
}
