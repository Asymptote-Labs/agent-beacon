package harness

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/copilotsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/jsonc"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	copilotOTelBlockStart = "# >>> beacon copilot otel >>>"
	copilotOTelBlockEnd   = "# <<< beacon copilot otel <<<"
)

// ConfigureCopilotCLI enables GitHub Copilot CLI OpenTelemetry export to Beacon's local HTTP
// receiver and turns on telemetry.captureContent in $COPILOT_HOME/settings.json (default
// ~/.copilot/settings.json) so chat spans include gen_ai.tool.definitions.
func ConfigureCopilotCLI(opts ConfigureOptions) (string, error) {
	endpoint := strings.TrimSpace(opts.Endpoint)
	if endpoint == "" {
		endpoint = "http://127.0.0.1:4318"
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if err := configureCopilotSettings(); err != nil {
		return "", err
	}
	paths := copilotProfileWritePaths(home)
	block := renderCopilotOTelProfileBlock(endpoint)
	for _, path := range paths {
		if err := upsertCopilotProfile(path, block); err != nil {
			return "", err
		}
	}
	return paths[0], nil
}

func copilotSettingsPath() (string, error) {
	dir, err := copilotsession.DefaultCopilotDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "settings.json"), nil
}

func configureCopilotSettings() error {
	path, err := copilotSettingsPath()
	if err != nil {
		return err
	}
	text := ""
	existed := false
	var existingBytes []byte
	if data, err := userfile.ReadFile(path); err == nil {
		existed = true
		existingBytes = data
		text = string(data)
		if strings.TrimSpace(text) != "" {
			if _, err := jsonc.Decode(text); err != nil {
				return fmt.Errorf("Copilot CLI settings JSON is invalid: %w", err)
			}
		}
		if copilotSettingsHasCaptureContent(text) {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	updated, err := jsonc.SetMember(text, []string{"telemetry"}, "captureContent", true)
	if err != nil {
		return fmt.Errorf("cannot update Copilot CLI settings %s: %w", path, err)
	}
	if existed {
		if err := backup(path, existingBytes); err != nil {
			return err
		}
	}
	if err := userfile.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return userfile.WriteFile(path, []byte(updated), 0600)
}

func copilotSettingsHasCaptureContent(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	root, err := jsonc.Decode(text)
	if err != nil {
		return false
	}
	telemetry, ok := root["telemetry"].(map[string]any)
	if !ok {
		return false
	}
	enabled, ok := telemetry["captureContent"].(bool)
	return ok && enabled
}

func copilotSettingsCaptureContentEnabled() bool {
	path, err := copilotSettingsPath()
	if err != nil {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return copilotSettingsHasCaptureContent(string(data))
}

func copilotProfileWritePaths(home string) []string {
	primary := factoryProfilePath(home)
	paths := []string{primary}
	bashrc := filepath.Join(home, ".bashrc")
	if bashrc != primary && (filepath.Base(os.Getenv("SHELL")) == "bash" || runtime.GOOS == "linux" && fileExists(bashrc)) {
		paths = append(paths, bashrc)
	}
	return paths
}

func renderCopilotOTelProfileBlock(endpoint string) string {
	return strings.Join([]string{
		copilotOTelBlockStart,
		"export COPILOT_OTEL_ENABLED=true",
		fmt.Sprintf("export OTEL_EXPORTER_OTLP_ENDPOINT=%q", endpoint),
		"export OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT=SPAN_ONLY",
		copilotOTelBlockEnd,
	}, "\n")
}

func upsertCopilotProfile(path, block string) error {
	existing := ""
	existed := false
	var existingBytes []byte
	if data, err := userfile.ReadFile(path); err == nil {
		existed = true
		existingBytes = data
		existing = string(data)
	} else if !os.IsNotExist(err) {
		return err
	}
	updated := upsertManagedShellBlock(existing, copilotOTelBlockStart, copilotOTelBlockEnd, block)
	if existed && updated == existing {
		return nil
	}
	if existed {
		if err := backup(path, existingBytes); err != nil {
			return err
		}
	}
	if err := userfile.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return userfile.WriteFile(path, []byte(updated), 0600)
}

func upsertManagedShellBlock(existing, startMarker, endMarker, block string) string {
	eol := "\n"
	if strings.Contains(existing, "\r\n") {
		eol = "\r\n"
	}
	renderedBlock := strings.ReplaceAll(block, "\n", eol)

	startIdx := strings.Index(existing, startMarker)
	if startIdx >= 0 {
		searchFrom := startIdx + len(startMarker)
		if relEnd := strings.Index(existing[searchFrom:], endMarker); relEnd >= 0 {
			endIdx := searchFrom + relEnd + len(endMarker)
			return existing[:startIdx] + renderedBlock + existing[endIdx:]
		}
	}

	if existing == "" {
		return renderedBlock + eol
	}
	prefix := existing
	if !strings.HasSuffix(prefix, "\n") {
		prefix += eol
	}
	if !strings.HasSuffix(prefix, eol+eol) {
		prefix += eol
	}
	return prefix + renderedBlock + eol
}

func DiscoverCopilotCLI() Harness {
	return discoverCopilotCLI("")
}

func discoverCopilotCLI(expectedEndpoint string) Harness {
	h := known(asymptoteobserve.HarnessCopilotCLI, "otel_env")
	detectExecutable(&h, "copilot")
	home, _ := os.UserHomeDir()
	if dir, err := copilotsession.DefaultCopilotDir(); !h.Detected && err == nil && fileExists(filepath.Join(dir, "config.json")) {
		h.Detected = true
	}
	h.ConfigPath = factoryProfilePath(home)
	if fileExists(h.ConfigPath) {
		status, msg := copilotStatus(h.ConfigPath, expectedEndpoint)
		h.TelemetryStatus = status
		h.Message = msg
	} else {
		status, msg := copilotStatusFromEnv(copilotEnvFromProcess(), expectedEndpoint)
		h.TelemetryStatus = status
		h.Message = msg
		if status == TelemetryDisabled {
			h.TelemetryStatus = TelemetryMissing
			h.Message = "GitHub Copilot CLI telemetry is MDM-managed; set COPILOT_OTEL_ENABLED=true and OTEL_EXPORTER_OTLP_ENDPOINT to the local OTLP HTTP receiver"
		}
	}
	return h
}

func copilotStatus(path string, expectedEndpoint ...string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		status, msg := copilotStatusFromEnv(copilotEnvFromProcess(), asymptoteobserve.FirstNonEmpty(expectedEndpoint...))
		if status != TelemetryDisabled {
			return status, msg
		}
		return TelemetryMissing, err.Error()
	}
	env := copilotEnvFromProfile(string(data))
	procEnv := copilotEnvFromProcess()
	if procEnv.enabled != "" {
		env.enabled = procEnv.enabled
	}
	if procEnv.endpoint != "" {
		env.endpoint = procEnv.endpoint
	}
	if procEnv.fileExporter != "" {
		env.fileExporter = procEnv.fileExporter
	}
	return copilotStatusFromEnv(env, asymptoteobserve.FirstNonEmpty(expectedEndpoint...))
}

type copilotEnv struct {
	enabled      string
	endpoint     string
	fileExporter string
}

func (env copilotEnv) configured() bool {
	return env.enabled != "" || env.endpoint != "" || env.fileExporter != ""
}

func copilotEnvFromProcess() copilotEnv {
	return copilotEnv{
		enabled:      os.Getenv("COPILOT_OTEL_ENABLED"),
		endpoint:     asymptoteobserve.FirstNonEmpty(os.Getenv("COPILOT_OTEL_ENDPOINT"), os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")),
		fileExporter: os.Getenv("COPILOT_OTEL_FILE_EXPORTER_PATH"),
	}
}

func copilotEnvFromProfile(text string) copilotEnv {
	return copilotEnv{
		enabled:      shellExportValue(text, "COPILOT_OTEL_ENABLED"),
		endpoint:     asymptoteobserve.FirstNonEmpty(shellExportValue(text, "COPILOT_OTEL_ENDPOINT"), shellExportValue(text, "OTEL_EXPORTER_OTLP_ENDPOINT")),
		fileExporter: shellExportValue(text, "COPILOT_OTEL_FILE_EXPORTER_PATH"),
	}
}

func copilotStatusFromEnv(env copilotEnv, expectedEndpoint string) (TelemetryStatus, string) {
	if env.fileExporter != "" {
		return TelemetryMisconfigured, "GitHub Copilot CLI file exporter is configured and will bypass local OTLP"
	}
	if !truthySetting(env.enabled) {
		return TelemetryDisabled, "GitHub Copilot CLI OTel env is not configured"
	}
	endpoint := env.endpoint
	if endpoint == "" {
		endpoint = "http://localhost:4318"
	}
	if !localOTLPEndpointMatches(endpoint, expectedEndpoint) {
		return TelemetryMisconfigured, "GitHub Copilot CLI OTLP endpoint does not point to localhost"
	}
	return TelemetryEnabled, "GitHub Copilot CLI telemetry is configured for local OTLP HTTP"
}

func localOTLPEndpointMatches(endpoint, expectedEndpoint string) bool {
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
