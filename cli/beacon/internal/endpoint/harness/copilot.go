package harness

import (
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/copilotsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// copilotLinuxProfileDDir is the system profile.d directory searched on Linux for
// administrator-managed Copilot CLI OTel exports. Replaced in tests.
var copilotLinuxProfileDDir = "/etc/profile.d"

func DiscoverCopilotCLI() Harness {
	return discoverCopilotCLI("")
}

func discoverCopilotCLI(expectedEndpoint string) Harness {
	h := known(asymptoteobserve.HarnessCopilotCLI, "hooks")
	detectExecutable(&h, "copilot")
	home, _ := os.UserHomeDir()
	if dir, err := copilotsession.DefaultCopilotDir(); !h.Detected && err == nil && fileExists(filepath.Join(dir, "config.json")) {
		h.Detected = true
	}

	hookStatus := hooks.CopilotHookStatus(hooks.CopilotOptions{Level: hooks.LevelUser})
	if !h.Detected && hookStatus.Installed {
		h.Detected = true
	}

	profilePath, envStatus, envMsg, hasProfile := copilotEnvStatusForHome(home, expectedEndpoint)
	if envStatus == TelemetryEnabled {
		h.ConfigPath = profilePath
		if h.ConfigPath == "" && hookStatus.Installed {
			h.ConfigPath = hookStatus.HooksPath
		}
		h.TelemetryStatus = TelemetryEnabled
		h.Message = envMsg
		return h
	}
	if hookStatus.Installed {
		h.ConfigPath = hookStatus.HooksPath
		if envStatus == TelemetryMisconfigured {
			h.TelemetryStatus = TelemetryMisconfigured
			h.Message = envMsg
			return h
		}
		h.TelemetryStatus = TelemetryEnabled
		h.Message = "GitHub Copilot CLI hooks are configured"
		return h
	}

	h.ConfigPath = profilePath
	if h.ConfigPath == "" {
		h.ConfigPath = factoryProfilePath(home)
	}
	if hasProfile || envStatus != TelemetryDisabled {
		h.TelemetryStatus = envStatus
		h.Message = envMsg
	} else {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "GitHub Copilot CLI hooks are not installed; run `beacon endpoint hooks install --harness copilot` or set COPILOT_OTEL_ENABLED=true and OTEL_EXPORTER_OTLP_ENDPOINT to the local OTLP HTTP receiver"
	}
	return h
}

func copilotEnvStatusForHome(home, expectedEndpoint string) (profilePath string, status TelemetryStatus, msg string, hasProfile bool) {
	candidates := copilotProfileCandidates(home)
	for _, path := range candidates {
		if !fileExists(path) {
			continue
		}
		hasProfile = true
		s, m := copilotStatus(path, expectedEndpoint)
		if s == TelemetryEnabled || s == TelemetryMisconfigured {
			return path, s, m, true
		}
		if profilePath == "" {
			profilePath, status, msg = path, s, m
		}
	}
	if hasProfile {
		return profilePath, status, msg, true
	}
	s, m := copilotStatusFromEnv(copilotEnvFromProcess(), expectedEndpoint)
	return "", s, m, false
}

func copilotProfileCandidates(home string) []string {
	var paths []string
	seen := map[string]bool{}
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		paths = append(paths, p)
	}
	if home != "" {
		add(factoryProfilePath(home))
		// Interactive bash shells on Linux commonly source ~/.bashrc rather than ~/.bash_profile.
		if filepath.Base(os.Getenv("SHELL")) == "bash" || runtime.GOOS == "linux" {
			add(filepath.Join(home, ".bashrc"))
		}
	}
	if runtime.GOOS == "linux" && copilotLinuxProfileDDir != "" {
		if matches, err := filepath.Glob(filepath.Join(copilotLinuxProfileDDir, "*.sh")); err == nil {
			sort.Strings(matches)
			for _, m := range matches {
				add(m)
			}
		}
	}
	return paths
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
