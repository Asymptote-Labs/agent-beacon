package harness

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

// gooseSystemDesktopPaths lists machine-wide goose desktop install locations. Held in a package
// variable so unit tests can isolate discovery from a desktop app installed on the host.
var gooseSystemDesktopPaths = defaultGooseSystemDesktopPaths

func defaultGooseSystemDesktopPaths() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"/Applications/Goose.app"}
	case "linux":
		return []string{"/usr/share/applications/Goose.desktop"}
	default:
		return nil
	}
}

// isPresslyGooseVersion reports whether `goose --version` output came from pressly/goose, the Go
// database-migration CLI, which prints "goose version: v3.x.y". Block's goose prints its version
// number alone, so a `goose` on PATH that answers this way is not the agent.
func isPresslyGooseVersion(version string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(version)), "goose version:")
}

// DiscoverGoose reports whether goose (CLI or desktop app) is present and whether Beacon's plugin
// hooks are active for it.
//
// Its capability is "hooks": Beacon installs the `beacon-endpoint` Open Plugins hook directory and
// leaves goose's `config.yaml` (including optional OTLP HTTP export) for the user to manage.
func DiscoverGoose() Harness {
	h := Harness{Name: "goose", DisplayName: "goose", Capability: "hooks"}
	detectExecutable(&h, "goose")
	// pressly/goose, the database-migration tool, installs a binary with the same name, which only
	// its version output tells apart. Without version probes a goose on PATH is no evidence either
	// way, so only goose's own app, config or hooks below count.
	if isPresslyGooseVersion(h.Version) || versionProbesOff.Load() {
		h.Detected, h.ExecutablePath, h.Version = false, "", ""
	}

	userPath, err := hooks.GoosePluginPath(hooks.LevelUser)
	if err != nil {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "goose plugin directory could not be resolved: " + err.Error()
		return h
	}
	h.ConfigPath = userPath

	home, _ := os.UserHomeDir()
	if !h.Detected {
		if appPath := detectGooseDesktop(home); appPath != "" {
			h.Detected = true
			if h.ExecutablePath == "" {
				h.ExecutablePath = appPath
			}
		}
	}
	if !h.Detected {
		if configPath := hooks.GooseConfigPathForHome(home); configPath != "" && fileExists(configPath) {
			h.Detected = true
		}
	}

	user := hooks.GooseHookStatus(hooks.GooseOptions{Level: hooks.LevelUser})
	project := hooks.GooseHookStatus(hooks.GooseOptions{Level: hooks.LevelProject})
	if project.Installed {
		h.ConfigPath = project.HooksPath
	}
	if !h.Detected && (user.Installed || project.Installed) {
		h.Detected = true
	}

	switch {
	case project.Installed:
		if project.Disabled {
			h.TelemetryStatus = TelemetryDisabled
			h.Message = project.Message
		} else {
			h.TelemetryStatus = TelemetryEnabled
			h.Message = "goose project endpoint hooks are installed"
		}
	case user.Installed:
		switch {
		case user.Disabled:
			h.TelemetryStatus = TelemetryDisabled
			h.Message = user.Message
		case user.ShadowedBy != "":
			h.TelemetryStatus = TelemetryMisconfigured
			h.Message = user.Message
		default:
			h.TelemetryStatus = TelemetryEnabled
			h.Message = user.Message
		}
	default:
		h.TelemetryStatus, h.Message = gooseUninstalledStatus(userPath)
	}
	return h
}

func gooseUninstalledStatus(path string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return TelemetryMissing, "goose endpoint hooks are not installed"
		}
		return TelemetryMissing, err.Error()
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return TelemetryMisconfigured, "goose plugin hooks.json is not valid JSON"
	}
	return TelemetryDisabled, "goose plugin hooks.json exists but Beacon endpoint hooks were not found"
}

func detectGooseDesktop(home string) string {
	for _, candidate := range gooseDesktopCandidates(home) {
		if candidate == "" {
			continue
		}
		if filepath.Ext(candidate) == ".app" {
			if fileExists(filepath.Join(candidate, "Contents", "Info.plist")) {
				return candidate
			}
			continue
		}
		if dirExists(candidate) || fileExists(candidate) {
			return candidate
		}
	}
	return ""
}

func gooseDesktopCandidates(home string) []string {
	var paths []string
	switch runtime.GOOS {
	case "darwin":
		if home != "" {
			paths = append(paths,
				filepath.Join(home, "Applications", "Goose.app"),
				filepath.Join(home, "Library", "Application Support", "Goose"),
			)
		}
	case "linux":
		if home != "" {
			paths = append(paths,
				filepath.Join(home, ".config", "Goose"),
				filepath.Join(home, ".local", "share", "applications", "Goose.desktop"),
			)
		}
	case "windows":
		if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
			paths = append(paths, filepath.Join(localAppData, "Goose"))
		} else if home != "" {
			paths = append(paths, filepath.Join(home, "AppData", "Local", "Goose"))
		}
		if appData := os.Getenv("APPDATA"); appData != "" {
			paths = append(paths, filepath.Join(appData, "Goose"))
		} else if home != "" {
			paths = append(paths, filepath.Join(home, "AppData", "Roaming", "Goose"))
		}
	}
	paths = append(paths, gooseSystemDesktopPaths()...)
	return paths
}
