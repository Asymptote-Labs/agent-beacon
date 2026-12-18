package harness

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/copilotsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/jsonc"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	copilotOTelBlockStart = "# >>> beacon copilot otel >>>"
	copilotOTelBlockEnd   = "# <<< beacon copilot otel <<<"
)

// copilotGOOS is runtime.GOOS; tests replace it to exercise Windows behavior on Unix hosts.
var copilotGOOS = runtime.GOOS

// copilotLinuxProfileDDir is the system profile.d directory searched on Linux for
// administrator-managed Copilot CLI OTel exports. Replaced in tests.
var copilotLinuxProfileDDir = "/etc/profile.d"

// CopilotConfigureResult reports every file ConfigureCopilotCLI touched so callers can track
// settings.json backups separately from shell profiles (whose managed block is removed in place
// on uninstall/rollback rather than overwriting user edits with a stale snapshot).
type CopilotConfigureResult struct {
	SettingsPath string
	// ProfilePaths is every shell profile that carries Beacon's block once the call returns,
	// whether or not this call wrote it, for the install manifest uninstall reads.
	ProfilePaths []string
	// Edits is what this call changed in those profiles, for a rollback to undo. A profile that
	// already held the same block is in ProfilePaths and not here.
	Edits []CopilotProfileEdit
}

// CopilotProfileEdit is one shell profile ConfigureCopilotCLI changed, with what it held before,
// so a rollback undoes this install's edit and never removes a block an earlier install wrote.
type CopilotProfileEdit struct {
	Path string
	// Previous is Beacon's block as the profile held it before the edit, or "" when it had none.
	Previous string
	// Created says the profile did not exist before the edit.
	Created bool
}

// CopilotOTelAutoSkipReason reports why installs should skip writing Copilot CLI OTLP shell
// exports, or "" when shell profile configuration can proceed.
func CopilotOTelAutoSkipReason() string {
	if copilotGOOS == "windows" {
		return "its OTLP endpoint is managed through the Copilot CLI launch environment on Windows"
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Sprintf("could not locate user home directory: %v", err)
	}
	paths, skipReason := copilotProfileWritePaths(home)
	if skipReason != "" {
		return skipReason
	}
	for _, path := range paths {
		if err := checkCopilotProfileWritable(path); err != nil {
			return fmt.Sprintf("shell profile %s is not writable (%v)", path, err)
		}
	}
	return ""
}

// ConfigureCopilotCLI enables GitHub Copilot CLI OpenTelemetry export to Beacon's local HTTP
// receiver and turns on telemetry.captureContent in $COPILOT_HOME/settings.json (default
// ~/.copilot/settings.json) so chat spans include gen_ai.tool.definitions.
func ConfigureCopilotCLI(opts ConfigureOptions) (CopilotConfigureResult, error) {
	endpoint := strings.TrimSpace(opts.Endpoint)
	if endpoint == "" {
		endpoint = "http://127.0.0.1:4318"
	}
	if copilotGOOS == "windows" {
		return CopilotConfigureResult{}, fmt.Errorf("GitHub Copilot CLI OTLP environment variables are not written to shell profiles on Windows; set COPILOT_OTEL_ENABLED=true and COPILOT_OTEL_ENDPOINT=%s in the user environment instead", endpoint)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return CopilotConfigureResult{}, err
	}
	paths, skipReason := copilotProfileWritePaths(home)
	if skipReason != "" {
		return CopilotConfigureResult{}, fmt.Errorf("cannot configure GitHub Copilot CLI OTLP profile: %s", skipReason)
	}
	// Verify every target shell profile is writable before modifying settings.json or any profile,
	// so read-only profiles (such as NixOS/home-manager symlinks into /nix/store) fail cleanly
	// without leaving partial edits or backup files behind.
	for _, path := range paths {
		if err := checkCopilotProfileWritable(path); err != nil {
			return CopilotConfigureResult{}, fmt.Errorf("shell profile %s is not writable: %w", path, err)
		}
	}
	settingsPath, err := configureCopilotSettings()
	if err != nil {
		return CopilotConfigureResult{}, err
	}
	block := renderCopilotOTelProfileBlock(endpoint)
	written := make([]string, 0, len(paths))
	var edits []CopilotProfileEdit
	for _, path := range paths {
		edit, changed, err := upsertCopilotProfile(path, block)
		if err != nil {
			UndoCopilotCLIProfileEdits(edits)
			return CopilotConfigureResult{SettingsPath: settingsPath}, err
		}
		written = append(written, path)
		if changed {
			edits = append(edits, edit)
		}
	}
	return CopilotConfigureResult{
		SettingsPath: settingsPath,
		ProfilePaths: written,
		Edits:        edits,
	}, nil
}

// UndoCopilotCLIProfileEdits reverses the edits ConfigureCopilotCLI reported, latest first: a
// block it added is removed (and a profile it created, once nothing else is left in it), and a
// block it changed gets its previous text back. Everything else in the profile is kept.
func UndoCopilotCLIProfileEdits(edits []CopilotProfileEdit) {
	for i := len(edits) - 1; i >= 0; i-- {
		edit := edits[i]
		data, err := userfile.ReadFile(edit.Path)
		if err != nil {
			continue
		}
		existing := string(data)
		var updated string
		if edit.Previous == "" {
			var changed bool
			updated, changed = removeManagedShellBlock(existing, copilotOTelBlockStart, copilotOTelBlockEnd)
			if !changed {
				continue
			}
			if edit.Created && strings.TrimSpace(updated) == "" {
				_ = userfile.Remove(edit.Path)
				continue
			}
		} else {
			start, end, ok := findManagedShellBlockRange(existing, copilotOTelBlockStart, copilotOTelBlockEnd)
			if !ok {
				continue
			}
			updated = existing[:start] + edit.Previous + existing[end:]
		}
		_ = userfile.WriteFile(edit.Path, []byte(updated), 0600)
	}
}

// RemoveCopilotCLIProfiles removes only the Beacon-managed Copilot OTel block from each
// recorded shell profile, preserving every edit the user made before or after install.
func RemoveCopilotCLIProfiles(paths []string) {
	seen := map[string]bool{}
	for _, path := range paths {
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		data, err := userfile.ReadFile(path)
		if err != nil {
			continue
		}
		updated, changed := removeManagedShellBlock(string(data), copilotOTelBlockStart, copilotOTelBlockEnd)
		if !changed {
			continue
		}
		_ = userfile.WriteFile(path, []byte(updated), 0600)
	}
}

func copilotSettingsPath() (string, error) {
	dir, err := copilotsession.DefaultCopilotDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "settings.json"), nil
}

func configureCopilotSettings() (string, error) {
	path, err := copilotSettingsPath()
	if err != nil {
		return "", err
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
				return "", fmt.Errorf("Copilot CLI settings JSON is invalid: %w", err)
			}
		}
		if copilotSettingsHasCaptureContent(text) {
			return path, nil
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}

	updated, err := jsonc.SetMember(text, []string{"telemetry"}, "captureContent", true)
	if err != nil {
		return "", fmt.Errorf("cannot update Copilot CLI settings %s: %w", path, err)
	}
	if existed {
		if err := backup(path, existingBytes); err != nil {
			return "", err
		}
	}
	if err := userfile.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return "", err
	}
	if err := userfile.WriteFile(path, []byte(updated), 0600); err != nil {
		return "", err
	}
	return path, nil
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
	data, err := userfile.ReadFile(path)
	if err != nil {
		return false
	}
	return copilotSettingsHasCaptureContent(string(data))
}

// copilotPrimaryProfilePath picks the startup profile file Beacon edits for Copilot CLI without
// creating a bash login file that shadows an existing ~/.profile (for example on Debian/Ubuntu
// where ~/.profile exists by default and ~/.bash_profile does not), honoring ZDOTDIR for zsh,
// and returning a skip reason for shells that do not source POSIX profiles (such as fish, tcsh,
// or nushell).
func copilotPrimaryProfilePath(home string) (string, string) {
	shellEnv := strings.TrimSpace(os.Getenv("SHELL"))
	shellName := ""
	if shellEnv != "" {
		shellName = strings.ToLower(filepath.Base(shellEnv))
	}
	switch shellName {
	case "zsh":
		if zdotdir := strings.TrimSpace(os.Getenv("ZDOTDIR")); zdotdir != "" {
			return filepath.Join(zdotdir, ".zshrc"), ""
		}
		return filepath.Join(home, ".zshrc"), ""
	case "bash":
		for _, name := range []string{".bash_profile", ".bash_login", ".profile"} {
			candidate := filepath.Join(home, name)
			if fileExists(candidate) {
				return candidate, ""
			}
		}
		return filepath.Join(home, ".bash_profile"), ""
	case "", "sh", "dash", "ash", "ksh", "mksh":
		return filepath.Join(home, ".profile"), ""
	default:
		return "", fmt.Sprintf("shell %q does not source a POSIX profile; set COPILOT_OTEL_ENABLED=true and COPILOT_OTEL_ENDPOINT in your shell configuration instead", shellName)
	}
}

func copilotProfileWritePaths(home string) ([]string, string) {
	primary, skipReason := copilotPrimaryProfilePath(home)
	if skipReason != "" {
		return nil, skipReason
	}
	paths := []string{primary}
	bashrc := filepath.Join(home, ".bashrc")
	if bashrc != primary && (strings.ToLower(filepath.Base(os.Getenv("SHELL"))) == "bash" || copilotGOOS == "linux" && fileExists(bashrc)) {
		paths = append(paths, bashrc)
	}
	return paths, ""
}

func renderCopilotOTelProfileBlock(endpoint string) string {
	return strings.Join([]string{
		copilotOTelBlockStart,
		"export COPILOT_OTEL_ENABLED=true",
		fmt.Sprintf("export COPILOT_OTEL_ENDPOINT=%q", endpoint),
		copilotOTelBlockEnd,
	}, "\n")
}

func checkCopilotProfileWritable(path string) error {
	return userfile.CheckWritable(path)
}

// upsertCopilotProfile writes Beacon's block into the profile and reports what it held before,
// with changed false when the profile already carried exactly this block.
func upsertCopilotProfile(path, block string) (CopilotProfileEdit, bool, error) {
	edit := CopilotProfileEdit{Path: path}
	if err := checkCopilotProfileWritable(path); err != nil {
		return edit, false, err
	}
	existing := ""
	existed := false
	if data, err := userfile.ReadFile(path); err == nil {
		existed = true
		existing = string(data)
	} else if !os.IsNotExist(err) {
		return edit, false, err
	}
	updated := upsertManagedShellBlock(existing, copilotOTelBlockStart, copilotOTelBlockEnd, block)
	if existed && updated == existing {
		return edit, false, nil
	}
	edit.Created = !existed
	if start, end, ok := findManagedShellBlockRange(existing, copilotOTelBlockStart, copilotOTelBlockEnd); ok {
		edit.Previous = existing[start:end]
	}
	if err := userfile.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return edit, false, err
	}
	if err := userfile.WriteFile(path, []byte(updated), 0600); err != nil {
		return edit, false, err
	}
	return edit, true, nil
}

// findManagedShellBlockRange locates a valid [startIdx, endIdx) span where endMarker appears
// strictly before any subsequent startMarker, so an orphaned startMarker never causes a splice
// across user lines.
func findManagedShellBlockRange(text, startMarker, endMarker string) (startIdx, endIdx int, ok bool) {
	offset := 0
	for {
		relStart := strings.Index(text[offset:], startMarker)
		if relStart < 0 {
			return 0, 0, false
		}
		s := offset + relStart
		afterStart := s + len(startMarker)
		relEnd := strings.Index(text[afterStart:], endMarker)
		if relEnd < 0 {
			return 0, 0, false
		}
		relNextStart := strings.Index(text[afterStart:], startMarker)
		if relNextStart >= 0 && relNextStart < relEnd {
			// The earlier startMarker is orphaned; advance to the next startMarker.
			offset = afterStart + relNextStart
			continue
		}
		return s, afterStart + relEnd + len(endMarker), true
	}
}

// stripOrphanedStartMarkerLines removes standalone startMarker lines that have no matching
// endMarker (leaving every surrounding user line intact).
func stripOrphanedStartMarkerLines(text, startMarker, eol string) string {
	lines := strings.Split(text, eol)
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == startMarker {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, eol)
}

func upsertManagedShellBlock(existing, startMarker, endMarker, block string) string {
	eol := "\n"
	if strings.Contains(existing, "\r\n") {
		eol = "\r\n"
	}
	renderedBlock := strings.ReplaceAll(block, "\n", eol)

	if startIdx, endIdx, ok := findManagedShellBlockRange(existing, startMarker, endMarker); ok {
		return existing[:startIdx] + renderedBlock + existing[endIdx:]
	}

	// Clean any orphaned start marker line before appending so a subsequent run cannot pair it
	// with the newly appended block's end marker and drop user lines in between.
	cleaned := existing
	if strings.Contains(cleaned, startMarker) {
		cleaned = stripOrphanedStartMarkerLines(cleaned, startMarker, eol)
	}
	if strings.TrimSpace(cleaned) == "" {
		return renderedBlock + eol
	}
	prefix := cleaned
	if !strings.HasSuffix(prefix, "\n") {
		prefix += eol
	}
	if !strings.HasSuffix(prefix, eol+eol) {
		prefix += eol
	}
	return prefix + renderedBlock + eol
}

func removeManagedShellBlock(existing, startMarker, endMarker string) (string, bool) {
	eol := "\n"
	if strings.Contains(existing, "\r\n") {
		eol = "\r\n"
	}
	startIdx, endIdx, ok := findManagedShellBlockRange(existing, startMarker, endMarker)
	if !ok {
		return existing, false
	}
	before := existing[:startIdx]
	after := existing[endIdx:]
	after = strings.TrimPrefix(after, eol)
	// Collapse the blank separator line Beacon inserted before the block when removing it.
	if strings.HasSuffix(before, eol+eol) && (after == "" || strings.HasPrefix(after, eol)) {
		before = strings.TrimSuffix(before, eol)
	}
	return before + after, true
}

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
	if !h.Detected && ((hookStatus.Installed && !hookStatus.Managed) || hooks.CopilotUserHookInstalled()) {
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
	if h.ConfigPath == "" && (copilotGOOS != "windows" || os.Getenv("SHELL") != "") {
		if primary, skipReason := copilotPrimaryProfilePath(home); skipReason == "" {
			h.ConfigPath = primary
		}
	}
	if hasProfile || envStatus != TelemetryDisabled {
		h.TelemetryStatus = envStatus
		h.Message = envMsg
	} else {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "GitHub Copilot CLI hooks are not installed; run `beacon endpoint hooks install --harness copilot` or set COPILOT_OTEL_ENABLED=true and COPILOT_OTEL_ENDPOINT to the local OTLP HTTP receiver"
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
	// On Windows PowerShell and cmd never source POSIX shell profiles; skip reading ~/.profile
	// unless SHELL is explicitly set (e.g. Git Bash). Also skip unsupported shells like fish/tcsh/nu.
	if home != "" && (copilotGOOS != "windows" || os.Getenv("SHELL") != "") {
		if primary, skipReason := copilotPrimaryProfilePath(home); skipReason == "" {
			add(primary)
			if strings.ToLower(filepath.Base(os.Getenv("SHELL"))) == "bash" {
				add(filepath.Join(home, ".bash_profile"))
				add(filepath.Join(home, ".bash_login"))
				add(filepath.Join(home, ".profile"))
				add(filepath.Join(home, ".bashrc"))
			} else if copilotGOOS == "linux" {
				add(filepath.Join(home, ".bashrc"))
			}
		}
	}
	if copilotGOOS == "linux" && copilotLinuxProfileDDir != "" {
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
	data, err := userfile.ReadFile(path)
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
