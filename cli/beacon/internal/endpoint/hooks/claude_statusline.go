package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
)

// ClaudeUserSettingsPath is Claude Code's user settings file, where statusLine lives.
func ClaudeUserSettingsPath() (string, error) {
	return claudeSettingsPath(LevelUser)
}

// StatusLineResult is what install and uninstall did to Claude Code's settings.
type StatusLineResult struct {
	Changed bool
	Message string
}

// InstallClaudeStatusLine sets Claude Code's statusLine to this Beacon binary,
// and only when one is not already set. An existing command is left alone.
func InstallClaudeStatusLine(settingsPath, executable string) (StatusLineResult, error) {
	if strings.TrimSpace(executable) == "" {
		return StatusLineResult{}, errors.New("beacon executable path is empty")
	}
	settings, err := readSettingsHooks(settingsPath)
	if err != nil {
		return StatusLineResult{}, err
	}
	if raw, ok := settings.values["statusLine"]; ok {
		existing, set := statusLineCommand(raw)
		if set {
			switch {
			case strings.HasPrefix(existing, "'") && existing != beaconStatuslineCommand(executable) && hooksOnWindows && isBeaconStatusline(existing, executable):
				// Written by a version that quoted it for bash alone; rewritten below.
			case isBeaconStatusline(existing, executable):
				return StatusLineResult{Message: "Claude Code's status bar is already running Beacon. Nothing changed."}, nil
			default:
				return StatusLineResult{Message: statusLineChainMessage()}, nil
			}
		}
	}
	encoded, err := json.Marshal(map[string]string{
		"type":    "command",
		"command": beaconStatuslineCommand(executable),
	})
	if err != nil {
		return StatusLineResult{}, err
	}
	settings.values["statusLine"] = encoded
	if err := writeClaudeSettings(settingsPath, settings); err != nil {
		return StatusLineResult{}, err
	}
	return StatusLineResult{
		Changed: true,
		Message: "Installed Beacon on Claude Code's status bar.\nClaude Code runs it under the prompt. Remove it with `beacon statusline uninstall`.",
	}, nil
}

// UninstallClaudeStatusLine removes statusLine only when it runs Beacon.
func UninstallClaudeStatusLine(settingsPath, executable string) (StatusLineResult, error) {
	settings, err := readSettingsHooks(settingsPath)
	if err != nil {
		return StatusLineResult{}, err
	}
	raw, ok := settings.values["statusLine"]
	if !ok {
		return StatusLineResult{Message: "Claude Code has no statusLine command. Nothing to remove."}, nil
	}
	command, set := statusLineCommand(raw)
	if !set {
		return StatusLineResult{Message: "Claude Code has no statusLine command. Nothing to remove."}, nil
	}
	if !isBeaconStatusline(command, executable) {
		return StatusLineResult{Message: "Claude Code's statusLine command is not Beacon's. Left it unchanged."}, nil
	}
	delete(settings.values, "statusLine")
	if err := writeClaudeSettings(settingsPath, settings); err != nil {
		return StatusLineResult{}, err
	}
	return StatusLineResult{Changed: true, Message: "Removed Beacon from Claude Code's status bar."}, nil
}

// statusLinePowerShell opens a status line command whose program needs quoting on Windows.
const statusLinePowerShell = `powershell -NoProfile -Command "& `

// beaconStatuslineCommand is the statusLine command that runs executable. On Windows Claude Code
// runs it as it runs hooks, through Git Bash or PowerShell, but statusLine has no `shell` field, so
// a path that needs quoting is run by a PowerShell that either shell can start. Both shells expand `$`
// and a backtick inside its double quotes, so a path with one keeps the form only Git Bash runs.
func beaconStatuslineCommand(executable string) string {
	if !hooksOnWindows || strings.ContainsAny(executable, "$`") {
		return hookCommandQuote(executable) + " statusline"
	}
	slashed := strings.ReplaceAll(executable, `\`, "/")
	if barePath.MatchString(executable) {
		return slashed + " statusline"
	}
	return statusLinePowerShell + powershellQuote(slashed) + ` statusline"`
}

func statusLineChainMessage() string {
	return `Claude Code already has a statusLine command. Beacon left it unchanged.
To show Beacon's numbers from that command, pipe it the status JSON you already read:

  line="$(printf '%s' "$input" | beacon statusline --no-color)"
  printf '%s\n' "$line"`
}

func writeClaudeSettings(path string, settings settingsHooksFile) error {
	if err := userfile.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := settings.marshal()
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return userfile.WriteFile(path, data, 0o600)
}

func statusLineCommand(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}
	var probe struct {
		Type    string `json:"type"`
		Command string `json:"command"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return "", true
	}
	if probe.Type == "" && strings.TrimSpace(probe.Command) == "" {
		return "", false
	}
	return probe.Command, true
}

// isBeaconStatusline reports whether command is Beacon's status line and nothing
// else. A user's own script, including one that calls Beacon, is not this.
func isBeaconStatusline(command, executable string) bool {
	if inner, ok := strings.CutPrefix(command, statusLinePowerShell); ok {
		command = strings.TrimSuffix(inner, `"`)
	}
	args := splitShellWords(command)
	if len(args) != 2 || args[1] != "statusline" {
		return false
	}
	base := strings.ToLower(filepath.Base(args[0]))
	if base == "beacon" || base == "beacon.exe" {
		return true
	}
	if executable != "" && filepath.Clean(args[0]) == filepath.Clean(executable) {
		return true
	}
	return false
}

// splitShellWords splits a command quoted the way hookCommandQuote writes it.
func splitShellWords(s string) []string {
	var args []string
	var b strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			if c == '\'' {
				if strings.HasPrefix(s[i:], `'\''`) {
					b.WriteByte('\'')
					i += 3
					continue
				}
				inQuote = false
				continue
			}
			b.WriteByte(c)
			continue
		}
		if c == '\'' {
			inQuote = true
			continue
		}
		if c == ' ' || c == '\t' {
			if b.Len() > 0 {
				args = append(args, b.String())
				b.Reset()
			}
			continue
		}
		b.WriteByte(c)
	}
	if b.Len() > 0 {
		args = append(args, b.String())
	}
	return args
}
