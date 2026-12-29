package asymptoteobserve

import (
	"path"
	"regexp"
	"strings"
)

// Values of harness.launch_surface: where an agent that runs both in a terminal and in an editor was
// started. An event whose source does not say carries none.
const (
	// LaunchSurfaceIDEExtension is an editor's extension: the Claude Code or Codex panel.
	LaunchSurfaceIDEExtension = "ide_extension"
	// LaunchSurfaceIDETerminal is the CLI in an editor's own terminal.
	LaunchSurfaceIDETerminal = "ide_terminal"
	// LaunchSurfaceTerminal is the CLI in any other terminal, tmux and SSH sessions included.
	LaunchSurfaceTerminal = "terminal"
)

// launchVersionLimit bounds the version taken from the environment.
const launchVersionLimit = 64

// Launch is how an agent was started, as its environment and its program's path tell it.
type Launch struct {
	// Surface is a LaunchSurface value, or "" when nothing says.
	Surface string
	// UserAgent names the IDE that ran the agent, or is nil when none did or it is not known which.
	UserAgent *UserAgentInfo
}

// LaunchFor reads how Claude Code or Codex was launched from getenv and executable, the path of the
// agent's own program ("" when unknown). Other harnesses get only OrcaUserAgent's answer: they name
// their own surface (cursor, vscode_copilot), or none.
//
// The evidence is read strongest first. An IDE's environment is inherited by whatever is started
// from it, another IDE included, so what names the agent's own launch (its program inside an
// extension's directory, Claude Code's entrypoint) comes before the terminal's variables.
// TERM_PROGRAM is "vscode" in every editor built on VS Code, so by itself it says that an IDE's
// terminal ran the agent and never which IDE.
func LaunchFor(harness, executable string, getenv func(string) string) Launch {
	return LaunchThrough(harness, executable, "", getenv)
}

// LaunchThrough is LaunchFor for an agent whose program is a wrapper that was handed extension, an
// editor extension's copy of the agent (IsExtensionCopy), "" when none. An extension started the
// wrapper in its own copy's place, so the copy is read as the program would be: it is evidence of
// the extension and names the editor, and the program's own path still comes first.
func LaunchThrough(harness, executable, extension string, getenv func(string) string) Launch {
	orca := OrcaUserAgent(getenv)
	if harness != HarnessClaudeCode && harness != HarnessCodexCLI {
		return Launch{UserAgent: orca}
	}
	value := func(key string) string { return strings.TrimSpace(getenv(key)) }
	// A Codex started by Claude Code inherits Claude Code's entrypoint, which is not its own.
	entrypoint := ""
	if harness == HarnessClaudeCode {
		entrypoint = strings.ToLower(value("CLAUDE_CODE_ENTRYPOINT"))
	}
	ide, inExtension := extensionIDE(executable)
	if !inExtension && IsExtensionCopy(harness, extension) {
		ide, inExtension = extensionIDE(extension)
	}
	if IsClaudeExtensionEntrypoint(entrypoint) || (inExtension && entrypoint != "cli") {
		if ide == "" {
			ide = vscodeFamilyIDE(value)
		}
		return Launch{Surface: LaunchSurfaceIDEExtension, UserAgent: ideUserAgent(ide, "")}
	}
	if orca != nil {
		launch := Launch{UserAgent: orca}
		// A native chat is neither an extension nor a terminal.
		if value("ORCA_STRUCTURED_SESSION") == "" && entrypoint != "orca" {
			launch.Surface = LaunchSurfaceIDETerminal
		}
		return launch
	}
	// An application that embeds the agent (a desktop app, a program on the Agent SDK) can carry the
	// variables of the terminal it was itself opened from.
	if (entrypoint != "" && entrypoint != "cli" && entrypoint != "sdk-cli") || insideDesktopApp(executable) {
		return Launch{}
	}

	termProgram, version := strings.ToLower(value("TERM_PROGRAM")), value("TERM_PROGRAM_VERSION")
	jetbrains := value("TERMINAL_EMULATOR") == "JetBrains-JediTerm"
	switch {
	case termProgram == "vscode":
		return Launch{Surface: LaunchSurfaceIDETerminal, UserAgent: ideUserAgent(vscodeFamilyIDE(value), version)}
	case termProgram == "zed":
		return Launch{Surface: LaunchSurfaceIDETerminal, UserAgent: ideUserAgent("Zed", version)}
	case jetbrains && termProgram == "":
		return Launch{Surface: LaunchSurfaceIDETerminal, UserAgent: ideUserAgent("JetBrains", "")}
	case jetbrains:
		// Either terminal may have been opened from the other.
		return Launch{}
	case termProgram != "", entrypoint == "cli", hasTerminalVariable(value):
		return Launch{Surface: LaunchSurfaceTerminal}
	}
	return Launch{}
}

// IsClaudeExtensionEntrypoint reports whether a Claude Code entrypoint is its editor extension's.
// The extension reports the same one in every editor built on VS Code.
func IsClaudeExtensionEntrypoint(entrypoint string) bool {
	return strings.EqualFold(strings.TrimSpace(entrypoint), "claude-vscode")
}

// IsCodexExtensionOriginator reports whether a Codex originator is its editor extension's. The
// extension reports the same one in every editor built on VS Code.
func IsCodexExtensionOriginator(originator string) bool {
	return strings.EqualFold(strings.TrimSpace(originator), "codex_vscode")
}

func ideUserAgent(name, version string) *UserAgentInfo {
	if name == "" {
		return nil
	}
	return &UserAgentInfo{Name: name, Version: CleanString(version, launchVersionLimit, true)}
}

// agentExtension matches the program of an agent's editor extension, which carries its own copy of
// the CLI: <editor's directory>/extensions/<publisher>.<extension>-<version>/... The first group is
// the editor's directory, .vscode or, for a remote window, .vscode-server.
var agentExtension = regexp.MustCompile(`(?:^|/)([^/]+)/extensions/(?:anthropic\.claude-code|openai\.chatgpt)-[^/]+/`)

// extensionIDE reports whether executable is an editor extension's copy of the agent, and the
// editor it is installed in when the directory names one (a portable install's does not).
func extensionIDE(executable string) (ide string, extension bool) {
	m := agentExtension.FindStringSubmatch(slashLower(executable))
	if m == nil {
		return "", false
	}
	switch strings.Replace(m[1], "-server", "", 1) {
	case ".vscode":
		return "VS Code", true
	case ".vscode-insiders":
		return "VS Code Insiders", true
	case ".vscode-oss", ".vscodium":
		return "VSCodium", true
	case ".cursor":
		return "Cursor", true
	case ".windsurf":
		return "Windsurf", true
	case ".antigravity":
		return "Antigravity", true
	}
	return "", true
}

// agentExtensionDirs are the directory names of each agent's editor extension.
var agentExtensionDirs = map[string]string{
	HarnessClaudeCode: "/extensions/anthropic.claude-code-",
	HarnessCodexCLI:   "/extensions/openai.chatgpt-",
}

// IsExtensionCopy reports whether p is the program or script of harness's own editor extension.
func IsExtensionCopy(harness, p string) bool {
	dir, ok := agentExtensionDirs[harness]
	if _, extension := extensionIDE(p); !ok || !extension || !strings.Contains(slashLower(p), dir) {
		return false
	}
	return IsHarnessExecutable(harness, p) || IsHarnessScript(harness, p)
}

// vscodeFamilyIDE names the VS Code based editor an environment belongs to, or "" when nothing in
// it does. The editor's git extension puts its own install path in every terminal it opens, so
// that is read first; CURSOR_TRACE_ID and the macOS bundle can be inherited from another editor.
func vscodeFamilyIDE(value func(string) string) string {
	for _, key := range []string{"VSCODE_GIT_ASKPASS_NODE", "VSCODE_GIT_ASKPASS_MAIN"} {
		if ide := ideFromInstallPath(value(key)); ide != "" {
			return ide
		}
	}
	if value("CURSOR_TRACE_ID") != "" {
		return "Cursor"
	}
	switch strings.ToLower(value("__CFBundleIdentifier")) {
	case "com.microsoft.vscode":
		return "VS Code"
	case "com.microsoft.vscodeinsiders":
		return "VS Code Insiders"
	case "com.vscodium":
		return "VSCodium"
	case "com.todesktop.230313mzl4w4u92":
		return "Cursor"
	case "com.exafunction.windsurf":
		return "Windsurf"
	case "com.google.antigravity":
		return "Antigravity"
	}
	return ""
}

// ideDirectories are the directory names, lower case, that name a VS Code based editor wherever
// they are.
var ideDirectories = map[string]string{
	"visual studio code.app":            "VS Code",
	"microsoft vs code":                 "VS Code",
	"visual-studio-code":                "VS Code",
	".vscode-server":                    "VS Code",
	"visual studio code - insiders.app": "VS Code Insiders",
	"microsoft vs code insiders":        "VS Code Insiders",
	"code-insiders":                     "VS Code Insiders",
	".vscode-server-insiders":           "VS Code Insiders",
	"vscodium.app":                      "VSCodium",
	"vscodium":                          "VSCodium",
	".vscodium-server":                  "VSCodium",
	"cursor.app":                        "Cursor",
	".cursor-server":                    "Cursor",
	"windsurf.app":                      "Windsurf",
	".windsurf-server":                  "Windsurf",
	"antigravity.app":                   "Antigravity",
	".antigravity-server":               "Antigravity",
}

// ideProgramDirectories are names a person's own directory could have too, so they count only
// directly under a directory programs are installed in (programParents).
var ideProgramDirectories = map[string]string{
	"code": "VS Code", "codium": "VSCodium", "cursor": "Cursor", "windsurf": "Windsurf", "antigravity": "Antigravity",
}

var programParents = map[string]bool{"share": true, "lib": true, "opt": true, "programs": true, "program files": true}

// IDEOfProgram names the VS Code based editor whose installation holds the program at p, "" when
// none does: an editor's own program, its helpers, or the server a remote window runs.
func IDEOfProgram(p string) string {
	if _, extension := extensionIDE(p); extension {
		return ""
	}
	return ideFromInstallPath(p)
}

// ideFromInstallPath names the editor a path inside its installation belongs to.
func ideFromInstallPath(p string) string {
	segments := strings.Split(path.Dir(slashLower(p)), "/")
	for i := len(segments) - 1; i >= 0; i-- {
		if ide := ideDirectories[segments[i]]; ide != "" {
			return ide
		}
		if i > 0 && programParents[segments[i-1]] {
			if ide := ideProgramDirectories[segments[i]]; ide != "" {
				return ide
			}
		}
	}
	return ""
}

// insideDesktopApp reports whether executable belongs to a macOS application bundle or a Windows
// packaged app, such as the copy of the CLI a desktop app carries.
func insideDesktopApp(executable string) bool {
	p := slashLower(executable)
	return strings.Contains(p, ".app/contents/") || strings.Contains(p, "/windowsapps/")
}

// hasTerminalVariable reports whether a terminal that sets no TERM_PROGRAM left its own variable.
func hasTerminalVariable(value func(string) string) bool {
	for _, key := range []string{"WT_SESSION", "VTE_VERSION", "KONSOLE_VERSION", "KITTY_WINDOW_ID", "ALACRITTY_WINDOW_ID", "SSH_TTY"} {
		if value(key) != "" {
			return true
		}
	}
	return false
}

// slashLower is p in lower case with Windows separators as slashes, whatever OS reads it.
func slashLower(p string) string {
	return strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
}

// codexReleaseBinary is the name of a Codex release's program: "codex", or with the target it was
// built for, as the Homebrew cask installs it ("codex-aarch64-apple-darwin").
var codexReleaseBinary = regexp.MustCompile(`^codex(?:-(?:aarch64|x86_64)-[a-z0-9_-]+)?(?:\.exe)?$`)

// IsHarnessExecutable reports whether p is the program of Claude Code or Codex. Claude Code's
// native installer names the program for its version (.../claude/versions/2.1.0). An agent run by
// an interpreter has that interpreter as its program, which is not matched (IsHarnessScript).
func IsHarnessExecutable(harness, p string) bool {
	p = slashLower(p)
	base := path.Base(p)
	switch harness {
	case HarnessClaudeCode:
		return base == "claude" || base == "claude.exe" || strings.HasSuffix(path.Dir(p), "/claude/versions")
	case HarnessCodexCLI:
		return codexReleaseBinary.MatchString(base)
	}
	return false
}

// harnessScripts match the script an interpreter runs as the agent: Claude Code before it shipped a
// native program (npm, and its editor extension's copy), and Codex's npm launcher.
var harnessScripts = map[string]*regexp.Regexp{
	HarnessClaudeCode: regexp.MustCompile(`(?:/@anthropic-ai/claude-code|/extensions/anthropic\.claude-code-[^/]+/resources/claude-code)/cli\.m?js$`),
	HarnessCodexCLI:   regexp.MustCompile(`/@openai/codex/bin/codex\.m?js$`),
}

// IsHarnessScript reports whether p is the script of Claude Code or Codex that an interpreter runs.
func IsHarnessScript(harness, p string) bool {
	script := harnessScripts[harness]
	return script != nil && script.MatchString(slashLower(p))
}

// IsCodexDaemon reports whether executable is the copy of Codex kept under its home that the
// terminal clients of one account share as a background server. It is installed by whichever Codex
// started it, so its path names no install.
func IsCodexDaemon(executable string) bool {
	return strings.Contains(slashLower(executable), "/packages/app-server-daemon/releases/")
}
