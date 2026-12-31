package asymptoteobserve

import (
	"reflect"
	"testing"
)

func TestLaunchFor(t *testing.T) {
	agent := func(name, version string) *UserAgentInfo { return &UserAgentInfo{Name: name, Version: version} }
	const (
		claudeInVSCode = "/Users/a/.vscode/extensions/anthropic.claude-code-2.1.300-darwin-arm64/resources/native-binary/claude"
		claudeInCursor = "/Users/a/.cursor/extensions/anthropic.claude-code-2.1.300-darwin-arm64/resources/native-binary/claude"
		codexInVSCode  = `C:\Users\a\.vscode\extensions\openai.chatgpt-26.1.0-win32-x64\bin\windows-x86_64\codex.exe`
		codexInCursor  = "/home/a/.cursor-server/extensions/openai.chatgpt-26.1.0-linux-x64/bin/linux-x86_64/codex"
		npmCodex       = "/home/a/.npm-global/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
	)
	type env = map[string]string
	for name, tc := range map[string]struct {
		harness, executable string
		env                 env
		want                Launch
	}{
		"Claude extension in VS Code": {HarnessClaudeCode, claudeInVSCode, env{"CLAUDE_CODE_ENTRYPOINT": "claude-vscode"}, Launch{LaunchSurfaceIDEExtension, agent("VS Code", "")}},
		"Claude extension in Cursor":  {HarnessClaudeCode, claudeInCursor, env{"CLAUDE_CODE_ENTRYPOINT": "claude-vscode"}, Launch{LaunchSurfaceIDEExtension, agent("Cursor", "")}},
		"Codex extension in VS Code":  {HarnessCodexCLI, codexInVSCode, nil, Launch{LaunchSurfaceIDEExtension, agent("VS Code", "")}},
		"Codex extension in Cursor":   {HarnessCodexCLI, codexInCursor, nil, Launch{LaunchSurfaceIDEExtension, agent("Cursor", "")}},
		"remote Insiders window": {HarnessCodexCLI, "/home/a/.vscode-server-insiders/extensions/openai.chatgpt-26.1.0/bin/linux-x86_64/codex", nil,
			Launch{LaunchSurfaceIDEExtension, agent("VS Code Insiders", "")}},
		"portable install names no editor": {HarnessCodexCLI, "/srv/editor/data/extensions/openai.chatgpt-26.1.0/bin/linux-x86_64/codex", nil, Launch{Surface: LaunchSurfaceIDEExtension}},
		"extension with the CLI elsewhere": {HarnessClaudeCode, "/usr/local/bin/claude",
			env{"CLAUDE_CODE_ENTRYPOINT": "claude-vscode", "__CFBundleIdentifier": "com.todesktop.230313mzl4w4u92"}, Launch{LaunchSurfaceIDEExtension, agent("Cursor", "")}},
		"extension, editor unknown": {HarnessClaudeCode, "", env{"CLAUDE_CODE_ENTRYPOINT": "claude-vscode"}, Launch{Surface: LaunchSurfaceIDEExtension}},
		// The editor was opened from another terminal, whose variables it hands on.
		"extension under a terminal's variables": {HarnessCodexCLI, codexInCursor, env{"TERM_PROGRAM": "iTerm.app", "TERM_PROGRAM_VERSION": "3.6"}, Launch{LaunchSurfaceIDEExtension, agent("Cursor", "")}},
		"extension under an Orca pane":           {HarnessCodexCLI, codexInCursor, env{"TERM_PROGRAM": "Orca"}, Launch{LaunchSurfaceIDEExtension, agent("Cursor", "")}},

		"VS Code terminal, macOS": {HarnessClaudeCode, "", env{"CLAUDE_CODE_ENTRYPOINT": "cli", "TERM_PROGRAM": "vscode", "TERM_PROGRAM_VERSION": "1.120.0",
			"VSCODE_GIT_ASKPASS_MAIN": "/Applications/Visual Studio Code.app/Contents/Resources/app/extensions/git/dist/askpass-main.js"}, Launch{LaunchSurfaceIDETerminal, agent("VS Code", "1.120.0")}},
		"VS Code terminal, Linux": {HarnessCodexCLI, npmCodex, env{"TERM_PROGRAM": "vscode", "VSCODE_GIT_ASKPASS_NODE": "/usr/share/code/code"}, Launch{LaunchSurfaceIDETerminal, agent("VS Code", "")}},
		"Cursor terminal, Windows": {HarnessCodexCLI, "", env{"TERM_PROGRAM": "vscode", "VSCODE_GIT_ASKPASS_NODE": `C:\Users\a\AppData\Local\Programs\cursor\Cursor.exe`},
			Launch{LaunchSurfaceIDETerminal, agent("Cursor", "")}},
		"Cursor terminal without the git extension": {HarnessClaudeCode, "", env{"TERM_PROGRAM": "vscode", "CURSOR_TRACE_ID": "t"}, Launch{LaunchSurfaceIDETerminal, agent("Cursor", "")}},
		// VS Code opened from Cursor's terminal inherits CURSOR_TRACE_ID.
		"VS Code opened from Cursor": {HarnessCodexCLI, "", env{"TERM_PROGRAM": "vscode", "CURSOR_TRACE_ID": "t", "VSCODE_GIT_ASKPASS_NODE": "/usr/share/code/code"}, Launch{LaunchSurfaceIDETerminal, agent("VS Code", "")}},
		// "vscode" alone is any editor built on VS Code; a guess would call Cursor VS Code.
		"unnamed VS Code family":       {HarnessCodexCLI, "", env{"TERM_PROGRAM": "vscode", "TERM_PROGRAM_VERSION": "1.99"}, Launch{Surface: LaunchSurfaceIDETerminal}},
		"unknown editor in ~/code":     {HarnessCodexCLI, "", env{"TERM_PROGRAM": "vscode", "VSCODE_GIT_ASKPASS_NODE": "/home/a/code/fork/bin/fork"}, Launch{Surface: LaunchSurfaceIDETerminal}},
		"Zed terminal":                 {HarnessClaudeCode, "", env{"TERM_PROGRAM": "zed", "TERM_PROGRAM_VERSION": "0.220"}, Launch{LaunchSurfaceIDETerminal, agent("Zed", "0.220")}},
		"JetBrains terminal":           {HarnessClaudeCode, "", env{"CLAUDE_CODE_ENTRYPOINT": "cli", "TERMINAL_EMULATOR": "JetBrains-JediTerm"}, Launch{LaunchSurfaceIDETerminal, agent("JetBrains", "")}},
		"JetBrains or the other one":   {HarnessCodexCLI, "", env{"TERM_PROGRAM": "tmux", "TERMINAL_EMULATOR": "JetBrains-JediTerm"}, Launch{}},
		"Orca pane":                    {HarnessCodexCLI, npmCodex, env{"TERM_PROGRAM": "Orca", "TERM_PROGRAM_VERSION": "1.4"}, Launch{LaunchSurfaceIDETerminal, agent("Orca", "1.4")}},
		"Orca chat":                    {HarnessClaudeCode, "", env{"CLAUDE_CODE_ENTRYPOINT": "orca"}, Launch{UserAgent: agent("Orca", "")}},
		"terminal":                     {HarnessCodexCLI, npmCodex, env{"TERM_PROGRAM": "iTerm.app"}, Launch{Surface: LaunchSurfaceTerminal}},
		"tmux in an IDE":               {HarnessCodexCLI, npmCodex, env{"TERM_PROGRAM": "tmux", "CURSOR_TRACE_ID": "t"}, Launch{Surface: LaunchSurfaceTerminal}},
		"terminal without a name":      {HarnessCodexCLI, npmCodex, env{"VTE_VERSION": "7800"}, Launch{Surface: LaunchSurfaceTerminal}},
		"interactive Claude, no names": {HarnessClaudeCode, "", env{"CLAUDE_CODE_ENTRYPOINT": "cli"}, Launch{Surface: LaunchSurfaceTerminal}},
		"claude -p in a terminal":      {HarnessClaudeCode, "", env{"CLAUDE_CODE_ENTRYPOINT": "sdk-cli", "TERM_PROGRAM": "iTerm.app"}, Launch{Surface: LaunchSurfaceTerminal}},
		"claude -p in a cron job":      {HarnessClaudeCode, "", env{"CLAUDE_CODE_ENTRYPOINT": "sdk-cli"}, Launch{}},
		"Agent SDK program":            {HarnessClaudeCode, "", env{"CLAUDE_CODE_ENTRYPOINT": "sdk-ts", "TERM_PROGRAM": "iTerm.app"}, Launch{}},
		"Codex in the desktop app":     {HarnessCodexCLI, "/Applications/Codex.app/Contents/Resources/codex", env{"TERM_PROGRAM": "iTerm.app"}, Launch{}},
		// Claude Code's entrypoint is inherited by a Codex it runs.
		"Codex run by Claude's extension": {HarnessCodexCLI, npmCodex, env{"CLAUDE_CODE_ENTRYPOINT": "claude-vscode"}, Launch{}},
		"nothing known":                   {HarnessCodexCLI, "", nil, Launch{}},
		"another harness":                 {"cursor", "", env{"TERM_PROGRAM": "iTerm.app"}, Launch{}},
		"another harness in Orca":         {"gemini_cli", "", env{"TERM_PROGRAM": "Orca"}, Launch{UserAgent: agent("Orca", "")}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := LaunchFor(tc.harness, tc.executable, func(key string) string { return tc.env[key] }); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("LaunchFor = %q %+v, want %q %+v", got.Surface, got.UserAgent, tc.want.Surface, tc.want.UserAgent)
			}
		})
	}
}

// A wrapper the extension started in its own copy's place names the editor through that copy.
func TestLaunchThroughAWrapper(t *testing.T) {
	const wrapper = "/home/a/envs/agents/share/wrap/claude-code/bin/wrap-claude.2.1.355"
	extension := map[string]string{"CLAUDE_CODE_ENTRYPOINT": "claude-vscode"}
	for name, tc := range map[string]struct {
		harness, copy string
		env           map[string]string
		want          Launch
	}{
		"VS Code": {HarnessClaudeCode, "/home/a/.vscode-server/extensions/anthropic.claude-code-2.1.358-linux-x64/resources/native-binary/claude", extension,
			Launch{LaunchSurfaceIDEExtension, &UserAgentInfo{Name: "VS Code"}}},
		"Cursor": {HarnessClaudeCode, "/home/a/.cursor-server/extensions/anthropic.claude-code-2.1.358-linux-x64/resources/native-binary/claude", extension,
			Launch{LaunchSurfaceIDEExtension, &UserAgentInfo{Name: "Cursor"}}},
		"Codex": {HarnessCodexCLI, "/home/a/.cursor-server/extensions/openai.chatgpt-26.1.0-linux-x64/bin/linux-x86_64/codex", nil,
			Launch{LaunchSurfaceIDEExtension, &UserAgentInfo{Name: "Cursor"}}},
		"no copy":                {HarnessClaudeCode, "", extension, Launch{Surface: LaunchSurfaceIDEExtension}},
		"another file of it":     {HarnessClaudeCode, "/home/a/.vscode-server/extensions/anthropic.claude-code-2.1.358-linux-x64/settings.json", extension, Launch{Surface: LaunchSurfaceIDEExtension}},
		"the other agent's copy": {HarnessCodexCLI, "/home/a/.vscode-server/extensions/anthropic.claude-code-2.1.358-linux-x64/resources/native-binary/claude", nil, Launch{}},
		"a terminal's cli":       {HarnessClaudeCode, "/home/a/.vscode-server/extensions/anthropic.claude-code-2.1.358-linux-x64/resources/native-binary/claude", map[string]string{"CLAUDE_CODE_ENTRYPOINT": "cli"}, Launch{Surface: LaunchSurfaceTerminal}},
	} {
		if got := LaunchThrough(tc.harness, wrapper, tc.copy, func(key string) string { return tc.env[key] }); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: LaunchThrough = %q %+v, want %q %+v", name, got.Surface, got.UserAgent, tc.want.Surface, tc.want.UserAgent)
		}
	}
}

func TestIsHarnessExecutable(t *testing.T) {
	for p, want := range map[string]string{
		"/home/a/.local/share/claude/versions/2.1.300":                            HarnessClaudeCode,
		"/usr/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe":          HarnessClaudeCode,
		"/home/a/micromamba/envs/agents/bin/claude":                               HarnessClaudeCode,
		`C:\Users\a\.local\bin\claude.exe`:                                        HarnessClaudeCode,
		"/home/a/micromamba/envs/agents/bin/codex":                                HarnessCodexCLI,
		"/opt/homebrew/Caskroom/codex/0.180.0/codex-aarch64-apple-darwin":         HarnessCodexCLI,
		`C:\Users\a\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.EXE`: HarnessCodexCLI,
		"/usr/bin/node": "",
		"/bin/sh":       "",
		"/usr/lib/codex/bin/codex-code-mode-host": "",
		"/home/a/claude/run.sh":                   "",
	} {
		for _, harness := range []string{HarnessClaudeCode, HarnessCodexCLI, "cursor"} {
			if got := IsHarnessExecutable(harness, p); got != (harness == want) {
				t.Errorf("IsHarnessExecutable(%q, %q) = %t", harness, p, got)
			}
		}
	}
}

func TestIsHarnessScript(t *testing.T) {
	for p, want := range map[string]string{
		"/home/a/micromamba/envs/agents/lib/node_modules/@anthropic-ai/claude-code/cli.js":            HarnessClaudeCode,
		"/home/a/.vscode-server/extensions/anthropic.claude-code-2.0.10/resources/claude-code/cli.js": HarnessClaudeCode,
		`C:\Users\a\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js`:                HarnessClaudeCode,
		"/usr/lib/node_modules/@openai/codex/bin/codex.js":                                            HarnessCodexCLI,
		"/home/a/src/cli.js": "",
		"/usr/lib/node_modules/@anthropic-ai/claude-code/node_modules/x/cli.js": "",
	} {
		for _, harness := range []string{HarnessClaudeCode, HarnessCodexCLI, "cursor"} {
			if got := IsHarnessScript(harness, p); got != (harness == want) {
				t.Errorf("IsHarnessScript(%q, %q) = %t", harness, p, got)
			}
		}
	}
}

func TestIsCodexDaemon(t *testing.T) {
	if !IsCodexDaemon("/home/a/.codex/packages/app-server-daemon/releases/0.180.0-x86_64-unknown-linux-musl/bin/codex") {
		t.Error("the daemon's own copy was not recognized")
	}
	if IsCodexDaemon("/usr/lib/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex") {
		t.Error("npm's copy was taken for the daemon's")
	}
}
