package agentproc

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// An editor's extension runs the agent from the editor's extension host; the editor's product.json
// says its version. Only the process that started the agent counts.
func TestEditorVersionReadsTheEditorThatStartedTheAgent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("arguments are not read on Windows")
	}
	root := tempRoot(t)
	product := func(dir, body string) { writeFile(t, filepath.Join(dir, "product.json"), body) }

	// A remote window: the server's node runs the extension host.
	server := filepath.Join(root, ".vscode-server", "cli", "servers", "Stable-abc", "server")
	product(server, `{"nameShort":"Code","version":"1.151.1"}`)
	remoteNode := writeFile(t, filepath.Join(server, "node"), "elf")
	// Cursor's remote server keeps no cli/servers/Stable-* directory: its node is in bin/linux-x64/<commit>.
	cursorServer := filepath.Join(root, ".cursor-server", "bin", "linux-x64", "5bc9968f8fd296fb222e9752a5194c9ae05aa760")
	product(cursorServer, `{"version":"3.36.4"}`)
	cursorNode := writeFile(t, filepath.Join(cursorServer, "node"), "elf")
	// macOS: the extension host is a helper inside the app.
	app := filepath.Join(root, "Applications", "Cursor.app", "Contents")
	product(filepath.Join(app, "Resources", "app"), `{"version":"3.30.2","vscodeVersion":"1.99.3"}`)
	helper := writeFile(t, filepath.Join(app, "Frameworks", "Cursor Helper (Plugin).app", "Contents", "MacOS", "Cursor Helper (Plugin)"), "elf")
	// Linux: resources/app beside the program.
	code := filepath.Join(root, "usr", "share", "code")
	product(filepath.Join(code, "resources", "app"), `{"version":"1.151.0"}`)
	linuxCode := writeFile(t, filepath.Join(code, "code"), "elf")
	// A product.json whose version is not one.
	bad := filepath.Join(root, ".windsurf-server", "bin", "x")
	product(bad, `{"version":"1.0; rm -rf /"}`)
	badNode := writeFile(t, filepath.Join(bad, "node"), "elf")
	// An editor at a path that names none, such as a tarball in Downloads.
	tarball := writeFile(t, filepath.Join(root, "Downloads", "VSCode-linux-x64", "code"), "elf")

	agent := writeFile(t, filepath.Join(root, ".vscode-server", "extensions", "anthropic.claude-code-2.1.358-linux-x64", "resources", "native-binary", "claude"), "elf")
	for name, tc := range map[string]struct {
		ide      string
		launcher process
		above    process
		want     string
	}{
		"remote window":            {"VS Code", process{executable: remoteNode}, process{}, "1.151.1"},
		"cursor remote window":     {"Cursor", process{executable: cursorNode}, process{}, "3.36.4"},
		"macOS app":                {"Cursor", process{executable: helper}, process{}, "3.30.2"},
		"linux install":            {"VS Code", process{executable: linuxCode}, process{}, "1.151.0"},
		"another editor":           {"Cursor", process{executable: remoteNode}, process{}, ""},
		"not a version":            {"Windsurf", process{executable: badNode}, process{}, ""},
		"no editor named":          {"", process{executable: remoteNode}, process{}, ""},
		"replaced while running":   {"VS Code", process{executable: linuxCode, replaced: true}, process{}, ""},
		"an editor further up":     {"VS Code", process{executable: tarball}, process{executable: linuxCode}, ""},
		"launcher is not readable": {"VS Code", process{}, process{executable: linuxCode}, ""},
	} {
		tc.launcher.parent, tc.above.parent = 13, 1
		tree := map[int]process{
			10: {executable: "/bin/sh", parent: 11},
			11: {executable: agent, parent: 12},
			12: tc.launcher,
			13: tc.above,
		}
		s := testSystem(tree, nil)
		if got := s.editorVersionOf(tc.ide, s.find(asymptoteobserve.HarnessClaudeCode, 10).launcher); got != tc.want {
			t.Errorf("%s: version %q, want %q", name, got, tc.want)
		}
	}

	// A wrapper script the extension started: the editor is what started the script.
	script := writeFile(t, filepath.Join(root, "envs", "e", "bin", "claude"), "#!/bin/bash")
	wrapper := writeFile(t, filepath.Join(root, "envs", "e", "share", "wrap", "wrap-claude.2.1.355"), "elf")
	tree := map[int]process{
		10: {executable: "/bin/sh", parent: 11},
		11: {executable: wrapper, args: []string{wrapper}, parent: 12},
		12: {executable: "/bin/bash", args: []string{"/bin/bash", "--norc", script, agent}, parent: 13},
		13: {executable: remoteNode, parent: 1},
	}
	s := testSystem(tree, nil)
	if got := s.editorVersionOf("VS Code", s.find(asymptoteobserve.HarnessClaudeCode, 10).launcher); got != "1.151.1" {
		t.Errorf("through a wrapper: version %q", got)
	}

	if asymptoteobserve.IDEOfProgram(agent) != "" {
		t.Error("an extension's copy of the agent names an editor install")
	}
}
