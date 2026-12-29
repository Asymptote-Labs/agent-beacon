package agentproc

import (
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// An editor's extension runs the agent below the editor's extension host; the editor's product.json
// says its version.
func TestEditorVersionReadsTheEditorAboveTheAgent(t *testing.T) {
	root := tempRoot(t)
	product := func(dir, body string) { writeFile(t, filepath.Join(dir, "product.json"), body) }

	// A remote window: the server's node runs the extension host.
	server := filepath.Join(root, ".vscode-server", "cli", "servers", "Stable-abc", "server")
	product(server, `{"nameShort":"Code","version":"1.151.1"}`)
	remoteNode := writeFile(t, filepath.Join(server, "node"), "elf")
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

	extensionCopy := writeFile(t, filepath.Join(root, ".vscode-server", "extensions", "anthropic.claude-code-2.1.358-linux-x64", "resources", "native-binary", "claude"), "elf")
	for name, tc := range map[string]struct {
		ide, host, want string
	}{
		"remote window":       {"VS Code", remoteNode, "1.151.1"},
		"macOS app":           {"Cursor", helper, "3.30.2"},
		"linux install":       {"VS Code", linuxCode, "1.151.0"},
		"another editor":      {"Cursor", remoteNode, ""},
		"not a version":       {"Windsurf", badNode, ""},
		"no editor named":     {"", remoteNode, ""},
		"the extension's own": {"VS Code", extensionCopy, ""},
	} {
		tree := map[int]process{
			10: {executable: "/bin/sh", parent: 11},
			11: {executable: extensionCopy, parent: 12},
			12: {executable: tc.host, parent: 13},
			13: {executable: tc.host, parent: 1},
		}
		if tc.host == extensionCopy {
			tree[12] = process{executable: "/sbin/init", parent: 1}
		}
		if got := testSystem(tree, nil).editorVersion(tc.ide, 10); got != tc.want {
			t.Errorf("%s: version %q, want %q", name, got, tc.want)
		}
	}
	if asymptoteobserve.IDEOfProgram(extensionCopy) != "" {
		t.Error("an extension's copy of the agent names an editor install")
	}
}
