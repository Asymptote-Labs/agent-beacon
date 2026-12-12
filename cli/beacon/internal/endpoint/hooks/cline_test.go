package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// clineRenderedArgv extracts the argv the installer substituted into the plugin.
//
// Parsed back out of the source rather than compared as a string: argv is the whole point of this
// install shape, so the test asserts on the decoded array a host would spawn.
func clineRenderedArgv(t *testing.T, source string) []string {
	t.Helper()
	match := regexp.MustCompile(`(?m)^const beaconArgv: string\[\] = (\[.*?\])$`).FindStringSubmatch(source)
	if len(match) != 2 {
		t.Fatalf("no beaconArgv assignment in rendered plugin:\n%s", source)
	}
	var argv []string
	if err := json.Unmarshal([]byte(match[1]), &argv); err != nil {
		t.Fatalf("decode beaconArgv %q: %v", match[1], err)
	}
	return argv
}

func TestInstallClinePluginWritesManagedPlugin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "beacon.ts")
	if err := clineExtension.install(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("install returned error: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read plugin: %v", err)
	}
	text := string(data)
	for _, want := range []string{
		clineManagedPluginMarker,
		"BeaconEndpointPlugin",
		"BEACON_CLINE_DEBUG",
		"beforeTool",
		"afterTool",
		"beforeRun",
		"afterRun",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("plugin missing %q:\n%s", want, text)
		}
	}

	argv := clineRenderedArgv(t, text)
	if argv[0] != "/tmp/beacon-hooks" {
		t.Errorf("argv[0] = %q, want the hook binary", argv[0])
	}
	// The subcommand is the whole point of the invocation: without it the binary runs its root
	// command, exits, and every Cline event is silently dropped.
	if argv[len(argv)-1] != "cline-event" {
		t.Errorf("argv = %v, want it to end with cline-event", argv)
	}
	for _, want := range [][2]string{
		{"--platform", "cline"},
		{"--log", "/tmp/runtime.jsonl"},
		{"--config", "/tmp/config.json"},
	} {
		if !clineArgvHasFlag(argv, want[0], want[1]) {
			t.Errorf("argv = %v, want %s %s", argv, want[0], want[1])
		}
	}
}

func clineArgvHasFlag(argv []string, flag, value string) bool {
	for i, arg := range argv {
		if arg == flag {
			return i+1 < len(argv) && argv[i+1] == value
		}
	}
	return false
}

// Every path reaches the plugin through JSON encoding, which is why a Windows path needs no
// per-shell quoting: the backslashes and spaces that break a POSIX-quoted command line survive a
// round trip unchanged.
func TestRenderClinePluginEncodesWindowsPaths(t *testing.T) {
	binary := `C:\Program Files\Beacon\hooks\beacon-hooks.exe`
	logPath := `C:\ProgramData\Beacon\logs\runtime.jsonl`
	source, err := clineExtension.render(binary, logPath, `C:\ProgramData\Beacon\config.json`)
	if err != nil {
		t.Fatalf("render returned error: %v", err)
	}
	argv := clineRenderedArgv(t, source)
	if argv[0] != binary {
		t.Errorf("argv[0] = %q, want %q", argv[0], binary)
	}
	if !clineArgvHasFlag(argv, "--log", logPath) {
		t.Errorf("argv = %v, want the unmangled log path", argv)
	}
}

func TestClinePluginPathsPerLevel(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CLINE_DIR", "")

	userPath, err := clinePluginPath(LevelUser)
	if err != nil {
		t.Fatalf("clinePluginPath(user) returned error: %v", err)
	}
	if want := filepath.Join(home, ".cline", "plugins", "beacon.ts"); userPath != want {
		t.Errorf("user plugin path = %q, want %q", userPath, want)
	}

	projectPath, err := clinePluginPath(LevelProject)
	if err != nil {
		t.Fatalf("clinePluginPath(project) returned error: %v", err)
	}
	if !strings.HasSuffix(projectPath, filepath.Join(".cline", "plugins", "beacon.ts")) {
		t.Errorf("project plugin path = %q, want it under .cline/plugins", projectPath)
	}

	if _, err := clinePluginPath("nonsense"); err == nil {
		t.Error("clinePluginPath accepted an unknown level")
	}
}

// Cline loads global plugins from $CLINE_DIR/plugins when CLINE_DIR is set, so the user-level
// plugin goes there; a project plugin stays in <cwd>/.cline/plugins.
func TestClinePluginPathFollowsClineDir(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	clineDir := t.TempDir()
	t.Setenv("CLINE_DIR", clineDir)
	userPath, err := clinePluginPath(LevelUser)
	if err != nil {
		t.Fatalf("clinePluginPath(user): %v", err)
	}
	if want := filepath.Join(clineDir, "plugins", "beacon.ts"); userPath != want {
		t.Fatalf("user plugin path = %q, want %q", userPath, want)
	}
	t.Chdir(t.TempDir())
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	projectPath, err := clinePluginPath(LevelProject)
	if err != nil {
		t.Fatalf("clinePluginPath(project): %v", err)
	}
	if want := filepath.Join(cwd, ".cline", "plugins", "beacon.ts"); projectPath != want {
		t.Fatalf("project plugin path = %q, want %q", projectPath, want)
	}
}
