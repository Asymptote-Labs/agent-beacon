package hooks

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestInstallHermesConfigPreservesExistingSettingsAndHooks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	existing := `model: anthropic/claude-sonnet-4.6
hooks_auto_accept: true
hooks:
  pre_tool_call:
    - matcher: terminal
      command: ~/.hermes/agent-hooks/user-policy.sh
      timeout: 5
`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}

	if err := installHermesConfig(path, "/tmp/beacon hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("installHermesConfig returned error: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	text := string(data)
	// The command now begins with a quote, so the YAML emitter single-quotes the whole scalar and
	// doubles the quotes inside it. The value a parser hands back is unchanged, which is what the hook
	// assertions below are about -- so they are made against that rather than against the on-disk
	// escaping. The preserved-settings assertions stay on the raw text, where the escaping is the point.
	parsed := strings.ReplaceAll(text, "''", "'")
	for _, want := range []string{
		"--log '/tmp/runtime.jsonl'",
		"--config '/tmp/config.json'",
		"'/tmp/beacon hooks' --platform hermes",
	} {
		if !strings.Contains(parsed, want) {
			t.Fatalf("Hermes hook command missing %q:\n%s", want, text)
		}
	}
	for _, want := range []string{
		"model:",
		"anthropic/claude-sonnet-4.6",
		"hooks_auto_accept: true",
		"~/.hermes/agent-hooks/user-policy.sh",
		"on_session_start:",
		"pre_llm_call:",
		"pre_tool_call:",
		"post_tool_call:",
		"pre_approval_request:",
		"post_approval_response:",
		"subagent_start:",
		"subagent_stop:",
		"on_session_end:",
		"on_session_finalize:",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("Hermes config missing %q:\n%s", want, text)
		}
	}
}

func TestInstallHermesConfigReplacesOnlyHermesBeaconHooks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	existing := `hooks:
  post_tool_call:
    - command: env BEACON_ENDPOINT_MODE=1 old-beacon-hooks --platform hermes post-tool
    - command: /tmp/asym-hooks --platform hermes post-tool
    - command: env BEACON_ENDPOINT_MODE=1 beacon-hooks --platform factory post-tool
    - command: echo keep
`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}

	if err := installHermesConfig(path, "/tmp/new-beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("installHermesConfig returned error: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	text := string(data)
	if strings.Contains(text, "old-beacon-hooks") || strings.Contains(text, "asym-hooks") {
		t.Fatalf("old Hermes endpoint hook was not replaced:\n%s", text)
	}
	for _, want := range []string{"--platform factory", "echo keep", "/tmp/new-beacon-hooks"} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected preserved hooks and new hook %q:\n%s", want, text)
		}
	}
}

func TestRemoveHermesEndpointHooksPreservesOtherHooks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	existing := `hooks:
  pre_tool_call:
    - matcher: terminal
      command: echo keep
    - command: env BEACON_ENDPOINT_MODE=1 beacon-hooks --platform hermes pre-tool
    - command: env BEACON_ENDPOINT_MODE=1 beacon-hooks --platform factory pre-tool
`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}

	changed, err := removeHermesEndpointHooks(path)
	if err != nil {
		t.Fatalf("removeHermesEndpointHooks returned error: %v", err)
	}
	if !changed {
		t.Fatal("expected endpoint hook removal")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	text := string(data)
	if strings.Contains(text, "--platform hermes") {
		t.Fatalf("Hermes endpoint hook was not removed:\n%s", text)
	}
	if !strings.Contains(text, "echo keep") || !strings.Contains(text, "--platform factory") {
		t.Fatalf("non-Hermes hooks were not preserved:\n%s", text)
	}
}

// hermesTestHome moves the home directory to a temporary one, clears every variable that moves
// Hermes's home, and returns Hermes's native root there.
func hermesTestHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("HERMES_HOME", "")
	t.Setenv("HERMES_DATA_DIR_SUFFIX", "")
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "LocalAppData"))
	if runtime.GOOS == "windows" {
		return filepath.Join(home, "LocalAppData", "hermes")
	}
	return filepath.Join(home, ".hermes")
}

func TestHermesHookStatusDetectsInstalled(t *testing.T) {
	native := hermesTestHome(t)
	path := filepath.Join(native, "config.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`hooks:
  on_session_end:
    - command: env BEACON_ENDPOINT_MODE=1 beacon-hooks --platform hermes session-end
`), 0600); err != nil {
		t.Fatal(err)
	}

	status := HermesHookStatus(HermesOptions{Level: LevelUser, UserMode: true})
	if !status.Installed {
		t.Fatalf("HermesHookStatus installed = false, status=%#v", status)
	}
	if status.ConfigPath != path {
		t.Fatalf("ConfigPath = %q, want %q", status.ConfigPath, path)
	}
}

func TestHermesProjectLevelReturnsClearError(t *testing.T) {
	if _, err := hermesConfigPath(LevelProject); err == nil || !strings.Contains(err.Error(), "user-level config only") {
		t.Fatalf("hermesConfigPath project err = %v, want user-level config only", err)
	}
}

// Install, status and uninstall resolve one config.yaml, the one Hermes reads: under HERMES_HOME
// when it is set, under the sticky profile when one is active, and ~/.hermes otherwise.
func TestHermesHooksInstallStatusUninstallAgreeOnHermesHome(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, native string) string
	}{
		{"unset", func(t *testing.T, native string) string { return native }},
		{"HERMES_HOME", func(t *testing.T, native string) string {
			dir := filepath.Join(t.TempDir(), "hermes-data")
			t.Setenv("HERMES_HOME", dir)
			return dir
		}},
		{"relative HERMES_HOME", func(t *testing.T, native string) string {
			t.Chdir(t.TempDir())
			cwd, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("HERMES_HOME", "relative-hermes")
			return filepath.Join(cwd, "relative-hermes")
		}},
		{"active profile", func(t *testing.T, native string) string {
			profile := filepath.Join(native, "profiles", "work")
			if err := os.MkdirAll(profile, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(native, "active_profile"), []byte("work\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return profile
		}},
		{"HERMES_HOME names a profile", func(t *testing.T, native string) string {
			profile := filepath.Join(t.TempDir(), "profiles", "coder")
			t.Setenv("HERMES_HOME", profile)
			return profile
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			native := hermesTestHome(t)
			want := filepath.Join(tc.setup(t, native), "config.yaml")
			opts := HermesOptions{Level: LevelUser, UserMode: true}

			installed, err := InstallHermes(opts)
			if err != nil {
				t.Fatalf("InstallHermes: %v", err)
			}
			if installed.ConfigPath != want {
				t.Fatalf("InstallHermes ConfigPath = %q, want %q", installed.ConfigPath, want)
			}
			if !isHermesInstalledAt(want) {
				t.Fatalf("no Beacon hooks in %s after install", want)
			}
			if want != filepath.Join(native, "config.yaml") {
				if _, err := os.Stat(filepath.Join(native, "config.yaml")); !os.IsNotExist(err) {
					t.Fatalf("InstallHermes also wrote the default config.yaml: %v", err)
				}
			}
			status := HermesHookStatus(opts)
			if !status.Installed || status.ConfigPath != want {
				t.Fatalf("HermesHookStatus = %#v, want installed at %q", status, want)
			}
			if !IsHermesInstalled(opts) {
				t.Fatal("IsHermesInstalled = false after install")
			}

			removed, err := UninstallHermes(opts)
			if err != nil {
				t.Fatalf("UninstallHermes: %v", err)
			}
			if removed.ConfigPath != want {
				t.Fatalf("UninstallHermes ConfigPath = %q, want %q", removed.ConfigPath, want)
			}
			if _, err := os.Stat(want); !os.IsNotExist(err) {
				t.Fatalf("config.yaml holding only Beacon hooks was not removed: %v", err)
			}
			if status := HermesHookStatus(opts); status.Installed || status.ConfigPath != want {
				t.Fatalf("HermesHookStatus after uninstall = %#v, want not installed at %q", status, want)
			}
		})
	}
}

// Hermes refuses to start when active_profile names a profile it cannot use, so hook install must
// fail rather than write the default profile's config.yaml.
func TestHermesHooksRefuseUnusableActiveProfile(t *testing.T) {
	native := hermesTestHome(t)
	if err := os.MkdirAll(native, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(native, "active_profile"), []byte("gone\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	opts := HermesOptions{Level: LevelUser, UserMode: true}
	if _, err := InstallHermes(opts); err == nil || !strings.Contains(err.Error(), "active profile") {
		t.Fatalf("InstallHermes err = %v, want the active profile named", err)
	}
	for _, path := range []string{filepath.Join(native, "config.yaml"), filepath.Join(native, "profiles", "gone")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("InstallHermes created %s: %v", path, err)
		}
	}
	if status := HermesHookStatus(opts); status.Installed {
		t.Fatalf("HermesHookStatus = %#v, want not installed", status)
	}
}

// hermesHandWrittenConfig is a config.yaml as a person keeps it: comments, YAML 1.1 booleans
// written as on, off, yes and no, blank lines, keys in their own order, a float, a block scalar,
// and hooks of their own in the middle of the file.
const hermesHandWrittenConfig = `# Hermes Agent configuration. Edited by hand; see the team wiki before changing.
model: anthropic/claude-sonnet-4.6

terminal:
    # Never let the agent run without the sandbox on this machine.
    docker_mount_cwd_to_workspace: off
    persistent_shell: on   # keeps cd between commands
    timeout: 2.5

hooks:
  pre_tool_call:
    - matcher: terminal
      command: ~/.hermes/agent-hooks/user-policy.sh
      timeout: 2.5
      description: blocks rm -rf outside the workspace # ours, not Beacon's
# Hooks above are reviewed by the security team.

compression:
  enabled: yes
  summary_prompt: |
    Keep file paths.
    Keep error messages verbatim.
streaming:
  enabled: no
`

// hermesOutsideHooks returns the lines of a config.yaml outside its top-level hooks block.
func hermesOutsideHooks(t *testing.T, text string) string {
	t.Helper()
	doc, err := parseHermesDocument([]byte(text))
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, text)
	}
	if doc.hooksKey == nil {
		return text
	}
	return strings.Join(doc.lines[:doc.start], "") + "<hooks>\n" + strings.Join(doc.lines[doc.end:], "")
}

func hermesCommentLines(text string) map[string]int {
	counts := map[string]int{}
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			counts[strings.TrimSpace(line[i:])]++
		}
	}
	return counts
}

func installHermesForTest(t *testing.T, path string) string {
	t.Helper()
	if err := installHermesConfig(path, "/opt/beacon/bin/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("installHermesConfig: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Installing rewrites only the hooks block. Everything else in the file keeps every byte: its
// comments, its order, its blank lines, and on/off/yes/no as written rather than quoted into
// strings Hermes would read as true.
func TestInstallHermesConfigKeepsTheRestOfTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(hermesHandWrittenConfig), 0600); err != nil {
		t.Fatal(err)
	}
	text := installHermesForTest(t, path)

	if got, want := hermesOutsideHooks(t, text), hermesOutsideHooks(t, hermesHandWrittenConfig); got != want {
		t.Fatalf("install changed the file outside its hooks block:\n--- got\n%s\n--- want\n%s", got, want)
	}
	for comment, count := range hermesCommentLines(hermesHandWrittenConfig) {
		if got := hermesCommentLines(text)[comment]; got != count {
			t.Errorf("comment %q appears %d times, want %d:\n%s", comment, got, count, text)
		}
	}
	for _, quoted := range []string{`"off"`, `"on"`, `"yes"`, `"no"`} {
		if strings.Contains(text, quoted) {
			t.Errorf("install quoted a boolean as %s:\n%s", quoted, text)
		}
	}
	if !isHermesInstalledAt(path) {
		t.Fatalf("status does not see the hooks install wrote:\n%s", text)
	}
}

// A hook of the person's own keeps every field, including ones Beacon does not know and a
// fractional timeout, which Beacon used to drop or fail to read.
func TestInstallHermesConfigKeepsUserHookFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(hermesHandWrittenConfig), 0600); err != nil {
		t.Fatal(err)
	}
	text := installHermesForTest(t, path)

	var config struct {
		Hooks map[string][]map[string]interface{} `yaml:"hooks"`
	}
	if err := yaml.Unmarshal([]byte(text), &config); err != nil {
		t.Fatal(err)
	}
	user := config.Hooks["pre_tool_call"][0]
	want := map[string]interface{}{
		"matcher":     "terminal",
		"command":     "~/.hermes/agent-hooks/user-policy.sh",
		"timeout":     2.5,
		"description": "blocks rm -rf outside the workspace",
	}
	if !reflect.DeepEqual(user, want) {
		t.Fatalf("user's hook = %#v, want %#v", user, want)
	}
	if n := len(config.Hooks["pre_tool_call"]); n != 2 {
		t.Fatalf("pre_tool_call has %d entries, want the user's and Beacon's:\n%s", n, text)
	}
	if !isHermesInstalledAt(path) {
		t.Fatal("status reports not installed")
	}
}

// Installing again changes nothing, and uninstalling gives back the file as it was.
func TestHermesConfigReinstallAndUninstallRoundTrip(t *testing.T) {
	for name, original := range map[string]string{
		"hooks in the middle": hermesHandWrittenConfig,
		"no hooks":            "# mine\nmodel: m\nterminal:\n  persistent_shell: off\n",
		"hooks last with trailing comments": "model: m\nhooks:\n  on_session_end:\n    - command: ~/bin/notify\n" +
			"# a note at the end\n\n# and another\n",
		"indented document": "  model: m\n  hooks:\n    on_session_end:\n      - command: ~/bin/notify\n  streaming:\n    enabled: off\n",
		"crlf":              "model: m\r\nterminal:\r\n  persistent_shell: off\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			first := installHermesForTest(t, path)
			if second := installHermesForTest(t, path); second != first {
				t.Fatalf("second install changed the file:\n--- first\n%s\n--- second\n%s", first, second)
			}
			if strings.Contains(original, "\r\n") && strings.Count(first, "\n") != strings.Count(first, "\r\n") {
				t.Fatalf("install mixed line endings into a CRLF file:\n%q", first)
			}
			changed, err := removeHermesEndpointHooks(path)
			if err != nil || !changed {
				t.Fatalf("remove = %v, %v", changed, err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := hermesOutsideHooks(t, string(data)), hermesOutsideHooks(t, original); got != want {
				t.Fatalf("uninstall changed the file outside its hooks block:\n--- got\n%s\n--- want\n%s", got, want)
			}
			if name != "hooks in the middle" && string(data) != original {
				t.Fatalf("uninstall did not give back the original:\n--- got\n%q\n--- want\n%q", data, original)
			}
			if isHermesInstalledAt(path) {
				t.Fatal("status still reports installed")
			}
		})
	}
}

// A file Beacon cannot edit without risking the rest of it is refused and left alone.
func TestInstallHermesConfigRefusesWhatItCannotSplice(t *testing.T) {
	for name, original := range map[string]string{
		"invalid":           "model: [unclosed\n",
		"two documents":     "model: m\n---\nmodel: n\n",
		"duplicate key":     "model: m\nmodel: n\n",
		"flow mapping":      "{model: m}\n",
		"not a mapping":     "- model\n",
		"hooks not a map":   "hooks: [a]\n",
		"event not a list":  "hooks:\n  pre_tool_call: echo\n",
		"document end mark": "model: m\n...\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			if err := installHermesConfig(path, "/opt/beacon/bin/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err == nil {
				t.Fatal("install succeeded")
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(data) != original {
				t.Fatalf("refused install still changed the file:\n%s", data)
			}
		})
	}
}

// An empty file, a comment-only file and a bare null document hold no settings; install adds the
// hooks and keeps the comments, and uninstall removes a file left with nothing in it.
func TestHermesConfigWithoutSettings(t *testing.T) {
	for name, original := range map[string]string{
		"missing":      "",
		"empty":        "",
		"comment only": "# set up later\n",
		"null":         "~\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if name != "missing" {
				if err := os.WriteFile(path, []byte(original), 0600); err != nil {
					t.Fatal(err)
				}
			}
			text := installHermesForTest(t, path)
			if !strings.HasPrefix(text, strings.TrimPrefix(original, "~\n")) || !strings.Contains(text, "hooks:\n") {
				t.Fatalf("install wrote:\n%s", text)
			}
			if _, err := removeHermesEndpointHooks(path); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if strings.TrimSpace(strings.TrimPrefix(original, "~\n")) == "" {
				if !os.IsNotExist(err) {
					t.Fatalf("uninstall left %q", data)
				}
				return
			}
			if err != nil || string(data) != original {
				t.Fatalf("uninstall left %q, %v", data, err)
			}
		})
	}
}

// hermesTestBeaconHook is a Beacon hook command as an older install wrote it.
const hermesTestBeaconHook = "env BEACON_ENDPOINT_MODE=1 beacon-hooks --platform hermes session-end"

// hermesDecodedHooks reads config.yaml as Hermes does, aliases and merge keys resolved, and returns
// each event's commands, marking Beacon's as "beacon".
func hermesDecodedHooks(t *testing.T, path string) map[string][]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Hooks map[string][]struct {
			Command string `yaml:"command"`
		} `yaml:"hooks"`
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		t.Fatalf("parse: %v\n%s", err, data)
	}
	out := map[string][]string{}
	for event, entries := range config.Hooks {
		out[event] = []string{}
		for _, entry := range entries {
			command := entry.Command
			if strings.Contains(command, "--platform hermes") {
				command = "beacon"
			}
			out[event] = append(out[event], command)
		}
	}
	return out
}

func writeHermesTestConfig(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// An event list or hooks mapping written as an alias is edited as a copy of its own: install adds
// Beacon's hook to that event alone, and the anchored node and the other events that point at it
// keep what they had. Uninstall gives back what Hermes read before.
func TestHermesConfigEditsAnAliasedEventAsItsOwnCopy(t *testing.T) {
	for name, original := range map[string]string{
		"anchored in hooks":      "hooks:\n  pre_tool_call: &tool\n    - command: ~/bin/policy\n  post_tool_call: *tool\n",
		"anchored outside hooks": "x-common: &common\n  - command: ~/bin/policy\nhooks:\n  pre_tool_call: *common\n  post_tool_call: *common\n",
		"hooks mapping is alias": "x-hooks: &shared\n  pre_tool_call:\n    - command: ~/bin/policy\n  post_tool_call:\n    - command: ~/bin/policy\nhooks: *shared\n",
		"entry is an alias":      "x-policy: &policy\n  command: ~/bin/policy\nhooks:\n  pre_tool_call:\n    - *policy\n  post_tool_call:\n    - *policy\n",
		"anchored, not aliased":  "hooks:\n  pre_tool_call: &tool\n    - command: ~/bin/policy\n  post_tool_call:\n    - command: ~/bin/policy\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := writeHermesTestConfig(t, original)
			before := hermesDecodedHooks(t, path)
			text := installHermesForTest(t, path)

			after := hermesDecodedHooks(t, path)
			for _, event := range []string{"pre_tool_call", "post_tool_call"} {
				want := append(append([]string{}, before[event]...), "beacon")
				if !reflect.DeepEqual(after[event], want) {
					t.Errorf("%s = %v, want %v:\n%s", event, after[event], want, text)
				}
			}
			if strings.Contains(original, "x-") {
				var was, now map[string]interface{}
				_ = yaml.Unmarshal([]byte(original), &was)
				_ = yaml.Unmarshal([]byte(text), &now)
				for key := range was {
					if strings.HasPrefix(key, "x-") && !reflect.DeepEqual(was[key], now[key]) {
						t.Errorf("install changed the anchored %s: %v, was %v", key, now[key], was[key])
					}
				}
			}
			if !isHermesInstalledAt(path) {
				t.Fatal("status reports not installed")
			}
			if changed, err := removeHermesEndpointHooks(path); err != nil || !changed {
				t.Fatalf("remove = %v, %v", changed, err)
			}
			if got := hermesDecodedHooks(t, path); !reflect.DeepEqual(got, before) {
				t.Fatalf("after uninstall hooks = %v, want %v", got, before)
			}
		})
	}
}

// Hooks a YAML merge key supplies are refused: an explicit event Beacon added would replace the
// merged one. A merge key that supplies no hooks, or one overridden by a hooks key of the file's
// own, is no obstacle, and uninstall keeps an emptied block when removing it would uncover merged
// hooks.
func TestHermesConfigAndYAMLMergeKeys(t *testing.T) {
	for name, original := range map[string]string{
		"inside hooks":                "x-base: &base\n  pre_tool_call:\n    - command: ~/bin/policy\nhooks:\n  <<: *base\n",
		"at the top level, supplying": "x-base: &base\n  hooks:\n    pre_tool_call:\n      - command: ~/bin/policy\n<<: *base\nmodel: m\n",
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			path := writeHermesTestConfig(t, original)
			if err := installHermesConfig(path, "/opt/beacon/bin/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err == nil || !strings.Contains(err.Error(), "merge key") {
				t.Fatalf("install err = %v, want a merge key refusal", err)
			}
			if data, _ := os.ReadFile(path); string(data) != original {
				t.Fatalf("refused install changed the file:\n%s", data)
			}
		})
	}

	t.Run("top level merge without hooks", func(t *testing.T) {
		original := "x-base: &base\n  model: m\n<<: *base\nstreaming:\n  enabled: off\n"
		path := writeHermesTestConfig(t, original)
		text := installHermesForTest(t, path)
		if !strings.HasPrefix(text, original) {
			t.Fatalf("install changed the file before its new hooks block:\n%s", text)
		}
		if _, err := removeHermesEndpointHooks(path); err != nil {
			t.Fatal(err)
		}
		if data, _ := os.ReadFile(path); string(data) != original {
			t.Fatalf("uninstall left:\n%s", data)
		}
	})

	t.Run("own hooks key over merged hooks", func(t *testing.T) {
		original := "x-base: &base\n  hooks:\n    pre_tool_call:\n      - command: ~/bin/merged\n<<: *base\nhooks:\n  on_session_end:\n    - command: ~/bin/notify\n"
		path := writeHermesTestConfig(t, original)
		installHermesForTest(t, path)
		if got := hermesDecodedHooks(t, path)["on_session_end"]; !reflect.DeepEqual(got, []string{"~/bin/notify", "beacon"}) {
			t.Fatalf("on_session_end = %v", got)
		}
		if _, err := removeHermesEndpointHooks(path); err != nil {
			t.Fatal(err)
		}
		if data, _ := os.ReadFile(path); string(data) != original {
			t.Fatalf("uninstall left:\n%s", data)
		}
	})

	t.Run("uninstall keeps an emptied block over merged hooks", func(t *testing.T) {
		original := "x-base: &base\n  hooks:\n    pre_tool_call:\n      - command: ~/bin/merged\n<<: *base\nhooks:\n  on_session_end:\n    - command: " + hermesTestBeaconHook + "\n"
		path := writeHermesTestConfig(t, original)
		if changed, err := removeHermesEndpointHooks(path); err != nil || !changed {
			t.Fatalf("remove = %v, %v", changed, err)
		}
		if got := hermesDecodedHooks(t, path); len(got) != 0 {
			t.Fatalf("uninstall uncovered merged hooks: %v", got)
		}
	})
}

// yaml.v3 counts a lone carriage return and NEL, LS and PS as line breaks. A file using one is
// refused by install and uninstall and left unchanged, never edited at lines that are not the
// hooks block, and status still reads it.
func TestHermesConfigWithOtherLineBreaks(t *testing.T) {
	for name, brk := range map[string]string{
		"carriage return":     "\r",
		"next line":           "\u0085",
		"line separator":      "\u2028",
		"paragraph separator": "\u2029",
	} {
		t.Run(name, func(t *testing.T) {
			// Two of them before the hooks block and a key after it put the next key's line past
			// the end of the lines split at "\n".
			original := "model: m" + brk + "streaming: off" + brk + "max_turns: 9\nhooks:\n  on_session_end:\n    - command: " +
				hermesTestBeaconHook + "\nstreaming_enabled: on\n"
			path := writeHermesTestConfig(t, original)
			if !isHermesInstalledAt(path) {
				t.Error("status does not see the hook")
			}
			if err := installHermesConfig(path, "/opt/beacon/bin/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err == nil {
				t.Error("install succeeded")
			}
			if _, err := removeHermesEndpointHooks(path); err == nil {
				t.Error("uninstall succeeded")
			}
			if data, _ := os.ReadFile(path); string(data) != original {
				t.Fatalf("file changed:\n%q", data)
			}
		})
	}
}
