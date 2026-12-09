package hooks

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
	"github.com/pelletier/go-toml/v2"
)

// Beacon is a guest in Mistral Vibe's hooks.toml: other tools may register their own [[hooks]] here,
// a hook name must be unique across every hooks file Vibe loads, and a file Vibe cannot parse stops
// the agent. So the properties pinned below are the ones that make a line-based edit of someone
// else's file defensible -- the bytes above Beacon's block are untouched, the write is verified
// against a re-parse before it lands, the block is found again by its command rather than by a
// comment a serializing rewrite would drop, and the one document shape that cannot take an appended
// [[hooks]] is refused rather than broken -- plus the two Vibe-specific safety choices: strict is
// never written, and pre_llm is never subscribed.

// A hooks file with a comment block and the user's own hook, so "leave everything above byte for
// byte" and "keep the user's hooks" have something to protect.
const vibeSampleConfig = `# Mistral Vibe hooks.
# Hand-written; edit with care.

[[hooks]]
name = "notify-on-done"
type = "notification"
command = "terminal-notifier -title Vibe -message 'done'"
timeout = 15
`

func vibeUserPath(t *testing.T) string {
	t.Helper()
	testenv.SetHome(t, t.TempDir())
	t.Setenv(vibeEnvHome, filepath.Join(t.TempDir(), "vibe-home"))
	path, err := vibeConfigPath(LevelUser)
	if err != nil {
		t.Fatalf("vibeConfigPath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	return path
}

func writeVibeFixture(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
}

func installVibeFixture(t *testing.T, path string) {
	t.Helper()
	if err := installVibeHooks(path, "/opt/beacon/bin/beacon-hooks", "/var/log/beacon/runtime.jsonl", "/etc/beacon/config.json"); err != nil {
		t.Fatalf("installVibeHooks returned error: %v", err)
	}
}

func parseVibeFixture(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	parsed := map[string]interface{}{}
	if err := toml.Unmarshal([]byte(readFile(t, path)), &parsed); err != nil {
		t.Fatalf("the config Beacon wrote is not valid TOML: %v\n---\n%s", err, readFile(t, path))
	}
	return parsed
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

// VIBE_HOME moves Vibe's whole data root, so on a machine that sets it ~/.vibe is not where the
// runtime looks and an install that ignored it would write into a file nothing reads.
func TestVibeConfigPathHonorsVibeHome(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	home := filepath.Join(t.TempDir(), "elsewhere")
	t.Setenv(vibeEnvHome, home)

	path, err := vibeConfigPath(LevelUser)
	if err != nil {
		t.Fatalf("vibeConfigPath: %v", err)
	}
	if want := filepath.Join(home, vibeHooksFileName); path != want {
		t.Fatalf("vibeConfigPath = %q, want %q", path, want)
	}
}

func TestVibeConfigPathDefaultsToDotVibeUnderHome(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv(vibeEnvHome, "")

	path, err := vibeConfigPath(LevelUser)
	if err != nil {
		t.Fatalf("vibeConfigPath: %v", err)
	}
	if want := filepath.Join(home, vibeHomeDirName, vibeHooksFileName); path != want {
		t.Fatalf("vibeConfigPath = %q, want %q", path, want)
	}
}

// Refusing is the point. Vibe reads one user-level hooks file, so a project-scoped install that
// silently fell back to user scope would give an operator a machine-wide install when they asked for
// a repository-scoped one, with nothing to say that is what happened.
func TestVibeProjectScopeIsRefused(t *testing.T) {
	if _, err := vibeConfigPath(LevelProject); err == nil {
		t.Fatal("vibeConfigPath(LevelProject) returned no error; a silent fallback to user scope " +
			"would install machine-wide without saying so")
	}
}

// ---------------------------------------------------------------------------
// The emitted block
// ---------------------------------------------------------------------------

// Every event the installer subscribes to is written with the dispatching subcommand and a timeout.
// pre_llm is deliberately absent: it fires before each model call and carries only the model name,
// which post_llm also carries alongside the usage that makes post_llm worth recording, so
// subscribing would spawn a process per model call to record nothing new.
func TestVibeInstallWritesEveryEventItSubscribesTo(t *testing.T) {
	path := vibeUserPath(t)
	writeVibeFixture(t, path, vibeSampleConfig)
	installVibeFixture(t, path)

	byType := map[string]vibeHookEntry{}
	for _, entry := range vibeHookEntries(parseVibeFixture(t, path)) {
		if !hookcmd.IsEndpointHook(entry.Command, vibePlatformName) {
			continue
		}
		byType[entry.Type] = entry
	}
	if len(byType) != len(vibeEvents) {
		t.Fatalf("wrote %d Beacon hook entries, want %d", len(byType), len(vibeEvents))
	}
	if _, ok := byType["pre_llm"]; ok {
		t.Fatal("Beacon subscribed to pre_llm; it carries only the model name post_llm also carries, " +
			"so this spawns a process per model call for nothing")
	}
	for _, event := range vibeEvents {
		entry, ok := byType[event.eventType]
		if !ok {
			t.Fatalf("no hook entry for %s", event.eventType)
		}
		if !strings.HasSuffix(entry.Command, " "+vibeEventSubcommand) {
			t.Fatalf("%s command = %q, want it to end in the %s subcommand", event.eventType, entry.Command, vibeEventSubcommand)
		}
		if !strings.Contains(entry.Command, "--platform mistral_vibe") {
			t.Fatalf("%s command = %q, want --platform mistral_vibe", event.eventType, entry.Command)
		}
		if entry.Timeout != event.timeout {
			t.Fatalf("%s timeout = %d, want %d", event.eventType, entry.Timeout, event.timeout)
		}
		// Vibe's hook timeout is seconds and its default is 60; a telemetry hook finishes in
		// milliseconds, so the ceilings are small and positive.
		if entry.Timeout < 1 {
			t.Fatalf("%s timeout = %d, want a positive ceiling", event.eventType, entry.Timeout)
		}
	}
}

// The adapter and the installer must agree on the exact set of events, or a type one side adds and
// the other does not is a silent gap: a subscribed type the adapter ignores records nothing, and an
// adapter case the installer never registers never fires. cli/beacon-hooks pins the same list.
func TestVibeSubscribesToExactlyTheAdapterEvents(t *testing.T) {
	want := map[string]bool{
		"session_start": true, "session_end": true, "pre_agent": true, "post_agent": true,
		"pre_tool": true, "post_tool": true, "post_llm": true, "notification": true,
	}
	got := map[string]bool{}
	for _, event := range vibeEvents {
		got[event.eventType] = true
	}
	if len(got) != len(want) {
		t.Fatalf("installer subscribes to %v, want %v", got, want)
	}
	for eventType := range want {
		if !got[eventType] {
			t.Fatalf("installer does not subscribe to %q", eventType)
		}
	}
}

// Beacon never writes `strict` (a strict Vibe hook denies the call or ends the turn on any failure,
// which a telemetry hook must never do) and never writes `match` (a hook with no match runs for
// every tool, which is what a telemetry hook wants). It writes exactly name, type, command, timeout.
func TestVibeEntriesNeverCarryStrictOrMatch(t *testing.T) {
	path := vibeUserPath(t)
	installVibeFixture(t, path)

	var doc struct {
		Hooks []map[string]interface{} `toml:"hooks"`
	}
	if err := toml.Unmarshal([]byte(readFile(t, path)), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	allowed := map[string]bool{"name": true, "type": true, "command": true, "timeout": true}
	for _, entry := range doc.Hooks {
		command, _ := entry["command"].(string)
		if !hookcmd.IsEndpointHook(command, vibePlatformName) {
			continue
		}
		for key := range entry {
			if !allowed[key] {
				t.Fatalf("Beacon hook entry carries %q; it writes only name, type, command, timeout", key)
			}
		}
	}
	if strings.Contains(readFile(t, path), "strict") {
		t.Fatal("the hooks file mentions strict; Beacon must never write it")
	}
}

// ---------------------------------------------------------------------------
// The user's file
// ---------------------------------------------------------------------------

// The property the whole design exists for. Beacon appends and never re-serializes, so the bytes
// above its block -- the user's own hook, its comments, the quoting, the ordering -- are exactly as
// the user left them.
func TestVibeInstallLeavesEverythingAboveItsBlockByteForByte(t *testing.T) {
	path := vibeUserPath(t)
	writeVibeFixture(t, path, vibeSampleConfig)
	installVibeFixture(t, path)

	updated := readFile(t, path)
	if !strings.HasPrefix(updated, vibeSampleConfig) {
		t.Fatalf("the original text is no longer a prefix of the file:\n---\n%s", updated)
	}
	for _, fragment := range []string{
		`name = "notify-on-done"`,
		"# Hand-written; edit with care.",
		`command = "terminal-notifier -title Vibe -message 'done'"`,
	} {
		if !strings.Contains(updated, fragment) {
			t.Fatalf("install lost %q from the user's config", fragment)
		}
	}
}

// A config that already has the user's own hook keeps it, and Beacon's go after.
func TestVibeInstallKeepsTheUsersOwnHooks(t *testing.T) {
	path := vibeUserPath(t)
	writeVibeFixture(t, path, vibeSampleConfig)
	installVibeFixture(t, path)

	entries := vibeHookEntries(parseVibeFixture(t, path))
	if len(entries) != len(vibeEvents)+1 {
		t.Fatalf("got %d entries, want the user's one plus Beacon's %d", len(entries), len(vibeEvents))
	}
	if entries[0].Name != "notify-on-done" || entries[0].Type != "notification" {
		t.Fatalf("the user's hook was not preserved first: %+v", entries[0])
	}
	if !strings.Contains(entries[0].Command, "terminal-notifier") {
		t.Fatalf("the user's hook command changed: %q", entries[0].Command)
	}
}

// A user's own hook whose command is spelled as a multi-line string must not block Beacon's install,
// uninstall or repair. The entries used to verify the rewrite are read from a real TOML parse, not a
// line scan, so a `"""` basic or `”'` literal value -- which a line scan reads as the bare opening
// delimiter -- compares equal to itself. Before this, any such file made install and uninstall fail
// with the misleading "would have left N hook entries rather than N".
func TestVibeInstallKeepsAUserHookWithAMultiLineCommand(t *testing.T) {
	for _, tc := range []struct {
		name     string
		config   string
		contains string
	}{
		{
			name: "triple-quoted basic string",
			config: `[[hooks]]
name = "guard"
type = "pre_tool"
command = """
echo checking
echo done
"""
timeout = 20
`,
			contains: "echo checking",
		},
		{
			name: "triple-quoted literal string with a quoted key",
			config: `[[hooks]]
name = "guard"
type = "pre_tool"
"command" = '''
echo 'a'
'''
`,
			contains: "echo 'a'",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := vibeUserPath(t)
			writeVibeFixture(t, path, tc.config)

			// Install must succeed and keep the user's hook with its real multi-line command.
			installVibeFixture(t, path)
			entries := vibeHookEntries(parseVibeFixture(t, path))
			if len(entries) != len(vibeEvents)+1 {
				t.Fatalf("got %d entries, want the user's one plus Beacon's %d", len(entries), len(vibeEvents))
			}
			if entries[0].Name != "guard" || !strings.Contains(entries[0].Command, tc.contains) {
				t.Fatalf("the user's multi-line hook was not preserved: %+v", entries[0])
			}
			if !strings.Contains(readFile(t, path), tc.contains) {
				t.Fatalf("the multi-line command text is gone from the file:\n%s", readFile(t, path))
			}

			// Uninstall must succeed and leave only the user's hook.
			removed, err := removeVibeHooks(path)
			if err != nil {
				t.Fatalf("uninstall returned error: %v", err)
			}
			if !removed {
				t.Fatal("uninstall reported nothing was removed")
			}
			after := vibeHookEntries(parseVibeFixture(t, path))
			if len(after) != 1 || after[0].Name != "guard" || !strings.Contains(after[0].Command, tc.contains) {
				t.Fatalf("uninstall left %+v, want only the user's multi-line hook", after)
			}
		})
	}
}

// Reinstalling replaces Beacon's entries rather than stacking a second copy, or every event would
// fire two hooks. A repair that changed the log path would otherwise leave two hooks per event.
func TestVibeReinstallReplacesRatherThanStacks(t *testing.T) {
	path := vibeUserPath(t)
	writeVibeFixture(t, path, vibeSampleConfig)
	installVibeFixture(t, path)

	if err := installVibeHooks(path, "/opt/beacon/bin/beacon-hooks", "/var/log/beacon/other.jsonl", "/etc/beacon/config.json"); err != nil {
		t.Fatalf("reinstall: %v", err)
	}

	entries := vibeHookEntries(parseVibeFixture(t, path))
	if len(entries) != len(vibeEvents)+1 {
		t.Fatalf("got %d entries after a reinstall, want the user's one plus Beacon's %d", len(entries), len(vibeEvents))
	}
	for _, entry := range entries {
		if strings.Contains(entry.Command, "runtime.jsonl") {
			t.Fatalf("a hook from the first install survived: %q", entry.Command)
		}
	}
	if got := strings.Count(readFile(t, path), vibeManagedComment); got != 1 {
		t.Fatalf("the managed-block comment appears %d times, want 1", got)
	}
}

// A config whose only hooks were Beacon's comes back to exactly what it was.
func TestVibeUninstallRestoresTheOriginalText(t *testing.T) {
	path := vibeUserPath(t)
	writeVibeFixture(t, path, vibeSampleConfig)
	installVibeFixture(t, path)

	removed, err := removeVibeHooks(path)
	if err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if !removed {
		t.Fatal("uninstall reported nothing was removed")
	}
	if got := readFile(t, path); got != vibeSampleConfig {
		t.Fatalf("uninstall did not restore the original:\n--- want ---\n%s\n--- got ---\n%s", vibeSampleConfig, got)
	}
}

// Comments another tool or a person wrote below Beacon's block must survive a reinstall, uninstall
// or repair. stripVibeHooks scans to the next header or EOF, so those trailing comment and blank
// lines fall inside the span it removes with Beacon's block; it must cut the removal back to Beacon's
// last value and keep them. verifyVibeRewrite compares parsed values only, so it cannot catch the loss.
func TestVibeUninstallKeepsCommentsBelowBeaconsBlock(t *testing.T) {
	t.Run("another tool's hook and comment after Beacon", func(t *testing.T) {
		path := vibeUserPath(t)
		writeVibeFixture(t, path, vibeSampleConfig)
		installVibeFixture(t, path)
		// Beacon appends its block last; another tool now registers below it, with its own comment.
		writeVibeFixture(t, path, readFile(t, path)+
			"\n# OtherTool hooks\n[[hooks]]\nname = \"other-guard\"\ntype = \"pre_tool\"\ncommand = \"other-tool-guard\"\ntimeout = 5\n")

		if _, err := removeVibeHooks(path); err != nil {
			t.Fatalf("uninstall: %v", err)
		}
		got := readFile(t, path)
		if !strings.Contains(got, "# OtherTool hooks") {
			t.Fatalf("the other tool's comment was dropped with Beacon's block:\n%s", got)
		}
		entries := vibeHookEntries(parseVibeFixture(t, path))
		if len(entries) != 2 {
			t.Fatalf("got %d entries, want the user's and the other tool's: %+v", len(entries), entries)
		}
		if !strings.Contains(got, "other-tool-guard") {
			t.Fatalf("the other tool's hook was dropped:\n%s", got)
		}
	})

	t.Run("a closing comment at end of file", func(t *testing.T) {
		path := vibeUserPath(t)
		writeVibeFixture(t, path, vibeSampleConfig)
		installVibeFixture(t, path)
		// A closing comment sits at EOF, directly below Beacon's block.
		writeVibeFixture(t, path, readFile(t, path)+"\n# keep this closing note\n")

		if _, err := removeVibeHooks(path); err != nil {
			t.Fatalf("uninstall: %v", err)
		}
		if got := readFile(t, path); !strings.Contains(got, "# keep this closing note") {
			t.Fatalf("the closing comment was dropped with Beacon's block:\n%s", got)
		}
	})
}

func TestVibeUninstallKeepsTheUsersOwnHooks(t *testing.T) {
	path := vibeUserPath(t)
	writeVibeFixture(t, path, vibeSampleConfig)
	installVibeFixture(t, path)

	if _, err := removeVibeHooks(path); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	entries := vibeHookEntries(parseVibeFixture(t, path))
	if len(entries) != 1 || entries[0].Name != "notify-on-done" {
		t.Fatalf("uninstall left %+v, want only the user's own hook", entries)
	}
}

func TestVibeUninstallIsIdempotent(t *testing.T) {
	path := vibeUserPath(t)
	writeVibeFixture(t, path, vibeSampleConfig)
	installVibeFixture(t, path)

	if removed, err := removeVibeHooks(path); err != nil || !removed {
		t.Fatalf("first uninstall: removed=%v err=%v", removed, err)
	}
	if removed, err := removeVibeHooks(path); err != nil || removed {
		t.Fatalf("second uninstall: removed=%v err=%v, want false and no error", removed, err)
	}
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

// Detection goes by the hook command, not by Beacon's comment, so it survives a tool that rewrites
// this file by serializing it -- which drops every comment, Beacon's label included.
func TestVibeDetectionSurvivesTheFileBeingReserialized(t *testing.T) {
	path := vibeUserPath(t)
	writeVibeFixture(t, path, vibeSampleConfig)
	installVibeFixture(t, path)

	parsed := parseVibeFixture(t, path)
	serialized, err := toml.Marshal(parsed)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	writeVibeFixture(t, path, string(serialized))
	if strings.Contains(readFile(t, path), vibeManagedComment) {
		t.Fatal("the fixture did not reproduce the rewrite; the comment survived")
	}

	if !isVibeInstalledAt(path) {
		t.Fatal("isVibeInstalledAt = false after the file was reserialized; detection must go by the " +
			"hook command, not by Beacon's comment")
	}
	removed, err := removeVibeHooks(path)
	if err != nil {
		t.Fatalf("uninstall after the rewrite: %v", err)
	}
	if !removed {
		t.Fatal("uninstall found nothing to remove after the file was reserialized")
	}
	for _, entry := range vibeHookEntries(parseVibeFixture(t, path)) {
		if hookcmd.IsEndpointHook(entry.Command, vibePlatformName) {
			t.Fatalf("a Beacon entry survived uninstall after the rewrite: %q", entry.Command)
		}
	}
}

// A config with a `hooks` array that is not Beacon's is not an install, and one with no hooks is
// not either. Reporting it installed would have an operator believe a machine is monitored when it
// is not.
func TestVibeIsInstalledGoesByTheCommand(t *testing.T) {
	path := vibeUserPath(t)

	writeVibeFixture(t, path, "# empty\n")
	if isVibeInstalledAt(path) {
		t.Fatal("isVibeInstalledAt = true for a config with no hooks")
	}

	writeVibeFixture(t, path, vibeSampleConfig)
	if isVibeInstalledAt(path) {
		t.Fatal("isVibeInstalledAt = true for somebody else's hook")
	}

	installVibeFixture(t, path)
	if !isVibeInstalledAt(path) {
		t.Fatal("isVibeInstalledAt = false after an install")
	}
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

// TOML does not allow [[hooks]] after `hooks = [...]`, so appending would leave a file Vibe refuses
// to load. That is the user's agent down, not a degraded install, so the install refuses and says
// what to do.
func TestVibeInstallRefusesAnInlineHooksArray(t *testing.T) {
	path := vibeUserPath(t)
	writeVibeFixture(t, path, `hooks = [{ name = "x", type = "pre_tool", command = "echo done" }]
`)

	err := installVibeHooks(path, "/opt/beacon/bin/beacon-hooks", "/var/log/beacon/runtime.jsonl", "")
	if err == nil {
		t.Fatal("install accepted an inline hooks array; the appended [[hooks]] would make the config " +
			"unloadable")
	}
	if strings.Contains(readFile(t, path), "beacon-hooks") {
		t.Fatal("the refused install still wrote to the file")
	}
}

// A config Vibe cannot load is one it is already refusing to start with. Writing into it would
// replace a problem the user can see with one Beacon caused.
func TestVibeInstallRefusesAnUnparsableConfig(t *testing.T) {
	path := vibeUserPath(t)
	broken := "default = \nthis is not toml\n"
	writeVibeFixture(t, path, broken)

	err := installVibeHooks(path, "/opt/beacon/bin/beacon-hooks", "/var/log/beacon/runtime.jsonl", "")
	if err == nil {
		t.Fatal("install accepted a config that is not valid TOML")
	}
	if got := readFile(t, path); got != broken {
		t.Fatalf("the refused install changed the file:\n%s", got)
	}
}

// An uninstall does not rewrite a file it cannot parse, and does not fail either: the hooks in it are
// not running whatever Beacon does.
func TestVibeUninstallLeavesAnUnparsableConfigAlone(t *testing.T) {
	path := vibeUserPath(t)
	broken := "[[hooks]\nname = \n"
	writeVibeFixture(t, path, broken)

	removed, err := removeVibeHooks(path)
	if err != nil {
		t.Fatalf("uninstall on an unparsable config returned an error: %v", err)
	}
	if removed {
		t.Fatal("uninstall claimed to remove hooks from a config it cannot parse")
	}
	if got := readFile(t, path); got != broken {
		t.Fatalf("uninstall changed an unparsable config:\n%s", got)
	}
}

// The safety net itself. Nothing this package writes reaches the disk without being parsed back and
// compared, so a scanning or quoting mistake fails the operation instead of damaging the file.
func TestVibeRewriteVerificationRejectsALostSetting(t *testing.T) {
	path := vibeUserPath(t)
	original := "title = \"my hooks\"\n\n" + vibeSampleConfig
	err := verifyVibeRewrite(path, original, strings.Replace(original, "title = \"my hooks\"\n", "", 1), nil)
	if err == nil {
		t.Fatal("verifyVibeRewrite accepted an edit that dropped a top-level key it does not own")
	}
}

func TestVibeRewriteVerificationRejectsAnAddedSetting(t *testing.T) {
	path := vibeUserPath(t)
	err := verifyVibeRewrite(path, vibeSampleConfig, "telemetry = false\n"+vibeSampleConfig, nil)
	if err == nil {
		t.Fatal("verifyVibeRewrite accepted an edit that added a top-level key")
	}
}

// ---------------------------------------------------------------------------
// File mode
// ---------------------------------------------------------------------------

// A hooks file Beacon brings into existence is 0600: it holds no secret today, but the stricter
// default matches the Kimi Code writer and costs nothing.
func TestVibeFreshConfigIsNotWorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	path := vibeUserPath(t)
	installVibeFixture(t, path)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("mode = %v, want 0600 for a file Beacon created", info.Mode().Perm())
	}
}

// An existing file keeps the mode the user chose for it.
func TestVibeInstallKeepsAnExistingFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	path := vibeUserPath(t)
	writeVibeFixture(t, path, vibeSampleConfig)
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	installVibeFixture(t, path)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0640 {
		t.Fatalf("mode = %v, want the 0640 the file already had", info.Mode().Perm())
	}
}

// ---------------------------------------------------------------------------
// Quoting and line endings
// ---------------------------------------------------------------------------

// Vibe runs a hook through cmd.exe on Windows and a POSIX shell elsewhere. A single-quoted path
// under `C:\Program Files\` would be looked up with the quotes in it on cmd.exe, the spawn would
// fail, and a fail-open hook would report success and collect nothing.
func TestVibeCommandIsQuotedForTheShellThatWillRunIt(t *testing.T) {
	command := vibeCommandPrefix(`C:\Program Files\Beacon\beacon-hooks.exe`, `C:\ProgramData\Beacon\runtime.jsonl`, "")
	if runtime.GOOS == "windows" {
		if !strings.HasPrefix(command, `"C:\Program Files\Beacon\beacon-hooks.exe"`) {
			t.Fatalf("command = %q, want a double-quoted path for cmd.exe", command)
		}
		if strings.Contains(command, "'") {
			t.Fatalf("command = %q; single quotes are literal characters in cmd.exe", command)
		}
	} else if !strings.HasPrefix(command, "'") {
		t.Fatalf("command = %q, want a single-quoted path for /bin/sh", command)
	}
}

// Whichever form was written, detection has to recognize it, or a repair adds a second hook beside
// the first and uninstall leaves both.
func TestVibeCommandIsRecognizedInBothQuotingForms(t *testing.T) {
	for name, command := range map[string]string{
		"posix":   `'/opt/beacon/bin/beacon-hooks' --platform mistral_vibe --log '/var/log/beacon/runtime.jsonl' vibe-event`,
		"windows": `"C:\Program Files\Beacon\beacon-hooks.exe" --platform mistral_vibe --log "C:\ProgramData\Beacon\runtime.jsonl" vibe-event`,
	} {
		t.Run(name, func(t *testing.T) {
			if !hookcmd.IsEndpointHook(command, vibePlatformName) {
				t.Fatalf("hookcmd.IsEndpointHook(%q) = false", command)
			}
			if hookcmd.IsEndpointHook(strings.Replace(command, "--platform mistral_vibe", "--platform claude", 1), vibePlatformName) {
				t.Fatal("a Claude Code hook was claimed as Vibe's")
			}
		})
	}
}

// A data root whose path contains a character TOML would have to escape must still produce a config
// the runtime can load. The command is rendered through the marshaller for exactly this.
func TestVibeCommandWithAwkwardPathStaysValidTOML(t *testing.T) {
	path := vibeUserPath(t)
	awkward := filepath.Join(t.TempDir(), `dir with "quotes" and \backslash`)
	if err := installVibeHooks(path, filepath.Join(awkward, "beacon-hooks"), "/var/log/beacon/runtime.jsonl", ""); err != nil {
		t.Fatalf("install with an awkward path: %v", err)
	}
	entries := vibeHookEntries(parseVibeFixture(t, path))
	if len(entries) != len(vibeEvents) {
		t.Fatalf("got %d entries, want %d", len(entries), len(vibeEvents))
	}
	if !strings.Contains(entries[0].Command, awkward) {
		t.Fatalf("the path did not survive TOML encoding: %q", entries[0].Command)
	}
}

// A CRLF hooks file stays CRLF: appending LF-terminated lines would leave mixed endings.
func TestVibeInstallMatchesTheExistingLineEnding(t *testing.T) {
	path := vibeUserPath(t)
	writeVibeFixture(t, path, strings.ReplaceAll(vibeSampleConfig, "\n", "\r\n"))
	installVibeFixture(t, path)

	updated := readFile(t, path)
	if strings.Count(updated, "\n") != strings.Count(updated, "\r\n") {
		t.Fatalf("install mixed line endings into a CRLF config:\n%q", updated)
	}
	if len(vibeHookEntries(parseVibeFixture(t, path))) != len(vibeEvents)+1 {
		t.Fatal("the CRLF config did not parse back into the expected hooks")
	}
}
