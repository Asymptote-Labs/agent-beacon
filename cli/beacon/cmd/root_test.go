package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/selfupdate"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/onboarding"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/updatecheck"
)

func TestPrintRootSplash(t *testing.T) {
	cmd := &cobra.Command{Use: "beacon"}
	var out bytes.Buffer
	cmd.SetOut(&out)

	printRootSplash(cmd)

	got := out.String()
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("root splash written to a buffer should not include ANSI escapes:\n%q", got)
	}
	for _, line := range beaconBanner {
		if len([]rune(line)) > 64 {
			t.Fatalf("banner line %q is too wide: got %d columns", line, len(line))
		}
	}
}

func TestPrintRootUpdateNotice(t *testing.T) {
	result := updatecheck.Result{
		CurrentVersion:  "v1.3.33",
		LatestVersion:   "v1.3.34",
		UpdateAvailable: true,
	}

	tests := []struct {
		name    string
		install selfupdate.Install
		command string
	}{
		{name: "homebrew", install: selfupdate.Install{Kind: selfupdate.InstallHomebrew}, command: "brew update && brew upgrade beacon"},
		{name: "system package", install: selfupdate.Install{Kind: selfupdate.InstallSystemPkg}, command: "sudo beacon endpoint update --apply"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			printRootUpdateNotice(&out, result, false, tt.install)
			got := out.String()
			for _, want := range []string{
				"Update available! v1.3.33 -> v1.3.34",
				"https://docs.beacon.sh/changelog/cli",
				"Run " + tt.command + " to update.",
			} {
				if !strings.Contains(got, want) {
					t.Fatalf("update notice missing %q:\n%s", want, got)
				}
			}
			if strings.Contains(got, "\x1b[") {
				t.Fatalf("uncolored update notice includes ANSI escapes: %q", got)
			}
		})
	}
}

func TestPrintRootUpdateNoticeDrawsAnAlignedBox(t *testing.T) {
	result := updatecheck.Result{CurrentVersion: "v1.3.33", LatestVersion: "v1.3.34", UpdateAvailable: true}
	for _, color := range []bool{false, true} {
		var out bytes.Buffer
		printRootUpdateNotice(&out, result, color, selfupdate.Install{Kind: selfupdate.InstallHomebrew})
		lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
		if len(lines) < 3 || !strings.Contains(lines[0], "╭") || !strings.Contains(lines[len(lines)-1], "╰") {
			t.Fatalf("color=%v: notice is not boxed:\n%s", color, out.String())
		}
		want := lipgloss.Width(lines[0])
		for _, line := range lines {
			if got := lipgloss.Width(line); got != want {
				t.Fatalf("color=%v: line %q is %d columns, border is %d:\n%s", color, line, got, want, out.String())
			}
		}
	}
}

func TestPrintRootUpdateNoticePointsOtherInstallsAtTheRelease(t *testing.T) {
	other := selfupdate.Install{Kind: selfupdate.InstallOther}
	for _, tt := range []struct {
		name   string
		result updatecheck.Result
		want   string
	}{
		{name: "release url", result: updatecheck.Result{CurrentVersion: "v1.3.33", LatestVersion: "v1.3.34", ReleaseURL: "https://example.test/v1.3.34"}, want: "https://example.test/v1.3.34"},
		{name: "no release url", result: updatecheck.Result{CurrentVersion: "v1.3.33", LatestVersion: "v1.3.34"}, want: beaconReleasesURL},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			printRootUpdateNotice(&out, tt.result, false, other)
			if !strings.Contains(out.String(), tt.want) {
				t.Fatalf("notice missing %q:\n%s", tt.want, out.String())
			}
			// `beacon endpoint update` cannot update these installs.
			if strings.Contains(out.String(), "endpoint update") {
				t.Fatalf("notice offers an updater that does not apply:\n%s", out.String())
			}
			if strings.Contains(out.String(), "MSI") {
				t.Fatalf("notice mentions the MSI for a binary the MSI did not install:\n%s", out.String())
			}
		})
	}
}

func TestPrintUpdateAdviceTellsAnMSIInstallToRunTheNewMSI(t *testing.T) {
	oldPath := msiBeaconPath
	t.Cleanup(func() { msiBeaconPath = oldPath })
	msiBeaconPath = func() string { return `C:\Program Files\Beacon\bin\beacon.exe` }

	var out bytes.Buffer
	msi := selfupdate.Install{Kind: selfupdate.InstallOther, BinaryPath: `c:\program files\beacon\bin\beacon.exe`}
	printUpdateAdvice(&out, msi, "https://example.test/v1.3.34")
	for _, want := range []string{"Download: https://example.test/v1.3.34", "run the new BeaconEndpointAgent MSI"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("advice missing %q:\n%s", want, out.String())
		}
	}
}

func TestRootUpdateNoticeSkipsNonInteractiveCommands(t *testing.T) {
	oldRefresh := rootStartUpdateRefresh
	t.Cleanup(func() { rootStartUpdateRefresh = oldRefresh })
	called := false
	rootStartUpdateRefresh = func() error {
		called = true
		return nil
	}

	cmd := &cobra.Command{}
	cmd.SetIn(bytes.NewBuffer(nil))
	cmd.SetOut(&bytes.Buffer{})
	maybePrintRootUpdateNotice(cmd)
	if called {
		t.Fatal("non-interactive root command started an update refresh")
	}
}

// isTerminal gates the full-screen onboarding wizard and the trace browser, so
// anything that is not a real terminal has to read as false.
//
// This previously tested os.ModeCharDevice, which /dev/null also sets. The result
// was that `beacon endpoint install < /dev/null` -- an ordinary shape for a wrapper
// script or an unattended run -- looked interactive, started the wizard against an
// input already at EOF, and failed the install with "onboarding cancelled".
func TestIsTerminalRejectsDevNullPipesAndRegularFiles(t *testing.T) {
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()

	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readEnd.Close()
	defer writeEnd.Close()

	regular, err := os.Create(filepath.Join(t.TempDir(), "redirected.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer regular.Close()

	for name, file := range map[string]*os.File{
		"/dev/null":    devNull,
		"pipe read":    readEnd,
		"pipe write":   writeEnd,
		"regular file": regular,
		"nil":          nil,
	} {
		if isTerminal(file) {
			t.Fatalf("isTerminal(%s) = true, want false", name)
		}
	}
}

func TestShowCachedUpdateNoticeReadsTheCacheAndRefreshesWhenStale(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	restoreVersion := setVersionForTest(t, "v1.3.33")
	defer restoreVersion()
	now := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	oldNow, oldRefresh, oldDetect := rootNow, rootStartUpdateRefresh, rootDetectInstall
	t.Cleanup(func() { rootNow, rootStartUpdateRefresh, rootDetectInstall = oldNow, oldRefresh, oldDetect })
	rootNow = func() time.Time { return now }
	rootDetectInstall = func() selfupdate.Install { return selfupdate.Install{Kind: selfupdate.InstallHomebrew} }
	refreshes := 0
	rootStartUpdateRefresh = func() error {
		refreshes++
		return nil
	}
	env := map[string]string{}
	getenv := func(k string) string { return env[k] }

	run := func() string {
		var out bytes.Buffer
		showCachedUpdateNotice(nil, &out, false, getenv)
		return out.String()
	}

	// No cache yet: nothing to show, one background refresh.
	if got := run(); got != "" || refreshes != 1 {
		t.Fatalf("empty cache: output %q, refreshes %d; want no output and 1 refresh", got, refreshes)
	}

	// A fresh cache with a newer release: the notice, no refresh.
	if err := updatecheck.SaveCache(updateCachePath(), updatecheck.Cache{LatestVersion: "v1.3.34", LastCheckedAt: now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got := run(); !strings.Contains(got, "Update available! v1.3.33 -> v1.3.34") || refreshes != 1 {
		t.Fatalf("fresh cache: output %q, refreshes %d; want notice and no refresh", got, refreshes)
	}

	// A stale cache still shows what it knows and schedules a refresh.
	if err := updatecheck.SaveCache(updateCachePath(), updatecheck.Cache{LatestVersion: "v1.3.34", LastCheckedAt: now.Add(-25 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got := run(); !strings.Contains(got, "Update available") || refreshes != 2 {
		t.Fatalf("stale cache: output %q, refreshes %d; want notice and a refresh", got, refreshes)
	}

	// The opt-out and CI turn off both the notice and the refresh.
	for _, kv := range [][2]string{{updatecheck.DisableEnv, "0"}, {"CI", "true"}} {
		env = map[string]string{kv[0]: kv[1]}
		if got := run(); got != "" || refreshes != 2 {
			t.Fatalf("%s=%s: output %q, refreshes %d; want nothing", kv[0], kv[1], got, refreshes)
		}
	}
}

func TestShowCachedUpdateNoticeSkipsDevBuilds(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	restoreVersion := setVersionForTest(t, "dev")
	defer restoreVersion()
	oldRefresh := rootStartUpdateRefresh
	t.Cleanup(func() { rootStartUpdateRefresh = oldRefresh })
	rootStartUpdateRefresh = func() error {
		t.Fatal("dev build started an update refresh")
		return nil
	}
	var out bytes.Buffer
	showCachedUpdateNotice(nil, &out, false, func(string) string { return "" })
	if out.Len() != 0 {
		t.Fatalf("dev build printed %q", out.String())
	}
}

func TestRootUpdatePrompt(t *testing.T) {
	now := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	setup := func(t *testing.T, choice int, chooseErr error, runErr error) (ran *[][]string, run func() (string, bool)) {
		testenv.SetHome(t, t.TempDir())
		restoreVersion := setVersionForTest(t, "v1.3.33")
		t.Cleanup(restoreVersion)
		oldNow, oldRefresh, oldDetect, oldChoose, oldRun := rootNow, rootStartUpdateRefresh, rootDetectInstall, rootChooseUpdate, rootRunUpdate
		t.Cleanup(func() {
			rootNow, rootStartUpdateRefresh, rootDetectInstall, rootChooseUpdate, rootRunUpdate = oldNow, oldRefresh, oldDetect, oldChoose, oldRun
		})
		rootNow = func() time.Time { return now }
		rootStartUpdateRefresh = func() error { return nil }
		rootDetectInstall = func() selfupdate.Install { return selfupdate.Install{Kind: selfupdate.InstallHomebrew} }
		rootChooseUpdate = func(_ io.Reader, out io.Writer, question, note string, options []onboarding.Option) (int, error) {
			fmt.Fprintln(out, question)
			fmt.Fprintln(out, note)
			for _, o := range options {
				fmt.Fprintln(out, o.Label)
			}
			return choice, chooseErr
		}
		var steps [][]string
		rootRunUpdate = func(s [][]string, _ io.Reader, _ io.Writer) error {
			steps = append(steps, s...)
			return runErr
		}
		if err := updatecheck.SaveCache(updateCachePath(), updatecheck.Cache{LatestVersion: "v1.3.34", LastCheckedAt: now}); err != nil {
			t.Fatal(err)
		}
		return &steps, func() (string, bool) {
			var out bytes.Buffer
			updated := showCachedUpdateNotice(strings.NewReader(""), &out, false, func(string) string { return "" })
			return out.String(), updated
		}
	}

	t.Run("update now runs the install's own updater", func(t *testing.T) {
		ran, run := setup(t, updateNow, nil, nil)
		got, updated := run()
		for _, want := range []string{
			"Update available · v1.3.33 -> v1.3.34",
			"Release notes: " + beaconCLIChangelogURL,
			"Update now (runs `brew update && brew upgrade beacon`)",
			"Skip until next version",
			"Beacon updated to v1.3.34",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("prompt missing %q:\n%s", want, got)
			}
		}
		if !updated {
			t.Fatal("a successful update did not stop the old binary")
		}
		if fmt.Sprint(*ran) != "[[brew update] [brew upgrade beacon]]" {
			t.Fatalf("ran %v", *ran)
		}
	})

	t.Run("a failed update says how to retry and carries on", func(t *testing.T) {
		_, run := setup(t, updateNow, nil, errors.New("exit status 1"))
		got, updated := run()
		if updated || !strings.Contains(got, "Update failed: exit status 1") || !strings.Contains(got, "Run `brew update && brew upgrade beacon` to try again.") {
			t.Fatalf("updated=%v output:\n%s", updated, got)
		}
	})

	for _, tt := range []struct {
		name   string
		choice int
		err    error
	}{
		{"skip", updateSkip, nil},
		{"esc", 0, onboarding.ErrPromptAborted},
	} {
		t.Run(tt.name+" asks again next time", func(t *testing.T) {
			ran, run := setup(t, tt.choice, tt.err, nil)
			if _, updated := run(); updated || len(*ran) != 0 {
				t.Fatalf("updated=%v ran=%v", updated, *ran)
			}
			if got, _ := run(); !strings.Contains(got, "Update available") {
				t.Fatalf("skip silenced the next run:\n%s", got)
			}
		})
	}

	t.Run("skip until next version stays quiet until a newer release", func(t *testing.T) {
		ran, run := setup(t, updateSkipUntil, nil, nil)
		if _, updated := run(); updated || len(*ran) != 0 {
			t.Fatalf("updated=%v ran=%v", updated, *ran)
		}
		if got, _ := run(); got != "" {
			t.Fatalf("skipped release prompted again:\n%s", got)
		}
		cache := updatecheck.LoadCache(updateCachePath())
		cache.LatestVersion = "v1.3.35"
		if err := updatecheck.SaveCache(updateCachePath(), cache); err != nil {
			t.Fatal(err)
		}
		if got, _ := run(); !strings.Contains(got, "v1.3.33 -> v1.3.35") {
			t.Fatalf("newer release was not offered:\n%s", got)
		}
	})

	t.Run("installs with nothing to run get the box", func(t *testing.T) {
		_, run := setup(t, updateNow, nil, nil)
		rootDetectInstall = func() selfupdate.Install { return selfupdate.Install{Kind: selfupdate.InstallOther} }
		got, updated := run()
		if updated || !strings.Contains(got, "╭") || strings.Contains(got, "Update now") {
			t.Fatalf("updated=%v output:\n%s", updated, got)
		}
	})
}

func TestUpdateStepsForTheSystemPackage(t *testing.T) {
	if runtime.GOOS == "windows" {
		if steps := updateSteps(selfupdate.Install{Kind: selfupdate.InstallSystemPkg}); steps != nil {
			t.Fatalf("windows steps %v", steps)
		}
		return
	}
	steps := updateSteps(selfupdate.Install{Kind: selfupdate.InstallSystemPkg, BinaryPath: "/opt/beacon/bin/beacon"})
	want := "[[sudo /opt/beacon/bin/beacon endpoint update --apply]]"
	if os.Geteuid() == 0 {
		want = "[[/opt/beacon/bin/beacon endpoint update --apply]]"
	}
	if fmt.Sprint(steps) != want {
		t.Fatalf("steps %v, want %s", steps, want)
	}
}
