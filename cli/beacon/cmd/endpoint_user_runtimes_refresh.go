package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/filelock"
)

// The scheduled refresh of each person's runtimes. A package install sets up the runtimes of the
// people signed in at that moment; the inventory job, which runs every few hours and at load, runs
// the same per-user step again so that someone who signs in later, or installs Cursor next week, is
// set up without anyone running a command. It writes only what is missing (userConfigRun
// OnlyMissing), so a machine whose people are set up is left untouched, and Beacon hooks a person
// removed come back on the next run; `user_hooks: off` stops it.

// userRuntimesRefresh is what the last refresh did, kept for status and doctor. It holds account
// names and runtime names only.
type userRuntimesRefresh struct {
	RanAt     time.Time `json:"ran_at"`
	Selection string    `json:"selection"`
	// SkippedReason says why nobody was refreshed: "off" (user_hooks), "no_active_console_user",
	// "not_recorded" for a user-mode endpoint installed before the setting existed,
	// "config_unreadable" when the endpoint's config could not be loaded, or "user_hooks_invalid"
	// for a recorded value that does not parse.
	SkippedReason string                    `json:"skipped_reason,omitempty"`
	Users         []userRuntimesRefreshUser `json:"users,omitempty"`
}

type userRuntimesRefreshUser struct {
	User      string   `json:"user"`
	Detected  []string `json:"detected,omitempty"`
	SetUp     []string `json:"set_up,omitempty"`
	Unchanged []string `json:"unchanged,omitempty"`
	Failures  []string `json:"failures,omitempty"`
}

// Failed reports whether any person's runtimes could not all be set up.
func (r userRuntimesRefresh) Failed() bool {
	for _, user := range r.Users {
		if len(user.Failures) > 0 {
			return true
		}
	}
	return false
}

// scheduledUserRuntimesRefresh is what the scheduled inventory job runs. A seam for tests, whose
// TestMain turns it off so a test of the job never sets up the machine's real people.
var scheduledUserRuntimesRefresh = func(cfg endpointconfig.Config, notes io.Writer, now time.Time) {
	refreshUserRuntimes(cfg, notes, now)
}

// userRuntimesConfigLoaded reports whether the job's config is the endpoint's own rather than the
// default that loading falls back to: the job's --config file (which it refuses to run without) or
// a config.json that loads. A seam for tests.
var userRuntimesConfigLoaded = func(userMode bool) bool {
	if endpointOpts.inventoryHeartbeatConfig != "" {
		return true
	}
	_, err := endpointconfig.Load(userMode)
	return err == nil
}

// userRuntimesRefreshPath is the refresh's record, beside the other scheduled state. A seam for
// tests, which must not create the system base directory.
var userRuntimesRefreshPath = func(userMode bool) string {
	return filepath.Join(endpointconfig.BaseDir(userMode), "state", "user-runtimes-refresh.json")
}

// refreshUserRuntimes keeps the runtimes cfg's user_hooks setting names set up for each person:
// every signed-in person on a system endpoint, each through the same per-user child a package
// install runs (so root never reads or writes their files itself, and a stuck home is bounded by the
// child's timeout), and the person themselves on a user-mode endpoint. Failures are recorded and
// reported; they never fail the job.
//
// On Windows that child runs as SYSTEM with the person's profile swapped in, as the package's
// per-user step does there. Every read and write it makes in the profile goes through userfile,
// which confines SYSTEM to that profile, and it detects with the person's own PATH without running
// what it finds (harness.WithoutVersionProbes).
func refreshUserRuntimes(cfg endpointconfig.Config, notes io.Writer, now time.Time) (userRuntimesRefresh, bool) {
	release, ok := lockUserRuntimesRefresh(cfg.UserMode)
	if !ok {
		return userRuntimesRefresh{}, false
	}
	defer release()

	record := userRuntimesRefresh{RanAt: now.UTC(), Selection: cfg.UserHooksSelection()}
	_, invalid := endpointconfig.ParseUserHooks(cfg.UserHooks)
	switch {
	case !userRuntimesConfigLoaded(cfg.UserMode):
		// Without the endpoint's config there is no user_hooks to honor, and its default (auto)
		// must never stand in for an administrator's off or list.
		record.Selection = ""
		record.SkippedReason = "config_unreadable"
	case invalid != nil:
		record.Selection = cfg.UserHooks
		record.SkippedReason = "user_hooks_invalid"
	case cfg.UserMode && strings.TrimSpace(cfg.UserHooks) == "":
		// A user-mode endpoint installed before user_hooks existed never said which runtimes it
		// wants; its next install or repair records its --harness choice.
		record.SkippedReason = "not_recorded"
	case record.Selection == endpointconfig.UserHooksOff:
		record.SkippedReason = endpointconfig.UserHooksOff
	case cfg.UserMode:
		record.Users = append(record.Users, refreshOwnRuntimes(cfg, notes))
	default:
		record.Users, record.SkippedReason = refreshConsoleUsersRuntimes(cfg, notes)
	}
	if err := saveUserRuntimesRefresh(cfg.UserMode, record); err != nil {
		fmt.Fprintf(notes, "warning: could not record the runtime refresh: %v\n", err)
	}
	return record, true
}

// refreshOwnRuntimes is the user-mode refresh: this process is the person, so it runs in-process.
func refreshOwnRuntimes(cfg endpointconfig.Config, notes io.Writer) userRuntimesRefreshUser {
	name, _ := currentAccountName()
	result := applyAutoUserConfig(notes, cfg.LogPath, nativeConfigOptions{
		GRPCPort:            cfg.Collector.GRPCPort,
		HTTPPort:            cfg.Collector.HTTPPort,
		CaptureModelContext: cfg.ClaudeCaptureModelContext,
		OmitContent:         cfg.RuntimeTelemetryOmitsContent(),
		MetricsTemporality:  cfg.ClaudeMetricsTemporalityMode(),
		CodexOTLPProtocol:   cfg.CodexOTLPProtocolMode(),
	}, userConfigRun{Selection: cfg.UserHooksSelection(), OnlyMissing: true})
	return refreshedUser(name, result)
}

// refreshConsoleUsersRuntimes is the system refresh: each signed-in person, the way the package's
// per-user step picks them, skipping the accounts that hold the console without being a person.
func refreshConsoleUsersRuntimes(cfg endpointconfig.Config, notes io.Writer) ([]userRuntimesRefreshUser, string) {
	users, err := activeConsoleUsers()
	if err != nil {
		fmt.Fprintf(notes, "warning: could not list the signed-in people to refresh their runtimes: %v\n", err)
	}
	var refreshed []userRuntimesRefreshUser
	for _, info := range users {
		if !isInventoriableUser(info) {
			continue
		}
		result, err := runAutoUserConfig(info, cfg.LogPath, nativeConfigOptions{
			GRPCPort:            cfg.Collector.GRPCPort,
			HTTPPort:            cfg.Collector.HTTPPort,
			CaptureModelContext: cfg.ClaudeCaptureModelContext,
			OmitContent:         cfg.RuntimeTelemetryOmitsContent(),
			MetricsTemporality:  cfg.ClaudeMetricsTemporalityMode(),
			CodexOTLPProtocol:   cfg.CodexOTLPProtocolMode(),
		}, userConfigRun{Selection: cfg.UserHooksSelection(), OnlyMissing: true})
		user := refreshedUser(info.Username, result)
		if err != nil && len(result.Failures) == 0 {
			user.Failures = append(user.Failures, err.Error())
		}
		refreshed = append(refreshed, user)
	}
	if len(refreshed) == 0 {
		return nil, "no_active_console_user"
	}
	return refreshed, ""
}

func refreshedUser(name string, result autoUserConfigResult) userRuntimesRefreshUser {
	user := userRuntimesRefreshUser{
		User:      name,
		Detected:  result.Detected,
		Unchanged: result.Unchanged,
		Failures:  result.Failures,
	}
	seen := map[string]bool{}
	for _, target := range append(append([]string{}, result.NativeConfigTargets...), result.HookTargets...) {
		if !seen[target] {
			seen[target] = true
			user.SetUp = append(user.SetUp, target)
		}
	}
	return user
}

// currentAccountName is this process's account name. A seam for tests.
var currentAccountName = func() (string, bool) {
	account, err := user.Current()
	if err != nil || account.Username == "" {
		return "", false
	}
	return account.Username, true
}

// lockUserRuntimesRefresh keeps two refreshes (the job at load beside a package install's own
// per-user step run by hand, say) from setting up the same home at once. A refresh that finds the
// lock held skips: the other is doing the same work.
func lockUserRuntimesRefresh(userMode bool) (func(), bool) {
	path := userRuntimesRefreshPath(userMode) + ".lock"
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, false
	}
	lock, err := filelock.TryExclusive(f)
	if err != nil {
		_ = f.Close()
		return nil, false
	}
	return func() {
		_ = lock.Release()
		_ = f.Close()
	}, true
}

func saveUserRuntimesRefresh(userMode bool, record userRuntimesRefresh) error {
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	path := userRuntimesRefreshPath(userMode)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(path, append(data, '\n'), 0o600)
}

// loadUserRuntimesRefresh reads the last refresh's record: ok is false when none was written yet
// or this account cannot read it (a system endpoint's, read without privileges).
func loadUserRuntimesRefresh(userMode bool) (userRuntimesRefresh, bool) {
	data, err := os.ReadFile(userRuntimesRefreshPath(userMode))
	if err != nil {
		return userRuntimesRefresh{}, false
	}
	var record userRuntimesRefresh
	if err := json.Unmarshal(data, &record); err != nil {
		return userRuntimesRefresh{}, false
	}
	return record, true
}

// userRuntimesRefreshUnreadable reports a record that exists but this account may not read: a
// system endpoint's, which is root's alone, read by `beacon endpoint status` without sudo.
func userRuntimesRefreshUnreadable(userMode bool) bool {
	_, err := os.ReadFile(userRuntimesRefreshPath(userMode))
	return os.IsPermission(err)
}

// userRuntimesRefreshStatusLine is `beacon endpoint status`'s line for the last refresh.
func userRuntimesRefreshStatusLine(record userRuntimesRefresh, ok bool) string {
	if !ok {
		return "People's runtimes refreshed: not yet"
	}
	when := record.RanAt.Local().Format(time.RFC3339)
	switch record.SkippedReason {
	case endpointconfig.UserHooksOff:
		return "People's runtimes refreshed: off (user_hooks is off)"
	case "not_recorded":
		return fmt.Sprintf("People's runtimes refreshed: skipped %s (run `beacon endpoint repair` to record which runtimes to keep set up)", when)
	case "no_active_console_user":
		return fmt.Sprintf("People's runtimes refreshed: %s, nobody signed in", when)
	case "config_unreadable":
		return fmt.Sprintf("People's runtimes refreshed: skipped %s (the endpoint config could not be read; run `beacon endpoint doctor`)", when)
	case "user_hooks_invalid":
		return fmt.Sprintf("People's runtimes refreshed: skipped %s (user_hooks %q is not valid; set it with `beacon endpoint repair --user-hooks`)", when, record.Selection)
	}
	parts := make([]string, 0, len(record.Users))
	for _, user := range record.Users {
		name := user.User
		if name == "" {
			name = "you"
		}
		switch {
		case len(user.Failures) > 0:
			parts = append(parts, fmt.Sprintf("%s: %d failed", name, len(user.Failures)))
		case len(user.SetUp) > 0:
			parts = append(parts, fmt.Sprintf("%s: set up %s", name, strings.Join(user.SetUp, ",")))
		default:
			parts = append(parts, fmt.Sprintf("%s: up to date", name))
		}
	}
	return fmt.Sprintf("People's runtimes refreshed: %s (%s; %s)", when, record.Selection, strings.Join(parts, "; "))
}

// userRuntimesRefreshCheck is doctor's report of the last refresh: a person whose runtimes could
// not all be set up, with the command that sets them up now.
func userRuntimesRefreshCheck(userMode bool) (diagnostics.Check, bool) {
	const name = "user_runtimes_refresh"
	record, ok := loadUserRuntimesRefresh(userMode)
	if !ok || !record.Failed() {
		return diagnostics.Check{}, false
	}
	var failed []string
	notRunnable := false
	for _, user := range record.Users {
		for _, failure := range user.Failures {
			who := user.User
			if who == "" {
				who = "this account"
			}
			failed = append(failed, who+": "+failure)
			// The shell's status for a program the account may not run: the CLI or a directory on
			// the way to it is closed to them, which running the setup again does not change.
			notRunnable = notRunnable || strings.Contains(failure, "exit status 126")
		}
	}
	action := diagnostics.ElevatedCommand("beacon endpoint user-config repair-installed --system")
	if userMode {
		action = "beacon endpoint repair"
	}
	check := diagnostics.Check{
		Name:     name,
		Status:   diagnostics.StatusWarn,
		Severity: diagnostics.SeverityMedium,
		Message: fmt.Sprintf("the last refresh (%s) could not set up every detected runtime: %s",
			record.RanAt.Local().Format(time.RFC3339), strings.Join(failed, "; ")),
		Evidence: "user_runtimes_refresh_failed",
		Action:   action,
	}
	if notRunnable && !userMode {
		check.Evidence = "user_runtimes_refresh_not_runnable"
		check.Message += "; exit status 126 means the person cannot run the program the setup runs as them, and the cli_access and per_person_access checks name what is in the way"
		check.Action = "make that program runnable by every account (as cli_access and per_person_access say), then " + action
	}
	return check, true
}
