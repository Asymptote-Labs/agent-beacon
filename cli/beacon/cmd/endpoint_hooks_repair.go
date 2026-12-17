package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cliaccess"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/osuser"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/telemetry"
	"github.com/spf13/cobra"
)

var endpointHooksRepairInstalledCmd = &cobra.Command{
	Use:          "repair-installed",
	Short:        "Refresh installed user hooks",
	Hidden:       true,
	SilenceUsage: true,
	RunE:         runEndpointHooksRepairInstalled,
}

type consoleUserInfo struct {
	Username string
	HomeDir  string
}

type endpointHookRepairResult struct {
	User           string   `json:"user,omitempty"`
	HomeDir        string   `json:"home_dir,omitempty"`
	RuntimeLogPath string   `json:"runtime_log_path,omitempty"`
	Targets        []string `json:"targets,omitempty"`
	SkippedReason  string   `json:"skipped_reason,omitempty"`
}

var (
	activeConsoleUser = defaultActiveConsoleUser
	// activeConsoleUsers is everyone a system install configures; see defaultActiveConsoleUsers.
	activeConsoleUsers = defaultActiveConsoleUsers
	// lookupConsoleUser is a seam so the SUDO_USER-before-logind ordering can be tested without
	// depending on which accounts happen to exist on the machine running the tests -- as root in
	// a container, the obvious test skips, which left the ordering unverified.
	lookupConsoleUser = resolveConsoleUser
	// lookupOSAccount is a seam so the uid-0 rule can be tested without a uid-0 alias on the test machine.
	lookupOSAccount     = osuser.Lookup
	runHookRepairAsUser = defaultRunHookRepairAsUser
)

func runEndpointHooksRepairInstalled(cmd *cobra.Command, args []string) error {
	result, err := repairInstalledEndpointHooks()
	if endpointOpts.jsonOutput {
		_ = json.NewEncoder(os.Stdout).Encode(result)
	}
	return err
}

func repairInstalledEndpointHooks() (endpointHookRepairResult, error) {
	info, ok, err := activeConsoleUser()
	if err != nil {
		return endpointHookRepairResult{}, err
	}
	if !ok {
		return endpointHookRepairResult{SkippedReason: "no_active_console_user"}, nil
	}

	logPath := endpointOpts.logPath
	if logPath == "" {
		cfg := loadConfigForMode(false, "")
		logPath = cfg.LogPath
	}
	if logPath == "" {
		logPath = writer.DefaultPath(false)
	}

	targets, err := repairHookTargetsForUser(info, logPath, nil)
	if err != nil {
		return endpointHookRepairResult{}, err
	}
	return endpointHookRepairResult{
		User:           info.Username,
		HomeDir:        info.HomeDir,
		RuntimeLogPath: logPath,
		Targets:        targets,
	}, nil
}

func repairHookTargetsForUser(info consoleUserInfo, logPath string, requestedTargets []string) ([]string, error) {
	targetSet := map[string]bool{}
	if requestedTargets != nil {
		for _, target := range requestedTargets {
			targetSet[target] = true
		}
	} else if strings.TrimSpace(endpointOpts.repairHookHarnesses) != "" {
		targets, err := canonicalHookTargets(splitCSV(endpointOpts.repairHookHarnesses))
		if err != nil {
			return nil, err
		}
		for _, target := range targets {
			targetSet[target] = true
		}
	}
	installed, err := installedHookTargetsForUser(info.HomeDir, logPath)
	if err != nil {
		return nil, err
	}
	for _, target := range installed {
		targetSet[target] = true
	}
	targets := orderedRepairTargets(targetSet)
	if len(targets) == 0 {
		return nil, nil
	}
	args := []string{"endpoint", "hooks", "install", "--harness", strings.Join(targets, ","), "--level", endpointOpts.hookLevel, "--log-path", logPath}
	if err := runHookRepairAsUser(info, args...); err != nil {
		return targets, err
	}
	return targets, nil
}

func orderedRepairTargets(targetSet map[string]bool) []string {
	targets := []string{}
	for _, target := range endpointhooks.TargetNames() {
		if targetSet[target] {
			targets = append(targets, target)
		}
	}
	return targets
}

func installedHookTargetsForUser(homeDir, logPath string) ([]string, error) {
	candidates := endpointhooks.TargetNames()
	return withUserHome(homeDir, func() ([]string, error) {
		cfg := endpointconfig.Default(false, logPath)
		statuses := hookStatusesWithConfig(candidates, cfg)
		targets := []string{}
		for _, name := range candidates {
			if status, ok := statuses[name]; ok && status.Installed && !isManagedOnlyHookStatus(status.Raw) {
				targets = append(targets, name)
			}
		}
		return targets, nil
	})
}

// withUserHome runs fn as if it were executing inside another user's profile.
//
// Setting HOME alone was enough while every platform was POSIX. It is not on Windows:
// os.UserHomeDir reads USERPROFILE there and ignores HOME entirely, so a system-mode repair would
// resolve every runtime config path inside the *installing* account's profile and write hooks that
// the person at the keyboard never runs -- the same silent shape as the Linux SUDO_USER bug this
// whole code path exists to fix.
//
// APPDATA and LOCALAPPDATA come with it because several runtimes resolve their config from those
// rather than from the profile root, and leaving them pointed at the installing account would move
// the same bug one directory over. They are derived from the profile rather than read, since the
// values in this process describe the wrong user by definition.
func withUserHome[T any](homeDir string, fn func() (T, error)) (T, error) {
	restore := make([]func(), 0, 4)
	for _, entry := range profileEnvironment(homeDir) {
		key, value := entry[0], entry[1]
		previous, existed := os.LookupEnv(key)
		restore = append(restore, func() {
			if existed {
				_ = os.Setenv(key, previous)
			} else {
				_ = os.Unsetenv(key)
			}
		})
		_ = os.Setenv(key, value)
	}
	defer func() {
		for _, undo := range restore {
			undo()
		}
	}()
	return fn()
}

// profileEnvironment lists the variables that make path resolution land in a given user's profile.
//
// Shared by the in-process path and the child-process one so the two cannot disagree about which
// profile they are targeting.
func profileEnvironment(homeDir string) [][2]string {
	if runtime.GOOS != "windows" {
		return [][2]string{{"HOME", homeDir}}
	}
	return [][2]string{
		// HOME is still set: it is what Git and other POSIX-shaped tools on Windows read, and the
		// hook commands Beacon writes are executed by Git Bash there.
		{"HOME", homeDir},
		{"USERPROFILE", homeDir},
		{"APPDATA", filepath.Join(homeDir, "AppData", "Roaming")},
		{"LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local")},
	}
}

// defaultActiveConsoleUser resolves the human whose runtime configuration a system install should
// reach.
//
// A system endpoint runs as root, and `endpoint install` configures the *installing* user's
// Claude Code and Codex settings -- which for a package install is root, not the person at the
// keyboard. Everything the operator actually wants captured therefore depends on resolving that
// person, which is what this does. When it cannot, callers report "no active console user" and
// skip rather than pretending to have configured someone.
func defaultActiveConsoleUser() (consoleUserInfo, bool, error) {
	switch runtime.GOOS {
	case "darwin":
		return darwinActiveConsoleUser()
	case "linux":
		return linuxActiveConsoleUser()
	case "windows":
		return windowsActiveConsoleUser()
	}
	return consoleUserInfo{}, false, nil
}

// linuxActiveConsoleUser resolves the console user from sudo's environment, then from logind.
//
// SUDO_USER comes first because it is the exact question being asked -- "who invoked this install"
// -- and it is set for every realistic path (`sudo apt install ./beacon.deb`, `sudo dpkg -i`,
// `sudo rpm -U`, `sudo ./install-endpoint.sh`). logind is the fallback for the cases sudo cannot
// answer: an unattended fleet run, a root shell, or a re-run from a systemd unit. Neither is
// guessed at: an unresolvable user is reported as absent.
func linuxActiveConsoleUser() (consoleUserInfo, bool, error) {
	if u := strings.TrimSpace(os.Getenv("SUDO_USER")); u != "" {
		return lookupConsoleUser(u)
	}
	for _, name := range logindSessionUsers() {
		if info, ok, err := lookupConsoleUser(name); ok || err != nil {
			return info, ok, err
		}
	}
	return consoleUserInfo{}, false, nil
}

// logindSessionUsers lists the account names of the live logind sessions, best answer first:
// someone at the machine in the foreground, then anyone at the machine, then a remote login. Ranked
// rather than filtered -- a remote session is still a real human whose agent runs on this host, so
// it is the right answer when it is the only one. Names repeat when one account has several
// sessions; callers resolve and deduplicate. Empty when logind is absent or refuses.
func logindSessionUsers() []string {
	// The session table is used only to enumerate ids. Every other column is read back through
	// `show-session`, which reports `Key=Value` lines -- unambiguous, self-labeling, and free of the
	// table's placeholders.
	//
	// Parsing the table directly is a trap, and two separate ones. Its unseated rows print `-` in
	// the seat column rather than leaving it blank, so "non-empty means seated" classifies every ssh
	// session as seated. And `--value` returns properties in alphabetical order, not the order
	// requested, so reading two values positionally silently swaps them. Both were verified against
	// systemd 255 rather than assumed.
	out, err := exec.Command("loginctl", "list-sessions", "--no-legend").Output()
	if err != nil {
		// No logind, or it refused. Not an error worth failing an install over: this is a
		// best-effort identification, and the caller already handles "unknown".
		return nil
	}
	var sessions []logindSession
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if s, ok := describeLogindSession(fields[0]); ok {
			sessions = append(sessions, s)
		}
	}
	sort.SliceStable(sessions, func(i, j int) bool { return sessions[i].rank() > sessions[j].rank() })
	names := make([]string, 0, len(sessions))
	for _, sess := range sessions {
		names = append(names, sess.user)
	}
	return names
}

// defaultActiveConsoleUsers resolves every person whose agent runtime a system install should reach.
//
// activeConsoleUser answers "who is at the keyboard", which is right for reading one person's
// session stores. Configuring runtimes is a different question: a machine several people log in
// to -- a shared workstation, or staff signing in to someone else's machine -- has one collector and
// one log for all of them, and a root install (a package postinstall, a configuration manager)
// that configured only the top-ranked session left everyone else exporting nowhere, silently.
//
// On Linux that is the installing sudo user, then every account with a live logind session, each
// once, in activeConsoleUser's order, so the first entry is always what activeConsoleUser returns.
// On Windows it is everyone signed in, at the console or in a Remote Desktop session
// (windowsActiveConsoleUsers). macOS has one console user at a time and keeps that single answer.
// An account that cannot be resolved (root, no home, a directory service that does not answer) is
// skipped, as activeConsoleUser skips it; an error is returned only when nobody could be resolved.
func defaultActiveConsoleUsers() ([]consoleUserInfo, error) {
	if runtime.GOOS == "windows" {
		return windowsActiveConsoleUsers()
	}
	if runtime.GOOS != "linux" {
		info, ok, err := activeConsoleUser()
		if err != nil || !ok {
			return nil, err
		}
		return []consoleUserInfo{info}, nil
	}
	var candidates []string
	if u := strings.TrimSpace(os.Getenv("SUDO_USER")); u != "" {
		candidates = append(candidates, u)
	}
	candidates = append(candidates, logindSessionUsers()...)
	var users []consoleUserInfo
	var errs []error
	seen := map[string]bool{}
	for _, name := range candidates {
		info, ok, err := lookupConsoleUser(name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ok || seen[info.Username] {
			continue
		}
		seen[info.Username] = true
		users = append(users, info)
	}
	if len(users) == 0 && len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return users, nil
}

// logindSession is what one session says about itself.
type logindSession struct {
	user   string
	seated bool
	// foreground is logind's "active" state: the session currently in front on its seat. A logged-in
	// user who is not in front reports "online" instead, which is still a real login -- requiring
	// "active" alone would reject a seated graphical session in favour of an ssh one, since that is
	// exactly what systemd 255 reports for each.
	foreground bool
}

func (s logindSession) rank() int {
	score := 0
	if s.seated {
		score += 2
	}
	if s.foreground {
		score++
	}
	return score
}

// describeLogindSession reads one session's properties, skipping anything that is not a live login.
func describeLogindSession(id string) (logindSession, bool) {
	out, err := exec.Command("loginctl", "show-session", id, "-p", "Name", "-p", "State", "-p", "Seat", "-p", "Class").Output()
	if err != nil {
		return logindSession{}, false
	}
	props := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, found := strings.Cut(strings.TrimSpace(line), "="); found {
			props[k] = v
		}
	}
	// closing and opening sessions are mid-transition and are not somebody to configure.
	state := props["State"]
	if state != "active" && state != "online" {
		return logindSession{}, false
	}
	if props["Name"] == "" {
		return logindSession{}, false
	}
	// Only a person's login. A display manager keeps its greeter session (gdm, lightdm, sddm, each
	// with a real home under /var/lib) open beside the desktop it started, and systemd 256 lists
	// lingering accounts' service managers as sessions too; a session with no terminal or seat
	// (cron, a script's su) is "background". None of them is anyone whose agent runtime to
	// configure. "user-early" is a login made before the system finished booting. A logind too old
	// to report a class reports only people's sessions as live ones, so an empty class is kept.
	switch props["Class"] {
	case "", "user", "user-early":
	default:
		return logindSession{}, false
	}
	return logindSession{
		user:       props["Name"],
		seated:     strings.TrimSpace(props["Seat"]) != "",
		foreground: state == "active",
	}, true
}

// resolveConsoleUser validates a username and resolves its home directory.
//
// root and any account resolved to uid 0 are rejected: a system install has already configured
// root, and treating it as the console user would report success for configuring nobody. A user
// without a real home is rejected for the same reason -- there is nowhere for a settings file to go.
//
// The lookup goes through osuser rather than os/user directly, and that is the whole difference
// between working and not working on a directory-backed fleet. Beacon is built CGO_ENABLED=0, so
// os/user reads /etc/passwd and never consults NSS; on a host whose accounts come from OpenLDAP or
// SSSD, every developer is invisible to a by-name lookup. Both callers reach this function -- the
// SUDO_USER path and the logind path -- so this is the single point where that was decided, and
// the logind case made it especially wasteful: logind is NSS-aware and hands over the correct
// username, which this function then discarded by re-resolving it somewhere it could not be found.
func resolveConsoleUser(username string) (consoleUserInfo, bool, error) {
	username = strings.TrimSpace(username)
	if username == "" || username == "root" {
		return consoleUserInfo{}, false, nil
	}
	u, err := lookupOSAccount(username)
	if err != nil {
		return consoleUserInfo{}, false, nil
	}
	if u.UID == 0 {
		return consoleUserInfo{}, false, nil
	}
	if u.HomeDir == "" || u.HomeDir == "/" || u.HomeDir == "/nonexistent" {
		return consoleUserInfo{}, false, nil
	}
	if _, err := os.Stat(u.HomeDir); err != nil {
		return consoleUserInfo{}, false, nil
	}
	// The resolved spelling rather than the requested one: a directory service may answer with the
	// account's canonical name, and that is what the settings file and its ownership should use.
	return consoleUserInfo{Username: u.Username, HomeDir: u.HomeDir}, true, nil
}

func darwinActiveConsoleUser() (consoleUserInfo, bool, error) {
	out, err := exec.Command("stat", "-f", "%Su", "/dev/console").Output()
	if err != nil {
		return consoleUserInfo{}, false, err
	}
	username := strings.TrimSpace(string(out))
	if username == "" || username == "root" || username == "loginwindow" {
		return consoleUserInfo{}, false, nil
	}
	homeOut, err := exec.Command("dscl", ".", "-read", "/Users/"+username, "NFSHomeDirectory").Output()
	if err != nil {
		return consoleUserInfo{}, false, err
	}
	home := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(homeOut)), "NFSHomeDirectory:"))
	if home == "" {
		return consoleUserInfo{}, false, fmt.Errorf("could not resolve home directory for %s", username)
	}
	return consoleUserInfo{Username: username, HomeDir: home}, true, nil
}

func defaultRunHookRepairAsUser(info consoleUserInfo, args ...string) error {
	bin, err := cliaccess.PerPersonProgram()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if runtime.GOOS == "windows" {
		return runHookRepairInProfile(ctx, bin, info, args...)
	}
	handBackBeforeDropping(info)
	out, err := consoleUserCommand(ctx, info, bin, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("refresh hooks for %s: %s: %w", info.Username, strings.TrimSpace(string(out)), err)
	}
	if text := strings.TrimSpace(string(out)); text != "" {
		fmt.Println(text)
	}
	return nil
}

// consoleUserCommand runs bin with args as the console user on POSIX, with that user's HOME.
//
// runuser is the root-side tool for this and ships with util-linux, so it is present on a minimal
// Debian or RPM system where sudo may not be installed at all -- and a package postinstall runs as
// root, which is exactly runuser's precondition. sudo remains the path everywhere else, including
// macOS. Hook repair and native config repair share it so the two cannot disagree about who they
// run as.
func consoleUserCommand(ctx context.Context, info consoleUserInfo, bin string, args ...string) *exec.Cmd {
	// Without root, the only hooks this can repair are the user's own (user-mode enforcement), so
	// it runs bin directly: sudo would ask for a password to become who it already is.
	if os.Geteuid() != 0 {
		if me, err := user.Current(); err == nil && me.Username == info.Username {
			child := exec.CommandContext(ctx, bin, args...)
			child.Env = append(os.Environ(), telemetry.InternalChildEnv())
			return child
		}
	}
	launcher, cmdArgs := "sudo", []string{"-u", info.Username}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		if path, err := exec.LookPath("runuser"); err == nil {
			launcher, cmdArgs = path, []string{"-u", info.Username, "--"}
		}
	}
	cmdArgs = append(cmdArgs, "env", "HOME="+info.HomeDir, "USER="+info.Username,
		"LOGNAME="+info.Username)
	// sudo and runuser reset the environment, so a CLI telemetry opt-out is passed on by hand.
	cmdArgs = append(cmdArgs, telemetry.OptOutEnv()...)
	cmdArgs = append(cmdArgs, telemetry.InternalChildEnv())
	cmdArgs = append(cmdArgs, bin)
	cmdArgs = append(cmdArgs, args...)
	return exec.CommandContext(ctx, launcher, cmdArgs...)
}

// runHookRepairInProfile re-runs this binary against another user's profile on Windows.
//
// There is no sudo and no runuser there. The POSIX path uses them to *drop* privileges so the files it
// writes end up owned by the person whose profile they live in; Windows has no comparable one-liner,
// so this keeps the elevated identity and redirects the profile instead.
//
// That is a real difference, and it is acceptable for what these files are. A hook config written into
// C:\Users\Jane\.cursor\ inherits that directory's ACL, which grants Jane full control -- so she can
// read it, and her runtime can rewrite it, even though an administrator created it. What she does not
// get is ownership, which nothing in this path depends on.
//
// The honest alternative is CreateProcessAsUser with the token WTS already hands back for the console
// session, which would make the files hers outright. It is a good deal more code for a property no
// caller relies on, so it is not done here rather than done badly.
//
// Still a child process rather than an in-process call, matching POSIX: the repair reconfigures global
// state through env vars, and doing that inside the running process would leave a system install's own
// paths pointed at a user profile if anything after it failed.
func runHookRepairInProfile(ctx context.Context, bin string, info consoleUserInfo, args ...string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	env := os.Environ()
	for _, entry := range profileEnvironment(info.HomeDir) {
		env = append(env, entry[0]+"="+entry[1])
	}
	env = append(env, telemetry.OptOutEnv()...)
	env = append(env, telemetry.InternalChildEnv())
	env = append(env, "BEACON_INTERNAL_PROFILE_REPAIR=1")
	// Appended rather than replaced: a later assignment wins in Go's exec, so these override the
	// inherited values while everything else the child needs -- PATH, SystemRoot -- survives. Dropping
	// SystemRoot in particular makes Windows networking and crypto calls fail in ways that read as
	// unrelated bugs.
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("refresh hooks for %s: %s: %w", info.Username, strings.TrimSpace(string(out)), err)
	}
	if text := strings.TrimSpace(string(out)); text != "" {
		fmt.Println(text)
	}
	return nil
}
