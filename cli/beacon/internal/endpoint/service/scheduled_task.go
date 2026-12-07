package service

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
)

// The Windows backend of a scheduled job is a Task Scheduler task, registered with schtasks.exe
// from an XML definition Beacon keeps under its state directory.
//
// Mapping from the two backends it joins:
//
//	a plist or a .timer/.service pair -> <BaseDir>\scheduled-tasks\<task>.xml, which WriteUnit
//	                                     writes and registers (`schtasks /Create /XML /F`); the
//	                                     registered copy lives in Task Scheduler's own store
//	StartInterval / OnUnitActiveSec   -> a time trigger repeating every interval, indefinitely,
//	                                     whose first firing is one interval after the definition
//	                                     was written
//	RunAtLoad / OnBootSec             -> `schtasks /Run` right after registering, plus a boot
//	                                     trigger (system) or a logon trigger (user), each delayed
//	                                     two minutes like OnBootSec=2min
//	Persistent=true                   -> StartWhenAvailable, so a firing missed while the machine
//	                                     slept runs when it wakes
//	EnvironmentVariables / Environment= -> a JSON file beside the definition, named by the job's
//	                                     hidden --job-env flag, because a task has no environment
//	                                     of its own (see JobEnvFlag)
//	LaunchDaemon / User=root          -> the SYSTEM account (S-1-5-18)
//	LaunchAgent / systemd --user      -> the installing account, with its interactive token: the
//	                                     task runs only while that person is signed in, and no
//	                                     password is stored
//
// Tasks live in one machine-wide namespace, so a user-mode task's name carries its account, and a
// system endpoint and every person's user-mode endpoint each get their own.

// JobEnvFlag is the hidden flag on the scheduled commands that names the JSON file holding the
// job's environment. launchd and systemd write a job's environment into its unit; a Task Scheduler
// task cannot carry one, so the task passes this flag instead and the command sets the variables
// before anything reads them.
const JobEnvFlag = "job-env"

// systemTaskUserSID is the SYSTEM account, which a system-mode task runs as.
const systemTaskUserSID = "S-1-5-18"

// taskSchedulerDir is where Beacon keeps the definitions it registers, under the mode's base
// directory.
const taskSchedulerDir = "scheduled-tasks"

// runSchtasksCommand runs schtasks.exe and returns its combined output. Tests replace it, so no
// test ever reaches the real Task Scheduler.
var runSchtasksCommand = func(args ...string) (string, error) {
	out, err := exec.Command(schtasksPath(), args...).CombinedOutput()
	return string(out), err
}

// ReplaceTaskSchedulerForTests makes every scheduled job call run instead of schtasks.exe, and
// returns what restores it. It is for the TestMain of a package whose tests install, repair or
// uninstall an endpoint: on Windows those reach the job's Task Scheduler backend, and the real one
// would register tasks on the machine running the tests that start the test binary.
func ReplaceTaskSchedulerForTests(run func(args ...string) (string, error)) (restore func()) {
	old := runSchtasksCommand
	runSchtasksCommand = run
	return func() { runSchtasksCommand = old }
}

// AbsentTaskScheduler answers as a Task Scheduler holding none of Beacon's tasks, which accepts
// registering, running and deleting one without keeping anything. A stand-in for
// ReplaceTaskSchedulerForTests.
func AbsentTaskScheduler(args ...string) (string, error) {
	if len(args) > 0 && args[0] == "/Query" {
		return "ERROR: The system cannot find the file specified.", errors.New("exit status 1")
	}
	return "SUCCESS", nil
}

// schtasksPath names schtasks.exe by its full path, so the search path cannot substitute another.
func schtasksPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "schtasks.exe")
}

// taskUser is the account a user-mode task runs as.
type taskUser struct {
	// SID is the account's security identifier, which the task's principal names.
	SID string
	// Name is the account name, DOMAIN\name, which the task's name carries.
	Name string
}

// currentTaskUser reads the account this process runs as. Tests replace it.
var currentTaskUser = func() (taskUser, error) {
	u, err := user.Current()
	if err != nil {
		return taskUser{}, err
	}
	return taskUser{SID: u.Uid, Name: u.Username}, nil
}

// taskNow is the clock a definition's first firing is measured from. Tests replace it.
var taskNow = time.Now

// taskName is the Task Scheduler name of the job in this mode: the spec's name for the system
// task, and that name plus the account for a user's.
func (m scheduledJob) taskName() (string, error) {
	if !m.userMode {
		return m.spec.taskName, nil
	}
	u, err := currentTaskUser()
	if err != nil {
		return "", fmt.Errorf("read the current account for the %s: %w", m.spec.name, err)
	}
	return m.spec.taskName + "." + taskNameSafe(u.Name), nil
}

// taskNameSafe replaces what a task name may not hold (the path separators and the characters a
// file name may not hold) with an underscore, so DOMAIN\name becomes DOMAIN_name.
func taskNameSafe(name string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || strings.ContainsRune(`\/:*?"<>|`, r) {
			return '_'
		}
		return r
	}, strings.TrimSpace(name))
}

// taskDefinitionPath is where the job's XML definition is kept.
func (m scheduledJob) taskDefinitionPath() (string, error) {
	name, err := m.taskName()
	if err != nil {
		return "", err
	}
	return filepath.Join(stateDir(m.userMode), taskSchedulerDir, name+".xml"), nil
}

// taskEnvPath is the environment file beside a definition.
func taskEnvPath(definition string) string {
	return strings.TrimSuffix(definition, ".xml") + ".env.json"
}

// jobEnvFile is the environment file's format.
type jobEnvFile struct {
	Env map[string]string `json:"env"`
}

// ReadJobEnvFile reads the environment a Task Scheduler job's --job-env flag names.
func ReadJobEnvFile(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file jobEnvFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("read the scheduled job environment %s: %w", path, err)
	}
	return file.Env, nil
}

// writeTaskUnit writes the job's definition, and its environment file when it has one, registers
// it, and returns the definition's path. Registering is part of writing, not of Load, because a
// registered task is what a plist in LaunchDaemons is: the schedule the machine keeps across a
// reboot. An install with --no-start (BEACON_NO_START=1) writes the unit without loading it, and
// on an MSI upgrade the old package's uninstall has just deleted the task, so a definition that
// were only written would leave the machine with no task at all, at boot or ever. Load only runs
// it, as starting a service registered but left stopped does.
func (m scheduledJob) writeTaskUnit(program string, args []string) (string, error) {
	name, err := m.taskName()
	if err != nil {
		return "", err
	}
	path, err := m.taskDefinitionPath()
	if err != nil {
		return "", err
	}
	if err := ensureDir(path); err != nil {
		return "", err
	}
	envPath := taskEnvPath(path)
	if len(m.env) > 0 {
		data, err := json.MarshalIndent(jobEnvFile{Env: m.env}, "", "  ")
		if err != nil {
			return "", err
		}
		// The values are directory paths and names from the installing account's own shell.
		if err := os.WriteFile(envPath, append(data, '\n'), 0o600); err != nil {
			return "", err
		}
		args = append(slices.Clone(args), "--"+JobEnvFlag, envPath)
	} else if err := os.Remove(envPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	principal := taskUser{SID: systemTaskUserSID}
	if m.userMode {
		if principal, err = currentTaskUser(); err != nil {
			return "", fmt.Errorf("read the current account for the %s: %w", m.spec.name, err)
		}
	}
	content := taskDefinition(m.spec, program, args, m.spec.interval(), m.userMode, principal.SID, taskNow())
	if err := os.WriteFile(path, encodeUTF16LE(content), 0o644); err != nil {
		return "", err
	}
	if err := m.registerTask(name, path); err != nil {
		return path, err
	}
	return path, nil
}

// registerTask registers the definition at path, replacing any task of the same name.
func (m scheduledJob) registerTask(name, path string) error {
	if out, err := runSchtasksCommand("/Create", "/TN", name, "/XML", path, "/F"); err != nil {
		return schtasksError(out, err, "register the "+m.spec.name+" task "+name)
	}
	return nil
}

// loadTask registers the definition again, so one a rollback restored takes effect, and with
// runAtLoad runs it once, as launchd's RunAtLoad does.
func (m scheduledJob) loadTask() error {
	name, err := m.taskName()
	if err != nil {
		return err
	}
	path, err := m.taskDefinitionPath()
	if err != nil {
		return err
	}
	if err := m.registerTask(name, path); err != nil {
		return err
	}
	if m.spec.runAtLoad {
		if out, err := runSchtasksCommand("/Run", "/TN", name); err != nil {
			return schtasksError(out, err, "run the "+m.spec.name+" task "+name)
		}
	}
	return nil
}

// unloadTask deletes the registered task. A task that is not there is not an error.
func (m scheduledJob) unloadTask() error {
	name, err := m.taskName()
	if err != nil {
		return nil
	}
	if _, err := runSchtasksCommand("/Query", "/TN", name); err != nil {
		return nil
	}
	if out, err := runSchtasksCommand("/Delete", "/TN", name, "/F"); err != nil {
		return schtasksError(out, err, "delete the "+m.spec.name+" task "+name)
	}
	return nil
}

// taskStatus reports whether the task is registered (Loaded) and enabled (Running: its triggers
// are armed, as a systemd timer is active), from the definition Task Scheduler holds.
func (m scheduledJob) taskStatus() Status {
	name, err := m.taskName()
	status := Status{Label: name, Kind: string(KindWindowsService)}
	if err != nil {
		status.Label = m.spec.taskName
		status.Message = err.Error()
		return status
	}
	out, err := runSchtasksCommand("/Query", "/TN", name, "/XML")
	if err != nil {
		message := strings.TrimSpace(out)
		if strings.Contains(strings.ToLower(message), "access is denied") {
			status.Unknown = true
			status.Message = "reading the " + m.spec.name + " task needs an elevated shell: " + message
			return status
		}
		status.Message = m.spec.name + " not installed"
		if message != "" {
			status.Message += " (" + message + ")"
		}
		return status
	}
	status.Loaded = true
	status.Running = taskEnabled(out)
	if !status.Running {
		status.Message = "the " + m.spec.name + " task " + name + " is disabled"
	}
	return status
}

// taskEnabled reads the task-level Settings/Enabled of a definition schtasks printed. A task is
// enabled unless it says otherwise. The XML declaration is dropped first: schtasks writes it as
// UTF-16 whatever encoding the output actually reached us in.
func taskEnabled(definition string) bool {
	text := definition
	if strings.HasPrefix(strings.TrimSpace(text), "<?xml") {
		if end := strings.Index(text, "?>"); end >= 0 {
			text = text[end+2:]
		}
	}
	var task struct {
		Settings struct {
			Enabled *string `xml:"Enabled"`
		} `xml:"Settings"`
	}
	if err := xml.NewDecoder(strings.NewReader(text)).Decode(&task); err != nil || task.Settings.Enabled == nil {
		return true
	}
	return strings.TrimSpace(*task.Settings.Enabled) != "false"
}

func schtasksError(out string, err error, action string) error {
	if detail := strings.TrimSpace(out); detail != "" {
		return fmt.Errorf("%s: %s: %w", action, detail, err)
	}
	return fmt.Errorf("%s: %w", action, err)
}

// taskDefinition renders the Task Scheduler XML for one job.
//
// A system task runs beacon directly as SYSTEM, in session 0, where nothing is shown. A user task
// runs in the person's own session, where a console program opens a window each time it starts;
// it runs under conhost.exe --headless, the console host Windows' own pseudo-console uses, which
// gives beacon a console that is never shown (Windows 10 1809 and later).
func taskDefinition(spec jobSpec, program string, args []string, interval time.Duration, userMode bool, userSID string, now time.Time) string {
	command := program
	arguments := windowsCommandLine(args)
	if userMode {
		command = `%SystemRoot%\System32\conhost.exe`
		arguments = strings.TrimSpace("--headless " + windowsCommandLine(append([]string{program}, args...)))
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-16"?>` + "\n")
	b.WriteString(`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` + "\n")
	b.WriteString("  <RegistrationInfo>\n")
	fmt.Fprintf(&b, "    <Description>Beacon endpoint %s. %s</Description>\n", xmlEscape(spec.description), xmlEscape(spec.docs))
	b.WriteString("    <Author>Beacon</Author>\n")
	b.WriteString("  </RegistrationInfo>\n")
	b.WriteString("  <Triggers>\n")
	b.WriteString("    <TimeTrigger>\n")
	fmt.Fprintf(&b, "      <Repetition>\n        <Interval>%s</Interval>\n        <StopAtDurationEnd>false</StopAtDurationEnd>\n      </Repetition>\n", taskDuration(interval))
	fmt.Fprintf(&b, "      <StartBoundary>%s</StartBoundary>\n", now.Add(taskInterval(interval)).Format("2006-01-02T15:04:05"))
	b.WriteString("      <Enabled>true</Enabled>\n")
	b.WriteString("    </TimeTrigger>\n")
	if spec.runAtLoad {
		if userMode {
			fmt.Fprintf(&b, "    <LogonTrigger>\n      <Enabled>true</Enabled>\n      <UserId>%s</UserId>\n      <Delay>PT2M</Delay>\n    </LogonTrigger>\n", xmlEscape(userSID))
		} else {
			b.WriteString("    <BootTrigger>\n      <Enabled>true</Enabled>\n      <Delay>PT2M</Delay>\n    </BootTrigger>\n")
		}
	}
	b.WriteString("  </Triggers>\n")
	b.WriteString("  <Principals>\n    <Principal id=\"Author\">\n")
	fmt.Fprintf(&b, "      <UserId>%s</UserId>\n", xmlEscape(userSID))
	if userMode {
		b.WriteString("      <LogonType>InteractiveToken</LogonType>\n      <RunLevel>LeastPrivilege</RunLevel>\n")
	} else {
		b.WriteString("      <RunLevel>HighestAvailable</RunLevel>\n")
	}
	b.WriteString("    </Principal>\n  </Principals>\n")
	// IgnoreNew keeps a slow run from overlapping the next, as launchd and systemd never start a
	// second instance of a running job. ExecutionTimeLimit stops one that hangs, so it cannot hold
	// the schedule forever.
	b.WriteString(`  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
`)
	b.WriteString("  <Actions Context=\"Author\">\n    <Exec>\n")
	fmt.Fprintf(&b, "      <Command>%s</Command>\n", xmlEscape(command))
	if arguments != "" {
		fmt.Fprintf(&b, "      <Arguments>%s</Arguments>\n", xmlEscape(arguments))
	}
	b.WriteString("    </Exec>\n  </Actions>\n</Task>\n")
	return b.String()
}

// taskInterval is the interval Task Scheduler can repeat at: at least a minute.
func taskInterval(interval time.Duration) time.Duration {
	interval = interval.Truncate(time.Second)
	if interval < time.Minute {
		return time.Minute
	}
	return interval
}

// taskDuration renders an interval as the ISO 8601 duration Task Scheduler reads, PT6H or PT15M.
func taskDuration(interval time.Duration) string {
	interval = taskInterval(interval)
	var b strings.Builder
	b.WriteString("P")
	days := interval / (24 * time.Hour)
	interval -= days * 24 * time.Hour
	if days > 0 {
		fmt.Fprintf(&b, "%dD", days)
	}
	if interval == 0 {
		return b.String()
	}
	b.WriteString("T")
	if h := interval / time.Hour; h > 0 {
		fmt.Fprintf(&b, "%dH", h)
		interval -= h * time.Hour
	}
	if m := interval / time.Minute; m > 0 {
		fmt.Fprintf(&b, "%dM", m)
		interval -= m * time.Minute
	}
	if s := interval / time.Second; s > 0 {
		fmt.Fprintf(&b, "%dS", s)
	}
	return b.String()
}

// windowsCommandLine joins arguments the way a Windows program (Go's runtime among them) splits
// its command line again: CommandLineToArgvW's quoting and backslash rules, as syscall.EscapeArg
// applies them, written out here so definitions render the same on every platform.
func windowsCommandLine(args []string) string {
	quoted := make([]string, 0, len(args))
	for _, arg := range args {
		quoted = append(quoted, windowsQuoteArg(arg))
	}
	return strings.Join(quoted, " ")
}

func windowsQuoteArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			slashes++
		case '"':
			for ; slashes > 0; slashes-- {
				b.WriteByte('\\')
			}
			b.WriteByte('\\')
		default:
			slashes = 0
		}
		b.WriteByte(c)
	}
	for ; slashes > 0; slashes-- {
		b.WriteByte('\\')
	}
	b.WriteByte('"')
	return b.String()
}

// encodeUTF16LE encodes a definition the way schtasks /XML reads one reliably: UTF-16 little
// endian with a byte order mark, matching the encoding its declaration names.
func encodeUTF16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	var buf bytes.Buffer
	buf.Grow(2 + 2*len(units))
	buf.Write([]byte{0xFF, 0xFE})
	for _, u := range units {
		buf.WriteByte(byte(u))
		buf.WriteByte(byte(u >> 8))
	}
	return buf.Bytes()
}

// taskSchedulerSupported is whether this host has Task Scheduler. Tests replace it.
var taskSchedulerSupported = func() bool { return runtime.GOOS == "windows" }
