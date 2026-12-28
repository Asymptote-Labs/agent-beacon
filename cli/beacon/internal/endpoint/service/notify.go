package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

const (
	// NotifyLabel is the macOS LaunchAgent label for the local desktop notification watcher.
	NotifyLabel = "com.beacon.endpoint.notify"
	// NotifySystemdUnit is the Linux systemd --user service unit for the notification watcher.
	NotifySystemdUnit = "beacon-notify.service"
	// NotifyTaskName is the Windows Task Scheduler task prefix for the user logon watcher.
	NotifyTaskName = "BeaconNotify"

	notifyDescription = "Beacon local desktop notifications"
	notifyDocs        = "https://docs.asymptotelabs.ai/cli/notify"
)

// NotifyManager manages the optional user-mode local desktop notification watcher (`beacon notify
// watch`). It is always per-user: macOS LaunchAgent with KeepAlive, Linux systemd --user service,
// or Windows Task Scheduler task run at user logon under `conhost.exe --headless`.
type NotifyManager struct {
	// Kind selects the backend; the zero value auto-detects.
	Kind Kind
	// Env is written into the service unit so the watcher inherits user-configured variables.
	Env map[string]string
}

func (m NotifyManager) resolvedKind() Kind {
	if m.Kind != KindAuto {
		return m.Kind
	}
	return DetectKind()
}

// Supported reports whether the user-mode notification watcher can be installed on this host.
func (m NotifyManager) Supported() bool {
	switch m.resolvedKind() {
	case KindLaunchd:
		return runtime.GOOS == "darwin"
	case KindSystemd:
		return systemdIsInit()
	case KindWindowsService:
		return taskSchedulerSupported()
	default:
		return false
	}
}

// UnsupportedReason explains why Supported is false.
func (m NotifyManager) UnsupportedReason() string {
	switch m.resolvedKind() {
	case KindLaunchd:
		return "launchd service management is supported only on macOS"
	case KindSystemd:
		return "systemd is not PID 1 on this host, so the notification watcher cannot be installed as a user service"
	case KindWindowsService:
		return "Windows Task Scheduler is available only on Windows, so the notification watcher cannot be installed"
	default:
		return "local desktop notifications need launchd, systemd --user, or Windows Task Scheduler to stay running; run `beacon notify watch` yourself on this host"
	}
}

// Label is the service identifier shown in status output.
func (m NotifyManager) Label() string {
	switch m.resolvedKind() {
	case KindSystemd:
		return NotifySystemdUnit
	case KindWindowsService:
		if name, err := m.taskName(); err == nil {
			return name
		}
		return NotifyTaskName
	default:
		return NotifyLabel
	}
}

func (m NotifyManager) taskName() (string, error) {
	u, err := currentTaskUser()
	if err != nil {
		return "", fmt.Errorf("read the current account for the notification watcher: %w", err)
	}
	return NotifyTaskName + "." + taskNameSafe(u.Name), nil
}

func (m NotifyManager) taskDefinitionPath() (string, error) {
	name, err := m.taskName()
	if err != nil {
		return "", err
	}
	return filepath.Join(stateDir(true), taskSchedulerDir, name+".xml"), nil
}

// UnitPath returns where the notification watcher's unit definition lives.
func (m NotifyManager) UnitPath() (string, error) {
	switch m.resolvedKind() {
	case KindWindowsService:
		return m.taskDefinitionPath()
	case KindSystemd:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".config", "systemd", "user", NotifySystemdUnit), nil
	default:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "LaunchAgents", NotifyLabel+".plist"), nil
	}
}

// UnitPaths returns every file WriteUnit creates.
func (m NotifyManager) UnitPaths() []string {
	path, err := m.UnitPath()
	if err != nil {
		return nil
	}
	if m.resolvedKind() == KindWindowsService {
		return []string{path, taskEnvPath(path)}
	}
	return []string{path}
}

// RemoveUnits deletes every file WriteUnit installed. Missing files are not an error.
func (m NotifyManager) RemoveUnits() {
	for _, path := range m.UnitPaths() {
		_ = os.Remove(path)
	}
}

// WriteUnit installs the user-mode notification watcher definition.
func (m NotifyManager) WriteUnit(program, logPath string) (string, error) {
	if !m.Supported() {
		return "", fmt.Errorf("%s", m.UnsupportedReason())
	}
	args := notifyWatchArgs(logPath)
	if m.resolvedKind() == KindWindowsService {
		return m.writeTaskUnit(program, args)
	}
	path, err := m.UnitPath()
	if err != nil {
		return "", err
	}
	if err := ensureDir(path); err != nil {
		return "", err
	}
	if m.resolvedKind() == KindSystemd {
		content := notifyServiceUnit(program, args, m.Env)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return "", err
		}
		if out, err := runSystemctlCommand(systemctlArgs(true, "daemon-reload")...); err != nil {
			return path, systemctlError(out, err, "daemon-reload")
		}
		return path, nil
	}
	if err := ensureLaunchdLogDir(true, NotifyLabel); err != nil {
		return "", err
	}
	stdout, stderr, err := launchdLogPaths(true, NotifyLabel)
	if err != nil {
		return "", err
	}
	content := notifyPlist(NotifyLabel, program, args, stdout, stderr, m.Env)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

func (m NotifyManager) writeTaskUnit(program string, args []string) (string, error) {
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
	if len(m.Env) > 0 {
		data, err := json.MarshalIndent(jobEnvFile{Env: m.Env}, "", "  ")
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(envPath, append(data, '\n'), 0o600); err != nil {
			return "", err
		}
		args = append(slices.Clone(args), "--"+JobEnvFlag, envPath)
	} else if err := os.Remove(envPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	principal, err := currentTaskUser()
	if err != nil {
		return "", fmt.Errorf("read the current account for the notification watcher: %w", err)
	}
	content := notifyTaskDefinition(program, args, principal.SID)
	if err := os.WriteFile(path, encodeUTF16LE(content), 0o644); err != nil {
		return "", err
	}
	if out, err := runSchtasksCommand("/Create", "/TN", name, "/XML", path, "/F"); err != nil {
		return path, schtasksError(out, err, "register the notification watcher task "+name)
	}
	return path, nil
}

// Load registers and starts the notification watcher.
func (m NotifyManager) Load() error {
	if !m.Supported() {
		return fmt.Errorf("%s", m.UnsupportedReason())
	}
	switch m.resolvedKind() {
	case KindWindowsService:
		name, err := m.taskName()
		if err != nil {
			return err
		}
		path, err := m.taskDefinitionPath()
		if err != nil {
			return err
		}
		if out, err := runSchtasksCommand("/Create", "/TN", name, "/XML", path, "/F"); err != nil {
			return schtasksError(out, err, "register the notification watcher task "+name)
		}
		// Stop any already-running instance before /Run: the task uses
		// MultipleInstancesPolicy=IgnoreNew, so /Run alone would be dropped and leave the old
		// binary, --log-path, and config running until next logon. Tolerate /End failing when
		// the task is not currently running.
		_, _ = runSchtasksCommand("/End", "/TN", name)
		if out, err := runSchtasksCommand("/Run", "/TN", name); err != nil {
			return schtasksError(out, err, "run the notification watcher task "+name)
		}
		return nil
	case KindSystemd:
		if out, err := runSystemctlCommand(systemctlArgs(true, "enable", "--now", NotifySystemdUnit)...); err != nil {
			return systemctlError(out, err, "enable --now "+NotifySystemdUnit)
		}
		if out, err := runSystemctlCommand(systemctlArgs(true, "restart", NotifySystemdUnit)...); err != nil {
			return systemctlError(out, err, "restart "+NotifySystemdUnit)
		}
		return nil
	default:
		path, err := m.UnitPath()
		if err != nil {
			return err
		}
		return loadLaunchdJob(serviceDomain(true), NotifyLabel, path)
	}
}

// Unload stops and unregisters the notification watcher. A missing unit is not an error.
func (m NotifyManager) Unload() error {
	switch m.resolvedKind() {
	case KindSystemd:
		if !systemdIsInit() {
			return nil
		}
		if out, err := runSystemctlCommand(systemctlArgs(true, "stop", NotifySystemdUnit)...); err != nil && !systemdUnitMissing(out) {
			return systemctlError(out, err, "stop "+NotifySystemdUnit)
		}
		if out, err := runSystemctlCommand(systemctlArgs(true, "disable", NotifySystemdUnit)...); err != nil && !systemdUnitMissing(out) {
			return systemctlError(out, err, "disable "+NotifySystemdUnit)
		}
		return nil
	case KindLaunchd:
		if runtime.GOOS != "darwin" {
			return nil
		}
		return bootoutLaunchdJob(serviceDomain(true), NotifyLabel)
	case KindWindowsService:
		if !taskSchedulerSupported() {
			return nil
		}
		name, err := m.taskName()
		if err != nil {
			return nil
		}
		if _, err := runSchtasksCommand("/Query", "/TN", name); err != nil {
			return nil
		}
		_, _ = runSchtasksCommand("/End", "/TN", name)
		if out, err := runSchtasksCommand("/Delete", "/TN", name, "/F"); err != nil {
			return schtasksError(out, err, "delete the notification watcher task "+name)
		}
		return nil
	default:
		return nil
	}
}

// Status reports whether the notification watcher is installed and running.
func (m NotifyManager) Status() Status {
	kind := m.resolvedKind()
	if !m.Supported() {
		return Status{Label: m.Label(), Kind: string(kind), Message: m.UnsupportedReason()}
	}
	switch kind {
	case KindWindowsService:
		name, err := m.taskName()
		status := Status{Label: name, Kind: string(KindWindowsService)}
		if err != nil {
			status.Label = NotifyTaskName
			status.Message = err.Error()
			return status
		}
		out, err := runSchtasksCommand("/Query", "/TN", name, "/XML")
		if err != nil {
			message := strings.TrimSpace(out)
			if strings.Contains(strings.ToLower(message), "access is denied") {
				status.Unknown = true
				status.Message = "reading the notification watcher task needs an elevated shell: " + message
				return status
			}
			status.Message = "notification watcher not installed"
			if message != "" {
				status.Message += " (" + message + ")"
			}
			return status
		}
		status.Loaded = true
		status.Running = taskEnabled(out)
		if !status.Running {
			status.Message = "the notification watcher task " + name + " is disabled"
		}
		return status
	case KindSystemd:
		status := Status{Label: NotifySystemdUnit, Kind: string(KindSystemd)}
		enabledOut, _ := runSystemctlCommand(systemctlArgs(true, "is-enabled", NotifySystemdUnit)...)
		switch strings.TrimSpace(enabledOut) {
		case "enabled", "enabled-runtime", "static":
			status.Loaded = true
		}
		activeOut, _ := runSystemctlCommand(systemctlArgs(true, "is-active", NotifySystemdUnit)...)
		status.Running = strings.TrimSpace(activeOut) == "active"
		if status.Running {
			status.Loaded = true
		}
		if !status.Loaded && !status.Running {
			status.Message = "notification watcher not installed"
		}
		return status
	default:
		status := Status{Label: NotifyLabel, Kind: string(KindLaunchd)}
		out, err := runLaunchctlCommand("print", serviceDomain(true)+"/"+NotifyLabel)
		if err != nil {
			status.Message = strings.TrimSpace(out)
			return status
		}
		status.Loaded = true
		status.Running = strings.Contains(out, "state = running") || strings.Contains(out, "pid =")
		return status
	}
}

func notifyWatchArgs(logPath string) []string {
	args := []string{"notify", "watch", "--user"}
	if strings.TrimSpace(logPath) != "" {
		args = append(args, "--log-path", logPath)
	}
	return args
}

// notifyPlist renders the macOS LaunchAgent plist for `beacon notify watch`: resident (`KeepAlive`),
// started on login (`RunAtLoad`), and logging under the user's own Library/Logs/Beacon directory.
func notifyPlist(label, program string, args []string, stdoutPath, stderrPath string, env map[string]string) string {
	var argv strings.Builder
	fmt.Fprintf(&argv, "    <string>%s</string>\n", xmlEscape(program))
	for _, arg := range args {
		fmt.Fprintf(&argv, "    <string>%s</string>\n", xmlEscape(arg))
	}
	var envBlock strings.Builder
	if len(env) > 0 {
		envBlock.WriteString("  <key>EnvironmentVariables</key>\n  <dict>\n")
		for _, key := range slices.Sorted(maps.Keys(env)) {
			fmt.Fprintf(&envBlock, "    <key>%s</key>\n    <string>%s</string>\n", xmlEscape(key), xmlEscape(env[key]))
		}
		envBlock.WriteString("  </dict>\n")
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
%s  </array>
%s  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, xmlEscape(label), argv.String(), envBlock.String(), xmlEscape(stdoutPath), xmlEscape(stderrPath))
}

// notifyServiceUnit renders the Linux `systemd --user` unit for `beacon notify watch`.
func notifyServiceUnit(program string, args []string, env map[string]string) string {
	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=%s\n", notifyDescription)
	fmt.Fprintf(&b, "Documentation=%s\n", notifyDocs)
	b.WriteString("\n[Service]\n")
	b.WriteString("Type=simple\n")
	for _, key := range slices.Sorted(maps.Keys(env)) {
		fmt.Fprintf(&b, "Environment=%s\n", systemdArg(key+"="+env[key]))
	}
	fmt.Fprintf(&b, "ExecStart=%s", systemdArg(program))
	for _, arg := range args {
		fmt.Fprintf(&b, " %s", systemdArg(arg))
	}
	b.WriteString("\n")
	b.WriteString("Restart=always\n")
	b.WriteString("RestartSec=5\n")
	b.WriteString("StandardOutput=journal\n")
	b.WriteString("StandardError=journal\n")
	b.WriteString("\n[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return b.String()
}

// notifyTaskDefinition renders the Windows Task Scheduler XML that launches `beacon notify watch`
// at user logon under `conhost.exe --headless` with no execution time limit so the watcher stays
// running for the duration of the interactive session.
func notifyTaskDefinition(program string, args []string, userSID string) string {
	command := `%SystemRoot%\System32\conhost.exe`
	arguments := strings.TrimSpace("--headless " + windowsCommandLine(append([]string{program}, args...)))
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-16"?>` + "\n")
	b.WriteString(`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` + "\n")
	b.WriteString("  <RegistrationInfo>\n")
	fmt.Fprintf(&b, "    <Description>%s. %s</Description>\n", xmlEscape(notifyDescription), xmlEscape(notifyDocs))
	b.WriteString("    <Author>Beacon</Author>\n")
	b.WriteString("  </RegistrationInfo>\n")
	b.WriteString("  <Triggers>\n")
	fmt.Fprintf(&b, "    <LogonTrigger>\n      <Enabled>true</Enabled>\n      <UserId>%s</UserId>\n    </LogonTrigger>\n", xmlEscape(userSID))
	b.WriteString("  </Triggers>\n")
	b.WriteString("  <Principals>\n    <Principal id=\"Author\">\n")
	fmt.Fprintf(&b, "      <UserId>%s</UserId>\n", xmlEscape(userSID))
	b.WriteString("      <LogonType>InteractiveToken</LogonType>\n      <RunLevel>LeastPrivilege</RunLevel>\n")
	b.WriteString("    </Principal>\n  </Principals>\n")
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
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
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
