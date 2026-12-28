package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
)

// TriggerKind identifies which notification rule fired.
type TriggerKind string

const (
	TriggerApproval    TriggerKind = "approval"
	TriggerLongTask    TriggerKind = "long_task"
	TriggerSessionIdle TriggerKind = "session_idle"
	TriggerFinding     TriggerKind = "finding"
)

// Urgency controls platform notification priority where supported.
type Urgency string

const (
	UrgencyNormal   Urgency = "normal"
	UrgencyCritical Urgency = "critical"
)

// Notification is a rendered local desktop alert ready for platform delivery. Prompt text must
// never appear in any field.
type Notification struct {
	Trigger   TriggerKind
	Urgency   Urgency
	SessionID string
	Harness   string
	Project   string
	Title     string
	Subtitle  string
	Body      string
	OpenURL   string
}

// Notifier delivers a Notification to the user's desktop. Tests replace it with a fake so no test
// invokes osascript, notify-send, or PowerShell.
type Notifier interface {
	Notify(ctx context.Context, n Notification) error
}

// NotifierFunc adapts a plain function to Notifier.
type NotifierFunc func(ctx context.Context, n Notification) error

func (f NotifierFunc) Notify(ctx context.Context, n Notification) error {
	return f(ctx, n)
}

// CommandSpec describes a platform notification command without invoking a shell.
type CommandSpec struct {
	Name string
	Args []string
	Env  []string
}

// PlatformNotifier delivers desktop notifications using each OS's built-in tool:
//   - macOS: `osascript` with arguments passed strictly via `on run argv` (never interpolated)
//   - Linux: `notify-send`
//   - Windows: PowerShell WinRT toast XML (no BurntToast dependency; fields passed via env)
//
// When the platform tool is missing, PlatformNotifier logs a warning once and keeps running.
type PlatformNotifier struct {
	// GOOS defaults to runtime.GOOS. Tests set it to exercise every platform's command builder.
	GOOS string
	// LookPath defaults to exec.LookPath.
	LookPath func(file string) (string, error)
	// RunCommand executes spec. Defaults to running exec.CommandContext.
	RunCommand func(ctx context.Context, spec CommandSpec) error
	// WarnOut receives one-time warnings when a platform tool is missing. Defaults to os.Stderr.
	WarnOut io.Writer

	warnOnce sync.Once
}

// Notify delivers n using the current OS's notification tool.
func (p *PlatformNotifier) Notify(ctx context.Context, n Notification) error {
	goos := p.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	spec, ok := BuildPlatformCommand(goos, n)
	if !ok {
		p.warnMissing(fmt.Sprintf("local desktop notifications are not supported on %s", goos))
		return nil
	}
	lookPath := p.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	resolved, err := lookPath(spec.Name)
	if err != nil {
		p.warnMissing(fmt.Sprintf("desktop notification tool %q not found on PATH; continuing without notifications", spec.Name))
		return nil
	}
	spec.Name = resolved
	run := p.RunCommand
	if run == nil {
		run = runPlatformCommand
	}
	if err := run(ctx, spec); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			p.warnMissing(fmt.Sprintf("desktop notification tool %q not found; continuing without notifications", spec.Name))
			return nil
		}
		return err
	}
	return nil
}

func (p *PlatformNotifier) warnMissing(msg string) {
	p.warnOnce.Do(func() {
		w := p.WarnOut
		if w == nil {
			w = os.Stderr
		}
		fmt.Fprintf(w, "warning: %s\n", msg)
	})
}

func runPlatformCommand(ctx context.Context, spec CommandSpec) error {
	cmd := exec.CommandContext(ctx, spec.Name, spec.Args...)
	if len(spec.Env) > 0 {
		cmd.Env = append(os.Environ(), spec.Env...)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return fmt.Errorf("%s: %s: %w", spec.Name, msg, err)
		}
		return fmt.Errorf("%s: %w", spec.Name, err)
	}
	return nil
}

// macOSAppleScript passes body, title, and subtitle strictly as argv so untrusted text from tool
// names or commands can never break out of AppleScript string literals.
const macOSAppleScript = `on run argv
  set msgBody to item 1 of argv
  set msgTitle to item 2 of argv
  set msgSubtitle to item 3 of argv
  if msgSubtitle is not "" then
    display notification msgBody with title msgTitle subtitle msgSubtitle
  else
    display notification msgBody with title msgTitle
  end if
end run`

// windowsToastAppID is Windows PowerShell's pre-registered AppUserModelID. Windows 10 and 11
// silently drop WinRT toasts posted under an unregistered unpackaged AppUserModelID (such as a
// bare "Beacon" string) without returning an error, so using a guaranteed registered AUMID ensures
// both toast delivery and click-to-open protocol launch work out of the box.
const windowsToastAppID = `{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe`

// windowsToastScript builds a native WinRT toast XML document without BurntToast. Every dynamic
// string is read from environment variables and XML-escaped via SecurityElement.Escape.
const windowsToastScript = `$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$title = [System.Security.SecurityElement]::Escape($env:BEACON_NOTIFY_TITLE)
$body = [System.Security.SecurityElement]::Escape($env:BEACON_NOTIFY_BODY)
$launchAttr = ''
if ($env:BEACON_NOTIFY_URL) {
  $url = [System.Security.SecurityElement]::Escape($env:BEACON_NOTIFY_URL)
  $launchAttr = " activationType=""protocol"" launch=""$url"""
}
$xml = "<toast$launchAttr><visual><binding template=""ToastGeneric""><text>$title</text><text>$body</text></binding></visual></toast>"
$doc = New-Object Windows.Data.Xml.Dom.XmlDocument
$doc.LoadXml($xml)
$toast = [Windows.UI.Notifications.ToastNotification]::new($doc)
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('` + windowsToastAppID + `')
$notifier.Show($toast)`

// BuildPlatformCommand builds the OS-specific command to display n. Returns false on unsupported OSes.
func BuildPlatformCommand(goos string, n Notification) (CommandSpec, bool) {
	title := sanitizeOneLine(n.Title, 160)
	if title == "" {
		title = "Beacon"
	}
	subtitle := sanitizeOneLine(n.Subtitle, 160)
	body := sanitizeOneLine(n.Body, 240)

	switch goos {
	case "darwin":
		return CommandSpec{
			Name: "osascript",
			Args: []string{
				"-e", macOSAppleScript,
				"--",
				body,
				title,
				subtitle,
			},
		}, true
	case "linux":
		urgency := "normal"
		if n.Urgency == UrgencyCritical {
			urgency = "critical"
		}
		summary := title
		if subtitle != "" {
			summary = title + " — " + subtitle
		}
		return CommandSpec{
			Name: "notify-send",
			Args: []string{
				"--app-name", "Beacon",
				"--urgency", urgency,
				"--",
				summary,
				body,
			},
		}, true
	case "windows":
		toastTitle := title
		if subtitle != "" {
			toastTitle = title + " — " + subtitle
		}
		env := []string{
			"BEACON_NOTIFY_TITLE=" + toastTitle,
			"BEACON_NOTIFY_BODY=" + body,
		}
		if n.OpenURL != "" {
			env = append(env, "BEACON_NOTIFY_URL="+n.OpenURL)
		}
		return CommandSpec{
			Name: "powershell.exe",
			Args: []string{
				"-NoProfile",
				"-NonInteractive",
				"-WindowStyle", "Hidden",
				"-Command", windowsToastScript,
			},
			Env: env,
		}, true
	default:
		return CommandSpec{}, false
	}
}

// SessionDashboardURL builds a local loopback dashboard URL pointing directly at sessionID when
// baseURL is a loopback http URL. Remote hosts and non-http schemes are rejected so local
// notifications never open or leak local session IDs to external services.
func SessionDashboardURL(baseURL, sessionID string) string {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	sessionID = strings.TrimSpace(sessionID)
	if baseURL == "" || sessionID == "" {
		return ""
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme != "http" || parsed.Host == "" || !isLoopbackHost(parsed.Hostname()) {
		return ""
	}
	return baseURL + "/session.html?id=" + url.QueryEscape(sessionID)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}
