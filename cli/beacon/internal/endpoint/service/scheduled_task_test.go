package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// fakeTaskScheduler stands in for schtasks.exe: it records every call and keeps the registered
// tasks, so no test reaches the real Task Scheduler on any platform.
type fakeTaskScheduler struct {
	calls    []string
	tasks    map[string]string // name -> definition path
	disabled map[string]bool
	denied   bool
	failEnd  bool
	failRun  bool
}

func useFakeTaskScheduler(t *testing.T) *fakeTaskScheduler {
	t.Helper()
	fake := &fakeTaskScheduler{tasks: map[string]string{}, disabled: map[string]bool{}}
	oldRun, oldSupported, oldUser, oldNow := runSchtasksCommand, taskSchedulerSupported, currentTaskUser, taskNow
	runSchtasksCommand = fake.run
	taskSchedulerSupported = func() bool { return true }
	currentTaskUser = func() (taskUser, error) {
		return taskUser{SID: "S-1-5-21-1-2-3-1001", Name: `CORP\bob`}, nil
	}
	taskNow = func() time.Time { return time.Date(2026, 12, 6, 9, 30, 0, 0, time.Local) }
	t.Cleanup(func() {
		runSchtasksCommand, taskSchedulerSupported, currentTaskUser, taskNow = oldRun, oldSupported, oldUser, oldNow
	})
	return fake
}

func (f *fakeTaskScheduler) run(args ...string) (string, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	if f.denied {
		return "ERROR: Access is denied.", errors.New("exit status 1")
	}
	name := ""
	for i, arg := range args {
		if arg == "/TN" && i+1 < len(args) {
			name = args[i+1]
		}
	}
	switch args[0] {
	case "/Create":
		for i, arg := range args {
			if arg == "/XML" {
				f.tasks[name] = args[i+1]
			}
		}
		return "SUCCESS: The scheduled task \"" + name + "\" has successfully been created.", nil
	case "/End":
		if f.failEnd {
			return "ERROR: The task is not currently running.", errors.New("exit status 1")
		}
		return "SUCCESS: The scheduled task \"" + name + "\" has been terminated successfully.", nil
	case "/Run":
		if f.failRun {
			return "ERROR: could not run", errors.New("exit status 1")
		}
		return "SUCCESS: Attempted to run the scheduled task \"" + name + "\".", nil
	case "/Query":
		if _, ok := f.tasks[name]; !ok {
			return "ERROR: The system cannot find the file specified.", errors.New("exit status 1")
		}
		enabled := "true"
		if f.disabled[name] {
			enabled = "false"
		}
		return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><TimeTrigger><Enabled>true</Enabled></TimeTrigger></Triggers>
  <Settings><Enabled>` + enabled + `</Enabled></Settings>
</Task>`, nil
	case "/Delete":
		delete(f.tasks, name)
		return "SUCCESS: The scheduled task \"" + name + "\" was successfully deleted.", nil
	}
	return "", errors.New("unexpected schtasks call")
}

// decodeUTF16LE reads a definition back as Task Scheduler does.
func decodeUTF16LE(t *testing.T, data []byte) string {
	t.Helper()
	if len(data) < 2 || data[0] != 0xFF || data[1] != 0xFE || len(data)%2 != 0 {
		t.Fatalf("definition is not UTF-16LE with a byte order mark: % x", data[:min(len(data), 8)])
	}
	units := make([]uint16, 0, len(data)/2-1)
	for i := 2; i < len(data); i += 2 {
		units = append(units, uint16(data[i])|uint16(data[i+1])<<8)
	}
	return string(utf16.Decode(units))
}

func TestTaskDefinitionForTheSystemInventoryJob(t *testing.T) {
	now := time.Date(2026, 12, 6, 9, 30, 0, 0, time.Local)
	program := `C:\Program Files\Beacon\bin\beacon.exe`
	got := taskDefinition(inventorySpec, program, inventoryJobArgs(false, ""), 6*time.Hour, false, systemTaskUserSID, now)
	for _, want := range []string{
		`<?xml version="1.0" encoding="UTF-16"?>`,
		"<UserId>S-1-5-18</UserId>\n      <RunLevel>HighestAvailable</RunLevel>",
		"<Interval>PT6H</Interval>",
		"<StartBoundary>2026-12-06T15:30:00</StartBoundary>",
		"<BootTrigger>\n      <Enabled>true</Enabled>\n      <Delay>PT2M</Delay>\n    </BootTrigger>",
		"<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
		"<StartWhenAvailable>true</StartWhenAvailable>",
		"<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
		"<Command>C:\\Program Files\\Beacon\\bin\\beacon.exe</Command>",
		"<Arguments>endpoint inventory heartbeat --scheduled --system</Arguments>",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("definition missing %q:\n%s", want, got)
		}
	}
	// SYSTEM runs in session 0, where no window shows, so it needs neither the headless console
	// host nor an interactive token.
	for _, forbidden := range []string{"conhost", "InteractiveToken", "LogonTrigger", "--job-env", "<Duration>"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("system definition must not contain %q:\n%s", forbidden, got)
		}
	}
}

func TestTaskDefinitionForAUserSessionSyncJob(t *testing.T) {
	now := time.Date(2026, 12, 6, 9, 30, 0, 0, time.Local)
	program := `C:\Users\Bob Smith\bin\beacon.exe`
	args := sessionSyncJobArgs(true, `C:\Users\Bob Smith\.beacon\endpoint\logs\runtime.jsonl`)
	got := taskDefinition(sessionSyncSpec, program, args, 15*time.Minute, true, "S-1-5-21-1-2-3-1001", now)
	for _, want := range []string{
		"<UserId>S-1-5-21-1-2-3-1001</UserId>\n      <LogonType>InteractiveToken</LogonType>\n      <RunLevel>LeastPrivilege</RunLevel>",
		"<Interval>PT15M</Interval>",
		// The first run is one interval after the definition was written, never at load.
		"<StartBoundary>2026-12-06T09:45:00</StartBoundary>",
		`<Command>%SystemRoot%\System32\conhost.exe</Command>`,
		`<Arguments>--headless &quot;C:\Users\Bob Smith\bin\beacon.exe&quot; endpoint sessions sync --scheduled --user --log-path &quot;C:\Users\Bob Smith\.beacon\endpoint\logs\runtime.jsonl&quot;</Arguments>`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("definition missing %q:\n%s", want, got)
		}
	}
	for _, forbidden := range []string{"BootTrigger", "LogonTrigger", "HighestAvailable", "S-1-5-18"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("user session sync definition must not contain %q:\n%s", forbidden, got)
		}
	}
	// A user inventory job runs at sign-in as the LaunchAgent runs at login.
	inventory := taskDefinition(inventorySpec, program, inventoryJobArgs(true, ""), 6*time.Hour, true, "S-1-5-21-1-2-3-1001", now)
	if !strings.Contains(inventory, "<LogonTrigger>\n      <Enabled>true</Enabled>\n      <UserId>S-1-5-21-1-2-3-1001</UserId>\n      <Delay>PT2M</Delay>\n    </LogonTrigger>") || strings.Contains(inventory, "BootTrigger") {
		t.Fatalf("user inventory definition should fire at the account's logon:\n%s", inventory)
	}
}

func TestTaskDurationAndInterval(t *testing.T) {
	cases := map[time.Duration]string{
		6 * time.Hour:                      "PT6H",
		15 * time.Minute:                   "PT15M",
		90 * time.Second:                   "PT1M30S",
		24 * time.Hour:                     "P1D",
		25*time.Hour + time.Minute:         "P1DT1H1M",
		30 * time.Second:                   "PT1M", // Task Scheduler repeats at most once a minute
		time.Minute + 500*time.Millisecond: "PT1M",
	}
	for in, want := range cases {
		if got := taskDuration(in); got != want {
			t.Errorf("taskDuration(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestWindowsCommandLineQuotesAsArgvParsing(t *testing.T) {
	cases := map[string]string{
		"":                       `""`,
		"plain":                  "plain",
		`C:\path\x`:              `C:\path\x`,
		`C:\Program Files\b.exe`: `"C:\Program Files\b.exe"`,
		`a"b`:                    `"a\"b"`,
		`C:\dir with space\`:     `"C:\dir with space\\"`,
		`x\"y`:                   `"x\\\"y"`,
	}
	for in, want := range cases {
		if got := windowsQuoteArg(in); got != want {
			t.Errorf("windowsQuoteArg(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTaskNamesKeepModesAndAccountsApart(t *testing.T) {
	useFakeTaskScheduler(t)
	system := InventoryManager{Kind: KindWindowsService}
	user := InventoryManager{Kind: KindWindowsService, UserMode: true}
	if got := system.Label(); got != "BeaconInventory" {
		t.Fatalf("system task = %q", got)
	}
	if got := user.Label(); got != "BeaconInventory.CORP_bob" {
		t.Fatalf("user task = %q", got)
	}
	if got := (SessionSyncManager{Kind: KindWindowsService, UserMode: true}).Label(); got != "BeaconSessionSync.CORP_bob" {
		t.Fatalf("user session sync task = %q", got)
	}
	if got := taskNameSafe(`dom\a/b:c*d?e"f<g>h|i`); got != "dom_a_b_c_d_e_f_g_h_i" {
		t.Fatalf("taskNameSafe = %q", got)
	}
}

func TestWindowsScheduledJobLifecycle(t *testing.T) {
	fake := useFakeTaskScheduler(t)
	home := t.TempDir()
	testenv.SetHome(t, home)

	env := map[string]string{"CODEX_HOME": `C:\Users\bob\codex`}
	job := InventoryManager{Kind: KindWindowsService, UserMode: true, Env: env}
	if !job.Supported() {
		t.Fatalf("Task Scheduler should be supported: %s", job.UnsupportedReason())
	}
	if st := job.Status(); st.Loaded || st.Running || st.Kind != string(KindWindowsService) {
		t.Fatalf("status before install = %+v", st)
	}

	path, err := job.WriteUnit(`C:\bin\beacon.exe`, "")
	if err != nil {
		t.Fatalf("WriteUnit: %v", err)
	}
	wantPath := filepath.Join(home, ".beacon", "endpoint", "scheduled-tasks", "BeaconInventory.CORP_bob.xml")
	if path != wantPath {
		t.Fatalf("definition path = %q, want %q", path, wantPath)
	}
	if unit, _ := job.UnitPath(); unit != wantPath {
		t.Fatalf("UnitPath = %q, want %q", unit, wantPath)
	}
	envPath := strings.TrimSuffix(wantPath, ".xml") + ".env.json"
	if paths := job.UnitPaths(); len(paths) != 2 || paths[0] != wantPath || paths[1] != envPath {
		t.Fatalf("UnitPaths = %q", paths)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	definition := decodeUTF16LE(t, data)
	if want := "--job-env " + windowsQuoteArg(envPath); !strings.Contains(definition, xmlEscape(want)) {
		t.Fatalf("definition does not name its environment file %q:\n%s", want, definition)
	}
	got, err := ReadJobEnvFile(envPath)
	if err != nil || len(got) != 1 || got["CODEX_HOME"] != env["CODEX_HOME"] {
		t.Fatalf("environment file = %v (%v)", got, err)
	}
	if testenv.HasPOSIXFileModes() {
		if info, err := os.Stat(envPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("environment file mode = %v (%v)", info.Mode(), err)
		}
	}
	// Writing registers the task without running it, so an install with --no-start still leaves
	// the schedule in place, and an MSI upgrade puts back the task its uninstall step deleted.
	wantWrite := []string{"/Query /TN BeaconInventory.CORP_bob /XML", "/Create /TN BeaconInventory.CORP_bob /XML " + wantPath + " /F"}
	if strings.Join(fake.calls, "\n") != strings.Join(wantWrite, "\n") {
		t.Fatalf("WriteUnit calls = %q, want %q", fake.calls, wantWrite)
	}
	if st := job.Status(); !st.Loaded || !st.Running {
		t.Fatalf("status after WriteUnit = %+v; the task must be registered", st)
	}

	fake.calls = nil
	if err := job.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	wantCalls := []string{
		"/Create /TN BeaconInventory.CORP_bob /XML " + wantPath + " /F",
		"/Run /TN BeaconInventory.CORP_bob",
	}
	if strings.Join(fake.calls, "\n") != strings.Join(wantCalls, "\n") {
		t.Fatalf("Load calls = %q, want %q", fake.calls, wantCalls)
	}
	if st := job.Status(); !st.Loaded || !st.Running || st.Label != "BeaconInventory.CORP_bob" {
		t.Fatalf("status after load = %+v", st)
	}
	fake.disabled["BeaconInventory.CORP_bob"] = true
	if st := job.Status(); !st.Loaded || st.Running || !strings.Contains(st.Message, "disabled") {
		t.Fatalf("status of a disabled task = %+v", st)
	}

	// Rewriting without an environment removes the file the task no longer names.
	if _, err := (InventoryManager{Kind: KindWindowsService, UserMode: true}).WriteUnit(`C:\bin\beacon.exe`, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(envPath); !os.IsNotExist(err) {
		t.Fatalf("environment file left behind: %v", err)
	}
	data, _ = os.ReadFile(path)
	if strings.Contains(decodeUTF16LE(t, data), "--job-env") {
		t.Fatal("a definition without an environment must not pass --job-env")
	}

	fake.calls = nil
	if err := job.Unload(); err != nil {
		t.Fatalf("Unload: %v", err)
	}
	if len(fake.tasks) != 0 || fake.calls[len(fake.calls)-1] != "/Delete /TN BeaconInventory.CORP_bob /F" {
		t.Fatalf("Unload calls = %q, tasks = %v", fake.calls, fake.tasks)
	}
	// A task that is not there is not an error, and nothing is deleted.
	fake.calls = nil
	if err := job.Unload(); err != nil {
		t.Fatalf("second Unload: %v", err)
	}
	for _, call := range fake.calls {
		if strings.HasPrefix(call, "/Delete") {
			t.Fatalf("Unload deleted a missing task: %q", fake.calls)
		}
	}
	job.RemoveUnits()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("RemoveUnits left the definition: %v", err)
	}
}

func TestWindowsSessionSyncJobDoesNotRunAtLoad(t *testing.T) {
	fake := useFakeTaskScheduler(t)
	testenv.SetHome(t, t.TempDir())
	job := SessionSyncManager{Kind: KindWindowsService, UserMode: true}
	if _, err := job.WriteUnit(`C:\bin\beacon.exe`, ""); err != nil {
		t.Fatal(err)
	}
	fake.calls = nil
	if err := job.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(fake.calls) != 1 || !strings.HasPrefix(fake.calls[0], "/Create /TN BeaconSessionSync.CORP_bob /XML ") {
		t.Fatalf("session sync Load calls = %q; it must register without running", fake.calls)
	}
}

func TestWindowsScheduledJobLoadReportsAFailedRun(t *testing.T) {
	fake := useFakeTaskScheduler(t)
	testenv.SetHome(t, t.TempDir())
	fake.failRun = true
	job := InventoryManager{Kind: KindWindowsService, UserMode: true}
	if _, err := job.WriteUnit(`C:\bin\beacon.exe`, ""); err != nil {
		t.Fatal(err)
	}
	if err := job.Load(); err == nil || !strings.Contains(err.Error(), "could not run") {
		t.Fatalf("Load = %v, want the run failure", err)
	}
}

func TestWindowsScheduledJobStatusWithoutPermissionIsUnknown(t *testing.T) {
	fake := useFakeTaskScheduler(t)
	fake.denied = true
	st := InventoryManager{Kind: KindWindowsService}.Status()
	if !st.Unknown || st.Loaded || st.Running || !strings.Contains(st.Message, "elevated") {
		t.Fatalf("status = %+v", st)
	}
}

func TestWindowsScheduledJobUnsupportedOffWindows(t *testing.T) {
	old := taskSchedulerSupported
	taskSchedulerSupported = func() bool { return false }
	t.Cleanup(func() { taskSchedulerSupported = old })
	job := InventoryManager{Kind: KindWindowsService}
	if job.Supported() || !strings.Contains(job.UnsupportedReason(), "Task Scheduler is available only on Windows") {
		t.Fatalf("Supported=%t reason=%q", job.Supported(), job.UnsupportedReason())
	}
	if err := job.Unload(); err != nil {
		t.Fatalf("Unload off Windows must be a no-op: %v", err)
	}
	if _, err := job.WriteUnit("beacon", ""); err == nil {
		t.Fatal("WriteUnit must refuse off Windows")
	}
}

func TestTaskEnabledReadsTheTaskSettingNotATrigger(t *testing.T) {
	definition := `<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><TimeTrigger><Enabled>false</Enabled></TimeTrigger></Triggers>
  <Settings><Enabled>true</Enabled></Settings>
</Task>`
	if !taskEnabled(definition) {
		t.Fatal("a disabled trigger does not disable the task")
	}
	if taskEnabled(strings.Replace(definition, "<Settings><Enabled>true", "<Settings><Enabled>false", 1)) {
		t.Fatal("a disabled task read as enabled")
	}
	if !taskEnabled("not xml") {
		t.Fatal("an unreadable definition should not read as disabled")
	}
}
