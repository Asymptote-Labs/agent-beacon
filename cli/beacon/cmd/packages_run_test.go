package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/socketapi"
)

// fakePackageManager puts an executable named name first on PATH. It records its arguments, and
// the BEACON_PACKAGES_WRAP it saw, in the returned file, and exits with $FAKE_PM_EXIT.
func fakePackageManager(t *testing.T, name string) (record string) {
	t.Helper()
	testenv.RequirePOSIXExecutableFixtures(t)
	dir := t.TempDir()
	record = filepath.Join(dir, "record")
	script := "#!/bin/sh\nprintf '%s\\n' \"wrap=$BEACON_PACKAGES_WRAP\" \"$@\" > " + shellQuote(record) + "\nexit \"${FAKE_PM_EXIT:-0}\"\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return record
}

func ran(t *testing.T, record string) []string {
	t.Helper()
	raw, err := os.ReadFile(record)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
}

func resetPackagesRun(t *testing.T) {
	packagesRunOpts.allowUnchecked, packagesRunOpts.passOthers = false, false
	t.Cleanup(func() { packagesRunOpts.allowUnchecked, packagesRunOpts.passOthers = false, false })
}

func TestPackagesRunRunsOnlyWhenTheCheckPasses(t *testing.T) {
	resetPackagesRun(t)
	record := fakePackageManager(t, "npm")
	f := startFakeSocketOrg(t, pkgCleanLine, pkgMalwareLine)

	if _, err := runPackages(t, "run", "--", "npm", "install", "left-pad@1.3.0", "--save-exact"); err != nil {
		t.Fatalf("clean install: %v", err)
	}
	got := ran(t, record)
	if strings.Join(got, " ") != "wrap=0 install left-pad@1.3.0 --save-exact" {
		t.Errorf("the package manager got %q", got)
	}
	os.Remove(record)

	_, err := runPackages(t, "run", "--", "npm", "install", "evil-pkg@1.0.0")
	if !errors.Is(err, errPackagesNotRun) || !errors.Is(err, errPackagesCheckFailed) || !strings.Contains(err.Error(), "evil-pkg") {
		t.Fatalf("malware: err = %v", err)
	}
	if got := ran(t, record); got != nil {
		t.Errorf("the package manager ran despite malware: %q", got)
	}
	if len(f.requests()) != 2 {
		t.Errorf("requests = %d, want two", len(f.requests()))
	}
}

func TestPackagesRunPassesWordsUnquoted(t *testing.T) {
	resetPackagesRun(t)
	record := fakePackageManager(t, "npm")
	startFakeSocketOrg(t, pkgCleanLine)
	if _, err := runPackages(t, "run", "--", "npm", "install", "left-pad@1.3.0", "--message", "a b; $(touch x)"); err != nil {
		t.Fatal(err)
	}
	got := ran(t, record)
	if len(got) != 5 || got[4] != "a b; $(touch x)" {
		t.Errorf("the package manager got %q", got)
	}
}

func TestPackagesRunPropagatesTheExitStatus(t *testing.T) {
	resetPackagesRun(t)
	fakePackageManager(t, "npm")
	startFakeSocketOrg(t, pkgCleanLine)
	t.Setenv("FAKE_PM_EXIT", "7")
	_, err := runPackages(t, "run", "--", "npm", "install", "left-pad@1.3.0")
	var status *exitStatusError
	if !errors.As(err, &status) || status.code != 7 {
		t.Fatalf("err = %v, want exit status 7", err)
	}
	packagesRunCmd.SilenceErrors = false
}

func TestPackagesRunRefusesOtherPrograms(t *testing.T) {
	resetPackagesRun(t)
	for _, argv := range [][]string{{"sh", "-c", "npm i x"}, {"python3", "script.py"}, {"curl", "x"}, {"./npm-ish"},
		// A package manager's own runner, and a name the parser does not read (NPM on a
		// case-insensitive file system).
		{"npm", "exec", "--yes", "x"}, {"npm", "run", "add"}, {"uv", "run", "bash"}, {"go", "run", "."}, {"cargo", "run"},
		{"NPM", "install", "evil-pkg@1.0.0"}, {"npm"}} {
		if _, err := runPackages(t, append([]string{"run", "--"}, argv...)...); err == nil || !strings.Contains(err.Error(), "not an install") {
			t.Errorf("%q: err = %v", argv, err)
		}
	}
	for _, argv := range [][]string{{"/usr/local/bin/pip3.12", "install", "x"}, {"python3", "-m", "pip", "install", "x"}, {"go", "get", "x"},
		{"cargo.exe", "install", "x"}, {"npm", "ci"}} {
		if !supportedPackageManager(argv) {
			t.Errorf("%q should be supported", argv)
		}
	}
}

func TestPackagesRunPassOthersRunsOnlyWrappedPrograms(t *testing.T) {
	resetPackagesRun(t)
	record := fakePackageManager(t, "npm")
	t.Setenv(socketapi.EnvDisable, "0")
	if _, err := runPackages(t, "run", "--pass-others", "--", "npm", "run", "add"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(ran(t, record), " ") != "wrap=0 run add" {
		t.Errorf("npm run add got %q", ran(t, record))
	}
	resetPackagesRun(t)
	if _, err := runPackages(t, "run", "--pass-others", "--", "sh", "-c", "true"); err == nil || !strings.Contains(err.Error(), "not an install") {
		t.Errorf("--pass-others ran another program: %v", err)
	}
}

func TestPackagesRunRefusesALineNotReadToItsEnd(t *testing.T) {
	resetPackagesRun(t)
	record := fakePackageManager(t, "npm")
	f := startFakeSocketOrg(t, pkgCleanLine)
	argv := []string{"run", "--", "npm", "install", "left-pad@1.3.0"}
	for i := 0; i < 400; i++ {
		argv = append(argv, fmt.Sprintf("pad-package-number-%d", i))
	}
	argv = append(argv, "evil-pkg@1.0.0")
	_, err := runPackages(t, argv...)
	if !errors.Is(err, errPackagesNotRun) || !strings.Contains(err.Error(), "read to its end") {
		t.Fatalf("err = %v, want a refusal naming the unread command", err)
	}
	if got := ran(t, record); got != nil {
		t.Errorf("the package manager ran: %q", got)
	}
	if len(f.requests()) != 0 {
		t.Errorf("requests = %d, want none", len(f.requests()))
	}
}

func TestPackagesRunLocalInstallsNeedNoSocket(t *testing.T) {
	resetPackagesRun(t)
	record := fakePackageManager(t, "pip")
	t.Setenv(socketapi.EnvDisable, "0")
	if _, err := runPackages(t, "run", "--", "pip", "install", "-e", ".", "git+https://github.com/o/r.git"); err != nil {
		t.Fatalf("a local and git install refused without Socket: %v", err)
	}
	if ran(t, record) == nil {
		t.Error("the package manager did not run")
	}
}

func TestPackagesRunWhenSocketCannotBeAsked(t *testing.T) {
	resetPackagesRun(t)
	record := fakePackageManager(t, "npm")
	t.Setenv(socketapi.EnvURL, "http://127.0.0.1:1")
	t.Setenv(socketapi.EnvToken, "")
	t.Setenv(socketapi.EnvOrg, "")
	t.Setenv(socketapi.EnvDisable, "")
	_, err := runPackages(t, "run", "--", "npm", "install", "left-pad@1.3.0")
	if !errors.Is(err, errPackagesNotRun) || !strings.Contains(err.Error(), "--allow-unchecked") {
		t.Fatalf("unreachable: err = %v", err)
	}
	t.Setenv(socketapi.EnvDisable, "0")
	if _, err := runPackages(t, "run", "--", "npm", "install", "left-pad@1.3.0"); !errors.Is(err, errPackagesNotRun) {
		t.Fatalf("disabled: err = %v", err)
	}
	if got := ran(t, record); got != nil {
		t.Fatalf("ran without a check: %q", got)
	}
	if _, err := runPackages(t, "run", "--allow-unchecked", "--", "npm", "install", "left-pad@1.3.0"); err != nil {
		t.Fatalf("--allow-unchecked: %v", err)
	}
	if ran(t, record) == nil {
		t.Error("--allow-unchecked did not run the command")
	}
}

func TestPackagesRunWithoutPackagesRunsWithoutAsking(t *testing.T) {
	resetPackagesRun(t)
	record := fakePackageManager(t, "npm")
	t.Setenv(socketapi.EnvDisable, "0")
	if _, err := runPackages(t, "run", "--", "npm", "ci"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(ran(t, record), " ") != "wrap=0 ci" {
		t.Errorf("npm ci got %q", ran(t, record))
	}
}

func TestPackagesShellInitGolden(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		got, err := runPackages(t, "shell-init", shell)
		if err != nil {
			t.Fatal(err)
		}
		golden := filepath.Join("testdata", "packages-shell-init", shell+".golden")
		if os.Getenv("UPDATE_GOLDEN") == "1" {
			if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatalf("%v (regenerate with UPDATE_GOLDEN=1)", err)
		}
		if got != string(want) {
			t.Errorf("%s output differs from %s (regenerate with UPDATE_GOLDEN=1):\n%s", shell, golden, got)
		}
		check := map[string][]string{"bash": {"bash", "-n"}, "zsh": {"zsh", "-n"}, "fish": {"fish", "--no-execute"}}[shell]
		if path, ok := findShell(check[0]); ok {
			c := exec.Command(path, check[1:]...)
			c.Stdin = strings.NewReader(got)
			if out, err := c.CombinedOutput(); err != nil {
				t.Errorf("%s does not parse its shell-init: %v\n%s", shell, err, out)
			}
		}
	}
	if _, err := runPackages(t, "shell-init", "tcsh"); err == nil {
		t.Error("an unknown shell should be refused")
	}
}

// TestPackagesShellInitWrapsOnlyInstalls runs the bash functions with a fake beacon and a fake
// npm on PATH: an install goes to beacon, anything else and BEACON_PACKAGES_WRAP=0 go to npm.
func TestPackagesShellInitWrapsOnlyInstalls(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	bash, ok := findShell("bash")
	if !ok {
		t.Skip("bash is not installed")
	}
	script, err := packagesShellInit("bash")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{"beacon", "npm"} {
		body := "#!/bin/sh\necho " + name + " \"$@\"\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]string{
		"npm install left-pad":           "beacon packages run --pass-others -- npm install left-pad",
		"npm --prefix x i left-pad":      "beacon packages run --pass-others -- npm --prefix x i left-pad",
		"npm test":                       "npm test",
		"BEACON_PACKAGES_WRAP=0 npm i x": "npm i x",
		"command npm install x":          "npm install x",
	}
	run := func(interactive bool, line string) string {
		args := []string{"--norc", "--noprofile", "-c", script + "\n" + line}
		if interactive {
			args = []string{"--norc", "--noprofile", "-i", "-c", script + "\n" + line}
		}
		c := exec.Command(bash, args...)
		c.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := c.Output()
		if err != nil {
			t.Fatalf("%s: %v\n%s", line, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	for line, want := range cases {
		if got := run(true, line); got != want {
			t.Errorf("%s: ran %q, want %q", line, got, want)
		}
	}
	// A script, or an agent whose shell loads the functions, runs the real program.
	if got := run(false, "npm install left-pad"); got != "npm install left-pad" {
		t.Errorf("a non-interactive shell ran %q, want npm itself", got)
	}
}

// findShell finds a shell on PATH or in the usual places, since the package's tests may narrow
// PATH.
func findShell(name string) (string, bool) {
	if path, err := exec.LookPath(name); err == nil {
		return path, true
	}
	for _, dir := range []string{"/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"} {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path, true
		}
	}
	return "", false
}
