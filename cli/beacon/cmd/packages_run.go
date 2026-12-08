package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/supplychain"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
)

// envPackagesWrap turns the shell-init wrappers off when it is 0. run sets it to 0 for the
// package manager it starts, so nothing that package manager runs is checked twice.
const envPackagesWrap = "BEACON_PACKAGES_WRAP"

var packagesRunOpts struct {
	allowUnchecked bool
	passOthers     bool
}

var packagesRunCmd = &cobra.Command{
	Use:   "run [flags] -- <package manager> <args>...",
	Short: "Check an install command and run it only when the check passes",
	Long: `Check the packages an install command names, exactly as beacon packages check does, and
run the command only when the check passes:

  beacon packages run -- npm install left-pad@1.3.0

The report goes to standard error. The command must be an install of a package manager Beacon
reads (npm, pnpm, yarn, bun, pip, python -m pip, uv, poetry, pipx, cargo or go): a subcommand
that installs by name or from a manifest, never a runner such as npm exec, uv run or go run. A
command that could not be read to its end is not run. The program is found on PATH and run
directly with exactly the words given, never through a shell, with standard input, output and
error passed through; beacon exits with its exit status. A command that installs no package by
name (npm ci) runs with a note.

When the check fails (see --fail-on, --fail-on-vuln and --strict) the command is not run and
beacon exits non-zero. When Socket cannot be asked (BEACON_SOCKET=0, no network, a refused
token, a rate limit), a command that would send it a package is not run either, unless
--allow-unchecked is given; one that installs only paths, git sources, URLs or packages from a
private registry needs no Socket and runs.

The package manager runs with BEACON_PACKAGES_WRAP=0, so the shell-init wrappers do not check
what it runs again.`,
	SilenceUsage: true,
	RunE:         runPackagesRun,
}

var packagesShellInitCmd = &cobra.Command{
	Use:   "shell-init <bash|zsh|fish>",
	Short: "Print shell functions that run package installs through beacon packages run",
	Long: `Print shell functions for npm, pnpm, yarn, bun, pip, pip3, uv, poetry, pipx, cargo and go
that send an install (npm install, pip install, cargo add, go get and the like) through
beacon packages run, and pass every other use straight to the real program. Nothing is written:
add them to a shell yourself, for this shell or in your shell's startup file:

  eval "$(beacon packages shell-init zsh)"
  beacon packages shell-init fish | source

To skip the check once, run the program with command (command npm install x), or set
BEACON_PACKAGES_WRAP=0. The functions check only in an interactive shell: a script, a Makefile
or a coding agent whose shell loads them runs the real program.`,
	Args:         cobra.ExactArgs(1),
	ValidArgs:    []string{"bash", "zsh", "fish"},
	SilenceUsage: true,
	RunE:         runPackagesShellInit,
}

func init() {
	packagesCmd.AddCommand(packagesRunCmd, packagesShellInitCmd)
	f := packagesRunCmd.Flags()
	f.StringVar(&packagesOpts.failOn, "fail-on", supplychain.LevelMalware, "Do not run the command when a package is at or above this level (malware, error, warn or none)")
	f.StringVar(&packagesOpts.failOnVuln, "fail-on-vuln", "", "Do not run the command when a package has a vulnerability at or above this severity (critical, high, medium or low)")
	f.BoolVar(&packagesOpts.strict, "strict", false, "Do not run the command when a package could not be checked")
	f.BoolVar(&packagesRunOpts.allowUnchecked, "allow-unchecked", false, "Run the command, with a warning, when Socket cannot be asked")
	// The shell-init functions send every use that mentions an install word here; one that is
	// no install (npm run add) goes to the program unchecked, as the function would have sent it.
	f.BoolVar(&packagesRunOpts.passOthers, "pass-others", false, "Run a use of a wrapped program that is not an install without a check (for shell-init)")
	_ = f.MarkHidden("pass-others")
}

// supportedPackageManager reports whether argv runs an install of a package manager Beacon reads,
// by name or from a manifest, so run never becomes a way to start any program or a package
// manager's own runner (npm exec, uv run, go run). It is decided by the parser that reads the
// install (shellcmd.InstallCommand), so the two never disagree about a program's name.
func supportedPackageManager(argv []string) bool {
	return shellcmd.InstallCommand(argv)
}

// wrappedProgram reports whether name is one of the programs shell-init wraps, as written.
func wrappedProgram(name string) bool {
	for _, w := range packagesWrapped {
		if name == w.name {
			return true
		}
	}
	return false
}

// errPackagesNotRun is run's error when it does not start the package manager.
var errPackagesNotRun = errors.New("the command was not run")

// exitStatusError ends beacon with a child's exit status, printing nothing (Execute).
type exitStatusError struct{ code int }

func (e *exitStatusError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

func runPackagesRun(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return errors.New("give the install command to run after --, for example: beacon packages run -- npm install left-pad")
	}
	if !supportedPackageManager(args) && packagesRunOpts.passOthers && wrappedProgram(args[0]) {
		path, err := exec.LookPath(args[0])
		if err != nil {
			return fmt.Errorf("%w: %v", errPackagesNotRun, err)
		}
		return runPackageManager(cmd, path, args)
	}
	if !supportedPackageManager(args) {
		return fmt.Errorf("%q is not an install beacon packages run checks: it runs only npm, pnpm, yarn, bun, pip, python -m pip, uv, poetry, pipx, cargo or go, named in lower case, with a subcommand that installs (npm install, pip install, cargo add, go get and the like)", termLine(strings.Join(args, " "), 80))
	}
	gate, err := packagesGate()
	if err != nil {
		return err
	}
	// The program is found before anything is checked, so a missing one costs no request.
	path, err := exec.LookPath(args[0])
	if err != nil {
		return fmt.Errorf("%w: %v", errPackagesNotRun, err)
	}
	errOut := cmd.ErrOrStderr()
	if err := checkBeforeRun(cmd, args, gate, errOut); err != nil {
		return err
	}
	return runPackageManager(cmd, path, args)
}

// checkBeforeRun checks argv and returns nil when it may run.
func checkBeforeRun(cmd *cobra.Command, argv []string, gate supplychain.Gate, errOut io.Writer) error {
	unchecked := func(why string) error {
		if packagesRunOpts.allowUnchecked {
			fmt.Fprintf(errOut, "beacon: WARNING: running without a check (--allow-unchecked): %s\n", why)
			return nil
		}
		return fmt.Errorf("%w: %s; pass --allow-unchecked to run it anyway", errPackagesNotRun, why)
	}
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = shellQuote(a)
	}
	read := supplychain.FromLine(strings.Join(quoted, " "), packagesEnvironment())
	// A package named past where the line stopped being read was never checked, and the whole
	// command would still run.
	if read.Incomplete {
		return unchecked("the command could not be read to its end, so a package it names may not be checked")
	}
	if len(read.Packages) == 0 {
		fmt.Fprintln(errOut, "beacon: this command installs no package by name, so nothing was checked.")
		return nil
	}
	report := supplychain.Report{Results: make([]supplychain.Result, len(read.Packages))}
	for i, p := range read.Packages {
		report.Results[i] = supplychain.Result{Package: p, Status: supplychain.StatusSkipped, Level: supplychain.LevelUnchecked}
	}
	// Socket is needed only for a package it would be asked about: an install of paths, git
	// sources, URLs or private registries alone runs without it.
	if sendsAny(read.Packages) {
		client, err := newSocketClient()
		if err != nil {
			return unchecked(fmt.Sprintf("Socket could not be asked (%v)", err))
		}
		if err := refuseAnonymousGate(client, gate); err != nil {
			return fmt.Errorf("%w: %w", errPackagesNotRun, err)
		}
		if report, err = supplychain.Check(cmd.Context(), client, read.Packages); err != nil {
			return unchecked(fmt.Sprintf("Socket could not be asked (%v)", err))
		}
	}
	if err := printPackagesReport(errOut, report, read.Incomplete); err != nil {
		return err
	}
	if err := packagesGateError(gate, report.Results); err != nil {
		return fmt.Errorf("%w: %w", errPackagesNotRun, err)
	}
	return nil
}

// sendsAny reports whether any package would be sent to Socket.
func sendsAny(pkgs []supplychain.Package) bool {
	for _, p := range pkgs {
		if p.PURL != "" {
			return true
		}
	}
	return false
}

// runPackageManager runs path with argv's words, passing the standard streams through, and
// returns its exit status as an exitStatusError when it is not zero. Interrupts go to the
// package manager, which shares the terminal, and beacon waits for it to finish.
func runPackageManager(cmd *cobra.Command, path string, argv []string) error {
	child := exec.Command(path, argv[1:]...)
	child.Args[0] = argv[0]
	child.Stdin, child.Stdout, child.Stderr = cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr()
	child.Env = append(os.Environ(), envPackagesWrap+"=0")
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	err := child.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		cmd.SilenceErrors = true
		code := exit.ExitCode()
		if code < 0 {
			code = 1 // ended by a signal
		}
		return &exitStatusError{code: code}
	}
	return err
}

func runPackagesShellInit(cmd *cobra.Command, args []string) error {
	script, err := packagesShellInit(args[0])
	if err != nil {
		return err
	}
	_, err = io.WriteString(cmd.OutOrStdout(), script)
	return err
}

// packagesWrapped are the programs shell-init wraps, each with the words that make a use of it
// an install. A use is sent through run when any of its words is one of them, so an option
// before the subcommand (npm --prefix x install) does not skip the check; a use that only
// mentions one (npm run add) is checked too, finds nothing, and runs.
var packagesWrapped = []struct {
	name  string
	words []string
}{
	{"npm", []string{"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add"}},
	{"pnpm", []string{"add", "install", "i"}},
	{"yarn", []string{"add"}},
	{"bun", []string{"add", "a", "install", "i"}},
	{"pip", []string{"install"}},
	{"pip3", []string{"install"}},
	{"uv", []string{"add", "install"}},
	{"poetry", []string{"add"}},
	{"pipx", []string{"install"}},
	{"cargo", []string{"add", "install"}},
	{"go", []string{"get", "install"}},
}

func packagesShellInit(shell string) (string, error) {
	var b strings.Builder
	switch shell {
	case "bash", "zsh":
		b.WriteString("# beacon packages shell-init " + shell + ": installs go through `beacon packages run`.\n")
		b.WriteString("# Skip once with `command <program> ...` or BEACON_PACKAGES_WRAP=0. Only an interactive shell\n")
		b.WriteString("# checks: scripts and agents that load these functions run the real program.\n")
		for _, w := range packagesWrapped {
			fmt.Fprintf(&b, "%s() {\n", w.name)
			b.WriteString("  if [ \"${BEACON_PACKAGES_WRAP:-}\" != 0 ] && case $- in *i*) true ;; *) false ;; esac; then\n")
			b.WriteString("    local __beacon_word\n")
			b.WriteString("    for __beacon_word in \"$@\"; do\n")
			fmt.Fprintf(&b, "      case \"$__beacon_word\" in\n        %s) command beacon packages run --pass-others -- %s \"$@\"; return ;;\n      esac\n", strings.Join(w.words, "|"), w.name)
			b.WriteString("    done\n  fi\n")
			fmt.Fprintf(&b, "  command %s \"$@\"\n}\n", w.name)
		}
	case "fish":
		b.WriteString("# beacon packages shell-init fish: installs go through `beacon packages run`.\n")
		b.WriteString("# Skip once with `command <program> ...` or BEACON_PACKAGES_WRAP=0. Only an interactive shell\n")
		b.WriteString("# checks: scripts and agents that load these functions run the real program.\n")
		for _, w := range packagesWrapped {
			fmt.Fprintf(&b, "function %s --wraps %s\n", w.name, w.name)
			b.WriteString("    if test \"$BEACON_PACKAGES_WRAP\" != 0; and status is-interactive\n")
			b.WriteString("        for __beacon_word in $argv\n")
			fmt.Fprintf(&b, "            switch $__beacon_word\n                case %s\n", strings.Join(w.words, " "))
			fmt.Fprintf(&b, "                    command beacon packages run --pass-others -- %s $argv\n                    return $status\n", w.name)
			b.WriteString("            end\n        end\n    end\n")
			fmt.Fprintf(&b, "    command %s $argv\nend\n", w.name)
		}
	default:
		return "", fmt.Errorf("shell must be bash, zsh or fish, not %q", termLine(shell, 20))
	}
	return b.String(), nil
}
