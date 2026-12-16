package cmd

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
)

const cliAccessUsage = "Who may run a system install's (--system) beacon CLI: shared (the default), every account, as the package installs it, " +
	"or restricted, administrators only, with the setup the install runs as each person done by a helper that runs nothing else; " +
	"empty keeps the recorded setting"

func registerCLIAccessFlag(c *cobra.Command) {
	c.Flags().StringVar(&endpointOpts.cliAccess, "cli-access", "", cliAccessUsage)
}

// cliAccessOption turns --cli-access into the install option: "" when not given, so repair and
// package upgrades keep the recorded setting.
func cliAccessOption() (string, error) {
	mode, err := endpointconfig.ParseCLIAccess(endpointOpts.cliAccess)
	if err != nil {
		return "", err
	}
	if mode != "" && endpointUserMode() {
		return "", fmt.Errorf("--cli-access %s applies to a system install; add --system", mode)
	}
	return mode, nil
}

// cliClosedMessage is what is wrong when the CLI is not runnable by other accounts and Beacon has no
// helper for the steps it runs as each person.
func cliClosedMessage(program string) string {
	return fmt.Sprintf("%s is not runnable by other accounts, so the setup a system install runs as each person (their runtimes' settings and hooks) fails; "+
		"to keep the CLI for administrators only, use --cli-access restricted (BEACON_CLI_ACCESS=restricted), which runs that setup through a helper", program)
}

// reportCLIAccess prints what an install or repair did to who may run the CLI. A failure goes to
// errOut: the install succeeded, but the CLI is not as the setting asks.
func reportCLIAccess(out, errOut io.Writer, r *lifecycle.CLIAccessResult) {
	switch {
	case r == nil:
	case r.Unsupported:
		fmt.Fprintf(errOut, "Warning: cli_access %s is recorded, but not applied on this platform yet\n", r.Mode)
	case r.Error != "" && r.Mode == endpointconfig.CLIAccessRestricted:
		fmt.Fprintf(errOut, "Warning: could not restrict the beacon CLI to administrators: %s\n", r.Error)
	case r.Error != "":
		fmt.Fprintf(errOut, "Warning: could not make the beacon CLI runnable by every account again: %s\n", r.Error)
	case r.ProgramClosed:
		fmt.Fprintf(errOut, "Warning: %s\n", cliClosedMessage(r.Program))
	case r.Mode == endpointconfig.CLIAccessRestricted:
		fmt.Fprintf(out, "CLI access restricted: %s runs only for administrators; the setup run as each person uses %s\n", r.Program, r.Helper)
	case r.Changed:
		fmt.Fprintf(out, "CLI access shared: %s runs for every account again; removed the per-person helper %s\n", r.Program, r.Helper)
	}
}

// cliAccessStatusLine is the status line for who may run the CLI; "" for the default when nothing
// is wrong.
func cliAccessStatusLine(st *lifecycle.CLIAccessStatus) string {
	switch {
	case st == nil || !st.ProgramPresent:
		return ""
	case st.Mode == endpointconfig.CLIAccessRestricted:
		helper := "present"
		if !st.HelperPresent {
			helper = "missing"
		}
		return fmt.Sprintf("CLI access: restricted (%s mode %s; per-person helper %s)", st.Program, st.ProgramMode, helper)
	case !st.ProgramOpen && !st.HelperPresent:
		return "CLI access: shared, but " + cliClosedMessage(st.Program)
	}
	return ""
}

// cliAccessCheck is doctor's view of who may run the CLI: for "restricted", whether the CLI is
// administrators' alone and the helper is there and current; for "shared", whether something else
// made the CLI unrunnable by the accounts the install sets up.
func cliAccessCheck(st *lifecycle.CLIAccessStatus) (diagnostics.Check, bool) {
	if st == nil {
		return diagnostics.Check{}, false
	}
	check := diagnostics.Check{Name: "cli_access", Status: diagnostics.StatusWarn, Severity: diagnostics.SeverityMedium}
	if len(st.Unreadable) > 0 {
		// What this account could not look at is not known to be missing or closed.
		check.Status, check.Severity, check.Evidence = diagnostics.StatusUnknown, diagnostics.SeverityLow, "permission_denied"
		check.Message = "could not look at " + strings.Join(st.Unreadable, "; ")
		check.Action = "run doctor with sudo"
		return check, true
	}
	if !st.ProgramPresent {
		return diagnostics.Check{}, false
	}
	repair := doctorRepairCommand(false)
	if st.Mode != endpointconfig.CLIAccessRestricted {
		if st.ProgramOpen || st.HelperPresent {
			return diagnostics.Check{}, false
		}
		check.Evidence = "cli_not_runnable_by_people"
		check.Message = cliClosedMessage(st.Program)
		check.Action = "make it runnable by every account again (chmod 755), or run `sudo beacon endpoint repair --system --cli-access restricted`"
		return check, true
	}
	switch {
	case st.ProgramOpen:
		check.Evidence = "cli_access_open"
		check.Message = fmt.Sprintf("cli_access is restricted, but every account can run %s (mode %s); a package upgrade unpacks it that way until its postinstall restricts it again", st.Program, st.ProgramMode)
		check.Action = repair
	case !st.HelperPresent:
		check.Evidence = "cli_access_helper_missing"
		check.Message = fmt.Sprintf("the per-person helper %s is missing, so the setup a system install runs as each person fails", st.Helper)
		check.Action = repair
	case !st.HelperUsable:
		check.Evidence = "cli_access_helper_unusable"
		check.Message = fmt.Sprintf("the per-person helper %s (mode %s) is not runnable by every account, or an account other than root could replace it, so the setup a system install runs as each person falls back to the restricted CLI and fails", st.Helper, st.HelperMode)
		check.Action = repair
	case st.HelperCurrent != nil && !*st.HelperCurrent:
		check.Evidence = "cli_access_helper_stale"
		check.Message = fmt.Sprintf("the per-person helper %s is not a copy of %s, so each person's setup runs another version of Beacon", st.Helper, st.Program)
		check.Action = repair
	default:
		check.Status, check.Severity, check.Evidence = diagnostics.StatusOK, diagnostics.SeverityInfo, "cli_access_restricted"
		check.Message = fmt.Sprintf("%s runs only for administrators; each person's setup runs %s", st.Program, st.Helper)
	}
	return check, true
}
