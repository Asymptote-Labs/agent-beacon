package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorforwarder"
)

// Seams so the hidden reconcile command can be tested without a service manager or root.
var (
	reconcileCustomVectorForwarder = vectorforwarder.Reconcile
	vectorReconcileHasPrivileges   = lifecycle.HasSystemPrivileges
)

func registerVectorForwarderFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&endpointOpts.vectorConfig, "vector-config", "", "Path to a custom Vector configuration file (.toml, .yaml, .yml, or .json) to validate and run as a Beacon-managed forwarder service; preserved across repairs and upgrades")
	cmd.Flags().StringVar(&endpointOpts.vectorBin, "vector-bin", "", "Vector binary to run with --vector-config (defaults to "+asymptote.VectorBinEnv+", the packaged Vector, Homebrew, then PATH)")
	cmd.Flags().BoolVar(&endpointOpts.noVectorForwarder, "no-vector-forwarder", false, "Stop and remove a configured custom Vector forwarder")
}

// vectorForwarderOptions builds the lifecycle options for --vector-config / --no-vector-forwarder
// and validates conflicting or malformed inputs before install/repair touches disk. Package
// installs (BEACON_INSTALL_SOURCE=package) mark the option NonFatal so a rejected fleet config
// warns and keeps any existing forwarder instead of failing the package upgrade.
func vectorForwarderOptions() (*lifecycle.VectorForwarderOptions, error) {
	cfgPath := strings.TrimSpace(endpointOpts.vectorConfig)
	vecBin := strings.TrimSpace(endpointOpts.vectorBin)
	nonFatal := strings.EqualFold(strings.TrimSpace(os.Getenv("BEACON_INSTALL_SOURCE")), "package")
	if endpointOpts.noVectorForwarder {
		if cfgPath != "" {
			return nil, fmt.Errorf("--no-vector-forwarder cannot be combined with --vector-config")
		}
		if vecBin != "" {
			return nil, fmt.Errorf("--no-vector-forwarder cannot be combined with --vector-bin")
		}
		return &lifecycle.VectorForwarderOptions{Remove: true, NonFatal: nonFatal}, nil
	}
	if cfgPath == "" {
		if vecBin != "" {
			return nil, fmt.Errorf("--vector-config is required with --vector-bin")
		}
		return nil, nil
	}
	if !nonFatal {
		if _, _, err := vectorforwarder.ReadSource(cfgPath); err != nil {
			return nil, err
		}
	}
	return &lifecycle.VectorForwarderOptions{
		ConfigPath: cfgPath,
		VectorBin:  vecBin,
		NonFatal:   nonFatal,
	}, nil
}

// newEndpointVectorCommand attaches `beacon endpoint vector reconcile`, which the macOS package
// postinstall runs (it installs with --no-start, so Install registers the unit without starting it)
// and which operators can run by hand. Install and repair reconcile on their own.
func newEndpointVectorCommand() *cobra.Command {
	group := &cobra.Command{
		Use:    "vector",
		Short:  "Internal: manage a custom Vector forwarder",
		Hidden: true,
	}
	reconcile := &cobra.Command{
		Use:   "reconcile",
		Short: "Internal: keep the custom Vector forwarder's unit and service up to date",
		Long: `Validate the stored custom Vector configuration with this version's Vector binary,
update the service definition if the binary path changed, and restart the service without
modifying the custom configuration. Install and repair do this on their own; the macOS
package runs it after an install or upgrade.`,
		Hidden:       true,
		SilenceUsage: true,
		RunE:         runVectorForwarderReconcile,
	}
	addEndpointPathFlags(reconcile)
	reconcile.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print output as JSON")
	group.AddCommand(reconcile)
	return group
}

func runVectorForwarderReconcile(cmd *cobra.Command, _ []string) error {
	userMode := endpointUserMode()
	if !userMode && !vectorReconcileHasPrivileges() {
		return fmt.Errorf("reconciling the system custom Vector forwarder needs elevated privileges; %s", lifecycle.SystemPrivilegeHint())
	}
	result, err := reconcileCustomVectorForwarder(vectorforwarder.ReconcileOptions{
		UserMode: userMode,
		Restart:  true,
	})
	if endpointOpts.jsonOutput {
		if encodeErr := json.NewEncoder(cmd.OutOrStdout()).Encode(result); encodeErr != nil && err == nil {
			err = encodeErr
		}
		return err
	}
	if err != nil {
		return err
	}
	if result.Warning != "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "Warning: "+result.Message())
		return nil
	}
	if result.Skipped == "" {
		fmt.Fprintln(cmd.OutOrStdout(), result.Message())
	}
	return nil
}

// reportVectorForwarder prints the custom Vector forwarder outcome after install or repair.
func reportVectorForwarder(out, errOut io.Writer, result lifecycle.InstallResult) {
	if result.VectorForwarderRemoved {
		fmt.Fprintln(out, "Custom Vector forwarder: removed")
		return
	}
	if result.VectorForwarderInstall != nil {
		fmt.Fprintln(out, result.VectorForwarderInstall.Message())
		return
	}
	reconcile := result.VectorForwarder
	if reconcile == nil || reconcile.Skipped != "" {
		return
	}
	if reconcile.Warning != "" {
		fmt.Fprintln(errOut, "Warning: "+reconcile.Message())
		return
	}
	fmt.Fprintln(out, reconcile.Message())
}

// vectorForwarderStatusLine is the one line `beacon endpoint status` prints for it.
func vectorForwarderStatusLine(status vectorforwarder.Status) string {
	line := "Custom Vector forwarder: " + loadedRunning(status.Service)
	if !status.Service.Loaded && status.Service.Message != "" {
		line += " (" + status.Service.Message + ")"
	}
	if status.ConfigPath != "" {
		line += " config=" + status.ConfigPath
	}
	return line
}
