package cmd

import (
	"github.com/spf13/cobra"
)

// omp-event is the single entry point for every Oh My Pi lifecycle payload.
//
// Oh My Pi (`omp`) loads Beacon as a TypeScript extension whose handlers all fire in the same
// process, so one command receiving a typed envelope fits the runtime the way it does for Pi,
// opencode and Cline, rather than the command-per-hook shape used by runtimes that exec a separate
// hook per event.
//
// It is a separate command from pi-event, not a flag on it, because the two runtimes are separate
// products: they install independently, they are recorded under separate harness names, and a
// running install must not change which runtime it attributes events to. The event *mapping* is
// shared (see pi_family.go) precisely because Oh My Pi forked Pi and kept its payload shapes.
var ompEventCmd = &cobra.Command{
	Use:   "omp-event",
	Short: "Record Oh My Pi hook telemetry",
	Long:  `omp-event receives raw Beacon Oh My Pi extension payloads and writes local endpoint telemetry.`,
	Run:   runOmpEvent,
}

func init() {
	rootCmd.AddCommand(ompEventCmd)
}

func runOmpEvent(cmd *cobra.Command, args []string) {
	runPiFamilyEvent(ompRuntime)
}
