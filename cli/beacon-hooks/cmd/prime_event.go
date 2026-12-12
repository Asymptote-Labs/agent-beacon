package cmd

import (
	"github.com/spf13/cobra"
)

// prime-event is the single entry point for every Prime Agent lifecycle payload.
//
// Prime Agent (Prime Intellect) loads Beacon as a TypeScript extension whose handlers all fire in
// the same process, so one command receiving a typed envelope fits the runtime the way it does for
// Pi, Oh My Pi, opencode and Cline, rather than the command-per-hook shape used by runtimes that
// exec a separate hook per event.
//
// It is a separate command from pi-event, not a flag on it, for the reason omp-event is: the two
// are separately installed products, they are recorded under separate harness names, and a running
// install must not change which runtime it attributes events to. The event *mapping* is shared (see
// pi_family.go) precisely because Prime Agent is a hard fork of pi-mono that kept its payload
// shapes.
var primeEventCmd = &cobra.Command{
	Use:   "prime-event",
	Short: "Record Prime Agent hook telemetry",
	Long:  `prime-event receives raw Beacon Prime Agent extension payloads and writes local endpoint telemetry.`,
	Run:   runPrimeEvent,
}

func init() {
	rootCmd.AddCommand(primeEventCmd)
}

func runPrimeEvent(cmd *cobra.Command, args []string) {
	runPiFamilyEvent(primeRuntime)
}
