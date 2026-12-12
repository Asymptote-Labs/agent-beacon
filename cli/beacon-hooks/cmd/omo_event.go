package cmd

import (
	"github.com/spf13/cobra"
)

// omo-event is the single entry point for every Senpi (oh-my-openagent standalone edition)
// lifecycle payload.
//
// Senpi loads Beacon as a TypeScript extension whose handlers all fire in the same process, so one
// command receiving a typed envelope fits the runtime the way it does for Pi, Oh My Pi, Prime
// Agent, opencode and Cline, rather than the command-per-hook shape used by runtimes that exec a
// separate hook per event.
//
// It is a separate command from pi-event, not a flag on it, for the reason omp-event and
// prime-event are: the runtimes are separately installed products, they are recorded under
// separate harness names, and a running install must not change which runtime it attributes events
// to. The event *mapping* is shared (see pi_family.go) precisely because Senpi is an in-flight fork
// of pi-mono that kept its payload shapes.
var omoEventCmd = &cobra.Command{
	Use:   "omo-event",
	Short: "Record Senpi (oh-my-openagent) hook telemetry",
	Long:  `omo-event receives raw Beacon Senpi extension payloads and writes local endpoint telemetry.`,
	Run:   runOmoEvent,
}

func init() {
	rootCmd.AddCommand(omoEventCmd)
}

func runOmoEvent(cmd *cobra.Command, args []string) {
	runPiFamilyEvent(omoRuntime)
}
