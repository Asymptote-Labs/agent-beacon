package cmd

import (
	"github.com/spf13/cobra"
)

var kiloEventCmd = &cobra.Command{
	Use:   "kilo-event",
	Short: "Record Kilo Code plugin telemetry",
	Long:  `kilo-event receives raw Beacon Kilo Code plugin payloads and writes local endpoint telemetry.`,
	Run:   runKiloEvent,
}

func init() {
	rootCmd.AddCommand(kiloEventCmd)
}

func runKiloEvent(cmd *cobra.Command, args []string) {
	recordRuntimeEnvelope("kilo", kiloEndpointEvents)
	outputJSON(emptyResponse)
}

// kiloEndpointEvents maps a Kilo Code plugin payload onto endpoint events. Kilo forked OpenCode's
// core, so its plugin sends the same payloads OpenCode's does; this is the parameterized OpenCode
// mapper with platform "kilo", which puts the raw payload under raw.kilo and writes
// harness.name=kilo_code.
func kiloEndpointEvents(input map[string]interface{}, sessionID string) []normalizedEvent {
	return opencodeEndpointEventsFor(input, sessionID, "kilo")
}
