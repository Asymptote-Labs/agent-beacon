package cmd

import (
	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// pi-event is the single entry point for every Pi lifecycle payload.
//
// Pi delivers its events to an in-process extension whose handlers all fire in the same process, so
// one command receiving a typed envelope fits better than the command-per-hook shape used for
// runtimes that exec a separate hook per event. This mirrors how opencode and Cline are integrated.
//
// The mapping itself lives in pi_family.go, shared with Oh My Pi, which kept Pi's extension event
// shapes when it forked. What is not shared is identity: the two runtimes are recorded under
// separate harness names and each event carries its own runtime's block in `raw`.
var piEventCmd = &cobra.Command{
	Use:   "pi-event",
	Short: "Record Pi hook telemetry",
	Long:  `pi-event receives raw Beacon Pi extension payloads and writes local endpoint telemetry.`,
	Run:   runPiEvent,
}

func init() {
	rootCmd.AddCommand(piEventCmd)
}

func runPiEvent(cmd *cobra.Command, args []string) {
	runPiFamilyEvent(piRuntime)
}

// runPiFamilyEvent reads one envelope from stdin and writes the events it justifies.
//
// Shared by pi-event and omp-event because the transport is identical -- the extension spawns the
// hook binary and writes one JSON object to its stdin -- and only the runtime it describes differs.
//
// The reply, {"recorded": n}, is how many events reached the log, a duplicate the log already holds
// included. It is the only way the extension can learn that: the exit status is 0 whether or not
// anything was written, because a hook that fails must not fail the run it observes, and an
// envelope that did not parse, a log that cannot be written, a log that is not configured and an
// event type this build does not map all end the same way.
func runPiFamilyEvent(runtime piFamily) {
	outputJSON(map[string]interface{}{"recorded": recordRuntimeEnvelope(runtime.platform, runtime.endpointEvents)})
}

// recordRuntimeEnvelope is the body of every command named for its runtime (pi-event, cline-event,
// opencode-event, ...): the runtime's extension or plugin spawns it and writes one JSON envelope to
// its stdin. It writes the events the envelope justifies under platform's name and returns how many
// reached the log, a duplicate the log already holds included; an envelope that did not parse
// writes none.
func recordRuntimeEnvelope(platform string, events func(input map[string]interface{}, sessionID string) []normalizedEvent) int {
	input, err := readStdinJSON()
	if err != nil {
		return 0
	}
	sessionID := resolveSessionID(input, platform)
	logger := newHookLogger(platform+"-event", platform, sessionID)
	recorded := 0
	for _, event := range envelopeEvents(platform, events, input, sessionID) {
		if logger.EndpointEvent(event.action, event.category, event.severity, event.message, event.event) == nil && logging.EndpointLogConfigured() {
			recorded++
		}
	}
	return recorded
}

// envelopeEvents is what one envelope of platform's writes: the events its mapper returns, each
// through the same enrichment step a command-per-hook event takes (enrichHookEvent), named for
// platform rather than for the --platform flag. A runtime's mapper reads what is particular to its
// payloads and nothing the step already reads for every runtime. An event with no action is
// dropped.
func envelopeEvents(platform string, events func(input map[string]interface{}, sessionID string) []normalizedEvent, input map[string]interface{}, sessionID string) []normalizedEvent {
	mapped := events(input, sessionID)
	out := mapped[:0]
	for _, event := range mapped {
		if event.action == "" {
			continue
		}
		if event.event == nil {
			event.event = &asymptoteobserve.Event{}
		}
		enrichHookEvent(event.event, input, platform, "")
		out = append(out, event)
	}
	return out
}
