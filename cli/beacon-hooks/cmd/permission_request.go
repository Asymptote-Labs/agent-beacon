package cmd

import (
	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var permissionRequestCmd = &cobra.Command{
	Use:   "permission-request",
	Short: "Observe permission requests for local endpoint telemetry",
	Long:  `PermissionRequest hook - triggered when an agent runtime needs a permission decision.`,
	Run:   runPermissionRequest,
}

func init() {
	rootCmd.AddCommand(permissionRequestCmd)
}

func runPermissionRequest(cmd *cobra.Command, args []string) {
	input, err := readStdinJSON()
	if err != nil {
		// No runtime gets an answer on a payload Beacon could not read, Devin CLI included. A hook
		// that cannot say what is being asked has no business answering it, and the empty object
		// leaves the runtime's own prompt in charge.
		outputJSON(emptyResponse)
		return
	}

	sessionID := resolveSessionID(input, platformFlag)
	logger := newHookLogger("permission-request", platformFlag, sessionID)

	// Devin CLI takes the default path at the bottom, for the Qwen reason in preToolResponse.
	// Devin reads `{"decision":"approve"}` from a PermissionRequest hook as the answer to the
	// question it was about to put to the operator, so a hook that printed it would not be
	// observing the request -- it would be granting it, for every tool call that needed a person's
	// yes, on a runtime where the hook was installed to watch. Devin's own documented example
	// prints a decision only for the calls it means to approve and exits with no output for the
	// rest, which is what the empty object says here: no opinion, ask the operator as usual. What
	// Beacon saw is a request, so that is what it records; Devin does not report the operator's
	// answer to a hook, and Beacon does not invent one. TestDevinPermissionRequestDoesNotApproveOnBehalfOfTheUser
	// holds this in place.
	if platformFlag == "hermes" {
		emitHermesApproval(logger, input, sessionID)
		outputJSON(emptyResponse)
		return
	}
	// Kimi Code sends two events through this one subcommand -- PermissionRequest before it blocks
	// on a person and PermissionResult once they have answered -- so unlike every runtime above it
	// records an outcome and not only a question. The same shape hermes uses just above, and for
	// the same reason: the pair is one conversation, and splitting it across two subcommands would
	// mean two readers that have to agree about what a decision is.
	if platformFlag == kimiPlatform {
		emitKimiApproval(logger, input, sessionID)
		outputJSON(emptyResponse)
		return
	}

	// Claude Code's and Qwen Code's auto mode refuses a call without asking anyone and says so in
	// PermissionDenied. It fires for no other denial: a person's refusal reaches the log through
	// Claude Code's OTLP tool_decision, and on Qwen Code no hook reports it. The empty object leaves the denial standing; only `retry` would let the model
	// try again.
	if (platformFlag == "claude" || platformFlag == "qwen") && getFirstStr(input, "hook_event_name") == "PermissionDenied" {
		emitAutoDenial(logger, input, sessionID)
		outputJSON(emptyResponse)
		return
	}

	emitPreToolDecision(logger, input, sessionID, asymptoteobserve.ApprovalDecisionRequested, "Permission request observed", asymptoteobserve.FidelityObserved)
	maybeUploadDevinCloudTelemetry(logger)
	outputJSON(emptyResponse)
}

// emitHermesApproval records Hermes' approval pair: the request it is about to put to the operator,
// and post_approval_response carrying their choice. The choice is recorded verbatim -- "once",
// "session" and "always" say how far an allow reaches -- and what it means is
// asymptoteobserve.ApprovalOutcome's to say. Hermes itself grants every choice that is not deny or
// timeout; a choice Beacon has never seen is a request until the shared table learns it, rather than
// a guess that a tool ran.
func emitHermesApproval(logger *logging.Logger, input map[string]interface{}, sessionID string) {
	command := hermesFirstString(input, "command")
	description := hermesFirstString(input, "description", "reason")
	choice := hermesFirstString(input, "choice", "decision")
	hookEvent := hermesFirstString(input, "hook_event_name", "hookEventName")
	decision := asymptoteobserve.ApprovalDecisionRequested
	message := "Permission request observed"
	if hookEvent == "post_approval_response" || choice != "" {
		decision = asymptoteobserve.FirstNonEmpty(choice, asymptoteobserve.ApprovalDecisionUnknown)
		message = "Permission response observed"
	}
	event := sessionEvent(sessionID, input)
	if command != "" {
		event.Command = &asymptoteobserve.CommandInfo{Command: command}
		event.Tool = &asymptoteobserve.ToolInfo{Name: "terminal", Command: command}
	}
	action := setEventApproval(event, decision, description)
	emitEndpointEvent(logger, action, "info", message, input, event)
}

// emitAutoDenial records the call a runtime's auto mode refused, with the reason it gave.
func emitAutoDenial(logger *logging.Logger, input map[string]interface{}, sessionID string) {
	event, _ := toolEventInSession(sessionID, input, getFirstStr(input, "tool_name"), resolveToolInput(input), nil)
	action := setEventApproval(event, asymptoteobserve.ApprovalDecisionDeny, getFirstStr(input, "reason"))
	emitEndpointEvent(logger, action, "info", "Permission denied by "+asymptoteobserve.HarnessDisplayName(asymptoteobserve.NormalizeHarnessName(platformFlag)), input, event)
}
