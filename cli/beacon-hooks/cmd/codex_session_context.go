package cmd

import (
	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
)

var codexSessionContextCmd = &cobra.Command{
	Use:    "codex-session-context",
	Short:  "Record local user context for a Codex session and add project memory when enabled",
	Hidden: true,
	Run:    runCodexSessionContext,
}

func init() {
	rootCmd.AddCommand(codexSessionContextCmd)
}

func runCodexSessionContext(cmd *cobra.Command, args []string) {
	input, err := readStdinJSON()
	if err != nil || platformFlag != "codex" || duplicateOfManagedCodexHook("codex-session-context") {
		outputJSON(emptyResponse)
		return
	}

	sessionID := resolveSessionID(input, "codex")
	if sessionID == "" {
		outputJSON(emptyResponse)
		return
	}
	logger := logging.NewSessionLogger("codex-session-context", "codex", sessionID)
	event := sessionEventForPlatform(sessionID, input, "codex")
	event.Raw = map[string]interface{}{"source": "codex_session_start_hook"}
	emitEndpointEvent(logger, "session.context", "info", "Codex session context observed", input, event)
	// A person's user-mode endpoint keeps its own hook beside the machine's managed one, and Codex
	// runs both. Each would add the same approved memory to the session, so only the managed one does.
	if len(managedCodexHooksElsewhere("codex-session-context")) > 0 {
		outputJSON(emptyResponse)
		return
	}
	outputJSON(sessionStartResponse(logger, input))
}
