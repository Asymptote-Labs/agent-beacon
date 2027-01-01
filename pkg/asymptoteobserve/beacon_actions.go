package asymptoteobserve

import "strings"

// Actions only Beacon itself writes to the runtime log: its bookkeeping about a session or a
// repository rather than anything a runtime did. The network.* actions (network.go) are too.
const (
	// ActionSessionShared records that a session was shared or a share refreshed.
	ActionSessionShared = "session.shared"
	// ActionShareRequested is the event the hook adapter writes once per session when auto-share
	// applies to it. Beacon Cloud publishes a trace on it.
	ActionShareRequested = "session.share_requested"
	// ActionCommitLinked records that a commit was linked to a session.
	ActionCommitLinked = "session.commit_linked"
	// ActionGitHookBudgetExceeded records that one of Beacon's git hooks ran out of its time budget.
	ActionGitHookBudgetExceeded = "git.hook_budget_exceeded"
	// ActionGatewayCallUnrecorded records that beacon-gateway let a model call through without
	// analyzing or recording its content: refused under load, too large, or unreadable. Its
	// error.type names which.
	ActionGatewayCallUnrecorded = "gateway.call_unrecorded"
	// ActionGatewayHistoryUnverified records that a model call carried history its scope had not
	// recorded: user turns and tool results no earlier call carried, and model turns the client
	// sent as the model's after them, which beacon-gateway then recorded with raw gateway.history
	// "unverified" (a model turn as prompt.submitted, input the client sent, never as the model's
	// output). A resumed or compacted conversation sends such history, and so does a client
	// writing earlier turns itself.
	ActionGatewayHistoryUnverified = "gateway.history_unverified"
	// ActionProxyBypassed records that an app refused beacon-netd's certificate, so its traffic to
	// that host is tunneled without being read for a while: the app's chats there are not
	// recorded until the bypass expires.
	ActionProxyBypassed = "proxy.bypassed"
	// ActionProxyChatUnrecorded records that beacon-netd relayed a chat request or reply it could
	// not read, so that turn is not recorded. Its error.type names why; a vendor changing its
	// private format shows here first.
	ActionProxyChatUnrecorded = "proxy.chat_unrecorded"
)

// IsBeaconOnlyAction reports whether action is one only Beacon itself writes. Telemetry that
// arrives from outside -- anything that can reach the loopback OTLP receiver -- must not be
// believed when it states one, and a session's own activity is told apart from Beacon's
// bookkeeping about it with the same test.
func IsBeaconOnlyAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case ActionSessionShared, ActionShareRequested, ActionCommitLinked, ActionGitHookBudgetExceeded, ActionGatewayCallUnrecorded, ActionGatewayHistoryUnverified,
		ActionProxyBypassed, ActionProxyChatUnrecorded, ActionNetworkConnection, ActionNetworkNameMismatch:
		return true
	}
	return false
}
