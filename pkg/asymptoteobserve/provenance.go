package asymptoteobserve

import (
	"slices"
	"strings"
)

// Provenance: how Beacon came to know a thing, recorded alongside the thing itself.
//
// Beacon collects from runtimes over six different mechanisms whose fidelity differs by roughly
// an order of magnitude. A Claude Code `PermissionRequest` hook hands Beacon a typed payload that
// names the operation. A Codex OTLP log record hands it a body string that Beacon has to classify
// by substring match, with a catch-all that lands on `tool.invoked` when nothing matches. Both
// produced an `event.action` in the same field, and until these two markers existed nothing in the
// event distinguished them -- so every rule in rules/, every SIEM query, and every dashboard
// treated a reported fact and a keyword guess as the same claim.
//
// Two independent axes, hence two fields rather than one:
//
//   - harness.collection_method is about the pipe: which mechanism carried this event off the
//     runtime. Stable for the lifetime of an install, useful for "what is my coverage" questions.
//   - event.fidelity is about the specific claim: did the source name this action, or did Beacon
//     derive it. Varies event to event within one collection method, because an OTLP stream
//     carries both records that declare `event.name` and records that carry only prose.
//
// Neither field is required. An event Beacon emits about itself (a health heartbeat, a self-update
// result) has no collecting harness and no source action to be faithful to, and leaves both empty
// rather than asserting a method it did not use.
const (
	// CollectionMethodHook is a runtime-native hook: the runtime executes `beacon-hooks` and
	// hands it a structured payload for a named lifecycle event.
	CollectionMethodHook = "hook"
	// CollectionMethodOTLP is OpenTelemetry data the runtime exported to Beacon's local
	// collector, converted by the beaconjson exporter.
	CollectionMethodOTLP = "otlp"
	// CollectionMethodPlugin is a Beacon-managed plugin or extension file the runtime loads,
	// which calls `beacon-hooks` on the runtime's own event callbacks. Distinct from `hook`
	// because Beacon ships and versions the plugin source, so its coverage is Beacon's to fix
	// rather than the vendor's to expose.
	CollectionMethodPlugin = "plugin"
	// CollectionMethodPoll is a periodic pull from a source the runtime maintains -- its API, or
	// the session store it commits to disk -- where Beacon sees whatever that source holds after
	// the fact rather than observing the agent as it works. The Devin sessions API and fx's
	// ~/.fx/sessions log are both this: different transports, the same posture, and the same thing
	// a consumer needs to know, which is that nothing on this path could have been intercepted.
	CollectionMethodPoll = "poll"
	// CollectionMethodGateway is a service in the path of the runtime's model calls -- an LLM
	// gateway or proxy hook -- that sees each request and reply on the wire. It observes the
	// conversation as the model receives it, not the runtime's own lifecycle: tool calls are what
	// the model asked for and tool results what the client sent back, so actions it derives from
	// them are inferred, and the endpoint and user are the gateway's view of the caller.
	CollectionMethodGateway = "gateway"
	// CollectionMethodProxy is beacon-netd, a proxy on the endpoint that decrypts the connections
	// a desktop app or browser opens to a listed AI host and reads the conversation from the
	// app's own traffic. Like gateway it sees requests and replies rather than the app's
	// lifecycle, but it runs on the endpoint and names the account and program that opened each
	// connection, so its user is the person and not a service's caller.
	CollectionMethodProxy = "proxy"
)

const (
	// FidelityObserved means the source named this action. The value came from a hook event
	// name, a plugin event type, an explicit `event.action` attribute, or a structured
	// attribute whose value identifies the operation (`mcp.method.name`, a known
	// `claude_code.*`/Codex `event.name`, a tool-call id). A consumer can treat the action as
	// a report.
	FidelityObserved = "observed"
	// FidelityInferred means Beacon derived this action rather than being told it: a substring
	// match over free text, a catch-all default, or an action synthesized from an adjacent
	// observation. The action is Beacon's best reading and may be wrong. A consumer that needs
	// certainty -- counting approvals, alerting on a specific action -- should exclude these.
	FidelityInferred = "inferred"
)

// collectionMethods are the defined capture paths, in the order a merge prefers their reports and
// every list of paths is shown in (CanonicalMethods): the runtime's own hook, Beacon's plugin, the
// runtime's OTLP export, then the paths that see only the wire -- a gateway, beacon-netd's proxy --
// and last a poll of what the runtime stored after the fact. ValidCollectionMethod, the merge's
// ranking and Validate's message all read this one list.
var collectionMethods = []string{
	CollectionMethodHook,
	CollectionMethodPlugin,
	CollectionMethodOTLP,
	CollectionMethodGateway,
	CollectionMethodProxy,
	CollectionMethodPoll,
}

// ValidCollectionMethod reports whether value is one of the defined methods (collectionMethods).
// The empty string is not a method and is rejected here; callers that allow "unset" check for it
// first, which is what Validate does.
func ValidCollectionMethod(value string) bool {
	return slices.Contains(collectionMethods, value)
}

// collectionMethodsText lists the defined methods for a message: "hook, plugin, ..., or poll".
func collectionMethodsText() string {
	return strings.Join(collectionMethods[:len(collectionMethods)-1], ", ") + ", or " + collectionMethods[len(collectionMethods)-1]
}

// ValidFidelity reports whether value is one of the two defined fidelities, on the same terms as
// ValidCollectionMethod.
func ValidFidelity(value string) bool {
	switch value {
	case FidelityObserved, FidelityInferred:
		return true
	}
	return false
}

// CollectionMethodForPlatform maps a `beacon-hooks --platform` value onto the mechanism that
// platform actually uses: plugin for a runtime Beacon's own plugin or extension captures
// (Harness.Plugin), hook for every other.
//
// It lives here, beside NormalizeHarnessName, for the same reason that function does: the hook
// adapter writes this field from its `--platform` flag and no other code path can see that flag,
// so a mapping kept anywhere else would be a second definition waiting to disagree. It reads the
// flag through the registry, which names each `--platform` spelling's runtime: a runtime that one
// capture path reaches through a hook and another through OTLP (VS Code) is still hook here,
// because only its hook calls beacon-hooks.
//
// A plugin runtime is marked so on its registry record rather than defaulted, because the default
// has to be something and `hook` is the safer wrong answer: a plugin platform reported as `hook`
// overstates vendor support, while a hook platform reported as `plugin` would send someone to fix
// Beacon's source for a payload the vendor never sent.
func CollectionMethodForPlatform(platform string) string {
	name := NormalizeHarnessName(platform)
	if name == "" {
		return ""
	}
	if h := harnessesByName[name]; h != nil && h.Plugin {
		return CollectionMethodPlugin
	}
	return CollectionMethodHook
}
