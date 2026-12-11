package asymptoteobserve

// How much of each string an event keeps is decided here, once, by what the string holds. Every
// writer sanitizes an event through SanitizeEventWith, or the typed sanitizers it is made of, and
// those read their limits from fieldLimits alone, so the collectors, the OTLP exporter, the gateway
// and the hooks keep the same bytes of the same field.
//
// There are two classes:
//
//   - Content is what the user, the agent and the model said and did, and the payloads it came in:
//     prompt.text, message, command.command and command.output, tool.command and tool.argument,
//     file.diff, approval.reason and policy.reason, gen_ai.input.messages and
//     gen_ai.output.messages, gen_ai.system_instructions, gen_ai.retrieval.documents and its query,
//     gen_ai.tool.definitions and description, gen_ai.tool.call.arguments and result, and every
//     string inside raw. Rules read this text, and an instruction padded past a shorter cut would
//     reach no rule, so it keeps DefaultStringLimit.
//   - Identifiers and metadata name things: model, repository, branch, the run, vcs, mcp and
//     system_context blocks, gen_ai's names, ids, models, operation, provider, agent and the like,
//     tool.path (a URL still redacted), and the identifiers boundIdentifiers cuts without redacting.
//     They come from a client, a runtime or the environment and can be any length, but nothing
//     longer than DefaultRawStringLimit is a name anyone reads.
//
// EventSanitizeOptions.GenAIOutputLimit is the one override: the writers of a chat app's answer (the
// exporter for a browser chat, beacon-netd for a desktop one) keep ChatAnswerStringLimit of it,
// which is what that event is about.
const (
	// ChatAnswerStringLimit is how much of a chat app's answer its event keeps (GenAIOutputLimit).
	ChatAnswerStringLimit = 16 * 1024
	// DefaultStringLimit is the content class's limit, and what a generic map (SanitizeMap,
	// SanitizeSlice, CleanValue) is cut to when its caller sets none.
	DefaultStringLimit = 4096
	// DefaultRawStringLimit is the identifier and metadata class's limit.
	DefaultRawStringLimit = 2048
)

// DefaultMaxEventBytes is how long one runtime-log line may be: every writer fits an event to it
// (FitEventLine), and every reader of the log -- the local socket among them (localingest) -- takes
// a line up to it, so a line one writes is a line all of them read.
const DefaultMaxEventBytes = 64 * 1024

// fieldClass is the kind of string a sanitized field holds, which decides how much of it is kept.
type fieldClass uint8

const (
	contentField fieldClass = iota
	identifierField
)

// fieldLimits is each class's limit, the table every sanitizer of an event's fields reads.
var fieldLimits = [...]int{
	contentField:    DefaultStringLimit,
	identifierField: DefaultRawStringLimit,
}

func (c fieldClass) limit() int { return fieldLimits[c] }
