package cmd

// The event lists below are the mapper half of the contract with each managed extension or plugin:
// the names it subscribes to. A name that disagrees between the two sides produces no telemetry
// rather than an error, so the tests pin both sides against these lists and assert each entry still
// maps to an event. Production code never reads them -- each mapper dispatches on its own switch --
// so they live with the tests that hold that switch to them.

// supportedPiEventTypes lists every Pi event type this mapper handles.
//
// These strings are the contract between the managed extension's subscription list and the mapper.
// A typo on either side produces no telemetry rather than an error, so both sides pin the list and
// a test asserts each entry still maps to an event.
func supportedPiEventTypes() []string {
	return []string{
		"session_start",
		"session_shutdown",
		"input",
		"tool_call",
		"tool_result",
		"user_bash",
		"message_end",
	}
}

// supportedOmpEventTypes lists every Oh My Pi event type this mapper handles.
//
// Like supportedPiEventTypes, this is the contract between the managed extension's subscription
// list and the mapper: a typo on either side produces no telemetry rather than an error, so both
// sides pin the list and a test asserts each entry still maps to an event.
//
// Oh My Pi publishes considerably more than this -- provider request/response internals, streaming
// message updates, compaction and retry signals, TUI plumbing. Those describe how the runtime got
// its work done rather than what the agent did, and subscribing to them would fill the runtime log
// with rows no investigation asks for while putting Beacon in the path of every streaming token.
//
// The three entries Pi's list does not have are the ones Oh My Pi exposes and Pi does not:
// `tool_approval_requested`/`tool_approval_resolved` are real operator decisions, which is the
// signal Beacon has always refused to synthesize on runtimes that do not report it; `user_python`
// is the operator's own `$` code, which no tool event covers.
//
// `context` fires before every model call and carries the whole conversation, which is the kind of
// event this list otherwise refuses. It is here because its handler context is the only supported
// way to read the effective system prompt: the extension sends nothing for it but the `<skills>`
// index and the MCP tool routes the model was shown, each only when it changes.
//
// `mcp_notification` is deliberately absent. It fires for every JSON-RPC notification a connected
// server sends, most of them routine tools/resources list refreshes, and it describes MCP transport
// plumbing rather than an action the agent took. The MCP activity worth recording is the agent
// calling an MCP tool, which arrives as an ordinary tool_call/tool_result pair and is attributed to
// its server by asymptoteobserve.PiMCPServerTool.
func supportedOmpEventTypes() []string {
	return []string{
		"session_start",
		"session_shutdown",
		"input",
		"context",
		"tool_call",
		"tool_result",
		"user_bash",
		"user_python",
		"tool_approval_requested",
		"tool_approval_resolved",
		"message_end",
	}
}

// supportedPrimeEventTypes lists every Prime Agent event type this mapper handles.
//
// Like supportedPiEventTypes, this is the contract between the managed extension's subscription
// list and the mapper: a typo on either side produces no telemetry rather than an error, so both
// sides pin the list and a test asserts each entry still maps to an event.
//
// The list is Pi's exactly, and that is a finding rather than a copy. Prime Agent publishes more
// than forty event types -- provider request and response internals, streaming message updates,
// compaction, refinement and tree navigation signals, TUI plumbing -- and of the ones that describe
// an agent action rather than how the runtime got its work done, these seven are what it exposes.
//
// Two absences are Prime Agent's own rather than a choice made here. It has no `user_python`: its
// operator surface is `!` for bash, and Python is the agent's tool rather than a second operator
// prefix, so there is nothing to subscribe to. And it has no approval event at all -- its
// `tool_call` handler can block, but that is an extension deciding rather than an operator being
// asked -- so Beacon records tool activity and leaves approval telemetry empty, exactly as it does
// for Pi and Cline. Oh My Pi's three extra subscriptions are the ones Oh My Pi added; Prime Agent
// forked pi-mono separately and did not.
func supportedPrimeEventTypes() []string {
	return []string{
		"session_start",
		"session_shutdown",
		"input",
		"tool_call",
		"tool_result",
		"user_bash",
		"message_end",
	}
}

// supportedOmoEventTypes lists every Senpi event type this mapper handles.
//
// Like supportedPiEventTypes and supportedPrimeEventTypes, this is the contract between the
// managed extension's subscription list and the mapper: a typo on either side produces no
// telemetry rather than an error, so both sides pin the list and a test asserts each entry still
// maps to an event.
//
// The list is Pi's exactly, and that is a finding rather than a copy. Senpi's ExtensionEvent union
// has more than thirty members -- provider-request and response internals, streaming message and
// tool-execution updates, compaction, model-select, turn bookkeeping and TUI plumbing among them --
// and of the ones that describe an agent action rather than how the runtime got its work done,
// these seven are what Beacon's extension subscribes to.
//
// Two absences are Senpi's own rather than a choice made here. It has no `user_python`: that is Oh
// My Pi's own addition, a `$` operator prefix Senpi's fork never added. And it has no approval
// event at all -- its `tool_call` handler can block, but that is an extension deciding rather than
// an operator being asked, and its permission-system builtin owns the real approval prompt without
// publishing it as an extension event -- so Beacon records tool activity and leaves approval
// telemetry empty, exactly as it does for Pi and Prime Agent.
func supportedOmoEventTypes() []string {
	return []string{
		"session_start",
		"session_shutdown",
		"input",
		"tool_call",
		"tool_result",
		"user_bash",
		"message_end",
	}
}

// supportedClineEventTypes lists every spelling clineStage recognizes.
//
// Exists so a test can assert that each one still maps to an event: these strings are the contract
// between this mapper and the managed plugin, and a silent typo on either side produces no
// telemetry rather than an error.
func supportedClineEventTypes() []string {
	return []string{
		"PostToolUse",
		"PreToolUse",
		"TaskCancel",
		"TaskComplete",
		"TaskResume",
		"TaskStart",
		"UserPromptSubmit",
		"afterRun",
		"afterTool",
		"beforeRun",
		"beforeTool",
		"error",
		"input",
		"run_end",
		"run_start",
		"session_shutdown",
		"session_start",
		"stop_error",
		"tool_call_after",
		"tool_call_before",
	}
}

func supportedOpenCodeEventTypes() []string {
	return []string{
		"chat.message",
		"command.execute.before",
		"command.executed",
		"message.part.delta",
		"message.part.updated",
		"message.updated",
		"permission.asked",
		"permission.replied",
		"permission.updated",
		"permission.v2.asked",
		"permission.v2.replied",
		"session.created",
		"session.deleted",
		"session.diff",
		"session.error",
		"session.idle",
		"session.status",
		"tool.execute.after",
		"tool.execute.before",
	}
}

// supportedOpenClawHooks lists every OpenClaw plugin hook this mapper handles.
//
// These strings are the contract between the managed plugin's registration list and the mapper: a
// typo on either side produces no telemetry rather than an error, so both sides pin the list and a
// test asserts each entry still maps to an event.
//
// OpenClaw publishes forty-one typed hooks. The ten below are the ones that describe what the
// agent did; the rest describe how the gateway got its work done, and the notable exclusions are
// worth stating because each looks collectible until you read its payload:
//
//   - `llm_input` carries the full system prompt, the assembled prompt and the entire history
//     array on every model call. `message_received` already carries the operator's actual message,
//     which is the prompt an investigation asks about, at a fraction of the volume.
//   - `agent_end` carries the whole `messages` array for the turn. Its unique fields are a success
//     flag and a duration, which do not justify writing the conversation to the log a second time.
//   - `model_call_started` / `model_call_ended` fire once per provider call, so a single turn with
//     a tool loop produces a handful of pairs, and neither carries usage. `llm_output` reports the
//     turn's usage once.
//   - `tool_result_persist` and `before_message_write` are OpenClaw's two *synchronous* hooks:
//     promises are ignored with a warning, so a handler that spawns this binary could not wait for
//     it. Both also duplicate tool and message content already collected here.
//   - `before_prompt_build`, `agent_turn_prepare` and `heartbeat_prompt_contribution` are prompt
//     *injection* hooks. Beacon observes; registering them would ask OpenClaw for permission to
//     rewrite a prompt, which Beacon must never hold.
//   - The channel-delivery hooks (`message_sending`, `message_sent`, `reply_payload_sending`,
//     `reply_dispatch`, `before_dispatch`, `inbound_claim`) describe chat plumbing rather than
//     agent action, and the claim-kind ones can swallow a message outright.
//   - `skill_proposal_evaluate` is an Evaluate hook: registering it makes the plugin a voting
//     evaluator on whether a skill may be installed. That is enforcement, not observation.
func supportedOpenClawHooks() []string {
	return []string{
		"session_start",
		"session_end",
		"message_received",
		"before_tool_call",
		"after_tool_call",
		"llm_output",
		"before_compaction",
		"after_compaction",
		"subagent_spawned",
		"subagent_ended",
	}
}
