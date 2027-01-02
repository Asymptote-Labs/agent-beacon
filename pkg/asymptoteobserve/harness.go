package asymptoteobserve

import (
	"slices"
	"strings"
	"time"
)

// Canonical harness names: the form NormalizeHarnessName returns and every writer stamps in
// harness.name. Each is the Name of one record in harnessRegistry.
const (
	HarnessClaudeCowork    = "claude_cowork"
	HarnessClaudeAgentSDK  = "claude_agent_sdk"
	HarnessClaudeDesktop   = "claude_desktop"
	HarnessChatGPTDesktop  = "chatgpt_desktop"
	HarnessClaudeWeb       = "claude_web"
	HarnessChatGPTWeb      = "chatgpt_web"
	HarnessClaudeCode      = "claude_code"
	HarnessOpenClawGateway = "openclaw_gateway"
	HarnessAntigravityCLI  = "antigravity_cli"
	HarnessCodexDesktop    = "codex_desktop"
	HarnessCodexCLI        = "codex_cli"
	HarnessGeminiCLI       = "gemini_cli"
	HarnessVSCodeCopilot   = "vscode_copilot"
	HarnessCopilotCLI      = "copilot_cli"
	HarnessOMP             = "omp"
	HarnessPiCLI           = "pi_cli"
	HarnessCline           = "cline"
	HarnessQwenCode        = "qwen_code"
	HarnessMuseCode        = "muse_code"
	HarnessPrimeAgent      = "prime_agent"
	HarnessOMOSenpi        = "omo_senpi"
	HarnessVercelFx        = "vercel_fx"
	HarnessOpenHands       = "openhands"
	HarnessGrokBot         = "grok_bot"
	HarnessKiro            = "kiro"
	HarnessGoose           = "goose"
	HarnessDeepSeek        = "deepseek_harness"
	HarnessKimiCode        = "kimi_code"
	HarnessHarness2        = "harness2"
	HarnessCortexCode      = "cortex_code"
	HarnessAuggie          = "auggie"
	HarnessJunieCLI        = "junie_cli"
	HarnessAmp             = "amp"
	HarnessDevinCLI        = "devin-cli"
	HarnessFactory         = "factory"
	HarnessHermes          = "hermes"
	HarnessGrok            = "grok"
	HarnessCursor          = "cursor"
	HarnessOpenCode        = "opencode"
	HarnessPerplexityWeb   = "perplexity_web"
	HarnessGeminiWeb       = "gemini_web"
	HarnessMistralWeb      = "mistral_web"
	HarnessGrokWeb         = "grok_web"
	HarnessGrokDesktop     = "grok_desktop"
	HarnessWarp            = "warp"
	HarnessCrush           = "crush"
	HarnessZedAgent        = "zed_agent"
	HarnessKiloCode        = "kilo_code"
	HarnessMistralVibe     = "mistral_vibe"
	HarnessGranola         = "granola"
	// HarnessDevinCloud is Devin Cloud, which is also its run provider.
	HarnessDevinCloud   = "devin_cloud"
	HarnessDevinDesktop = "devin-desktop"
	// HarnessAsymptoteObserve is an application instrumented with Beacon's own SDK
	// (packages/asymptote-sdk-js), which stamps this name on its spans.
	HarnessAsymptoteObserve = "asymptote_observe"
	// HarnessOTel is what the collector's exporter names an OTLP sender nothing in its telemetry
	// names: a runtime Beacon cannot tell, which still reached it over OpenTelemetry.
	HarnessOTel = "otel"
	// HarnessUnknown is what a writer names a sender that gave no name at all: a gateway call with
	// no user agent, an exporter event built without one, a share id with no usable runtime.
	HarnessUnknown = "unknown"
)

// Harness is one runtime Beacon knows by name: the one record that says what it is called
// (Name, DisplayName), which spellings of it NormalizeHarnessName folds into Name, and which of its
// identifiers name an action. Everything that lists runtimes -- normalization, the action key
// contracts, the names telemetry may report, the endpoint's detect and install rows -- reads this
// record, so adding a runtime is adding one record rather than editing each of those lists and
// hoping they agree.
type Harness struct {
	// Name is the canonical harness name.
	Name string
	// DisplayName is what a person is shown for the runtime.
	DisplayName string
	// Family is the canonical name of the runtime this one is a surface of, "" for a runtime that
	// is its own. A family is surfaces of one runtime that share its session store and are one
	// runtime to every reader: Codex Desktop is Codex CLI's agent behind another client, reading
	// and writing the same rollouts, so its usage, its telemetry checks, its handoff store and its
	// OTLP forward are Codex CLI's (HarnessFamily). Sharing a key contract is not enough: Claude
	// Cowork runs Claude Code's agent and exports its ids, but it is configured, observed and
	// forwarded on its own, so it is not in Claude Code's family.
	Family string
	// Plugin says Beacon's own plugin or extension file captures the runtime live, loaded by the
	// runtime and calling beacon-hooks on its event callbacks (CollectionMethodPlugin), rather than
	// a hook the runtime itself defines.
	Plugin bool
	// ChatApp says the runtime is a chat app -- a browser chat (claude.ai, chatgpt.com) or a
	// desktop chat app -- whose answer is what its event is about, so a writer keeps
	// ChatAnswerStringLimit of it (EventSanitizeOptions.GenAIOutputLimit).
	ChatApp bool
	// exact are the spellings, besides Name, that name this runtime when equal to the trimmed,
	// lower-cased input.
	exact []string
	// contains are the substrings that name this runtime wherever they appear in the trimmed,
	// lower-cased input. Only a runtime whose name cannot sit inside another's gets one; see the
	// record comments.
	contains []string
	// contract is the runtime's key contract, nil when Beacon trusts none of its identifiers.
	//
	// Each contract records what the runtime's own source, binary or docs say about its
	// identifiers; the comment on a record gives that evidence where the contract is not the
	// default reading (call ids unique per session, nothing else trusted).
	//
	// A runtime with no contract names no action: every report of it is an action of its own. Each
	// has a reason. Kiro's hooks carry a session id and nothing else, so even a call's two halves
	// cannot be paired. Windsurf Cascade's (devin-desktop) share only an execution id and the
	// content. Devin Cloud is read from Devin's API alone and the Claude Agent SDK, OpenHands,
	// claude.ai and ChatGPT reach Beacon on one path each, whose identifiers no research has yet
	// shown to name one action.
	contract *actionContract
}

// harnessRegistry is every runtime Beacon knows, in the order NormalizeHarnessName tries them.
//
// Ordering matters. A record matches when the input equals its Name or one of its exact
// spellings, or contains one of its substrings, and the first match wins. The browser-chat and
// desktop-chat records must precede the generic "claude" rule, which would otherwise coerce
// claude_web and claude_desktop into claude_code, and the ChatGPT desktop record must precede the
// generic "chatgpt" rule; the other ordering constraints are on the records they bind.
//
// Beacon Cloud groups forwarded sessions by these canonical names, so a new harness or spelling
// here needs a matching Beacon Cloud change in the same release; see "Downstream consumers" in
// docs/telemetry-schema/normalization.mdx.
var harnessRegistry = []Harness{
	{
		Name: HarnessClaudeCowork, DisplayName: "Claude Cowork",
		contains: []string{"cowork", "co-work"},
		// Claude Desktop's Cowork exports the claude_code.* events of the Claude Code it runs, ids
		// and all.
		contract: &claudeCodeContract,
	},
	{
		Name: HarnessClaudeAgentSDK, DisplayName: "Claude Agent SDK",
		contains: []string{"claude_agent_sdk", "claude-agent-sdk", "claude agent sdk"},
	},
	{
		// The Claude and ChatGPT desktop apps, whose chats beacon-netd reads off their own
		// connections (collection_method proxy). That is their one capture path, so no identifier
		// of theirs has another report to name an action with.
		Name: HarnessClaudeDesktop, DisplayName: "Claude Desktop", ChatApp: true,
		contains: []string{"claude_desktop", "claude-desktop", "claude desktop"},
	},
	{
		Name: HarnessChatGPTDesktop, DisplayName: "ChatGPT Desktop", ChatApp: true,
		contains: []string{"chatgpt_desktop", "chatgpt-desktop", "chatgpt desktop"},
	},
	{
		Name: HarnessClaudeWeb, DisplayName: "Claude.ai", ChatApp: true,
		exact:    []string{"claude.ai"},
		contains: []string{"claude_web", "claude-web"},
	},
	{
		Name: HarnessChatGPTWeb, DisplayName: "ChatGPT", ChatApp: true,
		contains: []string{"chatgpt", "openai_web"},
	},
	{
		// Perplexity's chat surface, read by the browser extension. Bare "perplexity" and "comet"
		// name a company and a browser, not this surface, and stay as they are.
		Name: HarnessPerplexityWeb, DisplayName: "Perplexity", ChatApp: true,
		exact: []string{"perplexity-web", "perplexity.ai", "www.perplexity.ai"},
	},
	{
		// The Gemini web chat surface. It must precede the Gemini CLI record, whose "gemini"
		// substring would otherwise record it as the CLI.
		Name: HarnessGeminiWeb, DisplayName: "Gemini", ChatApp: true,
		exact: []string{"gemini-web", "gemini.google.com"},
	},
	{
		// Mistral's Le Chat web surface (chat.mistral.ai), read by the browser extension. Kept
		// distinct from Mistral Vibe (mistral_vibe). Bare "mistral" is the vendor/model family
		// and is not folded here.
		Name: HarnessMistralWeb, DisplayName: "Mistral Le Chat", ChatApp: true,
		exact: []string{"mistral-web", "le_chat_web", "le-chat-web", "chat.mistral.ai"},
	},
	{
		// grok.com chat via beacon-netd (and the browser extension when it lands). Must precede
		// Grok Build (`grok`) and must not share spellings with Grok Bot (`grok_bot`).
		Name: HarnessGrokWeb, DisplayName: "Grok", ChatApp: true,
		exact: []string{"grok-web", "grok.com", "www.grok.com"},
	},
	{
		Name: HarnessGrokDesktop, DisplayName: "Grok Desktop", ChatApp: true,
		exact: []string{"grok-desktop", "grok desktop"},
	},
	{
		// Every remaining spelling that mentions Claude is Claude Code: claude_code, claude-code,
		// "Claude Code", claude_code.* event names and plain "claude", the name the hook path once
		// wrote. That is why this record must follow every other Claude product's.
		Name: HarnessClaudeCode, DisplayName: "Claude Code",
		contains: []string{"claude"},
		contract: &claudeCodeContract,
	},
	{
		Name: HarnessOpenClawGateway, DisplayName: "OpenClaw Gateway", Plugin: true,
		contains: []string{"openclaw", "open-claw"},
		contract: &actionContract{calls: callIDsUnique},
	},
	{
		// "agy" is the command a person types for Antigravity (`beacon handoff --harness agy`),
		// matched by equality.
		Name: HarnessAntigravityCLI, DisplayName: "Antigravity CLI",
		exact:    []string{"agy"},
		contains: []string{"antigravity", "anti-gravity"},
		// Antigravity's PreToolUse and PostToolUse carry toolCall.id, "the same id as in PreToolUse
		// for this call".
		contract: &actionContract{calls: callIDsUnique, envelopeCallIDs: [][]string{{"toolCall", "id"}}},
	},
	{
		// codex-app-server is not a Desktop name. The desktop app and, since about CLI 0.158, the
		// terminal CLI both run Codex's app-server and export OTLP under that one service name, so it
		// falls through to codex_cli below. What tells them apart is the `originator` Codex reports
		// for each conversation; CodexSurface maps it.
		Name: HarnessCodexDesktop, DisplayName: "Codex Desktop", Family: HarnessCodexCLI,
		exact:    []string{"codex-desktop", "codex desktop"},
		contract: &codexContract,
	},
	{
		Name: HarnessCodexCLI, DisplayName: "Codex CLI",
		contains: []string{"codex"},
		contract: &codexContract,
	},
	{
		Name: HarnessGeminiCLI, DisplayName: "Gemini CLI",
		contains: []string{"gemini"},
		// Gemini CLI's prompt_id restarts its counter on resume.
		contract: &actionContract{calls: callIDsUnique},
	},
	{
		// Every VS Code spelling resolves before the generic copilot rule below, which contains
		// "copilot" and would otherwise swallow them. Two consequences of getting this wrong, both
		// real: the hook path installs with --platform vscode while the OTLP path reports
		// vscode_copilot, so one session was recorded under two names; and vscode_copilot itself
		// normalized to copilot_cli, which is a different product -- meaning the canonical name was
		// not stable under re-normalization and VS Code activity was attributed to the Copilot CLI.
		// githubcopilotchat is the product token Copilot Chat sends in its User-Agent, which the
		// gateway reads.
		Name: HarnessVSCodeCopilot, DisplayName: "VS Code Copilot",
		contains: []string{"copilot-chat", "githubcopilotchat", "vscode_copilot", "vscode-copilot", "vscode", "vs code"},
		// VS Code Copilot Chat's hooks name a call <model id>__vscode-<n>, the model's id and a
		// per-process counter, on its pre and post hooks alike. Its OTLP spans carry the model's id
		// alone, which a model reuses ("Sometimes 4o reuses tool call IDs"), so only the hooks' ids
		// name one call. Its Agent Host runs chats on the Copilot runtime, whose hooks and session
		// store name a call alike. No hook of either names a prompt; the store times each.
		contract: &actionContract{promptMatch: promptMatch{enabled: true}, calls: callIDsUnique, excludeCall: vscodeRawCallID},
	},
	{
		Name: HarnessCopilotCLI, DisplayName: "GitHub Copilot CLI",
		contains: []string{"github-copilot", "copilot_cli", "copilot"},
		// Copilot names a user message and the model calls and tool runs it led to by its CAPI
		// interactionId, which its chat span exports as github.copilot.interaction_id: one per user
		// message, the prompt's id on both paths. Its provider response id is the chat span's
		// gen_ai.response.id and the store's apiCallId, but no two reports of a request carry it
		// with usage: the store's per-request usage is never written (assistant.usage is
		// ephemeral), and a user-initiated chat span is reported as the prompt it answers. Its
		// prompt hook carries no interactionId.
		contract: &actionContract{promptIDs: true, promptMatch: promptMatch{enabled: true}, calls: callIDsUnique},
	},
	{
		// Oh My Pi (omp) is a separate product from Pi, not another Pi host, so it gets its own
		// canonical name rather than folding into pi_cli. It is a fork of pi-mono with its own binary
		// (`omp`), its own config root (`~/.omp`), its own npm package, and an event API Pi does not
		// have -- approval decisions among them. Recording both under one name would merge two
		// separately installed runtimes' activity in every query that groups by harness.name, which
		// is the one thing a security log must not do to two different products on the same machine.
		//
		// The canonical spelling is `omp` because that is what the user sees: the binary they run
		// and the directory Beacon installs into. `oh-my-pi` is the repository name, not the command.
		//
		// Equality against a closed set, like Pi below and for a sharper version of the same reason:
		// "omp" is three characters and sits inside ordinary words this field carries in practice --
		// "prompt" contains it, and so does any harness name containing "comp". A Contains rule would
		// report those as Oh My Pi sessions.
		//
		// Placed above the Pi record deliberately. Equality makes the order irrelevant today, but
		// every Oh My Pi spelling here ends in "pi", so if the Pi record were ever loosened to a
		// substring match, resolving Oh My Pi first is what keeps "oh-my-pi" from being recorded as
		// Pi.
		Name: HarnessOMP, DisplayName: "Oh My Pi", Plugin: true,
		exact: []string{"omp_cli", "omp-cli", "omp cli", "oh-my-pi", "oh_my_pi", "ohmypi", "oh my pi", "omp.sh"},
		// Oh My Pi's approval events carry approvalId; Beacon's extension mints beaconCallUid when a
		// call starts and sends it with the call's result. Both reach the log through the extension
		// alone. Its call ids repeat across concurrent loops.
		contract: &actionContract{calls: callIDsReused, callUIDs: true, envelopeCallUIDs: [][]string{{"beaconCallUid"}}, envelopeApprovalUIDs: [][]string{{"approvalId"}}},
	},
	{
		// Pi is matched by equality against a fixed set of spellings, not by substring, because "pi"
		// is two characters and appears inside names that belong to other runtimes: "copilot"
		// contains it, so a Contains rule here would report every GitHub Copilot and VS Code Copilot
		// session as Pi. The set is closed for the same reason -- a prefix rule would claim any
		// future runtime whose name happens to start with those two letters.
		//
		// Its position after the Copilot records is also deliberate. Equality makes this record
		// order-independent today, but if it is ever loosened to a substring match, sitting below
		// the broader rules means Copilot still resolves correctly and only genuine Pi names reach
		// here. The reverse ordering would turn that same edit into silent misattribution.
		Name: HarnessPiCLI, DisplayName: "Pi", Plugin: true,
		exact: []string{"pi", "pi.dev", "pi-cli", "pi_agent", "pi-agent", "pi agent"},
		// Pi keeps the provider's response id in the assistant message, which the extension's
		// message_end and the session file carry alike; a provider that exposes none leaves the
		// request unnamed.
		contract: &actionContract{calls: callIDsUnique, requestIDs: true},
	},
	{
		// Cline reaches Beacon from more than one host -- a VS Code extension, a JetBrains plugin and
		// a CLI, all over the same agent core -- so the spelling that arrives depends on which host
		// reported it. Pinning the canonical name here is what keeps one Cline session from being
		// recorded under two names when the hook path (`--platform cline`) and an OTLP resource
		// attribute disagree about capitalization or suffix.
		//
		// Equality against a closed set, like Pi above and unlike the Contains rules further up.
		// "cline" is a substring of Cline's own configuration names -- `.clinerules` is a directory
		// every Cline user has -- so a Contains rule here would claim any harness whose name merely
		// mentioned one of those paths. The set is closed rather than a prefix rule for the same
		// reason.
		Name: HarnessCline, DisplayName: "Cline", Plugin: true,
		exact: []string{"cline_cli", "cline-cli", "cline cli", "cline.bot"},
		// Cline's hook input names the call as toolCall.toolCallId.
		contract: &actionContract{
			calls:           callIDsUnique,
			envelopeCallIDs: [][]string{{"toolCall", "toolCallId"}, {"tool_call", "toolCallId"}},
		},
	},
	{
		// Qwen Code is matched by equality against a closed set, not by a substring rule, and the
		// reason is specific to this runtime rather than general caution: every Qwen model id begins
		// with the same four letters the harness does -- qwen3-coder-plus, qwen-max, qwen-turbo. A
		// Contains rule would therefore report any event whose harness attribute happened to carry a
		// model string as a Qwen Code session, which is how a model name ends up masquerading as a
		// runtime in a dashboard grouped by harness.name.
		//
		// The canonical spelling is qwen_code rather than qwen_cli because Qwen Code is the
		// product's name; it follows claude_code, not codex_cli. Both spellings arrive in practice --
		// the hook path installs with --platform qwen, while an OTLP resource attribute carries
		// whatever the runtime calls itself -- and pinning them here is what keeps one session from
		// being recorded under two names.
		Name: HarnessQwenCode, DisplayName: "Qwen Code",
		exact: []string{"qwen", "qwen-code", "qwen code", "qwencode", "qwen_cli", "qwen-cli", "qwen cli",
			"qwen_coder", "qwen-coder", "qwen coder"},
		// Qwen Code seeds its hook prompt_id counter from history, so it names one prompt of the
		// session. Its hook tool_use_id is made up by the hook layer but unique per call and shared
		// by the call's pre and post hooks, so it names the call among hook reports; it never equals
		// the provider's call_id, so a report carrying that stays apart. No adapter writes Qwen's
		// response_id, so its model requests are counted per report.
		contract: &actionContract{promptIDs: true, calls: callIDsUnique},
	},
	{
		// Muse Code is Meta's terminal coding agent; Muse Spark is the model it runs. Beacon hooks
		// the agent, so the harness is muse_code -- the canonical spelling follows claude_code and
		// qwen_code, because Muse Code is the product's name rather than a CLI suffix.
		//
		// Muse Spark spellings are deliberately absent from this set, and that is the whole reason
		// the record matches by equality against a closed set rather than Contains(lower, "muse").
		// Every Muse Spark model id begins with the same four letters the harness does --
		// muse-spark-1.2, muse-spark-1.3, muse-spark-1.2-contributor -- so a substring rule would
		// report any event whose harness attribute happened to carry a model string as a Muse Code
		// session. That is the Qwen failure exactly (see TestQwenModelNamesAreNotTreatedAsTheHarness),
		// and here it would be worse: the model and the agent ship under one brand, so a reader
		// seeing "muse_spark" in harness.name has no way to tell a misattributed model id from a
		// real runtime. Leaving those spellings unmapped means they fall to the passthrough and show
		// up as themselves, which is visible as an anomaly rather than silently filed under the
		// agent.
		//
		// "muse" alone is also an ordinary English word, so the closed set is what keeps a harness
		// attribute that merely contains it from being claimed. There is no prefix rule for the same
		// reason: a future runtime named "musey" is not this one.
		Name: HarnessMuseCode, DisplayName: "Muse Code",
		exact: []string{"muse", "muse-code", "muse code", "musecode", "muse_cli", "muse-cli", "muse cli"},
		// Muse Code's hooks write turn_id, which lands in prompt.id but is not trusted as a key.
		contract: &actionContract{calls: callIDsUnique},
	},
	{
		// Prime Agent (Prime Intellect) ships the same extension API as Pi, which is why Beacon
		// observes it the same way -- but it is a separate product, and recording its sessions as
		// pi_cli would merge two runtimes' activity under one name in every query that groups by
		// harness.name. The canonical spelling is prime_agent because that is the product's name and
		// the command it installs; it follows claude_code and qwen_code, not codex_cli.
		//
		// Equality against a closed set, like Pi, Cline and Qwen Code above rather than the Contains
		// rules further up. "prime" is an ordinary English word that appears in model ids, file
		// paths and vendor names, so a substring rule would report any event whose harness attribute
		// merely contained it as a Prime Agent session. The set is closed rather than a prefix rule
		// for the same reason.
		//
		// Both the hook spelling and the runtime's own are pinned here: the hook path installs with
		// --platform prime, while the runtime calls itself prime-agent, and without this one session
		// would be recorded under two names.
		Name: HarnessPrimeAgent, DisplayName: "Prime Agent", Plugin: true,
		exact: []string{"prime", "prime-agent", "prime agent", "primeagent", "prime_cli", "prime-cli",
			"prime cli", "prime_intellect", "prime-intellect", "prime intellect"},
		// Prime Agent keeps the provider's response id in the assistant message, as Pi does.
		contract: &actionContract{calls: callIDsUnique, requestIDs: true},
	},
	{
		// Senpi is the standalone edition of oh-my-openagent (OMO): an in-flight fork of pi-mono that
		// OMO brands and bundles its own extension into, distributed as the `omo` command. It is a
		// separate product from Pi, Oh My Pi and Prime Agent, so it gets its own canonical name
		// rather than folding into pi_cli -- recording its sessions as pi_cli would merge two
		// runtimes' activity under one name in every query that groups by harness.name.
		//
		// The canonical spelling is omo_senpi rather than bare omo because oh-my-openagent ships two
		// other editions today (a plugin riding OpenCode, and one riding Codex CLI); "omo" alone
		// would not say which one produced a row if Beacon ever observes those too, so it is
		// normalized to this edition's full name rather than left standing for the whole project.
		//
		// Deliberately narrow, and that is the whole reason for the set rather than a wider one.
		// "senpi" and "oh-my-openagent" both name things bigger than this one edition -- upstream
		// Senpi is a real, separately installable engine a user can run without OMO at all, and
		// "oh-my-openagent"/"oh-my-opencode" (the pre-rename package name) name the project as a
		// whole, under which the OpenCode and Codex CLI editions also ship. Accepting either here
		// would claim a spelling that a future integration for one of those needs for itself. Only
		// spellings that say "omo" specifically -- the branded binary and config directory this
		// edition actually uses -- are accepted, and equality against that closed set rather than
		// Contains for the same reason Pi, Cline, Qwen Code and Prime Agent above use equality: "omo"
		// is an ordinary three-letter string that could appear inside an unrelated harness
		// attribute.
		Name: HarnessOMOSenpi, DisplayName: "Senpi", Plugin: true,
		exact: []string{"omo", "omo-senpi", "omo senpi"},
		// oh-my-opencode Senpi reports no approvals; Beacon's extension mints beaconCallUid as Oh My
		// Pi's does.
		contract: &actionContract{calls: callIDsReused, callUIDs: true, envelopeCallUIDs: [][]string{{"beaconCallUid"}}},
	},
	{
		// fx (vercel-labs/fx) is matched by equality against a closed set for the same reason Pi is,
		// only more so: "fx" is two characters and appears inside ordinary words a harness attribute
		// can plausibly carry -- "sfx", "fx-runner", "effects" does not contain it but "fxagent" does
		// -- so a Contains rule would claim sessions that are not fx's. There is no prefix rule here
		// either: a future runtime named "fxr" is not this one.
		//
		// The canonical name is vercel_fx rather than fx because harness.name is what a SIEM query
		// groups by, and a two-letter value there says nothing about which product produced the row.
		// The vendor prefix follows what the product is called in practice ("Vercel fx") and keeps
		// the name self-describing for a reader who has never seen it before.
		Name: HarnessVercelFx, DisplayName: "fx (Vercel Labs)",
		exact: []string{"fx", "fx_cli", "fx-cli", "fx cli", "fx.sh", "vercel-fx", "vercel fx",
			"vercel fx cli", "fx_agent", "fx-agent"},
		// fx is read from its session log alone, and the session sync names each call by the log
		// record and the step and index it holds. Its call ids repeat after completion.
		contract: &actionContract{calls: callIDsReused, callUIDs: true},
	},
	{
		// Warp (warp.dev) is matched by equality: "warp" is an ordinary English word, and a Contains
		// rule would claim any harness attribute that happens to carry it (a "timewarp" tool, a
		// "warp-drive" plugin). Warp calls its own agent "Oz", which is left out for the same reason
		// fx is short: two letters say nothing. The canonical name is plain "warp" because one agent
		// runs in the Warp app and in its agent CLI and Beacon reads both from the same store; a
		// surface suffix would name only one of them (raw.warp.surface says which). Session sync is
		// its one capture path.
		Name: HarnessWarp, DisplayName: "Warp",
		exact: []string{"warp_terminal", "warp-terminal", "warp terminal", "warp_agent", "warp-agent",
			"warp agent", "warp_cli", "warp-cli", "warp cli", "warp.dev", "warpdotdev"},
	},
	{
		// OpenHands (formerly All Hands AI) is matched by equality against a closed set for the same
		// reason Qwen Code and Muse Code are, and it is the Muse case exactly: the same organization
		// ships the agent and a model family under one name, so every OpenHands LM model id begins
		// with the letters the harness does -- openhands-lm-32b-v0.1, openhands-lm-7b-v0.1. A
		// Contains(lower, "openhands") rule would report any event whose harness attribute happened
		// to carry one of those model strings as an OpenHands session, and a reader could not tell
		// the misattribution from the real thing because both start with the same word.
		//
		// Model spellings are therefore deliberately left out of the set: they fall to the
		// passthrough and show up as themselves, which is visible as an anomaly rather than silently
		// filed under the agent.
		//
		// The canonical spelling is plain `openhands` rather than `openhands_cli`, because OpenHands
		// is one product that runs the same agent in Cloud, the CLI and the local GUI -- Beacon hooks
		// all three through the same `.openhands/hooks.json`, so a CLI suffix would name only one of
		// the places the events come from. It follows `cline` and `omp`, not `codex_cli`.
		Name: HarnessOpenHands, DisplayName: "OpenHands",
		exact: []string{"open_hands", "open-hands", "open hands", "openhands_cli", "openhands-cli",
			"openhands cli", "openhands_agent", "openhands-agent", "openhands agent", "openhands.dev"},
	},
	{
		// Grok Bot is xAI's always-on agent product: each Bot runs on a Cursor-hosted cloud computer
		// and the desktop app is a client to it. It is a different product from Grok Build, the xAI
		// terminal coding agent Beacon hooks under the `grok` harness, and the two must never share
		// a name: one runs on the endpoint under the operator's own account, the other runs in a
		// vendor cloud and reaches Beacon only through Cursor's server-side OpenTelemetry export
		// (resource attribute cursor.surface=grok_bot). A query grouping by harness.name that merged
		// them would file cloud-computer shell commands under a local CLI.
		//
		// Equality against a closed set, and deliberately narrower than every other xAI spelling.
		// "grok" alone is Grok Build (its own record below); "grok-4", "grok-4.6" and the other
		// model ids also begin with the same four letters, so a Contains(lower, "grok") rule would
		// claim both the sibling product and any event whose harness attribute carried a model
		// string. Those fall through and show up as themselves, which is the visible anomaly a
		// reader can act on rather than a silent misattribution.
		//
		// The canonical spelling is grok_bot because that is what the product is called and what
		// Cursor's own export writes for the surface; it follows claude_code and muse_code, not a
		// CLI suffix, because there is no CLI.
		Name: HarnessGrokBot, DisplayName: "Grok Bot",
		exact: []string{"grok-bot", "grok bot", "grokbot", "grok_bot_desktop", "grok-bot-desktop",
			"cursor.grok_bot", "cursor/grok_bot", "xai_grok_bot", "xai-grok-bot"},
		// Cursor's Grok Bot export names both sides of a call by cursor.grok_bot.tool_call.id.
		contract: &actionContract{calls: callIDsUnique},
	},
	{
		// Kiro is AWS's coding agent. One agent harness runs it in the Kiro IDE, the Kiro CLI
		// (`kiro-cli`), Kiro Web, Mobile and Crew, and every local surface loads the same
		// `.kiro/hooks/*.json` files -- so Beacon hooks all of them at once and there is one runtime
		// to name, not two. The canonical spelling is plain `kiro` for that reason: it follows
		// `cline` and `openhands`, not `codex_cli`, because a CLI suffix would name one of the
		// surfaces the events come from and not the others.
		//
		// `kiro_code` is accepted as an input spelling but is deliberately not the canonical one.
		// Kiro's own documentation never uses it -- the product is "Kiro", the IDE is "Kiro IDE" and
		// the terminal client is "Kiro CLI" -- and choosing a name the vendor does not use would make
		// harness.name harder to match against anything else a reader has seen.
		//
		// Equality against a closed set rather than Contains(lower, "kiro"), for the reason Pi and Oh
		// My Pi already carry in a sharper form: "kiro" is four characters and Kiro stamps them on
		// paths and configuration names that legitimately appear in other fields -- `.kiro/hooks`,
		// `.kiroignore`, `KIRO_HOME`, `kiro_powers`. A substring rule would claim a harness attribute
		// that merely mentioned one of those. There is no prefix rule for the same reason: a future
		// runtime named "kirosaki" is not this one.
		//
		// Unlike Qwen Code, Muse Code and OpenHands, there is no model family to keep out of the set:
		// Kiro runs third-party models under their own names and ships none called kiro. The closed
		// set still holds, because that is a fact about today's model catalog rather than a property
		// of the name, and a `kiro-*` model id appearing later would otherwise be filed as the agent.
		Name: HarnessKiro, DisplayName: "Kiro",
		exact: []string{"kiro_ide", "kiro-ide", "kiro ide", "kiro_cli", "kiro-cli", "kiro cli", "kirocli",
			"kiro_code", "kiro-code", "kiro code", "kirocode", "kiro_agent", "kiro-agent", "kiro agent",
			"kiro.dev"},
	},
	{
		// goose (Block) reaches Beacon over two paths at once, and pinning the name here is what
		// keeps them from splitting one session in two. The hook path installs with --platform
		// goose; the OTLP path reads goose's own resource attributes, which set service.name and
		// service.namespace to the literal string "goose". Both land on the same value only because
		// this record exists to say so.
		//
		// The canonical spelling is plain `goose` for the reason `cline`, `openhands` and `kiro` are
		// unsuffixed: one agent core serves the CLI, the desktop app and the embedded server, all
		// three discover the same `.agents/plugins` hooks and all three export under the same
		// service.name -- so a CLI suffix would name one of the surfaces the events come from and
		// not the others.
		//
		// Equality against a closed set rather than Contains(lower, "goose"), and here the substring
		// rule would be worse than usual on three counts:
		//
		//   - GooseAI is a different company's LLM inference service. Its spellings -- gooseai,
		//     goose-ai, goose.ai -- are a model provider, not this runtime, and they are deliberately
		//     absent from the set. That is the Muse Spark and OpenHands LM failure in a sharper form:
		//     those are at least the same vendor's model, while this would file a third party's
		//     inference endpoint as Block's agent.
		//   - "goose" is an ordinary English word, so it turns up in repository names, hostnames and
		//     user names that a harness attribute can legitimately carry.
		//   - goose stamps its own name across paths and configuration a reader may pass through
		//     NormalizeHarnessName -- .goosehints, GOOSE_MODE, goose-docs -- exactly the Kiro hazard
		//     above.
		//
		// Everything left out falls to the passthrough and shows up as itself, which reads as an
		// anomaly a person can act on rather than a silent misattribution.
		//
		// "codename goose" is in the set because it is the project's own branding and appears in
		// release artifacts and documentation, so it is a spelling that arrives in practice rather
		// than one invented here.
		Name: HarnessGoose, DisplayName: "goose",
		exact: []string{"goose_cli", "goose-cli", "goose cli", "goosecli", "goose_agent", "goose-agent",
			"goose agent", "codename_goose", "codename-goose", "codename goose", "block_goose",
			"block-goose", "block goose"},
		contract: &actionContract{calls: callIDsUnique},
	},
	{
		// DeepSeek Harness (`dsh`) is DeepSeek's open agent harness: a TypeScript, plugin-composed
		// runtime whose CLI, Web, ACP and SDK surfaces all boot from one `$DSH_HOME` and one patch
		// layer -- so Beacon hooks all of them at once through a single mount and there is one
		// runtime to name, not four.
		//
		// The canonical spelling is `deepseek_harness` rather than `dsh`, for the reason vercel_fx is
		// not `fx`: harness.name is what a SIEM query groups by, and a three-letter value there says
		// nothing about which product produced the row. `dsh` is accepted as an input spelling
		// because it is what the binary is called and what an operator types.
		//
		// Equality against a closed set, and this is the sharpest case in the registry for it.
		// DeepSeek ships the agent and a model family under one name, so every DeepSeek model id
		// begins with the letters the harness does -- deepseek-chat, deepseek-reasoner, deepseek-v3,
		// deepseek-r1, deepseek-coder. A Contains(lower, "deepseek") rule would report any event
		// whose harness attribute happened to carry one of those model strings as a DeepSeek Harness
		// session, and the misattribution would be unreadable as one because both start with the
		// same word. The same hazard applies to `dsh`: the runtime stamps those three letters on
		// environment variables and paths that legitimately appear in other fields -- DSH_HOME,
		// ~/.dsh, DSH_GITHUB_WEBHOOK_SECRET, the managed $DSH_* variables a bash tool call can print.
		//
		// Bare `deepseek` is deliberately NOT in the set, and that is the one entry a reader is most
		// likely to want to add. It is the vendor and the model family, not the harness: an OTLP
		// resource attribute reading "deepseek" is far more likely to have come from a provider
		// route than from this runtime, and filing it under the agent would attribute somebody's API
		// traffic to an endpoint install that may not exist. It falls to the passthrough and shows
		// up as itself, which reads as an anomaly a person can act on.
		Name: HarnessDeepSeek, DisplayName: "DeepSeek Harness",
		exact: []string{"dsh", "dsh_cli", "dsh-cli", "dsh cli", "dshcli", "deepseek-harness",
			"deepseek harness", "deepseekharness", "deepseek_ai/dsh", "deepseek-ai/dsh",
			"@deepseek-ai/dsh", "deepseek_dsh", "deepseek-dsh"},
		contract: &actionContract{calls: callIDsUnique},
	},
	{
		// Kimi Code (Moonshot AI) is one agent core behind several front ends -- the terminal CLI,
		// the desktop app, the VS Code extension and the ACP server -- and all of them report the
		// same client identity to a hook (`client_type: "kimi_code_cli"`), because the identity
		// names the core rather than the window it is drawn in. So there is one runtime to name, not
		// four, and the canonical spelling is `kimi_code`: it is the product's name and follows
		// claude_code, qwen_code and muse_code rather than a CLI suffix that would describe only one
		// surface.
		//
		// Equality against a closed set rather than Contains(lower, "kimi"), and this runtime needs
		// it for three separate reasons at once -- more than any other record:
		//
		//   - The model family. Every Kimi model id begins with the letters the harness does:
		//     kimi-k2, kimi-k3, kimi-k2.7-code, kimi-latest, kimi-thinking, kimi-for-coding. That is
		//     the Qwen, Muse Spark and OpenHands LM hazard, and here the catalog is large and still
		//     growing.
		//   - The provider. `kimi` is a provider *type* in the runtime's own config.toml
		//     (`[providers.kimi]`, `type = "kimi"`, `KIMI_API_KEY`), so the string names an API route
		//     that other runtimes use too -- a Claude Code session pointed at Moonshot is not a Kimi
		//     Code session.
		//   - The vendor's other surfaces. `kimi.com` is the consumer chat product, which Beacon does
		//     not observe at all; reporting it as the coding agent would invent an endpoint install.
		//
		// Bare `kimi` is nonetheless IN the set, unlike bare `deepseek` above, and the difference is
		// worth stating because the two records look identical from a distance. It is the
		// `--platform` value Beacon's own installer writes -- the binary is `kimi`, and the flag
		// follows the binary the way `muse`, `qwen` and `kiro` do -- so leaving it out would mean
		// every hook Beacon installs reports a name NormalizeHarnessName refuses to canonicalize. The
		// three hazards above are all handled by equality rather than by exclusion: no model id is
		// exactly "kimi", and the provider type and the chat product reach harness.name by no path
		// that exists today, because Kimi Code exports no OpenTelemetry and the only writer is the
		// flag Beacon wrote itself. `deepseek` is out of its set for the opposite reason -- `dsh`,
		// not `deepseek`, is that runtime's flag, so excluding the vendor word costs nothing there
		// and costs the whole integration here.
		//
		// Model spellings are deliberately absent, so they fall to the passthrough and show up as
		// themselves -- a visible anomaly a person can act on rather than a silent misattribution.
		Name: HarnessKimiCode, DisplayName: "Kimi Code",
		exact: []string{"kimi", "kimi-code", "kimi code", "kimicode", "kimi_cli", "kimi-cli", "kimi cli",
			"kimi_code_cli", "kimi-code-cli", "kimi code cli", "kimi_code_acp", "kimi-code-acp",
			"moonshot_kimi_code", "moonshot-kimi-code"},
		// Kimi Code's call ids repeat per agent. Its turn_id is a counter every agent starts at 0,
		// the main agent and each subagent alike, and it never reaches the prompt's own event, so it
		// names no one prompt of a session. Its PermissionRequest and PermissionResult carry the
		// approval's own id (approval_<uuid>); its tool hooks carry none.
		contract: &actionContract{calls: callIDsReused, notPromptIDKeys: []string{"turn_id"}, callUIDs: true, envelopeApprovalUIDs: [][]string{{"id"}}},
	},
	{
		// Harness² (google-research/harness2) is a framework that drives other agents rather than
		// being one: it refines an OpenCode or Codex executor's harness by running that executor over
		// benchmark tasks, many times per task. Beacon reads the trajectories it records under its
		// runs directory and files them under this one name, with the executor that produced each
		// one kept beside it, because the question a reader of these sessions asks first is "which
		// of these came from an experiment" rather than "which agent binary ran".
		//
		// Equality against a closed set rather than Contains(lower, "harness"), and the reason is a
		// different product. Harness (harness.io) is a CI/CD platform with its own `harness` CLI and
		// delegate, and "harness" is also what half the field calls the code around a model -- this
		// type's own name uses the word that way. A substring rule would file any of those under
		// this framework. Bare "harness" is therefore deliberately NOT in the set and falls to the
		// passthrough, as a visible anomaly rather than a silent misattribution. The superscript
		// spelling is the project's own name for itself; "harness^2" is how it is typed without one.
		Name: HarnessHarness2, DisplayName: "Harness²",
		exact: []string{"harness²", "harness^2", "harness_2", "harness-2", "harness 2", "harness2_cli",
			"harness2-cli", "google-research/harness2", "google_research/harness2", "google_harness2",
			"google-harness2"},
		// Harness² is read from its executor's stream alone: OpenCode's callID, or a Codex item id
		// that counts up within its thread.
		contract: &actionContract{calls: callIDsUnique},
	},
	// The records below match by equality on the spellings Beacon itself has logged or accepted for
	// a runtime besides its canonical name, for the reasons the closed sets above give, or on their
	// canonical name alone: a runtime whose writers already stamp its canonical name needs no other
	// spelling, but still needs a record for its display name, its contract and the list of names
	// telemetry may report.
	{
		// Snowflake Cortex Code ("CoCo"), Snowflake's coding agent CLI, run as `cortex`. Beacon
		// reaches it only through its hooks, and the `--platform cortex` Beacon's installer writes is
		// the one writer of this name today: Cortex Code has no OpenTelemetry export.
		//
		// Equality rather than a substring, because the word names several other products a log can
		// mention: Snowflake's Cortex AI services (Cortex Analyst, Cortex Search, the Cortex LLM
		// functions), Palo Alto Networks' Cortex XDR and XSOAR, and the CNCF Cortex metrics store.
		// None of them is a coding agent, and none is spelled exactly as one of these. Bare `cortex`
		// is in the set: it is the binary's name and so the value Beacon's flag carries. Bare
		// `snowflake` and `snowflake cortex` are not: they name the vendor and its AI platform. Nor
		// is `coco`, the product's nickname, which is an ordinary word.
		Name: HarnessCortexCode, DisplayName: "Cortex Code",
		exact: []string{"cortex", "cortex-code", "cortex code", "cortexcode", "cortex_code_cli", "cortex-code-cli",
			"snowflake_cortex_code", "snowflake-cortex-code", "snowflake cortex code"},
		// Cortex Code's PreToolUse and PostToolUse carry the call's tool_use_id on both halves.
		contract: &actionContract{calls: callIDsUnique},
	},
	{
		// Auggie is Augment Code's terminal coding agent (`auggie`, npm @augmentcode/auggie). Auggie
		// 1.x is a rewrite on top of the pi coding agent, but it keeps its own binary, settings and
		// hook system (`~/.augment/settings.json`), so it is its own harness rather than pi_cli.
		// `augment` and `augment code` are the vendor's names for the same agent.
		//
		// Equality rather than Contains(lower, "augment"): "augment" is an ordinary English word that
		// turns up in tool names, models and products that are not this agent ("augmented",
		// "augmentation", retrieval-augmented anything).
		Name: HarnessAuggie, DisplayName: "Auggie CLI",
		exact: []string{"auggie_cli", "auggie-cli", "auggie cli", "augment", "augment_code", "augment-code",
			"augment code", "augmentcode", "@augmentcode/auggie", "augmentcode/auggie"},
		// No contract: Auggie's hooks carry no per-call id, so the two halves of a call cannot be
		// paired, and they are its one capture path.
	},
	{
		// Junie CLI is JetBrains' terminal coding agent (`junie`, npm @jetbrains/junie). The
		// canonical spelling is `junie_cli`, after gemini_cli and copilot_cli: the same agent also
		// runs inside JetBrains IDEs, and the hooks Beacon installs live in the CLI's own
		// `~/.junie/config.json`, which is the surface this name records.
		//
		// Equality rather than Contains(lower, "junie"): JetBrains names its other AI products beside
		// this one -- the AI Assistant, Mellum, the IDE-embedded MCP server -- and a substring rule on
		// the vendor word would file any of them here. Bare `jetbrains` is therefore not in the set.
		// Bare `junie` is, because it is the binary's name and the `--platform` value Beacon writes.
		Name: HarnessJunieCLI, DisplayName: "Junie CLI",
		exact: []string{"junie", "junie-cli", "junie cli", "juniecli", "jetbrains_junie", "jetbrains-junie",
			"jetbrains junie", "@jetbrains/junie", "jetbrains/junie"},
		// Junie's PreToolUse and PostToolUse carry the call's tool_use_id on both halves.
		contract: &actionContract{calls: callIDsUnique},
	},
	{
		// Crush is Charm's terminal coding agent (`crush`, github.com/charmbracelet/crush). Equality:
		// "crush" is an ordinary English word and Charm ships many other tools (bubbletea, glow,
		// mods), so neither a substring rule on the word nor bare `charm` is safe. Its hooks are its
		// one capture path.
		Name: HarnessCrush, DisplayName: "Crush",
		exact: []string{"charm-crush", "charm_crush", "charm crush", "charmbracelet/crush",
			"github.com/charmbracelet/crush"},
	},
	{
		// Amp (ampcode.com, formerly Sourcegraph Amp) is recorded under `amp`, the binary it installs
		// and the `--platform` Beacon's managed plugin is written with.
		//
		// Equality, never Contains(lower, "amp"). Three letters appear inside far too many unrelated
		// words -- example, camp, champion, timestamp, amplify, ampere -- and a substring rule would
		// file any harness, model or service name containing one under this runtime. Amp's
		// server-side services and the model names it reports are not the runtime either, so they are
		// absent and fall to the passthrough as themselves.
		Name: HarnessAmp, DisplayName: "Amp", Plugin: true,
		exact: []string{"amp_cli", "amp-cli", "amp cli", "ampcode", "amp_code", "amp-code", "amp code",
			"sourcegraph_amp", "sourcegraph-amp", "sourcegraph amp", "@sourcegraph/amp", "@ampcode/cli", "ampcode/cli"},
		// Amp's plugin names a call by the toolUseID its tool.call and tool.result share. Its
		// promptId is the id of the message that started the turn, which Beacon's plugin attaches
		// itself and which no other capture path reports, so it is not trusted to name a prompt.
		contract: &actionContract{calls: callIDsUnique},
	},
	{
		// Zed's built-in agent (zed-industries/zed), read from its own thread store. Equality, never
		// Contains(lower, "zed"): an agent Zed runs over the Agent Client Protocol reports its own
		// harness name (claude_code, codex, gemini_cli), and coercing anything containing "zed" to this
		// runtime would rename those sessions. The built-in agent has no other path into Beacon.
		Name: HarnessZedAgent, DisplayName: "Zed Agent",
		exact: []string{"zed", "zed-agent", "zed agent", "zedagent", "zed_cli", "zed-cli", "zed cli",
			"zed-industries/zed", "zed_industries/zed"},
	},
	{
		// Kilo Code (`kilo`, npm @kilocode/cli) is Roo Code's successor and a fork of OpenCode's core,
		// but it is its own harness: Kilo's OTLP exporter reports service.name "opencode", so an
		// OTLP-derived "opencode" stays opencode and is never folded onto Kilo, and Beacon's own Kilo
		// writers carry the kilo spellings. Equality: "kilo" is an ordinary word (a kilogram, a
		// prefix), so a substring rule would file unrelated names here.
		Name: HarnessKiloCode, DisplayName: "Kilo Code", Plugin: true,
		exact: []string{"kilo", "kilocode", "kilo-code", "kilo code"},
		// Kilo runs OpenCode's core: its plugin and its kilo.db write OpenCode's ids the same way.
		contract: &actionContract{promptIDs: true, calls: callIDsUnique, requestIDs: true},
	},
	{
		// Mistral Vibe (the `vibe` coding agent). Beacon reaches it only through the engine hooks it
		// writes into Vibe's own hooks.toml. Equality rather than Contains(lower, "vibe") or
		// Contains(lower, "mistral"): "mistral" is the vendor and a model family, so a substring rule
		// would file an event whose harness attribute carried a model string, or a Mistral provider
		// route, as a Vibe session, and "vibe" is an ordinary word. Bare `vibe` is in the set: it is
		// the binary's name and the value Beacon's flag follows.
		Name: HarnessMistralVibe, DisplayName: "Mistral Vibe",
		exact: []string{"mistral-vibe", "mistral vibe", "vibe", "vibe_cli", "vibe-cli", "vibe cli",
			"vibecli", "mistral_vibe_cli", "mistral-vibe-cli", "mistral vibe cli"},
	},
	{
		// Hooks an older Devin CLI install wrote recorded plain "devin" (Devin Cloud names itself
		// devin_cloud); the rest are the names a person types for a runtime (`beacon handoff
		// --harness droid`), which handoff resolves here.
		Name: HarnessDevinCLI, DisplayName: "Devin CLI",
		exact: []string{"devin", "devin_cli", "devin cli"},
		// Devin's hooks and OTLP share prompt_id; its models reuse call ids (read_12).
		contract: &actionContract{promptIDs: true, calls: callIDsReused},
	},
	{
		Name: HarnessFactory, DisplayName: "Factory Droid",
		// factory_droid is the underscore form of the product name an OTLP resource can carry.
		exact: []string{"droid", "factory-droid", "factory_droid", "factory droid"},
		// Factory Droid's store and its OTLP export name a call by its tool_use block id; its hooks
		// carry no call id at all, so their reports stay apart.
		contract: &actionContract{calls: callIDsUnique},
	},
	{
		Name: HarnessHermes, DisplayName: "Hermes Agent",
		exact: []string{"hermes-agent", "hermes_agent", "hermes agent"},
		// Hermes passes the provider's call id in extra.tool_call_id on its tool hooks; its call ids
		// are deterministic or reissued after compaction. Its hook and its store sync share no
		// per-call value, so its calls are counted. It keeps no prompt or turn id on its rows; a
		// prompt's message_uid, minted once and kept by every copy compaction, rotation or a branch
		// makes, is its prompt.id, which only session sync reports.
		contract: &actionContract{promptIDs: true, calls: callIDsReused, envelopeCallIDs: [][]string{{"extra", "tool_call_id"}}},
	},
	{
		Name: HarnessGrok, DisplayName: "Grok Build",
		exact: []string{"grok-build", "grok_build", "grok build"},
		// Grok Build's hooks carry the call's tool_use_id on both halves of the call.
		contract: &actionContract{calls: callIDsUnique},
	},
	{
		Name: HarnessCursor, DisplayName: "Cursor",
		// Cursor's generation_id is a prompt id in the interactive CLI and the IDE; elsewhere it
		// repeats the conversation id. Its session store keeps no generation_id, and its transcripts
		// no time per prompt either, so a synced prompt can carry the time its transcript was last
		// written.
		contract: &actionContract{
			promptIDs:   true,
			promptMatch: promptMatch{enabled: true, storeLag: time.Hour},
			promptValid: func(promptID, session string) bool { return promptID != session },
			calls:       callIDsUnique,
		},
	},
	{
		Name: HarnessOpenCode, DisplayName: "opencode", Plugin: true,
		// OpenCode's user message id is the prompt and its assistant message id the request, both
		// written alike by the plugin and the store.
		contract: &actionContract{promptIDs: true, calls: callIDsUnique, requestIDs: true},
	},
	{
		Name: HarnessDevinCloud, DisplayName: "Devin Cloud",
		// Devin Cloud VMs run the same Devin CLI runtime inside the sandbox, so its plugin hooks
		// carry the same prompt_id and reused call ids (read_12) as Devin CLI.
		contract: &actionContract{promptIDs: true, calls: callIDsReused},
	},
	{Name: HarnessDevinDesktop, DisplayName: "Devin Desktop"},
	// Granola, the meeting-notes app, whose questions about a meeting beacon-netd reads off its own
	// connection: that is its one capture path. An answer is what its event is about.
	{Name: HarnessGranola, DisplayName: "Granola", ChatApp: true},
	// An application instrumented with Beacon's own SDK. It is no agent runtime Beacon detects or
	// hooks, but its spans reach the log under this name, and readers that key per-runtime facts
	// (token coverage) or show a runtime's name need it to be a known one. It reaches Beacon on one
	// path, so it has no contract.
	{Name: HarnessAsymptoteObserve, DisplayName: "Asymptote Observe SDK"},
}

// harnessesByName indexes harnessRegistry by canonical name.
var harnessesByName = func() map[string]*Harness {
	byName := make(map[string]*Harness, len(harnessRegistry))
	for i := range harnessRegistry {
		byName[harnessRegistry[i].Name] = &harnessRegistry[i]
	}
	return byName
}()

// Harnesses is every runtime Beacon knows, in normalization order.
func Harnesses() []Harness {
	return slices.Clone(harnessRegistry)
}

// HarnessDisplayName is what a person is shown for the canonical harness name, "" for a runtime
// Beacon has no record of.
func HarnessDisplayName(name string) string {
	if h := harnessesByName[name]; h != nil {
		return h.DisplayName
	}
	return ""
}

// HarnessFamily is the runtime any spelling of name is a surface of (Harness.Family), or its own
// canonical name: codex_desktop and codex_cli are both codex_cli, while claude_cowork stays
// claude_cowork. A reader that asks whether an event is a runtime's -- its usage, its handoff
// store, its OTLP forward -- compares families, so no surface is left out of its runtime.
// HarnessFamilyMembers lists a family's names.
func HarnessFamily(name string) string {
	canonical := NormalizeHarnessName(name)
	if h := harnessesByName[canonical]; h != nil && h.Family != "" {
		return h.Family
	}
	return canonical
}

// HarnessFamilyMembers is every canonical name in name's family, the family's own name first, in
// registry order after it: a reader that must list a runtime's names (an OTLP forward filter that
// matches names exactly) lists them all.
func HarnessFamilyMembers(name string) []string {
	family := HarnessFamily(name)
	if family == "" {
		return nil
	}
	members := []string{family}
	for i := range harnessRegistry {
		if harnessRegistry[i].Family == family {
			members = append(members, harnessRegistry[i].Name)
		}
	}
	return members
}

// HarnessIsChatApp reports whether any spelling of name is a chat app (Harness.ChatApp).
func HarnessIsChatApp(name string) bool {
	h := harnessesByName[NormalizeHarnessName(name)]
	return h != nil && h.ChatApp
}

// matches reports whether lower, a trimmed lower-case runtime name, names h.
func (h *Harness) matches(lower string) bool {
	if lower == h.Name || slices.Contains(h.exact, lower) {
		return true
	}
	for _, sub := range h.contains {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// EventHarness is the canonical runtime an event reports: its normalized harness name, except
// that a Devin Cloud line written before Devin Cloud named itself devin_cloud is Devin Cloud.
// Those older releases stamped Devin Cloud events `devin`, which now canonically names Devin CLI;
// their run provider (devin_cloud) still tells them apart. Every reader that compares, groups,
// keys, or shows an event's runtime goes through this, so an old Devin Cloud line does not read as
// Devin CLI and a Devin Cloud session pulled across the upgrade stays one session.
func EventHarness(event *Event) string {
	if event == nil {
		return ""
	}
	name := NormalizeHarnessName(event.Harness.Name)
	if name == HarnessDevinCLI && event.Run != nil && strings.EqualFold(strings.TrimSpace(event.Run.Provider), HarnessDevinCloud) {
		return HarnessDevinCloud
	}
	return name
}

// NormalizeHarnessName maps whatever a runtime calls itself onto Beacon's canonical harness name:
// the one form every writer stamps and every reader compares, groups, scopes an action (ActionOf)
// or keys a trace (SessionTraceID) by. Its result is always a fixed point of it. The first record
// of harnessRegistry that matches names the runtime; the registry's comments say why each record
// matches the spellings it does and why the order matters.
//
// This lives in the shared module because two independent paths write the same field and must
// agree. The OTLP path derives a name from resource attributes and event names in the collector
// exporter; the hook path takes it from the `--platform` value it was installed with. They
// disagreed: one session produced both `claude` and `claude_code`, which splits that session in
// two for any query, dashboard, or SIEM detection that groups by harness.name -- exactly what a
// customer forwarding to Sentinel does.
//
// Normalizing at the point of writing rather than at every point of reading is deliberate. The
// alternative pushes the inconsistency onto every consumer, including consumers we do not own,
// and `harness.name` is a release contract that downstream queries are written against.
//
// The `--platform` flag is intentionally left alone: it identifies the runtime being hooked and
// is part of the hook command written into settings.json, so changing it would only take effect
// after every existing install were rewritten. Mapping at write time fixes existing installs too.
func NormalizeHarnessName(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return ""
	}
	for i := range harnessRegistry {
		if harnessRegistry[i].matches(lower) {
			return harnessRegistry[i].Name
		}
	}
	// An unrecognized runtime keeps its own name rather than being coerced or dropped -- a new
	// harness should show up in the log as itself, not as "unknown" -- but trimmed and lower case,
	// so every spelling of it is one name to every reader that groups or compares by runtime, and
	// so is every name this function returns: it is canonical, a fixed point of itself.
	return lower
}

// CodexSurface is the harness a Codex originator names. Every Codex client (the terminal CLI,
// `codex exec`, the IDE extension, the desktop app) runs on Codex's app-server and reports its
// client name as `originator`: on OTLP records sanitized to a metric tag ("codex-tui",
// "codex_exec", "Codex_Desktop"), and verbatim in a rollout's session_meta ("Codex Desktop"). The
// live collector and `codex sync` both name a conversation from it, so one conversation gets one
// name on both paths. Only the desktop app is codex_desktop: the Codex app ("Codex Desktop"), and
// the ChatGPT desktop app, whose Codex and Work threads run its bundled app-server as "Codex".
func CodexSurface(originator string) string {
	lower := strings.ToLower(strings.TrimSpace(originator))
	switch {
	// Orca's native Codex chat ("orca_desktop") is the CLI's agent in another app's window, not
	// OpenAI's desktop app; the event's user_agent names Orca.
	case IsOrcaCodexOriginator(lower):
		return HarnessCodexCLI
	case strings.Contains(lower, "desktop"), lower == "codex":
		return HarnessCodexDesktop
	// The IDE extension is the CLI's agent in an editor panel, with no harness of its own.
	case lower == "codex_vscode":
		return HarnessCodexCLI
	default:
		return HarnessCodexCLI
	}
}

// IsCodexAppServer reports whether a service name is Codex's app-server, the one the CLI and the
// desktop app share and that therefore needs an originator to place.
func IsCodexAppServer(serviceName string) bool {
	normalized := strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.ToLower(strings.TrimSpace(serviceName)))
	return normalized == "codexappserver"
}
