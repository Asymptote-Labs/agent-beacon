package cmd

import (
	"fmt"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type endpointTargetKind string

const (
	endpointTargetOTLP endpointTargetKind = "otlp"
	endpointTargetHook endpointTargetKind = "hook"
)

type endpointTarget struct {
	Name string
	Kind endpointTargetKind
}

const endpointHarnessAuto = "auto"

type autoEndpointTarget struct {
	OTLP  []string
	Hooks []string
	Skip  string
}

type skippedEndpointTarget struct {
	Name   string
	Reason string
}

type endpointTargetSelection struct {
	OTLP      []string
	Hooks     []string
	Skipped   []skippedEndpointTarget
	Automatic bool
}

// autoEndpointTargets maps each runtime discovery detects, by its canonical registry name, onto
// endpoint install's target names: the one place a detected runtime's install name is kept, so a
// detection row carries only the canonical name every other reader compares. Some discovered
// runtimes deliberately have no install target: Beacon can observe their presence, but enabling
// collection requires an external admin setting, launch environment, or a poll command rather
// than a config file endpoint install may safely mutate.
var autoEndpointTargets = map[string]autoEndpointTarget{
	asymptoteobserve.HarnessClaudeCode:      {OTLP: []string{"claude"}, Hooks: []string{"claude"}},
	asymptoteobserve.HarnessCodexCLI:        {OTLP: []string{"codex"}, Hooks: []string{"codex"}},
	asymptoteobserve.HarnessGeminiCLI:       {OTLP: []string{"gemini"}},
	asymptoteobserve.HarnessAntigravityCLI:  {Hooks: []string{"antigravity"}},
	asymptoteobserve.HarnessCopilotCLI:      {OTLP: []string{"copilot"}, Hooks: []string{"copilot"}},
	asymptoteobserve.HarnessOpenCode:        {Hooks: []string{"opencode"}},
	asymptoteobserve.HarnessKiloCode:        {Hooks: []string{"kilo"}},
	asymptoteobserve.HarnessCline:           {Hooks: []string{"cline"}},
	asymptoteobserve.HarnessPiCLI:           {Hooks: []string{"pi"}},
	asymptoteobserve.HarnessOMP:             {Hooks: []string{"omp"}},
	asymptoteobserve.HarnessOpenClawGateway: {Hooks: []string{"openclaw"}},
	asymptoteobserve.HarnessGrok:            {Hooks: []string{"grok"}},
	asymptoteobserve.HarnessPrimeAgent:      {Hooks: []string{"prime"}},
	asymptoteobserve.HarnessOMOSenpi:        {Hooks: []string{"omo"}},
	asymptoteobserve.HarnessAmp:             {Hooks: []string{"amp"}},
	asymptoteobserve.HarnessVercelFx:        {Skip: "collection is enabled by running `beacon endpoint fx sync`"},
	asymptoteobserve.HarnessZedAgent:        {Skip: "Zed's built-in agent exposes no hook or OTLP surface; collection is enabled by running `beacon endpoint zed sync`"},
	asymptoteobserve.HarnessWarp:            {Skip: "collection is enabled by running `beacon endpoint warp sync`"},
	asymptoteobserve.HarnessDeepSeek:        {Hooks: []string{"dsh"}},
	asymptoteobserve.HarnessQwenCode:        {Hooks: []string{"qwen"}},
	asymptoteobserve.HarnessKimiCode:        {Hooks: []string{"kimi"}},
	asymptoteobserve.HarnessCortexCode:      {Hooks: []string{"cortex"}},
	asymptoteobserve.HarnessAuggie:          {Hooks: []string{"auggie"}},
	asymptoteobserve.HarnessMistralVibe:     {Hooks: []string{"vibe"}},
	asymptoteobserve.HarnessJunieCLI:        {Hooks: []string{"junie"}},
	asymptoteobserve.HarnessCrush:           {Hooks: []string{"crush"}},
	asymptoteobserve.HarnessKiro:            {Hooks: []string{"kiro"}},
	asymptoteobserve.HarnessGoose:           {Hooks: []string{"goose"}},
	asymptoteobserve.HarnessMuseCode:        {Hooks: []string{"muse"}},
	asymptoteobserve.HarnessOpenHands:       {Skip: "the CLI and GUI require project-level hooks installed from inside each repository"},
	asymptoteobserve.HarnessHermes:          {Hooks: []string{"hermes"}},
	asymptoteobserve.HarnessFactory:         {Hooks: []string{"factory"}},
	asymptoteobserve.HarnessVSCodeCopilot:   {OTLP: []string{"vscode"}, Hooks: []string{"vscode"}},
	asymptoteobserve.HarnessCursor:          {Hooks: []string{"cursor"}},
	asymptoteobserve.HarnessDevinCLI:        {Hooks: []string{"devin-cli"}},
	asymptoteobserve.HarnessDevinDesktop:    {Hooks: []string{"devin-desktop"}},
	asymptoteobserve.HarnessClaudeCowork:    {Skip: "its OTLP endpoint requires Claude admin configuration"},
}

// hookInstallTarget is the `--harness` name of a detected runtime's hook install: its automatic
// hook target, else its canonical name, which every hook target also accepts.
func hookInstallTarget(canonical string) string {
	if target := autoEndpointTargets[canonical]; len(target.Hooks) > 0 {
		return target.Hooks[0]
	}
	return canonical
}

// harnessTarget is one row of the supported-harness registry. It is the single
// source of truth for both normalizers:
//
//   - endpointAliases map a spelling to the harness in the combined endpoint
//     namespace, classified by endpointKind (OTLP vs hook).
//   - hookAliases map a spelling to the harness in the hook-only namespace.
//
// The two alias sets differ on purpose: in the hook-only namespace some OTLP
// spellings are reinterpreted as their hook variant (for example "claude",
// "codex", and "vscode"), and OTLP-only harnesses are not hook-addressable at all.
type harnessTarget struct {
	name            string
	endpointKind    endpointTargetKind
	endpointAliases []string
	hookAliases     []string
}

// harnessTargets lists every supported runtime. Adding a harness is one row;
// the lookup tables below are derived from it.
var harnessTargets = []harnessTarget{
	{name: "claude", endpointKind: endpointTargetOTLP, endpointAliases: []string{"claude", "claude-code"}, hookAliases: []string{"claude", "claude-code"}},
	{name: "claude", endpointKind: endpointTargetHook, endpointAliases: []string{"claude-hooks"}, hookAliases: []string{"claude-hooks"}},
	{name: "codex", endpointKind: endpointTargetOTLP, endpointAliases: []string{"codex", "codex-cli"}, hookAliases: []string{"codex", "codex-cli"}},
	{name: "gemini", endpointKind: endpointTargetOTLP, endpointAliases: []string{"gemini", "gemini-cli"}},
	{name: "vscode", endpointKind: endpointTargetOTLP, endpointAliases: []string{"vscode", "vs-code", "vscode-copilot"}, hookAliases: []string{"vscode", "vs-code"}},
	{name: "copilot", endpointKind: endpointTargetOTLP, endpointAliases: []string{"copilot", "copilot-cli", "github-copilot", "github-copilot-cli"}, hookAliases: []string{"copilot", "copilot-cli", "github-copilot", "github-copilot-cli"}},
	{name: "cursor", endpointKind: endpointTargetHook, endpointAliases: []string{"cursor"}, hookAliases: []string{"cursor"}},
	{name: "factory", endpointKind: endpointTargetHook, endpointAliases: []string{"factory", "droid"}, hookAliases: []string{"factory", "droid"}},
	{name: "opencode", endpointKind: endpointTargetHook, endpointAliases: []string{"opencode"}, hookAliases: []string{"opencode"}},
	// Kilo Code. "kilo" is the binary and the --platform value; "kilo-code" and "kilo_code" are
	// the product's name and the canonical harness name events are written under, so a row read
	// out of the runtime log and passed back to --harness resolves to the runtime it names.
	// "kilocode" is the npm package's name. Bare "kilo code" with a space is deliberately not an
	// alias here: it is what NormalizeHarnessName maps for event attribution, and a flag value
	// with a space is a quoting accident waiting to happen.
	{name: "kilo", endpointKind: endpointTargetHook, endpointAliases: []string{"kilo", "kilo-code", "kilo_code", "kilocode"}, hookAliases: []string{"kilo", "kilo-code", "kilo_code", "kilocode"}},
	{name: "cline", endpointKind: endpointTargetHook, endpointAliases: []string{"cline"}, hookAliases: []string{"cline"}},
	// pi_cli is accepted alongside pi because it is the canonical harness name events are written
	// under, so anyone reading a Pi row out of the runtime log and passing it back to a --harness
	// flag gets the runtime they are looking at rather than an "unsupported harness" error.
	{name: "pi", endpointKind: endpointTargetHook, endpointAliases: []string{"pi", "pi-cli", "pi_cli"}, hookAliases: []string{"pi", "pi-cli", "pi_cli"}},
	// Oh My Pi is a separate row from Pi rather than an alias of it. The two are separately
	// installed products with different config roots and different capability surfaces, and folding
	// either spelling into the other would install one runtime's extension while the operator asked
	// for the other's. "oh-my-pi" is accepted because it is the repository name people reach for;
	// "omp" is the binary, and the canonical harness name events are written under.
	{name: "omp", endpointKind: endpointTargetHook, endpointAliases: []string{"omp", "oh-my-pi", "ohmypi"}, hookAliases: []string{"omp", "oh-my-pi", "ohmypi"}},
	// Prime Agent is a third row rather than an alias of either, for the reason Oh My Pi is a
	// second: it is a separately installed product with its own config root, and folding a spelling
	// into another runtime would install that runtime's extension while the operator asked for this
	// one. "prime" is the --platform value and the shortest unambiguous spelling; "prime-agent" is
	// what the binary is called; "prime_agent" is the canonical harness name events are written
	// under, so a row read out of the runtime log and passed back to --harness resolves to the
	// runtime it names. Prime Intellect's model names are deliberately not aliases -- accepting one
	// would let someone ask to install an extension for a model.
	{name: "prime", endpointKind: endpointTargetHook, endpointAliases: []string{"prime", "prime-agent", "prime_agent", "primeagent"}, hookAliases: []string{"prime", "prime-agent", "prime_agent", "primeagent"}},
	// Senpi (the standalone edition of oh-my-openagent) is a fourth row rather than an alias of any
	// of the above, for the reason Prime Agent is a third: it is a separately installed product with
	// its own config root, and folding a spelling into another runtime would install that runtime's
	// extension while the operator asked for this one. "omo" is the --platform value, the binary the
	// operator runs, and the config directory Beacon installs into; "omo_senpi" and "omo-senpi" are
	// the canonical harness name events are written under, so a row read out of the runtime log and
	// passed back to --harness resolves to the runtime it names. Bare "senpi" and
	// "oh-my-openagent" are deliberately not aliases: upstream Senpi is a separately installable
	// engine a user can run without OMO at all, and "oh-my-openagent" also names OMO's OpenCode and
	// Codex CLI editions, which install through the existing "opencode" and hook-config paths rather
	// than through this extension -- accepting either spelling here would claim a name that belongs
	// to a different install, exactly the reason NormalizeHarnessName keeps them unmapped too.
	{name: "omo", endpointKind: endpointTargetHook, endpointAliases: []string{"omo", "omo_senpi", "omo-senpi"}, hookAliases: []string{"omo", "omo_senpi", "omo-senpi"}},
	// Amp (Sourcegraph's ampcode). "amp" is the binary, the --platform value and the canonical
	// harness name; "ampcode" is the product's own domain name. Bare "sourcegraph" and "cody" are
	// deliberately not aliases: they name the company and its earlier assistant.
	{name: "amp", endpointKind: endpointTargetHook, endpointAliases: []string{"amp", "ampcode", "amp-code", "amp-cli"}, hookAliases: []string{"amp", "ampcode", "amp-code", "amp-cli"}},
	// OpenHands. "open-hands" is accepted because the product is written as two words as often as
	// one, and normalizeHarnessKey folds "open_hands" onto it. "openhands" is also the canonical
	// harness name events are written under, so a row read out of the runtime log and passed back
	// to --harness resolves to the runtime it names. "openhands-lm" is deliberately not an alias:
	// that is All Hands' model family, and accepting it would let someone ask to install hooks for
	// a model.
	{name: "openhands", endpointKind: endpointTargetHook, endpointAliases: []string{"openhands", "open-hands"}, hookAliases: []string{"openhands", "open-hands"}},
	// DeepSeek Harness. One row for every surface, because the CLI, Web, ACP and SDK are four
	// compositions of one harness booting from one Harness home -- and Beacon installs into the
	// home-level patch layer, which applies to all of them. "dsh" is the binary, the --platform
	// value and the shortest unambiguous spelling; "deepseek-harness" and "deepseek_harness" are
	// what the product is called and the canonical harness name events are written under, so a row
	// read out of the runtime log and passed back to --harness resolves to the runtime it names.
	//
	// Bare "deepseek" is deliberately not an alias, and it is the one a user is most likely to
	// type. It names the vendor and the model family, and accepting it would let someone ask to
	// install hooks for a model -- the same reason NormalizeHarnessName leaves it unmapped.
	{name: "dsh", endpointKind: endpointTargetHook, endpointAliases: []string{"dsh", "deepseek-harness", "deepseek_harness", "deepseekharness"}, hookAliases: []string{"dsh", "deepseek-harness", "deepseek_harness", "deepseekharness"}},
	// Kiro. One row for the IDE and the CLI together, because they are one harness reading one
	// hooks directory -- so "kiro-ide" and "kiro-cli" are aliases of the same install rather than
	// two targets, and asking for either gets the one that covers both. "kiro" is also the
	// canonical harness name events are written under, so a row read out of the runtime log and
	// passed back to --harness resolves to the runtime it names. "kiro-code" is accepted because
	// people say it; Kiro's own documentation does not, which is why it is an alias and not the
	// name.
	{name: "kiro", endpointKind: endpointTargetHook, endpointAliases: []string{"kiro", "kiro-ide", "kiro-cli", "kiro-code"}, hookAliases: []string{"kiro", "kiro-ide", "kiro-cli", "kiro-code"}},
	// goose (Block). One row covers the CLI and the desktop app because both discover plugins from
	// the same `.agents/plugins/` directory. "goose-cli" and "goose_cli" both normalize through
	// normalizeHarnessKey to "goose-cli". GooseAI spellings ("gooseai", "goose-ai", "goose.ai")
	// are deliberately not aliases: GooseAI is a different company's LLM inference service.
	{name: "goose", endpointKind: endpointTargetHook, endpointAliases: []string{"goose", "goose-cli", "goose_cli"}, hookAliases: []string{"goose", "goose-cli", "goose_cli"}},
	// Kimi Code. One row for every surface, because the terminal CLI, the desktop app, the VS
	// Code extension and the ACP server are front ends over one agent core that reads one
	// user-level config.toml -- so one install covers all of them, and "kimi-code-cli" is an alias
	// of that install rather than a target of its own. "kimi" is the binary and the --platform
	// value; "kimi-code" and "kimi_code" are what the product is called and the canonical harness
	// name events are written under, so a row read out of the runtime log and passed back to
	// --harness resolves to the runtime it names.
	//
	// Bare "moonshot" and every "kimi-k2"/"kimi-k3" spelling are deliberately not aliases. The
	// first is the vendor and the rest are the model family, and accepting either would let
	// someone ask to install hooks for a model -- the same reason NormalizeHarnessName leaves them
	// unmapped. Bare "kimi" is accepted here and not there for the same reason it is accepted in
	// the harness normalizer: it is the name of the thing the operator runs.
	{name: "kimi", endpointKind: endpointTargetHook, endpointAliases: []string{"kimi", "kimi-code", "kimi-code-cli"}, hookAliases: []string{"kimi", "kimi-code", "kimi-code-cli"}},
	// Snowflake Cortex Code. "cortex" is the binary and the --platform value; "cortex-code" and
	// "cortex_code" are the product and the canonical harness name, so a row read out of the
	// runtime log resolves to the runtime it names. Bare "snowflake" is deliberately not an alias:
	// it is the vendor, and Snowflake ships other things called Cortex (Cortex Analyst, Cortex
	// Search) that are services, not this agent.
	{name: "cortex", endpointKind: endpointTargetHook, endpointAliases: []string{"cortex", "cortex-code", "snowflake-cortex-code"}, hookAliases: []string{"cortex", "cortex-code", "snowflake-cortex-code"}},
	// Augment's Auggie CLI. "auggie" is the binary, the --platform value and the canonical harness
	// name; "auggie-cli" is the product's name. Bare "augment" is not an alias: it names the
	// company and its IDE extensions, which this installer does not configure.
	{name: "auggie", endpointKind: endpointTargetHook, endpointAliases: []string{"auggie", "auggie-cli", "auggie_cli"}, hookAliases: []string{"auggie", "auggie-cli", "auggie_cli"}},
	// Mistral Vibe. "vibe" is the binary and the --platform short name; "mistral-vibe"/"mistral_vibe"
	// are the product's name and the canonical harness name events are written under, so a row read
	// out of the runtime log resolves back to this install. Bare "mistral" is not an alias: it names
	// the vendor and a model family, not this agent.
	{name: "vibe", endpointKind: endpointTargetHook, endpointAliases: []string{"vibe", "mistral-vibe", "mistral_vibe", "vibe-cli", "vibe_cli"}, hookAliases: []string{"vibe", "mistral-vibe", "mistral_vibe", "vibe-cli", "vibe_cli"}},
	// JetBrains Junie CLI. "junie" is the binary and the --platform value; "junie-cli" and
	// "junie_cli" are the product's name and the canonical harness name events are written under,
	// so a row read out of the runtime log resolves back to this install. Bare "jetbrains" is not
	// an alias: it names the vendor of several AI products, not this agent.
	{name: "junie", endpointKind: endpointTargetHook, endpointAliases: []string{"junie", "junie-cli", "junie_cli", "jetbrains-junie"}, hookAliases: []string{"junie", "junie-cli", "junie_cli", "jetbrains-junie"}},
	// Charm's Crush. "crush" is the binary, the --platform value and the canonical harness name;
	// "charm-crush" is how it is told apart from the ordinary word. Bare "charm" is not an alias:
	// Charm ships many other tools.
	{name: "crush", endpointKind: endpointTargetHook, endpointAliases: []string{"crush", "charm-crush"}, hookAliases: []string{"crush", "charm-crush"}},
	// OpenClaw Gateway. One row, and it is the plugin row: `--harness openclaw` installs the
	// Beacon-managed plugin, which is the path that collects the agent's work. The gateway's other
	// surface, its own diagnostics-otel plugin, is configured inside OpenClaw rather than by
	// Beacon and has its own commands under `beacon endpoint integrations openclaw`, so it is not
	// an endpoint target here.
	//
	// "openclaw-gateway" and "openclaw_gateway" both normalize to "openclaw-gateway" through
	// normalizeHarnessKey, so the two spellings need one alias between them; it is accepted
	// because `openclaw_gateway` is the canonical harness name events are written under, and a row
	// read out of the runtime log and passed back to --harness should resolve to the runtime it
	// names. "claw" is deliberately not an alias: it is short enough to collide with something
	// else later, and nothing calls the product that.
	{name: "openclaw", endpointKind: endpointTargetHook, endpointAliases: []string{"openclaw", "openclaw-gateway"}, hookAliases: []string{"openclaw", "openclaw-gateway"}},
	{name: "grok", endpointKind: endpointTargetHook, endpointAliases: []string{"grok"}, hookAliases: []string{"grok"}},
	// "qwen-code" and "qwen_code" both normalize to "qwen-code" through normalizeHarnessKey, so the
	// two spellings need one alias between them. "qwen-cli" is not accepted: the product is Qwen
	// Code, and an alias nobody uses is an alias to keep working.
	{name: "qwen", endpointKind: endpointTargetHook, endpointAliases: []string{"qwen", "qwen-code"}, hookAliases: []string{"qwen", "qwen-code"}},
	// Muse Code, Meta's terminal agent. "muse-code" and "muse_code" both normalize to "muse-code"
	// through normalizeHarnessKey, so the two spellings need one alias between them; it is accepted
	// because muse_code is the canonical harness name events are written under, so a row read out
	// of the runtime log and passed back to --harness resolves to the runtime it names. "spark" is
	// deliberately not an alias: Muse Spark is the model, and accepting it here would let someone
	// ask to install hooks for a model.
	{name: "muse", endpointKind: endpointTargetHook, endpointAliases: []string{"muse", "muse-code"}, hookAliases: []string{"muse", "muse-code"}},
	{name: "hermes", endpointKind: endpointTargetHook, endpointAliases: []string{"hermes", "hermes-agent"}, hookAliases: []string{"hermes", "hermes-agent"}},
	{name: "antigravity", endpointKind: endpointTargetHook, endpointAliases: []string{"antigravity", "antigravity-cli"}, hookAliases: []string{"antigravity", "antigravity-cli"}},
	{name: "devin-cli", endpointKind: endpointTargetHook, endpointAliases: []string{"devin", "devin-cli"}, hookAliases: []string{"devin", "devin-cli"}},
	{name: "devin-desktop", endpointKind: endpointTargetHook, endpointAliases: []string{"devin-desktop"}, hookAliases: []string{"devin-desktop"}},
}

var (
	endpointTargetLookup = buildEndpointTargetLookup()
	hookTargetLookup     = buildHookTargetLookup()
)

func buildEndpointTargetLookup() map[string]endpointTarget {
	m := make(map[string]endpointTarget)
	for _, t := range harnessTargets {
		for _, alias := range t.endpointAliases {
			m[alias] = endpointTarget{Name: t.name, Kind: t.endpointKind}
		}
	}
	return m
}

func buildHookTargetLookup() map[string]string {
	m := make(map[string]string)
	for _, t := range harnessTargets {
		for _, alias := range t.hookAliases {
			m[alias] = t.name
		}
	}
	return m
}

// normalizeHarnessKey canonicalizes a user-supplied harness spelling: trimmed,
// lowercased, with underscores treated as hyphens.
func normalizeHarnessKey(name string) string {
	key := strings.ToLower(strings.TrimSpace(name))
	return strings.ReplaceAll(key, "_", "-")
}

func normalizeEndpointTarget(name string) (endpointTarget, bool) {
	key := normalizeHarnessKey(name)
	if key == "" {
		return endpointTarget{}, false
	}
	target, ok := endpointTargetLookup[key]
	return target, ok
}

func normalizeHookTarget(name string) (string, bool) {
	key := normalizeHarnessKey(name)
	if key == "" {
		return "", false
	}
	target, ok := hookTargetLookup[key]
	return target, ok
}

// otlpTargetCarriesHook names the OTLP harnesses whose hook integration is installed
// alongside their OpenTelemetry settings by `endpoint install` and `endpoint repair`.
// `beacon endpoint hooks install` still installs the same hooks on their own, and
// `beacon endpoint hooks uninstall` removes them.
var otlpTargetCarriesHook = map[string]bool{
	"claude":  true,
	"codex":   true,
	"copilot": true,
}

func splitEndpointTargets(values []string) (otlp []string, hooks []string, err error) {
	seenOTLP := map[string]bool{}
	seenHooks := map[string]bool{}
	for _, value := range values {
		target, ok := normalizeEndpointTarget(value)
		if !ok {
			if strings.TrimSpace(value) == "" {
				continue
			}
			return nil, nil, fmt.Errorf("unsupported harness %q", value)
		}
		switch target.Kind {
		case endpointTargetOTLP:
			if !seenOTLP[target.Name] {
				otlp = append(otlp, target.Name)
				seenOTLP[target.Name] = true
			}
			// Some OTLP harnesses carry their hook integration with them, so the
			// default install list configures both without a second command:
			//
			//   - Codex usage comes from OTLP turn spans, but those spans do not
			//     identify the local OS account. Its SessionStart context hook is
			//     therefore part of the token integration rather than an optional
			//     duplicate activity path.
			//   - Claude Code's OTLP export has no session start or end, no file
			//     reads or diffs, and no subagent lifecycle; those come only from
			//     its hooks. Without them a default install records a thinner
			//     session than every other supported runtime.
			if otlpTargetCarriesHook[target.Name] && !seenHooks[target.Name] {
				hooks = append(hooks, target.Name)
				seenHooks[target.Name] = true
			}
		case endpointTargetHook:
			if !seenHooks[target.Name] {
				hooks = append(hooks, target.Name)
				seenHooks[target.Name] = true
			}
		}
	}
	return otlp, hooks, nil
}

func filterUnsupportedCopilotOTLP(selection endpointTargetSelection) endpointTargetSelection {
	reason := harness.CopilotOTelAutoSkipReason()
	if reason == "" {
		return selection
	}
	filtered := make([]string, 0, len(selection.OTLP))
	dropped := false
	for _, name := range selection.OTLP {
		if name == "copilot" {
			dropped = true
			continue
		}
		filtered = append(filtered, name)
	}
	if !dropped {
		return selection
	}
	selection.OTLP = filtered
	selection.Skipped = append(selection.Skipped, skippedEndpointTarget{
		Name:   "GitHub Copilot CLI OTLP",
		Reason: reason,
	})
	return selection
}

func resolveEndpointTargets(value string, discovered []harness.Harness) (endpointTargetSelection, error) {
	values := splitHarnessCSV(value)
	if len(values) != 1 || (normalizeHarnessKey(values[0]) != endpointHarnessAuto && normalizeHarnessKey(values[0]) != "all") {
		otlp, hooks, err := splitEndpointTargets(values)
		if err != nil {
			return endpointTargetSelection{}, err
		}
		return filterUnsupportedCopilotOTLP(endpointTargetSelection{OTLP: otlp, Hooks: hooks}), nil
	}

	switch normalizeHarnessKey(values[0]) {
	case "all":
		return filterUnsupportedCopilotOTLP(allInstallableEndpointTargets()), nil
	case endpointHarnessAuto:
		selection := endpointTargetSelection{Automatic: true}
		seenOTLP := map[string]bool{}
		seenHooks := map[string]bool{}
		for _, found := range discovered {
			if !found.Detected {
				continue
			}
			target, ok := autoEndpointTargets[found.Name]
			if !ok {
				selection.Skipped = append(selection.Skipped, skippedEndpointTarget{
					Name:   found.DisplayName,
					Reason: "no automatic installer is registered",
				})
				continue
			}
			if target.Skip != "" {
				selection.Skipped = append(selection.Skipped, skippedEndpointTarget{
					Name:   found.DisplayName,
					Reason: target.Skip,
				})
				continue
			}
			for _, name := range target.OTLP {
				if !seenOTLP[name] {
					selection.OTLP = append(selection.OTLP, name)
					seenOTLP[name] = true
				}
			}
			for _, name := range target.Hooks {
				if !seenHooks[name] {
					selection.Hooks = append(selection.Hooks, name)
					seenHooks[name] = true
				}
			}
		}
		return filterUnsupportedCopilotOTLP(selection), nil
	default:
		panic("unreachable endpoint harness selection")
	}
}

func allInstallableEndpointTargets() endpointTargetSelection {
	selection := endpointTargetSelection{}
	seenOTLP := map[string]bool{}
	seenHooks := map[string]bool{}
	for _, target := range harnessTargets {
		if target.endpointKind == endpointTargetOTLP && !seenOTLP[target.name] {
			selection.OTLP = append(selection.OTLP, target.name)
			seenOTLP[target.name] = true
		}
		// hookAliases is also populated on OTLP rows whose runtime has a separately
		// installable hook integration, notably Claude, Codex, and VS Code.
		if len(target.hookAliases) > 0 && !seenHooks[target.name] {
			selection.Hooks = append(selection.Hooks, target.name)
			seenHooks[target.name] = true
		}
	}
	return selection
}

func canonicalHookTargets(values []string) ([]string, error) {
	seen := map[string]bool{}
	targets := []string{}
	for _, value := range values {
		target, ok := normalizeHookTarget(value)
		if !ok {
			if strings.TrimSpace(value) == "" {
				continue
			}
			return nil, fmt.Errorf("unsupported hook harness %q", value)
		}
		if !seen[target] {
			targets = append(targets, target)
			seen[target] = true
		}
	}
	return targets, nil
}
