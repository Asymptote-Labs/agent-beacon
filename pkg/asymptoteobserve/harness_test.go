package asymptoteobserve

import (
	"strings"
	"testing"
)

// Two independent writers must produce the same name for the same session. The hook path installs
// with --platform <runtime> (cli/beacon/internal/endpoint/hooks/*.go) and the OTLP path derives a
// name from resource attributes; before both went through one function, a single Claude Code
// session was recorded as both "claude" and "claude_code", which splits it for any query,
// dashboard, or SIEM detection that groups by harness.name. Every spelling here is one a writer
// produces; the closed-set cases list each member.
func TestHarnessSpellingsConvergeOnCanonicalNames(t *testing.T) {
	for want, spellings := range map[string][]string{
		"claude_code": {"claude", "claude-code"},
		"claude_web":  {"claude.ai", "claude_web"}, // ordered before the generic claude rule
		// The perplexity.ai chat surface. Bare "perplexity" and "comet" are not it (below).
		"perplexity_web": {"perplexity_web", "perplexity-web", "perplexity.ai", "www.perplexity.ai", "Perplexity.ai"},
		// The gemini.google.com chat surface, ordered before the generic gemini_cli rule.
		"gemini_web": {"gemini_web", "gemini-web", "gemini.google.com", "Gemini.google.com"},
		// The chat.deepseek.com chat surface, kept distinct from deepseek_harness (dsh).
		"deepseek_web": {"deepseek_web", "deepseek-web", "chat.deepseek.com", "Chat.deepseek.com"},
		// grok.com chat via beacon-netd; ordered before Grok Build (`grok`) and apart from Grok Bot.
		"grok_web":     {"grok_web", "grok-web", "grok.com", "www.grok.com", "Grok.com"},
		"grok_desktop": {"grok_desktop", "grok-desktop", "Grok Desktop", "grok desktop"},
		// The desktop chat apps, named by beacon-netd; ordered before the generic claude and
		// chatgpt rules.
		"claude_desktop":  {"claude_desktop", "claude-desktop", "Claude Desktop"},
		"chatgpt_desktop": {"chatgpt_desktop", "chatgpt-desktop", "ChatGPT Desktop"},
		// The app-server service name is shared by the CLI and the desktop app, so on its own it
		// says codex_cli; the exporter names Desktop conversations by their originator.
		"codex_cli":       {"codex", "codex-cli", "codex_exec", "codex_cli_rs", "codex-app-server", "codex_app_server", "Codex App Server"},
		"codex_desktop":   {"codex-desktop", "Codex Desktop", "codex_desktop"},
		"gemini_cli":      {"gemini"},
		"antigravity_cli": {"antigravity", "agy"},
		// VS Code resolves before the generic copilot rule; "copilot" contains "pi", so Pi must not
		// be a substring rule either.
		"vscode_copilot": {"vscode", "copilot-chat"},
		"copilot_cli":    {"copilot", "github-copilot"},
		"pi_cli":         {"pi", " PI ", "pi.dev", "pi_cli", "pi-cli", "pi_agent", "pi-agent", "pi agent"},
		// Oh My Pi and Pi are separate products; every Oh My Pi spelling ends in "pi".
		"omp":         {"omp", "omp_cli", "omp-cli", "omp cli", "oh-my-pi", "oh_my_pi", "ohmypi", "Oh My Pi", "omp.sh"},
		"cline":       {"cline", "cline_cli", "cline-cli", "cline cli", "cline.bot"},
		"qwen_code":   {"qwen", "qwen_code", "qwen-code", "Qwen Code", "qwencode", "qwen_cli", "qwen-cli", "qwen cli", "qwen-coder", "Qwen Coder"},
		"prime_agent": {"prime", "prime_agent", "prime-agent", "Prime Agent", "primeagent", "prime_cli", "prime-cli", "prime cli", "prime-intellect", "Prime Intellect"},
		"omo_senpi":   {"omo", "omo_senpi", "omo-senpi", "Omo Senpi", "omo senpi"},
		"vercel_fx":   {"fx", "fx_cli", "fx-cli", "fx cli", "fx.sh", "vercel_fx", "vercel-fx", "Vercel FX", "vercel fx cli", "fx_agent", "fx-agent"},
		"zed_agent":   {"zed", "Zed", "ZED", "zed_agent", "zed-agent", "zed agent", "Zed Agent", "zedagent", "zed_cli", "zed-cli", "zed cli", "zed-industries/zed", "zed_industries/zed"},
		"warp": {"warp", "Warp", "warp_terminal", "warp-terminal", "Warp Terminal", "warp_agent", "warp-agent", "Warp Agent",
			"warp_cli", "warp-cli", "Warp CLI", "warp.dev", "warpdotdev"},
		"muse_code": {"muse", "muse_code", "muse-code", "Muse Code", "musecode", "muse_cli", "muse-cli", "Muse CLI"},
		"openhands": {"openhands", "open_hands", "open-hands", "Open Hands", "openhands_cli", "openhands-cli", "OpenHands CLI",
			"openhands_agent", "openhands-agent", "OpenHands Agent", "openhands.dev"},
		"grok_bot": {"grok_bot", "grok-bot", "Grok Bot", "grokbot", "grok_bot_desktop", "grok-bot-desktop", "cursor.grok_bot",
			"cursor/grok_bot", "xai_grok_bot", "xai-grok-bot"},
		// Kiro's IDE and CLI share one .kiro/hooks directory, so they are one harness deliberately.
		"kiro": {"kiro", "kiro_ide", "kiro-ide", "Kiro IDE", "kiro_cli", "kiro-cli", "Kiro CLI", "kirocli", "kiro_code", "kiro-code",
			"Kiro Code", "kirocode", "kiro_agent", "kiro-agent", "Kiro Agent", "kiro.dev"},
		"goose": {"goose", "goose_cli", "goose-cli", "Goose CLI", "goosecli", "goose_agent", "goose-agent", "Goose Agent",
			"codename_goose", "codename-goose", "Codename Goose", "block_goose", "block-goose", "Block Goose"},
		"deepseek_harness": {"dsh", "dsh_cli", "dsh-cli", "DSH CLI", "dshcli", "deepseek_harness", "deepseek-harness", "DeepSeek Harness",
			"deepseekharness", "deepseek_ai/dsh", "deepseek-ai/dsh", "@deepseek-ai/dsh", "deepseek_dsh", "deepseek-dsh"},
		// kimi_code_cli is the client_type on every Kimi hook payload; it must agree with --platform kimi.
		"kimi_code": {"kimi", "kimi_code", "kimi-code", "Kimi Code", "kimicode", "kimi_cli", "kimi-cli", "Kimi CLI", "kimi_code_cli",
			"kimi-code-cli", "Kimi Code CLI", "kimi_code_acp", "kimi-code-acp", "moonshot_kimi_code", "moonshot-kimi-code"},
		// cortex is the binary and the --platform value Beacon's installer writes.
		"cortex_code": {"cortex", "Cortex", "cortex_code", "cortex-code", "Cortex Code", "cortexcode", "cortex_code_cli",
			"cortex-code-cli", "snowflake_cortex_code", "snowflake-cortex-code", "Snowflake Cortex Code"},
		// auggie is the binary and the --platform value Beacon's installer writes.
		"auggie": {"auggie", "Auggie", "auggie_cli", "auggie-cli", "Auggie CLI", "augment", "Augment", "augment_code",
			"augment-code", "Augment Code", "augmentcode", "@augmentcode/auggie", "augmentcode/auggie"},
		// junie is the binary and the --platform value Beacon's installer writes.
		"junie_cli": {"junie", "Junie", "junie_cli", "junie-cli", "Junie CLI", "juniecli", "jetbrains_junie", "jetbrains-junie",
			"JetBrains Junie", "@jetbrains/junie", "jetbrains/junie"},
		// crush is the binary and the --platform value Beacon's installer writes.
		"crush": {"crush", "Crush", "CRUSH", "charm-crush", "charm_crush", "Charm Crush", "charmbracelet/crush",
			"github.com/charmbracelet/crush"},
		// Harness² writes its own name with a superscript; the session collector writes harness2.
		"harness2": {"harness2", "Harness2", "Harness²", "harness^2", "harness_2", "harness-2", "Harness 2", "harness2_cli",
			"harness2-cli", "google-research/harness2", "google_research/harness2", "google_harness2", "google-harness2"},
		// @sourcegraph/amp is the old npm name; @ampcode/cli replaced it.
		"amp": {"amp", "Amp", "AMP", "amp_cli", "amp-cli", "Amp CLI", "ampcode", "AmpCode", "amp_code", "amp-code", "Amp Code",
			"sourcegraph_amp", "sourcegraph-amp", "Sourcegraph Amp", "@sourcegraph/amp", "@ampcode/cli", "ampcode/cli"},
		// Kilo Code forked OpenCode's core, but its OTLP exporter sets service.name to
		// "opencode", so "opencode" must keep mapping to itself (see
		// TestUnrecognizedNamesArePreserved) and never onto Kilo.
		"kilo_code": {"kilo", "kilo_code", "kilo-code", "Kilo Code", "kilocode"},
		// Names Beacon itself logged or a person types for a runtime (handoff --harness): an older
		// Devin CLI hook's plain devin, Factory's droid binary, Hermes and Grok Build by product name.
		"devin-cli": {"devin", "Devin", "devin_cli", "Devin CLI", "devin-cli"},
		"factory":   {"droid", "factory-droid", "factory_droid", "Factory Droid", "Factory"},
		"hermes":    {"hermes-agent", "Hermes Agent", "hermes_agent", "HERMES"},
		"grok":      {"grok-build", "grok_build", "Grok Build", "Grok"},
		"":          {"", "   ", "\t"},
	} {
		for _, in := range spellings {
			if got := NormalizeHarnessName(in); got != want {
				t.Errorf("NormalizeHarnessName(%q) = %q, want %q -- one session would be recorded under two names", in, got, want)
			}
		}
	}
}

// Each originator Codex's clients report (openai/codex otel/src/metrics/tags.rs), in the spelling
// OTLP carries and, for the desktop app, the raw one a rollout's session_meta carries.
func TestCodexSurfaceNamesOnlyTheDesktopAppDesktop(t *testing.T) {
	for want, originators := range map[string][]string{
		"codex_desktop": {"Codex_Desktop", "Codex Desktop", "codex_desktop", "codex-desktop", "Codex", " codex "},
		"codex_cli": {"codex-tui", "codex_exec", "codex_cli_rs", "codex-cli", "codex_vscode", "codex_sdk_ts",
			"codex_mcp_server", "codex-app-server-sdk", "other", "", "orca_desktop", " Orca_Desktop "},
	} {
		for _, originator := range originators {
			if got := CodexSurface(originator); got != want {
				t.Errorf("CodexSurface(%q) = %q, want %q", originator, got, want)
			}
		}
	}
	for name, want := range map[string]bool{
		"codex-app-server": true, "codex_app_server": true, "Codex App Server": true,
		"codex_cli_rs": false, "codex_exec": false, "codex-app-server-sdk": false, "": false,
	} {
		if got := IsCodexAppServer(name); got != want {
			t.Errorf("IsCodexAppServer(%q) = %t, want %t", name, got, want)
		}
	}
}

// Normalizing an already-canonical name must return it unchanged. vscode_copilot once collapsed
// into copilot_cli, a different product, so anything that re-read and re-wrote an event silently
// reassigned VS Code activity to the CLI. Every key of actionContracts is such a name too: ActionOf
// looks a runtime's contract up by its canonical name, so a key that did not survive normalizing
// would be a contract no event reaches. The collectors' and handoff's names are pinned in
// cli/beacon/internal/handoff.
func TestCanonicalNamesAreStableUnderRenormalization(t *testing.T) {
	canonical := []string{
		"claude_code", "codex_cli", "codex_desktop", "gemini_cli", "antigravity_cli", "vscode_copilot",
		"copilot_cli", "claude_web", "chatgpt_web", "perplexity_web", "gemini_web", "deepseek_web", "grok_web", "grok_desktop", "claude_desktop", "chatgpt_desktop", "claude_cowork", "claude_agent_sdk",
		"openclaw_gateway", "pi_cli", "omp", "cline", "qwen_code", "prime_agent", "omo_senpi", "vercel_fx",
		"muse_code", "openhands", "grok_bot", "kiro", "goose", "deepseek_harness", "kimi_code", "auggie", "cortex_code", "junie_cli", "harness2", "amp", "warp", "kilo_code", "zed_agent", "granola",
		"devin-cli", "factory", "hermes", "grok", "asymptote_observe",
	}
	for harness := range actionContracts {
		canonical = append(canonical, harness)
	}
	for _, name := range canonical {
		if got := NormalizeHarnessName(name); got != name {
			t.Errorf("NormalizeHarnessName(%q) = %q; a canonical name must survive being normalized again", name, got)
		}
	}
}

// Every record of the registry must be reached by its own name and by each of its spellings: a
// record shadowed by an earlier one's substring rule, or two records claiming one name, would file
// one runtime's activity under another's. Every record also needs a display name, which the
// endpoint shows for it.
func TestEveryRegistryNameRoundTrips(t *testing.T) {
	seen := map[string]bool{}
	for _, h := range Harnesses() {
		if seen[h.Name] {
			t.Errorf("registry lists %q twice", h.Name)
		}
		seen[h.Name] = true
		if h.DisplayName == "" || HarnessDisplayName(h.Name) != h.DisplayName {
			t.Errorf("HarnessDisplayName(%q) = %q, want the record's %q", h.Name, HarnessDisplayName(h.Name), h.DisplayName)
		}
		spellings := append([]string{h.Name, strings.ToUpper(h.Name), " " + h.Name + " "}, h.exact...)
		for _, spelling := range append(spellings, h.contains...) {
			if got := NormalizeHarnessName(spelling); got != h.Name {
				t.Errorf("NormalizeHarnessName(%q) = %q, want %q", spelling, got, h.Name)
			}
		}
	}
}

// An unrecognized runtime keeps its own name, trimmed and in lower case: coercing it would erase the
// one clue available when a new harness starts reporting, and its spellings must still compare as
// one runtime. Short closed-set names (pi, omp, cline, qwen, fx) sit inside ordinary words and model
// ids, so these must fall through rather than be claimed by a substring rule. fx's model providers
// are not fx.
func TestUnrecognizedNamesArePreserved(t *testing.T) {
	for _, name := range []string{
		"cursor", "opencode", "gateway", "xai", " My-New-Agent ", "MyNewAgent",
		"pipeline", "pied-piper", "pixel-cli",
		"prompt-runner", "compass", "ompa-cli",
		".clinerules", "clinerules-sync", "decline-bot",
		"qwen3-coder-plus", "qwen-max", "qwen2.5-coder-32b-instruct",
		"fxagent", "sfx", "myfx-cli", "fx-runner",
		"timewarp", "warp-drive", "warpgate", "oz",
	} {
		if got, want := NormalizeHarnessName(name), strings.ToLower(strings.TrimSpace(name)); got != want {
			t.Errorf("NormalizeHarnessName(%q) = %q, want %q", name, got, want)
		}
	}
}

// Closed-set cases whose name is shared with the vendor's model family, an ordinary word, a config
// path, or a sibling product. A substring rule would file these under the runtime, and a reader
// could not tell the misattribution from the real thing.
func TestLookalikeNamesAreNotAttributedToTheHarness(t *testing.T) {
	for harness, names := range map[string][]string{
		"prime_agent": {"prime-numbers", "amazon_prime", "primer", "claude_code_primed"},
		// Upstream Senpi and the wider oh-my-openagent project name more than this edition. omoplate
		// guards a prefix rule, the others a substring rule.
		"omo_senpi": {"senpi", "oh-my-openagent", "oh_my_openagent", "ammo", "promotion", "homology", "omoplate"},
		"muse_code": {"muse-spark", "muse_spark", "muse-spark-1.2-contributor", "Muse Spark 1.2", "amuse", "museum"},
		// Bare "hands" guards a suffix rule, the others a substring or prefix rule.
		"openhands": {"openhands-lm", "openhands-lm-32b-v0.1", "all-hands/openhands-lm-32b-v0.1", "OpenHands LM 32B",
			"openai", "opencode", "open-interpreter", "handsfree", "openhands-runtime-sandbox", "hands"},
		// Grok Build (the local CLI) and Grok models must never be filed under the cloud Grok Bot.
		"grok_bot": {"Grok", "grok_build", "grok-build", "Grok Build", "grok-cli", "grok-4", "grok-code-fast-1", "Grok 4.6", "x.ai"},
		"kiro":     {".kiro/hooks", ".kiroignore", "kiro_powers", "kiro-runtime-sandbox", "kiro-lm-7b", "amazonq", "kiro-coder-32b", "aws/kiro-lm-32b-v0.1"},
		// GooseAI is a different company's inference provider.
		"goose": {"gooseai", "goose-ai", "goose.ai", "gooseai/gpt-neo-20b", ".goosehints", "GOOSE_MODE", "mongoose", "goose-island"},
		// Bare "deepseek" is the vendor and model family, not the harness.
		"deepseek_harness": {"deepseek-chat", "deepseek-reasoner", "deepseek-ai/DeepSeek-V3", "DeepSeek-R1-0528", "deepseek",
			"deepseek.com", "deepseek_api", "deepseek_web", "chat.deepseek.com", "DSH_HOME", "~/.dsh", ".dsh/skills", "dsh-runtime-sandbox", "dshield"},
		"deepseek_web": {"deepseek", "deepseek.com", "deepseek-chat", "deepseek-reasoner", "dsh", "deepseek_harness"},
		"kimi_code": {"kimi-k2", "kimi-k2.7-code", "kimi-for-coding", "moonshotai/kimi-k2.5", "moonshot-kimi-k2-instruct",
			"kimi.com", "KIMI_API_KEY", "providers.kimi", "~/.kimi-code", "KIMI_CODE_HOME", "akimi"},
		// The vendor, its AI platform and services, and other companies' products named Cortex.
		"cortex_code": {"snowflake", "Snowflake", "snowflake cortex", "snowflake_cortex", "snowflake-cortex", "cortex_analyst",
			"cortex-analyst", "Cortex Analyst", "cortex_search", "cortex-xdr", "cortex_xsoar", "Cortex XSOAR", "cortexm",
			"cortex-metrics", "SNOWFLAKE_HOME", "~/.snowflake/cortex", "CORTEX_HOME", "coco"},
		// "augment" is an ordinary word; only Augment's own agent is this harness.
		"auggie": {"augmented", "augmentation", "retrieval-augmented", "augment_tool", "~/.augment", ".augment/settings.json",
			"AUGMENT_CACHE_DIR", "augmenter", "auggies", "augment-vscode-extension"},
		// JetBrains ships other AI products; only the Junie agent is this harness.
		"junie_cli": {"jetbrains", "JetBrains AI Assistant", "jetbrains_ai_assistant", "mellum", "mcp_ijembedded_xdebug_control_session",
			"~/.junie", "JUNIE_HOME", ".junie/config.json", "junie-agent-sandbox", "junior"},
		// Charm ships other tools, and "crush" is an ordinary word; only the agent is this harness.
		"crush": {"charm", "charmbracelet", "charmbracelet/bubbletea", "glow", "mods", "crushed", "crush.db",
			"~/.config/crush", "CRUSH_GLOBAL_CONFIG", "candy-crush", "crushftp"},
		// Harness (harness.io) is a CI/CD product with its own CLI, and "harness" is the generic word
		// for the code around a model. Harness² drives OpenCode and Codex, which keep their own names.
		"harness2": {"harness", "Harness", "harness.io", "harness-cli", "harness_cli", "harness-delegate", "harness_ci",
			"agent-harness", "harness3", "harness22", "harness2-runner", "HARNESS2_RUNS_DIR"},
		// Three letters live inside many words, so only the exact spellings are Amp.
		"amp": {"ampere", "amplify", "camp", "example", "timestamp", "champion", "amp_server", "amp-worker", "amps",
			"ampcode.com", "@ampcode/plugin", "@ampcode/sdk", "sourcegraph", "cody", "google_amp", "~/.config/amp"},
		// "kilo" is a unit prefix; only the exact spellings are Kilo Code.
		"kilo_code": {"kilogram", "kilograms", "kilobyte", "kilobytes", "kilometer", "kilometers", "kilowatt", "kilo-"},
		// "zed" sits inside many words and could be a model id; only the exact spellings are Zed's
		// built-in agent. An agent Zed runs over the Agent Client Protocol keeps its own name.
		"zed_agent": {"zedboard", "bzed", "razed", "dozed", "buzzed", "seized", "customized", "zedekiah",
			"zed-coder", "zed-lm", "zed-lm-7b", "zed_industries", "gazed", "zedillo"},
	} {
		for _, name := range names {
			if got := NormalizeHarnessName(name); got == harness {
				t.Errorf("NormalizeHarnessName(%q) = %q; a lookalike must not be reported as that harness", name, got)
			}
		}
	}
}

// Bare "perplexity" names the company and "comet" its browser, whose own assistant is #395's
// question; neither is the perplexity.ai chat surface, so neither becomes perplexity_web.
func TestPerplexityCompanyAndBrowserAreNotTheChatSurface(t *testing.T) {
	for _, name := range []string{"perplexity", "comet"} {
		if got := NormalizeHarnessName(name); got != name {
			t.Errorf("NormalizeHarnessName(%q) = %q, want it unchanged", name, got)
		}
	}
}

func TestEventHarness(t *testing.T) {
	for _, tc := range []struct {
		name, harness, provider, want string
	}{
		{"old Devin Cloud line", "devin", " Devin_Cloud ", HarnessDevinCloud},
		{"Devin CLI line", "devin", "", "devin-cli"},
		{"Devin CLI on another provider", "devin", "github_actions", "devin-cli"},
		{"current Devin Cloud line", "devin_cloud", HarnessDevinCloud, HarnessDevinCloud},
		{"mixed-case unknown", "  SomeAgent ", "", NormalizeHarnessName("SomeAgent")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := &Event{}
			event.Harness.Name = tc.harness
			if tc.provider != "" {
				event.Run = &RunInfo{Provider: tc.provider}
			}
			if got := EventHarness(event); got != tc.want {
				t.Errorf("EventHarness(%q, provider %q) = %q, want %q", tc.harness, tc.provider, got, tc.want)
			}
		})
	}
}
