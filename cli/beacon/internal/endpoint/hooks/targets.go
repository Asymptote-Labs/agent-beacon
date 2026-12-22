package hooks

import "path/filepath"

// TargetStatus is one hook target's install state in the shape every reader shares. Each runtime
// keeps its own status type, because their files differ (a hooks file, a settings file, a plugin,
// a patch layer), and the CLI, doctor and the dashboard used to translate each of them by hand in
// lists of their own -- which drifted, so a runtime wired into one surface went missing from
// another. Translating once, here, beside the installers, is what keeps them the same list.
type TargetStatus struct {
	Installed bool
	// NeedsReinstall reports managed hooks the runtime will not run as written. Installed stays
	// true so repair rewrites them; State still must not call them configured.
	NeedsReinstall bool
	// Condition names a runtime-specific reason an installed target still does not run Beacon's
	// hooks as written, which repair cannot fix by rewriting them (goose: "disabled" in its
	// settings, "shadowed" by a project plugin). State reports it in place of configured.
	Condition string
	// Path is the file an operator would open to check the install. Runtimes whose install spans
	// several files carry the others in Raw.
	Path       string
	BinaryPath string
	Message    string
	// Raw is the runtime's own status, kept whole for JSON output and for the runtime-specific
	// advice the CLI prints.
	Raw any
}

// State names the install state the way doctor and the dashboard report it.
func (s TargetStatus) State() string {
	switch {
	case s.NeedsReinstall:
		return "needs_reinstall"
	case s.Installed && s.Condition != "":
		return s.Condition
	case s.Installed:
		return "configured"
	default:
		return "not_installed"
	}
}

// Target is one installable hook integration: the name `--harness` resolves to, the label the CLI
// prints, and the three operations, all over the same options.
type Target struct {
	Name  string
	Label string
	// UserScopeOnly marks a target whose installer refuses LevelProject outright, because the
	// runtime registers hooks only from a user-level config. A project-level sweep leaves it out
	// rather than failing on it.
	UserScopeOnly bool
	Install       func(RuntimeOptions) (TargetStatus, error)
	Uninstall     func(RuntimeOptions) (TargetStatus, error)
	Status        func(RuntimeOptions) TargetStatus
	// Path is the file Status reports on at a level, resolved from the environment and the home
	// alone: it reads, runs and follows nothing, so a privileged process may ask it of another
	// account's home (TargetWritesTo). Status, which reads the file with the account's own rights
	// in mind, may not be.
	Path func(Level) (string, error)
}

// Targets lists every hook target, in the order sweeps and repair visit them. Adding a runtime's
// hooks is one row here; install, uninstall, status, doctor and the dashboard all read this list.
func Targets() []Target {
	return targets
}

// LookupTarget returns the target installed under name.
func LookupTarget(name string) (Target, bool) {
	for _, target := range targets {
		if target.Name == name {
			return target, true
		}
	}
	return Target{}, false
}

// TargetNames is Targets' names, in order.
func TargetNames() []string {
	names := make([]string, len(targets))
	for i, target := range targets {
		names[i] = target.Name
	}
	return names
}

var targets = []Target{
	target("claude", "Claude Code hooks", claudeRuntime.configPath, InstallClaude, UninstallClaude, ClaudeHookStatus, func(s ClaudeStatus) TargetStatus {
		return TargetStatus{Installed: s.Installed, NeedsReinstall: s.NeedsReinstall, Path: s.SettingsPath, BinaryPath: s.BinaryPath, Message: s.Message}
	}),
	target("codex", "Codex CLI hooks", codexRuntime.configPath, InstallCodex, UninstallCodex, CodexHookStatus, func(s CodexStatus) TargetStatus {
		return found(s.Installed, s.HooksPath, s.BinaryPath, s.Message)
	}),
	target("cursor", "Cursor hooks", cursorRuntime.configPath, InstallCursor, UninstallCursor, CursorHookStatus, func(s CursorStatus) TargetStatus {
		return found(s.Installed, s.HooksJSONPath, s.BinaryPath, s.Message)
	}),
	checksWindowsShell(target("vscode", "VS Code hooks", vscodeRuntime.configPath, InstallVSCode, UninstallVSCode, VSCodeHookStatus, func(s VSCodeStatus) TargetStatus {
		return found(s.Installed, s.HooksPath, s.BinaryPath, s.Message)
	})),
	target("copilot", "GitHub Copilot CLI hooks", copilotRuntime.configPath, InstallCopilot, UninstallCopilot, CopilotHookStatus, func(s CopilotStatus) TargetStatus {
		return found(s.Installed, s.HooksPath, s.BinaryPath, s.Message)
	}),
	checksWindowsShell(target("factory", "Factory hooks", factoryRuntime.configPath, InstallFactory, UninstallFactory, FactoryHookStatus, func(s FactoryStatus) TargetStatus {
		return found(s.Installed, s.SettingsPath, s.BinaryPath, s.Message)
	})),
	target("opencode", "opencode plugin", opencodeRuntime.configPath, InstallOpenCode, UninstallOpenCode, OpenCodeHookStatus, func(s OpenCodeStatus) TargetStatus {
		return found(s.Installed, s.PluginPath, s.BinaryPath, s.Message)
	}),
	// Kilo Code is built on OpenCode's plugin loader, under its own config directory.
	target("kilo", "Kilo Code plugin", kiloRuntime.configPath, InstallKilo, UninstallKilo, KiloHookStatus, func(s KiloStatus) TargetStatus {
		return found(s.Installed, s.PluginPath, s.BinaryPath, s.Message)
	}),
	checksWindowsShell(target("openhands", "OpenHands hooks", openHandsRuntime.configPath, InstallOpenHands, UninstallOpenHands, OpenHandsHookStatus, func(s OpenHandsStatus) TargetStatus {
		return found(s.Installed, s.HooksPath, s.BinaryPath, s.Message)
	})),
	checksWindowsShell(target("kiro", "Kiro hooks", kiroRuntime.configPath, InstallKiro, UninstallKiro, KiroHookStatus, func(s KiroStatus) TargetStatus {
		return found(s.Installed, s.HooksPath, s.BinaryPath, s.Message)
	})),
	// One row covers the goose CLI and desktop app: both discover plugins from the same
	// .agents/plugins directory.
	target("goose", "goose hooks", gooseRuntime.configPath, InstallGoose, UninstallGoose, GooseHookStatus, func(s GooseStatus) TargetStatus {
		out := found(s.Installed, s.HooksPath, s.BinaryPath, s.Message)
		out.Condition = s.Condition()
		return out
	}),
	// Kimi Code reads one user-level config.toml and has no project-level config mechanism at all:
	// its project-local .kimi-code directory holds a workspace override and an MCP server list,
	// neither of which can register a hook.
	userScopeOnly(target("kimi", "Kimi Code hooks", kimiRuntime.configPath, InstallKimi, UninstallKimi, KimiHookStatus, func(s KimiStatus) TargetStatus {
		return found(s.Installed, s.HooksPath, s.BinaryPath, s.Message)
	})),
	target("cortex", "Cortex Code hooks", cortexRuntime.configPath, InstallCortex, UninstallCortex, CortexHookStatus, func(s CortexStatus) TargetStatus {
		return found(s.Installed, s.HooksPath, s.BinaryPath, s.Message)
	}),
	target("auggie", "Auggie CLI hooks", auggieRuntime.configPath, InstallAuggie, UninstallAuggie, AuggieHookStatus, func(s AuggieStatus) TargetStatus {
		return found(s.Installed, s.SettingsPath, s.BinaryPath, s.Message)
	}),
	// Mistral Vibe reads one user-level $VIBE_HOME/hooks.toml; its installer refuses --level project.
	userScopeOnly(target("vibe", "Mistral Vibe hooks", vibeRuntime.configPath, InstallVibe, UninstallVibe, VibeHookStatus, func(s VibeStatus) TargetStatus {
		return found(s.Installed, s.HooksPath, s.BinaryPath, s.Message)
	})),
	// Junie ignores the hooks in a project's .junie/config.json as untrusted.
	userScopeOnly(target("junie", "Junie CLI hooks", junieRuntime.configPath, InstallJunie, UninstallJunie, JunieHookStatus, func(s JunieStatus) TargetStatus {
		return found(s.Installed, s.ConfigPath, s.BinaryPath, s.Message)
	})),
	// Crush's project crush.json lives in the repository; Beacon writes only the user file. Stale
	// and modified entries still count as installed, so repair rewrites them; the state that says
	// which rides along in Raw.
	userScopeOnly(target("crush", "Crush hooks", crushConfigPath, InstallCrush, UninstallCrush, CrushHookStatus, func(s CrushStatus) TargetStatus {
		return found(s.Installed, s.ConfigPath, s.BinaryPath, s.Message)
	})),
	// DeepSeek Harness composes its plugin tree from the Harness home, so there is nowhere in a
	// repository to mount a hook bridge from. Path is the hooks file, the one a person would open;
	// the patch file that mounts the bridge at it rides along in Raw.
	checksWindowsShell(userScopeOnly(target("dsh", "DeepSeek Harness hooks", dshRuntime.configPath, InstallDsh, UninstallDsh, DshHookStatus, func(s DshStatus) TargetStatus {
		return found(s.Installed, s.HooksPath, s.BinaryPath, s.Message)
	}))),
	target("cline", "Cline plugin", clineRuntime.configPath, InstallCline, UninstallCline, ClineHookStatus, func(s ClineStatus) TargetStatus {
		return found(s.Installed, s.PluginPath, s.BinaryPath, s.Message)
	}),
	target("pi", "Pi extension", piRuntime.configPath, InstallPi, UninstallPi, PiHookStatus, func(s PiStatus) TargetStatus {
		return found(s.Installed, s.ExtensionPath, s.BinaryPath, s.Message)
	}),
	target("omp", "Oh My Pi extension", ompRuntime.configPath, InstallOmp, UninstallOmp, OmpHookStatus, func(s OmpStatus) TargetStatus {
		return TargetStatus{Installed: s.Installed, NeedsReinstall: s.NeedsReinstall, Path: s.ExtensionPath, BinaryPath: s.BinaryPath, Message: s.Message}
	}),
	target("prime", "Prime Agent extension", primeRuntime.configPath, InstallPrime, UninstallPrime, PrimeHookStatus, func(s PrimeStatus) TargetStatus {
		return found(s.Installed, s.ExtensionPath, s.BinaryPath, s.Message)
	}),
	target("omo", "Senpi extension", omoRuntime.configPath, InstallOmo, UninstallOmo, OmoHookStatus, func(s OmoStatus) TargetStatus {
		return found(s.Installed, s.ExtensionPath, s.BinaryPath, s.Message)
	}),
	target("amp", "Amp plugin", ampRuntime.configPath, InstallAmp, UninstallAmp, AmpHookStatus, func(s AmpStatus) TargetStatus {
		return found(s.Installed, s.PluginPath, s.BinaryPath, s.Message)
	}),
	target("openclaw", "OpenClaw plugin", openClawStatusDir, InstallOpenClaw, UninstallOpenClaw, OpenClawHookStatus, func(s OpenClawStatus) TargetStatus {
		return found(s.Installed, s.PluginPath, s.BinaryPath, s.Message)
	}),
	target("grok", "Grok hooks", grokRuntime.configPath, InstallGrok, UninstallGrok, GrokHookStatus, func(s GrokStatus) TargetStatus {
		return found(s.Installed, s.HooksPath, s.BinaryPath, s.Message)
	}),
	checksWindowsShell(target("qwen", "Qwen Code hooks", qwenRuntime.configPath, InstallQwen, UninstallQwen, QwenHookStatus, func(s QwenStatus) TargetStatus {
		return found(s.Installed, s.SettingsPath, s.BinaryPath, s.Message)
	})),
	// Muse's project .muse/hooks.json is ignored by the shipping build. Path is the hooks file
	// Beacon owns; the settings.json key that makes Muse read it rides along in Raw.
	userScopeOnly(target("muse", "Muse Code hooks", museRuntime.configPath, InstallMuse, UninstallMuse, MuseHookStatus, func(s MuseStatus) TargetStatus {
		return found(s.Installed, s.HooksPath, s.BinaryPath, s.Message)
	})),
	// Hermes has no project config at all.
	userScopeOnly(target("hermes", "Hermes Agent hooks", hermesRuntime.configPath, InstallHermes, UninstallHermes, HermesHookStatus, func(s HermesStatus) TargetStatus {
		return found(s.Installed, s.ConfigPath, s.BinaryPath, s.Message)
	})),
	checksWindowsShell(target("devin-cli", "Devin CLI hooks", devinRuntime.configPath, InstallDevin, UninstallDevin, DevinHookStatus, devinTargetStatus), "devin"),
	checksWindowsShell(target("devin-desktop", "Devin Desktop hooks", devinDesktopRuntime.configPath, InstallDevinDesktop, UninstallDevinDesktop, DevinDesktopHookStatus, devinTargetStatus)),
	target("antigravity", "Antigravity hooks", antigravityRuntime.configPath, InstallAntigravity, UninstallAntigravity, AntigravityHookStatus, func(s AntigravityStatus) TargetStatus {
		return TargetStatus{Installed: s.Installed, NeedsReinstall: s.NeedsReinstall, Path: s.ConfigPath, BinaryPath: s.BinaryPath, Message: s.Message}
	}),
}

// openClawStatusDir is the directory OpenClaw's status reports on: the plugin is the entry and the
// two manifests beside it.
func openClawStatusDir(level Level) (string, error) {
	entry, err := openClawRuntime.configPath(level)
	if err != nil || entry == "" {
		return "", err
	}
	return filepath.Dir(entry), nil
}

func devinTargetStatus(s DevinStatus) TargetStatus {
	return found(s.Installed, s.ConfigPath, s.BinaryPath, s.Message)
}

func found(installed bool, path, binaryPath, message string) TargetStatus {
	return TargetStatus{Installed: installed, Path: path, BinaryPath: binaryPath, Message: message}
}

func userScopeOnly(t Target) Target {
	t.UserScopeOnly = true
	return t
}

// target adapts one runtime's installer functions to the table's shape. Every runtime's options
// type has RuntimeOptions' fields, so the table passes one value to all of them.
func target[O ~struct {
	Level    Level
	LogPath  string
	UserMode bool
}, S any](name, label string, path func(Level) (string, error), install, uninstall func(O) (S, error), status func(O) S, view func(S) TargetStatus) Target {
	result := func(s S) TargetStatus {
		out := view(s)
		out.Raw = s
		return out
	}
	change := func(op func(O) (S, error)) func(RuntimeOptions) (TargetStatus, error) {
		return func(opts RuntimeOptions) (TargetStatus, error) {
			s, err := op(O(opts))
			if err != nil {
				return TargetStatus{}, err
			}
			return result(s), nil
		}
	}
	return Target{
		Name:      name,
		Label:     label,
		Install:   change(install),
		Uninstall: change(uninstall),
		Status:    func(opts RuntimeOptions) TargetStatus { return result(status(O(opts))) },
		Path:      path,
	}
}
