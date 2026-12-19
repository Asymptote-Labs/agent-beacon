//go:build !windows

package hookcmd

// CodexManagedHooksPath is the hooks file of Codex's system configuration layer: the hooks.json in
// the folder of /etc/codex/config.toml. Codex reads it whether or not config.toml exists and treats
// every hook in it as managed, so it runs without the trust review a person's own hooks.json gets,
// and a person cannot turn it off.
func CodexManagedHooksPath() string { return "/etc/codex/hooks.json" }

// CodexRequirementsPath is the requirements.toml of Codex's system configuration layer, whose
// requirements a person's config.toml and `-c` overrides cannot change.
func CodexRequirementsPath() string { return "/etc/codex/requirements.toml" }
