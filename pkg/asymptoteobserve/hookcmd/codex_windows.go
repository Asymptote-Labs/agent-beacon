package hookcmd

// CodexManagedHooksPath is "" on Windows, where Beacon installs only a person's own Codex hooks.
// Managed hooks are written on macOS and Linux, where Codex runs a hook through the person's
// POSIX shell as Beacon's other hook commands are quoted for.
func CodexManagedHooksPath() string { return "" }
