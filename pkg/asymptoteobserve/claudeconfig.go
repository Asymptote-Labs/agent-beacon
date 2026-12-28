package asymptoteobserve

import (
	"os"
	"path/filepath"
	"strings"
)

// ClaudeConfigDir is Claude Code's config directory: a trimmed, non-empty CLAUDE_CONFIG_DIR, as
// Claude Code resolves it, otherwise <home>/.claude. settings.json, skills and projects live under
// it. It is empty when CLAUDE_CONFIG_DIR is unset and home is empty, rather than a relative
// ".claude" that would name a project's directory.
//
// It is shared because the CLI's session collector and the hook adapter must agree on where
// Claude Code's transcript store is: the hooks note transcripts outside it, and the collector
// walks it.
func ClaudeConfigDir(home string) string {
	if dir := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); dir != "" {
		return dir
	}
	if strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".claude")
}

// ClaudeStateFile is Claude Code's user state file, the one `claude mcp add --scope user` writes:
// <home>/.claude.json, or .claude.json inside CLAUDE_CONFIG_DIR when that is set. Unlike the
// config directory's other files it sits beside .claude, not in it, by default. Empty under the
// same condition as ClaudeConfigDir.
func ClaudeStateFile(home string) string {
	if dir := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); dir != "" {
		return filepath.Join(dir, ".claude.json")
	}
	if strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".claude.json")
}

// ClaudeTranscriptInStore reports whether the transcript at path lies in projects, Claude Code's
// transcript store (<config dir>/projects), as written or once symlinks in either are resolved: a
// ~/.claude that links elsewhere names the same files by two paths, and a transcript in the store
// must be read once, by the walk of the store.
func ClaudeTranscriptInStore(projects, path string) bool {
	if projects == "" {
		return false
	}
	if pathWithin(path, projects) {
		return true
	}
	store, err := filepath.EvalSymlinks(projects)
	if err != nil {
		return false
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		dir = filepath.Dir(path)
	}
	return pathWithin(filepath.Join(dir, filepath.Base(path)), store)
}
