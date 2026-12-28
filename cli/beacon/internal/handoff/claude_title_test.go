package handoff

import (
	"path/filepath"
	"strings"
	"testing"
)

// claudeTitleSession writes a Claude Code transcript without an index entry, as current Claude Code
// leaves them, from the given lines.
func claudeTitleSession(t *testing.T, f storeFixture, id string, lines ...map[string]interface{}) {
	t.Helper()
	var text strings.Builder
	for _, line := range lines {
		text.WriteString(jsonLine(t, line))
	}
	writeFixture(t, filepath.Join(f.dirs[HarnessClaude], "-work-titles", id+".jsonl"), text.String())
}

func claudeUser(id, text string, extra map[string]interface{}) map[string]interface{} {
	line := map[string]interface{}{
		"type": "user", "sessionId": id, "cwd": "/work/titles", "gitBranch": "main",
		"message": map[string]interface{}{"role": "user", "content": text},
	}
	for k, v := range extra {
		line[k] = v
	}
	return line
}

// A Claude Code session is listed under the name Claude Code's own list shows: the one the person
// gave it with /rename, else the one Claude Code generated, the latest of each. A session that was
// continued from another starts with Claude Code's summary of it, which is not a prompt anyone
// typed, so its title is the first prompt after it.
func TestClaudeSessionTitles(t *testing.T) {
	f, sources := fixtureSources(t)
	claudeTitleSession(t, f, "renamed",
		claudeUser("renamed", "fix the build", nil),
		map[string]interface{}{"type": "ai-title", "aiTitle": "Fix the build", "sessionId": "renamed"},
		map[string]interface{}{"type": "custom-title", "customTitle": "Old name", "sessionId": "renamed"},
		map[string]interface{}{"type": "custom-title", "customTitle": "Release blockers", "sessionId": "renamed"},
		map[string]interface{}{"type": "ai-title", "aiTitle": "Build fixes", "sessionId": "renamed"},
	)
	claudeTitleSession(t, f, "generated",
		claudeUser("generated", "<local-command-caveat>Caveat: the messages below</local-command-caveat>", nil),
		claudeUser("generated", "why is the cache cold", nil),
		map[string]interface{}{"type": "ai-title", "aiTitle": "Cold cache", "sessionId": "generated"},
		map[string]interface{}{"type": "ai-title", "aiTitle": "Cold cache after deploy", "sessionId": "generated"},
	)
	claudeTitleSession(t, f, "continued",
		claudeUser("continued", "This session is being continued from a previous conversation that ran out of context.",
			map[string]interface{}{"isCompactSummary": true, "isVisibleInTranscriptOnly": true}),
		claudeUser("continued", "now ship the docs", nil),
	)
	// Claude Code appends the current title again near the end, past anything a head read reaches.
	long := []map[string]interface{}{claudeUser("long", "start the migration", nil)}
	for range 80 {
		long = append(long, map[string]interface{}{"type": "assistant", "sessionId": "long",
			"message": map[string]interface{}{"role": "assistant", "content": strings.Repeat("x", 4096)}})
	}
	long = append(long, map[string]interface{}{"type": "custom-title", "customTitle": "Schema migration", "sessionId": "long"})
	claudeTitleSession(t, f, "long", long...)

	// A /rename early in a long session is still its name when only a generated title follows.
	renamedEarly := []map[string]interface{}{
		claudeUser("renamed-early", "plan the release", nil),
		{"type": "custom-title", "customTitle": "Release plan", "sessionId": "renamed-early"},
	}
	for range 80 {
		renamedEarly = append(renamedEarly, map[string]interface{}{"type": "assistant", "sessionId": "renamed-early",
			"message": map[string]interface{}{"role": "assistant", "content": strings.Repeat("y", 4096)}})
	}
	renamedEarly = append(renamedEarly, map[string]interface{}{"type": "ai-title", "aiTitle": "Release planning", "sessionId": "renamed-early"})
	claudeTitleSession(t, f, "renamed-early", renamedEarly...)

	sessions, err := List(sources, Filter{Harness: HarnessClaude})
	if err != nil {
		t.Fatal(err)
	}
	titles := map[string]string{}
	for _, s := range sessions {
		titles[s.ID] = s.Title
	}
	want := map[string]string{
		"renamed":       "Release blockers",
		"generated":     "Cold cache after deploy",
		"continued":     "now ship the docs",
		"long":          "Schema migration",
		"renamed-early": "Release plan",
		"claude-sess-1": "Add a health endpoint", // the index summary, as before
	}
	for id, title := range want {
		if titles[id] != title {
			t.Errorf("%s: title %q, want %q", id, titles[id], title)
		}
	}
}
