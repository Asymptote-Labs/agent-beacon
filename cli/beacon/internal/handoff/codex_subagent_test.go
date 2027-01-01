package handoff

import (
	"path/filepath"
	"testing"
	"time"
)

// A Codex thread another thread spawned is a subagent: listed only on request, with its own
// directory and the thread that spawned it. Codex writes its session_meta source as an object,
// which once made the line unreadable and left the thread listed as top-level with no directory.
func TestCodexSubagentThreadIsListedAsSubagent(t *testing.T) {
	f, sources := fixtureSources(t)
	child := filepath.Join(f.dirs[HarnessCodex], "sessions", "2026", "09", "21", "rollout-2026-09-21T09-05-00-codex-child-1.jsonl")
	writeFixture(t, child, jsonLine(t, map[string]interface{}{
		"timestamp": "2026-09-21T09:05:00.000Z", "type": "session_meta",
		"payload": map[string]interface{}{
			"id": "codex-child-1", "session_id": "codex-thread-1", "forked_from_id": "codex-thread-1",
			"cwd": "/work/web", "originator": "codex_exec", "thread_source": "subagent",
			"source": map[string]interface{}{"subagent": map[string]interface{}{"thread_spawn": map[string]interface{}{
				"parent_thread_id": "codex-thread-1", "depth": 1, "agent_nickname": "Hubble",
			}}},
		},
	}))
	setModTime(t, child, codexUpdated.Add(time.Minute))

	top, err := List(sources, Filter{Harness: HarnessCodex})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range top {
		if s.ID == "codex-child-1" {
			t.Fatalf("subagent thread listed without --subagents: %+v", s)
		}
	}
	all, err := List(sources, Filter{Harness: HarnessCodex, IncludeSubagents: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		if s.ID == "codex-child-1" {
			if !s.Subagent || s.ParentID != "codex-thread-1" || s.Directory != "/work/web" {
				t.Fatalf("subagent thread = %+v", s)
			}
			return
		}
	}
	t.Fatalf("subagent thread not listed with IncludeSubagents: %v", sessionKeys(all))
}
