package learning

import (
	"errors"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// retrievalEvent is the result record of one tool call, as a capture path writes it.
func retrievalEvent(id, at, session, action, method, server, tool, toolName string, result interface{}) asymptoteobserve.Event {
	event := asymptoteobserve.Event{
		Timestamp: at,
		Event:     asymptoteobserve.EventInfo{ID: id, Kind: "agent_runtime", Action: action},
		Harness:   asymptoteobserve.HarnessInfo{Name: "claude_code", CollectionMethod: method},
		GenAI:     &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Name: toolName, Call: &asymptoteobserve.GenAIToolCallInfo{Result: result}}},
	}
	if session != "" {
		event.Session = &asymptoteobserve.SessionInfo{ID: session}
	}
	if server != "" || tool != "" {
		event.MCP = &asymptoteobserve.MCPInfo{Server: server, Tool: tool}
	}
	return event
}

func streamOf(events ...asymptoteobserve.Event) func(func(asymptoteobserve.Event) error) error {
	return func(fn func(asymptoteobserve.Event) error) error {
		for _, event := range events {
			if err := fn(event); err != nil {
				return err
			}
		}
		return nil
	}
}

func TestCountMemoryRetrievals(t *testing.T) {
	const (
		current  = "memory_aabbcc"
		previous = "memory_112233"
		hook     = asymptoteobserve.CollectionMethodHook
		invoked  = asymptoteobserve.ActionMCPToolInvoked
	)
	got := func(object map[string]interface{}) interface{} { return object }
	failed := false
	failedCall := retrievalEvent("n9", "2026-12-10T00:00:00Z", "s12", invoked, hook, "beacon", "get_memory", "", current)
	failedCall.MCP.Success = &failed
	events := []asymptoteobserve.Event{
		// get_memory through a hook: the tool's JSON object.
		retrievalEvent("e1", "2026-12-01T10:00:00Z", "s1", invoked, hook, "beacon", "get_memory", "mcp__beacon__get_memory",
			got(map[string]interface{}{"id": current, "title": "Run make build-hooks-current first"})),
		// The same session searching again counts once.
		retrievalEvent("e2", "2026-12-01T10:05:00Z", "s1", invoked, hook, "beacon", "search_memory", "mcp__beacon__search_memory",
			got(map[string]interface{}{"memories": []interface{}{map[string]interface{}{"id": current}}, "returned": 1})),
		// A session-store read names the tool only: MCP content blocks whose text is the JSON.
		retrievalEvent("e3", "2026-12-03T08:00:00Z", "s2", "tool.completed", asymptoteobserve.CollectionMethodPoll, "", "", "mcp__local-memory__get_memory_context",
			[]interface{}{map[string]interface{}{"type": "text", "text": `{"context":[{"id":"` + current + `"}],"returned":1}`}}),
		// An earlier version of the memory, read before it was edited.
		retrievalEvent("e4", "2026-11-20T09:00:00Z", "s3", invoked, hook, "beacon", "get_memory", "", previous),
		// A successful result kept as JSON text counts like the object.
		retrievalEvent("e6", "2026-11-22T09:00:00Z", "s17", invoked, asymptoteobserve.CollectionMethodPoll, "beacon", "get_memory_context", "", `{"ids":["`+current+`"],"context":[]}`),
		// Runtimes that keep a server prefix on the tool: Junie's recorded mcp.tool, Gemini CLI's
		// name with no MCP block, Cursor, OpenClaw and Vibe.
		retrievalEvent("e7", "2026-11-23T09:00:00Z", "s18", invoked, hook, "", "beacon_search_memory", "mcp_beacon_search_memory", `{"ids":["`+current+`"],"memories":[]}`),
		retrievalEvent("e8", "2026-11-23T09:00:00Z", "s19", "tool.completed", asymptoteobserve.CollectionMethodPoll, "", "", "mcp_beacon_get_memory", got(map[string]interface{}{"id": current})),
		retrievalEvent("e9", "2026-11-23T09:00:00Z", "s20", invoked, hook, "", "", "MCP:get_memory", got(map[string]interface{}{"id": current})),
		retrievalEvent("e10", "2026-11-23T09:00:00Z", "s21", invoked, hook, "", "", "beacon__get_memory_context", got(map[string]interface{}{"ids": []interface{}{current}})),
		retrievalEvent("e11", "2026-11-23T09:00:00Z", "s22", invoked, hook, "", "", "beacon.get_memory", got(map[string]interface{}{"id": current})),
		// A record without a session counts as its own.
		retrievalEvent("e5", "2026-11-21T09:00:00Z", "", invoked, hook, "beacon", "get_memory", "", current),

		// None of the following is a retrieval.
		// A failed call, flagged by MCP.
		retrievalEvent("n1", "2026-12-10T00:00:00Z", "s4", invoked, hook, "beacon", "get_memory", "",
			got(map[string]interface{}{"isError": true, "content": []interface{}{map[string]interface{}{"type": "text", "text": "memory not found: " + current}}})),
		// A failed call recorded with the server's error as a plain string (a Codex rollout).
		retrievalEvent("n8", "2026-12-10T00:00:00Z", "s11", invoked, asymptoteobserve.CollectionMethodPoll, "beacon", "get_memory", "", "memory not found: "+current),
		// The same error kept as JSON text: string-encoded content blocks, a string-encoded
		// CallToolResult without and with its error flag, and wrapped in the runtime's own words.
		retrievalEvent("n10", "2026-12-10T00:00:00Z", "s13", invoked, asymptoteobserve.CollectionMethodPoll, "beacon", "get_memory", "", `[{"type":"text","text":"memory not found: `+current+`"}]`),
		retrievalEvent("n11", "2026-12-10T00:00:00Z", "s14", invoked, asymptoteobserve.CollectionMethodPoll, "beacon", "get_memory", "", `{"content":[{"type":"text","text":"memory not found: `+current+`"}]}`),
		retrievalEvent("n12", "2026-12-10T00:00:00Z", "s15", invoked, asymptoteobserve.CollectionMethodPoll, "beacon", "get_memory", "", `{"isError":true,"content":[{"type":"text","text":"`+current+`"}]}`),
		retrievalEvent("n13", "2026-12-10T00:00:00Z", "s16", invoked, asymptoteobserve.CollectionMethodPoll, "beacon", "get_memory", "", "tool call failed: memory not found: "+current),
		// Another memory whose body names this one, fetched alone and in a search.
		retrievalEvent("n14", "2026-12-10T00:00:00Z", "s23", invoked, hook, "beacon", "get_memory", "",
			got(map[string]interface{}{"id": "memory_ffffff", "body": "Replaces " + current + "."})),
		retrievalEvent("n15", "2026-12-10T00:00:00Z", "s24", invoked, hook, "beacon", "search_memory", "",
			[]interface{}{map[string]interface{}{"type": "text", "text": `{"ids":["memory_ffffff"],"memories":[{"id":"memory_ffffff","body":"Replaces ` + current + `."}]}`}}),
		// Names that only end like a memory tool, with no separator before it.
		retrievalEvent("n16", "2026-12-10T00:00:00Z", "s25", invoked, hook, "", "forget_memory", "", current),
		retrievalEvent("n17", "2026-12-10T00:00:00Z", "s26", invoked, hook, "", "beaconget_memory", "", current),
		// A call the producer reported as failed.
		failedCall,
		// A gateway's copy of a result the endpoint also records.
		retrievalEvent("n2", "2026-12-10T00:00:00Z", "s5", invoked, asymptoteobserve.CollectionMethodGateway, "beacon", "get_memory", "", current),
		// Another memory whose ID starts with this one's.
		retrievalEvent("n3", "2026-12-10T00:00:00Z", "s6", invoked, hook, "beacon", "search_memory", "", `[{"id":"`+current+`dd"}]`),
		// Another tool whose output mentions the ID.
		retrievalEvent("n4", "2026-12-10T00:00:00Z", "s7", invoked, hook, "github", "get_issue", "", "see "+current),
		retrievalEvent("n5", "2026-12-10T00:00:00Z", "s8", "tool.completed", hook, "", "", "Bash", "beacon memory show "+current),
		// The call announced before it ran.
		retrievalEvent("n6", "2026-12-10T00:00:00Z", "s9", "tool.invoked", hook, "beacon", "get_memory", "", current),
		// A runtime that records no result.
		retrievalEvent("n7", "2026-12-10T00:00:00Z", "s10", invoked, hook, "beacon", "get_memory", "", nil),
	}
	retrieval, err := CountMemoryRetrievals([]string{current, previous}, streamOf(events...))
	if err != nil {
		t.Fatal(err)
	}
	want := MemoryRetrieval{Sessions: 10, LastRetrievedAt: "2026-12-03T08:00:00Z"}
	if retrieval != want {
		t.Fatalf("retrieval = %#v, want %#v", retrieval, want)
	}

	// Only the current version: the read of the earlier one drops out.
	retrieval, err = CountMemoryRetrievals([]string{current}, streamOf(events...))
	if err != nil {
		t.Fatal(err)
	}
	if want := (MemoryRetrieval{Sessions: 9, LastRetrievedAt: "2026-12-03T08:00:00Z"}); retrieval != want {
		t.Fatalf("current only: retrieval = %#v, want %#v", retrieval, want)
	}
}

func TestCountMemoryRetrievalsNoneAndErrors(t *testing.T) {
	retrieval, err := CountMemoryRetrievals([]string{"memory_aabbcc"}, streamOf())
	if err != nil || retrieval != (MemoryRetrieval{}) {
		t.Fatalf("empty log: %#v, %v", retrieval, err)
	}
	called := false
	retrieval, err = CountMemoryRetrievals([]string{" "}, func(func(asymptoteobserve.Event) error) error {
		called = true
		return nil
	})
	if err != nil || called || retrieval != (MemoryRetrieval{}) {
		t.Fatalf("no IDs: %#v, %v, read the log %v", retrieval, err, called)
	}
	failure := errors.New("log unreadable")
	if _, err := CountMemoryRetrievals([]string{"memory_aabbcc"}, func(func(asymptoteobserve.Event) error) error { return failure }); !errors.Is(err, failure) {
		t.Fatalf("err = %v, want %v", err, failure)
	}
}

func TestContainsRetrievedID(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"memory_ab", true},
		{`{"id":"memory_ab"}`, true},
		{"memory_abc", false},
		{"xmemory_ab", false},
		{"memory_abc memory_ab", true},
		{"memory_ab-2", false},
		{"", false},
		{"memory not found: memory_ab", false},
		{"Error: memory not found: memory_ab", false},
		{"memory not found: memory_xy; returned memory_ab", true},
	} {
		if got := containsRetrievedID(tc.text, "memory_ab"); got != tc.want {
			t.Errorf("containsRetrievedID(%q) = %v, want %v", tc.text, got, tc.want)
		}
	}
}
