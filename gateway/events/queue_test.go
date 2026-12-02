package events

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/pipeline"
)

// stalled is a sink that writes nothing until released.
type stalled struct{ release chan struct{} }

func (s stalled) Write(context.Context, []pipeline.Record) error { <-s.release; return nil }
func (stalled) Close() error                                     { return nil }

// A record waiting in a stalled output's queue holds little of its call's text: the call's body
// budget is released by then, so text a queued record held was memory nothing accounted for.
func TestQueuedRecordsDoNotHoldText(t *testing.T) {
	const calls, size = 40, 2 << 20
	a, _ := New(Config{})
	s := stalled{release: make(chan struct{})}
	p := pipeline.New(pipeline.Config{Analyzers: []pipeline.Analyzer{a}, Routes: []pipeline.Route{{Name: "all", Sink: s}}})
	defer func() {
		close(s.release)
		p.Close()
	}()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := range calls {
		prompt := strings.Repeat(string(rune('a'+i%26)), size)
		c := anthropic(fmt.Sprint(i), gateway.PhaseRequest, "", `{"model":"m","messages":[{"role":"user","content":"`+prompt+`"}]}`)
		c.Client.Headers = map[string]string{"x-claude-code-session-id": fmt.Sprint("s", i)}
		p.Handle(context.Background(), c)
	}
	for p.Stats().InFlight > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if grew := int64(after.HeapInuse) - int64(before.HeapInuse); grew > calls*size/2 {
		t.Errorf("%d queued prompts of %d MiB hold %d MiB, want well under their %d MiB", calls, size>>20, grew>>20, calls*size>>20)
	}
}
