package loops_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/loops"
	schema "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func BenchmarkDetect(b *testing.B) {
	for _, size := range []int{1_000, 10_000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			start := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
			commands := [...]string{"go test ./...", `go  test "./..."`, `go test './...'`, `printf "$HOME"`, `go test ./... 2>/tmp/test.log`}
			exit := 1
			reports := make([]schema.Event, size)
			for i := range reports {
				report := schema.Event{
					Timestamp: start.Add(time.Duration(i) * time.Second).Format(time.RFC3339),
					Event:     schema.EventInfo{ID: fmt.Sprint(i), Action: "agent.message"},
					Harness:   schema.HarnessInfo{Name: "claude_code"},
					Session:   &schema.SessionInfo{ID: fmt.Sprint(i % 8), WorkingDirectory: "/repo"},
				}
				if i%4 == 0 {
					report.Event.Action = "command.executed"
					report.Command = &schema.CommandInfo{Command: commands[(i/4)%len(commands)], ExitCode: &exit}
				}
				reports[i] = report
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				loops.Detect(reports, start)
			}
		})
	}
}
