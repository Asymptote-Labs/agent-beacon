package beaconevent

import (
	"os"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

// The components a collector runs on one plan (the processor and each signal's exporter) log a
// plan they cannot use once between them, on the logger of one still running, and nothing once
// they have all stopped.
func TestAPlanIsWatchedOnceForEveryComponentOnIt(t *testing.T) {
	path := textscan.PlanPath(t.TempDir())
	core, logs := observer.New(zap.InfoLevel)
	processor, exporter := zap.New(core).Named("processor"), zap.New(core).Named("exporter")
	// Excerpters of different budgets share the plan file, as the processor's and the gateway's do.
	stopProcessor := WatchExcerptPlan(&asymptoteobserve.Excerpter{PlanPath: path, Budget: 1}, processor)
	x := &asymptoteobserve.Excerpter{PlanPath: path, Budget: 2}
	stopExporter := WatchExcerptPlan(x, exporter)
	if warned := logs.FilterLevelExact(zapcore.WarnLevel).Len(); warned != 1 {
		t.Fatalf("%d warnings for a plan not written yet, want 1: %v", warned, logs.All())
	}

	stopProcessor()
	if err := os.WriteFile(path, []byte(`{"version": 99}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = x.Load()
	refused := logs.FilterLevelExact(zapcore.ErrorLevel).All()
	if len(refused) != 1 || refused[0].LoggerName != "exporter" {
		t.Fatalf("errors %v, want one on the component still running", refused)
	}

	stopExporter()
	if err := os.WriteFile(path, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = x.Load()
	if n := logs.FilterLevelExact(zapcore.ErrorLevel).Len(); n != 1 {
		t.Fatalf("%d errors logged after every component stopped, want still 1", n)
	}
}
