package beaconevent

import (
	"errors"
	"io/fs"

	"go.uber.org/zap"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// WatchExcerptPlan is what a component that searches cut texts with excerpts does as it starts:
// it reads the excerpt plan the component was configured with and logs, on logger, a plan it
// cannot use, then and each time the plan file changes into one it cannot, until stop is called.
//
// The component still starts. Its excerpt_plan is not set by a person: `beacon endpoint install`
// renders the rules store's plan path, which may not be written yet, and the CLI writes the file,
// possibly as a newer Beacon than this collector. The plan decides only what is searched past a
// writer's cut; without it the plan of the rules built into Beacon is used, which every event's
// excerpt_scan.plan names, and refusing to start would stop every event the collector receives.
func WatchExcerptPlan(excerpts *asymptoteobserve.Excerpter, logger *zap.Logger) (stop func()) {
	if excerpts == nil || excerpts.PlanPath == "" || logger == nil {
		return func() {}
	}
	stop = excerpts.ReportPlanErrors(func(err error) {
		if errors.Is(err, fs.ErrNotExist) {
			logger.Warn("excerpt_plan is not written yet; cut texts are searched with the plan of the rules built into Beacon until it is", zap.Error(err))
			return
		}
		logger.Error("excerpt_plan cannot be used; cut texts are searched with the plan of the rules built into Beacon until it changes", zap.Error(err))
	})
	_ = excerpts.Load() // what it finds, the report above logs
	return stop
}
