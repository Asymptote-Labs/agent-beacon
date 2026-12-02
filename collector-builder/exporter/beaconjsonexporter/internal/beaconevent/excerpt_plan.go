package beaconevent

import (
	"errors"
	"io/fs"
	"sync"
	"sync/atomic"

	"go.uber.org/zap"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// WatchExcerptPlan is what a component that searches cut texts with excerpts does as it starts:
// it reads the excerpt plan the component was configured with and logs a plan it cannot use, then
// and each time the plan file changes into one it cannot, until stop is called.
//
// A collector runs several such components on the same plan (the claude_api_body processor and
// each signal's beaconjson exporter), so a plan is watched once a process for each path, through
// the Excerpter of one component watching it, and each change into a plan they cannot use is
// logged once, on the logger of a component still watching. When the components of that
// Excerpter stop, another one still watching takes the watch over; it ends when the last stops.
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
	path := excerpts.PlanPath
	planWatches.mu.Lock()
	w := planWatches.byPath[path]
	if w == nil {
		w = &planWatch{members: map[*asymptoteobserve.Excerpter]int{}}
		planWatches.byPath[path] = w
	}
	token := &logger
	w.loggers = append(w.loggers, token)
	w.members[excerpts]++
	start := w.reporter == nil
	if start {
		w.reporter = excerpts
	}
	planWatches.mu.Unlock()
	if start {
		w.watch(excerpts, true)
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			var stopReports func()
			var next *asymptoteobserve.Excerpter
			planWatches.mu.Lock()
			w.loggers = removeLogger(w.loggers, token)
			if w.members[excerpts]--; w.members[excerpts] == 0 {
				delete(w.members, excerpts)
				if w.reporter == excerpts {
					stopReports, w.stop, w.reporter = w.stop, nil, nil
					for other := range w.members {
						next, w.reporter = other, other
						break
					}
				}
			}
			if len(w.loggers) == 0 && planWatches.byPath[path] == w {
				delete(planWatches.byPath, path)
			}
			planWatches.mu.Unlock()
			if stopReports != nil {
				stopReports()
			}
			if next != nil {
				w.watch(next, false)
			}
		})
	}
}

// planWatches are the plans this process watches, by path.
var planWatches = struct {
	mu     sync.Mutex
	byPath map[string]*planWatch
}{byPath: map[string]*planWatch{}}

// planWatch is one plan's watch: the loggers of the components watching it, in the order they
// started; the Excerpters they search with, and how many of them use each; and the one whose
// reports are logged, and what ends them.
type planWatch struct {
	loggers  []**zap.Logger
	members  map[*asymptoteobserve.Excerpter]int
	reporter *asymptoteobserve.Excerpter
	stop     func()
}

// watch logs what excerpts reports from now on. A watch that starts reads the plan, and logs a
// plan it cannot use; one taken over from another Excerpter does not log again the failure that
// one already logged.
func (w *planWatch) watch(excerpts *asymptoteobserve.Excerpter, start bool) {
	var takingOver atomic.Bool
	takingOver.Store(!start)
	stopReports := excerpts.ReportPlanErrors(func(err error) {
		if !takingOver.Load() {
			w.report(err)
		}
	})
	takingOver.Store(false)
	if start {
		_ = excerpts.Load() // what it finds, the report above logs
	}
	planWatches.mu.Lock()
	if w.reporter == excerpts && w.stop == nil {
		w.stop, stopReports = stopReports, nil
	}
	planWatches.mu.Unlock()
	if stopReports != nil {
		stopReports() // the components on it stopped while it was starting
	}
}

// report logs err on the logger of the first component still watching.
func (w *planWatch) report(err error) {
	planWatches.mu.Lock()
	var logger *zap.Logger
	if len(w.loggers) > 0 {
		logger = *w.loggers[0]
	}
	planWatches.mu.Unlock()
	if logger == nil {
		return
	}
	if errors.Is(err, fs.ErrNotExist) {
		logger.Warn("excerpt_plan is not written yet; cut texts are searched with the plan of the rules built into Beacon until it is", zap.Error(err))
		return
	}
	logger.Error("excerpt_plan cannot be used; cut texts are searched with the plan of the rules built into Beacon until it changes", zap.Error(err))
}

func removeLogger(loggers []**zap.Logger, token **zap.Logger) []**zap.Logger {
	for i, l := range loggers {
		if l == token {
			return append(loggers[:i:i], loggers[i+1:]...)
		}
	}
	return loggers
}
