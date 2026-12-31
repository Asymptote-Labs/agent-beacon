package beaconjsonexporter

import (
	"context"
	"fmt"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/beaconevent"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type beaconExporter struct {
	cfg       *Config
	writer    jsonlWriter
	logger    *zap.Logger
	converter beaconevent.Converter
	// listings keeps each MCP tool, system prompt section and tool definition once per session out
	// of the copy Claude Code sends with every model request.
	listings *beaconevent.ContextListings
	// codexSurfaces remembers which Codex surface each conversation runs in. It is shared with
	// the other signals' exporters built from this config, so a usage span that doesn't name its
	// surface gets the one its conversation's logs did.
	codexSurfaces        *beaconevent.CodexSurfaces
	releaseCodexSurfaces func()
	// stopCodexRelease ends the loop start runs; codexReleaseDone closes once it has.
	stopCodexRelease chan struct{}
	codexReleaseDone chan struct{}
	// stopPlanReports ends the reports of an excerpt plan this exporter cannot use (start).
	stopPlanReports func()
}

// codexReleaseEvery is how often the exporter writes the Codex records whose wait for their
// conversation's logs has run out, so they reach the log on time when no batch arrives to carry
// them.
var codexReleaseEvery = time.Second

// codexClock is the time the Codex hold runs on; tests move it.
var codexClock = time.Now

func newExporter(raw component.Config, set exporter.Settings) (*beaconExporter, error) {
	cfg, ok := raw.(*Config)
	if !ok {
		return nil, fmt.Errorf("unexpected config type %T", raw)
	}
	if cfg.MaxEventBytes == 0 {
		cfg.MaxEventBytes = asymptoteobserve.DefaultMaxEventBytes
	}
	if cfg.RotateBytes <= 0 {
		cfg.RotateBytes = defaultRotateBytes
	}
	if cfg.RotateArchives <= 0 {
		cfg.RotateArchives = defaultRotateArchives
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	var deidentifierFunc func() *asymptoteobserve.Deidentifier
	if cfg.DeidentifyConfig != "" {
		deidPath := cfg.DeidentifyConfig
		logger := set.Logger
		deidentifierFunc = func() *asymptoteobserve.Deidentifier {
			return asymptoteobserve.DeidentifierForConfigWithWarn(deidPath, func(err error) {
				if logger != nil {
					logger.Warn("deidentify config has invalid custom rules; falling back to built-in and valid rules",
						zap.String("path", deidPath), zap.Error(err))
				}
			})
		}
		// Warm the cache once at startup so any existing invalid custom rule is warned immediately.
		_ = deidentifierFunc()
	}
	codexSurfaces, release := beaconevent.AcquireCodexSurfaces(cfg)
	excerpts := asymptoteobserve.ExcerptsFor(cfg.ExcerptPlan, asymptoteobserve.BackgroundExcerptBudget)
	return &beaconExporter{
		cfg: cfg,
		writer: jsonlWriter{
			path:           cfg.Path,
			rotateBytes:    cfg.RotateBytes,
			rotateArchives: cfg.RotateArchives,
			lines: beaconevent.LineWriter{
				MaxEventBytes:    cfg.MaxEventBytes,
				RedactSecrets:    cfg.RedactSecrets,
				Excerpts:         excerpts,
				DeidentifierFunc: deidentifierFunc,
				Sequence:         &asymptoteobserve.Sequencer{},
				AgentVersion:     set.BuildInfo.Version,
			},
		},
		logger:               set.Logger,
		listings:             &beaconevent.ContextListings{},
		codexSurfaces:        codexSurfaces,
		releaseCodexSurfaces: release,
		converter: beaconevent.NewConverter(beaconevent.Options{
			IncludeRuntimeMetrics: cfg.IncludeRuntimeMetrics,
			IncludeCodexSpans:     cfg.IncludeCodexSpans,
			CaptureModelContext:   cfg.CaptureModelContext,
			PeerUser:              cfg.PeerUser,
			CodexSurfaces:         codexSurfaces,
			Excerpts:              excerpts,
		}),
	}, nil
}

// lifecycle is the start and shutdown every signal's exporter runs.
func (e *beaconExporter) lifecycle() []exporterhelper.Option {
	return []exporterhelper.Option{exporterhelper.WithStart(e.start), exporterhelper.WithShutdown(e.shutdown)}
}

// start logs an excerpt plan the exporter cannot use (beaconevent.WatchExcerptPlan), now and when
// it changes, and runs the loop that writes Codex records once their wait runs out.
func (e *beaconExporter) start(context.Context, component.Host) error {
	e.stopPlanReports = beaconevent.WatchExcerptPlan(e.writer.lines.Excerpts, e.logger)
	e.stopCodexRelease = make(chan struct{})
	e.codexReleaseDone = make(chan struct{})
	go func() {
		defer close(e.codexReleaseDone)
		ticker := time.NewTicker(codexReleaseEvery)
		defer ticker.Stop()
		for {
			select {
			case <-e.stopCodexRelease:
				return
			case <-ticker.C:
				if err := e.writeEvents(e.sortCodex(nil)); err != nil && e.logger != nil {
					e.logger.Warn("writing held Codex records failed", zap.Error(err))
				}
			}
		}
	}()
	return nil
}

// shutdown writes the Codex records still waiting for their conversation's surface, as they
// stand, and gives up this exporter's share of the memory.
func (e *beaconExporter) shutdown(context.Context) error {
	if e.stopPlanReports != nil {
		e.stopPlanReports()
		e.stopPlanReports = nil
	}
	if e.stopCodexRelease != nil {
		close(e.stopCodexRelease)
		<-e.codexReleaseDone
		e.stopCodexRelease = nil
	}
	firstErr := e.writeEvents(e.codexSurfaces.Drain())
	if e.releaseCodexSurfaces != nil {
		e.releaseCodexSurfaces()
	}
	return firstErr
}

// sortCodex returns the events to write now. A Codex record whose surface isn't known yet waits
// in the shared memory, and goes out with whichever exporter's batch names it or comes after its
// wait runs out (see beaconevent.CodexSurfaces.Sort).
func (e *beaconExporter) sortCodex(events []beaconEvent) []beaconEvent {
	return e.codexSurfaces.Sort(events, codexClock())
}

func (e *beaconExporter) writeEvents(events []beaconEvent) error {
	var firstErr error
	for _, event := range events {
		if err := e.writer.append(event); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (e *beaconExporter) consumeLogs(ctx context.Context, logs plog.Logs) error {
	_ = ctx
	var firstErr error
	for _, event := range e.sortCodex(e.listings.Filter(e.converter.EventsFromLogs(logs))) {
		if err := e.writer.append(event); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		e.listings.Remember(event)
	}
	return firstErr
}

func (e *beaconExporter) consumeTraces(ctx context.Context, traces ptrace.Traces) error {
	_ = ctx
	var firstErr error
	for _, event := range e.sortCodex(e.listings.Filter(e.converter.EventsFromTraces(traces))) {
		if err := e.writer.append(event); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		e.listings.Remember(event)
	}
	return firstErr
}

func (e *beaconExporter) consumeMetrics(ctx context.Context, metrics pmetric.Metrics) error {
	_ = ctx
	return e.writeEvents(e.sortCodex(e.converter.EventsFromMetrics(metrics)))
}
