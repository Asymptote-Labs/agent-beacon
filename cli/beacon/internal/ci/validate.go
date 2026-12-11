package ci

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type ValidationOptions struct {
	LogPath        string
	MinEvents      int
	RequireHarness string
	Since          time.Time
}

type ValidationStage struct {
	Name     string `json:"name"`
	Target   string `json:"target,omitempty"`
	Status   string `json:"status"`
	Severity string `json:"severity"`
	Message  string `json:"message,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

type ValidationResult struct {
	Status      string            `json:"status"`
	LogPath     string            `json:"log_path"`
	EventCount  int               `json:"event_count"`
	Stages      []ValidationStage `json:"stages"`
	GeneratedAt string            `json:"generated_at"`
}

func Validate(opts ValidationOptions) ValidationResult {
	if opts.MinEvents <= 0 {
		opts.MinEvents = DefaultValidationMin
	}
	result := ValidationResult{
		LogPath:     opts.LogPath,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}
	info, err := os.Stat(opts.LogPath)
	if err != nil {
		result.Stages = append(result.Stages, ValidationStage{Name: "runtime_log_exists", Target: opts.LogPath, Status: "fail", Severity: "high", Message: err.Error(), Evidence: "stat_failed"})
		result.Status = aggregateValidationStatus(result.Stages)
		return result
	}
	if info.IsDir() {
		result.Stages = append(result.Stages, ValidationStage{Name: "runtime_log_exists", Target: opts.LogPath, Status: "fail", Severity: "high", Message: "runtime log path is a directory", Evidence: "path_is_directory"})
		result.Status = aggregateValidationStatus(result.Stages)
		return result
	}
	result.Stages = append(result.Stages, ValidationStage{Name: "runtime_log_exists", Target: opts.LogPath, Status: "ok", Severity: "info", Evidence: "file_exists"})

	events, malformed := readStructuredEvents(opts.LogPath, opts.Since)
	if len(malformed) > 0 {
		result.Stages = append(result.Stages, ValidationStage{Name: "runtime_log_parseable", Target: opts.LogPath, Status: "fail", Severity: "high", Message: malformed[0], Evidence: fmt.Sprintf("malformed_lines=%d", len(malformed))})
		result.Status = aggregateValidationStatus(result.Stages)
		return result
	}
	result.Stages = append(result.Stages, ValidationStage{Name: "runtime_log_parseable", Target: opts.LogPath, Status: "ok", Severity: "info", Evidence: "jsonl_parse_succeeded"})

	filtered := filterHarness(events, opts.RequireHarness)
	result.EventCount = len(filtered)
	if result.EventCount < opts.MinEvents {
		target := opts.LogPath
		if strings.TrimSpace(opts.RequireHarness) != "" {
			target = opts.RequireHarness
		}
		result.Stages = append(result.Stages, ValidationStage{Name: "event_count", Target: target, Status: "fail", Severity: "high", Message: fmt.Sprintf("observed %d events, want at least %d", result.EventCount, opts.MinEvents), Evidence: fmt.Sprintf("events=%d", result.EventCount)})
		result.Status = aggregateValidationStatus(result.Stages)
		return result
	}
	result.Stages = append(result.Stages, ValidationStage{Name: "event_count", Target: opts.LogPath, Status: "ok", Severity: "info", Message: fmt.Sprintf("observed %d events", result.EventCount), Evidence: fmt.Sprintf("events=%d", result.EventCount)})
	if strings.TrimSpace(opts.RequireHarness) != "" {
		result.Stages = append(result.Stages, ValidationStage{Name: "harness_events", Target: opts.RequireHarness, Status: "ok", Severity: "info", Message: harnessValidationMessage(opts.RequireHarness)})
	}
	result.Status = aggregateValidationStatus(result.Stages)
	return result
}

// readStructuredEvents validates every line of the runtime log and its rotated archives, oldest
// first, read as every reader of the log reads them (dashboard.EachLogLine): a line longer than any
// event is malformed, and so is a final line without a newline that is not a whole event, since
// validation runs after capture and no writer is still finishing it.
func readStructuredEvents(path string, since time.Time) ([]schema.Event, []string) {
	if _, err := os.Stat(path); err != nil {
		return nil, []string{err.Error()}
	}
	var events []schema.Event
	var malformed []string
	filtering := !since.IsZero()
	// Every line is validated; another capture path's repeat of a report already read is then not
	// another event to count. The projector is given every line, oldest first.
	projector := asymptoteobserve.NewPhaseProjector(nil)
	err := dashboard.EachLogLine(path, func(id string, line []byte) error {
		if line == nil {
			if !filtering {
				malformed = append(malformed, id+": line longer than any event")
			}
			return nil
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			return nil
		}
		var event schema.Event
		if err := json.Unmarshal(line, &event); err != nil {
			if !filtering {
				malformed = append(malformed, fmt.Sprintf("%s: %v", id, err))
			}
			return nil
		}
		repeat := projector.Place(event).Repeat
		if filtering {
			ts, err := schema.ParseTimestamp(event.Timestamp)
			if err != nil || ts.Before(since) {
				return nil
			}
		}
		if err := event.Validate(); err != nil {
			malformed = append(malformed, fmt.Sprintf("%s: %v", id, err))
			return nil
		}
		if !repeat {
			events = append(events, event)
		}
		return nil
	})
	if err != nil {
		malformed = append(malformed, err.Error())
	}
	return events, malformed
}

func filterHarness(events []schema.Event, harness string) []schema.Event {
	required := validationHarnesses(harness)
	if len(required) == 0 {
		return events
	}
	var out []schema.Event
	for _, event := range events {
		if slices.Contains(required, asymptoteobserve.EventHarness(&event)) {
			out = append(out, event)
		}
	}
	return out
}

// validationHarnesses is the runtimes the comma-separated harness list names, each by its canonical
// name (asymptoteobserve.NormalizeHarnessName), so every spelling of a runtime satisfies it.
func validationHarnesses(harness string) []string {
	var out []string
	for _, part := range strings.Split(harness, ",") {
		if canonical := asymptoteobserve.NormalizeHarnessName(part); canonical != "" {
			out = append(out, canonical)
		}
	}
	return out
}

func harnessValidationMessage(harness string) string {
	if len(validationHarnesses(harness)) > 1 {
		return "required harness events observed for at least one configured harness"
	}
	return "required harness events observed"
}

func aggregateValidationStatus(stages []ValidationStage) string {
	status := "ok"
	for _, stage := range stages {
		switch stage.Status {
		case "fail":
			return "fail"
		case "warn":
			status = "warn"
		}
	}
	return status
}
