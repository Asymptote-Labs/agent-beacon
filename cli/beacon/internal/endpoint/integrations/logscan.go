package integrations

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type CodexUsageSignals struct {
	SessionContexts int
	TurnSpans       int
	LegacyMetrics   int
}

// ScanCodexUsageSignals summarizes which Codex attribution source has reached
// the active runtime log. It reads metadata only; prompt and tool content are
// never decoded.
func ScanCodexUsageSignals(logPath string) CodexUsageSignals {
	var signals CodexUsageSignals
	if logPath == "" {
		return signals
	}
	file, err := os.Open(logPath)
	if err != nil {
		return signals
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		var event struct {
			Event struct {
				Action string `json:"action"`
			} `json:"event"`
			Harness struct {
				Name string `json:"name"`
			} `json:"harness"`
			Raw map[string]interface{} `json:"raw"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil ||
			asymptoteobserve.NormalizeHarnessName(event.Harness.Name) != "codex_cli" {
			continue
		}
		source, _ := event.Raw["source"].(string)
		// The SessionStart hook's event only: sync records the context Codex sent the model as
		// session.context too, and a session synced from its rollout says nothing about the hook.
		if event.Event.Action == "session.context" && source == "codex_session_start_hook" {
			signals.SessionContexts++
		}
		if source == "codex_turn_span" {
			signals.TurnSpans++
		}
		if metric, _ := event.Raw["metric_name"].(string); metric == "codex.turn.token_usage" {
			signals.LegacyMetrics++
		}
	}
	return signals
}

func HasRecentHarnessEvent(logPath, harnessName string) bool {
	_, ok := LastHarnessEvent(logPath, harnessName)
	return ok
}

func HasHarnessEventSince(logPath, harnessName string, since time.Time) bool {
	last, ok := LastHarnessEvent(logPath, harnessName)
	if !ok || last.IsZero() {
		return false
	}
	return !last.Before(since)
}

// LastHarnessEvent returns the newest timestamp among the events harnessName sent to logPath, and
// whether any is there (one without a usable timestamp counts as observed but adds no time).
//
// An event counts only when a capture path wrote it (sentByRuntime): Beacon's own records carry a
// harness name too, and the time Beacon wrote them. `beacon endpoint discover` records each harness
// it detects, a commit `beacon git` links to a session is recorded under the session's harness, and
// either would otherwise make a harness whose telemetry stopped days ago read as active. A
// timestamp further ahead of the clock than maxClockSkew is not used (usableTime).
func LastHarnessEvent(logPath, harnessName string) (time.Time, bool) {
	return lastHarnessEvent(logPath, harnessName, "")
}

// LastEvent returns the newest event a runtime sent to logPath: the largest usable timestamp among
// the events a capture path wrote, as LastHarnessEvent reads them, and that event's canonical
// harness name. The newest event, not the last line: a session sync or the install backfill
// appends events that keep the time the agent acted, so the last line can be days older than
// events before it. ok is false when no such event has a usable timestamp. The whole file is read,
// as writer.LastLine reads it; it holds at most the rotation size.
func LastEvent(logPath string) (at time.Time, harnessName string, ok bool) {
	if logPath == "" {
		return time.Time{}, "", false
	}
	file, err := os.Open(logPath)
	if err != nil {
		return time.Time{}, "", false
	}
	defer file.Close()
	limit := timeNow().Add(maxClockSkew)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		var event struct {
			Timestamp string `json:"timestamp"`
			Harness   struct {
				Name             string `json:"name"`
				CollectionMethod string `json:"collection_method"`
			} `json:"harness"`
		}
		if json.Unmarshal(scanner.Bytes(), &event) != nil || !sentByRuntime(event.Harness.CollectionMethod) {
			continue
		}
		parsed, usable := usableTime(event.Timestamp, limit)
		if !usable || ok && parsed.Before(at) {
			continue
		}
		at, harnessName, ok = parsed, asymptoteobserve.NormalizeHarnessName(event.Harness.Name), true
	}
	return at, harnessName, ok
}

// sentByRuntime reports whether an event with this harness.collection_method came from a runtime
// through one of Beacon's capture paths. Every capture path sets the marker (the provenance
// contract in asymptoteobserve/provenance.go); the records Beacon writes itself, about the
// endpoint, an install, a detected harness, a session's commits or shares, or a pipeline test,
// carry none.
func sentByRuntime(collectionMethod string) bool {
	return strings.TrimSpace(collectionMethod) != ""
}

// maxClockSkew is how far ahead of the clock an event's timestamp may be and still count. Any local
// process can send the collector an event with a timestamp of its choosing, and the newest one
// wins: one stamped next year would otherwise read as "just now" until the log rotates, and keep
// doctor's stale warning quiet.
const maxClockSkew = 5 * time.Minute

// timeNow is the clock the readers bound timestamps by; tests set it.
var timeNow = time.Now

// usableTime is an event's timestamp when it parses and is no later than limit.
func usableTime(timestamp string, limit time.Time) (time.Time, bool) {
	parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(timestamp))
	if err != nil || parsed.After(limit) {
		return time.Time{}, false
	}
	return parsed, true
}

// LastHarnessEventByCollectionMethod is LastHarnessEvent restricted to events whose
// harness.collection_method is method.
//
// The distinction matters for a runtime with two capture paths. DeepSeek Harness has live hooks
// and an offline poll of its session store, and both write events named deepseek_harness, so a
// log full of backfilled poll events answers "has this harness been observed?" with yes while
// every live hook is failing to write (#605). Asking for hook events alone is what separates the
// two.
func LastHarnessEventByCollectionMethod(logPath, harnessName, method string) (time.Time, bool) {
	if strings.TrimSpace(method) == "" {
		return time.Time{}, false
	}
	return lastHarnessEvent(logPath, harnessName, method)
}

// FirstEventTime returns the timestamp of the first event in logPath that carries a parseable one.
// For a rotated archive that is the start of the history the file holds. Only the head of the file
// is read.
func FirstEventTime(logPath string) (time.Time, bool) {
	if logPath == "" {
		return time.Time{}, false
	}
	file, err := os.Open(logPath)
	if err != nil {
		return time.Time{}, false
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for lines := 0; lines < 100 && scanner.Scan(); lines++ {
		var event struct {
			Timestamp string `json:"timestamp"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			continue
		}
		if parsed, err := time.Parse(time.RFC3339Nano, event.Timestamp); err == nil {
			return parsed, true
		}
	}
	return time.Time{}, false
}

func lastHarnessEvent(logPath, harnessName, method string) (time.Time, bool) {
	if logPath == "" || strings.TrimSpace(harnessName) == "" {
		return time.Time{}, false
	}
	file, err := os.Open(logPath)
	if err != nil {
		return time.Time{}, false
	}
	defer file.Close()

	// Compared canonically on both sides, because the two names come from different places and do
	// not agree on spelling. Discovery names a runtime for the CLI surface -- "vscode" is what
	// `--harness vscode` accepts -- while events carry the canonical telemetry name, which for that
	// runtime is "vscode_copilot". An exact comparison therefore asks whether two unrelated
	// vocabularies happen to coincide, and it silently answers "no" for a runtime that is working
	// perfectly: doctor's harness_observed never clears, and the operator is told to run an agent
	// they have already been running.
	//
	// This was wrong in both directions before it was normalized. Claude Code discovers as
	// "claude_code" while its hooks emitted "claude", so its observed check never cleared either.
	want := asymptoteobserve.NormalizeHarnessName(harnessName)
	limit := timeNow().Add(maxClockSkew)
	var last time.Time
	found := false
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		var event struct {
			Timestamp string `json:"timestamp"`
			Harness   struct {
				Name             string `json:"name"`
				CollectionMethod string `json:"collection_method"`
			} `json:"harness"`
		}
		if json.Unmarshal(scanner.Bytes(), &event) != nil || !sentByRuntime(event.Harness.CollectionMethod) {
			continue
		}
		if asymptoteobserve.NormalizeHarnessName(event.Harness.Name) != want || method != "" && event.Harness.CollectionMethod != method {
			continue
		}
		found = true
		if parsed, usable := usableTime(event.Timestamp, limit); usable && parsed.After(last) {
			last = parsed
		}
	}
	return last, found
}
