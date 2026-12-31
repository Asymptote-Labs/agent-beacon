package integrations

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// HookCoverage finds, per session id, the earliest hook event the runtime log's local view
// (writer.LocalViewLogPaths) holds for any of harnesses (any spelling: each is compared after
// NormalizeHarnessName, as the events' own names are), and the content hash of every prompt those
// hooks recorded. A session collector whose runtime also has live hooks takes it as its
// sessionsync.LiveCoverage, so a poll sweep skips what the hooks already recorded and keeps only
// what the hook payload cannot carry.
//
// Every archive of the view is read because coverage can sit several rotations back on a busy
// machine; a missing file is simply not evidence. Lines are read as every reader of the log reads
// them (writer.EachLine), so a runtime.jsonl of any size costs a line at a time, and only lines
// containing marker are unmarshalled.
func HookCoverage(logPath, marker string, harnesses ...string) sessionsync.LiveCoverage {
	var coverage sessionsync.LiveCoverage
	canonical := make([]string, len(harnesses))
	for i, harness := range harnesses {
		canonical[i] = asymptoteobserve.NormalizeHarnessName(harness)
	}
	for _, path := range writer.LocalViewLogPaths(logPath) {
		eachLogLine(path, func(line []byte) bool {
			if !bytes.Contains(line, []byte(marker)) {
				return true
			}
			var event struct {
				Timestamp string `json:"timestamp"`
				Event     struct {
					Action string `json:"action"`
				} `json:"event"`
				Harness struct {
					asymptoteobserve.HarnessInfo
					CompatSource string `json:"compat_source"`
				} `json:"harness"`
				Run     *asymptoteobserve.RunInfo `json:"run"`
				Session struct {
					ID string `json:"id"`
				} `json:"session"`
				Content struct {
					Hash string `json:"hash"`
				} `json:"content"`
			}
			if json.Unmarshal(line, &event) != nil {
				return true
			}
			name := asymptoteobserve.EventHarness(&asymptoteobserve.Event{Harness: event.Harness.HarnessInfo, Run: event.Run})
			if !slices.Contains(canonical, name) || event.Harness.CollectionMethod != asymptoteobserve.CollectionMethodHook {
				return true
			}
			sessionID := strings.TrimSpace(event.Session.ID)
			if sessionID == "" {
				return true
			}
			ts, err := asymptoteobserve.ParseTimestamp(event.Timestamp)
			if err != nil {
				return true
			}
			// Relabelled events from another runtime's hook config (e.g. Devin executing Claude
			// Code's matcher-narrowed PreToolUse hook) populate CompatFrom rather than From so
			// session start, prompts, and post-tool events stay deduplicated while poll backfill
			// can still record tool.invoked calls the foreign PreToolUse matcher skipped.
			if strings.TrimSpace(event.Harness.CompatSource) != "" {
				if coverage.CompatFrom == nil {
					coverage.CompatFrom = map[string]time.Time{}
				}
				if earliest, ok := coverage.CompatFrom[sessionID]; !ok || ts.Before(earliest) {
					coverage.CompatFrom[sessionID] = ts
				}
			} else {
				if coverage.From == nil {
					coverage.From = map[string]time.Time{}
				}
				if earliest, ok := coverage.From[sessionID]; !ok || ts.Before(earliest) {
					coverage.From[sessionID] = ts
				}
			}
			if event.Event.Action == "prompt.submitted" && event.Content.Hash != "" {
				if coverage.Prompts == nil {
					coverage.Prompts = map[string]map[string]bool{}
				}
				if coverage.Prompts[sessionID] == nil {
					coverage.Prompts[sessionID] = map[string]bool{}
				}
				coverage.Prompts[sessionID][event.Content.Hash] = true
			}
			if event.Event.Action == "agent.message" && event.Content.Hash != "" {
				if coverage.Messages == nil {
					coverage.Messages = map[string]map[string]bool{}
				}
				if coverage.Messages[sessionID] == nil {
					coverage.Messages[sessionID] = map[string]bool{}
				}
				coverage.Messages[sessionID][event.Content.Hash] = true
			}
			return true
		})
	}
	return coverage
}
