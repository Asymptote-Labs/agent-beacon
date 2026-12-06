package cmd

import (
	"os"
	"path/filepath"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/activesession"
)

// claudeTranscriptKeys are the Claude Code hook payload fields that name a transcript: the
// session's own, on every event, and a subagent's, on SubagentStop.
var claudeTranscriptKeys = []string{"transcript_path", "agent_transcript_path"}

// recordClaudeTranscriptsOutsideStore notes, in the active-session record, the transcripts a
// Claude Code payload names outside Claude Code's projects directory. A session resumed from a
// transcript elsewhere (`claude --resume <file>`) writes its own transcript beside that file, and
// `beacon endpoint claude sync` walks only the projects directory, so without the note the history
// such a session replays to the model, and everything else only its transcript holds, is never
// read. A transcript in the store is not noted, so an ordinary session costs no write. It is a
// local file write that never fails the hook.
func recordClaudeTranscriptsOutsideStore(input map[string]interface{}) {
	var paths []string
	for _, key := range claudeTranscriptKeys {
		if path, _ := input[key].(string); filepath.IsAbs(path) && filepath.Ext(path) == ".jsonl" {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		return
	}
	home, _ := os.UserHomeDir()
	config := asymptoteobserve.ClaudeConfigDir(home)
	if config == "" {
		return
	}
	projects := filepath.Join(config, "projects")
	for _, path := range paths {
		if asymptoteobserve.ClaudeTranscriptInStore(projects, path) {
			continue
		}
		_ = activesession.RecordTranscript(activesession.DefaultPath(), asymptoteobserve.NormalizeHarnessName(platformFlag), path, time.Now())
	}
}
