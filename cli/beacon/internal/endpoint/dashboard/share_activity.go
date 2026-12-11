package dashboard

import (
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
)

// shareActivity decides which of a session's events count as activity that makes its shared trace
// stale. Besides Beacon's own bookkeeping, a share made from inside the session is followed by
// events about the share itself: the runtime's events for the `beacon share` command (its call and
// its completion, matched by the call the runtime's key contract says they report:
// asymptoteobserve.CallKey) and the agent's reply about it -- only when the session itself holds
// that share call, in the reply's turn (prompt.id) or, for a runtime without turn ids, between its
// last other activity and the record. Counting those would leave a session shared or refreshed from
// inside itself stale forever. Anything else -- a new prompt, another tool call, a file write, a
// command that is not the share -- still counts.
//
// It is state carried across a session's events in log order, so the trace projection persists it
// with the rest of its running state (traceAggregateState).
type shareActivity struct {
	// ShareCalls are the calls (CallKey) of `beacon share` invocations. A call id the runtime
	// reuses names the share call only until it completes, so it is held per capture path, as the
	// action layer counts such calls, and let go at that path's first report of it after the
	// share: the next call under the id is another call, not the share's completion.
	ShareCalls map[string]bool `json:"share_calls,omitempty"`
	// SharePrompts are the turns (prompt.id) that ran `beacon share`.
	SharePrompts map[string]bool `json:"share_prompts,omitempty"`
	// ShareCallPending is true from a `beacon share` call in this session until the next event
	// that counts: a session.shared record that arrives meanwhile is that call's.
	ShareCallPending bool `json:"share_call_pending,omitempty"`
	// QuietSinceShare is true from a session.shared record that this session's own share call
	// wrote until the next event that counts. A record on its own (a share from another terminal,
	// or --follow) never starts it: the agent's output after such a record was not uploaded.
	QuietSinceShare bool `json:"quiet_since_share,omitempty"`
}

// isBeaconShareCommand reports whether a shell command runs `beacon share` (any subcommand or
// flags), or `beacon feedback send --attach-share`, which shares the session it runs in the same
// way: a command of the line (shellcmd.Parse: after `;`, `&&`, `||`, `|`, a newline, inside a
// subshell or a substitution), after the wrappers shellcmd.Command.Unwrapped skips (environment
// assignments, sudo, env, exec, command, nohup, time), is `beacon` -- optionally with a path
// (`/opt/beacon/bin/beacon`, `./beacon`, `C:\Tools\beacon.exe`) -- followed by `share`. A mention
// inside an argument (`rg "beacon share"`, `git commit -m 'beacon share ...'`, `echo beacon
// share`) is not a share call. A capture cut short (an unclosed quote or here-document) is read
// up to the cut, so a share call before it still counts; any other command line that does not
// parse as bash (PowerShell's `& "C:\...\beacon.exe" share`) is not a share call.
func isBeaconShareCommand(command string) bool {
	commands, _ := shellcmd.Parse(command)
	for _, c := range commands {
		words, _ := c.Unwrapped()
		if len(words) < 2 || !isBeaconExecutable(words[0].Raw) || !words[1].Known {
			continue
		}
		if words[1].Text == "share" {
			return true
		}
		// `beacon feedback send --attach-share` shares the session it runs in, too.
		if words[1].Text == "feedback" && len(words) > 2 && words[2].Known && words[2].Text == "send" {
			for _, w := range words[3:] {
				if w.Known && (w.Text == "--attach-share" || strings.HasPrefix(w.Text, "--attach-share=")) && w.Text != "--attach-share=false" {
					return true
				}
			}
		}
	}
	return false
}

// isBeaconExecutable is the word `beacon`, or a path to it, as a command names it. It reads the
// word's source text, so a Windows path keeps the backslashes that bash would remove.
func isBeaconExecutable(raw string) bool {
	raw = strings.Trim(raw, `"'`)
	if i := strings.LastIndexAny(raw, `/\`); i >= 0 {
		raw = raw[i+1:]
	}
	raw = strings.ToLower(raw)
	return raw == "beacon" || raw == "beacon.exe"
}

// counts reports whether event is activity that makes a share stale, and updates the state.
func (s *shareActivity) counts(event schema.Event) bool {
	action := event.Event.Action
	if action == "session.shared" {
		s.QuietSinceShare = s.ShareCallPending
		return false
	}
	// An event the share projection would not upload (status and idle lifecycle, metrics,
	// token-only telemetry, ...) cannot make the shared trace out of date: a refresh would send
	// nothing for it.
	if !asymptoteobserve.ShareProjects(event) {
		return false
	}
	call, reused := asymptoteobserve.CallKey(&event)
	switch {
	case reused:
		call += "\x00" + event.Harness.CollectionMethod
	case call == "":
		// A runtime whose key contract names no call still pairs its share call's reports by the
		// id it wrote, as ShareEventsAfter does for an event with no action.
		call = asymptoteobserve.ToolCallID(&event)
	}
	promptID := asymptoteobserve.PromptID(&event)
	if isShareCallEvent(event) {
		if call != "" {
			if s.ShareCalls == nil {
				s.ShareCalls = map[string]bool{}
			}
			s.ShareCalls[call] = true
		}
		if promptID != "" {
			if s.SharePrompts == nil {
				s.SharePrompts = map[string]bool{}
			}
			s.SharePrompts[promptID] = true
		}
		s.ShareCallPending = true
		return false
	}
	if call != "" && s.ShareCalls[call] {
		if reused {
			delete(s.ShareCalls, call)
		}
		return false // the share call's completion, which may not repeat the command
	}
	if isAssistantOutput(event) {
		if s.QuietSinceShare || (promptID != "" && s.SharePrompts[promptID]) {
			return false
		}
		return true
	}
	s.QuietSinceShare, s.ShareCallPending = false, false
	return true
}

func isShareCallEvent(event schema.Event) bool {
	if event.Command != nil && isBeaconShareCommand(event.Command.Command) {
		return true
	}
	return event.Tool != nil && isBeaconShareCommand(event.Tool.Command)
}

// isAssistantOutput is an event that only carries the agent's own output, what it cost, or the end
// of its turn: no prompt, tool call, command or file activity. Turn ends include Claude Code's Stop
// hook ("Agent response completed": tool.completed with no tool call id and no tool, command or
// file payload) and the plugin runtimes' agent.response / agent.response.completed.
func isAssistantOutput(event schema.Event) bool {
	switch event.Event.Action {
	case "agent.message", "agent.reasoning", "agent.response", "agent.response.completed":
		return true
	case "tool.completed":
		return isPayloadlessTurnEnd(event)
	}
	if event.Command != nil || event.Tool != nil || event.File != nil || event.MCP != nil {
		return false
	}
	if event.Prompt != nil && strings.TrimSpace(event.Prompt.Text) != "" {
		return false
	}
	switch event.Event.Category {
	case "prompt", "tool", "command", "file", "mcp", "approval":
		return false
	}
	return event.GenAI != nil && event.GenAI.Usage != nil
}

// isPayloadlessTurnEnd is a completion event that names no tool call: no call id and no tool,
// command, file or MCP payload, which is how a turn-end hook (Claude Code's Stop) records itself.
func isPayloadlessTurnEnd(event schema.Event) bool {
	if asymptoteobserve.ToolCallID(&event) != "" || event.Command != nil || event.File != nil || event.MCP != nil {
		return false
	}
	if event.Tool != nil && (event.Tool.Name != "" || event.Tool.Command != "" || event.Tool.Path != "") {
		return false
	}
	return true
}
