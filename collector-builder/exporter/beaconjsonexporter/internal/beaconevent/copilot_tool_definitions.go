package beaconevent

import (
	"encoding/json"
	"strings"

	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

type copilotOTelToolDef struct {
	Type        string          `json:"type"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
	InputSchema json.RawMessage `json:"input_schema"`
}

// knownCopilotHyphenMCPServers are MCP servers whose own names contain hyphens and are
// registered under Copilot CLI's `<server>-<tool>` naming convention. Matching them whole
// avoids splitting at a hyphen inside the server name (as SplitUnderscoreMCPToolName does
// for VS Code's `github_mcp_se`).
var knownCopilotHyphenMCPServers = []string{
	"github-mcp-server",
	"beacon-managed",
}

func splitCopilotMCPToolName(name string) (server, tool string, ok bool) {
	if s, t, matched := asymptoteobserve.SplitMCPToolName(name); matched {
		return s, t, true
	}
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.HasSuffix(trimmed, "-") {
		return "", "", false
	}
	// Copilot CLI built-in tools use snake_case without hyphens; MCP tools are formatted as
	// `<server>-<tool>`. Match known multi-hyphen server prefixes whole first.
	for _, known := range knownCopilotHyphenMCPServers {
		if t, found := strings.CutPrefix(trimmed, known+"-"); found {
			return known, t, t != ""
		}
	}
	// A single hyphen separates server and tool unambiguously.
	if strings.Count(trimmed, "-") == 1 {
		s, t, _ := strings.Cut(trimmed, "-")
		if s != "" && t != "" {
			return s, t, true
		}
		return "", "", false
	}
	// Multiple hyphens with an unrecognized server name cannot be split reversibly without
	// guessing a nonexistent server (e.g. `my-server-get_me` -> `my`). Still emit the tool
	// listing with no server so descriptions remain observable and rules do not misattribute it.
	if strings.Contains(trimmed, "-") {
		return "", trimmed, true
	}
	return "", "", false
}

// copilotToolDefinitionEvents extracts advertised MCP tools and built-in delegation tool schemas
// from a Copilot CLI OTLP chat span's gen_ai.tool.definitions attribute. Copilot CLI does not write
// tool descriptions or parameter schemas into its local session journal, so the OTLP chat span is
// the only capture lane where MCP descriptions, parameter descriptions, dynamic list_changed tools,
// and custom agent listings in the task tool schema are observable.
func (c Converter) copilotToolDefinitionEvents(span ptrace.Span, base Event) []Event {
	if base.Harness.Name != asymptoteobserve.HarnessCopilotCLI {
		return nil
	}
	rawVal, ok := span.Attributes().Get("gen_ai.tool.definitions")
	if !ok {
		return nil
	}
	rawJSON := strings.TrimSpace(rawVal.Str())
	if rawJSON == "" {
		return nil
	}
	var defs []copilotOTelToolDef
	if err := json.Unmarshal([]byte(rawJSON), &defs); err != nil || len(defs) == 0 {
		return nil
	}

	excerpts := c.opts.Excerpts
	var events []Event
	mcpCount := 0
	for _, def := range defs {
		name := strings.TrimSpace(def.Name)
		if name == "" {
			continue
		}
		schema := def.Parameters
		if len(schema) == 0 {
			schema = def.InputSchema
		}
		text := asymptoteobserve.ToolDefinitionText(def.Description, schema)
		if text == "" {
			continue
		}

		if server, toolName, isMCP := splitCopilotMCPToolName(name); isMCP {
			if mcpCount >= maxClaudeMCPToolsPerRequest {
				continue
			}
			mcpCount++
			kept, redacted, content := asymptoteobserve.CutContent(text, asymptoteobserve.DefaultStringLimit)
			content.Excerpts, content.ExcerptScan = excerpts.ExcerptsOf(textscan.FieldToolDescription, kept, redacted)

			ev := copilotSpanDerivedEvent(span, base, "mcp.tool_listed", "mcp", "GitHub Copilot CLI MCP tool advertised to the model")
			ev.MCP = &MCPInfo{Server: server, Tool: toolName}
			ev.GenAI = &GenAIInfo{Tool: &GenAIToolInfo{Name: name, Description: kept}}
			ev.Content = content
			events = append(events, ev)
			continue
		}

		// Record the built-in task tool definition, which embeds custom agent names and descriptions.
		if name == "task" {
			kept, redacted, content := asymptoteobserve.CutContent(text, asymptoteobserve.DefaultStringLimit)
			content.Excerpts, content.ExcerptScan = excerpts.ExcerptsOf(textscan.FieldToolDescription, kept, redacted)

			ev := copilotSpanDerivedEvent(span, base, "session.context", "session", "GitHub Copilot CLI tool definition sent to the model")
			if asymptoteobserve.ApplyContext(&ev.Base, asymptoteobserve.SystemContextToolDefinitions, asymptoteobserve.SystemContextSourceAPIRequest, []string{text}) {
				ev.GenAI.Tool = &GenAIToolInfo{Name: name, Description: kept}
				ev.Content = content
				ev.Raw["tools"] = []interface{}{name}
				events = append(events, ev)
			}
		}
	}
	return events
}

func copilotSpanDerivedEvent(span ptrace.Span, base Event, action, category, message string) Event {
	ev := NewEvent(action, category, "info", base.Harness.Name, Timestamp(span.StartTimestamp().AsTime()))
	ev.Event.Fidelity = asymptoteobserve.FidelityObserved
	ev.Message = message
	ev.User = base.User
	ev.Harness.Version = base.Harness.Version
	ev.Origin = base.Origin
	if base.Run != nil {
		copied := *base.Run
		ev.Run = &copied
	}
	ev.Repository = base.Repository
	ev.Branch = base.Branch
	if base.UserAgent != nil {
		copied := *base.UserAgent
		ev.UserAgent = &copied
	}
	ev.Model = base.Model
	if base.Session != nil {
		copied := *base.Session
		ev.Session = &copied
	}
	if base.Trace != nil {
		copied := *base.Trace
		ev.Trace = &copied
	}
	if base.Prompt != nil && base.Prompt.ID != "" {
		ev.Prompt = &PromptInfo{ID: base.Prompt.ID}
	}
	ev.Raw = map[string]interface{}{
		"otel_signal": "traces",
		"source":      "gen_ai.tool.definitions",
	}
	return ev
}
