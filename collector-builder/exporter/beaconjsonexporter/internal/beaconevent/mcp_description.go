package beaconevent

import (
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

type claudeMCPToolDescription struct {
	Name string `json:"name"`
	// Description is what the model reads of the tool: its description, then each description in
	// its input schema (claudeToolText).
	Description string `json:"description"`
	// Content is the content marker of the whole description, while Description is the stored
	// copy: claudeMCPTool computes it before the cut, and it travels with the copy (see
	// contentAttrs), so the listing's content.hash and the listings keyed on it tell apart two
	// descriptions that differ only past the cut.
	Content *asymptoteobserve.ContentInfo `json:"-"`
}

var mcpToolContentAttrs = contentAttrs{
	truncated: "truncated",
	redacted:  "redacted",
	hash:      "hash",
	bytes:     "bytes",
	excerpts:  "excerpts",
	scan:      "excerpt_scan",
}

// ClaudeMCPToolsAttr holds the MCP tools a Claude Code request body advertised to the model once the
// body itself is gone: a list of {name, description}, each description redacted and capped at
// DefaultStringLimit, the limit gen_ai.tool.description is stored at, with the content marker of
// the whole description beside it (mcpToolContentAttrs): hash and bytes, truncated and redacted on
// an entry whose description that changed, and excerpts and excerpt_scan on one cut past where
// the active rules match. The claude_api_body processor leaves only the tools new to their session
// in it, so each destination is sent a tool once.
const ClaudeMCPToolsAttr = "beacon.mcp.tools"

// claudeMCPTool is an MCP tool a request body advertised, redacted and capped the way every
// destination keeps it, with the content marker of its whole description and the excerpts past the
// cap excerpts finds (nil keeps none). ok is false for a tool that is not an MCP tool.
//
// The description is the tool's own followed by the descriptions in its input schema, as the
// gateway records an MCP tool: a parameter's description is server-authored text the model reads
// as well, so instructions hidden in one are judged as instructions in the tool's are.
//
// Secrets are replaced before the cap, as for the WebFetch page, so a secret that straddles the cut
// cannot survive as a prefix.
func claudeMCPTool(tool claudeToolDefinition, excerpts *asymptoteobserve.Excerpter) (claudeMCPToolDescription, bool) {
	if _, _, ok := asymptoteobserve.SplitMCPToolName(tool.Name); !ok {
		return claudeMCPToolDescription{}, false
	}
	kept, redacted, content := asymptoteobserve.CutContent(tool.Text, asymptoteobserve.DefaultStringLimit)
	content.Excerpts, content.ExcerptScan = excerpts.ExcerptsOf(textscan.FieldToolDescription, kept, redacted)
	return claudeMCPToolDescription{Name: tool.Name, Description: kept, Content: content}, true
}

// claudeMCPToolsFromAttr reads ClaudeMCPToolsAttr back from a record the processor rewrote.
func claudeMCPToolsFromAttr(value interface{}) []claudeMCPToolDescription {
	entries, _ := value.([]interface{})
	var tools []claudeMCPToolDescription
	for _, entry := range entries {
		fields, _ := entry.(map[string]interface{})
		tool := claudeMCPToolDescription{Name: FirstString(fields, "name"), Description: FirstString(fields, "description")}
		if tool.Name != "" && tool.Description != "" {
			tool.Content = contentFromAttrs(fields, mcpToolContentAttrs, textscan.FieldToolDescription)
			tools = append(tools, tool)
		}
	}
	return tools
}

func putClaudeMCPTools(attrs pcommon.Map, tools []claudeMCPToolDescription) {
	list := attrs.PutEmptySlice(ClaudeMCPToolsAttr)
	for _, tool := range tools {
		entry := list.AppendEmpty().SetEmptyMap()
		entry.PutStr("name", tool.Name)
		entry.PutStr("description", tool.Description)
		putContent(entry, mcpToolContentAttrs, tool.Content)
	}
}

// claudeMCPToolListings records each MCP tool a request advertised to the model as one
// mcp.tool_listed. attrs is the record's with its body already removed. The request's own event is
// not kept beside them: claude_code.api_request already records the call.
func (c Converter) claudeMCPToolListings(attrs map[string]interface{}, record plog.LogRecord, tools []claudeMCPToolDescription) []Event {
	var events []Event
	for _, tool := range tools {
		server, name, ok := asymptoteobserve.SplitMCPToolName(tool.Name)
		if !ok || server == "" {
			continue
		}
		event := c.claudeRequestBodyEvent(attrs, record, "mcp.tool_listed", "mcp", "Claude Code MCP tool advertised to the model")
		event.MCP = &MCPInfo{Server: server, Tool: name}
		if event.GenAI == nil {
			event.GenAI = &GenAIInfo{}
		}
		event.GenAI.Tool = &GenAIToolInfo{Name: tool.Name, Description: tool.Description}
		// The description is already redacted and capped; its marker is the whole description's,
		// computed where the description was cut.
		event.Content = tool.Content
		events = append(events, event)
	}
	return events
}
