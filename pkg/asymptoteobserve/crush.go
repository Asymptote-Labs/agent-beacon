package asymptoteobserve

import "strings"

// CrushToolKind is what one of Charm Crush's tools does, by the tool's exact name. The live hook
// adapter and the crush.db backfill both classify a call through CrushToolKindFor, so one call
// reads as the same action on either path.
type CrushToolKind int

const (
	CrushToolOther CrushToolKind = iota
	CrushToolShell
	CrushToolRead
	CrushToolModify
	CrushToolCreate
	CrushToolMCP
)

// crushToolKinds names Crush's built-in tools (internal/agent/tools in Crush v0.105.0).
var crushToolKinds = map[string]CrushToolKind{
	"bash":      CrushToolShell,
	"view":      CrushToolRead,
	"edit":      CrushToolModify,
	"multiedit": CrushToolModify,
	"write":     CrushToolCreate,
	// download saves a URL to file_path (tools/download.go).
	"download": CrushToolCreate,
	// lsp_replace_symbol edits the symbol in file_path (tools/lsp_replace_symbol.go). lsp_rename
	// is not listed: its `path` is the directory searched, and the files it changes are not named.
	"lsp_replace_symbol": CrushToolModify,
}

// CrushToolKindFor classifies a Crush tool by name; a name it does not know is CrushToolOther.
func CrushToolKindFor(name string) CrushToolKind {
	if kind, ok := crushToolKinds[strings.TrimSpace(name)]; ok {
		return kind
	}
	if _, _, ok := CrushMCPName(name); ok {
		return CrushToolMCP
	}
	return CrushToolOther
}

// CrushMCPName splits an MCP tool name the way Crush's internal/mcpname.Parse does:
// `mcp__<server>__<tool>`, or `mcp__<server>__<tool>__<6 hex>` when Crush had to clean or shorten
// the name. The legacy `mcp_<server>_<tool>` from old saved sessions is recognized as MCP but its
// server is left empty: Crush splits it at the first underscore, which is wrong for any server
// whose name has one, so Beacon does not claim a server it cannot know.
func CrushMCPName(name string) (server, tool string, ok bool) {
	name = strings.TrimSpace(name)
	if rest, found := strings.CutPrefix(name, "mcp__"); found {
		segs := strings.Split(rest, "__")
		switch {
		case len(segs) == 2 && segs[0] != "" && segs[1] != "":
			return segs[0], segs[1], true
		case len(segs) == 3 && segs[0] != "" && segs[1] != "" && isCrushHashSegment(segs[2]):
			return segs[0], segs[1], true
		}
		return "", "", false
	}
	if rest, found := strings.CutPrefix(name, "mcp_"); found && rest != "" && strings.Contains(rest, "_") && !strings.HasPrefix(rest, "_") && !strings.HasSuffix(rest, "_") {
		return "", rest, true
	}
	return "", "", false
}

func isCrushHashSegment(s string) bool {
	if len(s) != 6 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
