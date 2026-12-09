package asymptoteobserve

import "testing"

func TestCrushMCPNameRejectsWhatCrushRejects(t *testing.T) {
	for _, name := range []string{"mcp__", "mcp__x", "mcp__a__b__nothex", "mcp_", "mcp_x", "bash"} {
		if _, _, ok := CrushMCPName(name); ok {
			t.Errorf("CrushMCPName(%q) accepted a name Crush's parser rejects", name)
		}
	}
}

func TestCrushToolKindFor(t *testing.T) {
	for name, want := range map[string]CrushToolKind{
		"bash":                        CrushToolShell,
		"view":                        CrushToolRead,
		"edit":                        CrushToolModify,
		"write":                       CrushToolCreate,
		"mcp__time__get_current_time": CrushToolMCP,
		"lsp_rename":                  CrushToolOther,
		"agent":                       CrushToolOther,
	} {
		if got := CrushToolKindFor(name); got != want {
			t.Errorf("CrushToolKindFor(%q) = %v, want %v", name, got, want)
		}
	}
}
