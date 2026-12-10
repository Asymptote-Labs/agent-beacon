package mcpaudit

import (
	"cmp"
	"slices"
)

// usageEvidence represents evidence about absence, independently of whether an
// actual call was found. Positive observations always take precedence.
type usageEvidence struct {
	telemetry  bool
	incomplete bool
	uncertain  bool
}

func (e usageEvidence) status(observed bool) string {
	switch {
	case observed:
		return Used
	case e.uncertain:
		return PossiblyUsed
	case e.incomplete:
		return Incomplete
	case !e.telemetry:
		return NoTelemetry
	default:
		return NoCalls
	}
}

func (e usageEvidence) forTools(unresolvedTool bool) usageEvidence {
	e.uncertain = e.uncertain || unresolvedTool
	return e
}

type toolDeclarations struct {
	catalog    []string
	advertised map[string]struct{}
}

// classifyTools joins observed calls with declared names. A catalog can nominate
// candidates for non-use, not prove it. An observed name absent from a declared
// catalog is evidence that the catalog may be stale, so suppress those candidates.
func classifyTools(observed map[string]*Stats, declared toolDeclarations, evidence usageEvidence, unusedOnly bool) ([]Tool, int) {
	names := make(map[string]Tool, len(declared.catalog)+len(declared.advertised))
	for _, name := range declared.catalog {
		names[name] = Tool{Name: name, InCatalog: true}
	}
	for name := range declared.advertised {
		tool := names[name]
		tool.Name, tool.Advertised = name, true
		names[name] = tool
	}
	var tools []Tool
	uncataloged := 0
	for name, stats := range observed {
		tool := names[name]
		if !tool.InCatalog && declared.catalog != nil {
			uncataloged++
		}
		if !unusedOnly {
			stats.finish()
			tool.Name, tool.Status, tool.Stats = name, Used, *stats
			tools = append(tools, tool)
		}
	}
	evidence.incomplete = evidence.incomplete || uncataloged > 0
	status := evidence.status(false)
	if !unusedOnly || status == NoCalls {
		for name, tool := range names {
			if _, seen := observed[name]; !seen {
				tool.Status = status
				tools = append(tools, tool)
			}
		}
	}
	slices.SortFunc(tools, func(a, b Tool) int { return cmp.Compare(a.Name, b.Name) })
	return tools, uncataloged
}
