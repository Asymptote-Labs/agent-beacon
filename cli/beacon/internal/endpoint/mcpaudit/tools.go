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

// classifyTools joins observed calls with declared names. A catalog can nominate
// candidates for non-use, not prove it. An observed name absent from a declared
// catalog is evidence that the catalog may be stale, so suppress those candidates.
func classifyTools(observed map[string]*Stats, catalogNames []string, evidence usageEvidence, unusedOnly bool) ([]Tool, int) {
	catalog := make(map[string]struct{}, len(catalogNames))
	for _, name := range catalogNames {
		catalog[name] = struct{}{}
	}
	var tools []Tool
	uncataloged := 0
	for name, stats := range observed {
		_, listed := catalog[name]
		if !listed && catalogNames != nil {
			uncataloged++
		}
		if !unusedOnly {
			stats.finish()
			tools = append(tools, Tool{Name: name, Status: Used, InCatalog: listed, Stats: *stats})
		}
	}
	evidence.incomplete = evidence.incomplete || uncataloged > 0
	status := evidence.status(false)
	if !unusedOnly || status == NoCalls {
		for _, name := range catalogNames {
			if _, seen := observed[name]; !seen {
				tools = append(tools, Tool{Name: name, Status: status, InCatalog: true})
			}
		}
	}
	slices.SortFunc(tools, func(a, b Tool) int { return cmp.Compare(a.Name, b.Name) })
	return tools, uncataloged
}
