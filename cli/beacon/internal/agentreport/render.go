package agentreport

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// highlights are the report's headline sentences, ordered by how much a reader would want to
// know them: what the agents did that is risky first, then what they cost and what they used.
// Each one is a fact the report's sections back with numbers.
func highlights(r Report) []string {
	var out []string
	if f := r.Findings; f.Critical+f.High > 0 {
		out = append(out, fmt.Sprintf("%s at high or critical severity across %s.",
			plural(f.Critical+f.High, "finding", "findings"), plural(sessionsOfTop(r), "session", "sessions")))
	}
	if c := r.CredentialReads; c.Reads > 0 {
		titles := make([]string, 0, 3)
		for i, s := range c.Stores {
			if i == 3 {
				break
			}
			titles = append(titles, s.Title)
		}
		more := ""
		if len(c.Stores) > 3 {
			more = fmt.Sprintf(" and %d more", len(c.Stores)-3)
		}
		out = append(out, fmt.Sprintf("Agents read credentials %s in %s: %s%s.",
			plural(c.Reads, "time", "times"), plural(c.Sessions, "session", "sessions"), strings.Join(titles, ", "), more))
	}
	if n := countRisky(r); n > 0 {
		out = append(out, fmt.Sprintf("%s flagged as risky.", plural(n, "command was", "commands were")))
	}
	if flagged := flaggedByIntel(r); flagged > 0 {
		out = append(out, fmt.Sprintf("Beacon Intel flagged %s agents used.", plural(flagged, "MCP server or skill", "MCP servers or skills")))
	}
	if r.Spend != nil && r.Spend.EffectiveUSD > 0 {
		basis := "estimated at list price"
		if r.Spend.Basis == tokens.CostSourceReported {
			basis = "as reported by the agents"
		} else if r.Spend.Basis == tokens.CostSourceMixed {
			basis = "reported where agents report it, otherwise estimated at list price"
		}
		out = append(out, fmt.Sprintf("About %s in model spend (%s).", usd(r.Spend.EffectiveUSD), basis))
	}
	if len(r.Agents) > 0 {
		out = append(out, fmt.Sprintf("%s ran %s with %s.",
			plural(len(r.Agents), "agent", "agents"), plural(r.Sessions, "session", "sessions"), plural(len(r.Models), "model", "models")))
	}
	if n := len(r.MCPServers); n > 0 {
		out = append(out, fmt.Sprintf("Agents called %s.", plural(n, "MCP server", "MCP servers")))
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func sessionsOfTop(r Report) int {
	n := 0
	for _, f := range r.TopFindings {
		if f.Severity == asymptoteobserve.SeverityHigh || f.Severity == asymptoteobserve.SeverityCritical {
			n += f.Sessions
		}
	}
	return n
}

func countRisky(r Report) int {
	n := 0
	for _, c := range r.RiskyCommands {
		n += c.Count
	}
	return n
}

// flaggedByIntel counts the MCP servers and skills Intel rated high or medium risk. Not found and
// ambiguous are not clean, but they are not a flag either.
func flaggedByIntel(r Report) int {
	n := 0
	flagged := func(v *IntelVerdict) bool {
		return v != nil && IntelFlagged(v.Verdict)
	}
	for _, s := range r.MCPServers {
		if flagged(s.Intel) {
			n++
		}
	}
	for _, s := range r.Skills {
		if flagged(s.Intel) {
			n++
		}
	}
	return n
}

// RenderOptions shapes RenderText.
type RenderOptions struct {
	// Limit caps every list; zero means 5.
	Limit int
	// Brief prints only the headline, highlights and top findings: what connect shows.
	Brief bool
}

// RenderText writes the report for a terminal.
func RenderText(w io.Writer, r Report, opts RenderOptions) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 5
	}
	fmt.Fprintf(w, "What your AI agents did %s\n", describeWindow(r.Window))
	if r.Events == 0 {
		fmt.Fprintln(w, "  No agent activity in this window yet. Run any supported agent; its sessions show up here.")
		return
	}
	for _, h := range r.Highlights {
		fmt.Fprintf(w, "  • %s\n", h)
	}
	if len(r.TopFindings) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Top findings")
		for i, f := range r.TopFindings {
			fmt.Fprintf(w, "  %d. [%s] %s: %s in %s\n", i+1, strings.ToUpper(string(f.Severity)), f.Title,
				plural(f.Count, "time", "times"), plural(f.Sessions, "session", "sessions"))
			if f.Session != "" {
				fmt.Fprintf(w, "     latest: beacon endpoint traces show %s\n", f.Session)
			}
		}
	}
	if opts.Brief {
		return
	}

	section(w, "Agents", len(r.Agents), limit, func(i int) string {
		a := r.Agents[i]
		line := fmt.Sprintf("%s: %s, %s", a.Harness, plural(a.Sessions, "session", "sessions"), plural(a.Events, "event", "events"))
		if a.CostUSD > 0 {
			line += ", " + usd(a.CostUSD)
		}
		return line
	})
	section(w, "Models", len(r.Models), limit, func(i int) string {
		m := r.Models[i]
		line := fmt.Sprintf("%s: %s in, %s out", m.Model, compact(m.InputTokens), compact(m.OutputTokens))
		if m.CostUSD > 0 {
			line += ", " + usd(m.CostUSD)
		}
		return line
	})
	if r.Spend != nil {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "Spend: %s (reported %s, list-price estimate %s)\n", usd(r.Spend.EffectiveUSD), usd(r.Spend.ReportedUSD), usd(r.Spend.EstimatedUSD))
		if n := len(r.Spend.UnpricedModels); n > 0 {
			fmt.Fprintf(w, "  %s could not be priced: %s\n", plural(n, "model", "models"), strings.Join(r.Spend.UnpricedModels, ", "))
		}
	}
	section(w, "MCP servers", len(r.MCPServers), limit, func(i int) string {
		s := r.MCPServers[i]
		return fmt.Sprintf("%s: %s in %s%s", s.Server, plural(s.Calls, "call", "calls"), plural(s.Sessions, "session", "sessions"), intelSuffix(s.Intel))
	})
	section(w, "Skills offered to agents", len(r.Skills), limit, func(i int) string {
		s := r.Skills[i]
		return fmt.Sprintf("%s: %s%s", s.Name, plural(s.Sessions, "session", "sessions"), intelSuffix(s.Intel))
	})
	if !r.IntelChecked && len(r.MCPServers)+len(r.Skills) > 0 {
		fmt.Fprintln(w, "  Check them against Beacon Intel: beacon report --intel")
	}
	if r.CredentialReads.Checked {
		section(w, "Credential stores read", len(r.CredentialReads.Stores), limit, func(i int) string {
			s := r.CredentialReads.Stores[i]
			return fmt.Sprintf("%s: %s in %s", s.Title, plural(s.Reads, "read", "reads"), plural(s.Sessions, "session", "sessions"))
		})
	}
	section(w, "Risky commands", len(r.RiskyCommands), limit, func(i int) string {
		c := r.RiskyCommands[i]
		return fmt.Sprintf("[%s] %s: %s", strings.ToUpper(string(c.Severity)), c.Title, plural(c.Count, "time", "times"))
	})
}

func section(w io.Writer, title string, n, limit int, line func(int) string) {
	if n == 0 {
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, title)
	for i := 0; i < n && i < limit; i++ {
		fmt.Fprintf(w, "  %s\n", line(i))
	}
	if n > limit {
		fmt.Fprintf(w, "  … and %d more (--json for all)\n", n-limit)
	}
}

func intelSuffix(v *IntelVerdict) string {
	if v == nil {
		return ""
	}
	verdict := v.Verdict
	if verdict == "" {
		verdict = "unknown"
	}
	if v.NameOnly {
		verdict += ", matched by name only"
	}
	return " [Intel: " + verdict + "]"
}

func describeWindow(w Window) string {
	switch {
	case !w.Since.IsZero() && !w.Until.IsZero():
		days := int(w.Until.Sub(w.Since).Round(24*time.Hour) / (24 * time.Hour))
		if days >= 1 {
			return fmt.Sprintf("in the last %s", plural(days, "day", "days"))
		}
		return fmt.Sprintf("since %s", w.Since.Local().Format("Jan 2 15:04"))
	case !w.Since.IsZero():
		return fmt.Sprintf("since %s", w.Since.Local().Format("Jan 2"))
	default:
		return "in the runtime log"
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func usd(v float64) string {
	if v > 0 && v < 0.01 {
		return "<$0.01"
	}
	return fmt.Sprintf("$%.2f", v)
}

func compact(n int64) string {
	switch {
	case n >= 1_000_000_000:
		return fmt.Sprintf("%.1fB", float64(n)/1e9)
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	default:
		return fmt.Sprintf("%d", n)
	}
}

// IntelFlagged reports whether a verdict is one the report calls out.
func IntelFlagged(verdict string) bool {
	switch strings.ToLower(strings.TrimSpace(verdict)) {
	case "high", "medium", "critical", "malicious":
		return true
	}
	return false
}

// IntelFlaggedCount counts the MCP servers and skills Intel rated as a risk worth calling out.
func IntelFlaggedCount(r Report) int { return flaggedByIntel(r) }

// RiskyCommandCount counts the risky-command findings.
func RiskyCommandCount(r Report) int { return countRisky(r) }
