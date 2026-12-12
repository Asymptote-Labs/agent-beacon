package stats

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"
)

// RenderText writes the terminal-oriented report.
func RenderText(w io.Writer, report Report) {
	fmt.Fprintf(w, "%s (%s)  vs previous period\n\n", periodTitle(report.Period, report.GeneratedAt), periodRange(report.Period))
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "Sessions\t%d\t%s\n", report.Current.Sessions, signedInt(report.Comparison.Sessions))
	fmt.Fprintf(tw, "Spend\t%s\t%s\n", spend(report.Current.Tokens), percent(report.Comparison.EffectiveSpendPct))
	fmt.Fprintf(tw, "Tokens\t%d\t%s\n", report.Current.Tokens.TotalTokens, percent(report.Comparison.TokensPct))
	fmt.Fprintf(tw, "Cache hit rate\t%s\t%s\n", rate(report.Current.CacheHitRate), points(report.Comparison.CacheHitRatePoints))
	fmt.Fprintf(tw, "Tool failure rate\t%s\t%s\n", rate(report.Current.ToolFailureRate), points(report.Comparison.ToolFailureRatePoints))
	fmt.Fprintf(tw, "Commits linked\t%d\t%s\n", report.Current.CommitsLinked, signedInt(report.Comparison.CommitsLinked))
	fmt.Fprintf(tw, "Approvals requested\t%d\t%s\n", report.Current.ApprovalsRequested, signedInt(report.Comparison.ApprovalsRequested))
	fmt.Fprintf(tw, "Approvals denied\t%d\t%s\n", report.Current.ApprovalsDenied, signedInt(report.Comparison.ApprovalsDenied))
	_ = tw.Flush()

	if len(report.Current.ByHarness) > 0 {
		fmt.Fprintln(w, "\nBy agent")
		tw = tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "agent\tsessions\tspend\ttokens\tfail%")
		for _, group := range report.Current.ByHarness {
			fmt.Fprintf(tw, "%s\t%d\t$%.2f\t%d\t%s\n", group.Name, group.Sessions, group.EffectiveSpendUSD, group.Tokens, rate(group.ToolFailureRate))
		}
		_ = tw.Flush()
	}

	if len(report.Current.TopRepositories) > 0 {
		parts := make([]string, 0, len(report.Current.TopRepositories))
		for _, group := range report.Current.TopRepositories {
			parts = append(parts, fmt.Sprintf("%s ($%.2f, %d sessions)", repositoryLabel(group.Name), group.EffectiveSpendUSD, group.Sessions))
		}
		fmt.Fprintf(w, "\nTop repositories: %s\n", strings.Join(parts, ", "))
	}
	if report.Current.BusiestDay != nil {
		day, err := time.ParseInLocation("2006-01-02", report.Current.BusiestDay.Date, report.Period.Start.Location())
		label := report.Current.BusiestDay.Date
		if err == nil {
			label = day.Format("Mon Jan 2")
		}
		fmt.Fprintf(w, "Busiest day: %s (%d sessions)\n", label, report.Current.BusiestDay.Sessions)
	}
}

// RenderMarkdown writes a report suitable for a Markdown document.
func RenderMarkdown(w io.Writer, report Report) {
	fmt.Fprintf(w, "# %s\n\n", periodTitle(report.Period, report.GeneratedAt))
	fmt.Fprintf(w, "Period: %s. Compared with %s.\n\n", periodRange(report.Period), periodRange(report.PreviousPeriod))
	fmt.Fprintln(w, "| Metric | Current | vs previous period |")
	fmt.Fprintln(w, "| --- | ---: | ---: |")
	fmt.Fprintf(w, "| Sessions | %d | %s |\n", report.Current.Sessions, signedInt(report.Comparison.Sessions))
	fmt.Fprintf(w, "| Spend | %s | %s |\n", spend(report.Current.Tokens), percent(report.Comparison.EffectiveSpendPct))
	fmt.Fprintf(w, "| Tokens | %d | %s |\n", report.Current.Tokens.TotalTokens, percent(report.Comparison.TokensPct))
	fmt.Fprintf(w, "| Cache hit rate | %s | %s |\n", rate(report.Current.CacheHitRate), points(report.Comparison.CacheHitRatePoints))
	fmt.Fprintf(w, "| Tool failure rate | %s | %s |\n", rate(report.Current.ToolFailureRate), points(report.Comparison.ToolFailureRatePoints))
	fmt.Fprintf(w, "| Commits linked | %d | %s |\n", report.Current.CommitsLinked, signedInt(report.Comparison.CommitsLinked))
	fmt.Fprintf(w, "| Approvals requested | %d | %s |\n", report.Current.ApprovalsRequested, signedInt(report.Comparison.ApprovalsRequested))
	fmt.Fprintf(w, "| Approvals denied | %d | %s |\n", report.Current.ApprovalsDenied, signedInt(report.Comparison.ApprovalsDenied))

	if len(report.Current.ByHarness) > 0 {
		fmt.Fprintln(w, "\n## By agent")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| Agent | Sessions | Spend | Tokens | Failure rate |")
		fmt.Fprintln(w, "| --- | ---: | ---: | ---: | ---: |")
		for _, group := range report.Current.ByHarness {
			fmt.Fprintf(w, "| %s | %d | $%.2f | %d | %s |\n", escapeCell(group.Name), group.Sessions, group.EffectiveSpendUSD, group.Tokens, rate(group.ToolFailureRate))
		}
	}
	if len(report.Current.TopRepositories) > 0 {
		fmt.Fprintln(w, "\n## Top repositories")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| Repository | Sessions | Spend | Tokens | Failure rate |")
		fmt.Fprintln(w, "| --- | ---: | ---: | ---: | ---: |")
		for _, group := range report.Current.TopRepositories {
			fmt.Fprintf(w, "| %s | %d | $%.2f | %d | %s |\n", escapeCell(group.Name), group.Sessions, group.EffectiveSpendUSD, group.Tokens, rate(group.ToolFailureRate))
		}
	}
	if report.Current.BusiestDay != nil {
		fmt.Fprintf(w, "\nBusiest day: **%s** (%d sessions).\n", report.Current.BusiestDay.Date, report.Current.BusiestDay.Sessions)
	}
}

func periodTitle(period Period, now time.Time) string {
	day, _ := CalendarDay(now)
	week, _ := CalendarWeek(now)
	if period.Start.Equal(day.Start) && period.End.Equal(day.End) {
		return "Today"
	}
	if period.Start.Equal(week.Start) && period.End.Equal(week.End) {
		return "This week"
	}
	return "Agent activity"
}

func periodRange(period Period) string {
	end := period.End.Add(-time.Nanosecond)
	if !isMidnight(period.Start) || !isMidnight(period.End) {
		return fmt.Sprintf("%s–%s", period.Start.Format("Jan 2 3:04 PM"), period.End.Format("Jan 2 3:04 PM"))
	}
	if period.Start.Year() == end.Year() && period.Start.Month() == end.Month() {
		return fmt.Sprintf("%s %d–%d", period.Start.Format("Jan"), period.Start.Day(), end.Day())
	}
	return fmt.Sprintf("%s–%s", period.Start.Format("Jan 2"), end.Format("Jan 2"))
}

func isMidnight(value time.Time) bool {
	return value.Hour() == 0 && value.Minute() == 0 && value.Second() == 0 && value.Nanosecond() == 0
}

func spend(t TokenTotals) string {
	if t.UnpricedEvents > 0 {
		if t.EffectiveSpendUSD == 0 {
			return fmt.Sprintf("unknown (%d tokens unpriced)", t.UnpricedTokens)
		}
		if t.EstimatedSpendUSD > 0 {
			return fmt.Sprintf("$%.2f (partial; ≈ $%.2f estimated, %.0f%%; %d tokens unpriced)", t.EffectiveSpendUSD, t.EstimatedSpendUSD, t.EstimatedSpendShare*100, t.UnpricedTokens)
		}
		return fmt.Sprintf("$%.2f (partial; %d tokens unpriced)", t.EffectiveSpendUSD, t.UnpricedTokens)
	}
	if t.EstimatedSpendUSD > 0 {
		return fmt.Sprintf("$%.2f (≈ $%.2f estimated, %.0f%%)", t.EffectiveSpendUSD, t.EstimatedSpendUSD, t.EstimatedSpendShare*100)
	}
	return fmt.Sprintf("$%.2f", t.EffectiveSpendUSD)
}

func rate(value *float64) string {
	if value == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.1f%%", *value*100)
}

func percent(value *float64) string {
	if value == nil {
		return "n/a"
	}
	return fmt.Sprintf("%+.1f%%", *value)
}

func points(value *float64) string {
	if value == nil {
		return "n/a"
	}
	return fmt.Sprintf("%+.1f pts", *value)
}

func signedInt(value int) string { return fmt.Sprintf("%+d", value) }

func repositoryLabel(repository string) string {
	repository = strings.TrimRight(strings.ReplaceAll(repository, "\\", "/"), "/")
	if slash := strings.LastIndex(repository, "/"); slash >= 0 {
		return repository[slash+1:]
	}
	return repository
}

func escapeCell(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, "|", "\\|"), "\n", " ")
}
