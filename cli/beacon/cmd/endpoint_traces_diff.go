package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	plainTitleMaxRunes   = 80
	plainCommandMaxRunes = 120
	plainCommandMaxRows  = 25
)

var endpointTracesDiffCmd = &cobra.Command{
	Use:          "diff <trace-id-a> <trace-id-b>",
	Short:        "Compare two local traces side by side",
	Args:         cobra.ExactArgs(2),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		logPath := endpointTraceLogPath()
		offerTraceHistory(logPath, true)
		userMode := endpointUserMode()
		pricer, err := pricing.LoadPricer(pricing.Default(), pricing.DefaultOverridesPath(userMode), false)
		if err != nil {
			return err
		}
		diff, err := dashboard.DiffTraces(logPath, args[0], args[1], dashboard.TraceDiffOptions{
			UserMode: userMode,
			Pricer:   pricer,
		})
		if err != nil {
			return err
		}
		out := cmd.OutOrStdout()
		if endpointOpts.jsonOutput {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(diff)
		}
		printPlainTraceDiff(out, diff)
		return nil
	},
}

func printPlainTraceDiff(out io.Writer, diff dashboard.TraceDiffResultV1) {
	tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TRACE\tA\tB")
	fmt.Fprintf(tw, "ID\t%s\t%s\n", diff.A.Trace.ID, diff.B.Trace.ID)
	fmt.Fprintf(tw, "Harness\t%s\t%s\n", dashOr(diff.A.Trace.Harness.Name), dashOr(diff.B.Trace.Harness.Name))
	fmt.Fprintf(tw, "Model\t%s\t%s\n", traceSummaryModel(diff.A.Trace), traceSummaryModel(diff.B.Trace))
	fmt.Fprintf(tw, "Title\t%s\t%s\n",
		truncatePlainCell(traceFirstNonEmpty(diff.A.Trace.Title, diff.A.Trace.ID), plainTitleMaxRunes),
		truncatePlainCell(traceFirstNonEmpty(diff.B.Trace.Title, diff.B.Trace.ID), plainTitleMaxRunes),
	)
	fmt.Fprintf(tw, "Events\t%d\t%d\n", diff.Events.TotalA, diff.Events.TotalB)
	_ = tw.Flush()

	fmt.Fprintln(out)
	tw = tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TOKENS & COST\tA\tB\tDELTA (B-A)")
	fmt.Fprintf(tw, "Input tokens\t%d\t%d\t%s\n", diff.Tokens.A.InputTokens, diff.Tokens.B.InputTokens, signedInt64(diff.Tokens.Delta.InputTokens))
	fmt.Fprintf(tw, "Output tokens\t%d\t%d\t%s\n", diff.Tokens.A.OutputTokens, diff.Tokens.B.OutputTokens, signedInt64(diff.Tokens.Delta.OutputTokens))
	fmt.Fprintf(tw, "Cache read\t%d\t%d\t%s\n", diff.Tokens.A.CacheReadInputTokens, diff.Tokens.B.CacheReadInputTokens, signedInt64(diff.Tokens.Delta.CacheReadInputTokens))
	fmt.Fprintf(tw, "Cache create\t%d\t%d\t%s\n", diff.Tokens.A.CacheCreationInputTokens, diff.Tokens.B.CacheCreationInputTokens, signedInt64(diff.Tokens.Delta.CacheCreationInputTokens))
	if diff.Tokens.A.CacheCreation1hInputTokens > 0 || diff.Tokens.B.CacheCreation1hInputTokens > 0 {
		fmt.Fprintf(tw, "Cache create (1h)\t%d\t%d\t%s\n", diff.Tokens.A.CacheCreation1hInputTokens, diff.Tokens.B.CacheCreation1hInputTokens, signedInt64(diff.Tokens.Delta.CacheCreation1hInputTokens))
	}
	if diff.Tokens.A.ReasoningOutputTokens > 0 || diff.Tokens.B.ReasoningOutputTokens > 0 {
		fmt.Fprintf(tw, "Reasoning tokens\t%d\t%d\t%s\n", diff.Tokens.A.ReasoningOutputTokens, diff.Tokens.B.ReasoningOutputTokens, signedInt64(diff.Tokens.Delta.ReasoningOutputTokens))
	}
	fmt.Fprintf(tw, "Total tokens\t%d\t%d\t%s\n", diff.Tokens.A.TotalTokens, diff.Tokens.B.TotalTokens, signedInt64(diff.Tokens.Delta.TotalTokens))
	if diff.Tokens.A.ReportedCostUSD > 0 || diff.Tokens.B.ReportedCostUSD > 0 {
		fmt.Fprintf(tw, "Reported cost (USD)\t%s\t%s\t%s\n",
			formatUSDValue(diff.Tokens.A.ReportedCostUSD),
			formatUSDValue(diff.Tokens.B.ReportedCostUSD),
			formatUSDDelta(diff.Tokens.Delta.ReportedCostUSD),
		)
	}
	if diff.Tokens.A.EstimatedCostUSD > 0 || diff.Tokens.B.EstimatedCostUSD > 0 {
		fmt.Fprintf(tw, "Estimated cost (USD)\t%s\t%s\t%s\n",
			formatUSDValue(diff.Tokens.A.EstimatedCostUSD),
			formatUSDValue(diff.Tokens.B.EstimatedCostUSD),
			formatUSDDelta(diff.Tokens.Delta.EstimatedCostUSD),
		)
	}
	if diff.Tokens.A.EffectiveCostUSD > 0 || diff.Tokens.B.EffectiveCostUSD > 0 {
		fmt.Fprintf(tw, "Effective cost (USD)\t%s\t%s\t%s\n",
			formatUSDValue(diff.Tokens.A.EffectiveCostUSD),
			formatUSDValue(diff.Tokens.B.EffectiveCostUSD),
			formatUSDDelta(diff.Tokens.Delta.EffectiveCostUSD),
		)
	}
	deltaNote := "-"
	if diff.Tokens.Delta.Approximate {
		deltaNote = "approximate"
	}
	fmt.Fprintf(tw, "Usage source\t%s\t%s\t%s\n", formatUsageSource(diff.Tokens.A), formatUsageSource(diff.Tokens.B), deltaNote)
	_ = tw.Flush()
	if diff.Tokens.Delta.Approximate {
		fmt.Fprintln(out, "Note: at least one side uses pre-upgrade history or partial logs without full deduplication keys; token/cost deltas are approximate.")
	}

	fmt.Fprintln(out)
	tw = tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TOOLS & ERRORS\tA\tB\tDELTA (B-A)")
	fmt.Fprintf(tw, "Tool calls\t%d\t%d\t%s\n", diff.Tools.TotalA, diff.Tools.TotalB, signedInt(diff.Tools.Delta))
	fmt.Fprintf(tw, "Failed tools\t%d\t%d\t%s\n", diff.Tools.FailedToolsA, diff.Tools.FailedToolsB, signedInt(diff.Tools.FailedDelta))
	fmt.Fprintf(tw, "Error events\t%d\t%d\t%s\n", diff.Tools.ErrorEventsA, diff.Tools.ErrorEventsB, signedInt(diff.Tools.ErrorsDelta))
	for _, row := range diff.Tools.ByTool {
		fmt.Fprintf(tw, "Tool: %s\t%d\t%d\t%s\n", cleanTraceDiffCell(row.Name), row.A, row.B, signedInt(row.Delta))
	}
	_ = tw.Flush()

	fmt.Fprintln(out)
	fmt.Fprintf(out, "COMMANDS (A: %d total / %d failed, B: %d total / %d failed, delta: %s)\n",
		diff.Commands.TotalA, diff.Commands.FailedA, diff.Commands.TotalB, diff.Commands.FailedB, signedInt(diff.Commands.Delta))
	printDiffSet(out, diff.Commands.OnlyA, diff.Commands.OnlyB, diff.Commands.Both, plainCommandMaxRows, plainCommandMaxRunes)

	fmt.Fprintln(out)
	fmt.Fprintln(out, "FILES MODIFIED")
	printDiffSet(out, diff.Files.Modified.OnlyA, diff.Files.Modified.OnlyB, diff.Files.Modified.Both, 0, 0)

	fmt.Fprintln(out)
	fmt.Fprintln(out, "FILES TOUCHED")
	printDiffSet(out, diff.Files.Touched.OnlyA, diff.Files.Touched.OnlyB, diff.Files.Touched.Both, 0, 0)
}

func printDiffSet(out io.Writer, onlyA, onlyB, both []string, maxPerBucket, maxRunes int) {
	if len(onlyA) == 0 && len(onlyB) == 0 && len(both) == 0 {
		fmt.Fprintln(out, "  (none)")
		return
	}
	printBucket := func(prefix string, items []string) {
		shown := items
		if maxPerBucket > 0 && len(items) > maxPerBucket {
			shown = items[:maxPerBucket]
		}
		for _, item := range shown {
			cell := cleanTraceDiffCell(item)
			if maxRunes > 0 {
				cell = truncatePlainCell(cell, maxRunes)
			}
			fmt.Fprintf(out, "  %s %s\n", prefix, cell)
		}
		if len(shown) < len(items) {
			fmt.Fprintf(out, "  ... (%d more omitted; pass --json for full output)\n", len(items)-len(shown))
		}
	}
	printBucket("- [only A]", onlyA)
	printBucket("+ [only B]", onlyB)
	printBucket("= [both]  ", both)
}

func traceSummaryModel(trace asymptoteobserve.TraceSummaryV1) string {
	if trace.Model == nil || trace.Model.Primary == "" {
		return "-"
	}
	return cleanTraceDiffCell(trace.Model.Primary)
}

func cleanTraceDiffCell(text string) string {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return "-"
	}
	return strings.Join(fields, " ")
}

func truncatePlainCell(text string, maxRunes int) string {
	cleaned := cleanTraceDiffCell(text)
	if maxRunes <= 0 {
		return cleaned
	}
	runes := []rune(cleaned)
	if len(runes) <= maxRunes {
		return cleaned
	}
	if maxRunes <= 1 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-1]) + "…"
}

func dashOr(value string) string {
	value = cleanTraceDiffCell(value)
	if value == "" {
		return "-"
	}
	return value
}

func signedInt(n int) string {
	if n > 0 {
		return fmt.Sprintf("+%d", n)
	}
	return fmt.Sprintf("%d", n)
}

func signedInt64(n int64) string {
	if n > 0 {
		return fmt.Sprintf("+%d", n)
	}
	return fmt.Sprintf("%d", n)
}

func formatUsageSource(t dashboard.TraceDiffTokensV1) string {
	if t.Approximate && !strings.Contains(t.Source, "approximate") {
		return t.Source + " (approximate)"
	}
	return t.Source
}

func formatUSDValue(v float64) string {
	if v == 0 {
		return "-"
	}
	return fmt.Sprintf("$%.4f", v)
}

func formatUSDDelta(v float64) string {
	if v > 0 {
		return fmt.Sprintf("+$%.4f", v)
	}
	if v < 0 {
		return fmt.Sprintf("-$%.4f", -v)
	}
	return "$0.0000"
}
