package statusline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestDefaultFormatMatchesTheStatusBar(t *testing.T) {
	got := Format(View{
		SessionCost:  1.84,
		TodayCost:    12.4,
		Harnesses:    4,
		CacheKnown:   true,
		CacheRate:    0.91,
		ContextKnown: true,
		ContextRatio: 0.62,
	}, "")
	want := "◆ beacon  $1.84 session · $12.40 today (4 agents) · cache 91% · ctx 62%"
	if got != want {
		t.Fatalf("format = %q, want %q", got, want)
	}
}

func TestFormatMarksEstimatesAndUnknownRates(t *testing.T) {
	got := Format(View{
		SessionCost:      0.5,
		SessionEstimated: true,
		TodayCost:        0,
		Harnesses:        1,
	}, "")
	want := "◆ beacon  ~$0.50 session · $0.00 today (1 agent) · cache - · ctx -"
	if got != want {
		t.Fatalf("format = %q, want %q", got, want)
	}
	custom := Format(View{Findings: 0, SessionCost: 1}, "spend {session_cost} findings {findings}")
	if custom != "spend $1.00 findings 0" {
		t.Fatalf("custom format = %q", custom)
	}
}

func TestStatuslineJoinsTwoHarnesses(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	cost := 1.5
	lines := []string{
		usageLine(now.Add(-48*time.Hour), "cursor", "old", "gpt-4o", 50, 0, 0, f64(9.99), ""),
		usageLine(now, "claude_code", "s1", "claude-sonnet-4-5", 100, 0, 900, &cost, `"gen_ai":{"usage":{"input_tokens":100,"cache_read":{"input_tokens":900},"cost_usd":1.5},"context":{"used_tokens":124000,"limit_tokens":200000}}`),
		usageLine(now, "codex_cli", "s2", "gpt-4o", 1000, 500, 0, nil, ""),
	}
	// usageLine already wrote gen_ai for the claude row when extra is empty.
	// The claude row needs context, so build it directly.
	lines[1] = fmt.Sprintf(
		`{"timestamp":%q,"harness":{"name":"claude_code"},"session":{"id":"s1"},"model":"claude-sonnet-4-5","event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":100,"cache_read":{"input_tokens":900},"cost_usd":1.5},"context":{"used_tokens":124000,"limit_tokens":200000}}}`,
		schema.FormatTimestamp(now),
	)
	writeLog(t, logPath, lines...)
	opts := testOpts(dir, logPath, "s1", now)
	view, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	line := Format(view, "")
	for _, want := range []string{"$1.50 session", "2 agents", "cache 90%", "ctx 62%"} {
		if !strings.Contains(line, want) {
			t.Errorf("line missing %q: %s", want, line)
		}
	}
	if strings.Contains(line, "9.99") || strings.Contains(line, "~$1.50") {
		t.Fatalf("line = %s", line)
	}
	if view.SessionEstimated {
		t.Fatalf("reported session marked estimated: %+v", view)
	}
	if !view.TodayEstimated {
		t.Fatalf("mixed today total unmarked: %+v line %s", view, line)
	}
	codex := opts
	codex.SessionID = "s2"
	codex.CacheDir = filepath.Join(dir, "cache-s2")
	codexView, err := Load(codex)
	if err != nil {
		t.Fatal(err)
	}
	if !codexView.SessionEstimated || !strings.Contains(Format(codexView, ""), "~$") {
		t.Fatalf("codex view = %+v line %s", codexView, Format(codexView, ""))
	}
	report := aggregateFile(t, logPath)
	if got := sessionUsage(report, "s1"); got.TotalTokens() != view.SessionTokens || got.EffectiveCostUSD != view.SessionCost {
		t.Fatalf("session = %+v, aggregate tokens %d cost %v", view, got.TotalTokens(), got.EffectiveCostUSD)
	}
	if testenv.HasPOSIXFileModes() {
		for _, name := range []string{"cache.json", "replay.jsonl", "lock"} {
			info, err := os.Stat(filepath.Join(opts.CacheDir, name))
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s mode = %o, want 600", name, info.Mode().Perm())
			}
		}
		info, err := os.Stat(opts.CacheDir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Errorf("cache dir mode = %o, want 700", info.Mode().Perm())
		}
	}

	// A warm call must not need the replay. Corrupting it would change the
	// numbers if the rollup were not what got read.
	if err := os.WriteFile(filepath.Join(opts.CacheDir, "replay.jsonl"), []byte("not-json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	if again.SessionTokens != view.SessionTokens || again.SessionCost != view.SessionCost || again.Harnesses != view.Harnesses {
		t.Fatalf("warm = %+v, first %+v", again, view)
	}
}

func TestStatuslineCumulativeAppendDoesNotDoubleCount(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	writeLog(t, logPath, cumulativeLine(now, 1000))
	opts := testOpts(dir, logPath, "s", now)
	first, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	if first.SessionTokens != 1000 {
		t.Fatalf("first tokens = %d, want 1000", first.SessionTokens)
	}
	appendLog(t, logPath, cumulativeLine(now.Add(time.Second), 2500))
	second, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	if second.SessionTokens != 2500 {
		t.Fatalf("tokens = %d, want 2500 from the counter, not 3500", second.SessionTokens)
	}
	if got := aggregateFile(t, logPath); sessionUsage(got, "s").TotalTokens() != 2500 {
		t.Fatalf("aggregate tokens = %d", sessionUsage(got, "s").TotalTokens())
	}
}

func TestStatuslineArchiveIsReadBeforeTheActiveLog(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	writeLog(t, logPath+".1", cumulativeLine(now, 1000))
	writeLog(t, logPath, cumulativeLine(now.Add(time.Second), 3000))
	view, err := Load(testOpts(dir, logPath, "s", now))
	if err != nil {
		t.Fatal(err)
	}
	if view.SessionTokens != 3000 {
		t.Fatalf("tokens = %d, want 3000 (archive then active)", view.SessionTokens)
	}
}

func TestStatuslineReadsTheLocalViewOldestFirstAndSkipsOlderArchives(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	// .6 is outside the local view. Reading it would make this series total 50900.
	writeLog(t, logPath+".6", cumulativeLine(now.Add(-3*time.Second), 50000))
	writeLog(t, logPath+".5", cumulativeLine(now.Add(-2*time.Second), 100))
	writeLog(t, logPath+".1", cumulativeLine(now.Add(-time.Second), 400))
	writeLog(t, logPath, cumulativeLine(now, 900))
	view, err := Load(testOpts(dir, logPath, "s", now))
	if err != nil {
		t.Fatal(err)
	}
	if view.SessionTokens != 900 {
		t.Fatalf("tokens = %d, want 900 from .5, .1, then the live log", view.SessionTokens)
	}
}

func TestStatuslinePollOnlySessionKeepsContextAndSuppressedPollDoesNotOverwriteLive(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	pollOnly := fmt.Sprintf(
		`{"timestamp":%q,"harness":{"name":"fx","collection_method":"poll"},"session":{"id":"p1"},"model":"gpt-4o","event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":64000}}}`,
		schema.FormatTimestamp(now),
	)
	live := fmt.Sprintf(
		`{"timestamp":%q,"harness":{"name":"claude_code","collection_method":"otlp"},"session":{"id":"l1"},"model":"claude-sonnet-4-5","event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":100000}}}`,
		schema.FormatTimestamp(now),
	)
	suppressedPoll := fmt.Sprintf(
		`{"timestamp":%q,"harness":{"name":"claude_code","collection_method":"poll"},"session":{"id":"l1"},"model":"claude-sonnet-4-5","event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":180000}}}`,
		schema.FormatTimestamp(now.Add(time.Second)),
	)
	piMessage := fmt.Sprintf(
		`{"timestamp":%q,"harness":{"name":"pi_cli","collection_method":"poll"},"session":{"id":"c1"},"model":"gpt-4o","event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":64000}}}`,
		schema.FormatTimestamp(now),
	)
	piCompaction := fmt.Sprintf(
		`{"timestamp":%q,"harness":{"name":"pi_cli","collection_method":"poll"},"session":{"id":"c1"},"model":"gpt-4o","event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":120000}},"raw":{"token_source":"compaction"}}`,
		schema.FormatTimestamp(now.Add(time.Second)),
	)
	writeLog(t, logPath, pollOnly, live, suppressedPoll, piMessage, piCompaction)

	pView, err := Load(testOpts(dir, logPath, "p1", now))
	if err != nil {
		t.Fatal(err)
	}
	if !pView.ContextKnown || pView.ContextRatio < 0.49 || pView.ContextRatio > 0.51 {
		t.Fatalf("poll-only context = known %v ratio %v, want 50%%", pView.ContextKnown, pView.ContextRatio)
	}

	lOpts := testOpts(dir, logPath, "l1", now)
	lView, err := Load(lOpts)
	if err != nil {
		t.Fatal(err)
	}
	if !lView.ContextKnown || lView.ContextRatio < 0.49 || lView.ContextRatio > 0.51 {
		t.Fatalf("live+poll context = known %v ratio %v, want 50%% from live", lView.ContextKnown, lView.ContextRatio)
	}

	cView, err := Load(testOpts(dir, logPath, "c1", now))
	if err != nil {
		t.Fatal(err)
	}
	if !cView.ContextKnown || cView.ContextRatio < 0.49 || cView.ContextRatio > 0.51 {
		t.Fatalf("compacted context = known %v ratio %v, want 50%% from the message", cView.ContextKnown, cView.ContextRatio)
	}
}

func TestStatuslineFallbackModelResolvesOnWarmCacheHit(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	noModel := fmt.Sprintf(
		`{"timestamp":%q,"harness":{"name":"claude_code"},"session":{"id":"s1"},"event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":64000}}}`,
		schema.FormatTimestamp(now),
	)
	writeLog(t, logPath, noModel)

	// Another session builds the cache first without s1's stdin model.
	if _, err := Load(testOpts(dir, logPath, "other", now)); err != nil {
		t.Fatal(err)
	}
	opts := testOpts(dir, logPath, "s1", now)
	opts.Model = "gpt-4o"
	view, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !view.ContextKnown || view.ContextRatio < 0.49 || view.ContextRatio > 0.51 {
		t.Fatalf("warm fallback context = known %v ratio %v, want 50%%", view.ContextKnown, view.ContextRatio)
	}
}

func TestStatuslineNonUsageAppendSkipsReplay(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	writeLog(t, logPath, usageLine(now, "claude_code", "s1", "gpt-4o", 100, 50, 0, f64(1.25), ""))
	opts := testOpts(dir, logPath, "s1", now)
	first, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt replay.jsonl so any full reload would wipe the session total.
	if err := os.WriteFile(filepath.Join(opts.CacheDir, "replay.jsonl"), []byte("not-json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	appendLog(t, logPath, fmt.Sprintf(`{"timestamp":%q,"harness":{"name":"claude_code"},"session":{"id":"s1"},"event":{"action":"tool.invoked"}}`, schema.FormatTimestamp(now.Add(time.Second))))
	second, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	if second.SessionTokens != first.SessionTokens || second.SessionCost != first.SessionCost {
		t.Fatalf("after non-usage append = %+v, want %+v", second, first)
	}
}

func TestStatuslineContextIgnoresMetricDatapoints(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	request := fmt.Sprintf(
		`{"timestamp":%q,"harness":{"name":"claude_code"},"session":{"id":"s"},"model":"claude-sonnet-4-5","event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":100,"cache_read":{"input_tokens":900}},"context":{"used_tokens":124000,"limit_tokens":200000}}}`,
		schema.FormatTimestamp(now),
	)
	// One token type, summed over the export. Reading it as context is 240%.
	metric := fmt.Sprintf(
		`{"timestamp":%q,"harness":{"name":"claude_code"},"session":{"id":"s"},"model":"claude-sonnet-4-5","event":{"action":"token.usage"},"gen_ai":{"usage":{"cache_read":{"input_tokens":480000}}},"raw":{"metric_name":"claude_code.token.usage","metric_temporality":"delta"}}`,
		schema.FormatTimestamp(now.Add(time.Second)),
	)
	writeLog(t, logPath, request, metric)
	view, err := Load(testOpts(dir, logPath, "s", now))
	if err != nil {
		t.Fatal(err)
	}
	if !view.ContextKnown || view.ContextRatio < 0.61 || view.ContextRatio > 0.63 {
		t.Fatalf("context = known %v ratio %v, want 62%% from the request", view.ContextKnown, view.ContextRatio)
	}
}

func TestStatuslineContextFollowsThePayloadModelPastSideRequests(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	request := func(at time.Time, model string, input int64) string {
		return fmt.Sprintf(
			`{"timestamp":%q,"harness":{"name":"claude_code"},"session":{"id":"s"},"model":%q,"event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":%d}}}`,
			schema.FormatTimestamp(at), model, input,
		)
	}
	// The conversation's turn, then a Haiku title call under the same session.
	writeLog(t, logPath,
		request(now, "claude-opus-4-1-20250805", 150000),
		request(now.Add(time.Second), "claude-haiku-4-5-20251001", 3000),
	)
	for _, tt := range []struct {
		name, model string
		lo, hi      float64
	}{
		{name: "payload names the conversation's model", model: "claude-opus-4-1", lo: 0.74, hi: 0.76},
		{name: "payload with a context marker", model: "claude-opus-4-1[1m]", lo: 0.74, hi: 0.76},
		{name: "no request of the payload's model falls back to the latest", model: "claude-sonnet-4-5", lo: 0.01, hi: 0.02},
		{name: "no payload model falls back to the latest", model: "", lo: 0.01, hi: 0.02},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := testOpts(dir, logPath, "s", now)
			opts.Model = tt.model
			view, err := Load(opts)
			if err != nil {
				t.Fatal(err)
			}
			if !view.ContextKnown || view.ContextRatio < tt.lo || view.ContextRatio > tt.hi {
				t.Fatalf("context = known %v ratio %v, want between %v and %v", view.ContextKnown, view.ContextRatio, tt.lo, tt.hi)
			}
		})
	}
}

func TestStatuslineTodayDifferencesACumulativeCounterAtMidnight(t *testing.T) {
	loc := time.Local
	now := time.Now().In(loc)
	todayNoon := time.Date(now.Year(), now.Month(), now.Day(), 12, 0, 0, 0, loc)
	yesterday := todayNoon.Add(-24 * time.Hour)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	writeLog(t, logPath,
		cumulativeLine(yesterday, 1000),
		cumulativeLine(todayNoon, 2500),
	)
	view, err := Load(testOpts(dir, logPath, "s", todayNoon))
	if err != nil {
		t.Fatal(err)
	}
	if view.SessionTokens != 2500 {
		t.Fatalf("session tokens = %d, want the whole counter 2500", view.SessionTokens)
	}
	if view.TodayCost <= 0 || view.TodayCost >= view.SessionCost {
		t.Fatalf("today cost = %v, session cost = %v, want only the post-midnight delta", view.TodayCost, view.SessionCost)
	}
}

func TestStatuslineCacheNoticesRotationTruncationAndAPartialLine(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	writeLog(t, logPath, usageLine(now, "claude_code", "s", "gpt-4o", 10, 0, 0, nil, ""))
	opts := testOpts(dir, logPath, "s", now)
	first, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	if first.SessionTokens != 10 {
		t.Fatalf("tokens = %d", first.SessionTokens)
	}

	writeLog(t, logPath, usageLine(now, "codex_cli", "other", "gpt-4o", 4, 0, 0, nil, ""))
	rotated, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.SessionTokens != 0 {
		t.Fatalf("after rotation tokens = %d, want the new file's other session", rotated.SessionTokens)
	}

	writeLog(t, logPath,
		usageLine(now, "claude_code", "s", "gpt-4o", 10, 0, 0, nil, ""),
		usageLine(now, "claude_code", "s", "gpt-4o", 25, 0, 0, nil, ""),
	)
	opts.CacheDir = filepath.Join(dir, "cache-trunc")
	both, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	if both.SessionTokens != 35 {
		t.Fatalf("tokens = %d, want 35", both.SessionTokens)
	}
	writeLog(t, logPath, usageLine(now, "claude_code", "s", "gpt-4o", 10, 0, 0, nil, ""))
	short, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	if short.SessionTokens != 10 {
		t.Fatalf("after truncation tokens = %d, want 10", short.SessionTokens)
	}

	partial := filepath.Join(dir, "partial.jsonl")
	body := usageLine(now, "claude_code", "s", "gpt-4o", 7, 0, 0, nil, "")
	if err := os.WriteFile(partial, []byte(body[:len(body)-1]), 0o600); err != nil {
		t.Fatal(err)
	}
	popts := testOpts(dir, partial, "s", now)
	popts.CacheDir = filepath.Join(dir, "cache-partial")
	missing, err := Load(popts)
	if err != nil {
		t.Fatal(err)
	}
	if missing.SessionTokens != 0 {
		t.Fatalf("partial line counted %d tokens", missing.SessionTokens)
	}
	appendLog(t, partial, body[len(body)-1:]+"\n")
	done, err := Load(popts)
	if err != nil {
		t.Fatal(err)
	}
	if done.SessionTokens != 7 {
		t.Fatalf("completed line tokens = %d, want 7", done.SessionTokens)
	}
}

func TestStatuslineMissingLogIsEmpty(t *testing.T) {
	dir := t.TempDir()
	view, err := Load(Options{
		LogPath:   filepath.Join(dir, "missing.jsonl"),
		CacheDir:  filepath.Join(dir, "cache"),
		SessionID: "s",
		Now:       time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if view.SessionCost != 0 || view.SessionTokens != 0 || view.Harnesses != 0 {
		t.Fatalf("view = %+v", view)
	}
}

func TestStatuslineConcurrentAppendMatchesAFullRead(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	writeLog(t, logPath, usageLine(now, "claude_code", "s", "gpt-4o", 1, 0, 0, nil, ""))
	opts := testOpts(dir, logPath, "s", now)
	if _, err := Load(opts); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	errCh := make(chan error, 64)
	wg.Add(1)
	go func() {
		defer wg.Done()
		line := usageLine(now, "claude_code", "s", "gpt-4o", 1, 0, 0, nil, "") + "\n"
		for i := 0; i < 40; i++ {
			select {
			case <-stop:
				return
			default:
			}
			f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				errCh <- err
				return
			}
			_, err = f.WriteString(line)
			f.Close()
			if err != nil {
				errCh <- err
				return
			}
		}
	}()
	var readers sync.WaitGroup
	for i := 0; i < 4; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for j := 0; j < 10; j++ {
				if _, err := Load(opts); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	readers.Wait()
	close(stop)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	final, err := Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	freshOpts := opts
	freshOpts.CacheDir = filepath.Join(dir, "fresh")
	fresh, err := Load(freshOpts)
	if err != nil {
		t.Fatal(err)
	}
	if final.SessionTokens != fresh.SessionTokens {
		t.Fatalf("cached tokens = %d, full read %d", final.SessionTokens, fresh.SessionTokens)
	}
}

func TestStatuslineJSON(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	writeLog(t, logPath, usageLine(now, "claude_code", "s", "gpt-4o", 10, 0, 30, nil, ""))
	view, err := Load(testOpts(dir, logPath, "s", now))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, view); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["session_tokens"].(float64) != 40 {
		t.Fatalf("json = %s", buf.String())
	}
	if _, ok := got["cache_hit_rate"]; !ok {
		t.Fatalf("json missing cache_hit_rate: %s", buf.String())
	}
}

func BenchmarkStatuslineWarmCache(b *testing.B) {
	dir := b.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	f, err := os.Create(logPath)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	if _, err := f.WriteString(usageLine(now, "claude_code", "s", "gpt-4o", 10, 0, 0, nil, "") + "\n"); err != nil {
		b.Fatal(err)
	}
	padding := []byte("{\"event\":{\"action\":\"tool.invoked\"}}\n")
	chunk := bytes.Repeat(padding, 2048)
	written := 0
	for written < 100<<20 {
		if _, err := f.Write(chunk); err != nil {
			b.Fatal(err)
		}
		written += len(chunk)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	opts := testOpts(dir, logPath, "s", now)
	if _, err := Load(opts); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Load(opts); err != nil {
			b.Fatal(err)
		}
	}
}

func testOpts(dir, logPath, session string, now time.Time) Options {
	return Options{
		LogPath:   logPath,
		CacheDir:  filepath.Join(dir, "cache"),
		SessionID: session,
		Now:       now,
		Pricer:    pricing.NewPricer(pricing.Default(), nil),
	}
}

func writeLog(t testing.TB, path string, lines ...string) {
	t.Helper()
	body := strings.Join(lines, "\n")
	if !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func appendLog(t testing.TB, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !strings.HasSuffix(line, "\n") {
		line += "\n"
	}
	if _, err := f.WriteString(line); err != nil {
		t.Fatal(err)
	}
}

func usageLine(at time.Time, harness, session, model string, in, out, cacheRead int64, cost *float64, _ string) string {
	costJSON := ""
	if cost != nil {
		costJSON = fmt.Sprintf(`,"cost_usd":%v`, *cost)
	}
	return fmt.Sprintf(
		`{"timestamp":%q,"harness":{"name":%q},"session":{"id":%q},"model":%q,"event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":%d,"output_tokens":%d,"cache_read":{"input_tokens":%d}%s}}}`,
		schema.FormatTimestamp(at), harness, session, model, in, out, cacheRead, costJSON,
	)
}

func cumulativeLine(at time.Time, input int) string {
	return fmt.Sprintf(
		`{"timestamp":%q,"harness":{"name":"claude_code"},"session":{"id":"s"},"model":"claude-sonnet-4-5","event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":%d}},"raw":{"metric_name":"claude_code.token.usage","metric_temporality":"Cumulative"}}`,
		schema.FormatTimestamp(at), input,
	)
}

func f64(v float64) *float64 { return &v }

func aggregateFile(t *testing.T, path string) tokens.Report {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var events []schema.Event
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var ev schema.Event
		if json.Unmarshal(line, &ev) != nil {
			continue
		}
		asymptoteobserve.NormalizeTraceEvent(&ev)
		events = append(events, ev)
	}
	return tokens.Aggregate(events, tokens.Options{Pricer: pricing.NewPricer(pricing.Default(), nil)})
}

func sessionUsage(report tokens.Report, id string) tokens.Usage {
	for _, group := range report.BySession {
		if strings.EqualFold(group.Key, id) {
			return group.Usage
		}
	}
	return tokens.Usage{}
}
