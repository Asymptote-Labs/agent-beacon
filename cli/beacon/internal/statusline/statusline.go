// Package statusline builds the one-line session and daily spend summary a
// coding agent's status bar runs. It reads the local runtime log and never
// the network.
//
// Claude Code re-runs the command on every status update, so a warm call must
// not read the log again. The cache under the endpoint directory records how
// far the active log was read, a hash of its first line (so a rotation is not
// mistaken for an append), and the rolled-up totals. Usage lines needed to
// fold new ones correctly are kept beside that, and a call whose log has not
// grown reads only the rollup.
package statusline

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/filelock"
)

const (
	cacheVersion = 2
	// DefaultFormat is the status-bar line. Fields are replaced by Format.
	DefaultFormat = "◆ beacon  {session_cost} session · {today_cost} today ({harnesses}) · cache {cache} · ctx {ctx}"
	maxLineBytes  = 4 << 20
)

// View is one status line's numbers. Costs are effective cost: the
// runtime-reported figure when that session or day has one, otherwise the
// list-price estimate.
type View struct {
	SessionID        string
	SessionCost      float64
	SessionEstimated bool
	SessionTokens    int64
	CacheRate        float64
	CacheKnown       bool
	ContextRatio     float64
	ContextKnown     bool
	TodayCost        float64
	TodayEstimated   bool
	Harnesses        int
	Findings         int
	FallbackModel    string
	contextUsed      int64
	contextLimit     int64
	contextModel     string
	contextSample    bool
}

// Options selects the log, where the cache lives, and which session the line is for.
type Options struct {
	LogPath   string
	CacheDir  string
	SessionID string
	// Model is the status payload's model, used when the session's latest
	// context sample names none and the window still has to be looked up.
	Model  string
	Now    time.Time
	Pricer *pricing.Pricer
}

// Format renders v with format, or DefaultFormat when format is empty.
// Unknown {words} are left as written. cache and ctx are "-" when unknown.
func Format(v View, format string) string {
	if strings.TrimSpace(format) == "" {
		format = DefaultFormat
	}
	cache := "-"
	if v.CacheKnown {
		cache = percent(v.CacheRate)
	}
	ctx := "-"
	if ratio, ok := v.contextRatio(); ok {
		ctx = percent(ratio)
	}
	return strings.NewReplacer(
		"{session_cost}", money(v.SessionCost, v.SessionEstimated),
		"{today_cost}", money(v.TodayCost, v.TodayEstimated),
		"{harnesses}", agents(v.Harnesses),
		"{cache}", cache,
		"{ctx}", ctx,
		"{findings}", strconv.Itoa(v.Findings),
	).Replace(format)
}

// WriteJSON writes the scripting form of v, one compact object.
func WriteJSON(w io.Writer, v View) error {
	out := struct {
		SessionCostUSD       float64  `json:"session_cost_usd"`
		SessionCostEstimated bool     `json:"session_cost_estimated"`
		SessionTokens        int64    `json:"session_tokens"`
		TodayCostUSD         float64  `json:"today_cost_usd"`
		TodayCostEstimated   bool     `json:"today_cost_estimated"`
		Harnesses            int      `json:"harnesses"`
		CacheHitRate         *float64 `json:"cache_hit_rate,omitempty"`
		ContextRatio         *float64 `json:"context_ratio,omitempty"`
		Findings             int      `json:"findings"`
	}{
		SessionCostUSD:       v.SessionCost,
		SessionCostEstimated: v.SessionEstimated,
		SessionTokens:        v.SessionTokens,
		TodayCostUSD:         v.TodayCost,
		TodayCostEstimated:   v.TodayEstimated,
		Harnesses:            v.Harnesses,
		Findings:             v.Findings,
	}
	if v.CacheKnown {
		rate := v.CacheRate
		out.CacheHitRate = &rate
	}
	if ratio, ok := v.contextRatio(); ok {
		out.ContextRatio = &ratio
	}
	enc := json.NewEncoder(w)
	return enc.Encode(out)
}

func (v View) contextRatio() (float64, bool) {
	if v.ContextKnown {
		return v.ContextRatio, true
	}
	if !v.contextSample || v.contextUsed <= 0 {
		return 0, false
	}
	if v.contextLimit > 0 {
		return float64(v.contextUsed) / float64(v.contextLimit), true
	}
	model := v.contextModel
	if model == "" {
		model = v.FallbackModel
	}
	window, ok := tokens.ContextWindow(model)
	if !ok || window <= 0 {
		return 0, false
	}
	return float64(v.contextUsed) / float64(window), true
}

func percent(v float64) string {
	return strconv.Itoa(int(math.Round(v*100))) + "%"
}

func money(v float64, estimated bool) string {
	prefix := "$"
	if estimated {
		prefix = "~$"
	}
	return prefix + strconv.FormatFloat(v, 'f', 2, 64)
}

func agents(n int) string {
	if n == 1 {
		return "1 agent"
	}
	return fmt.Sprintf("%d agents", n)
}

// Load reads the log from where the cache left off and returns the line's numbers.
// A missing log is an empty view, not an error: the status bar runs before the
// first event exists.
func Load(opts Options) (View, error) {
	if strings.TrimSpace(opts.LogPath) == "" {
		return View{}, errors.New("runtime log path is empty")
	}
	if strings.TrimSpace(opts.CacheDir) == "" {
		return View{}, errors.New("statusline cache directory is empty")
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	logPath, err := filepath.Abs(opts.LogPath)
	if err != nil {
		return View{}, err
	}
	opts.LogPath = logPath
	if err := os.MkdirAll(opts.CacheDir, 0o700); err != nil {
		return View{}, err
	}
	if err := os.Chmod(opts.CacheDir, 0o700); err != nil {
		return View{}, err
	}
	release, err := lockCache(opts.CacheDir)
	if err != nil {
		return View{}, err
	}
	defer release()
	return loadLocked(opts)
}

func loadLocked(opts Options) (View, error) {
	today := localDay(opts.Now)
	stamp := pricingStamp(opts.Pricer)
	st, err := readState(opts.CacheDir)
	if err != nil {
		return View{}, err
	}
	info, err := os.Stat(opts.LogPath)
	if err != nil {
		if os.IsNotExist(err) {
			return emptyView(opts), nil
		}
		return View{}, err
	}
	if info.IsDir() {
		return View{}, fmt.Errorf("runtime log %s is a directory", opts.LogPath)
	}
	head, err := fileHead(opts.LogPath, info.Size())
	if err != nil {
		return View{}, err
	}
	archives, err := archiveStamps(opts.LogPath)
	if err != nil {
		return View{}, err
	}
	// No complete first line yet: nothing to fold, and a later writer should
	// not have to fight a cache that claims the file was read.
	if info.Size() == 0 || head == "" {
		return emptyView(opts), nil
	}
	fresh := st.Version == cacheVersion &&
		st.LogPath == opts.LogPath &&
		st.FirstLineHash == head &&
		st.Offset <= info.Size() &&
		sameArchives(st.Archives, archives)
	if !fresh {
		return rebuild(opts, head, archives, today, stamp)
	}
	if info.Size() > st.Offset {
		tail, newOffset, err := readTail(opts.LogPath, st.Offset)
		if err != nil {
			return View{}, err
		}
		if len(tail) > 0 {
			if tailHasPoll(tail) && !st.MarkersScanned {
				return rebuild(opts, head, archives, today, stamp)
			}
			return applyTail(opts, st, tail, newOffset, head, archives, today, stamp)
		}
		if newOffset > st.Offset {
			st.Offset = newOffset
			if st.Pricing == stamp && st.Today == today {
				if err := writeState(opts.CacheDir, st); err != nil {
					return View{}, err
				}
				return viewFrom(st, opts), nil
			}
		}
	}
	if st.Pricing != stamp || st.Today != today {
		return recompute(opts, st, today, stamp)
	}
	return viewFrom(st, opts), nil
}

func rebuild(opts Options, head string, archives []archiveStamp, today, stamp string) (View, error) {
	var recs []replayRec
	var sawPoll bool
	indexes := archiveIndexes(archives)
	// archiveIndexes is oldest first: the highest rotation index, then the live log.
	for _, n := range indexes {
		part, poll, err := collectFile(archivePath(opts.LogPath, n), fmt.Sprintf("A\t%d", n))
		if err != nil {
			return View{}, err
		}
		recs = append(recs, part...)
		sawPoll = sawPoll || poll
	}
	part, poll, offset, err := collectActive(opts.LogPath)
	if err != nil {
		return View{}, err
	}
	recs = append(recs, part...)
	sawPoll = sawPoll || poll
	var markers map[string]storedMarker
	if sawPoll {
		markers, err = scanMarkers(opts.LogPath, indexes)
		if err != nil {
			return View{}, err
		}
	}
	if err := writeReplay(opts.CacheDir, recs); err != nil {
		return View{}, err
	}
	events := eventsFrom(recs)
	sum := summarize(events, markers, opts.Pricer, today)
	st := sum.state(opts.LogPath, offset, head, archives, stamp, today, markers, sawPoll)
	if err := writeState(opts.CacheDir, st); err != nil {
		return View{}, err
	}
	return viewFrom(st, opts), nil
}

func applyTail(opts Options, st state, tail []logLine, newOffset int64, head string, archives []archiveStamp, today, stamp string) (View, error) {
	markers := st.Markers
	markerChanged := false
	var usageTail []logLine
	for _, line := range tail {
		if st.MarkersScanned {
			if markers == nil {
				markers = map[string]storedMarker{}
			}
			if updateMarker(markers, line.line) {
				markerChanged = true
			}
		}
		if isUsageLine(line.line) {
			usageTail = append(usageTail, line)
		}
	}
	// Non-usage hook lines are most appends. When none of them change a poll
	// cutover and neither the day nor pricing moved, just advance the offset.
	if len(usageTail) == 0 && !markerChanged && st.Pricing == stamp && st.Today == today {
		st.Offset = newOffset
		if err := writeState(opts.CacheDir, st); err != nil {
			return View{}, err
		}
		return viewFrom(st, opts), nil
	}
	events, keys, err := loadReplay(opts.CacheDir)
	if err != nil {
		return View{}, err
	}
	var extra []replayRec
	for _, line := range usageTail {
		key := "L\t" + strconv.FormatInt(line.offset, 10)
		if _, ok := keys[key]; ok {
			continue
		}
		ev, ok := parseEvent(line.line)
		if !ok {
			continue
		}
		events = append(events, ev)
		extra = append(extra, replayRec{key: key, line: append([]byte(nil), line.line...)})
		keys[key] = struct{}{}
	}
	if err := appendReplay(opts.CacheDir, extra); err != nil {
		return View{}, err
	}
	sum := summarize(events, markers, opts.Pricer, today)
	next := sum.state(opts.LogPath, newOffset, head, archives, stamp, today, markers, st.MarkersScanned)
	if err := writeState(opts.CacheDir, next); err != nil {
		return View{}, err
	}
	return viewFrom(next, opts), nil
}

func recompute(opts Options, st state, today, stamp string) (View, error) {
	events, _, err := loadReplay(opts.CacheDir)
	if err != nil {
		return View{}, err
	}
	sum := summarize(events, st.Markers, opts.Pricer, today)
	next := sum.state(st.LogPath, st.Offset, st.FirstLineHash, st.Archives, stamp, today, st.Markers, st.MarkersScanned)
	if err := writeState(opts.CacheDir, next); err != nil {
		return View{}, err
	}
	return viewFrom(next, opts), nil
}

func emptyView(opts Options) View {
	return View{SessionID: opts.SessionID, FallbackModel: opts.Model}
}

func localDay(t time.Time) string {
	return t.In(time.Local).Format("2006-01-02")
}

// localMidnight is the start of day, a local YYYY-MM-DD, in the local zone.
// tokens.Aggregate uses it as Since so a cumulative counter is differenced
// against its last point from before midnight.
func localMidnight(day string) time.Time {
	t, err := time.ParseInLocation("2006-01-02", day, time.Local)
	if err != nil {
		return time.Time{}
	}
	return t
}

func pricingStamp(p *pricing.Pricer) string {
	if p == nil {
		return "catalog"
	}
	if o := p.Overrides(); o != nil && o.SHA256() != "" {
		return o.SHA256()
	}
	return "catalog"
}

func lockCache(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	held, err := filelock.Exclusive(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		held.Release()
		f.Close()
	}, nil
}

type archiveStamp struct {
	Index int    `json:"index"`
	Size  int64  `json:"size"`
	Hash  string `json:"hash"`
}

func archiveStamps(logPath string) ([]archiveStamp, error) {
	indexes, err := listArchives(logPath)
	if err != nil {
		return nil, err
	}
	out := make([]archiveStamp, 0, len(indexes))
	for _, n := range indexes {
		path := archivePath(logPath, n)
		info, err := os.Stat(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		hash, err := fileHead(path, info.Size())
		if err != nil {
			return nil, err
		}
		out = append(out, archiveStamp{Index: n, Size: info.Size(), Hash: hash})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out, nil
}

func archiveIndexes(stamps []archiveStamp) []int {
	out := make([]int, len(stamps))
	for i, st := range stamps {
		out[i] = st.Index
	}
	sort.Sort(sort.Reverse(sort.IntSlice(out)))
	return out
}

func sameArchives(a, b []archiveStamp) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// listArchives is the rotated files a local view reads: path.1 through path.5
// from writer.LocalViewLogPaths, skipping any that are missing. Archives past
// that exist for forwarding and are not part of this total.
func listArchives(logPath string) ([]int, error) {
	paths := writer.LocalViewLogPaths(logPath)
	var indexes []int
	for n := 1; n < len(paths); n++ {
		if _, err := os.Lstat(paths[n]); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		indexes = append(indexes, n)
	}
	return indexes, nil
}

func archivePath(logPath string, n int) string {
	return logPath + "." + strconv.Itoa(n)
}

func fileHead(path string, size int64) (string, error) {
	if size == 0 {
		return "", nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	reader := bufio.NewReaderSize(f, 64*1024)
	line, err := reader.ReadBytes('\n')
	if err == io.EOF {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if len(line) > maxLineBytes {
		line = line[:maxLineBytes]
	}
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:16]), nil
}

type logLine struct {
	offset int64
	line   []byte
}

// readTail reads complete lines starting at offset. A trailing partial line is
// left for the next call so a concurrent append is not consumed half-written.
func readTail(path string, offset int64) ([]logLine, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, 0, err
	}
	reader := bufio.NewReaderSize(f, 64*1024)
	pos := offset
	var lines []logLine
	for {
		raw, err := reader.ReadBytes('\n')
		if len(raw) > 0 && raw[len(raw)-1] == '\n' {
			start := pos
			pos += int64(len(raw))
			line := bytes.TrimRight(raw, "\r\n")
			if len(line) > 0 && len(line) <= maxLineBytes {
				lines = append(lines, logLine{offset: start, line: bytes.Clone(line)})
			}
		}
		if err == io.EOF {
			return lines, pos, nil
		}
		if err != nil {
			return nil, 0, err
		}
		if len(raw) > maxLineBytes && (len(raw) == 0 || raw[len(raw)-1] != '\n') {
			// A single line past the cap cannot be a usage event. Drop it so
			// the next call does not read it forever.
			return lines, pos + int64(len(raw)), nil
		}
	}
}

func tailHasPoll(lines []logLine) bool {
	for _, line := range lines {
		if isPollLine(line.line) {
			return true
		}
	}
	return false
}

func isPollLine(line []byte) bool {
	return bytes.Contains(line, []byte(`"collection_method":"poll"`)) ||
		bytes.Contains(line, []byte(`"collection_method": "poll"`))
}

func isUsageLine(line []byte) bool {
	return bytes.Contains(line, []byte(`"gen_ai"`))
}

func parseEvent(line []byte) (schema.Event, bool) {
	var ev schema.Event
	if err := json.Unmarshal(line, &ev); err != nil {
		return schema.Event{}, false
	}
	asymptoteobserve.NormalizeTraceEvent(&ev)
	return ev, true
}

type replayRec struct {
	key  string
	line []byte
}

func collectActive(path string) ([]replayRec, bool, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, 0, err
	}
	recs, poll, offset, err := collectReader(f, 0, "L", info.Size())
	return recs, poll, offset, err
}

func collectFile(path, keyPrefix string) ([]replayRec, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	recs, poll, _, err := collectReader(f, 0, keyPrefix, info.Size())
	return recs, poll, err
}

func collectReader(r io.Reader, start int64, keyPrefix string, size int64) ([]replayRec, bool, int64, error) {
	reader := bufio.NewReaderSize(r, 64*1024)
	pos := start
	var recs []replayRec
	var sawPoll bool
	for pos < size {
		raw, err := reader.ReadBytes('\n')
		if len(raw) == 0 && err == io.EOF {
			break
		}
		if len(raw) == 0 && err != nil {
			return nil, false, 0, err
		}
		if len(raw) == 0 || raw[len(raw)-1] != '\n' {
			// Partial trailing line, or a read that stopped short of a newline
			// because the file ended. Leave it unread.
			break
		}
		startAt := pos
		pos += int64(len(raw))
		line := bytes.TrimRight(raw, "\r\n")
		if isPollLine(line) {
			sawPoll = true
		}
		if len(line) == 0 || len(line) > maxLineBytes || !isUsageLine(line) {
			if err == io.EOF {
				break
			}
			continue
		}
		if _, ok := parseEvent(line); !ok {
			if err == io.EOF {
				break
			}
			continue
		}
		recs = append(recs, replayRec{
			key:  keyPrefix + "\t" + strconv.FormatInt(startAt, 10),
			line: bytes.Clone(line),
		})
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false, 0, err
		}
	}
	return recs, sawPoll, pos, nil
}

func scanMarkers(logPath string, archiveDesc []int) (map[string]storedMarker, error) {
	markers := map[string]storedMarker{}
	var files []string
	for _, n := range archiveDesc {
		files = append(files, archivePath(logPath, n))
	}
	files = append(files, logPath)
	for _, path := range files {
		if err := scanMarkerFile(path, markers); err != nil {
			return nil, err
		}
	}
	return markers, nil
}

func scanMarkerFile(path string, markers map[string]storedMarker) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	reader := bufio.NewReaderSize(f, 64*1024)
	for {
		raw, err := reader.ReadBytes('\n')
		if len(raw) > 0 && raw[len(raw)-1] == '\n' {
			line := bytes.TrimRight(raw, "\r\n")
			if len(line) > 0 && len(line) <= maxLineBytes && isLiveCandidate(line) {
				updateMarker(markers, line)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func isLiveCandidate(line []byte) bool {
	if !bytes.Contains(line, []byte(`"collection_method"`)) {
		return false
	}
	return bytes.Contains(line, []byte(`"hook"`)) ||
		bytes.Contains(line, []byte(`"otlp"`)) ||
		bytes.Contains(line, []byte(`"plugin"`))
}

func updateMarker(markers map[string]storedMarker, line []byte) bool {
	if !isLiveCandidate(line) {
		return false
	}
	ev, ok := parseEvent(line)
	if !ok {
		return false
	}
	key, ts, ok := tokens.LiveCaptureKey(ev)
	if !ok {
		return false
	}
	inReplay := isUsageLine(line) && ev.GenAI != nil
	cur, seen := markers[key]
	if seen {
		prev, err := schema.ParseTimestamp(cur.At)
		if err == nil && !ts.Before(prev) {
			return false
		}
	}
	m := storedMarker{At: schema.FormatTimestamp(ts), InReplay: inReplay}
	if !inReplay {
		m.Line = string(line)
	}
	markers[key] = m
	return true
}

func eventsFrom(recs []replayRec) []schema.Event {
	out := make([]schema.Event, 0, len(recs))
	for _, rec := range recs {
		ev, ok := parseEvent(rec.line)
		if ok {
			out = append(out, ev)
		}
	}
	return out
}

type summary struct {
	sessions map[string]storedSession
	today    storedDay
}

func summarize(events []schema.Event, markers map[string]storedMarker, pricer *pricing.Pricer, today string) summary {
	combined := append([]schema.Event(nil), events...)
	for _, m := range markers {
		if m.InReplay || m.Line == "" {
			continue
		}
		ev, ok := parseEvent([]byte(m.Line))
		if ok {
			combined = append(combined, ev)
		}
	}
	report := tokens.Aggregate(combined, tokens.Options{Pricer: pricer})
	sessions := map[string]storedSession{}
	for _, group := range report.BySession {
		sessions[group.Key] = sessionFromUsage(group.Usage)
	}
	liveCutovers := liveContextCutovers(combined)
	sessionModels := map[string]string{}
	for _, ev := range combined {
		if ev.Session != nil && strings.TrimSpace(ev.Session.ID) != "" && strings.TrimSpace(ev.Model) != "" {
			sessionModels[strings.ToLower(strings.TrimSpace(ev.Session.ID))] = ev.Model
		}
		noteContext(sessions, ev, sessionModels, isSuppressedPoll(ev, liveCutovers))
	}
	// Since, not a pre-filtered slice: a cumulative counter's first point today
	// has to be differenced against its last point from before midnight.
	todayReport := tokens.Aggregate(combined, tokens.Options{Pricer: pricer, Since: localMidnight(today)})
	return summary{
		sessions: sessions,
		today: storedDay{
			Cost:      todayReport.Totals.EffectiveCostUSD,
			Estimated: todayMarksEstimate(todayReport.Totals.CostSource),
			Harnesses: len(todayReport.ByHarness),
		},
	}
}

// todayMarksEstimate is the tilde on today's total. A mixed total still
// includes list-price estimates from sessions that reported no cost. A single
// session does not: any reported cost in that session wins for the whole session.
func todayMarksEstimate(source string) bool {
	return source == tokens.CostSourceEstimated || source == tokens.CostSourceMixed
}

func sessionFromUsage(u tokens.Usage) storedSession {
	return storedSession{
		Cost:          u.EffectiveCostUSD,
		Estimated:     u.CostSource == tokens.CostSourceEstimated,
		Tokens:        u.TotalTokens(),
		Input:         u.InputTokens,
		CacheRead:     u.CacheReadInputTokens,
		CacheCreation: u.CacheCreationInputTokens,
	}
}

func liveContextScope(ev schema.Event) (string, bool) {
	if ev.Session == nil || strings.TrimSpace(ev.Session.ID) == "" {
		return "", false
	}
	harness := asymptoteobserve.NormalizeHarnessName(ev.Harness.Name)
	return harness + "\x00" + strings.ToLower(strings.TrimSpace(ev.Session.ID)), true
}

func isLiveMethod(method string) bool {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case asymptoteobserve.CollectionMethodHook,
		asymptoteobserve.CollectionMethodOTLP,
		asymptoteobserve.CollectionMethodPlugin:
		return true
	default:
		return false
	}
}

// liveContextCutovers records the earliest live timestamp for each session
// that has live usage, so poll copies at or after that cutover do not
// overwrite live per-request context samples. Poll-only sessions stay intact.
func liveContextCutovers(events []schema.Event) map[string]time.Time {
	hasLiveUsage := map[string]bool{}
	earliestLive := map[string]time.Time{}
	for _, ev := range events {
		if !isLiveMethod(ev.Harness.CollectionMethod) {
			continue
		}
		scope, ok := liveContextScope(ev)
		if !ok {
			continue
		}
		if ev.GenAI != nil && ev.GenAI.Usage != nil {
			hasLiveUsage[scope] = true
		}
		if ts, ok := eventTime(ev); ok {
			if cur, seen := earliestLive[scope]; !seen || ts.Before(cur) {
				earliestLive[scope] = ts
			}
		}
	}
	cutovers := map[string]time.Time{}
	for scope := range hasLiveUsage {
		if ts, ok := earliestLive[scope]; ok {
			cutovers[scope] = ts
		}
	}
	return cutovers
}

func isSuppressedPoll(ev schema.Event, liveCutovers map[string]time.Time) bool {
	if !strings.EqualFold(strings.TrimSpace(ev.Harness.CollectionMethod), asymptoteobserve.CollectionMethodPoll) {
		return false
	}
	scope, ok := liveContextScope(ev)
	if !ok {
		return false
	}
	cutover, hasLive := liveCutovers[scope]
	if !hasLive {
		return false
	}
	ts, ok := eventTime(ev)
	if !ok {
		return false
	}
	return !ts.Before(cutover)
}

func noteContext(sessions map[string]storedSession, ev schema.Event, sessionModels map[string]string, suppressedPoll bool) {
	if ev.Session == nil || strings.TrimSpace(ev.Session.ID) == "" || ev.GenAI == nil {
		return
	}
	used, limit, model, ok := contextCandidate(ev, suppressedPoll)
	if !ok {
		return
	}
	if model == "" {
		model = sessionModels[strings.ToLower(strings.TrimSpace(ev.Session.ID))]
	}
	// Do not let an unknown named model wipe an earlier resolvable fill.
	// A model-less sample (limit == 0 && model == "") is kept so a warm call
	// can still resolve it against the status payload's FallbackModel.
	if model != "" && !contextResolvable(used, limit, model) {
		return
	}
	s := sessions[ev.Session.ID]
	if limit == 0 && model == "" && s.CtxSample && contextResolvable(s.CtxUsed, s.CtxLimit, s.CtxModel) {
		return
	}
	s.CtxUsed = used
	s.CtxLimit = limit
	s.CtxModel = model
	s.CtxSample = true
	// One session's requests are not all the conversation: Claude Code logs its
	// Haiku background calls and Task subagents under the same session id, so
	// the latest request can be a 3k-token side call after a 150k-token turn.
	// The latest sample of each model is kept so the view can take the one of
	// the model the status payload names.
	if key := contextModelKey(model); key != "" {
		if s.CtxByModel == nil {
			s.CtxByModel = map[string]ctxSample{}
		}
		s.CtxByModel[key] = ctxSample{Used: used, Limit: limit, Model: model}
	}
	sessions[ev.Session.ID] = s
}

// contextModelKey names a model the same way however a writer or the status
// payload spells it: provider and Bedrock route dropped, version dots folded,
// and a context marker ("[1m]") or snapshot date removed, so the payload's
// claude-opus-4-1 meets the log's claude-opus-4-1-20250805.
func contextModelKey(model string) string {
	spellings := pricing.Spellings(model)
	if len(spellings) == 0 {
		return ""
	}
	key := spellings[len(spellings)-1]
	if i := strings.IndexByte(key, '['); i > 0 && strings.HasSuffix(key, "]") {
		key = key[:i]
	}
	return snapshotDate.ReplaceAllString(key, "")
}

var snapshotDate = regexp.MustCompile(`-(\d{8}|\d{4}-\d{2}-\d{2})$`)

func contextCandidate(ev schema.Event, suppressedPoll bool) (used, limit int64, model string, ok bool) {
	// Metric datapoints and cumulative counters are not one request's fill.
	// A claude_code.token.usage point is a single token type summed over the
	// export, so treating it as context reads near 0% or past 100%.
	if metricDatapoint(ev) {
		return 0, 0, "", false
	}
	if ev.GenAI.Context != nil && ev.GenAI.Context.UsedTokens != nil && *ev.GenAI.Context.UsedTokens > 0 {
		used = *ev.GenAI.Context.UsedTokens
		if ev.GenAI.Context.LimitTokens != nil {
			limit = *ev.GenAI.Context.LimitTokens
		}
		return used, limit, ev.Model, true
	}
	// Skip poll copies already covered by live capture. Poll-only runtimes
	// (session sync, fx, hermes) still use their per-turn usage here.
	if suppressedPoll {
		return 0, 0, "", false
	}
	if ev.GenAI.Usage == nil {
		return 0, 0, "", false
	}
	// A synced compaction's own model calls are spend, not the conversation's fill.
	if source, _ := ev.Raw["token_source"].(string); tokens.OutsideMessage(ev.Harness.Name, source) {
		return 0, 0, "", false
	}
	u := ev.GenAI.Usage
	if u.InputTokens != nil {
		used += *u.InputTokens
	}
	if u.CacheRead != nil && u.CacheRead.InputTokens != nil {
		used += *u.CacheRead.InputTokens
	}
	if u.CacheCreation != nil && u.CacheCreation.InputTokens != nil {
		used += *u.CacheCreation.InputTokens
	}
	if used <= 0 {
		return 0, 0, "", false
	}
	return used, limit, ev.Model, true
}

func metricDatapoint(ev schema.Event) bool {
	if ev.Raw == nil {
		return false
	}
	if name, _ := ev.Raw["metric_name"].(string); strings.TrimSpace(name) != "" {
		return true
	}
	if temp, _ := ev.Raw["metric_temporality"].(string); strings.EqualFold(temp, "cumulative") {
		return true
	}
	return false
}

func contextResolvable(used, limit int64, model string) bool {
	if used <= 0 {
		return false
	}
	if limit > 0 {
		return true
	}
	_, ok := tokens.ContextWindow(model)
	return ok
}

func eventTime(ev schema.Event) (time.Time, bool) {
	ts, err := schema.ParseTimestamp(ev.Timestamp)
	if err != nil || ts.IsZero() {
		return time.Time{}, false
	}
	return ts, true
}

func (s summary) state(logPath string, offset int64, head string, archives []archiveStamp, stamp, today string, markers map[string]storedMarker, markersScanned bool) state {
	return state{
		Version:        cacheVersion,
		LogPath:        logPath,
		Offset:         offset,
		FirstLineHash:  head,
		Archives:       archives,
		Pricing:        stamp,
		Today:          today,
		Sessions:       s.sessions,
		TodayCost:      s.today.Cost,
		TodayEstimated: s.today.Estimated,
		TodayHarnesses: s.today.Harnesses,
		Markers:        markers,
		MarkersScanned: markersScanned,
	}
}

type storedDay struct {
	Cost      float64
	Estimated bool
	Harnesses int
}

type storedSession struct {
	Cost          float64 `json:"cost"`
	Estimated     bool    `json:"estimated,omitempty"`
	Tokens        int64   `json:"tokens,omitempty"`
	Input         int64   `json:"input,omitempty"`
	CacheRead     int64   `json:"cache_read,omitempty"`
	CacheCreation int64   `json:"cache_creation,omitempty"`
	CtxUsed       int64   `json:"ctx_used,omitempty"`
	CtxLimit      int64   `json:"ctx_limit,omitempty"`
	CtxModel      string  `json:"ctx_model,omitempty"`
	CtxSample     bool    `json:"ctx_sample,omitempty"`
	// CtxByModel is the latest context sample of each model, by contextModelKey.
	CtxByModel map[string]ctxSample `json:"ctx_by_model,omitempty"`
}

type ctxSample struct {
	Used  int64  `json:"used"`
	Limit int64  `json:"limit,omitempty"`
	Model string `json:"model"`
}

type storedMarker struct {
	At       string `json:"at"`
	Line     string `json:"line,omitempty"`
	InReplay bool   `json:"in_replay,omitempty"`
}

type state struct {
	Version        int                      `json:"version"`
	LogPath        string                   `json:"log_path"`
	Offset         int64                    `json:"offset"`
	FirstLineHash  string                   `json:"first_line_hash"`
	Archives       []archiveStamp           `json:"archives,omitempty"`
	Pricing        string                   `json:"pricing,omitempty"`
	Today          string                   `json:"today,omitempty"`
	Sessions       map[string]storedSession `json:"sessions,omitempty"`
	TodayCost      float64                  `json:"today_cost,omitempty"`
	TodayEstimated bool                     `json:"today_estimated,omitempty"`
	TodayHarnesses int                      `json:"today_harnesses,omitempty"`
	Markers        map[string]storedMarker  `json:"markers,omitempty"`
	MarkersScanned bool                     `json:"markers_scanned,omitempty"`
}

func viewFrom(st state, opts Options) View {
	v := View{
		SessionID:      opts.SessionID,
		FallbackModel:  opts.Model,
		TodayCost:      st.TodayCost,
		TodayEstimated: st.TodayEstimated,
		Harnesses:      st.TodayHarnesses,
	}
	if opts.SessionID == "" {
		return v
	}
	s, ok := findSession(st.Sessions, opts.SessionID)
	if !ok {
		return v
	}
	v.SessionCost = s.Cost
	v.SessionEstimated = s.Estimated
	v.SessionTokens = s.Tokens
	denom := s.Input + s.CacheRead + s.CacheCreation
	if denom > 0 {
		v.CacheKnown = true
		v.CacheRate = float64(s.CacheRead) / float64(denom)
	}
	v.contextUsed = s.CtxUsed
	v.contextLimit = s.CtxLimit
	v.contextModel = s.CtxModel
	v.contextSample = s.CtxSample
	// The model the agent is running decides which request's fill is the
	// conversation's; the session's latest request of any model is the
	// fallback when none of that model was logged.
	if sample, ok := s.CtxByModel[contextModelKey(opts.Model)]; ok && opts.Model != "" {
		v.contextUsed = sample.Used
		v.contextLimit = sample.Limit
		v.contextModel = sample.Model
	}
	if ratio, known := v.contextRatio(); known {
		v.ContextKnown = true
		v.ContextRatio = ratio
	}
	return v
}

func findSession(sessions map[string]storedSession, id string) (storedSession, bool) {
	if s, ok := sessions[id]; ok {
		return s, true
	}
	for key, s := range sessions {
		if strings.EqualFold(key, id) {
			return s, true
		}
	}
	return storedSession{}, false
}

func readState(dir string) (state, error) {
	data, err := os.ReadFile(filepath.Join(dir, "cache.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return state{}, nil
		}
		return state{}, err
	}
	var st state
	if err := json.Unmarshal(data, &st); err != nil {
		return state{}, nil
	}
	return st, nil
}

func writeState(dir string, st state) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return atomicfile.Write(filepath.Join(dir, "cache.json"), data, 0o600)
}

func writeReplay(dir string, recs []replayRec) error {
	var buf bytes.Buffer
	for _, rec := range recs {
		fmt.Fprintf(&buf, "%s\t%s\n", rec.key, rec.line)
	}
	return atomicfile.Write(filepath.Join(dir, "replay.jsonl"), buf.Bytes(), 0o600)
}

func appendReplay(dir string, recs []replayRec) error {
	if len(recs) == 0 {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(dir, "replay.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, rec := range recs {
		if _, err := fmt.Fprintf(f, "%s\t%s\n", rec.key, rec.line); err != nil {
			return err
		}
	}
	return f.Sync()
}

func loadReplay(dir string) ([]schema.Event, map[string]struct{}, error) {
	data, err := os.ReadFile(filepath.Join(dir, "replay.jsonl"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, map[string]struct{}{}, nil
		}
		return nil, nil, err
	}
	keys := map[string]struct{}{}
	var events []schema.Event
	for _, raw := range bytes.Split(data, []byte("\n")) {
		if len(raw) == 0 {
			continue
		}
		// key is "L\t<offset>" or "A\t<n>\t<offset>", then a tab, then JSON.
		key, line, ok := splitReplayRecord(raw)
		if !ok {
			continue
		}
		keys[key] = struct{}{}
		ev, ok := parseEvent(line)
		if ok {
			events = append(events, ev)
		}
	}
	return events, keys, nil
}

// splitReplayRecord splits one replay line. The JSON payload is everything
// after the key, so a tab inside the event does not truncate it.
func splitReplayRecord(raw []byte) (string, []byte, bool) {
	if bytes.HasPrefix(raw, []byte("L\t")) {
		off, line, ok := bytes.Cut(raw[2:], []byte("\t"))
		if !ok {
			return "", nil, false
		}
		return "L\t" + string(off), line, true
	}
	if bytes.HasPrefix(raw, []byte("A\t")) {
		rest := raw[2:]
		idx, rest, ok := bytes.Cut(rest, []byte("\t"))
		if !ok {
			return "", nil, false
		}
		off, line, ok := bytes.Cut(rest, []byte("\t"))
		if !ok {
			return "", nil, false
		}
		return "A\t" + string(idx) + "\t" + string(off), line, true
	}
	return "", nil, false
}
