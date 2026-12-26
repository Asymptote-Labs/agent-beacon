package asymptote

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorcheckpoint"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func backfillTestLine(ts, method, id string) string {
	return `{"timestamp":"` + ts + `","vendor":"beacon","event":{"action":"prompt.submitted","id":"` + id + `"},"harness":{"name":"codex","collection_method":"` + method + `"}}`
}

func writeLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func stagedIDs(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		start := strings.Index(line, `"id":"`) + len(`"id":"`)
		ids = append(ids, line[start:start+strings.Index(line[start:], `"`)])
	}
	return ids
}

// stageHistory stages what a first connection to an organization sends from before it: the
// session-store history opts bounds.
func stageHistory(t *testing.T, logPath string, opts BackfillOptions) BackfillResult {
	t.Helper()
	files, err := vectorcheckpoint.RetainedFiles(logPath)
	if err != nil {
		t.Fatal(err)
	}
	result, err := stageConnection(logPath, stagePlan{files: files, history: &opts})
	if err != nil {
		t.Fatal(err)
	}
	return *result
}

func TestStageBackfillCopiesRecentPollLinesOldestFileFirst(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeLines(t, logPath+".1",
		backfillTestLine("2026-09-01T00:00:00Z", "poll", "too-old"),
		backfillTestLine("2026-09-20T00:00:00Z", "poll", "archived"),
	)
	writeLines(t, logPath,
		backfillTestLine("2026-09-21T00:00:00Z", "hook", "live-hook"),
		"not json",
		backfillTestLine("2026-09-22T00:00:00Z", "poll", "recent"),
	)

	result := stageHistory(t, logPath, BackfillOptions{Since: time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)})
	if result.Path != filepath.Join(filepath.Dir(logPath), BackfillLogName) || result.Events != 2 || result.Trimmed {
		t.Fatalf("result = %+v", result)
	}
	if got := stagedIDs(t, result.Path); strings.Join(got, ",") != "archived,recent" {
		t.Fatalf("staged %v, want [archived recent]", got)
	}
	if testenv.HasPOSIXFileModes() {
		if info, err := os.Stat(result.Path); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("staged file mode: %v %v", info, err)
		}
	}
}

func TestStageBackfillKeepsTheNewestLinesThatFit(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	older := backfillTestLine("2026-09-20T00:00:00Z", "poll", "older")
	newer := backfillTestLine("2026-09-21T00:00:00Z", "poll", "newer")
	writeLines(t, logPath, older, newer)

	result := stageHistory(t, logPath, BackfillOptions{MaxBytes: int64(len(newer) + 1)})
	if !result.Trimmed || result.Events != 1 || result.Bytes != int64(len(newer)+1) {
		t.Fatalf("result = %+v", result)
	}
	if got := stagedIDs(t, result.Path); strings.Join(got, ",") != "newer" {
		t.Fatalf("staged %v, want [newer]", got)
	}
}

// A connect's sweep marks its report of a prompt the export reported earlier, and the forwarder
// drops marked lines. The export's report from before the connection stays local, so the staged
// copy goes unmarked, exactly the line its writer writes for it unmarked, and is the one Beacon Cloud
// gets. When Beacon Cloud has the report it repeats, because an earlier connection to the
// organization had it confirmed or it is staged ahead of it (that connection's unconfirmed lines),
// the mark stands. A ledger an older Beacon wrote does not say where its connection started, so
// what it confirmed is not known to be in Beacon Cloud, and the copy is sent.
func TestStagedHistoryKeepsAMarkOnlyWhenTheReportItRepeatsIsStaged(t *testing.T) {
	prompt := func(method string) schema.Event {
		e := schema.NewEvent(schema.NewEventOptions{Action: "prompt.submitted", Message: "Codex prompt submitted",
			Harness: schema.HarnessInfo{Name: "codex_cli", CollectionMethod: method}})
		e.Session = &schema.SessionInfo{ID: "019a17e0-efe2-7ae3-b558-d333b8e7ce96"}
		e.Prompt = &schema.PromptInfo{Text: "list the files"}
		e.Timestamp = "2026-09-21T17:35:28.274Z"
		return e
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	appendLine := func(path string, e schema.Event, repeats *writer.Repeats) string {
		t.Helper()
		if _, err := writer.AppendEvent(e, writer.Options{Path: path, UserMode: true, Repeats: repeats}); err != nil {
			t.Fatal(err)
		}
		line, err := writer.LastLine(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(line)
	}
	exported := appendLine(logPath, prompt(schema.CollectionMethodOTLP), nil)
	marked := appendLine(logPath, prompt(schema.CollectionMethodPoll), &writer.Repeats{})
	if !strings.Contains(marked, `"repeat":true`) {
		t.Fatal("the sweep did not mark its report; the test asserts nothing")
	}
	unmarked := appendLine(filepath.Join(dir, "unmarked", "runtime.jsonl"), prompt(schema.CollectionMethodPoll), nil)
	staged := func(plan stagePlan) string {
		t.Helper()
		files, err := vectorcheckpoint.RetainedFiles(logPath)
		if err != nil {
			t.Fatal(err)
		}
		plan.files, plan.history = files, &BackfillOptions{}
		result, err := stageConnection(logPath, plan)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(result.Path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(data))
	}

	if got := staged(stagePlan{}); got != unmarked {
		t.Fatalf("first connection staged\n%s\nwant the line written unmarked\n%s", got, unmarked)
	}
	files, err := vectorcheckpoint.RetainedFiles(logPath)
	if err != nil {
		t.Fatal(err)
	}
	exportEnd, start := int64(len(exported)+1), int64(0)
	for name, tc := range map[string]struct {
		earlier ledgerFile
		want    string
	}{
		"unconfirmed export":       {ledgerFile{Checksum: files[0].Checksum, Start: &start, End: exportEnd}, exported + "\n" + marked},
		"confirmed export":         {ledgerFile{Checksum: files[0].Checksum, Start: &start, Confirmed: exportEnd, End: exportEnd}, marked},
		"an older Beacon's ledger": {ledgerFile{Checksum: files[0].Checksum, Confirmed: exportEnd, End: exportEnd}, unmarked},
	} {
		if got := staged(stagePlan{ledger: &forwardLedger{Runtime: []ledgerFile{tc.earlier}}}); got != tc.want {
			t.Errorf("%s: staged\n%s\nwant\n%s", name, got, tc.want)
		}
	}
}

// A Cursor session is sent one text twice. The first prompt's hook report was written while
// disconnected and stays local; an earlier connection had the second's confirmed. The sweep's copy
// of the first matches the second's report by text and time, so its mark must not stand: it is the
// only report of the first prompt Beacon Cloud gets.
func TestStagedHistoryUnmarksAPromptOnlyATextAndATimeMatch(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	appendPrompt := func(method, at string, repeats *writer.Repeats) string {
		t.Helper()
		e := schema.NewEvent(schema.NewEventOptions{Action: "prompt.submitted", Message: "Cursor prompt submitted",
			Harness: schema.HarnessInfo{Name: "cursor", CollectionMethod: method}})
		e.Session = &schema.SessionInfo{ID: "s1"}
		e.Prompt = &schema.PromptInfo{Text: "continue"}
		e.Timestamp = at
		if _, err := writer.AppendEvent(e, writer.Options{Path: logPath, UserMode: true, Repeats: repeats}); err != nil {
			t.Fatal(err)
		}
		line, err := writer.LastLine(logPath)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(line)
	}
	first := appendPrompt(schema.CollectionMethodHook, "2026-09-21T17:00:00Z", nil)
	appendPrompt(schema.CollectionMethodHook, "2026-09-21T17:05:00Z", nil)
	files, err := vectorcheckpoint.RetainedFiles(logPath)
	if err != nil {
		t.Fatal(err)
	}
	start := int64(len(first) + 1)
	earlier := ledgerFile{Checksum: files[0].Checksum, Start: &start, Confirmed: files[0].End, End: files[0].End}
	repeats := &writer.Repeats{}
	for range 2 {
		if marked := appendPrompt(schema.CollectionMethodPoll, "2026-09-21T17:30:00Z", repeats); !strings.Contains(marked, `"repeat":true`) {
			t.Fatal("the sweep's prompt is not marked; the test asserts nothing")
		}
	}
	if files, err = vectorcheckpoint.RetainedFiles(logPath); err != nil {
		t.Fatal(err)
	}
	result, err := stageConnection(logPath, stagePlan{files: files, history: &BackfillOptions{}, ledger: &forwardLedger{Runtime: []ledgerFile{earlier}}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(result.Path)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(string(data), "\n"); lines != 2 || strings.Contains(string(data), `"repeat":true`) {
		t.Fatalf("staged %d lines, want both prompts unmarked:\n%s", lines, data)
	}
}

// Two turns of a session end in "Done.". An earlier connection had the first turn's Stop reply
// confirmed; the second's was written while disconnected and stays local, and the sweep's copy of
// it is marked. Its text matches the first turn's reply, but a match by text does not say Beacon
// Cloud has this one, so the copy is staged unmarked: it is the only one Beacon Cloud gets.
func TestStagedHistoryUnmarksAReplyOnlyAnEarlierTurnsTextMatches(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	appendReply := func(method, request string) string {
		t.Helper()
		e := schema.NewEvent(schema.NewEventOptions{Action: "agent.message", Message: "Claude Code replied",
			Harness: schema.HarnessInfo{Name: "claude_code", CollectionMethod: method}})
		e.Session = &schema.SessionInfo{ID: "s1"}
		e.GenAI = &schema.GenAIInfo{Output: &asymptoteobserve.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages("Done.")}}
		if request != "" {
			e.GenAI.Response = &asymptoteobserve.GenAIResponseInfo{ID: request}
		}
		if _, err := writer.AppendEvent(e, writer.Options{Path: logPath, UserMode: true}); err != nil {
			t.Fatal(err)
		}
		line, err := writer.LastLine(logPath)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(line)
	}
	appendReply(schema.CollectionMethodHook, "")
	files, err := vectorcheckpoint.RetainedFiles(logPath)
	if err != nil {
		t.Fatal(err)
	}
	start := int64(0)
	earlier := ledgerFile{Checksum: files[0].Checksum, Start: &start, Confirmed: files[0].End, End: files[0].End}
	appendReply(schema.CollectionMethodHook, "")
	if marked := appendReply(schema.CollectionMethodPoll, "req_2"); !strings.Contains(marked, `"repeat":true`) {
		t.Fatal("the sweep's reply is not marked; the test asserts nothing")
	}
	if files, err = vectorcheckpoint.RetainedFiles(logPath); err != nil {
		t.Fatal(err)
	}
	result, err := stageConnection(logPath, stagePlan{files: files, ledger: &forwardLedger{Runtime: []ledgerFile{earlier}}, history: &BackfillOptions{}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(result.Path)
	if err != nil {
		t.Fatal(err)
	}
	if result.Events != 1 || !strings.Contains(string(data), `"req_2"`) || strings.Contains(string(data), `"repeat":true`) {
		t.Fatalf("staged %d events, want the second turn's reply unmarked:\n%s", result.Events, data)
	}
}

func TestStageBackfillWritesNothingWithoutBackfill(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeLines(t, logPath, backfillTestLine("2026-09-21T00:00:00Z", "otlp", "live"))
	result := stageHistory(t, logPath, BackfillOptions{})
	if result.Events != 0 {
		t.Fatalf("result = %+v", result)
	}
	if _, err := os.Stat(result.Path); !os.IsNotExist(err) {
		t.Fatalf("an empty backfill left a file behind: %v", err)
	}
}

func TestVectorConfigReadsTheStagedBackfillFromTheBeginningInEveryPrivacyMode(t *testing.T) {
	logPath := "/tmp/beacon/runtime.jsonl"
	for _, mode := range []string{"standard", "metadata-only"} {
		got, err := RenderVectorConfig(RenderOptions{
			LogPath:     logPath,
			IngestURL:   "https://ingest.example.test",
			SecretsFile: "/tmp/secrets.json",
			DataDir:     "/tmp/vector-data",
			PrivacyMode: mode,
		})
		if err != nil {
			t.Fatal(err)
		}
		source := "[sources.beacon_backfill]\ntype = \"file\"\ninclude = [\"/tmp/beacon/" + BackfillLogName + "\"]\nread_from = \"beginning\"\nfingerprint.strategy = \"device_and_inode\""
		if !strings.Contains(got, source) {
			t.Fatalf("%s config has no backfill source:\n%s", mode, got)
		}
		// The backfill goes through the same filter and transform as live lines, never around them.
		if !strings.Contains(got, "[transforms.beacon_runtime_shippable]\ntype = \"filter\"\ninputs = [\"beacon_runtime\", \"beacon_backfill\"]") ||
			strings.Count(got, `"beacon_backfill"`) != 1 {
			t.Fatalf("%s config lets the backfill bypass the filter:\n%s", mode, got)
		}
		folded := `inputs = ["beacon_report_once", "beacon_report_compared._unmatched"]`
		if mode == "metadata-only" {
			if !strings.Contains(got, "[transforms.beacon_runtime_metadata]\ntype = \"remap\"\n"+folded) {
				t.Fatalf("metadata-only config lets the backfill bypass the transform:\n%s", got)
			}
			continue
		}
		if !strings.Contains(got, "[sinks.asymptote_runtime]\ntype = \"http\"\n"+folded) {
			t.Fatalf("standard config does not ship the backfill:\n%s", got)
		}
	}
	hand, err := VectorConfig(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(hand, "{{") || !strings.Contains(hand, "/tmp/beacon/"+BackfillLogName) {
		t.Fatalf("hand-run config does not resolve the backfill path:\n%s", hand)
	}
}

// A new connection stages its history before the forwarder starts. A connect that goes on with the
// same connection stages nothing: the runtime source resumes at its checkpoints, which already
// cover what the session sweep wrote since, and the staged file is left for the backfill source to
// finish where it was.
func TestOnlyANewConnectionStagesTheBackfillBeforeTheForwarderStarts(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	isolateVectorDiscovery(t)
	fd := newFakeDashboard(t)
	vector := fakeVector(t, "0.56.0", 0)
	fwd := &fakeForwarder{supported: true}
	opts := connectOptions(t, fd, fwd, vector)
	staged := BackfillLogPath(opts.LogPath)

	synced := 0
	opts.Backfill = &ConnectBackfill{
		Sync: func() error {
			synced++
			// On a first connect the sweep runs before any key exists.
			if _, err := ReadDeviceKey(true); synced == 1 && err == nil {
				t.Error("backfill sync ran after the device key was stored")
			}
			now := time.Now().UTC().Format(time.RFC3339)
			writeLines(t, opts.LogPath, backfillTestLine(now, "poll", fmt.Sprintf("sweep-%d", synced)))
			return errors.New("one runtime could not be read")
		},
	}
	var loadsAtStage int
	fwd.onLoad = func() {
		if _, err := os.Stat(staged); err == nil {
			loadsAtStage++
		}
	}
	result, err := Connect(context.Background(), opts)
	if err != nil {
		t.Fatalf("a failing backfill sync failed the connect: %v", err)
	}
	if synced != 1 || result.Backfill == nil || result.Backfill.Events != 1 || loadsAtStage != 1 {
		t.Fatalf("synced=%d backfill=%+v staged-before-load=%d", synced, result.Backfill, loadsAtStage)
	}
	first, err := os.Stat(staged)
	if err != nil {
		t.Fatal(err)
	}

	again, err := Connect(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.Stat(staged)
	if err != nil || synced != 2 || again.Backfill != nil || !os.SameFile(first, second) {
		t.Fatalf("re-connect synced=%d backfill=%+v kept the staged file=%t (%v)", synced, again.Backfill, err == nil && os.SameFile(first, second), err)
	}
}

func TestDisconnectRemovesTheStagedBackfill(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	isolateVectorDiscovery(t)
	fd := newFakeDashboard(t)
	fwd := &fakeForwarder{supported: true}
	opts := connectOptions(t, fd, fwd, fakeVector(t, "0.56.0", 0))
	writeLines(t, opts.LogPath, backfillTestLine(time.Now().UTC().Format(time.RFC3339), "poll", "fresh"))
	opts.Backfill = &ConnectBackfill{}
	if _, err := Connect(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if err := Disconnect(DisconnectOptions{UserMode: true, LogPath: opts.LogPath, Forwarder: fwd}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(BackfillLogPath(opts.LogPath)); !os.IsNotExist(err) {
		t.Fatal("disconnect left the staged backfill behind")
	}
}
