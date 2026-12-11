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

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorcheckpoint"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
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
