package asymptote

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorcheckpoint"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// forwardLine is a runtime log line the tests recognize by its timestamp, which Metadata-only
// forwarding keeps: the second offset i from base, collected by method ("hook" or "poll").
func forwardLine(base time.Time, i int, method string) string {
	return `{"timestamp":"` + base.Add(time.Duration(i)*time.Second).Format(time.RFC3339) + `","vendor":"beacon",` +
		`"event":{"id":"` + method + `-` + jsonInt(i) + `","action":"prompt.submitted"},"harness":{"name":"codex","collection_method":"` + method + `"},` +
		`"session":{"id":"s1"},"content":{"retention":"full","included":true,"hash":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","bytes":5}}`
}

func appendLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		t.Fatal(err)
	}
}

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Size()
}

// confirm writes the checkpoints the forwarder writes once Beacon Cloud has accepted the runtime
// log up to runtimeUpTo and the staged backfill up to backfillUpTo.
func confirm(t *testing.T, logPath string, runtimeUpTo, backfillUpTo int64) {
	t.Helper()
	log, ok, err := vectorcheckpoint.ReadFile(logPath)
	if err != nil || !ok {
		t.Fatalf("read the log: %v", err)
	}
	if err := vectorcheckpoint.Write(DataDir(true), runtimeSourceID, []vectorcheckpoint.Checkpoint{vectorcheckpoint.AtChecksum(log.Checksum, runtimeUpTo, time.Now())}); err != nil {
		t.Fatal(err)
	}
	id, err := vectorcheckpoint.DevInode(BackfillLogPath(logPath))
	if err != nil {
		t.Fatal(err)
	}
	if err := vectorcheckpoint.Write(DataDir(true), backfillSourceID, []vectorcheckpoint.Checkpoint{vectorcheckpoint.AtDevInode(id, backfillUpTo, time.Now())}); err != nil {
		t.Fatal(err)
	}
}

func assertNoLedger(t *testing.T, logPath string) {
	t.Helper()
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(logPath), "cloud-forwarded*"))
	if len(left) > 0 {
		t.Fatalf("the ledger outlived the connect that used it: %v", left)
	}
}

// A connect after a disconnect sends exactly what the earlier connection never had confirmed,
// whether it was staged or written to the log while connected, and the session-store history
// written since; nothing it had confirmed, and no live event written while disconnected. That holds
// however the new connection writes event ids, so switching to keyed hashes, which keys every id
// under a key the full disconnect deleted, sends nothing twice.
func TestConnectAfterDisconnectSendsExactlyWhatWasNeverConfirmed(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	isolateVectorDiscovery(t)
	fd := newFakeDashboard(t)
	fwd := &fakeForwarder{supported: true}
	vector := fakeVector(t, "0.56.0", 0)
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	window := BackfillOptions{Since: base.Add(-24 * time.Hour)}

	opts := connectOptions(t, fd, fwd, vector)
	opts.PrivacyMode = "metadata-only"
	opts.Backfill = &ConnectBackfill{Options: window}
	writeLines(t, opts.LogPath, forwardLine(base, 0, "hook"), forwardLine(base, 1, "poll"), forwardLine(base, 2, "poll"))
	first, err := Connect(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := stagedIDs(t, first.Backfill.Path); !slices.Equal(got, []string{"poll-1", "poll-2"}) {
		t.Fatalf("first connect staged %v", got)
	}
	appendLines(t, opts.LogPath, forwardLine(base, 3, "hook"))
	confirmedTo := fileSize(t, opts.LogPath)
	appendLines(t, opts.LogPath, forwardLine(base, 4, "poll"), forwardLine(base, 5, "hook"))
	// Beacon Cloud accepted the first staged line and the live log up to hook-3.
	confirm(t, opts.LogPath, confirmedTo, int64(len(forwardLine(base, 1, "poll"))+1))

	if err := Disconnect(DisconnectOptions{UserMode: true, LogPath: opts.LogPath, Forwarder: fwd}); err != nil {
		t.Fatal(err)
	}
	appendLines(t, opts.LogPath, forwardLine(base, 6, "hook"), forwardLine(base, 7, "poll"))

	again := connectOptions(t, fd, fwd, vector)
	again.LogPath = opts.LogPath
	again.PrivacyMode, again.MetadataHash = "metadata-only", "keyed"
	again.Backfill = &ConnectBackfill{Options: window}
	result, err := Connect(context.Background(), again)
	if err != nil {
		t.Fatal(err)
	}
	if result.Backfill == nil {
		t.Fatal("the connect after disconnect staged nothing")
	}
	want := []string{"poll-2", "poll-4", "hook-5", "poll-7"}
	if got := stagedIDs(t, result.Backfill.Path); !slices.Equal(got, want) {
		t.Fatalf("staged %v, want %v", got, want)
	}
	assertNoLedger(t, opts.LogPath)
}

// The review's case: a sweep marks its copies of prompts the export reported, the endpoint
// disconnects, and connects to the same organization again. Beacon Cloud got the export of the
// prompt made while connected, so its copy stays marked; it never got the one made before the
// first connection, so that copy goes unmarked and is sent. Disconnect records where the
// connection started, which is what tells the two apart.
func TestReconnectSendsTheCopyOfAReportBeaconCloudNeverGot(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	isolateVectorDiscovery(t)
	fd := newFakeDashboard(t)
	fwd := &fakeForwarder{supported: true}
	vector := fakeVector(t, "0.56.0", 0)
	submitted := time.Now().UTC().Add(-10 * time.Minute)
	opts := connectOptions(t, fd, fwd, vector)
	appendPrompt := func(method, text string, repeats *writer.Repeats) {
		t.Helper()
		e := schema.NewEvent(schema.NewEventOptions{Action: "prompt.submitted", Message: "Codex prompt submitted",
			Harness: schema.HarnessInfo{Name: "codex_cli", CollectionMethod: method}})
		e.Session = &schema.SessionInfo{ID: "019a17e0-efe2-7ae3-b558-d333b8e7ce96"}
		e.Prompt = &schema.PromptInfo{Text: text}
		e.Timestamp = submitted.Format(time.RFC3339Nano)
		if _, err := writer.AppendEvent(e, writer.Options{Path: opts.LogPath, UserMode: true, Repeats: repeats}); err != nil {
			t.Fatal(err)
		}
	}

	appendPrompt(schema.CollectionMethodOTLP, "before the connection", nil)
	if _, err := Connect(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	appendPrompt(schema.CollectionMethodOTLP, "while connected", nil)
	log, ok, err := vectorcheckpoint.ReadFile(opts.LogPath)
	if err != nil || !ok {
		t.Fatalf("read the log: %v", err)
	}
	if err := vectorcheckpoint.Write(DataDir(true), runtimeSourceID, []vectorcheckpoint.Checkpoint{vectorcheckpoint.AtChecksum(log.Checksum, log.End, time.Now())}); err != nil {
		t.Fatal(err)
	}
	if err := Disconnect(DisconnectOptions{UserMode: true, LogPath: opts.LogPath, Forwarder: fwd}); err != nil {
		t.Fatal(err)
	}
	sweep := &writer.Repeats{}
	appendPrompt(schema.CollectionMethodPoll, "before the connection", sweep)
	appendPrompt(schema.CollectionMethodPoll, "while connected", sweep)

	again := connectOptions(t, fd, fwd, vector)
	again.LogPath = opts.LogPath
	again.Backfill = &ConnectBackfill{Options: BackfillOptions{Since: submitted.Add(-time.Hour)}}
	result, err := Connect(context.Background(), again)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(result.Backfill.Path)
	if err != nil {
		t.Fatal(err)
	}
	marked := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var e schema.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		marked[e.Prompt.Text] = e.Event.Repeat
	}
	if want := map[string]bool{"before the connection": false, "while connected": true}; !maps.Equal(marked, want) {
		t.Fatalf("staged copies marked %v, want %v", marked, want)
	}
}

// Each organization keeps its own ledger: disconnecting from a second organization does not
// overwrite what the first one had confirmed, so going back to the first stages only what it never
// had confirmed and the session history since, not its whole window again.
func TestEachOrganizationKeepsItsOwnLedger(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	isolateVectorDiscovery(t)
	fd := newFakeDashboard(t)
	fwd := &fakeForwarder{supported: true}
	vector := fakeVector(t, "0.56.0", 0)
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	window := BackfillOptions{Since: base.Add(-24 * time.Hour)}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	connectTo := func(org string) *ConnectResult {
		t.Helper()
		fd.mu.Lock()
		fd.orgID = org
		fd.mu.Unlock()
		opts := connectOptions(t, fd, fwd, vector)
		opts.LogPath = logPath
		opts.Backfill = &ConnectBackfill{Options: window}
		result, err := Connect(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	disconnect := func() {
		t.Helper()
		if err := Disconnect(DisconnectOptions{UserMode: true, LogPath: logPath, Forwarder: fwd}); err != nil {
			t.Fatal(err)
		}
	}
	writeLines(t, logPath, forwardLine(base, 1, "poll"))
	connectTo("org-a")
	appendLines(t, logPath, forwardLine(base, 2, "poll"))
	confirm(t, logPath, fileSize(t, logPath), fileSize(t, BackfillLogPath(logPath)))
	disconnect()

	connectTo("org-b")
	confirm(t, logPath, fileSize(t, logPath), fileSize(t, BackfillLogPath(logPath)))
	disconnect()

	appendLines(t, logPath, forwardLine(base, 3, "poll"))
	back := connectTo("org-a")
	if back.Backfill == nil {
		t.Fatal("going back to the first organization staged nothing")
	}
	if got := stagedIDs(t, back.Backfill.Path); !slices.Equal(got, []string{"poll-3"}) {
		t.Fatalf("going back to the first organization staged %v, want only what was written since", got)
	}
}

// Recording a connection that stopped after it had moved the unconfirmed staged lines beside the
// ledger, but before it removed the connection's state, keeps those lines when it runs again.
func TestLedgeringAConnectionAgainKeepsTheLinesAnEarlierRunMoved(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	isolateVectorDiscovery(t)
	fd := newFakeDashboard(t)
	fwd := &fakeForwarder{supported: true}
	vector := fakeVector(t, "0.56.0", 0)
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	opts := connectOptions(t, fd, fwd, vector)
	opts.Backfill = &ConnectBackfill{Options: BackfillOptions{Since: base.Add(-24 * time.Hour)}}
	writeLines(t, opts.LogPath, forwardLine(base, 1, "poll"), forwardLine(base, 2, "poll"))
	if _, err := Connect(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	dataDir := DataDir(true)
	kept := filepath.Join(t.TempDir(), "data")
	if err := os.CopyFS(kept, os.DirFS(dataDir)); err != nil {
		t.Fatal(err)
	}
	_, rec, _ := connectionState(dataDir, nil)
	if err := ledgerConnection(dataDir, opts.LogPath, "org-1", rec); err != nil {
		t.Fatal(err)
	}
	// Stopped before the connection's state was removed.
	if err := os.Rename(kept, dataDir); err != nil {
		t.Fatal(err)
	}
	if err := ledgerConnection(dataDir, opts.LogPath, "org-1", rec); err != nil {
		t.Fatal(err)
	}
	if got := stagedIDs(t, forwardLedgerLinesPath(opts.LogPath, "org-1")); !slices.Equal(got, []string{"poll-1", "poll-2"}) {
		t.Fatalf("the ledger kept %v, want the unconfirmed staged lines", got)
	}
	ledgers, err := loadForwardLedgers(opts.LogPath)
	if err != nil || ledgers.Organizations["org-1"] == nil || !ledgers.Organizations["org-1"].Lines {
		t.Fatalf("ledger %+v, %v; want its lines recorded", ledgers, err)
	}
}

// A connection an older Beacon's forwarder kept goes on where it was: connect records where it
// started for the files the forwarder had no position for (where that forwarder would have started
// them), drops its disk buffers, and stages nothing.
func TestConnectAdoptsAConnectionAnOlderForwarderKept(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	isolateVectorDiscovery(t)
	fd := newFakeDashboard(t)
	fwd := &fakeForwarder{supported: true}
	vector := fakeVector(t, "0.56.0", 0)
	opts := connectOptions(t, fd, fwd, vector)
	opts.Backfill = &ConnectBackfill{}
	if _, err := Connect(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	live, archive := olderForwarderState(t, opts.LogPath)

	result, err := Connect(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Backfill != nil {
		t.Fatalf("adopting a connection staged %+v", result.Backfill)
	}
	assertAdopted(t, live, archive)
}

// An upgrade records a connection an older Beacon made before the new pack first runs, with the
// forwarder stopped, and starts it again: a forwarder that reads every file without a checkpoint
// from its beginning never runs on checkpoints that do not say where the connection started.
func TestReconcileAdoptsAConnectionAnOlderForwarderKeptWithTheForwarderStopped(t *testing.T) {
	f := newReconcileFixture(t, "metadata-only")
	cfg, err := endpointconfig.Load(true)
	if err != nil {
		t.Fatal(err)
	}
	live, archive := olderForwarderState(t, cfg.LogPath)
	writeStaleConfig(t)
	var recordedWhileStopped bool
	loads, unloads := f.fwd.loads, f.fwd.unloads
	f.fwd.onLoad = func() { recordedWhileStopped = ConnectionRecorded(true) && f.fwd.unloads == unloads+1 }

	result, err := ReconcileForwarder(ReconcileOptions{UserMode: true, Forwarder: f.fwd})
	if err != nil || result.Warning != "" || !result.Updated || !result.Restarted {
		t.Fatalf("result = %+v, %v", result, err)
	}
	if f.fwd.loads != loads+1 || !recordedWhileStopped {
		t.Fatalf("loads %d->%d, recorded while stopped %t", loads, f.fwd.loads, recordedWhileStopped)
	}
	assertAdopted(t, live, archive)

	// With services not to be started, a running forwarder keeps its old config rather than run
	// the new pack on checkpoints that were never recorded.
	live, archive = olderForwarderState(t, cfg.LogPath)
	writeStaleConfig(t)
	stale, _ := os.ReadFile(VectorConfigPath(true))
	result, err = ReconcileForwarder(ReconcileOptions{UserMode: true, Forwarder: f.fwd, NoStart: true})
	if err != nil || result.Warning == "" || result.Updated {
		t.Fatalf("no-start result = %+v, %v", result, err)
	}
	if now, _ := os.ReadFile(VectorConfigPath(true)); string(now) != string(stale) || ConnectionRecorded(true) {
		t.Fatal("a no-start reconcile installed the new pack on an unrecorded connection")
	}
}

// writeLegacyQueue gives the older forwarder's disk buffer for sink a Vector disk buffer ledger in
// which queued events were written and not yet acknowledged.
func writeLegacyQueue(t *testing.T, sink string, queued uint64) {
	t.Helper()
	dir := filepath.Join(DataDir(true), legacyBufferDir, "v2", sink)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledger := make([]byte, 24)
	binary.LittleEndian.PutUint64(ledger[0:8], 41+queued)
	binary.LittleEndian.PutUint64(ledger[16:24], 40)
	if err := os.WriteFile(filepath.Join(dir, "buffer.db"), ledger, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The upgrade decides on an older forwarder's disk queue only once it has stopped it: while it
// runs, events wait there for their batch, and a graceful stop sends them. A stop that empties the
// queue switches the forwarder over at once; one that leaves events behind (uploads failing) keeps
// the old config, buffer and checkpoints and starts that forwarder again so it sends them, and the
// next reconcile whose stop leaves nothing switches it.
func TestReconcileSwitchesAnOlderForwarderOnceAStopLeavesItsQueueEmpty(t *testing.T) {
	for _, sends := range []bool{true, false} {
		f := newReconcileFixture(t, "metadata-only")
		cfg, err := endpointconfig.Load(true)
		if err != nil {
			t.Fatal(err)
		}
		live, archive := olderForwarderState(t, cfg.LogPath)
		writeLegacyQueue(t, "asymptote_runtime", 3)
		writeLegacyQueue(t, "asymptote_inventory", 1)
		f.fwd.onUnload = func() {
			if sends {
				writeLegacyQueue(t, "asymptote_runtime", 0)
				writeLegacyQueue(t, "asymptote_inventory", 0)
			}
		}
		stale := writeStaleConfig(t)
		loads, unloads := f.fwd.loads, f.fwd.unloads

		result, err := ReconcileForwarder(ReconcileOptions{UserMode: true, Forwarder: f.fwd})
		if err != nil || result.Warning != "" || f.fwd.unloads != unloads+1 || f.fwd.loads != loads+1 {
			t.Fatalf("sends=%t: result = %+v, %v, unloads %d->%d, loads %d->%d", sends, result, err, unloads, f.fwd.unloads, loads, f.fwd.loads)
		}
		if sends {
			if result.Draining != "" || !result.Updated || !result.ConnectionSettled {
				t.Fatalf("a stop that sent the queue did not switch: %+v", result)
			}
			assertAdopted(t, live, archive)
			continue
		}
		if result.Draining == "" || result.Updated {
			t.Fatalf("result = %+v; want the old config kept while it drains", result)
		}
		if now, _ := os.ReadFile(VectorConfigPath(true)); string(now) != string(stale) || ConnectionRecorded(true) {
			t.Fatal("the upgrade switched a forwarder whose stop left events queued")
		}
		if queued := Status(true, StatusOptions{SkipCredentialCheck: true}).LegacyQueuedEvents; queued != 4 {
			t.Fatalf("status reports %d queued, want 4", queued)
		}
		// What the scheduled inventory job checks before it runs the reconcile that finishes this.
		if !LegacyForwarderRunning(true) {
			t.Fatal("a forwarder kept on its older config is not reported as such")
		}

		f.fwd.onUnload = func() {
			writeLegacyQueue(t, "asymptote_runtime", 0)
			writeLegacyQueue(t, "asymptote_inventory", 0)
		}
		result, err = ReconcileForwarder(ReconcileOptions{UserMode: true, Forwarder: f.fwd})
		if err != nil || result.Warning != "" || result.Draining != "" || !result.Updated || !result.ConnectionSettled {
			t.Fatalf("result once drained = %+v, %v", result, err)
		}
		assertAdopted(t, live, archive)
		if LegacyForwarderRunning(true) {
			t.Fatal("a switched forwarder is still reported as running an older config")
		}
	}
}

// A connect that would change how an older forwarder's queued events are forwarded reads the queue
// only once a stop has sent what it can, and starts the forwarder again either way: a queue the
// stop empties is no reason to refuse, one it leaves (or cannot read) is. A connect with the same
// settings keeps that forwarder's config and starts it with the new key, so it sends them.
func TestConnectLetsAnOlderForwarderSendItsDiskQueueFirst(t *testing.T) {
	setup := func(t *testing.T) (*fakeDashboard, *fakeForwarder, ConnectOptions) {
		testenv.SetHome(t, t.TempDir())
		isolateVectorDiscovery(t)
		fd := newFakeDashboard(t)
		fwd := &fakeForwarder{supported: true}
		opts := connectOptions(t, fd, fwd, fakeVector(t, "0.56.0", 0))
		if _, err := Connect(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		olderForwarderState(t, opts.LogPath)
		writeLegacyQueue(t, "asymptote_runtime", 2)
		if err := os.WriteFile(VectorConfigPath(true), []byte("# the older pack\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return fd, fwd, opts
	}

	t.Run("a stop sends the queue", func(t *testing.T) {
		_, fwd, opts := setup(t)
		fwd.onUnload = func() { writeLegacyQueue(t, "asymptote_runtime", 0) }
		reshaped := opts
		reshaped.PrivacyMode = "metadata-only"
		if _, err := Connect(context.Background(), reshaped); err != nil {
			t.Fatalf("a connect after an active agent's queue was sent on stop: %v", err)
		}
		if !ConnectionRecorded(true) {
			t.Fatal("the forwarder was not switched over")
		}
	})

	for _, unreadable := range []bool{false, true} {
		t.Run(fmt.Sprintf("a stop leaves the queue, unreadable=%t", unreadable), func(t *testing.T) {
			_, fwd, opts := setup(t)
			if unreadable {
				if err := os.WriteFile(filepath.Join(DataDir(true), legacyBufferDir, "v2", "asymptote_runtime", "buffer.db"), []byte("short"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := LoadEnrollment(true)
			reshaped := opts
			reshaped.PrivacyMode = "metadata-only"
			loads, unloads := fwd.loads, fwd.unloads
			if _, err := Connect(context.Background(), reshaped); err == nil || !strings.Contains(err.Error(), "queued on disk") {
				t.Fatalf("a connect that changes the privacy mode of queued events = %v, want refused", err)
			}
			if fwd.unloads != unloads+1 || fwd.loads != loads+1 {
				t.Fatalf("unloads %d->%d loads %d->%d; want stopped to read the queue and started again", unloads, fwd.unloads, loads, fwd.loads)
			}
			if after, _ := LoadEnrollment(true); after.KeyPrefix != before.KeyPrefix || after.PrivacyMode != before.PrivacyMode {
				t.Fatal("a refused connect enrolled or recorded the new mode")
			}
		})
	}

	t.Run("same settings", func(t *testing.T) {
		_, fwd, opts := setup(t)
		var out strings.Builder
		opts.Out = &out
		loads := fwd.loads
		if _, err := Connect(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		if now, _ := os.ReadFile(VectorConfigPath(true)); string(now) != "# the older pack\n" || ConnectionRecorded(true) {
			t.Fatal("connect switched a forwarder whose stop left events queued")
		}
		if fwd.loads != loads+1 || !strings.Contains(out.String(), "2 events") {
			t.Fatalf("loads %d->%d, output %q; want the old config started with the new key", loads, fwd.loads, out.String())
		}
		if LegacyQueuedEvents(true) != 2 {
			t.Fatal("the queue was removed")
		}
	})

	// The queue was empty when the connect began, and the forwarder, started again, queued more
	// that its next stop could not send. It keeps its config, which forwards with the previous
	// settings, so the connect fails rather than record settings nothing runs.
	t.Run("settings the kept config does not have", func(t *testing.T) {
		_, fwd, opts := setup(t)
		stops := 0
		fwd.onUnload = func() {
			stops++
			writeLegacyQueue(t, "asymptote_runtime", map[bool]uint64{true: 0, false: 5}[stops == 1])
		}
		reshaped := opts
		reshaped.PrivacyMode = "metadata-only"
		loads := fwd.loads
		_, err := Connect(context.Background(), reshaped)
		if err == nil || !strings.Contains(err.Error(), "did not record") || !strings.Contains(err.Error(), "run `beacon endpoint connect` again") || strings.Contains(err.Error(), "repair") {
			t.Fatalf("connect = %v, want it to fail without recording the new mode, naming connect as what finishes it", err)
		}
		if now, _ := os.ReadFile(VectorConfigPath(true)); string(now) != "# the older pack\n" || ConnectionRecorded(true) {
			t.Fatal("connect replaced the config of a forwarder whose stop left events queued")
		}
		if fwd.loads <= loads || LegacyQueuedEvents(true) != 5 {
			t.Fatalf("loads %d->%d, queued %d; want the old forwarder running with its queue", loads, fwd.loads, LegacyQueuedEvents(true))
		}
		if after, _ := LoadEnrollment(true); after.PrivacyMode != "standard" {
			t.Fatalf("the enrollment records %q, which nothing forwards with", after.PrivacyMode)
		}
		if cfg, _ := endpointconfig.Load(true); cfg.ManagedIngest == nil || cfg.ManagedIngest.PrivacyMode != "standard" {
			t.Fatalf("config.json records %+v", cfg.ManagedIngest)
		}

		// What the error says finishes it: connect again once a stop leaves nothing queued.
		fwd.onUnload = func() { writeLegacyQueue(t, "asymptote_runtime", 0) }
		if _, err := Connect(context.Background(), reshaped); err != nil {
			t.Fatalf("the connect the error names: %v", err)
		}
		if after, _ := LoadEnrollment(true); after.PrivacyMode != "metadata_only" || !ConnectionRecorded(true) || ConnectIncomplete(true) {
			t.Fatalf("after the second connect: privacy %q, recorded %t, incomplete %t", after.PrivacyMode, ConnectionRecorded(true), ConnectIncomplete(true))
		}
	})
}

// Pointing a connected endpoint at another runtime log starts the connection at that log's end:
// its existing files get checkpoints there, with the forwarder stopped, and the connection's origin
// moves to it, so status counts nothing of that log's history as unsent.
func TestReconcileStartsAnotherLogAtItsEnd(t *testing.T) {
	f := newReconcileFixture(t, "metadata-only")
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	other := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeLines(t, other+".2", forwardLine(base, 20, "hook"))
	writeLines(t, other+".1", forwardLine(base, 21, "hook"))
	writeLines(t, other, forwardLine(base, 22, "hook"))
	unloads := f.fwd.unloads
	result, err := ReconcileForwarder(ReconcileOptions{UserMode: true, Forwarder: f.fwd, LogPath: other})
	if err != nil || result.Warning != "" || !result.ConnectionSettled || !result.Restarted || f.fwd.unloads != unloads+1 {
		t.Fatalf("result = %+v, %v", result, err)
	}
	enrollment, _ := LoadEnrollment(true)
	if unsent := UnsentBytes(true, other, enrollment); unsent != 0 {
		t.Fatalf("the other log's history counts %d bytes as unsent", unsent)
	}
	_, rec, _ := connectionState(DataDir(true), nil)
	if rec == nil || rec.Origin == nil || rec.Origin.LogPath != other || len(rec.Origin.Starts) != 3 {
		t.Fatalf("origin %+v, want the other log's three files", rec)
	}
	// Nothing to do the next time.
	result, err = ReconcileForwarder(ReconcileOptions{UserMode: true, Forwarder: f.fwd, LogPath: other})
	if err != nil || !result.Unchanged || result.ConnectionSettled {
		t.Fatalf("second result = %+v, %v; want unchanged", result, err)
	}
}

// A new connection starts where the connect listed the log when it staged what it sends from before
// it: a line written after that listing, before the connection was recorded, is the connection's,
// so the forwarder reads it rather than start past it.
func TestANewConnectionStartsWhereItsConnectListedTheLog(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeLines(t, logPath, forwardLine(base, 0, "hook"))
	files, err := vectorcheckpoint.RetainedFiles(logPath)
	if err != nil || len(files) != 1 {
		t.Fatalf("files %v, %v", files, err)
	}
	listedEnd := files[0].End
	appendLines(t, logPath, forwardLine(base, 1, "hook"))

	if err := recordConnection(DataDir(true), "org-1", logPath, files, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	entries, err := vectorcheckpoint.Read(DataDir(true), runtimeSourceID)
	if err != nil {
		t.Fatal(err)
	}
	if position := vectorcheckpoint.ByChecksum(entries)[files[0].Checksum]; position != listedEnd {
		t.Fatalf("the connection starts at %d, want %d where the connect listed the log", position, listedEnd)
	}
	_, rec, _ := connectionState(DataDir(true), nil)
	if rec == nil || rec.Origin == nil || rec.Origin.Starts[files[0].Checksum] != listedEnd {
		t.Fatalf("origin %+v, want the listed end", rec)
	}
}

// olderForwarderState leaves what an older Beacon's forwarder leaves for the log at logPath: no
// record of the connection, a disk buffer, and a checkpoint only for the live log, not its archive.
func olderForwarderState(t *testing.T, logPath string) (live, archive vectorcheckpoint.File) {
	t.Helper()
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	writeLines(t, logPath+".1", forwardLine(base, 0, "poll"))
	writeLines(t, logPath, forwardLine(base, 1, "poll"), forwardLine(base, 2, "hook"))
	if err := os.RemoveAll(DataDir(true)); err != nil {
		t.Fatal(err)
	}
	live, _, _ = vectorcheckpoint.ReadFile(logPath)
	archive, _, _ = vectorcheckpoint.ReadFile(logPath + ".1")
	if err := vectorcheckpoint.Write(DataDir(true), runtimeSourceID, []vectorcheckpoint.Checkpoint{vectorcheckpoint.AtChecksum(live.Checksum, 7, time.Now())}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(DataDir(true), legacyBufferDir, "v2", "asymptote_runtime"), 0o700); err != nil {
		t.Fatal(err)
	}
	return live, archive
}

// assertAdopted checks the connection is recorded, the live log kept its position, the archive got
// one at its end (where the older forwarder would have started it), and the disk buffer is gone.
// Status then agrees: the archive is nothing to send.
func assertAdopted(t *testing.T, live, archive vectorcheckpoint.File) {
	t.Helper()
	if !ConnectionRecorded(true) {
		t.Fatal("the connection was not recorded")
	}
	entries, err := vectorcheckpoint.Read(DataDir(true), runtimeSourceID)
	if err != nil {
		t.Fatal(err)
	}
	positions := vectorcheckpoint.ByChecksum(entries)
	if positions[live.Checksum] != 7 || positions[archive.Checksum] != archive.End {
		t.Fatalf("checkpoints %v, want the live log kept at 7 and the archive at its end %d", positions, archive.End)
	}
	if _, err := os.Stat(filepath.Join(DataDir(true), legacyBufferDir)); !os.IsNotExist(err) {
		t.Fatalf("the old disk buffer was kept: %v", err)
	}
}

// ingestRecorder is a Beacon Cloud ingest service that answers runtime uploads with status and
// records each line it accepted.
type ingestRecorder struct {
	server *httptest.Server
	status atomic.Int32
	mu     sync.Mutex
	lines  []map[string]any
}

func newIngestRecorder(t *testing.T) *ingestRecorder {
	t.Helper()
	in := &ingestRecorder{}
	in.status.Store(http.StatusOK)
	in.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != RuntimeIngestPath {
			w.WriteHeader(http.StatusOK)
			return
		}
		status := int(in.status.Load())
		var body io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			body = gz
		}
		data, _ := io.ReadAll(body)
		if status == http.StatusOK {
			in.mu.Lock()
			scanner := bufio.NewScanner(strings.NewReader(string(data)))
			scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
			for scanner.Scan() {
				var line map[string]any
				if json.Unmarshal(scanner.Bytes(), &line) == nil {
					in.lines = append(in.lines, line)
				}
			}
			in.mu.Unlock()
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(in.server.Close)
	return in
}

// received counts the accepted lines by timestamp.
func (in *ingestRecorder) received() map[string]int {
	in.mu.Lock()
	defer in.mu.Unlock()
	out := map[string]int{}
	for _, line := range in.lines {
		ts, _ := line["timestamp"].(string)
		out[ts]++
	}
	return out
}

func (in *ingestRecorder) line(ts string) map[string]any {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, line := range in.lines {
		if line["timestamp"] == ts {
			return line
		}
	}
	return nil
}

func (in *ingestRecorder) waitFor(t *testing.T, timestamps ...string) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		got := in.received()
		if !slices.ContainsFunc(timestamps, func(ts string) bool { return got[ts] == 0 }) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("Beacon Cloud did not receive %v; received %v", timestamps, in.received())
}

// vectorService runs the forwarder config with a real Vector, as the service manager does: Load
// restarts it, Unload stops it gracefully, giving Vector shutdownSecs (3 when zero) to finish, as a
// service manager's stop budget does. The batch timeout is cut to a second so a test waits
// seconds, not tens of seconds.
type vectorService struct {
	t            *testing.T
	bin          string
	config       string
	cmd          *exec.Cmd
	output       strings.Builder
	shutdownSecs int
}

func (v *vectorService) Supported() bool                          { return true }
func (v *vectorService) UnsupportedReason() string                { return "" }
func (v *vectorService) Label() string                            { return "vector.test" }
func (v *vectorService) UnitPath() (string, error)                { return "", nil }
func (v *vectorService) UnitCurrent(string, string) (bool, error) { return true, nil }
func (v *vectorService) RemoveUnits()                             {}
func (v *vectorService) WriteUnit(_, config string) (string, error) {
	v.config = config
	return "", nil
}
func (v *vectorService) Status() service.Status {
	return service.Status{Label: "vector.test", Loaded: v.cmd != nil, Running: v.cmd != nil}
}

func (v *vectorService) Load() error {
	if err := v.Unload(); err != nil {
		return err
	}
	data, err := os.ReadFile(v.config)
	if err != nil {
		return err
	}
	fast := filepath.Join(v.t.TempDir(), "vector.toml")
	if err := os.WriteFile(fast, []byte(strings.ReplaceAll(string(data), "timeout_secs = 10\n", "timeout_secs = 1\n")), 0o600); err != nil {
		return err
	}
	v.cmd = exec.Command(v.bin, "--quiet", "--graceful-shutdown-limit-secs", strconv.Itoa(cmp.Or(v.shutdownSecs, 3)), "--config", fast)
	v.cmd.Stdout, v.cmd.Stderr = &v.output, &v.output
	return v.cmd.Start()
}

func (v *vectorService) Unload() error {
	if v.cmd == nil {
		return nil
	}
	_ = v.cmd.Process.Signal(syscall.SIGTERM)
	_ = v.cmd.Wait()
	v.cmd = nil
	return nil
}

// End to end with Vector: the forwarder's checkpoints move only as Beacon Cloud accepts lines, so
// lines written during an outage survive a disconnect and arrive once after the next connect (under
// the new connection's id scheme), live events written while disconnected never do, and lines
// queued during an outage when a connect changes the metadata hash arrive written the new way. No
// line arrives twice.
func TestForwarderSendsEachLineOnceAcrossOutagesDisconnectsAndHashChangesWithVector(t *testing.T) {
	bin := os.Getenv("BEACON_TEST_VECTOR_BIN")
	if bin == "" {
		t.Skip("set BEACON_TEST_VECTOR_BIN to run the forwarder with Vector")
	}
	testenv.SetHome(t, t.TempDir())
	isolateVectorDiscovery(t)
	ingest := newIngestRecorder(t)
	fd := newFakeDashboard(t)
	fd.ingestURL = ingest.server.URL
	vector := &vectorService{t: t, bin: bin}
	t.Cleanup(func() {
		_ = vector.Unload()
		if t.Failed() {
			t.Logf("vector output:\n%s", vector.output.String())
		}
	})
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	ts := func(i int) string { return base.Add(time.Duration(i) * time.Second).Format(time.RFC3339) }
	connect := func(logPath, mode string) {
		t.Helper()
		opts := connectOptions(t, fd, nil, bin)
		opts.Forwarder = vector
		opts.LogPath = logPath
		opts.PrivacyMode, opts.MetadataHash = "metadata-only", mode
		opts.Backfill = &ConnectBackfill{Options: BackfillOptions{Since: base.Add(-24 * time.Hour)}}
		if _, err := Connect(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
	}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeLines(t, logPath, forwardLine(base, 0, "hook"), forwardLine(base, 1, "poll"))

	connect(logPath, "plain")
	ingest.waitFor(t, ts(1))

	// An outage: what is written now is not confirmed when the endpoint disconnects.
	ingest.status.Store(http.StatusServiceUnavailable)
	appendLines(t, logPath, forwardLine(base, 2, "hook"), forwardLine(base, 3, "poll"))
	time.Sleep(3 * time.Second)
	if err := Disconnect(DisconnectOptions{UserMode: true, LogPath: logPath, Forwarder: vector}); err != nil {
		t.Fatal(err)
	}
	appendLines(t, logPath, forwardLine(base, 4, "hook"), forwardLine(base, 5, "poll"))

	// Back online, connected again with keyed hashes.
	ingest.status.Store(http.StatusOK)
	connect(logPath, "keyed")
	appendLines(t, logPath, forwardLine(base, 6, "hook"))
	ingest.waitFor(t, ts(2), ts(3), ts(5), ts(6))
	if id, _ := ingest.line(ts(6))["event"].(map[string]any)["id"].(string); id == "hook-6" {
		t.Fatalf("a keyed connection forwarded the plain id %q", id)
	}

	// Another outage, and a connect that switches to omit while lines are queued.
	ingest.status.Store(http.StatusServiceUnavailable)
	appendLines(t, logPath, forwardLine(base, 7, "hook"))
	time.Sleep(3 * time.Second)
	connect(logPath, "omit")
	ingest.status.Store(http.StatusOK)
	ingest.waitFor(t, ts(7))
	if content, _ := ingest.line(ts(7))["content"].(map[string]any); content["hash"] != nil || content["bytes"] != nil {
		t.Fatalf("a line queued before the switch to omit arrived with %v", content)
	}

	_ = vector.Unload()
	got := ingest.received()
	for i, want := range map[int]int{0: 0, 1: 1, 2: 1, 3: 1, 4: 0, 5: 1, 6: 1, 7: 1} {
		if got[ts(i)] != want {
			t.Errorf("line %d arrived %d time(s), want %d (received %v)", i, got[ts(i)], want, got)
		}
	}
}

func (v *vectorService) Installed() bool { return true }

// vectorForwarder sets up a fake dashboard whose ingest is in, and a forwarder that runs the real
// Vector at BEACON_TEST_VECTOR_BIN, skipping the test without one.
func vectorForwarder(t *testing.T) (*ingestRecorder, *fakeDashboard, *vectorService, string) {
	t.Helper()
	bin := os.Getenv("BEACON_TEST_VECTOR_BIN")
	if bin == "" {
		t.Skip("set BEACON_TEST_VECTOR_BIN to run the forwarder with Vector")
	}
	testenv.SetHome(t, t.TempDir())
	isolateVectorDiscovery(t)
	ingest := newIngestRecorder(t)
	fd := newFakeDashboard(t)
	fd.ingestURL = ingest.server.URL
	vector := &vectorService{t: t, bin: bin}
	t.Cleanup(func() {
		_ = vector.Unload()
		if t.Failed() {
			t.Logf("vector output:\n%s", vector.output.String())
		}
	})
	return ingest, fd, vector, bin
}

func (in *ingestRecorder) assertCounts(t *testing.T, ts func(int) string, want map[int]int) {
	t.Helper()
	got := in.received()
	for i, n := range want {
		if got[ts(i)] != n {
			t.Errorf("line %d arrived %d time(s), want %d (received %v)", i, got[ts(i)], n, got)
		}
	}
}

// End to end with Vector: an endpoint pointed at another runtime log sends nothing of that log's
// history and everything written to it since, through a rotation; and one whose checkpoints were
// lost sends nothing from before the connection and everything after it.
func TestForwarderSendsNothingFromBeforeTheConnectionWhenTheLogMovesOrItsCheckpointsAreLostWithVector(t *testing.T) {
	ingest, fd, vector, bin := vectorForwarder(t)
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	ts := func(i int) string { return base.Add(time.Duration(i) * time.Second).Format(time.RFC3339) }
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeLines(t, logPath, forwardLine(base, 0, "hook"))
	opts := connectOptions(t, fd, nil, bin)
	opts.Forwarder = vector
	opts.LogPath = logPath
	if _, err := Connect(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	appendLines(t, logPath, forwardLine(base, 1, "hook"))
	ingest.waitFor(t, ts(1))

	// Another log, with history of its own.
	other := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeLines(t, other+".2", forwardLine(base, 20, "hook"))
	writeLines(t, other+".1", forwardLine(base, 21, "hook"))
	writeLines(t, other, forwardLine(base, 22, "hook"))
	result, err := ReconcileForwarder(ReconcileOptions{UserMode: true, Forwarder: vector, LogPath: other})
	if err != nil || result.Warning != "" || !result.ConnectionSettled || !result.Restarted {
		t.Fatalf("reconcile onto another log = %+v, %v", result, err)
	}
	appendLines(t, other, forwardLine(base, 23, "hook"))
	ingest.waitFor(t, ts(23))
	// A rotation: the live file and its archives move up, and a new live file starts.
	for i := 2; i >= 1; i-- {
		if err := os.Rename(fmt.Sprintf("%s.%d", other, i), fmt.Sprintf("%s.%d", other, i+1)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(other, other+".1"); err != nil {
		t.Fatal(err)
	}
	writeLines(t, other, forwardLine(base, 24, "hook"))
	ingest.waitFor(t, ts(24))

	// The checkpoints Vector kept since cover the log: the next reconcile stops nothing.
	if err := vector.Unload(); err != nil {
		t.Fatal(err)
	}
	if result, err := ReconcileForwarder(ReconcileOptions{UserMode: true, Forwarder: vector, LogPath: other}); err != nil || !result.Unchanged {
		t.Fatalf("reconcile in the steady state = %+v, %v; want unchanged", result, err)
	}

	// The checkpoints are lost while the forwarder is stopped; more is written meanwhile.
	appendLines(t, other, forwardLine(base, 25, "hook"))
	if err := os.RemoveAll(filepath.Join(DataDir(true), runtimeSourceID)); err != nil {
		t.Fatal(err)
	}
	result, err = ReconcileForwarder(ReconcileOptions{UserMode: true, Forwarder: vector, LogPath: other})
	if err != nil || result.Warning != "" || !result.ConnectionSettled {
		t.Fatalf("reconcile after the checkpoints were lost = %+v, %v", result, err)
	}
	if err := vector.Load(); err != nil {
		t.Fatal(err)
	}
	appendLines(t, other, forwardLine(base, 26, "hook"))
	ingest.waitFor(t, ts(25), ts(26))
	_ = vector.Unload()
	ingest.assertCounts(t, ts, map[int]int{0: 0, 20: 0, 21: 0, 22: 0})
	for _, i := range []int{1, 23, 24, 25, 26} {
		if ingest.received()[ts(i)] == 0 {
			t.Errorf("line %d, written after the connection, never arrived", i)
		}
	}
}

// legacyVectorConfig is the shape of the forwarder config an older Beacon wrote: the runtime log
// read from its end into a disk buffer, without acknowledgements, so a line's checkpoint moved
// once it was in the buffer. Its batches go out every batchSecs seconds.
func legacyVectorConfig(logPath, ingestURL string, batchSecs int) string {
	return fmt.Sprintf(`data_dir = %q

[sources.beacon_runtime]
type = "file"
include = [%q, %q]
read_from = "end"

[sinks.asymptote_runtime]
type = "http"
inputs = ["beacon_runtime"]
uri = %q
method = "post"
encoding.codec = "text"
framing.method = "newline_delimited"
healthcheck.enabled = false
batch.timeout_secs = %d
request.retry_initial_backoff_secs = 1
request.retry_max_duration_secs = 1

[sinks.asymptote_runtime.buffer]
type = "disk"
max_size = 268435488
when_full = "block"
`, DataDir(true), logPath, logPath+".1", strings.TrimRight(ingestURL, "/")+RuntimeIngestPath, batchSecs)
}

// runLegacyForwarder leaves what an older Beacon left running on a connected endpoint: its config,
// a data directory without a record, and lines 1 and 2 of the log queued in its disk buffer.
func runLegacyForwarder(t *testing.T, ingest *ingestRecorder, fd *fakeDashboard, vector *vectorService, bin string, base time.Time, batchSecs int) string {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeLines(t, logPath, forwardLine(base, 0, "hook"))
	opts := connectOptions(t, fd, nil, bin)
	opts.Forwarder = vector
	opts.LogPath = logPath
	if _, err := Connect(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if err := vector.Unload(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(DataDir(true)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(DataDir(true), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(VectorConfigPath(true), []byte(legacyVectorConfig(logPath, ingest.server.URL, batchSecs)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := vector.Load(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	appendLines(t, logPath, forwardLine(base, 1, "hook"), forwardLine(base, 2, "hook"))
	deadline := time.Now().Add(30 * time.Second)
	for LegacyQueuedEvents(true) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("the older forwarder queued %d events", LegacyQueuedEvents(true))
		}
		time.Sleep(200 * time.Millisecond)
	}
	return logPath
}

// withLegacyDrainWait sets how long a switch waits for an older forwarder to send its queue.
func withLegacyDrainWait(t *testing.T, wait time.Duration) {
	prev := legacyDrainWait
	legacyDrainWait = wait
	t.Cleanup(func() { legacyDrainWait = prev })
}

// End to end with Vector: on an endpoint whose agents are active, the older forwarder always has
// events waiting in its disk queue for the next batch, and its service manager allows its stop less
// time than that batch's timer, as launchd and the Windows service manager do for the older pack's
// inventory batches. The upgrade waits while it runs for the batch to go, stops it, and switches it
// over at once, losing and repeating nothing.
func TestUpgradeSwitchesAnActiveOlderForwarderAfterItsQueueIsSentWithVector(t *testing.T) {
	ingest, fd, vector, bin := vectorForwarder(t)
	vector.shutdownSecs = 2
	withLegacyDrainWait(t, 20*time.Second)
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	ts := func(i int) string { return base.Add(time.Duration(i) * time.Second).Format(time.RFC3339) }
	logPath := runLegacyForwarder(t, ingest, fd, vector, bin, base, 8)
	if got := ingest.received(); got[ts(1)]+got[ts(2)] != 0 {
		t.Fatalf("fixture: the queued lines were sent before the upgrade: %v", got)
	}

	result, err := ReconcileForwarder(ReconcileOptions{UserMode: true, Forwarder: vector})
	if err != nil || result.Warning != "" || result.Draining != "" || !result.Updated || !result.ConnectionSettled || !result.Restarted {
		t.Fatalf("upgrade of an active forwarder = %+v, %v; want it switched over", result, err)
	}
	appendLines(t, logPath, forwardLine(base, 3, "hook"))
	ingest.waitFor(t, ts(1), ts(2), ts(3))
	_ = vector.Unload()
	ingest.assertCounts(t, ts, map[int]int{0: 0, 1: 1, 2: 1, 3: 1})
}

// End to end with Vector: an upgrade while uploads fail stops the older forwarder, finds events its
// stop could not send, and starts it again on its own config so it sends them once uploads work;
// the next reconcile switches it over without losing or repeating a line.
func TestUpgradeLetsAnOlderForwarderSendItsDiskQueueBeforeSwitchingWithVector(t *testing.T) {
	ingest, fd, vector, bin := vectorForwarder(t)
	withLegacyDrainWait(t, 2*time.Second)
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	ts := func(i int) string { return base.Add(time.Duration(i) * time.Second).Format(time.RFC3339) }
	ingest.status.Store(http.StatusServiceUnavailable)
	logPath := runLegacyForwarder(t, ingest, fd, vector, bin, base, 8)
	legacy, _ := os.ReadFile(VectorConfigPath(true))

	result, err := ReconcileForwarder(ReconcileOptions{UserMode: true, Forwarder: vector})
	if err != nil || result.Warning != "" || result.Draining == "" || result.Updated || !result.Restarted {
		t.Fatalf("upgrade with events its stop could not send = %+v, %v; want the old config started again", result, err)
	}
	if now, _ := os.ReadFile(VectorConfigPath(true)); string(now) != string(legacy) || vector.cmd == nil {
		t.Fatal("the older forwarder was not kept running on its config")
	}

	// Uploads work again: the older forwarder sends what it kept, and the next reconcile, whose
	// stop leaves nothing queued, switches it over.
	ingest.status.Store(http.StatusOK)
	ingest.waitFor(t, ts(1), ts(2))
	result, err = ReconcileForwarder(ReconcileOptions{UserMode: true, Forwarder: vector})
	if err != nil || result.Warning != "" || result.Draining != "" || !result.Updated || !result.ConnectionSettled || !result.Restarted {
		t.Fatalf("upgrade once uploads work = %+v, %v", result, err)
	}
	appendLines(t, logPath, forwardLine(base, 3, "hook"))
	ingest.waitFor(t, ts(1), ts(2), ts(3))
	_ = vector.Unload()
	ingest.assertCounts(t, ts, map[int]int{0: 0, 1: 1, 2: 1, 3: 1})
	if _, err := os.Stat(filepath.Join(DataDir(true), legacyBufferDir)); !os.IsNotExist(err) {
		t.Fatalf("the drained disk buffer was kept: %v", err)
	}
}
