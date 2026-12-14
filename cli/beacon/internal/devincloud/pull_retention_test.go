package devincloud

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync/sessionsynctest"
)

// retentionTestClient serves an org whose sessions write far more than sessionsynctest.SmallWindow
// holds. Half are finished, so a pull that ended them before writing their events locally would
// mark them done and never write those events.
func retentionTestClient(t *testing.T) (*Client, int) {
	t.Helper()
	const sessions = 40
	var list []string
	messages := map[string]string{}
	for i := range sessions {
		id := fmt.Sprintf("s%03d", i)
		status := "suspended"
		if i%2 == 0 {
			status = "finished"
		}
		created := 1000 + i*100
		list = append(list, fmt.Sprintf(`{"session_id":%q,"status":%q,"user_id":"user-%d","created_at":%d,"updated_at":%d}`, id, status, i%3, created, created+50))
		var items []string
		for m := range 3 {
			source := "user"
			if m%2 == 1 {
				source = "devin"
			}
			items = append(items, fmt.Sprintf(`{"event_id":"%s-e%d","source":%q,"message":"message %d of %s %s","created_at":%d}`,
				id, m, source, m, id, strings.Repeat("x", 300), created+m))
		}
		messages[id] = `{"items":[` + strings.Join(items, ",") + `],"has_next_page":false}`
	}
	srv := fakeDevinAPI(t, `{"items":[`+strings.Join(list, ",")+`],"has_next_page":false,"total":`+fmt.Sprint(sessions)+`}`, messages)
	t.Cleanup(srv.Close)
	return testClient(t, srv), sessions
}

// A pull without uploads is a sweep like any other: it stops at the local view, and repeated pulls
// write exactly what one pull with room for everything writes.
func TestPullKeepsWhatItWritesAcrossTheRotationWindow(t *testing.T) {
	client, _ := retentionTestClient(t)
	sessionsynctest.CheckSweepKeepsItsOutput(t, func(statePath, logPath string, rotateBytes int64) (sessionsynctest.Result, error) {
		sum, err := PullOnce(context.Background(), client, PullOptions{Write: true, UserMode: true, StatePath: statePath, LogPath: logPath, RotateBytes: rotateBytes})
		return sessionsynctest.Result{EventsEmitted: sum.EventsEmitted, Errors: sum.Errors, Retention: sum.Retention}, err
	})
}

// The local view filling up stops the local log, not the uploads: the first pull that stops still
// uploads every session's snapshot, exactly as a pull with room for everything uploads it, while
// the local log converges over the following pulls as it does without uploads.
func TestPullUploadsEverySessionWhenTheLocalLogStops(t *testing.T) {
	client, sessions := retentionTestClient(t)
	uploads := map[string]*fakeUploader{}
	var limited []Summary
	sessionsynctest.CheckSweepKeepsItsOutput(t, func(statePath, logPath string, rotateBytes int64) (sessionsynctest.Result, error) {
		run := filepath.Dir(statePath)
		if uploads[run] == nil {
			uploads[run] = &fakeUploader{}
		}
		sum, err := PullOnce(context.Background(), client, PullOptions{
			Write: true, UserMode: true, StatePath: statePath, LogPath: logPath, RotateBytes: rotateBytes,
			Upload: uploads[run], UploadPrefix: "agent-traces",
		})
		if rotateBytes == sessionsynctest.SmallWindow {
			limited = append(limited, sum)
		}
		return sessionsynctest.Result{EventsEmitted: sum.EventsEmitted, Errors: sum.Errors, Retention: sum.Retention}, err
	})

	if len(limited) < 2 || !limited[0].RetentionLimited {
		t.Fatalf("limited pulls = %+v, want the first to stop at the local view", limited)
	}
	if limited[0].Uploaded != sessions {
		t.Fatalf("the pull that stopped at the local view uploaded %d of %d sessions", limited[0].Uploaded, sessions)
	}
	var reference, stopped *fakeUploader
	for run, up := range uploads {
		if strings.HasSuffix(run, "reference") {
			reference = up
		} else {
			stopped = up
		}
	}
	if reference == nil || stopped == nil || len(reference.objects) != sessions || len(stopped.objects) != sessions {
		t.Fatalf("uploads = %v", uploads)
	}
	for name, want := range reference.objects {
		if got, ok := stopped.objects[name]; !ok || !bytes.Equal(got, want) {
			t.Errorf("snapshot %s differs from the one a pull with room for everything uploads", name)
		}
	}
}
