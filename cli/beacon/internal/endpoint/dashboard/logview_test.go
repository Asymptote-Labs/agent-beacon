package dashboard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
)

// generatedAt is the one part of a route's answer that changes between two identical reads.
var generatedAt = regexp.MustCompile(`"generated_at":"[^"]*"`)

func serveLog(t *testing.T, logPath string) func(string) string {
	t.Helper()
	handler, err := Handler(Options{UserMode: true, LogPath: logPath})
	if err != nil {
		t.Fatal(err)
	}
	return func(path string) string {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
		}
		return generatedAt.ReplaceAllString(rec.Body.String(), `"generated_at":""`)
	}
}

func copyLensFixture(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "lens-e2e", "fixtures", "runtime.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(logPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return logPath
}

// The dashboard reads its log once per change and every route of every poll shares that read. A
// route that wrote through an event it was given would change what the next route reads: every
// route answers the same on a second round over the shared read, concurrently too.
func TestDashboardRoutesShareOneReadOfTheLog(t *testing.T) {
	get := serveLog(t, copyLensFixture(t))
	routes := []string{
		"/api/summary", "/api/events?limit=500", "/api/sessions", "/api/session?id=failing",
		"/api/session?id=reused-retry", "/api/lens-data?session=failing", "/api/lens-data?session=ompmcp",
		"/api/tokens", "/api/tokens/coverage", "/api/findings", "/api/traces", "/api/event?id=line-5",
	}
	first := map[string]string{}
	for _, route := range routes {
		first[route] = get(route)
	}
	var wg sync.WaitGroup
	for _, route := range routes {
		for range 3 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if again := get(route); again != first[route] {
					t.Errorf("GET %s changed on a later read of the same log:\nfirst %s\nlater %s", route, first[route], again)
				}
			}()
		}
	}
	wg.Wait()
}

// The shared read lasts only while the log is unchanged: an append, a rotation, a rewrite of the
// same size and a truncation are each seen on the next request.
func TestDashboardSeesEveryChangeToItsLog(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	line := func(id, prompt string) string {
		return `{"timestamp":"2026-12-04T10:00:00Z","schema_version":"1","vendor":"asymptote","product":"beacon","severity":"info","event":{"id":"` + id + `","action":"prompt.submitted","category":"prompt"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s1"},"prompt":{"text":"` + prompt + `"}}` + "\n"
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	get := serveLog(t, logPath)
	ids := func() string {
		var result EventResult
		if err := json.Unmarshal([]byte(get("/api/events?limit=500")), &result); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, record := range result.Events {
			out = append(out, record.ID)
		}
		return strings.Join(out, ",")
	}

	write(logPath, line("e1", "first"))
	if got := ids(); got != "line-1" {
		t.Fatalf("ids = %s", got)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(line("e2", "second")); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if got := ids(); got != "line-2,line-1" {
		t.Fatalf("after an append, ids = %s", got)
	}

	// Rotation: the live file becomes the first archive, and then a new live file starts.
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	if got := ids(); got != "archive-1-line-2,archive-1-line-1" {
		t.Fatalf("after the live file was renamed, ids = %s", got)
	}
	write(logPath, line("e3", "third"))
	if got := ids(); got != "line-1,archive-1-line-2,archive-1-line-1" {
		t.Fatalf("after a rotation, ids = %s", got)
	}

	// Rewritten in place to the same size: only the content and the modification time differ.
	before := get("/api/summary")
	time.Sleep(10 * time.Millisecond)
	write(logPath, line("e3", "THIRD"))
	if after := get("/api/events?q=THIRD"); !strings.Contains(after, `"THIRD"`) {
		t.Fatalf("a rewrite of the same size was not seen: %s (before %s)", after, before)
	}

	// Truncated.
	write(logPath, "")
	if got := ids(); got != "archive-1-line-2,archive-1-line-1" {
		t.Fatalf("after a truncation, ids = %s", got)
	}
}

// A line longer than any event is skipped and counted, and the rest of the log still answers.
func TestDashboardSkipsALineTooLongToBeAnEvent(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	prompt := `{"timestamp":"2026-12-04T10:00:00Z","schema_version":"1","vendor":"asymptote","product":"beacon","severity":"info","event":{"id":"p1","action":"prompt.submitted","category":"prompt"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s1"},"prompt":{"text":"after"}}`
	var log bytes.Buffer
	fmt.Fprintf(&log, `{"message":"%s"}`+"\n", strings.Repeat("x", writer.MaxReadLineBytes+10))
	log.WriteString(prompt + "\n")
	if err := os.WriteFile(logPath, log.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	body := serveLog(t, logPath)("/api/events")
	if !strings.Contains(body, `"id":"line-2"`) || !strings.Contains(body, `"malformed_lines":1`) {
		t.Fatalf("events = %s, want line 2 listed and the long line counted", body)
	}
}
