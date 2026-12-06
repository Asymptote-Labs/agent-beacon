package handoff

import (
	"bufio"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/activesession"
)

func claudeLine(t *testing.T, entry map[string]interface{}) string {
	return jsonLine(t, entry)
}

// A project directory name turns every separator into a dash, so /work/my-app and /work/my/app
// share one name. Without an index entry, only the transcript knows which it was.
func TestClaudeSessionWithoutIndexUsesTheTranscriptCWD(t *testing.T) {
	projects := filepath.Join(t.TempDir(), "projects")
	path := filepath.Join(projects, "-work-my-app", "sess-dash.jsonl")
	writeFixture(t, path, strings.Join([]string{
		claudeLine(t, map[string]interface{}{"type": "queue-operation", "operation": "enqueue", "content": "ignored"}),
		claudeLine(t, map[string]interface{}{"type": "user", "cwd": "/work/my-app", "gitBranch": "main", "message": map[string]interface{}{"role": "user", "content": "<command-name>/clear</command-name>"}}),
		claudeLine(t, map[string]interface{}{"type": "user", "isMeta": true, "message": map[string]interface{}{"role": "user", "content": "caveat: meta"}}),
		claudeLine(t, map[string]interface{}{"type": "user", "message": map[string]interface{}{"role": "user", "content": []interface{}{
			map[string]interface{}{"type": "tool_result", "content": "not a prompt"},
		}}}),
		claudeLine(t, map[string]interface{}{"type": "user", "message": map[string]interface{}{"role": "user", "content": []interface{}{
			map[string]interface{}{"type": "image"},
			map[string]interface{}{"type": "text", "text": "  make the build\nfaster  "},
		}}}),
	}, ""))

	sessions, err := (&claudeSource{dir: projects}).List()
	if err != nil || len(sessions) != 1 {
		t.Fatalf("List = %+v, %v", sessions, err)
	}
	got := sessions[0]
	if got.Directory != "/work/my-app" {
		t.Fatalf("directory = %q, want the transcript cwd rather than the lossy directory-name decode", got.Directory)
	}
	if got.Branch != "main" || got.Title != "make the build faster" {
		t.Fatalf("branch/title = %q/%q", got.Branch, got.Title)
	}
}

func TestClaudeIndexProjectPathWinsOverTheTranscript(t *testing.T) {
	f := newStoreFixture(t)
	path := filepath.Join(f.dirs[HarnessClaude], "-work-api", "claude-sess-1.jsonl")
	// The index says /work/api; a transcript cwd of a subdirectory the agent moved into must not
	// override it.
	writeFixture(t, path, claudeLine(t, map[string]interface{}{"type": "user", "cwd": "/work/api/cmd", "message": map[string]interface{}{"role": "user", "content": "hi"}}))
	sessions, err := (&claudeSource{dir: f.dirs[HarnessClaude]}).List()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sessions {
		if s.ID == "claude-sess-1" && s.Directory != "/work/api" {
			t.Fatalf("directory = %q, want the index projectPath", s.Directory)
		}
	}
}

func TestReadBoundedLine(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader("short\r\n"+strings.Repeat("y", 40)+"\nlast"), 16)
	for _, want := range []string{"short", "", "last"} {
		line, _ := readBoundedLine(r, 32)
		if string(line) != want {
			t.Fatalf("line = %q, want %q", line, want)
		}
	}
}

// A session resumed from a transcript outside the projects directory (`claude --resume <file>`)
// writes its own transcript beside that file. The default store lists it from the hooks' record,
// but Claude Code looks a session id up only under its projects directory, so handoff reopens
// that session by its transcript path; a session of the store keeps reopening by id.
func TestClaudeRecordedTranscriptResumesByPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	record := filepath.Join(home, ".beacon", "endpoint", activesession.FileName)
	t.Setenv(activesession.PathEnv, record)

	workspace := t.TempDir()
	inStore := filepath.Join(home, ".claude", "projects", "-work-app", "sess-in.jsonl")
	outside := filepath.Join(home, "shared", "sess-out.jsonl")
	for _, path := range []string{inStore, outside} {
		writeFixture(t, path, claudeLine(t, map[string]interface{}{"type": "user", "cwd": workspace, "message": map[string]interface{}{"role": "user", "content": "go"}})+"\n")
	}
	if err := activesession.RecordTranscript(record, claudesession.Harness, outside, time.Now()); err != nil {
		t.Fatal(err)
	}

	sessions, err := (&claudeSource{}).List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	want := map[string][]string{
		"sess-in":  {"--resume", "sess-in"},
		"sess-out": {"--resume", outside},
	}
	if len(sessions) != len(want) {
		t.Fatalf("List = %+v, want %d sessions", sessions, len(want))
	}
	for _, session := range sessions {
		plan, err := PlanResume(session, PlanOptions{LookPath: allRuntimes})
		if err != nil {
			t.Fatalf("PlanResume(%s): %v", session.ID, err)
		}
		if plan.Mode != ModeNative || !reflect.DeepEqual(plan.Args, want[session.ID]) {
			t.Fatalf("plan(%s) = %v %q, want a native resume %q", session.ID, plan.Mode, plan.Args, want[session.ID])
		}
	}
}
