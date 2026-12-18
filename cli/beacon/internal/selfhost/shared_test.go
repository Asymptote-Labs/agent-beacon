package selfhost

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestSharedTraceFiltersAndActions(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	const path = "/dashboard/shared"
	start := f.server.now()
	for i := 0; i < 28; i++ {
		_, _, err := f.server.store.upsertTrace(fmt.Sprintf("id-%02d", i), start.Add(-time.Minute*time.Duration(i)), func(tr *SharedTrace, _ bool) {
			tr.Title = fmt.Sprintf("Review <%02d>", i)
			tr.Visibility = "direct"
			tr.Harness = "codex_cli"
			if i == 26 {
				tr.Visibility = "private"
			}
			if i == 27 {
				tr.Title = "Unrelated"
			}
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	filter := path + "?q=review+codex&visibility=direct"
	_, first := f.get(f.browser, filter)
	if strings.Count(first, `class="shared-item"`) != reviewPageSize || !strings.Contains(first, "1–25 of 26") ||
		!strings.Contains(first, `/dashboard/shared?page=2&amp;q=review&#43;codex&amp;visibility=direct`) {
		t.Fatal("expected a filtered page with a link to the remaining trace")
	}
	second := filter + "&page=2"
	_, body := f.get(f.browser, second)
	tr, _ := f.server.store.trace("id-25")
	if !strings.Contains(body, "Review &lt;25&gt;") || !strings.Contains(body, f.server.traceURL(tr)) ||
		!strings.Contains(body, "data-confirm=") || strings.Count(body, `class="shared-item"`) != 1 {
		t.Fatal("second page should show only the final matching trace with its link and confirmation")
	}
	_, body = f.form(second, second, url.Values{"action": {"update"}, "visibility": {"private"}, "external_id": {tr.ExternalID}})
	if !strings.Contains(body, "1–25 of 25") || strings.Contains(body, tr.ID) {
		t.Fatal("changing visibility should retain filters and clamp the last page")
	}
	for _, suffix := range []string{"", ".json"} {
		resp, _ := f.get(http.DefaultClient, f.server.traceURL(tr)+suffix)
		if resp.StatusCode != http.StatusNotFound {
			t.Error("private trace should not be accessible when signed out")
		}
	}
	_, body = f.form(path, path, url.Values{"action": {"unshare"}, "external_id": {tr.ExternalID}})
	if _, exists := f.server.store.trace(tr.ExternalID); exists || !strings.Contains(body, "Trace unshared") {
		t.Error("unshare did not invalidate link")
	}
}

func TestSharedTraceReader(t *testing.T) {
	f := newFixture(t)
	now := f.server.now()
	prompt := func(text string) func(*asymptoteobserve.Event) {
		return func(ev *asymptoteobserve.Event) { ev.Prompt = &asymptoteobserve.PromptInfo{Text: text} }
	}
	command := func(ev *asymptoteobserve.Event) { ev.Command = &asymptoteobserve.CommandInfo{Command: "go test ./..."} }
	bundle := asymptoteobserve.BuildShareBundle([]asymptoteobserve.Event{
		event("laptop", "codex_cli", "review", "prompt.submitted", "prompt", now, prompt("Check <tests>")),
		event("laptop", "codex_cli", "review", "command.executed", "command", now.Add(time.Second), command),
		event("laptop", "codex_cli", "review", "command.executed", "command", now.Add(2*time.Second), command),
		event("laptop", "codex_cli", "review", "prompt.submitted", "prompt", now.Add(3*time.Second), prompt("Next step")),
	}, asymptoteobserve.ShareOptions{NoHomeLookup: true})
	tr, _, err := f.server.store.upsertTrace("codex_cli:review", now, func(tr *SharedTrace, _ bool) {
		tr.Visibility, tr.Source, tr.Summary = "direct", traceSourceUpload, json.RawMessage(`{}`)
	})
	if err != nil {
		t.Fatal(err)
	}
	path := f.server.traceEventsPath(tr)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	events, err := json.Marshal(bundle.Events)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, events, 0600); err != nil {
		t.Fatal(err)
	}
	resp, body := f.get(http.DefaultClient, f.server.traceURL(tr))
	start, group, end := strings.Index(body, "Check &lt;tests&gt;"), strings.Index(body, "2 tool calls"), strings.Index(body, "Next step")
	if resp.StatusCode != http.StatusOK || start < 0 || group <= start || end <= group || !strings.Contains(body, "go test") {
		t.Fatal("expected two sequential calls grouped between the two original prompts")
	}
	if strings.Contains(body, "<script") || strings.Contains(body, "/dashboard/shared") || strings.Contains(body, "csrf") {
		t.Fatal("public reader must be script-free and contain no management controls")
	}
}
