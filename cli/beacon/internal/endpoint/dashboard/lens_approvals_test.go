package dashboard

import (
	"regexp"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The approvals lens resolves approval.decision into allowed and denied from a copy of the decision
// table, because a lens runs in a sandboxed frame and cannot call into Go. Every word the writers
// resolve to allowed or denied must resolve the same way in the lens, or its counts disagree with
// the event actions on the very rows it lists.
func TestApprovalsLensDecisionTableMatchesWriters(t *testing.T) {
	html, err := builtinLensFiles.ReadFile("lenses/approvals.lens.html")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for name, outcome := range map[string]string{
		"ALLOWED": asymptoteobserve.ApprovalOutcomeAllowed,
		"DENIED":  asymptoteobserve.ApprovalOutcomeDenied,
	} {
		match := regexp.MustCompile(`var ` + name + ` = \{([^}]*)\};`).FindSubmatch(html)
		if match == nil {
			t.Fatalf("approvals lens has no %s table", name)
		}
		for _, entry := range strings.Split(string(match[1]), ",") {
			word, _, _ := strings.Cut(strings.TrimSpace(entry), ":")
			word = strings.TrimSpace(word)
			if previous, seen := got[word]; seen {
				t.Fatalf("approvals lens lists %q as both %s and %s", word, previous, outcome)
			}
			got[word] = outcome
		}
	}
	want := asymptoteobserve.ApprovalDecisionAliases()
	for word, outcome := range want {
		if got[word] != outcome {
			t.Errorf("approvals lens resolves %q to %q, want %q", word, got[word], outcome)
		}
	}
	for word := range got {
		if _, ok := want[word]; !ok {
			t.Errorf("approvals lens resolves %q, which the decision table does not know", word)
		}
	}
}
