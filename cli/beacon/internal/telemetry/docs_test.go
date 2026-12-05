package telemetry

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestDocsListEveryName holds docs/cli/telemetry.mdx to events.go: every event, property and person
// property the CLI can send is named on the page, in backticks, so the page a person reads to decide
// whether to opt out cannot fall behind the code.
func TestDocsListEveryName(t *testing.T) {
	src, err := os.ReadFile("events.go")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("../../../../docs/cli/telemetry.mdx")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^\s+((?:Event|Prop|Person)[A-Za-z]+)\s*=\s*"([^"]+)"`)
	matches := re.FindAllStringSubmatch(string(src), -1)
	if len(matches) < 20 {
		t.Fatalf("found only %d names in events.go; has its layout changed?", len(matches))
	}
	for _, m := range matches {
		if !strings.Contains(string(doc), "`"+m[2]+"`") {
			t.Errorf("%s = %q is not named in docs/cli/telemetry.mdx; add it in backticks", m[1], m[2])
		}
	}
}
