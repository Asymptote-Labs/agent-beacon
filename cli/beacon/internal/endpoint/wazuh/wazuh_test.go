package wazuh

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLocalfileSnippetUsesConfiguredPath(t *testing.T) {
	got, err := LocalfileSnippet("/tmp/beacon/runtime.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "/tmp/beacon/runtime.jsonl") {
		t.Fatalf("snippet did not include configured path: %s", got)
	}
	if strings.Contains(got, "{{LOG_PATH}}") {
		t.Fatalf("snippet still contains template token: %s", got)
	}
}

// Wazuh's XML parser reads a '<' in the location as the start of an element and has no escape for it.
func TestLogPathWithAngleBracketIsRefused(t *testing.T) {
	const path = "/tmp/a<b/runtime.jsonl"
	if got, err := LocalfileSnippet(path); err == nil {
		t.Fatalf("LocalfileSnippet accepted %q: %s", path, got)
	}
	dir := filepath.Join(t.TempDir(), "pack")
	if err := InstallPack(dir, path); err == nil {
		t.Fatalf("InstallPack accepted %q", path)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("InstallPack wrote %s before refusing the path: %v", dir, err)
	}
}

func TestInstallPackWritesExpectedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := InstallPack(dir, "/tmp/beacon/runtime.jsonl"); err != nil {
		t.Fatalf("InstallPack returned error: %v", err)
	}
	for _, name := range []string{"ossec-localfile.xml", "beacon-rules.xml", "sample-event.jsonl", "apply-dashboard-default-columns.sh", "README.md"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("expected %s: %v", name, err)
		}
	}
}

func TestRulesCoverAgentWorkflowActions(t *testing.T) {
	rules := mustRead("pack/beacon-rules.xml")
	for _, action := range []string{"command.executed", "mcp.tool_invoked", "tool.failed"} {
		if !strings.Contains(rules, action) {
			t.Fatalf("rules missing action %s", action)
		}
	}
	sample := mustRead("pack/sample-event.jsonl")
	if !strings.Contains(sample, `"action":"command.executed"`) {
		t.Fatalf("sample event missing command action: %s", sample)
	}
	if strings.Contains(sample, `"content":{"retention"`) {
		t.Fatalf("sample event should not include retention marker: %s", sample)
	}
}

// A line Beacon marked as another capture path's repeat stops at a level-0 child of the base rule,
// which Wazuh tries before that rule's other children, so it raises no alert. That holds only while
// every other Beacon rule is a child of the base rule, and the rule ids customers tune stay put.
func TestMarkedRepeatsRaiseNoAlert(t *testing.T) {
	var group struct {
		Rules []struct {
			ID     string `xml:"id,attr"`
			Level  string `xml:"level,attr"`
			IfSID  string `xml:"if_sid"`
			Fields []struct {
				Name  string `xml:"name,attr"`
				Value string `xml:",chardata"`
			} `xml:"field"`
		} `xml:"rule"`
	}
	if err := xml.Unmarshal([]byte(mustRead("pack/beacon-rules.xml")), &group); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, rule := range group.Rules {
		ids = append(ids, rule.ID)
		switch rule.ID {
		case "100500":
			if rule.IfSID != "" {
				t.Errorf("base rule 100500 hangs off %s", rule.IfSID)
			}
		case "100501":
			if rule.Level != "0" || rule.IfSID != "100500" || len(rule.Fields) != 1 ||
				rule.Fields[0].Name != "event.repeat" || rule.Fields[0].Value != "^true$" {
				t.Errorf("rule 100501 does not stop exactly the marked lines at level 0: %+v", rule)
			}
		case "100561":
			if rule.IfSID != "100520" {
				t.Errorf("rule 100561 is not a child of the command rule 100520: %+v", rule)
			}
		default:
			if rule.IfSID != "100500" {
				t.Errorf("rule %s is not a child of 100500, so a marked line can reach it", rule.ID)
			}
		}
	}
	if want := []string{"100500", "100501", "100510", "100520", "100530", "100540", "100550", "100560", "100561"}; !slices.Equal(ids, want) {
		t.Fatalf("rule ids %q, want %q", ids, want)
	}
}

func TestExecutedCommandFailureRuleReadsErrorType(t *testing.T) {
	var group struct {
		Rules []struct {
			ID     string `xml:"id,attr"`
			Level  int    `xml:"level,attr"`
			IfSID  string `xml:"if_sid"`
			Fields []struct {
				Name  string `xml:"name,attr"`
				Value string `xml:",chardata"`
			} `xml:"field"`
		} `xml:"rule"`
	}
	if err := xml.Unmarshal([]byte(mustRead("pack/beacon-rules.xml")), &group); err != nil {
		t.Fatal(err)
	}
	for _, rule := range group.Rules {
		if rule.ID != "100561" {
			continue
		}
		if rule.Level != 9 || rule.IfSID != "100520" || len(rule.Fields) != 2 ||
			rule.Fields[0].Name != "event.action" || rule.Fields[0].Value != "^command.executed$" ||
			rule.Fields[1].Name != "error.type" || rule.Fields[1].Value != `\.+` {
			t.Fatalf("rule 100561 = %+v, want level-9 child of 100520 with event.action ^command.executed$ and OS_Regex any-character error.type", rule)
		}
		return
	}
	t.Fatal("rule 100561 missing")
}

func TestPackDocumentsCustomCommandFailureRuleParents(t *testing.T) {
	readme := mustRead("pack/README.md")
	ifSID := "<if_sid>100520, 100561</if_sid>"
	if !strings.Contains(readme, ifSID) {
		t.Fatalf("pack README does not tell custom command rules to use %s", ifSID)
	}
}

// The dashboard ranks events with the levels Wazuh's own rules raise for them, read from the pack
// it ships. A pack edited into a shape the reader misses would leave every event at the base level
// with nothing failing, so each rule group is checked by one of its actions.
func TestLevelReadsTheShippedRules(t *testing.T) {
	for _, tc := range []struct {
		action string
		failed bool
		want   int
	}{
		{"", false, 0},
		{"session.started", false, 3},
		{"telemetry.disabled", false, 5},
		{"file.created", false, 5},
		{"file.modified", false, 5},
		{"command.executed", false, 7},
		{"tool.failed", false, 9},
		{"approval.denied", false, 10},
		{"endpoint.tamper_detected", false, 12},
		// A failed call ranks as tool.failed unless its action ranks higher.
		{"command.executed", true, 9},
		{"approval.denied", true, 10},
	} {
		if got := Level(tc.action, tc.failed); got != tc.want {
			t.Errorf("Level(%q, %t) = %d, want %d", tc.action, tc.failed, got, tc.want)
		}
	}
}

func TestDashboardColumnsScriptIncludesBeaconFields(t *testing.T) {
	script := mustRead("pack/apply-dashboard-default-columns.sh")
	for _, field := range []string{"data.event.action", "data.prompt.text", "data.command", "data.file", "data.session.id"} {
		if !strings.Contains(script, field) {
			t.Fatalf("dashboard columns script missing %s", field)
		}
	}
	for _, field := range []string{"data.command.command", "data.file.path", "data.tool.name"} {
		if strings.Contains(script, field) {
			t.Fatalf("dashboard columns script includes unmapped Wazuh field %s", field)
		}
	}
}
