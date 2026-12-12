package wazuh

import (
	"encoding/xml"
	"fmt"
	"strings"
	"sync"
)

// failedAction is the action every capture path writes a failed tool call under. Its rule's level
// is the level of any failed call.
const failedAction = "tool.failed"

// Level is the Wazuh rule level of an event, read from the rules this package ships, so the
// dashboard's level and the alert Wazuh raises for the same line cannot disagree.
//
// The failure rule is stated once, in the pack: a failed call ranks as the tool.failed rule unless
// its action ranks higher. Wazuh sees one line per report and every capture path writes a failed
// report as tool.failed; the dashboard merges a call's reports into one record, so it passes
// failed when any of them failed rather than reading the head report's action alone.
//
// An event with no action carries nothing the rules rank, so it is level 0.
func Level(action string, failed bool) int {
	if action == "" {
		return 0
	}
	table := levels()
	level, ok := table.actions[action]
	if !ok {
		level = table.base
	}
	if failed {
		level = max(level, table.actions[failedAction])
	}
	return level
}

type levelTable struct {
	// base is the level of the rule every Beacon event matches.
	base int
	// actions is the level of each event.action a child rule names.
	actions map[string]int
}

var levels = sync.OnceValue(func() levelTable {
	table, err := parseLevels(mustRead("pack/beacon-rules.xml"))
	if err != nil {
		panic(err)
	}
	return table
})

// parseLevels reads the pack's rules. The rule with no parent is the base; each child rule's
// event.action field lists the actions it ranks, separated by '|', as Wazuh reads them. An action
// two rules name takes the higher level.
func parseLevels(rules string) (levelTable, error) {
	var group struct {
		Rules []struct {
			Level  int    `xml:"level,attr"`
			Parent string `xml:"if_sid"`
			Fields []struct {
				Name  string `xml:"name,attr"`
				Value string `xml:",chardata"`
			} `xml:"field"`
		} `xml:"rule"`
	}
	if err := xml.Unmarshal([]byte(rules), &group); err != nil {
		return levelTable{}, fmt.Errorf("wazuh rules: %w", err)
	}
	table := levelTable{actions: map[string]int{}}
	for _, rule := range group.Rules {
		if strings.TrimSpace(rule.Parent) == "" {
			table.base = rule.Level
			continue
		}
		for _, field := range rule.Fields {
			if field.Name != "event.action" {
				continue
			}
			for _, action := range strings.Split(field.Value, "|") {
				action = strings.TrimSpace(action)
				table.actions[action] = max(table.actions[action], rule.Level)
			}
		}
	}
	if table.base == 0 || table.actions[failedAction] == 0 {
		return levelTable{}, fmt.Errorf("wazuh rules: no base rule or no %s rule", failedAction)
	}
	return table, nil
}
