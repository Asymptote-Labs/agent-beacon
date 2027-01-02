package wazuh

import (
	"encoding/xml"
	"fmt"
	"strings"
	"sync"
)

// failedAction provides the dashboard's minimum level for a failed call.
const failedAction = "tool.failed"

// Level ranks a dashboard event using the shipped Wazuh action levels and the call's outcome.
//
// The pack has level-9 rules for tool.failed and for a command.executed line carrying error.type.
// The dashboard may also merge several reports of one call, so it passes failed when any report
// says tool.failed, carries an error, or has a non-zero exit code. Level applies that merged
// outcome at the same failure level unless the action already ranks higher. The dashboard thus
// shows level 9 for a failed mcp.tool_invoked or a failed command.executed without error.type,
// while Wazuh applies rule 100520 at level 7 to those lines.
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
		// A conditional Wazuh rule (for example command.executed plus error.type) does not set the
		// base level of every event with that action. Level's failed argument applies that outcome
		// separately, so only an action-only rule belongs in the action table.
		if len(rule.Fields) != 1 {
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
