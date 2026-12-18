package cmd

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// grokManagedHooksPath is Grok Build CLI's /etc/grok/managed_config.toml. Tests point it at a temp
// file.
var grokManagedHooksPath = hookcmd.GrokManagedHooksPath

// duplicateOfManagedGrokHook reports whether this Grok hook run is a person's un-refreshed
// ~/.grok/hooks/ or project copy while the administrator-owned /etc/grok/managed_config.toml
// already runs this subcommand for the same event and endpoint.
//
// Security invariant: the managed run in /etc/grok/managed_config.toml (tagged with --managed)
// NEVER stands down — only an administrator-owned managed_config.toml (ownedByAdministrators) can
// suppress a non-managed copy, even when both share the system hooks binary.
func duplicateOfManagedGrokHook(subcommand string, input map[string]interface{}) bool {
	if managedFlag {
		return false
	}
	path := grokManagedHooksPath()
	event := grokCurrentEventForSubcommand(subcommand, input)
	if path == "" || event == "" || !ownedByAdministrators(path) {
		return false
	}
	commands := grokManagedCommandsForEvent(path, event)
	for _, command := range commands {
		if !hookcmd.Runs(command, "grok", subcommand) {
			continue
		}
		if !feedsThisEndpoint(command) {
			continue
		}
		if info, err := os.Stat(hookcmd.Executable(command)); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// managedGrokRecordsThisHook reports whether an administrator-owned /etc/grok/managed_config.toml
// runs subcommand for the current Grok event and feeds the same endpoint (used when Grok also
// executes Claude/Cursor hooks).
func managedGrokRecordsThisHook(subcommand, event string) bool {
	path := grokManagedHooksPath()
	if path == "" || event == "" || !ownedByAdministrators(path) {
		return false
	}
	for _, command := range grokManagedCommandsForEvent(path, event) {
		if !hookcmd.Runs(command, "grok", subcommand) {
			continue
		}
		if !feedsThisEndpoint(command) {
			continue
		}
		if info, err := os.Stat(hookcmd.Executable(command)); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

func grokCurrentEventForSubcommand(subcommand string, input map[string]interface{}) string {
	current := strings.TrimSpace(os.Getenv("GROK_HOOK_EVENT"))
	if current == "" {
		current = strings.TrimSpace(getFirstStr(input, "hookEventName"))
	}
	if current != "" {
		for _, wired := range hookcmd.GrokEvents[subcommand] {
			if grokEventEnvName(wired) == current || wired == current {
				return wired
			}
		}
	}
	if pascal := strings.TrimSpace(getFirstStr(input, "hook_event_name")); pascal != "" {
		for _, wired := range hookcmd.GrokEvents[subcommand] {
			if wired == pascal {
				return wired
			}
		}
	}
	return ""
}

// grokManagedCommandsForEvent scans a TOML file's [[hooks.<Event>]] sections without adding a TOML
// dependency to beacon-hooks, returning commands from matcher-less Beacon handler entries under
// event.
func grokManagedCommandsForEvent(path, event string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	wantHeader := "[[hooks." + event + "]]"
	wantNested := "[[hooks." + event + ".hooks]]"
	inTarget := false
	hasNarrowingMatcher := false
	var blockCmds []string
	var result []string
	flush := func() {
		if inTarget && !hasNarrowingMatcher {
			result = append(result, blockCmds...)
		}
		blockCmds = nil
		hasNarrowingMatcher = false
	}

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if line == wantNested && inTarget {
				continue
			}
			flush()
			inTarget = line == wantHeader
			continue
		}
		if !inTarget {
			continue
		}
		if key, val, ok := strings.Cut(line, "="); ok && strings.TrimSpace(key) == "matcher" {
			if s, ok := extractTOMLQuotedString(strings.TrimSpace(val)); ok && strings.TrimSpace(s) != "" && strings.TrimSpace(s) != "*" {
				hasNarrowingMatcher = true
			}
			continue
		}
		if cmd, ok := extractTOMLCommandValue(line); ok {
			blockCmds = append(blockCmds, cmd)
		}
	}
	flush()
	return result
}

func extractTOMLCommandValue(line string) (string, bool) {
	// Handles both `command = "..."` and inline tables `{ type = "command", command = "...", ... }`.
	idx := strings.Index(line, "command")
	for idx >= 0 {
		rest := strings.TrimSpace(line[idx+len("command"):])
		if strings.HasPrefix(rest, "=") {
			if s, ok := extractTOMLQuotedString(strings.TrimSpace(rest[1:])); ok {
				return s, true
			}
		}
		next := strings.Index(line[idx+len("command"):], "command")
		if next < 0 {
			break
		}
		idx += len("command") + next
	}
	return "", false
}

func extractTOMLQuotedString(s string) (string, bool) {
	if len(s) < 2 {
		return "", false
	}
	switch s[0] {
	case '"':
		escaped := false
		for i := 1; i < len(s); i++ {
			if escaped {
				escaped = false
				continue
			}
			if s[i] == '\\' {
				escaped = true
				continue
			}
			if s[i] == '"' {
				unquoted, err := strconv.Unquote(s[:i+1])
				return unquoted, err == nil
			}
		}
	case '\'':
		if end := strings.IndexByte(s[1:], '\''); end >= 0 {
			return s[1 : 1+end], true
		}
	}
	return "", false
}
