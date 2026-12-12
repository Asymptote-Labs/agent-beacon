package learning

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/memoryinject"
)

const (
	// maxInjectedMemories bounds how many memories a session start lists, newest first.
	maxInjectedMemories = 20
	maxInjectedTitle    = 160
	maxInjectedWhen     = 200

	injectHeader = "Beacon project memory: lessons from earlier agent sessions that a person approved for this project. The code may have changed since, so check one before relying on it.\n"
	injectFetch  = "Before acting on one, read its full text with the Beacon MCP tool get_memory or `beacon memory show <id>`.\n"
	injectMore   = "This project has more approved memories: find them with search_memory or `beacon memory list -q <words>`.\n"
)

// SessionStartBlock is the text the SessionStart hook adds to a new session's context: one line for
// each of the project's latest approved memories, and how to read the rest. It is at most
// memoryinject.MaxBlockBytes long and empty when the project has no approved memory. Like every
// read, it never creates the store.
func (s *Store) SessionStartBlock(projectID string) (block string, listed int, err error) {
	if strings.TrimSpace(projectID) == "" {
		// An unscoped query would list every project's memory.
		return "", 0, nil
	}
	memories, err := s.ListMemories(Query{ProjectID: projectID, Limit: maxInjectedMemories + 1})
	if err != nil || len(memories) == 0 {
		return "", 0, err
	}
	var b strings.Builder
	b.WriteString(injectHeader)
	room := memoryinject.MaxBlockBytes - len(injectFetch) - len(injectMore)
	for _, m := range memories {
		line := injectedLine(m)
		if listed == maxInjectedMemories || b.Len()+len(line) > room {
			break
		}
		b.WriteString(line)
		listed++
	}
	b.WriteString(injectFetch)
	if listed < len(memories) {
		b.WriteString(injectMore)
	}
	return b.String(), listed, nil
}

func injectedLine(m asymptoteobserve.LearningMemoryV1) string {
	when := ""
	// The default sentences say nothing about this memory.
	if a := m.Applicability; a != defaultTaskApplicability && a != defaultWorkflowApplicability {
		if a = oneLine(a, maxInjectedWhen); a != "" {
			when = " | applies: " + a
		}
	}
	return fmt.Sprintf("- [%s] %s%s (%s)\n", m.Kind, oneLine(m.Title, maxInjectedTitle), when, m.ID)
}

// oneLine keeps a memory's text to its own list entry: whitespace runs become one space, other
// control and format characters (escape sequences, bidirectional overrides) are dropped, and at most
// limit bytes are kept.
func oneLine(text string, limit int) string {
	text = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.In(r, unicode.Cc, unicode.Cf):
			return -1
		}
		return r
	}, text)
	return asymptoteobserve.TruncateString(strings.Join(strings.Fields(text), " "), limit)
}
