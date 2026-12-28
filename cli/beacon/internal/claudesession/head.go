package claudesession

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

// Head is what the start of a transcript records about its session.
type Head struct {
	CWD         string
	GitBranch   string
	FirstPrompt string
	Titles      Titles
}

// Titles are the names Claude Code records for a session: the one a person gave it with /rename
// (a custom-title entry) and the one Claude Code generated (an ai-title entry). Each is appended
// again as the session goes on, so the latest of each is the current one.
type Titles struct {
	Custom string
	AI     string
}

// Title is the name Claude Code's own session list shows: the person's over the generated one.
func (t Titles) Title() string {
	if strings.TrimSpace(t.Custom) != "" {
		return t.Custom
	}
	return t.AI
}

func (t *Titles) consume(line []byte) {
	if !bytes.Contains(line, []byte(`"custom-title"`)) && !bytes.Contains(line, []byte(`"ai-title"`)) {
		return
	}
	var entry struct {
		Type        string `json:"type"`
		CustomTitle string `json:"customTitle"`
		AITitle     string `json:"aiTitle"`
	}
	if json.Unmarshal(line, &entry) != nil {
		return
	}
	switch {
	case entry.Type == "custom-title" && strings.TrimSpace(entry.CustomTitle) != "":
		t.Custom = entry.CustomTitle
	case entry.Type == "ai-title" && strings.TrimSpace(entry.AITitle) != "":
		t.AI = entry.AITitle
	}
}

// titleTailBytes is how much of a transcript's end ReadTailTitles reads, as much as Claude Code
// reads to name a session in its own list.
const titleTailBytes = 64 << 10

// ReadTailTitles reads the titles recorded in the last part of a transcript, where Claude Code
// appends the current ones. A missing or unreadable file yields none.
func ReadTailTitles(path string) Titles {
	return readTailTitles(sessionfs.Open, path)
}

func readTailTitles(open opener, path string) Titles {
	var titles Titles
	f, err := open(path)
	if err != nil {
		return titles
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return titles
	}
	start := info.Size() - titleTailBytes
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return titles
	}
	reader := bufio.NewReader(io.LimitReader(f, titleTailBytes))
	if start > 0 {
		// The first line read is the end of one that began before the tail.
		if _, err := reader.ReadBytes('\n'); err != nil {
			return titles
		}
	}
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			titles.consume(line)
		}
		if err != nil {
			return titles
		}
	}
}

// ReadHead reads where a Claude session ran, its branch and its first prompt from the start of its
// transcript. Claude names each project directory after its path with every separator turned into
// a dash, which cannot be decoded back when the path itself contains one, so a session without an
// index entry needs the cwd its transcript records. A missing or unreadable file yields an empty
// Head.
func ReadHead(path string) Head {
	return readHead(sessionfs.Open, path)
}

// readHead is ReadHead with the transcript opened by open.
func readHead(open opener, path string) Head {
	var head Head
	f, err := open(path)
	if err != nil {
		return head
	}
	defer f.Close()
	sessionsync.ScanHead(f, sessionsync.HeadLineBytes, func(line []byte) bool {
		head.consume(line)
		return head.CWD != "" && head.GitBranch != "" && head.FirstPrompt != ""
	})
	return head
}

func (h *Head) consume(line []byte) {
	var entry struct {
		Type      string `json:"type"`
		CWD       string `json:"cwd"`
		GitBranch string `json:"gitBranch"`
		IsMeta    bool   `json:"isMeta"`
		// IsCompactSummary marks the summary Claude Code writes as a user message when it compacts
		// a conversation or continues one that ran out of context; nobody typed it.
		IsCompactSummary bool `json:"isCompactSummary"`
		Message          struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"message"`
	}
	if json.Unmarshal(line, &entry) != nil {
		return
	}
	if h.CWD == "" && strings.TrimSpace(entry.CWD) != "" {
		h.CWD = entry.CWD
	}
	if h.GitBranch == "" {
		h.GitBranch = entry.GitBranch
	}
	h.Titles.consume(line)
	if h.FirstPrompt == "" && entry.Type == "user" && !entry.IsMeta && !entry.IsCompactSummary && entry.Message.Role == "user" {
		h.FirstPrompt = promptText(entry.Message.Content)
	}
}

// promptText returns the text a person typed, skipping tool results and the tagged blocks Claude
// injects for slash commands and local command output.
func promptText(content json.RawMessage) string {
	var text string
	if json.Unmarshal(content, &text) != nil {
		var blocks []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if json.Unmarshal(content, &blocks) != nil {
			return ""
		}
		for _, block := range blocks {
			if block.Type == "text" && strings.TrimSpace(block.Text) != "" {
				text = block.Text
				break
			}
		}
	}
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "<") {
		return ""
	}
	return text
}
