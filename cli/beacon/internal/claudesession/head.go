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
}

// Titles are the names Claude Code records for a session: the one a person gave it with /rename
// (a custom-title entry) and the one Claude Code generated (an ai-title entry). Each is appended
// again as the session goes on, so the latest of each is the current one.
type Titles struct {
	Custom string
	AI     string
}

// Or is t with each title it lacks taken from other.
func (t Titles) Or(other Titles) Titles {
	if strings.TrimSpace(t.Custom) == "" {
		t.Custom = other.Custom
	}
	if strings.TrimSpace(t.AI) == "" {
		t.AI = other.AI
	}
	return t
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

// titleWindowBytes is how much of a transcript's start and of its end ReadTitles reads: as much as
// Claude Code reads of each to name a session in its own list.
const titleWindowBytes = 64 << 10

// ReadTitles reads the titles the transcript ref names records in its first and last
// titleWindowBytes. Claude Code appends the current titles again as a session goes on, so the end
// holds them; a title is taken from the start only when the end has none of its kind. Like Read,
// it opens a recorded transcript only as a regular file the reading account owns. A missing or
// unreadable file yields none.
func ReadTitles(ref SessionRef) Titles {
	open := sessionfs.Open
	if ref.Recorded {
		open = sessionfs.OpenOwned
	}
	return readTitles(open, ref.Path)
}

func readTitles(open opener, path string) Titles {
	var head, tail Titles
	f, err := open(path)
	if err != nil {
		return tail
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return tail
	}
	if info.Size() <= 2*titleWindowBytes {
		scanTitles(f, info.Size(), false, &tail)
		return tail
	}
	scanTitles(f, titleWindowBytes, false, &head)
	// Read one byte before the tail too: a tail that starts right after a newline starts with a
	// whole line, and any other starts in the middle of one, which is skipped.
	if _, err := f.Seek(info.Size()-titleWindowBytes-1, io.SeekStart); err != nil {
		return head
	}
	scanTitles(f, titleWindowBytes+1, true, &tail)
	return tail.Or(head)
}

// scanTitles reads titles from the next n bytes of r. With skipPartial, the first byte is the one
// before the window, and a line the window starts inside is skipped. A line the window ends inside
// is read only when it is complete JSON, which a cut line is not.
func scanTitles(r io.Reader, n int64, skipPartial bool, titles *Titles) {
	reader := bufio.NewReader(io.LimitReader(r, n))
	if skipPartial {
		before, err := reader.ReadByte()
		if err != nil {
			return
		}
		if before != '\n' {
			if _, err := reader.ReadBytes('\n'); err != nil {
				return
			}
		}
	}
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			titles.consume(line)
		}
		if err != nil {
			return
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
