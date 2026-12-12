package sessionsync

import (
	"bufio"
	"io"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonl"
)

// Bounds for reading the head of a transcript. Listing opens every transcript, so it reads only
// enough to find where the session ran and what it was about.
const (
	headMaxLines = 64
	headMaxBytes = 4 << 20
	// HeadLineBytes is the longest head line most transcripts need read whole.
	HeadLineBytes = 1 << 20
)

// ScanHead passes the first lines of a JSONL transcript to consume until it returns true, within
// the listing bounds above: at most 64 lines and 4 MiB plus one line. A line longer than
// maxLineBytes is skipped, so one huge tool result cannot stall a listing; an unterminated tail is
// read like any other line, since a live session's head may still be being written.
func ScanHead(r io.Reader, maxLineBytes int, consume func(line []byte) (done bool)) {
	reader := bufio.NewReaderSize(io.LimitReader(r, int64(headMaxBytes)+int64(maxLineBytes)), 64<<10)
	for range headMaxLines {
		line, status, _ := jsonl.ReadLine(reader, maxLineBytes)
		if (status == jsonl.LineOK || status == jsonl.LinePartial) && len(line) > 0 && consume(line) {
			return
		}
		if status != jsonl.LineOK && status != jsonl.LineOversized {
			return
		}
	}
}

// ScanHeadFile is ScanHead over the transcript at path, read through sessionfs. A file that cannot
// be opened has no head.
func ScanHeadFile(path string, maxLineBytes int, consume func(line []byte) (done bool)) {
	f, err := sessionfs.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	ScanHead(f, maxLineBytes, consume)
}
