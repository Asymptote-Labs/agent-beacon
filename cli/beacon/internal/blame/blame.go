// Package blame answers "why is this line like this?" for agent-written code: for each line of a
// file it reports the git commit (as `git blame` does) and, on top of that, the agent session that
// wrote it and the prompt it was answering.
//
// The session comes from the commit's Beacon note (internal/gitlink): the note names every session
// linked to the commit, and blame singles out the one whose recorded write touched this file,
// preferring, when several did, the one whose diff added the line's own text. The prompt is the
// turn that write belonged to, read from the local runtime log. Nothing here touches the network;
// a session's share URL is printed from the note, never fetched.
package blame

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
)

// Options configures Blame.
type Options struct {
	// File is the path to blame, as the caller spelled it (absolute, or relative to Dir).
	File string
	// Dir is the directory File is relative to and the repository is opened from; the process's
	// working directory when empty.
	Dir string
	// Start and End bound the lines to blame, 1-based and inclusive. Start zero means the whole
	// file; End zero means the single line Start.
	Start int
	End   int
	// Rev blames the file as of a revision, rather than the work tree, when set.
	Rev string
	// LogPath is the runtime JSONL log the sessions and prompts are read from.
	LogPath string
}

// window is the runtime-log time one commit's writes fall in (blameWindow): the span beacon git link
// used when it linked the session (gitlink.Window of the commit), and, for a rewritten commit, a
// second span built the same way from its own and its parent's author times, so a rebased commit
// keeps its writes.
// The two are separate intervals, never merged: a rebase days later would otherwise make one span
// covering every write between authoring and the rebase, later commits' edits of the file included.
// Blame counts a write as a commit's evidence only inside one of them, so an amend, a cherry-pick,
// a rebase or a later edit of the same file before another commit never leaks a wrong session or
// prompt onto a line. commit is the commit's own time, used to prefer a write made for the commit
// over one that only falls in the trailing slack.
type window struct {
	since  time.Time
	until  time.Time
	commit time.Time
	// authorSince and authorUntil bound the author-anchored span; both zero when the commit was
	// never rewritten (author time not before committer time).
	authorSince time.Time
	authorUntil time.Time
}

func (w window) contains(t time.Time) bool {
	if t.IsZero() {
		return false
	}
	if !t.Before(w.since) && !t.After(w.until) {
		return true
	}
	return !w.authorSince.IsZero() && !t.Before(w.authorSince) && !t.After(w.authorUntil)
}

// earliest and latest bound both spans, for reading the log once over every commit's windows.
func (w window) earliest() time.Time {
	if !w.authorSince.IsZero() && w.authorSince.Before(w.since) {
		return w.authorSince
	}
	return w.since
}

func (w window) latest() time.Time {
	if w.authorUntil.After(w.until) {
		return w.authorUntil
	}
	return w.until
}

// Attribution is the agent session blame holds responsible for a line.
type Attribution struct {
	gitlink.Link
	// InLog is true when the session is in the local runtime log. A teammate's link, fetched from a
	// remote, names a session that ran on another machine: then only the harness, id and share URL
	// are known, and Prompt is empty.
	InLog bool `json:"in_log"`
	// PromptID is the turn the write belonged to, "" when the session's events carry none.
	PromptID string `json:"prompt_id,omitempty"`
	// Prompt is the full text of the prompt that opened that turn, "" when it is not in the log.
	Prompt string `json:"prompt,omitempty"`
}

// Line is one blamed line.
type Line struct {
	Line        int    `json:"line"`
	Content     string `json:"content"`
	Uncommitted bool   `json:"uncommitted,omitempty"`
	Commit      string `json:"commit,omitempty"`
	ShortCommit string `json:"short_commit,omitempty"`
	// Committed is the commit's author time, the "date" column. omitzero (not omitempty, which does
	// not skip a struct value) leaves it out of JSON for an uncommitted line rather than writing the
	// zero "0001-01-01T00:00:00Z".
	Committed time.Time `json:"committed,omitzero"`
	Subject   string    `json:"subject,omitempty"`
	// Session is the single session blame attributes the line to, when it can single one out.
	Session *Attribution `json:"session,omitempty"`
	// Linked are all the commit's linked sessions, set instead of Session when blame cannot choose
	// between several (none has local evidence for this file, e.g. teammates' links).
	Linked []gitlink.Link `json:"linked,omitempty"`
}

// Result is the blame of one file.
type Result struct {
	File  string `json:"file"`
	Rev   string `json:"rev,omitempty"`
	Lines []Line `json:"lines"`
}

// isUncommitted reports whether a blame sha is git's all-zero "not committed yet" marker, for a
// SHA-1 (40) or SHA-256 (64) repository.
func isUncommitted(sha string) bool {
	if sha == "" {
		return true
	}
	for _, r := range sha {
		if r != '0' {
			return false
		}
	}
	return true
}

// Blame blames opts.File and attributes each line to the session and prompt behind it.
func Blame(ctx context.Context, repo gitlink.Repo, opts Options) (Result, error) {
	base := opts.Dir
	if base == "" {
		base, _ = os.Getwd()
	}
	if base != "" && !filepath.IsAbs(base) {
		if abs, err := filepath.Abs(base); err == nil {
			base = abs
		}
	}
	rel, ok := repo.RelPath(opts.File, base)
	if !ok {
		return Result{}, fmt.Errorf("%s is not a file inside the repository", opts.File)
	}
	raw, commits, err := runBlame(ctx, repo.Git, rel, opts)
	if err != nil {
		return Result{}, err
	}
	result := Result{File: rel, Rev: opts.Rev}

	// Read every linked commit's note once, then the log once, bounded to the span the linked
	// commits cover. Lines whose commit has no note, and uncommitted lines, need neither.
	var linkedSHAs []string
	for sha := range commits {
		linkedSHAs = append(linkedSHAs, sha)
	}
	notes, err := readNotes(ctx, repo.Git, linkedSHAs)
	if err != nil {
		return Result{}, err
	}
	windows := resolveWindows(ctx, repo.Git, notes, commits)
	scans, err := readLog(ctx, repo, opts.LogPath, notes, windows)
	if err != nil {
		return Result{}, err
	}

	for _, r := range raw {
		line := Line{Line: r.final, Content: r.content}
		if isUncommitted(r.sha) {
			line.Uncommitted = true
			result.Lines = append(result.Lines, line)
			continue
		}
		line.Commit = r.sha
		line.ShortCommit = shortSHA(r.sha)
		if ci := commits[r.sha]; ci != nil {
			line.Committed = ci.authorTime
			line.Subject = ci.subject
			if links := notes[r.sha]; len(links) > 0 {
				// git blame follows renames, so this line may come from a commit where the file had a
				// different path; the scan is keyed by that path, not the blamed one.
				path := rel
				if ci.path != "" {
					path = ci.path
				}
				if att := selectSession(links, path, r.content, windows[r.sha], scans); att != nil {
					line.Session = att
				} else {
					line.Linked = sortedLinks(links)
				}
			}
		}
		result.Lines = append(result.Lines, line)
	}
	return result, nil
}

// selectSession singles out the session a line belongs to, or returns nil to mean "list them all".
//
// With one linked session, it is the answer. With several, blame keeps those the runtime log shows
// wrote this file inside the commit's window; none means it cannot choose (teammates' links, or
// evidence rotated out of the log), so the caller lists every link. Among the writers it prefers the
// ones whose in-window diff added this very line, and within that set the most recent write.
func selectSession(links []gitlink.Link, path, content string, w window, scans map[string]*sessionScan) *Attribution {
	if len(links) == 1 {
		return buildAttribution(links[0], path, content, w, scans)
	}
	var writers []gitlink.Link
	for _, l := range links {
		if !writeTime(l, path, w, scans).IsZero() {
			writers = append(writers, l)
		}
	}
	if len(writers) == 0 {
		return nil
	}
	if len(writers) == 1 {
		return buildAttribution(writers[0], path, content, w, scans)
	}
	var matchers []gitlink.Link
	for _, l := range writers {
		if sc := scans[l.Key()]; sc != nil && sc.addedLine(path, content, w) {
			matchers = append(matchers, l)
		}
	}
	pool := matchers
	if len(pool) == 0 {
		pool = writers
	}
	best := pool[0]
	bestAt := writeTime(best, path, w, scans)
	for _, l := range pool[1:] {
		at := writeTime(l, path, w, scans)
		if betterWrite(at, bestAt, w.commit) || (at.Equal(bestAt) && l.Key() < best.Key()) {
			best, bestAt = l, at
		}
	}
	return buildAttribution(best, path, content, w, scans)
}

// betterWrite reports whether write time a should win over b as the write that produced the commit.
// The window admits a small slack after the commit (a write event's clock can run a little ahead of
// the commit's), but a write genuinely after the commit cannot have produced it, so one at or before
// the commit beats one after it; within the same side of the commit the more recent write wins. A
// zero commit time (unknown) leaves recency alone to decide.
func betterWrite(a, b, commit time.Time) bool {
	if !commit.IsZero() {
		if aAfter, bAfter := a.After(commit), b.After(commit); aAfter != bAfter {
			return !aAfter
		}
	}
	return a.After(b)
}

// writeTime is the most recent time the session wrote path inside the commit's window, zero when it
// wrote it there not at all. The scan records every write with its own time (file events, shell
// commands and apply_patch envelopes alike), so a session that wrote the file for this commit and
// again for a later one is judged on this commit's write alone.
func writeTime(link gitlink.Link, path string, w window, scans map[string]*sessionScan) time.Time {
	if sc := scans[link.Key()]; sc != nil {
		if rec, ok := sc.lastWrite(path, w); ok {
			return rec.at
		}
	}
	return time.Time{}
}

// buildAttribution resolves the prompt behind the chosen session's write of path.
func buildAttribution(link gitlink.Link, path, content string, w window, scans map[string]*sessionScan) *Attribution {
	att := &Attribution{Link: link}
	sc := scans[link.Key()]
	att.InLog = sc != nil
	if sc == nil {
		return att
	}
	at := time.Time{}
	promptHint := ""
	if rec, ok := sc.promptWrite(path, content, w); ok {
		at, promptHint = rec.at, rec.promptID
	}
	if text, promptID, ok := sc.prompt(promptHint, at); ok {
		att.Prompt = text
		att.PromptID = promptID
	} else {
		att.PromptID = promptHint
	}
	return att
}

func sortedLinks(links []gitlink.Link) []gitlink.Link {
	out := append([]gitlink.Link(nil), links...)
	gitlink.SortLinks(out)
	return out
}

// commitInfo is a commit's times, subject and in-commit filename, read once from the blame
// porcelain. authorTime is the "date" column; committerTime bounds the window (it, not author time,
// is what an amend or cherry-pick resets, so it matches beacon git link) and is a fallback for
// resolveWindows; path is the file's name in this commit, which differs from the blamed path after a
// rename.
type commitInfo struct {
	authorTime    time.Time
	committerTime time.Time
	subject       string
	path          string
}

// rawLine is one line of blame output before attribution.
type rawLine struct {
	final   int
	sha     string
	content string
}

// runBlame runs `git blame --porcelain` for the range and parses it into lines and per-commit
// metadata. It runs through gitlink.Git, so the isolated environment and spawn counting apply.
func runBlame(ctx context.Context, g gitlink.Git, rel string, opts Options) ([]rawLine, map[string]*commitInfo, error) {
	args := []string{"blame", "--porcelain"}
	if opts.Start > 0 {
		end := opts.End
		if end == 0 {
			end = opts.Start
		}
		if end < opts.Start {
			return nil, nil, fmt.Errorf("line range end %d is before start %d", end, opts.Start)
		}
		args = append(args, "-L", strconv.Itoa(opts.Start)+","+strconv.Itoa(end))
	}
	if opts.Rev != "" {
		args = append(args, opts.Rev)
	}
	args = append(args, "--", rel)
	out, err := g.RunRaw(ctx, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("git blame %s: %s", rel, gitlink.ErrorSummary(err))
	}
	lines, commits := parsePorcelain(string(out))
	return lines, commits, nil
}

// parsePorcelain reads `git blame --porcelain` output. Each line group starts with a header
// `<sha> <orig> <final> [<count>]`; the first time a commit appears its author-time, committer-time,
// summary and filename follow; the group ends with the content line, which begins with a tab.
func parsePorcelain(out string) ([]rawLine, map[string]*commitInfo) {
	var lines []rawLine
	commits := map[string]*commitInfo{}
	curSHA := ""
	curFinal := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "\t") {
			lines = append(lines, rawLine{final: curFinal, sha: curSHA, content: line[1:]})
			continue
		}
		if sha, final, ok := parseBlameHeader(line); ok {
			curSHA, curFinal = sha, final
			if !isUncommitted(sha) && commits[sha] == nil {
				commits[sha] = &commitInfo{}
			}
			continue
		}
		ci := commits[curSHA]
		if ci == nil {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "author-time "); ok {
			if sec, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64); err == nil {
				ci.authorTime = time.Unix(sec, 0)
			}
		} else if rest, ok := strings.CutPrefix(line, "committer-time "); ok {
			if sec, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64); err == nil {
				ci.committerTime = time.Unix(sec, 0)
			}
		} else if rest, ok := strings.CutPrefix(line, "summary "); ok {
			ci.subject = strings.TrimSpace(rest)
		} else if rest, ok := strings.CutPrefix(line, "filename "); ok {
			if ci.path == "" {
				ci.path = unquotePorcelainPath(strings.TrimSpace(rest))
			}
		}
	}
	return lines, commits
}

// unquotePorcelainPath decodes the filename git prints in blame porcelain. With core.quotePath on
// (git's default) a path with non-ASCII bytes, a control character, a double quote or a backslash is
// printed C-quoted: wrapped in double quotes with octal (\nnn) and backslash escapes. strconv.Unquote
// reads exactly that quoting; a value that is not quoted, or that does not decode, is returned as is.
// Keyed by the real path, the scan would otherwise never match a quoted one, so a file with such a
// name would lose its session and prompt on every agent-written line.
func unquotePorcelainPath(s string) string {
	if strings.HasPrefix(s, `"`) {
		if unquoted, err := strconv.Unquote(s); err == nil {
			return unquoted
		}
	}
	return s
}

// parseBlameHeader reads a porcelain header line, returning the commit and its final line number.
func parseBlameHeader(line string) (sha string, final int, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 3 || (len(fields[0]) != 40 && len(fields[0]) != 64) || !isHex(fields[0]) {
		return "", 0, false
	}
	if _, err := strconv.Atoi(fields[1]); err != nil {
		return "", 0, false
	}
	final, err := strconv.Atoi(fields[2])
	if err != nil {
		return "", 0, false
	}
	return fields[0], final, true
}

func isHex(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// readNotes reads the Beacon links on every commit in shas, from the local notes ref and from each
// remote tracking ref `beacon git notes` unions, in a single git process.
func readNotes(ctx context.Context, g gitlink.Git, shas []string) (map[string][]gitlink.Link, error) {
	result := map[string][]gitlink.Link{}
	if len(shas) == 0 {
		return result, nil
	}
	var refs []string
	if refExists(ctx, g, gitlink.NotesRef) {
		refs = append(refs, gitlink.NotesRef)
	}
	if tracking, err := gitlink.TrackingRefs(ctx, g); err == nil && len(tracking) > 0 {
		refs = append(refs, gitlink.RemoteNotesPrefix+"*")
	}
	if len(refs) == 0 {
		return result, nil
	}
	args := []string{"log", "--no-walk=unsorted", "--ignore-missing", "--no-notes"}
	for _, ref := range refs {
		args = append(args, "--notes="+ref)
	}
	args = append(args, "--format=%H%x00%N%x1e", "--stdin")
	raw, err := g.Run(ctx, []byte(strings.Join(shas, "\n")+"\n"), args...)
	if err != nil {
		return nil, err
	}
	for _, record := range strings.Split(raw, "\x1e") {
		sha, note, ok := strings.Cut(strings.TrimLeft(record, "\r\n"), "\x00")
		if !ok {
			continue
		}
		if links := gitlink.ParseNote(note); len(links) > 0 {
			result[strings.TrimSpace(sha)] = links
		}
	}
	return result, nil
}

func refExists(ctx context.Context, g gitlink.Git, ref string) bool {
	_, err := g.Run(ctx, nil, "show-ref", "--verify", "--quiet", ref)
	return err == nil
}

// resolveWindows computes each linked commit's evidence window (blameWindow). ResolveCommit reads the
// committer and author times and the parent time the window needs; when it cannot (a commit the
// object store no longer has) it falls back to the porcelain times, which carry both. A rewritten
// commit also needs its first parent's author time, which bounds its author-anchored span.
func resolveWindows(ctx context.Context, g gitlink.Git, notes map[string][]gitlink.Link,
	commits map[string]*commitInfo) map[string]window {
	windows := make(map[string]window, len(notes))
	for sha := range notes {
		commit, err := gitlink.ResolveCommit(ctx, g, sha)
		if err != nil {
			ci := commits[sha]
			if ci == nil || ci.committerTime.IsZero() {
				continue
			}
			commit = gitlink.Commit{SHA: sha, CommitTime: ci.committerTime, AuthorTime: ci.authorTime}
		}
		var parentAuthor time.Time
		if rewritten(commit) && len(commit.Parents) > 0 {
			parentAuthor = authorTime(ctx, g, commit.Parents[0])
		}
		windows[sha] = blameWindow(commit, parentAuthor)
	}
	return windows
}

// rewritten reports whether a commit's author time is before its committer time: it was amended,
// rebased or cherry-picked after it was first written.
func rewritten(commit gitlink.Commit) bool {
	return !commit.AuthorTime.IsZero() && commit.AuthorTime.Before(commit.CommitTime)
}

// authorTime is rev's author time, zero when it cannot be read.
func authorTime(ctx context.Context, g gitlink.Git, rev string) time.Time {
	out, err := g.Run(ctx, nil, "show", "-s", "--no-notes", "--format=%at", rev, "--")
	if err != nil {
		return time.Time{}
	}
	seconds, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(seconds, 0).UTC()
}

// blameWindow is the runtime-log time one commit's writes fall in. Its first span is the
// gitlink.Window beacon git link used when it linked the session -- built from the committer time, so
// blame and the link agree for an ordinary commit. A rebase, the usual way a PR branch is updated,
// resets the committer time (and the parent's) to the rebase moment, which moves that span off the
// original writes even though notes.rewriteRef carried the note to the new commit; author times
// survive rebase, cherry-pick and amend. So a rewritten commit gets a second span: the same
// gitlink.Window built from its author time and its parent's author time, which is the window the
// link used when the commit was first written. The parent bound keeps writes made for earlier
// commits out (a bare lookback from the author time would reach back a day), and keeping the two
// spans apart bounds out every write between the authoring and the rebase, such as a later commit's
// edit of the same file. A commit never rewritten has one span.
func blameWindow(commit gitlink.Commit, parentAuthor time.Time) window {
	since, until := gitlink.Window(commit, 0, 0)
	w := window{since: since, until: until, commit: commit.CommitTime}
	if rewritten(commit) {
		w.authorSince, w.authorUntil = gitlink.Window(gitlink.Commit{
			SHA: commit.SHA, CommitTime: commit.AuthorTime, ParentTime: parentAuthor,
		}, 0, 0)
	}
	return w
}

// readLog reads the blame scan (which sessions wrote which files, the prompts and the added lines)
// over the union of the linked commits' windows; each lookup then keeps only what falls in its own
// commit's window. It returns an empty map when no commit is linked, so a file with no agent history
// reads nothing from the log.
func readLog(ctx context.Context, repo gitlink.Repo, logPath string, notes map[string][]gitlink.Link,
	windows map[string]window) (map[string]*sessionScan, error) {
	var since, until time.Time
	for sha := range notes {
		w, ok := windows[sha]
		if !ok || w.since.IsZero() {
			continue
		}
		if e := w.earliest(); since.IsZero() || e.Before(since) {
			since = e
		}
		if l := w.latest(); l.After(until) {
			until = l
		}
	}
	if since.IsZero() {
		return map[string]*sessionScan{}, nil
	}
	return scanSessions(ctx, repo, logPath, since, until)
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// SortLinesByNumber orders lines ascending, for callers that collected them out of order.
func SortLinesByNumber(lines []Line) {
	sort.Slice(lines, func(i, j int) bool { return lines[i].Line < lines[j].Line })
}
