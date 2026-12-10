package gitlink

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultMinLookback is how far before a commit attribution always looks. It is the floor
	// under the parent-commit bound below, so a commit made right after its parent still sees the
	// edits that led up to both.
	DefaultMinLookback = 2 * time.Hour
	// DefaultMaxLookback caps how far back attribution looks, however old the parent commit is.
	// It bounds the scan on a branch that sat untouched for a month.
	DefaultMaxLookback = 24 * time.Hour
	// commitTimeSlack admits events stamped just after the commit: commit times have one-second
	// resolution and a hook's event can reach the log a moment after git wrote the commit.
	commitTimeSlack = time.Minute
	// MaxLinks bounds how many sessions one commit is linked to.
	MaxLinks = 32
)

// Options configures Attribute.
type Options struct {
	// Rev is the commit to attribute, HEAD when empty.
	Rev string
	// LogPath is the runtime JSONL log to read sessions from.
	LogPath string
	// MinLookback and MaxLookback bound Window; zero means DefaultMinLookback and
	// DefaultMaxLookback.
	MinLookback time.Duration
	MaxLookback time.Duration
	// DryRun computes the links without writing the note.
	DryRun bool
	// ShareURL, when set, returns a linked session's known share URL ("" when it has none), which
	// is written on the session's note line. It must answer from local state: the post-commit
	// hook never touches the network.
	ShareURL func(Link) string
}

// Candidate is a session that wrote at least one file the commit changes.
type Candidate struct {
	Link
	// Files are the commit's files the session wrote, sorted.
	Files       []string  `json:"files"`
	LastWriteAt time.Time `json:"last_write_at"`
	// AlreadyLinked is true when the commit's note already named the session.
	AlreadyLinked bool `json:"already_linked,omitempty"`
	AttributionUsage
}

// AttributionUsage is the usage attributed to a commit window. CostUSD is the effective cost:
// runtime-reported where available and list-price estimated otherwise, and nil when none of the
// tokens could be priced. UnpricedTokens counts tokens whose model has no price, so a partial
// cost never reads as complete. HasUsage distinguishes a real zero from a session with no usage
// events and is intentionally not serialized.
type AttributionUsage struct {
	CostUSD        *float64 `json:"cost_usd"`
	CostSource     string   `json:"cost_source,omitempty"`
	Tokens         *int64   `json:"tokens"`
	UnpricedTokens int64    `json:"unpriced_tokens,omitempty"`
	HasUsage       bool     `json:"-"`
}

// Result is the outcome of attributing one commit.
type Result struct {
	Commit       Commit      `json:"commit"`
	RepoRoot     string      `json:"repo_root"`
	Since        time.Time   `json:"since"`
	Until        time.Time   `json:"until"`
	ChangedFiles int         `json:"changed_files"`
	Candidates   []Candidate `json:"candidates"`
	// Added are the links this run wrote (or, on a dry run, would write).
	Added []Link `json:"added"`
	// NoteUpdated is true when the note on the commit changed.
	NoteUpdated bool `json:"note_updated"`
	DryRun      bool `json:"dry_run,omitempty"`
	AttributionUsage
}

// Window returns the span of runtime-log time attribution reads for commit: from the later of the
// parent commit and maxLookback before the commit -- but never less than minLookback before it --
// up to the commit plus a small slack.
//
// The parent is the natural lower bound: edits made since the previous commit are the ones this
// commit can contain. The floor keeps work that straddled the parent, and the cap keeps a stale
// parent from turning a hook into a scan of the endpoint's whole history.
func Window(commit Commit, minLookback, maxLookback time.Duration) (since, until time.Time) {
	// Zero means the default, as it does in Options: a caller that sets neither gets the documented
	// window rather than one clamped to the floor.
	if minLookback <= 0 {
		minLookback = DefaultMinLookback
	}
	if maxLookback <= 0 {
		maxLookback = DefaultMaxLookback
	}
	if maxLookback < minLookback {
		maxLookback = minLookback
	}
	until = commit.CommitTime.Add(commitTimeSlack)
	since = commit.CommitTime.Add(-maxLookback)
	if !commit.ParentTime.IsZero() && commit.ParentTime.After(since) {
		since = commit.ParentTime
	}
	if floor := commit.CommitTime.Add(-minLookback); since.After(floor) {
		since = floor
	}
	return since, until
}

// SessionLinks holds, for each linked session (Link.Key), the author times of the commits whose
// local note names it: how cost windows split that session's spend between its commits.
type SessionLinks map[string][]time.Time

// ReadSessionLinks reads the local Beacon notes on commits reachable from a ref and committed at
// or after since (zero for every one), each with its commit's author time: three git processes
// however many commits are linked. A note left on a commit no ref reaches (one a reset, squash or
// fixup replaced) is no boundary, or it would take spend from the commit that replaced it; a
// rebase's copies are reachable again and keep their author times. Links fetched from remotes are
// left out; their sessions ran on other machines, whose usage this log does not hold.
func ReadSessionLinks(ctx context.Context, g Git, since time.Time) (SessionLinks, error) {
	listed, err := g.Run(ctx, nil, "notes", "--ref="+NotesRef, "list")
	if err != nil {
		return nil, err
	}
	links := SessionLinks{}
	var noted []string
	for _, line := range strings.Split(listed, "\n") {
		if fields := strings.Fields(line); len(fields) == 2 {
			noted = append(noted, fields[1])
		}
	}
	if len(noted) == 0 {
		return links, nil
	}
	args := []string{"rev-list", "--all"}
	if !since.IsZero() {
		args = append(args, "--since="+strconv.FormatInt(since.Unix(), 10))
	}
	reachable, err := g.Run(ctx, nil, args...)
	if err != nil {
		return nil, err
	}
	live := make(map[string]bool)
	for _, sha := range strings.Fields(reachable) {
		live[sha] = true
	}
	var commits []string
	for _, sha := range noted {
		if live[sha] {
			commits = append(commits, sha)
		}
	}
	if len(commits) == 0 {
		return links, nil
	}
	out, err := g.Run(ctx, []byte(strings.Join(commits, "\n")+"\n"), "log", "--no-walk=unsorted", "--ignore-missing",
		"--no-notes", "--notes="+NotesRef, "--format=%at%x00%N%x1e", "--stdin")
	if err != nil {
		return nil, err
	}
	for _, record := range strings.Split(out, "\x1e") {
		at, note, ok := strings.Cut(strings.TrimLeft(record, "\r\n"), "\x00")
		if !ok {
			continue
		}
		seconds, err := strconv.ParseInt(strings.TrimSpace(at), 10, 64)
		if err != nil {
			continue
		}
		for _, link := range ParseNote(note) {
			links[link.Key()] = append(links[link.Key()], time.Unix(seconds, 0).UTC())
		}
	}
	return links, nil
}

// CostWindow returns the span whose usage by link's session belongs to a commit authored at
// authored: (the session's previous linked commit, authored], by author time, capped at
// maxLookback (DefaultMaxLookback when zero). Unlike Window, a deliberately overlapping evidence
// search, these windows split each session's spend between its own commits, so no token counts
// twice even when the session committed on two branches, and author time keeps a rebased or
// cherry-picked commit's window where it was. Commits with the same author time (a rebase's old
// and new copies) share one window. Spend after authored (an amend's extra work) goes to the
// session's next linked commit. The one-nanosecond step makes the lower bound exclusive for the
// inclusive token aggregator.
func CostWindow(authored time.Time, link Link, sessions SessionLinks, maxLookback time.Duration) (since, until time.Time) {
	if maxLookback <= 0 {
		maxLookback = DefaultMaxLookback
	}
	until = authored
	since = authored.Add(-maxLookback)
	for _, at := range sessions[link.Key()] {
		// The latest earlier commit of the session bounds the window.
		if next := at.Add(time.Nanosecond); at.Before(authored) && next.After(since) {
			since = next
		}
	}
	return since, until
}

// Attribute links the commit to the sessions in the runtime log that wrote the files it changes.
//
// A session is a candidate when, inside Window, it wrote at least one file the commit changes.
// Candidates are ranked by how many of the commit's files they wrote, then by how recently, and
// the top MaxLinks are merged into the commit's note. The link is inferred from overlap and says
// so everywhere it is reported: a session that edited a file a person then rewrote by hand is
// still linked, which is the right default for "what produced this commit", and a session that
// wrote nothing the commit kept is not.
func Attribute(ctx context.Context, repo Repo, opts Options) (Result, error) {
	commit, err := ResolveCommit(ctx, repo.Git, opts.Rev)
	if err != nil {
		return Result{}, err
	}
	since, until := Window(commit, opts.MinLookback, opts.MaxLookback)
	result := Result{Commit: commit, RepoRoot: repo.Root, Since: since, Until: until, DryRun: opts.DryRun}

	changed, err := ChangedFiles(ctx, repo.Git, commit)
	if err != nil {
		return Result{}, err
	}
	result.ChangedFiles = len(changed)
	if len(changed) == 0 {
		return result, nil
	}
	evidence, err := ReadEvidence(ctx, repo, opts.LogPath, since, until)
	if err != nil {
		return Result{}, err
	}
	note, err := ReadNote(ctx, repo.Git, commit.SHA)
	if err != nil {
		return Result{}, err
	}
	existing := map[string]bool{}
	for _, link := range ParseNote(note) {
		existing[link.Key()] = true
	}

	result.Candidates = rankCandidates(evidence, changed, existing)
	for _, c := range result.Candidates {
		if !c.AlreadyLinked && len(existing)+len(result.Added) < MaxLinks {
			link := c.Link
			if opts.ShareURL != nil {
				if u := opts.ShareURL(link); ValidShareURL(u) {
					link.URL = u
				}
			}
			result.Added = append(result.Added, link)
		}
	}
	if len(result.Added) == 0 || opts.DryRun {
		return result, nil
	}
	updated, err := AddLinks(ctx, repo.Git, commit.SHA, result.Added)
	if err != nil {
		return Result{}, err
	}
	result.NoteUpdated = updated
	return result, nil
}

func rankCandidates(evidence map[string]*SessionEvidence, changed []string, existing map[string]bool) []Candidate {
	var candidates []Candidate
	for key, session := range evidence {
		var files []string
		for _, path := range changed {
			if _, ok := session.Files[path]; ok {
				files = append(files, path)
			}
		}
		if len(files) == 0 {
			continue
		}
		sort.Strings(files)
		candidates = append(candidates, Candidate{
			Link:          session.Link,
			Files:         files,
			LastWriteAt:   session.LastWrite(files),
			AlreadyLinked: existing[key],
		})
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if len(a.Files) != len(b.Files) {
			return len(a.Files) > len(b.Files)
		}
		if !a.LastWriteAt.Equal(b.LastWriteAt) {
			return a.LastWriteAt.After(b.LastWriteAt)
		}
		return a.Key() < b.Key()
	})
	return candidates
}
