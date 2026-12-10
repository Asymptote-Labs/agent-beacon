package gitlink

import (
	"context"
	"testing"
	"time"
)

// A session's spend is split between its own linked commits by author time, so commits on two
// branches never share a token, a rebase's old and new copies share one window, another session's
// commits change nothing, and the window never reaches further back than the cap.
func TestCostWindowSplitsASessionByItsOwnCommits(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 6, 11, h, m, 0, 0, time.UTC) }
	s1 := Link{Harness: "claude_code", SessionID: "s1"}
	s2 := Link{Harness: "codex", SessionID: "s2"}
	a, b := at(10, 30), at(11, 0)

	// A on branch x, then B on branch y from the same parent.
	sessions := SessionLinks{s1.Key(): {b, a}, s2.Key(): {at(10, 45)}}
	aSince, aUntil := CostWindow(a, s1, sessions, 0)
	bSince, bUntil := CostWindow(b, s1, sessions, 0)
	if !aUntil.Equal(a) || !aSince.Equal(a.Add(-DefaultMaxLookback)) {
		t.Fatalf("A window = (%v, %v]", aSince, aUntil)
	}
	if !bUntil.Equal(b) || !bSince.Equal(a.Add(time.Nanosecond)) {
		t.Fatalf("B window = (%v, %v], want it to start just after A", bSince, bUntil)
	}
	if !bSince.After(aUntil) {
		t.Fatal("A and B windows overlap")
	}

	// After a rebase both the old and the new copies keep their author times.
	rebased := SessionLinks{s1.Key(): {a, b, a, b}}
	if since, until := CostWindow(b, s1, rebased, 0); !since.Equal(bSince) || !until.Equal(bUntil) {
		t.Fatalf("rebased B window = (%v, %v], want (%v, %v]", since, until, bSince, bUntil)
	}

	// A previous commit older than the cap leaves the cap.
	old := SessionLinks{s1.Key(): {b.Add(-30 * time.Hour), b}}
	if since, _ := CostWindow(b, s1, old, 0); !since.Equal(b.Add(-DefaultMaxLookback)) {
		t.Fatalf("since = %v, want the 24h cap", since)
	}
}

// ReadSessionLinks finds every local link whatever branch its commit is on, with the commit's
// author time, which a cherry-pick (like a rebase) keeps while it resets the commit time.
func TestReadSessionLinksReadsAuthorTimesOnEveryBranch(t *testing.T) {
	r := newTestRepo(t)
	ctx := context.Background()
	g := r.gitClient()
	at := func(h, m int) time.Time { return time.Date(2026, 6, 11, h, m, 0, 0, time.UTC) }
	link := Link{Harness: "claude_code", SessionID: "s1"}

	r.write("base.txt", "base")
	r.commitAt("base", at(10, 0))
	r.git("checkout", "-q", "-b", "x")
	r.write("a.txt", "a")
	a := r.commitAt("a", at(10, 30))
	r.git("checkout", "-q", "main")
	r.git("checkout", "-q", "-b", "y")
	r.write("b.txt", "b")
	b := r.commitAt("b", at(11, 0))
	for _, sha := range []string{a, b} {
		if _, err := AddLinks(ctx, g, sha, []Link{link}); err != nil {
			t.Fatal(err)
		}
	}
	// The cherry-pick gets a new commit time and keeps A's author time.
	r.git("checkout", "-q", "main")
	r.git("-c", "user.name=t", "-c", "user.email=t@example.com", "cherry-pick", a)
	picked, err := ResolveCommit(ctx, g, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if !picked.AuthorTime.Equal(at(10, 30)) || picked.CommitTime.Equal(picked.AuthorTime) {
		t.Fatalf("cherry-picked commit author %v commit %v", picked.AuthorTime, picked.CommitTime)
	}
	if _, err := AddLinks(ctx, g, picked.SHA, []Link{link}); err != nil {
		t.Fatal(err)
	}

	sessions, err := ReadSessionLinks(ctx, g, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[time.Time]int{}
	for _, when := range sessions[link.Key()] {
		got[when]++
	}
	if got[at(10, 30)] != 2 || got[at(11, 0)] != 1 || len(sessions[link.Key()]) != 3 {
		t.Fatalf("session link times = %v", sessions[link.Key()])
	}
	if since, _ := CostWindow(at(11, 0), link, sessions, 0); !since.Equal(at(10, 30).Add(time.Nanosecond)) {
		t.Fatalf("B's window starts %v, want just after A on the other branch", since)
	}
}

func TestReadSessionLinksWithoutNotes(t *testing.T) {
	r := newTestRepo(t)
	r.write("a.txt", "a")
	r.commitAt("a", time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC))
	sessions, err := ReadSessionLinks(context.Background(), r.gitClient(), time.Time{})
	if err != nil || len(sessions) != 0 {
		t.Fatalf("sessions = %v, err %v", sessions, err)
	}
}

// A note left on a commit no ref reaches any more (a reset --soft and recommit, a squash) is no
// boundary: the commit that replaced it keeps the spend. Notes on commits older than since are not
// read either.
func TestReadSessionLinksSkipsUnreachableAndOlderCommits(t *testing.T) {
	r := newTestRepo(t)
	ctx := context.Background()
	g := r.gitClient()
	at := func(h, m int) time.Time { return time.Date(2026, 6, 11, h, m, 0, 0, time.UTC) }
	link := Link{Harness: "claude_code", SessionID: "s1"}

	r.write("base.txt", "base")
	base := r.commitAt("base", at(8, 0))
	r.write("a.txt", "a")
	a := r.commitAt("a", at(10, 30))
	r.git("reset", "-q", "--soft", base)
	r.write("a.txt", "a2")
	replacement := r.commitAt("a again", at(11, 0))
	for _, sha := range []string{base, a, replacement} {
		if _, err := AddLinks(ctx, g, sha, []Link{link}); err != nil {
			t.Fatal(err)
		}
	}

	sessions, err := ReadSessionLinks(ctx, g, at(9, 0))
	if err != nil {
		t.Fatal(err)
	}
	if got := sessions[link.Key()]; len(got) != 1 || !got[0].Equal(at(11, 0)) {
		t.Fatalf("session link times = %v, want only the reachable commit after since", got)
	}
	if since, _ := CostWindow(at(11, 0), link, sessions, 0); !since.Equal(at(11, 0).Add(-DefaultMaxLookback)) {
		t.Fatalf("replacement window starts %v, want the cap: the orphaned commit takes nothing", since)
	}

	all, err := ReadSessionLinks(ctx, g, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if got := all[link.Key()]; len(got) != 2 {
		t.Fatalf("session link times with no since = %v, want base and the replacement", got)
	}
}
