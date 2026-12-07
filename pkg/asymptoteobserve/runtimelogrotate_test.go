package asymptoteobserve

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// rotationFixture writes a live log holding "live" and archives 1..n holding their own number, so
// every file's content says where it started.
func rotationFixture(t *testing.T, n int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(path, []byte("live"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= n; i++ {
		if err := os.WriteFile(fmt.Sprintf("%s.%d", path, i), []byte(fmt.Sprint(i)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// rotationState maps "live", "1" .. "archives" (and any later number present) to file contents.
func rotationState(t *testing.T, path string, archives int) map[string]string {
	t.Helper()
	state := map[string]string{}
	read := func(name, file string) {
		data, err := os.ReadFile(file)
		if err == nil {
			state[name] = string(data)
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	read("live", path)
	for i := 1; i <= archives+2; i++ {
		read(fmt.Sprint(i), fmt.Sprintf("%s.%d", path, i))
	}
	return state
}

func assertRotationState(t *testing.T, got, want map[string]string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("files after rotation = %v, want %v", got, want)
	}
}

// rotated is what rotationFixture(t, n) holds after one clean rotation that keeps n archives.
func rotated(n int) map[string]string {
	want := map[string]string{"1": "live"}
	for i := 1; i < n; i++ {
		want[fmt.Sprint(i+1)] = fmt.Sprint(i)
	}
	return want
}

func withRotationSeams(t *testing.T, probe func(string) error, rename func(string, string) error) {
	t.Helper()
	oldProbe, oldRename := runtimeLogRotationProbe, runtimeLogRotationRename
	if probe != nil {
		runtimeLogRotationProbe = probe
	}
	if rename != nil {
		runtimeLogRotationRename = rename
	}
	t.Cleanup(func() { runtimeLogRotationProbe, runtimeLogRotationRename = oldProbe, oldRename })
}

func TestRotateRuntimeLogMovesEveryArchiveUpAndDropsTheOldest(t *testing.T) {
	n := DefaultRuntimeLogRotateArchives
	path := rotationFixture(t, n)
	if err := os.WriteFile(fmt.Sprintf("%s.%d", path, n+2), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RotateRuntimeLog(path, 4, n, 1); err != nil {
		t.Fatal(err)
	}
	assertRotationState(t, rotationState(t, path, n), rotated(n))
}

// Every writer of a log rotates it, so a writer asking for fewer archives than forwarding reads
// would delete what forwarding still has to send; it keeps the floor instead. One asking for more
// keeps more.
func TestRotateRuntimeLogNeverKeepsFewerArchivesThanForwardingReads(t *testing.T) {
	n := DefaultRuntimeLogRotateArchives
	path := rotationFixture(t, n)
	if err := RotateRuntimeLog(path, 4, 2, 1); err != nil {
		t.Fatal(err)
	}
	assertRotationState(t, rotationState(t, path, n), rotated(n))

	path = rotationFixture(t, n)
	if err := RotateRuntimeLog(path, 4, n+1, 1); err != nil {
		t.Fatal(err)
	}
	want := rotated(n)
	want[fmt.Sprint(n+1)] = fmt.Sprint(n)
	assertRotationState(t, rotationState(t, path, n), want)
}

func TestRotateRuntimeLogLeavesASmallOrMissingLogAlone(t *testing.T) {
	path := rotationFixture(t, 2)
	if err := RotateRuntimeLog(path, 100, 5, 1); err != nil {
		t.Fatal(err)
	}
	assertRotationState(t, rotationState(t, path, 5), map[string]string{"live": "live", "1": "1", "2": "2"})
	if err := RotateRuntimeLog(path+".missing", 1, 5, 1); err != nil {
		t.Fatalf("a missing log is not an error: %v", err)
	}
}

// A file the rotation would move but cannot (on Windows, one held open without delete sharing)
// defers the whole rotation. Before the check, the archives had already moved up when the live
// file's rename was refused, so each further attempt deleted one more archive and the event was
// dropped.
func TestRotateRuntimeLogMovesNothingWhenAFileIsHeld(t *testing.T) {
	n := DefaultRuntimeLogRotateArchives
	for _, held := range []string{"", ".3", fmt.Sprintf(".%d", n)} {
		t.Run("held"+held, func(t *testing.T) {
			path := rotationFixture(t, n)
			before := rotationState(t, path, n)
			withRotationSeams(t, func(p string) error {
				if p == path+held {
					return errors.New("held open")
				}
				return nil
			}, nil)
			err := RotateRuntimeLog(path, 4, n, 1)
			if !errors.Is(err, ErrRuntimeLogRotationDeferred) {
				t.Fatalf("RotateRuntimeLog = %v, want ErrRuntimeLogRotationDeferred", err)
			}
			assertRotationState(t, rotationState(t, path, n), before)
		})
	}
}

// A rename that fails after the check passed (a reader opened the file in between) leaves a gap.
// The next rotation fills it rather than removing the oldest archive again, so the two together end
// exactly where one clean rotation would.
func TestRotateRuntimeLogFillsTheGapAFailedRotationLeft(t *testing.T) {
	n := DefaultRuntimeLogRotateArchives
	path := rotationFixture(t, n)
	withRotationSeams(t, nil, func(from, to string) error {
		if from == path+".2" {
			return errors.New("opened by a reader")
		}
		return os.Rename(from, to)
	})
	if err := RotateRuntimeLog(path, 4, n, 1); err == nil {
		t.Fatal("a refused rename must be reported")
	}
	gap := map[string]string{"live": "live", "1": "1", "2": "2"}
	for i := 3; i < n; i++ {
		gap[fmt.Sprint(i+1)] = fmt.Sprint(i)
	}
	assertRotationState(t, rotationState(t, path, n), gap)

	runtimeLogRotationRename = os.Rename
	if err := RotateRuntimeLog(path, 4, n, 1); err != nil {
		t.Fatal(err)
	}
	assertRotationState(t, rotationState(t, path, n), rotated(n))
}

// os.Rename replaces its destination on every platform, so a rotation renames only into a slot that
// is free when it gets there. A name that appears in between is kept and the rotation waits.
func TestRotateRuntimeLogNeverRenamesOverAnArchive(t *testing.T) {
	path := rotationFixture(t, 0)
	withRotationSeams(t, func(p string) error {
		if p == path {
			if err := os.WriteFile(path+".1", []byte("appeared"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	}, nil)
	err := RotateRuntimeLog(path, 2, 5, 1)
	if !errors.Is(err, ErrRuntimeLogRotationDeferred) {
		t.Fatalf("RotateRuntimeLog = %v, want ErrRuntimeLogRotationDeferred", err)
	}
	assertRotationState(t, rotationState(t, path, 5), map[string]string{"live": "live", "1": "appeared"})
}
