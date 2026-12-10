//go:build unix

package logging

import (
	"os"
	"path/filepath"
	"testing"
)

// The workspace is writable by a sandboxed agent while hooks may run outside the sandbox, so a
// link planted at .git/info/exclude or .git/info must not make the hook append to its target.
func TestSpoolGitExcludeDoesNotFollowPlantedLinks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, root, target string)
	}{
		{"exclude is a link", func(t *testing.T, root, target string) {
			if err := os.MkdirAll(filepath.Join(root, ".git", "info"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(root, ".git", "info", "exclude")); err != nil {
				t.Fatal(err)
			}
		}},
		{"info is a link", func(t *testing.T, root, target string) {
			if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Dir(target), filepath.Join(root, ".git", "info")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			outside := t.TempDir()
			target := filepath.Join(outside, "exclude")
			const original = "# someone else's file\n"
			if err := os.WriteFile(target, []byte(original), 0o644); err != nil {
				t.Fatal(err)
			}
			tc.plant(t, root, target)

			ensureSpoolGitExclude(filepath.Join(root, "pkg", ".beacon", "spool"))

			data, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if string(data) != original {
				t.Fatalf("the link's target was written:\n%s", data)
			}
		})
	}
}
