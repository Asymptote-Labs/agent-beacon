package hooks

import (
	"os"
	"path/filepath"
	"testing"
)

// The source Beacon embeds for each runtime's extension or plugin is a copy of the one checked in
// under plugins/, and nothing but this test keeps the two byte-identical. They drift the moment
// somebody edits one and forgets `bun run sync`, and the drift is invisible until an install ships
// behavior nobody reviewed. OpenClaw's plugin is several files and its asset package holds the
// copies to the source itself.
func TestEmbeddedSourcesMatchTheirPlugins(t *testing.T) {
	for _, tc := range []struct{ asset, plugin string }{
		{"pi", "pi-beacon"},
		{"omp", "omp-beacon"},
		{"omo", "omo-beacon"},
		{"prime", "prime-beacon"},
		{"cline", "cline-beacon"},
		{"opencode", "opencode-beacon"},
	} {
		t.Run(tc.asset, func(t *testing.T) {
			embedded, err := os.ReadFile(filepath.Join("assets", tc.asset, "beacon.ts"))
			if err != nil {
				t.Fatalf("embedded source is unreadable: %v", err)
			}
			root, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "plugins", tc.plugin, "src", "beacon.ts"))
			if err != nil {
				t.Fatalf("plugin source is unreadable: %v", err)
			}
			if string(embedded) != string(root) {
				t.Fatalf("plugins/%s/src/beacon.ts and its embedded copy have drifted; run `bun run sync` in plugins/%s",
					tc.plugin, tc.plugin)
			}
		})
	}
}
