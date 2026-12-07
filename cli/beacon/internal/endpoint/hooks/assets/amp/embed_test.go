package ampplugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The embedded plugin is a copy of plugins/amp-beacon/src/beacon.ts, written by `bun run sync`.
// An edit to one without the other ships a plugin that differs from the one its tests ran on.
func TestEmbeddedPluginMatchesTheSource(t *testing.T) {
	root, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "..", "..", "plugins", "amp-beacon", "src", "beacon.ts"))
	if err != nil {
		t.Fatalf("plugin source is unreadable: %v", err)
	}
	if string(root) != Template {
		t.Fatal("embedded Amp plugin differs from plugins/amp-beacon/src/beacon.ts; run `bun run sync` in plugins/amp-beacon")
	}
}

// The installer substitutes these two placeholders; a template without them installs a plugin that
// spawns nothing and carries no marker.
func TestTemplateCarriesTheInstallerPlaceholders(t *testing.T) {
	if !strings.HasPrefix(Template, "// __BEACON_MANAGED_MARKER__\n") {
		t.Fatal("template does not open with the managed-marker placeholder")
	}
	if strings.Count(Template, `["__BEACON_ARGV__"]`) != 1 {
		t.Fatal("template must carry the argv placeholder exactly once")
	}
}
