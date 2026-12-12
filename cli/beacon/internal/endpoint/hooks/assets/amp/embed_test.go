package ampplugin

import (
	"strings"
	"testing"
)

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
