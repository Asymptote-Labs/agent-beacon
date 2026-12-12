package hooks

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The source Beacon embeds for each runtime's extension or plugin is a copy of the one checked in
// under plugins/, written by `bun run sync`. They drift the moment somebody edits one and forgets
// the sync, and the drift is invisible until an install ships behavior nobody reviewed.
//
// The check walks the assets directory rather than listing runtimes, so a plugin added there is
// covered without editing this test: assets/<name> embeds plugins/<name>-beacon/src, every file of
// it but its tests, and nothing else besides its Go package.
func TestEmbeddedSourcesMatchTheirPlugins(t *testing.T) {
	assets, err := os.ReadDir("assets")
	if err != nil {
		t.Fatalf("assets directory is unreadable: %v", err)
	}
	pluginsDir := filepath.Join("..", "..", "..", "..", "..", "plugins")
	checked := 0
	for _, asset := range assets {
		if !asset.IsDir() {
			continue
		}
		checked++
		plugin := asset.Name() + "-beacon"
		t.Run(asset.Name(), func(t *testing.T) {
			srcDir := filepath.Join(pluginsDir, plugin, "src")
			assetDir := filepath.Join("assets", asset.Name())
			shipped := shippedFiles(t, srcDir, isPluginTest)
			embedded := shippedFiles(t, assetDir, func(name string) bool { return strings.HasSuffix(name, ".go") })
			for name := range embedded {
				if !shipped[name] {
					t.Errorf("assets/%s/%s is embedded, but plugins/%s/src has no %s", asset.Name(), name, plugin, name)
				}
			}
			for name := range shipped {
				source, err := os.ReadFile(filepath.Join(srcDir, name))
				if err != nil {
					t.Fatalf("plugin source is unreadable: %v", err)
				}
				copied, err := os.ReadFile(filepath.Join(assetDir, name))
				if err != nil || !bytes.Equal(source, copied) {
					t.Errorf("plugins/%s/src/%s and its embedded copy have drifted; run `bun run sync` in plugins/%s",
						plugin, name, plugin)
				}
			}
		})
	}
	if checked == 0 {
		t.Fatal("assets holds no embedded plugin")
	}
}

// shippedFiles names the regular files in dir that skip does not exclude.
func shippedFiles(t *testing.T, dir string, skip func(name string) bool) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("%s is unreadable: %v", dir, err)
	}
	names := map[string]bool{}
	for _, entry := range entries {
		if entry.Type().IsRegular() && !skip(entry.Name()) {
			names[entry.Name()] = true
		}
	}
	return names
}

// isPluginTest reports whether a file in a plugin's source directory is one of its tests, which the
// plugin does not ship. The same rule as sync-shared.ts's shippedFiles.
func isPluginTest(name string) bool {
	ext := filepath.Ext(name)
	switch ext {
	case ".ts", ".js", ".mts", ".mjs", ".cts", ".cjs":
		return strings.HasSuffix(strings.TrimSuffix(name, ext), ".test")
	}
	return false
}
