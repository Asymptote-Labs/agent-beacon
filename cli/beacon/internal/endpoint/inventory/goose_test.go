package inventory

import (
	"path/filepath"
	"testing"
)

func TestGooseManagedDetectionReadsTheHookCommand(t *testing.T) {
	for name, tc := range map[string]struct {
		hooks string
		want  bool
	}{
		"flag form":       {`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"'/opt/beacon/hooks/beacon-hooks' --platform goose --log '/tmp/runtime.jsonl' stop","timeout":45}]}]}}`, true},
		"equals form":     {`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"beacon-hooks --platform=goose stop"}]}]}}`, true},
		"another runtime": {`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"beacon-hooks --platform kiro stop"}]}]}}`, false},
		"user hook":       {`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"./guard.sh"}]}]}}`, false},
		"empty":           {`{"hooks":{}}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			got := beaconManaged(candidate{runtime: "goose"}, []byte(tc.hooks))
			if got != tc.want {
				t.Errorf("beaconManaged(goose) = %t, want %t for %s", got, tc.want, tc.hooks)
			}
		})
	}
}

func TestGooseCandidatesHonorAbsolutePathRootOnly(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	customRoot := t.TempDir()

	t.Setenv("GOOSE_PATH_ROOT", customRoot)
	want := map[string]string{
		ScopeUser:    filepath.Join(customRoot, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json"),
		ScopeProject: filepath.Join(work, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json"),
	}
	items := gooseCandidates(home, work)
	if len(items) != len(want) {
		t.Fatalf("gooseCandidates returned %d entries, want %d: %+v", len(items), len(want), items)
	}
	for _, item := range items {
		if item.path != want[item.scope] {
			t.Errorf("%s candidate = %q, want %q", item.scope, item.path, want[item.scope])
		}
	}

	// Relative GOOSE_PATH_ROOT is ignored, falling back to ~/.agents/plugins.
	t.Setenv("GOOSE_PATH_ROOT", "relative/goose")
	items = gooseCandidates(home, work)
	want[ScopeUser] = filepath.Join(home, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")
	for _, item := range items {
		if item.path != want[item.scope] {
			t.Errorf("%s candidate with relative GOOSE_PATH_ROOT = %q, want %q", item.scope, item.path, want[item.scope])
		}
	}
}
