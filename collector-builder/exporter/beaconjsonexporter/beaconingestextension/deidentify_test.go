package beaconingestextension

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestCurrentDeidentifierReloadsFromConfigAndKey(t *testing.T) {
	asymptoteobserve.ResetDeidentifierCache()
	t.Cleanup(asymptoteobserve.ResetDeidentifierCache)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"deidentify":{"enabled":false}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ing := newIngest(&Config{
		LogPath:          filepath.Join(dir, "runtime.jsonl"),
		DeidentifyConfig: cfgPath,
	}, nil)
	if d := ing.currentDeidentifier(); d != nil {
		t.Fatalf("expected nil deidentifier when disabled, got %v", d)
	}

	key, err := asymptoteobserve.GenerateDeidentifyKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(asymptoteobserve.DeidentifyKeyPath(cfgPath), []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(`{"deidentify":{"enabled":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	asymptoteobserve.ResetDeidentifierCache()

	d := ing.currentDeidentifier()
	if d == nil || !d.HasPlaceholderKey() {
		t.Fatalf("expected keyed deidentifier after enabling config, got %v", d)
	}
}
