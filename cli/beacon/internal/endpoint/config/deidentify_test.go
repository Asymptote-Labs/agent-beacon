package config

import (
	"os"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestSaveAndLoadDeidentifyConfig(t *testing.T) {
	testenv.SetHome(t, t.TempDir())

	cfg := Config{
		UserMode: true,
		LogPath:  "/tmp/runtime.jsonl",
		Deidentify: &asymptoteobserve.DeidentifyConfig{
			Enabled: true,
			CustomTerms: []asymptoteobserve.DeidentifyTerm{
				{Label: "PROJECT", Term: "Project Aurora"},
			},
			CustomPatterns: []asymptoteobserve.DeidentifyPattern{
				{Label: "TICKET", Pattern: `\bACCT-[0-9]{6}\b`},
			},
		},
	}
	if _, err := Save(cfg); err != nil {
		t.Fatalf("Save(): %v", err)
	}
	loaded, err := Load(true)
	if err != nil {
		t.Fatalf("Load(true): %v", err)
	}
	if loaded.Deidentify == nil || !loaded.Deidentify.Enabled {
		t.Fatalf("loaded.Deidentify = %+v, want enabled", loaded.Deidentify)
	}
	if len(loaded.Deidentify.CustomTerms) != 1 || loaded.Deidentify.CustomTerms[0].Term != "Project Aurora" {
		t.Fatalf("loaded.Deidentify.CustomTerms = %+v", loaded.Deidentify.CustomTerms)
	}

	// Save must publish non-secret deidentify.json (without placeholder_key) and restricted
	// deidentify-key (0600, preserved across saves).
	cfgPath := ConfigPath(true)
	sidecarPath := asymptoteobserve.DeidentifySidecarPath(cfgPath)
	keyPath := asymptoteobserve.DeidentifyKeyPath(cfgPath)
	sc1, enabled, err := asymptoteobserve.LoadDeidentifyConfig(sidecarPath)
	if err != nil || !enabled {
		t.Fatalf("sidecar 1 = (%+v, %v, %v), want enabled", sc1, enabled, err)
	}
	if sc1.PlaceholderKey != "" {
		t.Fatalf("deidentify.json must not contain placeholder_key, got %q", sc1.PlaceholderKey)
	}
	key1, enabled, err := asymptoteobserve.LoadDeidentifyConfigForReader(cfgPath)
	if err != nil || !enabled || key1.PlaceholderKey == "" {
		t.Fatalf("LoadDeidentifyConfigForReader 1 = (%+v, %v, %v), want key from deidentify-key", key1, enabled, err)
	}
	if _, err := Save(cfg); err != nil {
		t.Fatalf("Save() #2: %v", err)
	}
	key2, enabled, err := asymptoteobserve.LoadDeidentifyConfigForReader(cfgPath)
	if err != nil || !enabled || key2.PlaceholderKey != key1.PlaceholderKey {
		t.Fatalf("placeholder_key changed across Save: %q vs %q", key2.PlaceholderKey, key1.PlaceholderKey)
	}

	// Disabling deidentify removes both deidentify.json and deidentify-key.
	disabledCfg := cfg
	disabledCfg.Deidentify = nil
	if _, err := Save(disabledCfg); err != nil {
		t.Fatalf("Save(disabled): %v", err)
	}
	if _, enabled, err := asymptoteobserve.LoadDeidentifyConfig(sidecarPath); err != nil || enabled {
		t.Fatalf("sidecar after disable = (%v, %v), want (false, nil)", enabled, err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("deidentify-key still exists after disable: %v", err)
	}

	// Invalid pattern must be rejected by Save.
	bad := cfg
	bad.Deidentify = &asymptoteobserve.DeidentifyConfig{
		Enabled:        true,
		CustomPatterns: []asymptoteobserve.DeidentifyPattern{{Label: "BAD", Pattern: "[invalid"}},
	}
	if _, err := Save(bad); err == nil {
		t.Fatal("Save() accepted invalid deidentify pattern, want error")
	}
}
