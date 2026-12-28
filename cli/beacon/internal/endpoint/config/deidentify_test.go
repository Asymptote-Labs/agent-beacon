package config

import (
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
