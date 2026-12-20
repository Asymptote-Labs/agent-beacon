package lifecycle

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// A writer, which a root run in a person's home sets (#1873), is handed every runtime to
// configure by its canonical name, once each and in order, and nothing is written in this
// process's home: what it reports is what the install records.
func TestConfigureHarnessesHandsTheRuntimesToTheWriter(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	cfg := endpointconfig.Config{
		Harnesses: []string{"claude_code", "codex", "codex_cli", "gemini_cli", "vs_code", "github_copilot", ""},
		Collector: endpointconfig.Collector{GRPCPort: 54317, HTTPPort: 54318},
	}
	var got []string
	paths, profiles, err := configureHarnessesWith(cfg, func(c endpointconfig.Config, targets []string) ([]string, []string, error) {
		if c.Collector.GRPCPort != 54317 {
			t.Fatalf("writer got config %+v", c.Collector)
		}
		got = targets
		return []string{"/home/alice/.codex/config.toml"}, []string{"/home/alice/.profile"}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"claude", "codex", "gemini", "vscode", "copilot"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("writer got %v, want %v", got, want)
	}
	if !reflect.DeepEqual(paths, []string{"/home/alice/.codex/config.toml"}) || !reflect.DeepEqual(profiles, []string{"/home/alice/.profile"}) {
		t.Fatalf("configureHarnessesWith reported %v, %v", paths, profiles)
	}
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("this process wrote into its home with a writer set: %v", entries)
	}
}

// A runtime endpoint install does not configure is refused before anything is written, with a
// writer or without one: a list with a refusal in it configures nothing.
func TestConfigureHarnessesRefusesBeforeWriting(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	cfg := endpointconfig.Config{Harnesses: []string{"codex", "opencode"}, Collector: endpointconfig.Collector{GRPCPort: 54317, HTTPPort: 54318}}
	called := false
	_, _, err := configureHarnessesWith(cfg, func(endpointconfig.Config, []string) ([]string, []string, error) {
		called = true
		return nil, nil, nil
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "endpoint hooks install --harness opencode") {
		t.Fatalf("err = %v, want the opencode refusal", err)
	}
	if called {
		t.Fatal("the writer ran for a list with a refusal in it")
	}
	if _, _, err := configureHarnesses(cfg, nil); err == nil {
		t.Fatal("configureHarnesses accepted opencode")
	}
	if _, err := os.Stat(home + "/.codex"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("codex was configured ahead of the refusal: %v", err)
	}
	// No runtime at all is no call.
	if _, _, err := configureHarnessesWith(endpointconfig.Config{Harnesses: []string{}}, func(endpointconfig.Config, []string) ([]string, []string, error) {
		t.Fatal("the writer ran with nothing to write")
		return nil, nil, nil
	}, nil); err != nil {
		t.Fatal(err)
	}
}
