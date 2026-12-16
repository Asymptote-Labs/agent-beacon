package managedtelemetry

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudeotel"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/systemfile"
)

// claudeEnv is the env Beacon's drop-in sets.
func claudeEnv(s Settings) map[string]string {
	env := claudeotel.PinnedEnv(s.Endpoint)
	if s.CaptureModelContext {
		env["OTEL_LOG_RAW_API_BODIES"] = "1"
		env["CLAUDE_CODE_OTEL_CONTENT_MAX_LENGTH"] = claudeotel.ModelContextContentLimit
	}
	return env
}

// renderClaude is the drop-in for s. encoding/json sorts map keys, so the same settings always
// render the same bytes and a re-install is a no-op.
func renderClaude(s Settings) string {
	data, _ := json.MarshalIndent(struct {
		Env map[string]string `json:"env"`
	}{claudeEnv(s)}, "", "  ")
	return string(data) + "\n"
}

// envSource is one administrator source of Claude Code settings other than Beacon's drop-in.
type envSource struct {
	path string
	env  map[string]any
}

// plutilExtract runs `plutil -extract <key> <format> -o - <plist>`. ok is false when the plist has
// no such key. A variable so tests on any platform can stand in for it.
var plutilExtract = func(plist, key, format string) (out []byte, ok bool, err error) {
	out, err = exec.Command("plutil", "-extract", key, format, "-o", "-", plist).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		// plutil exits 1 for a key the plist does not have, which is the common case.
		return nil, false, nil
	}
	return out, err == nil, err
}

// claudeSources reads the administrator sources whose env merges with Beacon's drop-in:
// managed-settings.json and every other drop-in, which Claude Code reads with it, and on macOS the
// managed preferences an MDM profile delivers, whose env ranks above it.
func claudeSources(p Paths) ([]envSource, error) {
	var sources []envSource
	read := func(path string) error {
		// An administrator's file is read wherever a link leads, as Claude Code reads it. Only
		// Beacon's own drop-in is never written through one (systemfile).
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		var doc struct {
			Env map[string]any `json:"env"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("%s is not valid JSON, so Claude Code refuses to start until it is fixed (%v)", path, err)
		}
		sources = append(sources, envSource{path: path, env: doc.Env})
		return nil
	}
	if err := read(filepath.Join(p.ClaudeDir, "managed-settings.json")); err != nil {
		return nil, err
	}
	dir := filepath.Join(p.ClaudeDir, "managed-settings.d")
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, entry := range entries {
		name := entry.Name()
		// Claude Code reads every *.json file there but hidden ones.
		if name == ClaudeDropInName || entry.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		if err := read(filepath.Join(dir, name)); err != nil {
			return nil, err
		}
	}
	if p.ClaudeManagedPrefs != "" {
		if _, err := os.Stat(p.ClaudeManagedPrefs); err == nil {
			out, ok, err := plutilExtract(p.ClaudeManagedPrefs, "env", "json")
			if err != nil {
				return nil, fmt.Errorf("read the env of %s: %w", p.ClaudeManagedPrefs, err)
			}
			if ok {
				var env map[string]any
				if err := json.Unmarshal(out, &env); err != nil {
					return nil, fmt.Errorf("read the env of %s: %w", p.ClaudeManagedPrefs, err)
				}
				sources = append(sources, envSource{path: p.ClaudeManagedPrefs, env: env})
			}
		}
	}
	return sources, nil
}

// claudeConflicts names each variable an administrator source sets that Beacon's drop-in would set
// to something else.
func claudeConflicts(sources []envSource, want map[string]string) []string {
	keys := make([]string, 0, len(want))
	for key := range want {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var conflicts []string
	for _, src := range sources {
		for _, key := range keys {
			if value, ok := src.env[key]; ok && fmt.Sprint(value) != want[key] {
				conflicts = append(conflicts, src.path+": "+key)
			}
		}
	}
	return conflicts
}

func applyClaude(p Paths, s Settings) Result {
	path := p.ClaudeDropIn()
	sources, err := claudeSources(p)
	if err != nil {
		return failed(RuntimeClaude, path, err)
	}
	current, exists, err := systemfile.Read(path)
	if err != nil {
		return failed(RuntimeClaude, path, err)
	}
	if conflicts := claudeConflicts(sources, claudeEnv(s)); len(conflicts) > 0 {
		res := Result{Runtime: RuntimeClaude, Path: path, State: StateConflict, Conflicts: conflicts}
		// The administrator's settings decide; a drop-in Beacon wrote before they existed would
		// override the ones in managed-settings.json, which Claude Code merges first.
		if exists {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return failed(RuntimeClaude, path, err)
			}
			res.Detail = "removed Beacon's earlier drop-in"
		}
		return res
	}
	want := renderClaude(s)
	if exists && current == want {
		return Result{Runtime: RuntimeClaude, Path: path, State: StateUnchanged}
	}
	if err := systemfile.Write(path, want); err != nil {
		return failed(RuntimeClaude, path, err)
	}
	return Result{Runtime: RuntimeClaude, Path: path, State: StateWritten}
}

func removeClaude(p Paths) Result {
	path := p.ClaudeDropIn()
	_, exists, err := systemfile.Read(path)
	if err != nil {
		return failed(RuntimeClaude, path, err)
	}
	if !exists {
		return Result{Runtime: RuntimeClaude, Path: path, State: StateAbsent}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return failed(RuntimeClaude, path, err)
	}
	return Result{Runtime: RuntimeClaude, Path: path, State: StateRemoved}
}

func claudeStatus(p Paths, s Settings) Result {
	path := p.ClaudeDropIn()
	sources, err := claudeSources(p)
	if err != nil {
		return failed(RuntimeClaude, path, err)
	}
	if conflicts := claudeConflicts(sources, claudeEnv(s)); len(conflicts) > 0 {
		return Result{Runtime: RuntimeClaude, Path: path, State: StateConflict, Conflicts: conflicts}
	}
	current, exists, err := systemfile.Read(path)
	switch {
	case err != nil:
		return failed(RuntimeClaude, path, err)
	case !exists:
		return Result{Runtime: RuntimeClaude, Path: path, State: StateAbsent}
	case current == renderClaude(s):
		return Result{Runtime: RuntimeClaude, Path: path, State: StateCurrent}
	}
	return Result{Runtime: RuntimeClaude, Path: path, State: StateStale}
}
