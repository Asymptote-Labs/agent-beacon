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
	if s.MetricsTemporality != "" {
		env[claudeotel.MetricsTemporalityKey] = s.MetricsTemporality
	}
	// API bodies hold the whole conversation, so leaving content out wins over asking for them.
	if s.OmitContent {
		claudeotel.OmitContent(env)
	} else if s.CaptureModelContext {
		env["OTEL_LOG_RAW_API_BODIES"] = "1"
		env["CLAUDE_CODE_OTEL_CONTENT_MAX_LENGTH"] = claudeotel.ModelContextContentLimit
	}
	return env
}

// renderClaude is the drop-in for s: its env unless an administrator's own settings decide the
// telemetry (withEnv false), and its hooks. encoding/json sorts map keys, so the same settings
// always render the same bytes and a re-install is a no-op. "" when there is nothing to write.
func renderClaude(s Settings, withEnv bool) string {
	var doc struct {
		Env   map[string]string `json:"env,omitempty"`
		Hooks json.RawMessage   `json:"hooks,omitempty"`
	}
	if withEnv {
		doc.Env = claudeEnv(s)
	}
	doc.Hooks = s.ClaudeHooks
	if doc.Env == nil && len(doc.Hooks) == 0 {
		return ""
	}
	data, _ := json.MarshalIndent(doc, "", "  ")
	return string(data) + "\n"
}

// envSource is one administrator source of Claude Code settings other than Beacon's drop-in.
type envSource struct {
	path string
	env  map[string]any
	// mdm is whether the source ranks above the managed settings files Beacon's drop-in is read
	// with: there the telemetry unit (telemetryUnit) moves as a whole.
	mdm bool
	// headersHelper is whether the source sets otelHeadersHelper, which claims the telemetry unit.
	headersHelper bool
	// ignoresFiles is whether the source is a policy (mdm) that sets Claude Code settings without
	// managedSourcesBehavior "merge": Claude Code then takes its managed settings from that policy
	// alone and ignores the managed settings files, Beacon's drop-in and its hooks included.
	ignoresFiles bool
}

// mergeBehavior is the managedSourcesBehavior that has Claude Code read the managed settings files
// beside a policy (Claude Code 2.1.242 and later).
const mergeBehavior = "merge"

// telemetryUnit reports whether key is one of the variables Claude Code takes from a single
// administrator source as a unit: the highest source that sets any of them supplies all of them,
// so a source above Beacon's that sets one of them replaces every telemetry setting Beacon wrote.
func telemetryUnit(key string) bool {
	return strings.HasPrefix(key, "OTEL_EXPORTER_OTLP_") || strings.HasPrefix(key, "OTEL_LOG_") ||
		key == "OTEL_LOGS_EXPORTER" || key == "ENABLE_BETA_TRACING_DETAILED" || key == "BETA_TRACING_ENDPOINT"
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
// managed-settings.json and every other drop-in, which Claude Code reads with it, and the policy
// that ranks above them: on macOS the managed preferences an MDM profile delivers, on Windows the
// Settings value of the HKLM policy key.
func claudeSources(p Paths) ([]envSource, error) {
	var sources []envSource
	parse := func(path string, data []byte, mdm bool) error {
		var doc struct {
			Env             map[string]any `json:"env"`
			HeadersHelper   any            `json:"otelHeadersHelper"`
			SourcesBehavior any            `json:"managedSourcesBehavior"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("%s is not valid JSON, so Claude Code refuses to start until it is fixed (%v)", path, err)
		}
		src := envSource{path: path, env: doc.Env, mdm: mdm, headersHelper: doc.HeadersHelper != nil}
		if mdm {
			var keys map[string]json.RawMessage
			_ = json.Unmarshal(data, &keys)
			delete(keys, "managedSourcesBehavior")
			src.ignoresFiles = len(keys) > 0 && doc.SourcesBehavior != mergeBehavior
		}
		sources = append(sources, src)
		return nil
	}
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
		return parse(path, data, false)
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
			src := envSource{path: p.ClaudeManagedPrefs, mdm: true}
			out, ok, err := plutilExtract(p.ClaudeManagedPrefs, "env", "json")
			if err != nil {
				return nil, fmt.Errorf("read the env of %s: %w", p.ClaudeManagedPrefs, err)
			}
			if ok {
				if err := json.Unmarshal(out, &src.env); err != nil {
					return nil, fmt.Errorf("read the env of %s: %w", p.ClaudeManagedPrefs, err)
				}
			}
			if _, src.headersHelper, err = plutilExtract(p.ClaudeManagedPrefs, "otelHeadersHelper", "raw"); err != nil {
				return nil, fmt.Errorf("read %s: %w", p.ClaudeManagedPrefs, err)
			}
			// macOS keeps a managed preferences plist only for a profile that sets something.
			behavior, ok, err := plutilExtract(p.ClaudeManagedPrefs, "managedSourcesBehavior", "raw")
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", p.ClaudeManagedPrefs, err)
			}
			src.ignoresFiles = !ok || strings.TrimSpace(string(behavior)) != mergeBehavior
			sources = append(sources, src)
		}
	}
	if p.ClaudePolicyKey != "" {
		path := policySource(p.ClaudePolicyKey, "Settings")
		text, ok, err := readPolicyValue(p.ClaudePolicyKey, "Settings")
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		if ok {
			// Claude Code refuses to start on an empty value or one that is not a JSON object, as
			// on a file that does not parse.
			if !strings.HasPrefix(strings.TrimSpace(text), "{") {
				return nil, fmt.Errorf("%s does not hold a JSON object, so Claude Code refuses to start until it is fixed", path)
			}
			if err := parse(path, []byte(text), true); err != nil {
				return nil, err
			}
		}
	}
	return sources, nil
}

// claudeConflicts names each administrator setting that would decide Claude Code's telemetry instead
// of Beacon's drop-in: a variable the drop-in sets, set to something else; in a source ranked above
// the managed settings files, any telemetry-unit variable the drop-in does not set as well, since
// that source then supplies the whole unit; an otelHeadersHelper anywhere, which claims it too; and
// a policy without managedSourcesBehavior "merge", which has Claude Code ignore the drop-in whole.
func claudeConflicts(sources []envSource, want map[string]string) []string {
	var conflicts []string
	for _, src := range sources {
		if src.ignoresFiles {
			conflicts = append(conflicts, src.path+`: sets Claude Code settings without managedSourcesBehavior "merge", so Claude Code ignores the managed settings files, Beacon's drop-in and hooks included (set it to "merge", Claude Code 2.1.242 or later)`)
		}
		if src.headersHelper {
			conflicts = append(conflicts, src.path+": otelHeadersHelper")
		}
		keys := make([]string, 0, len(src.env))
		for key := range src.env {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		// A policy that sets any of the telemetry unit supplies all of it, so it agrees with Beacon
		// only when it sets every unit variable Beacon would write, to the same value, and no unit
		// variable Beacon does not write: one that sets only a matching value still replaces
		// Beacon's endpoint and exporters with nothing, and one that adds a variable decides it.
		takesUnit := src.mdm && !setsWholeUnit(src.env, want)
		for _, key := range keys {
			wanted, set := want[key]
			switch {
			case src.mdm && telemetryUnit(key) && (takesUnit || !set):
				conflicts = append(conflicts, src.path+": "+key)
			case set && fmt.Sprint(src.env[key]) != wanted:
				conflicts = append(conflicts, src.path+": "+key)
			}
		}
	}
	return conflicts
}

// setsWholeUnit reports whether env sets every telemetry-unit variable of want to want's value.
// An env that sets none of the unit counts as not taking it, which the caller sees as no unit key.
func setsWholeUnit(env map[string]any, want map[string]string) bool {
	for key, wanted := range want {
		if !telemetryUnit(key) {
			continue
		}
		value, ok := env[key]
		if !ok || fmt.Sprint(value) != wanted {
			return false
		}
	}
	return true
}

func applyClaude(p Paths, s Settings) Result {
	path := p.ClaudeDropIn()
	if err := s.prepare(RuntimeClaude, filepath.Dir(path)); err != nil {
		return failed(RuntimeClaude, path, err)
	}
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
		// The administrator's settings decide the telemetry; an env Beacon wrote before they
		// existed would override the ones in managed-settings.json, which Claude Code merges first.
		// Hooks merge rather than override, so they stay.
		want := renderClaude(s, false)
		switch {
		case want != "" && (!exists || current != want):
			if err := systemfile.Write(path, want); err != nil {
				return failed(RuntimeClaude, path, err)
			}
			res.Detail = "wrote Beacon's hooks without its telemetry settings"
		case want == "" && exists:
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return failed(RuntimeClaude, path, err)
			}
			res.Detail = "removed Beacon's earlier drop-in"
		}
		return res
	}
	want := renderClaude(s, true)
	if exists && current == want {
		return Result{Runtime: RuntimeClaude, Path: path, State: StateUnchanged}
	}
	if err := systemfile.Write(path, want); err != nil {
		return failed(RuntimeClaude, path, err)
	}
	return Result{Runtime: RuntimeClaude, Path: path, State: StateWritten}
}

// removeClaude deletes Beacon's drop-in. A link at its path is not a file Beacon wrote, since it
// never writes through one, so it is left alone and reported absent.
func removeClaude(p Paths) Result {
	path := p.ClaudeDropIn()
	if isSymlink(path) {
		return Result{Runtime: RuntimeClaude, Path: path, State: StateAbsent}
	}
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
	case current == renderClaude(s, true):
		return Result{Runtime: RuntimeClaude, Path: path, State: StateCurrent}
	}
	return Result{Runtime: RuntimeClaude, Path: path, State: StateStale}
}
