package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/embedded"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/systemfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tomledit"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// Managed Grok Build CLI hooks.
//
// Grok Build CLI (2.x) treats hooks defined in root-owned /etc/grok/managed_config.toml as
// enforced policy hooks on macOS and Linux: they carry a [policy] badge in /hooks, cannot be
// disabled via /hooks or ~/.grok/disabled-hooks, and keep running even when
// allow_managed_hooks_only = true is set. Windows has no root-owned /etc/grok layer.
//
// Because /etc/grok/managed_config.toml may also carry an administrator's own Grok settings and
// hooks, Beacon never re-serializes the file: it strips only Beacon's own `[[hooks.<Event>]]`
// blocks, appends fresh ones, and verifies with a TOML parse that everything else is untouched.

const grokManagedComment = "# Beacon endpoint telemetry. Managed by `beacon endpoint hooks install --system --harness grok`."

// ErrGrokManagedUnsupported is returned on platforms where Grok Build CLI has no system managed
// config file (Windows).
var ErrGrokManagedUnsupported = errors.New("managed Grok Build CLI hooks are not supported on this platform")

var grokManagedHooksPath = hookcmd.GrokManagedHooksPath

// ReplaceGrokManagedForTests points the managed Grok config file (and, when binaryPath is
// non-empty, the managed hooks binary) at test paths until the returned function runs. Passing
// empty strings turns managed Grok hooks off in tests.
func ReplaceGrokManagedForTests(hooksPath, binaryPath string) (restore func()) {
	prevHooks := grokManagedHooksPath
	prevBinary := managedHookBinaryPath
	grokManagedHooksPath = func() string { return hooksPath }
	if binaryPath != "" {
		managedHookBinaryPath = func() (string, error) { return binaryPath, nil }
	}
	return func() {
		grokManagedHooksPath, managedHookBinaryPath = prevHooks, prevBinary
	}
}

// GrokManagedSupported reports whether Beacon writes managed Grok CLI hooks on this platform.
func GrokManagedSupported() bool { return grokManagedHooksPath() != "" }

// InstallGrokManaged writes Beacon's Grok Build CLI hooks into /etc/grok/managed_config.toml for
// a system endpoint whose log is logPath. All non-Beacon tables and hooks in the file are kept
// verbatim.
func InstallGrokManaged(logPath string) (GrokStatus, error) {
	path := grokManagedHooksPath()
	if path == "" {
		return GrokStatus{}, ErrGrokManagedUnsupported
	}
	if !embedded.HasEmbeddedBinary() {
		return GrokStatus{}, fmt.Errorf("no hooks binary embedded; run make build-hooks-current")
	}
	if err := embedded.ValidateArchitecture(); err != nil {
		return GrokStatus{}, fmt.Errorf("embedded hooks binary is not usable on this host: %w", err)
	}
	if logPath == "" {
		logPath = defaultLogPath(false)
	}
	text, _, err := systemfile.Read(path)
	if err != nil {
		return GrokStatus{}, err
	}
	beforeDoc, err := parseGrokManagedTOML(text)
	if err != nil {
		return GrokStatus{}, fmt.Errorf("read %s: not valid TOML: %w", path, err)
	}
	rest, _, err := stripBeaconGrokManagedBlocks(text)
	if err != nil {
		return GrokStatus{}, fmt.Errorf("read %s: %w", path, err)
	}
	binaryPath, err := writeManagedHookBinary()
	if err != nil {
		return GrokStatus{}, err
	}
	eol := tomledit.LineEnding(text, "\n")
	block := renderGrokManagedTOMLBlock(binaryPath, logPath, endpointconfig.ConfigPath(false), eol)
	updated := tomledit.Append(rest, block, eol)
	afterDoc, err := parseGrokManagedTOML(updated)
	if err != nil {
		return GrokStatus{}, fmt.Errorf("edited %s would not parse as TOML: %w", path, err)
	}
	if !sameGrokNonHooks(beforeDoc, afterDoc) {
		return GrokStatus{}, fmt.Errorf("editing %s would change settings outside Beacon's hooks; leaving file untouched", path)
	}
	if err := systemfile.Write(path, updated); err != nil {
		return GrokStatus{}, err
	}
	return GrokStatus{
		Installed:  true,
		Managed:    true,
		BinaryPath: binaryPath,
		HooksPath:  path,
		LogPath:    logPath,
		Message:    "Grok Build CLI managed hooks installed for every account",
	}, nil
}

// UninstallGrokManaged removes Beacon's [[hooks.<Event>]] blocks from /etc/grok/managed_config.toml,
// preserving all other settings and removing the file if nothing remains.
func UninstallGrokManaged() (GrokStatus, error) {
	path := grokManagedHooksPath()
	if path == "" {
		return GrokStatus{}, nil
	}
	status := GrokStatus{Managed: true, HooksPath: path, Message: "Grok Build CLI managed hooks were not present"}
	text, exists, err := systemfile.Read(path)
	if err != nil || !exists {
		return status, err
	}
	beforeDoc, err := parseGrokManagedTOML(text)
	if err != nil {
		return status, fmt.Errorf("read %s: not valid TOML: %w", path, err)
	}
	rest, removed, err := stripBeaconGrokManagedBlocks(text)
	if err != nil {
		return status, fmt.Errorf("read %s: %w", path, err)
	}
	if !removed {
		return status, nil
	}
	if strings.TrimSpace(rest) == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return status, err
		}
	} else {
		afterDoc, err := parseGrokManagedTOML(rest)
		if err != nil {
			return status, fmt.Errorf("edited %s would not parse as TOML: %w", path, err)
		}
		if !sameGrokNonHooks(beforeDoc, afterDoc) {
			return status, fmt.Errorf("editing %s would change settings outside Beacon's hooks; leaving file untouched", path)
		}
		if err := systemfile.Write(path, rest); err != nil {
			return status, err
		}
	}
	status.Message = "Grok Build CLI managed hooks removed"
	return status, nil
}

// GrokManagedHookStatus reports whether /etc/grok/managed_config.toml runs Beacon's Grok hooks.
func GrokManagedHookStatus() GrokStatus {
	if status, ok := activeGrokManagedHooks(); ok {
		return status
	}
	path := grokManagedHooksPath()
	status := GrokStatus{Managed: true, HooksPath: path, Message: "Grok Build CLI managed hooks are not installed"}
	if path == "" {
		status.Message = ErrGrokManagedUnsupported.Error()
	}
	return status
}

func activeGrokManagedHooks() (GrokStatus, bool) {
	path := grokManagedHooksPath()
	if path == "" {
		return GrokStatus{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return GrokStatus{}, false
	}
	commandsBySub, err := beaconGrokManagedCommands(string(data))
	if err != nil {
		return GrokStatus{}, false
	}
	binary, logPath := "", ""
	for _, commands := range commandsBySub {
		found := false
		for _, command := range commands {
			program := hookcmd.Executable(command)
			if info, err := os.Stat(program); err == nil && info.Mode().IsRegular() {
				found, binary, logPath = true, program, hookcmd.FlagValue(command, "--log")
			}
		}
		if !found {
			return GrokStatus{}, false
		}
	}
	return GrokStatus{
		Installed:  true,
		Managed:    true,
		BinaryPath: binary,
		HooksPath:  path,
		LogPath:    logPath,
		Message:    "Grok Build CLI managed hooks are installed for every account",
	}, true
}

// GrokManagedHookBinaries names the hooks binaries Beacon's entries in /etc/grok/managed_config.toml
// run, for doctor's per-person accessibility check.
func GrokManagedHookBinaries() (hooksPath string, binaries []string, err error) {
	hooksPath = grokManagedHooksPath()
	if hooksPath == "" {
		return "", nil, nil
	}
	data, err := os.ReadFile(hooksPath)
	if errors.Is(err, os.ErrNotExist) {
		return hooksPath, nil, nil
	}
	if err != nil {
		return hooksPath, nil, err
	}
	commandsBySub, err := beaconGrokManagedCommands(string(data))
	if err != nil {
		return hooksPath, nil, err
	}
	seen := map[string]bool{}
	for _, commands := range commandsBySub {
		for _, command := range commands {
			if program := hookcmd.Executable(command); program != "" && !seen[program] {
				seen[program] = true
				binaries = append(binaries, program)
			}
		}
	}
	sort.Strings(binaries)
	return hooksPath, binaries, nil
}

// GrokUserHooksWriteTo reports whether path (~/.grok/hooks/beacon-endpoint.json) holds Beacon Grok
// hooks writing to logPath. Reads safely through userfile so root may inspect any account's home.
func GrokUserHooksWriteTo(path, logPath string) bool {
	if info, err := userfile.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return false
	}
	data, err := userfile.ReadFileLimit(path, maxHookConfigBytes)
	if err != nil {
		return false
	}
	var hooks grokHooksFile
	if err := json.Unmarshal(data, &hooks); err != nil {
		return false
	}
	for _, groups := range hooks.Hooks {
		for _, group := range groups {
			for _, hook := range group.Hooks {
				if hookcmd.IsEndpointHook(hook.Command, "grok") && sameHookPath(hookcmd.FlagValue(hook.Command, "--log"), logPath) {
					return true
				}
			}
		}
	}
	return false
}

func renderGrokManagedTOMLBlock(binaryPath, logPath, configPath, eol string) string {
	prefix := endpointCommandPrefix("grok", binaryPath, logPath, configPath) + " --managed"
	type eventEntry struct {
		event      string
		subcommand string
		timeout    int
	}
	var entries []eventEntry
	for subcommand, events := range hookcmd.GrokEvents {
		for _, event := range events {
			entries = append(entries, eventEntry{
				event:      event,
				subcommand: subcommand,
				timeout:    grokHookTimeouts[subcommand],
			})
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].event < entries[j].event })

	lines := []string{grokManagedComment}
	for _, e := range entries {
		cmdStr := strconv.Quote(prefix + " " + e.subcommand)
		handler := fmt.Sprintf(`  { type = "command", command = %s`, cmdStr)
		if e.timeout > 0 {
			handler += fmt.Sprintf(`, timeout = %d`, e.timeout)
		}
		handler += " },"
		lines = append(lines,
			fmt.Sprintf("[[hooks.%s]]", e.event),
			"hooks = [",
			handler,
			"]",
		)
	}
	return strings.Join(lines, eol) + eol
}

// stripBeaconGrokManagedBlocks removes every [[hooks.<Event>]] block whose hooks are exclusively
// Beacon Grok endpoint hooks (plus the Beacon marker comment immediately preceding them), keeping
// all other TOML blocks verbatim.
func stripBeaconGrokManagedBlocks(text string) (rest string, removed bool, err error) {
	lines := strings.SplitAfter(text, "\n")
	type section struct {
		start  int
		end    int
		beacon bool
	}
	var sections []section
	curStart := -1
	for i, line := range lines {
		key, array, ok := tomledit.Header(line)
		if !ok {
			continue
		}
		if curStart >= 0 {
			sections[len(sections)-1].end = i
		}
		isHooksEvent := array && len(key) == 2 && key[0] == "hooks"
		sections = append(sections, section{start: i, end: len(lines), beacon: isHooksEvent})
		curStart = i
	}

	drop := make([]bool, len(lines))
	for _, sec := range sections {
		if !sec.beacon {
			continue
		}
		block := strings.Join(lines[sec.start:sec.end], "")
		if !isBeaconGrokManagedBlock(block) {
			continue
		}
		removed = true
		for i := sec.start; i < sec.end; i++ {
			drop[i] = true
		}
		// Also drop a Beacon comment line immediately preceding the first dropped block.
		for j := sec.start - 1; j >= 0; j-- {
			trimmed := strings.TrimSpace(lines[j])
			if trimmed == "" {
				continue
			}
			if trimmed == grokManagedComment {
				drop[j] = true
			}
			break
		}
	}
	if !removed {
		return text, false, nil
	}
	var out strings.Builder
	for i, line := range lines {
		if !drop[i] {
			out.WriteString(line)
		}
	}
	cleaned := out.String()
	if strings.TrimSpace(cleaned) == "" {
		return "", true, nil
	}
	return tomledit.EndWithNewline(cleaned, tomledit.LineEnding(text, "\n")), true, nil
}

func isBeaconGrokManagedBlock(block string) bool {
	doc, err := parseGrokManagedTOML(block)
	if err != nil {
		return false
	}
	hooksMap, _ := doc["hooks"].(map[string]any)
	if len(hooksMap) == 0 {
		return false
	}
	sawHook := false
	for _, rawGroups := range hooksMap {
		groups, _ := rawGroups.([]any)
		for _, rawGroup := range groups {
			group, _ := rawGroup.(map[string]any)
			handlers, _ := group["hooks"].([]any)
			if len(handlers) == 0 {
				return false
			}
			for _, rawHandler := range handlers {
				handler, _ := rawHandler.(map[string]any)
				cmd, _ := handler["command"].(string)
				if !hookcmd.IsEndpointHook(cmd, "grok") {
					return false
				}
				sawHook = true
			}
		}
	}
	return sawHook
}

func beaconGrokManagedCommands(text string) (map[string][]string, error) {
	doc, err := parseGrokManagedTOML(text)
	if err != nil {
		return nil, err
	}
	commands := map[string][]string{}
	for subcommand := range hookcmd.GrokEvents {
		commands[subcommand] = nil
	}
	hooksMap, _ := doc["hooks"].(map[string]any)
	for subcommand, events := range hookcmd.GrokEvents {
		for _, event := range events {
			groups, _ := hooksMap[event].([]any)
			for _, rawGroup := range groups {
				group, _ := rawGroup.(map[string]any)
				handlers, _ := group["hooks"].([]any)
				for _, rawHandler := range handlers {
					handler, _ := rawHandler.(map[string]any)
					if cmd, _ := handler["command"].(string); hookcmd.Runs(cmd, "grok", subcommand) {
						commands[subcommand] = append(commands[subcommand], cmd)
					}
				}
			}
		}
	}
	return commands, nil
}

func parseGrokManagedTOML(text string) (map[string]any, error) {
	doc := map[string]any{}
	if strings.TrimSpace(text) == "" {
		return doc, nil
	}
	if err := toml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func sameGrokNonHooks(before, after map[string]any) bool {
	strip := func(in map[string]any) map[string]any {
		out := make(map[string]any, len(in))
		for k, v := range in {
			if k != "hooks" {
				out[k] = v
			}
		}
		return out
	}
	left, errL := json.Marshal(strip(before))
	right, errR := json.Marshal(strip(after))
	return errL == nil && errR == nil && bytes.Equal(left, right)
}
