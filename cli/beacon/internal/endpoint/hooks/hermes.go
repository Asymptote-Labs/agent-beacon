package hooks

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"gopkg.in/yaml.v3"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/hermessession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

type HermesOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type HermesStatus struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path,omitempty"`
	ConfigPath string `json:"config_path,omitempty"`
	Message    string `json:"message,omitempty"`
}

// hermesHook is one hook Beacon registers in config.yaml.
type hermesHook struct {
	event   string
	matcher string
	command string
	timeout int
}

// node is the hook as a config.yaml list entry.
func (h hermesHook) node() *yaml.Node {
	entry := &yaml.Node{Kind: yaml.MappingNode}
	if h.matcher != "" {
		appendMapEntry(entry, "matcher", scalar(h.matcher, 0))
	}
	appendMapEntry(entry, "command", scalar(h.command, 0))
	if h.timeout > 0 {
		appendMapEntry(entry, "timeout", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(h.timeout)})
	}
	return entry
}

var hermesRuntime = hookRuntime{
	displayName: asymptoteobserve.HarnessDisplayName(asymptoteobserve.HarnessHermes),
	configPath:  hermesConfigPath,
	install:     installHermesConfig,
	uninstall:   removeHermesEndpointHooks,
	isInstalled: isHermesInstalledAt,
}

func InstallHermes(opts HermesOptions) (HermesStatus, error) {
	status, err := installRuntimeHooks(hermesRuntime, RuntimeOptions(opts))
	if err != nil {
		return HermesStatus{}, err
	}
	return hermesStatusFromRuntime(status), nil
}

func UninstallHermes(opts HermesOptions) (HermesStatus, error) {
	status, err := uninstallRuntimeHooks(hermesRuntime, RuntimeOptions(opts))
	if err != nil {
		return HermesStatus{}, err
	}
	return hermesStatusFromRuntime(status), nil
}

func HermesHookStatus(opts HermesOptions) HermesStatus {
	return hermesStatusFromRuntime(runtimeHookStatus(hermesRuntime, RuntimeOptions(opts)))
}

func IsHermesInstalled(opts HermesOptions) bool {
	return isRuntimeInstalled(hermesRuntime, RuntimeOptions(opts))
}

func hermesStatusFromRuntime(status runtimeStatus) HermesStatus {
	return HermesStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		ConfigPath: status.ConfigPath,
		Message:    status.Message,
	}
}

// hermesEndpointHooks lists Beacon's hooks in the order install adds the events that are missing.
func hermesEndpointHooks(binaryPath, logPath, configPath string) []hermesHook {
	prefix := endpointCommandPrefix("hermes", binaryPath, logPath, configPath)
	return []hermesHook{
		{event: "on_session_start", command: prefix + " session-start"},
		{event: "pre_llm_call", command: prefix + " prompt-submit", timeout: 30},
		{event: "pre_tool_call", matcher: ".*", command: prefix + " pre-tool", timeout: 10},
		{event: "post_tool_call", matcher: ".*", command: prefix + " post-tool", timeout: 10},
		{event: "pre_approval_request", command: prefix + " permission-request", timeout: 10},
		{event: "post_approval_response", command: prefix + " permission-request", timeout: 10},
		{event: "subagent_start", command: prefix + " subagent-start", timeout: 10},
		{event: "subagent_stop", command: prefix + " subagent-stop", timeout: 10},
		{event: "on_session_end", command: prefix + " session-end"},
		{event: "on_session_finalize", command: prefix + " session-end"},
	}
}

// Hermes used to need its own builder, and now it does not.
//
// It prefixed the command with `env`, which is what an inline `VAR=value cmd` prefix requires when the
// command is executed without a shell to interpret it. Passing the settings as flags removes the need
// for a prefix at all, so there is nothing left for `env` to set and the special case collapses into
// the shared builder.
//
// One pre-existing question this does not answer: if Hermes really does invoke without a shell, the
// quoting around each path is literal there rather than syntax. That was equally true of the old form,
// and Hermes is not a runtime this repository can exercise, so it stays as it was rather than being
// changed on a guess.

// config.yaml is the person's whole Hermes configuration, written by hand: model and provider
// settings, the terminal sandbox, their own hooks, and the comments that explain them. Hermes reads
// it as YAML 1.1, where a plain on, off, yes or no is a boolean, and writes it back with a
// round-trip writer that keeps comments. Decoding it into Go values and encoding them again, as
// Beacon once did, deleted every comment, sorted the keys, and quoted those words: `enabled: off`
// became `enabled: "off"`, which Hermes reads as a non-empty string instead of false.
//
// So Beacon rewrites only the lines of the top-level `hooks:` block, re-encoded from its own parsed
// node tree (which keeps scalar style, the entries' other fields and their comments), and leaves
// every other byte of the file as it was. Each write is parsed back and compared with what was
// intended before it replaces the file.

// hermesDocument is config.yaml as written and where its top-level hooks block lies in it.
type hermesDocument struct {
	// lines is the file split after each newline, so joining them gives back every byte.
	lines []string
	crlf  bool
	// indent is the column of the top-level keys, counted from zero.
	indent int
	// values is the file decoded as Hermes reads it, aliases and merge keys resolved.
	values map[string]interface{}
	// rootMerges records a merge key (`<<: *anchor`) at the top level.
	rootMerges bool
	// hooksKey and hooks are the top-level `hooks` entry, or nil when there is none.
	hooksKey *yaml.Node
	hooks    *yaml.Node
	// start and end are the lines [start, end) the hooks block takes up.
	start, end int
}

func readHermesDocument(path string) (*hermesDocument, error) {
	data, err := userfile.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	doc, err := parseHermesDocument(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return doc, nil
}

func parseHermesDocument(data []byte) (*hermesDocument, error) {
	// yaml.v3 counts a lone carriage return and the Unicode breaks NEL, LS and PS as line
	// breaks, so its line numbers would not match the lines split at "\n" below.
	if strings.ContainsAny(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r\u0085\u2028\u2029") {
		return nil, fmt.Errorf("uses a line break other than \\n or \\r\\n; Beacon edits files with those only")
	}
	doc := &hermesDocument{lines: strings.SplitAfter(string(data), "\n"), crlf: bytes.Contains(data, []byte("\r\n"))}
	if doc.lines[len(doc.lines)-1] == "" {
		doc.lines = doc.lines[:len(doc.lines)-1]
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var node yaml.Node
	if err := decoder.Decode(&node); err != nil {
		if errors.Is(err, io.EOF) {
			// Empty, or comments only.
			return doc, nil
		}
		return nil, err
	}
	var next yaml.Node
	if err := decoder.Decode(&next); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("holds more than one YAML document")
	}
	// Decoded into values too, which refuses a key given twice, as Hermes's loader does.
	if err := yaml.Unmarshal(data, &doc.values); err != nil {
		return nil, err
	}
	root := node.Content[0]
	switch {
	case root.Kind == yaml.ScalarNode && root.Tag == "!!null":
		// A document that is only `~`, `null` or `---` holds no settings. Its comments stay.
		kept := doc.lines[:0]
		for _, line := range doc.lines {
			if trimmed := strings.TrimSpace(line); trimmed == "" || strings.HasPrefix(trimmed, "#") {
				kept = append(kept, line)
			}
		}
		doc.lines = kept
		return doc, nil
	case root.Kind != yaml.MappingNode:
		return nil, fmt.Errorf("the top level is not a mapping")
	case root.Style&yaml.FlowStyle != 0:
		return nil, fmt.Errorf("the top level is a flow mapping ({...}); Beacon edits block-style YAML only")
	}
	doc.indent = root.Column - 1
	for i := 0; i+1 < len(root.Content); i += 2 {
		key := root.Content[i]
		if key.Tag == "!!merge" {
			doc.rootMerges = true
		}
		// The values decode above refuses a hooks key given twice, so the first is the only one.
		if key.Kind != yaml.ScalarNode || key.Value != "hooks" || key.Tag == "!!merge" || doc.hooksKey != nil {
			continue
		}
		doc.hooksKey, doc.hooks = key, root.Content[i+1]
		doc.start = key.Line - 1
		doc.end = len(doc.lines)
		if i+2 < len(root.Content) {
			doc.end = root.Content[i+2].Line - 1
		}
		if doc.start < 0 || doc.start >= len(doc.lines) || doc.end > len(doc.lines) || doc.end <= doc.start {
			return nil, fmt.Errorf("could not find the lines of the hooks block")
		}
		// Blank lines and comments at the top level's indentation that follow the block belong
		// to what comes after it, so they stay in place.
		for doc.end > doc.start+1 && hermesLineFollowsBlock(doc.lines[doc.end-1], doc.indent) {
			doc.end--
		}
	}
	return doc, nil
}

// hermesLineFollowsBlock reports whether a line is blank or a comment no deeper than indent.
func hermesLineFollowsBlock(line string, indent int) bool {
	trimmed := strings.TrimLeft(line, " ")
	if strings.TrimSpace(trimmed) == "" {
		return true
	}
	return strings.HasPrefix(trimmed, "#") && len(line)-len(trimmed) <= indent
}

// prepareEdit readies the hooks block for an edit.
//
// Hooks a YAML merge key supplies (`<<: *anchor`, at the top level when the file has no hooks key of
// its own, or inside hooks) are refused: Beacon adding or emptying an event there would replace or
// uncover what the merge supplies, and the parse-back check cannot see that. A hooks mapping or an
// event list that is an alias of another node becomes a copy of its own, so editing it changes
// neither that node nor anything else that points at it.
func (doc *hermesDocument) prepareEdit() error {
	if doc.hooksKey == nil && doc.values["hooks"] != nil {
		return fmt.Errorf("hooks come from a YAML merge key (<<) at the top level; Beacon would replace them")
	}
	if doc.hooks == nil {
		return nil
	}
	if doc.hooks.Kind == yaml.AliasNode {
		doc.hooks = hermesCopyNode(doc.hooks.Alias)
	}
	if doc.hooks.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(doc.hooks.Content); i += 2 {
		if doc.hooks.Content[i].Tag == "!!merge" {
			return fmt.Errorf("hooks uses a YAML merge key (<<); Beacon would replace or uncover the hooks it merges in")
		}
	}
	for i := 1; i < len(doc.hooks.Content); i += 2 {
		if list := doc.hooks.Content[i]; list.Kind == yaml.AliasNode {
			doc.hooks.Content[i] = hermesCopyNode(list.Alias)
		}
	}
	return nil
}

// hermesCopyNode copies a node and everything under it, without anchors or comments, which stay
// with the original.
func hermesCopyNode(node *yaml.Node) *yaml.Node {
	copied := *node
	copied.Anchor, copied.HeadComment, copied.LineComment, copied.FootComment = "", "", "", ""
	copied.Content = make([]*yaml.Node, len(node.Content))
	for i, child := range node.Content {
		copied.Content[i] = hermesCopyNode(child)
	}
	return &copied
}

// hooksMapping returns the hooks mapping to edit, creating an empty one when there is none.
func (doc *hermesDocument) hooksMapping() (*yaml.Node, error) {
	switch {
	case doc.hooks == nil || (doc.hooks.Kind == yaml.ScalarNode && doc.hooks.Tag == "!!null"):
		return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}, nil
	case doc.hooks.Kind != yaml.MappingNode:
		return nil, fmt.Errorf("hooks is not a mapping")
	}
	return doc.hooks, nil
}

// withHooks returns the file with its hooks block replaced by hooks, or removed when hooks is nil.
func (doc *hermesDocument) withHooks(hooks *yaml.Node) (string, error) {
	block := ""
	if hooks != nil {
		key := scalar("hooks", 0)
		if doc.hooksKey != nil {
			// The comment on the key's own line is part of the block. Those above it and after
			// the block are in the lines that stay.
			copied := *doc.hooksKey
			copied.HeadComment, copied.FootComment = "", ""
			key = &copied
		}
		var buffer strings.Builder
		encoder := yaml.NewEncoder(&buffer)
		encoder.SetIndent(2)
		if err := encoder.Encode(&yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{key, hooks}}); err != nil {
			return "", err
		}
		if err := encoder.Close(); err != nil {
			return "", err
		}
		lines := strings.SplitAfter(buffer.String(), "\n")
		pad := strings.Repeat(" ", doc.indent)
		for i, line := range lines {
			if strings.TrimSpace(line) != "" {
				lines[i] = pad + line
			}
		}
		block = strings.Join(lines, "")
		if doc.crlf {
			block = strings.ReplaceAll(block, "\n", "\r\n")
		}
	}
	if doc.hooksKey != nil {
		return strings.Join(doc.lines[:doc.start], "") + block + strings.Join(doc.lines[doc.end:], ""), nil
	}
	text := strings.Join(doc.lines, "")
	if text != "" && !strings.HasSuffix(text, "\n") {
		if doc.crlf {
			text += "\r"
		}
		text += "\n"
	}
	return text + block, nil
}

// checkHermesEdit parses the edited file back and confirms that it is the original with exactly the
// intended hooks, and nothing else, changed.
func checkHermesEdit(before, after string, hooks *yaml.Node) error {
	var want, got map[string]interface{}
	if err := yaml.Unmarshal([]byte(before), &want); err != nil {
		return err
	}
	if err := yaml.Unmarshal([]byte(after), &got); err != nil {
		return fmt.Errorf("the edited file does not parse: %w", err)
	}
	if want == nil {
		want = map[string]interface{}{}
	}
	delete(want, "hooks")
	if hooks != nil {
		var value interface{}
		if err := hooks.Decode(&value); err != nil {
			return err
		}
		want["hooks"] = value
	}
	if got == nil {
		got = map[string]interface{}{}
	}
	wantText, err := yaml.Marshal(want)
	if err != nil {
		return err
	}
	gotText, err := yaml.Marshal(got)
	if err != nil {
		return err
	}
	if !bytes.Equal(wantText, gotText) {
		return fmt.Errorf("the edited file does not read back as intended")
	}
	return nil
}

func (doc *hermesDocument) write(path string, hooks *yaml.Node) error {
	before := strings.Join(doc.lines, "")
	after, err := doc.withHooks(hooks)
	if err != nil {
		return err
	}
	if err := checkHermesEdit(before, after, hooks); err != nil {
		return fmt.Errorf("%s: %w; left unchanged", path, err)
	}
	if hooks == nil && strings.TrimSpace(after) == "" {
		return userfile.Remove(path)
	}
	if after == before {
		return nil
	}
	return userfile.WriteFile(path, []byte(after), 0600)
}

// isHermesEndpointEntry reports whether one entry of an event's list is a Beacon hook.
func isHermesEndpointEntry(entry *yaml.Node) bool {
	if entry.Kind == yaml.AliasNode {
		entry = entry.Alias
	}
	command := mappingValue(entry, "command")
	return command != nil && command.Kind == yaml.ScalarNode && hookcmd.IsEndpointHook(command.Value, "hermes")
}

func installHermesConfig(path, binaryPath, logPath, configPath string) error {
	doc, err := readHermesDocument(path)
	if err != nil {
		return err
	}
	if err := doc.prepareEdit(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	hooks, err := doc.hooksMapping()
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for _, hook := range hermesEndpointHooks(binaryPath, logPath, configPath) {
		list := mappingValue(hooks, hook.event)
		switch {
		case list == nil:
			appendMapEntry(hooks, hook.event, &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{hook.node()}})
		case list.Kind == yaml.ScalarNode && list.Tag == "!!null":
			*list = yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{hook.node()}}
		case list.Kind == yaml.SequenceNode:
			kept := make([]*yaml.Node, 0, len(list.Content)+1)
			for _, entry := range list.Content {
				if !isHermesEndpointEntry(entry) {
					kept = append(kept, entry)
				}
			}
			list.Content = append(kept, hook.node())
		default:
			return fmt.Errorf("%s: hooks.%s is not a list", path, hook.event)
		}
	}
	return doc.write(path, hooks)
}

func removeHermesEndpointHooks(path string) (bool, error) {
	data, err := userfile.ReadFile(path)
	if os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	installed, err := hermesHooksInstalled(data)
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if !installed {
		return false, nil
	}
	doc, err := parseHermesDocument(data)
	if err == nil {
		err = doc.prepareEdit()
	}
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if doc.hooks == nil || doc.hooks.Kind != yaml.MappingNode {
		return false, nil
	}
	changed := false
	kept := make([]*yaml.Node, 0, len(doc.hooks.Content))
	for i := 0; i+1 < len(doc.hooks.Content); i += 2 {
		key, list := doc.hooks.Content[i], doc.hooks.Content[i+1]
		if list.Kind == yaml.SequenceNode {
			entries := make([]*yaml.Node, 0, len(list.Content))
			for _, entry := range list.Content {
				if isHermesEndpointEntry(entry) {
					changed = true
					continue
				}
				entries = append(entries, entry)
			}
			if len(entries) == 0 && len(list.Content) > 0 {
				continue
			}
			list.Content = entries
		}
		kept = append(kept, key, list)
	}
	if !changed {
		return false, nil
	}
	doc.hooks.Content = kept
	var hooks *yaml.Node
	if len(kept) > 0 || doc.mergeSuppliesHooks() {
		hooks = doc.hooks
	}
	return true, doc.write(path, hooks)
}

// mergeSuppliesHooks reports whether removing the hooks key would uncover hooks a merge key at the
// top level supplies. An emptied block then stays, as `hooks: {}`.
func (doc *hermesDocument) mergeSuppliesHooks() bool {
	if !doc.rootMerges {
		return false
	}
	text, err := doc.withHooks(nil)
	if err != nil {
		return true
	}
	var values map[string]interface{}
	if err := yaml.Unmarshal([]byte(text), &values); err != nil {
		return true
	}
	return values["hooks"] != nil
}

func isHermesInstalledAt(path string) bool {
	data, err := userfile.ReadFile(path)
	if err != nil {
		return false
	}
	installed, err := hermesHooksInstalled(data)
	return err == nil && installed
}

// hermesHooksInstalled reports whether config.yaml, read as Hermes reads it (aliases and merge keys
// resolved), runs a Beacon hook.
func hermesHooksInstalled(data []byte) (bool, error) {
	var config map[string]interface{}
	if err := yaml.Unmarshal(data, &config); err != nil {
		return false, err
	}
	hooks, _ := config["hooks"].(map[string]interface{})
	for _, list := range hooks {
		entries, _ := list.([]interface{})
		for _, entry := range entries {
			fields, _ := entry.(map[string]interface{})
			if command, ok := fields["command"].(string); ok && hookcmd.IsEndpointHook(command, "hermes") {
				return true, nil
			}
		}
	}
	return false, nil
}

// hermesConfigPath is the config.yaml a plain `hermes` reads: HERMES_HOME or the native root, then
// the active profile, as hermessession.HomeDir resolves it.
func hermesConfigPath(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir, err := hermessession.HomeDir(home)
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, "config.yaml"), nil
	case LevelProject:
		return "", fmt.Errorf("Hermes Agent endpoint hooks support user-level config only")
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}
