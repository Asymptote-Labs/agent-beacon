package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const tailDefaultPollInterval = 250 * time.Millisecond

var tailOpts struct {
	userMode   bool
	systemMode bool
	logPath    string
	since      string
	harness    string
	project    string
	session    string
	action     string
	failures   bool
	content    bool
	jsonOutput bool
}

var tailCmd = &cobra.Command{
	Use:          "tail",
	Short:        "Follow agent activity across local runtimes",
	SilenceUsage: true,
	RunE:         runTail,
}

type tailOptions struct {
	path         string
	since        time.Time
	harness      string
	project      string
	session      string
	action       string
	failures     bool
	content      bool
	jsonOutput   bool
	color        bool
	width        int
	pollInterval time.Duration
	wait         func(context.Context, time.Duration) error
	beforeReplay func()
	// afterRead runs between a read and the rotation check, where a writer can append and rotate.
	afterRead func()
}

type tailRecord struct {
	event schema.Event
	raw   []byte
}

func runTail(cmd *cobra.Command, args []string) error {
	if tailOpts.action != "" {
		if _, err := path.Match(tailOpts.action, ""); err != nil {
			return fmt.Errorf("invalid --action glob %q: %w", tailOpts.action, err)
		}
	}
	since, err := parseTimeFlag("--since", tailOpts.since, time.Now())
	if err != nil {
		return err
	}
	userMode := flagsUserMode(tailOpts.userMode, tailOpts.systemMode)
	runtimeLog := lifecycle.ResolveRuntimeLog(userMode, tailOpts.logPath)
	if runtimeLog.Warning != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", runtimeLog.Warning)
	}
	project, err := tailProjectFilter(tailOpts.project)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
	defer stop()
	opts := tailOptions{
		path:         runtimeLog.EffectiveLogPath,
		since:        since,
		harness:      asymptoteobserve.NormalizeHarnessName(tailOpts.harness),
		project:      project,
		session:      strings.TrimSpace(tailOpts.session),
		action:       strings.TrimSpace(tailOpts.action),
		failures:     tailOpts.failures,
		content:      tailOpts.content,
		jsonOutput:   tailOpts.jsonOutput,
		color:        !tailOpts.jsonOutput && shouldUseColor(cmd.OutOrStdout()),
		width:        terminalWidth(cmd.OutOrStdout()),
		pollInterval: tailDefaultPollInterval,
		wait:         tailPollWait,
	}
	return followTail(ctx, cmd.OutOrStdout(), opts)
}

// tailProjectFilter resolves a --project/--cwd value that looks like a path (it has a separator or
// is . or ..) to a clean absolute directory, as `beacon share --cwd` does, so `.`, `../repo` and a
// tab-completed trailing slash match. A bare name is kept and matched against project base names.
func tailProjectFilter(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || (value != "." && value != ".." && !strings.ContainsAny(value, `/\`)) {
		return value, nil
	}
	abs, err := filepath.Abs(value)
	if err != nil {
		return "", fmt.Errorf("resolve --project %s: %w", value, err)
	}
	return filepath.Clean(abs), nil
}

func tailPollWait(ctx context.Context, interval time.Duration) error {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func followTail(ctx context.Context, out io.Writer, opts tailOptions) error {
	return followLogStream(ctx, opts, func(record tailRecord) error {
		return emitTail(out, opts, record)
	}, nil)
}

// followLogStream follows the runtime JSONL log at opts.path (with optional --since replay,
// rotation, and copy-in-place handling), invoking onRecord for every parsed event and onTick
// after each poll pass. Both `beacon tail` and `beacon notify watch` share this follower.
func followLogStream(ctx context.Context, opts tailOptions, onRecord func(tailRecord) error, onTick func(context.Context) error) error {
	if opts.pollInterval <= 0 {
		opts.pollInterval = tailDefaultPollInterval
	}
	if opts.wait == nil {
		opts.wait = tailPollWait
	}
	var current *tailFile
	firstOpen := true
	if !opts.since.IsZero() {
		// Pin the active file and its current end before replay. Events appended while the replay
		// runs are then read by the follow pass, rather than falling into the gap between two opens.
		var activeLimit int64 = -1
		opened, err := openTailFile(opts.path, true)
		if err == nil {
			current, firstOpen = opened, false
			activeLimit, _ = current.file.Seek(0, io.SeekCurrent)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return tailReadError(opts.path, err)
		}
		if opts.beforeReplay != nil {
			opts.beforeReplay()
		}
		if err := replayLogStream(ctx, opts, current, activeLimit, onRecord); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return tailReadError(opts.path, err)
		}
		// If the active log did not exist during replay, the first file that appears
		// contains events written after tail started and must be read from byte zero.
		firstOpen = false
	}

	defer func() {
		if current != nil {
			_ = current.file.Close()
		}
	}()
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		if current == nil {
			startAtEnd := firstOpen
			opened, err := openTailFile(opts.path, startAtEnd)
			firstOpen = false
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return tailReadError(opts.path, err)
			}
			current = opened
		}
		if current != nil {
			if err := current.readNew(ctx, onRecord); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return tailReadError(opts.path, err)
			}
			if opts.afterRead != nil {
				opts.afterRead()
			}
			change, err := current.replaced(opts.path)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return tailReadError(opts.path, err)
			}
			if change != tailFileSame {
				// The writer may have appended to the old file after the read above and before the
				// rename; nothing writes to it now, so one more read takes every remaining line.
				if err := current.readNew(ctx, onRecord); err != nil {
					if ctx.Err() != nil {
						return nil
					}
					return tailReadError(opts.path, err)
				}
				offset, _ := current.file.Seek(0, io.SeekCurrent)
				_ = current.file.Close()
				current = nil
				if change == tailFileCopied {
					// Restricting or sharing a system log swaps in a copy with the same content:
					// carry on from the same place instead of printing the whole log again.
					current, err = openTailFileAt(opts.path, offset)
					if err != nil && !errors.Is(err, fs.ErrNotExist) {
						return tailReadError(opts.path, err)
					}
				}
			}
		}
		if onTick != nil {
			if err := onTick(ctx); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
		}
		if err := opts.wait(ctx, opts.pollInterval); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			return err
		}
	}
}

func tailReadError(logPath string, err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("cannot read Beacon runtime log %s: permission denied\nAccounts that read a restricted system log need to be in the beacon-log group: %s", logPath, addToGroupHint("<account>"))
	}
	return fmt.Errorf("read Beacon runtime log %s: %w", logPath, err)
}

func replayLogStream(ctx context.Context, opts tailOptions, active *tailFile, activeLimit int64, onRecord func(tailRecord) error) error {
	paths := writer.LocalViewLogPaths(opts.path)
	var activeInfo fs.FileInfo
	if active != nil {
		var err error
		activeInfo, err = active.file.Stat()
		if err != nil {
			return err
		}
	}
	replay := func(reader io.Reader) error {
		return scanTailLines(ctx, reader, func(record tailRecord) error {
			when, parseErr := asymptoteobserve.ParseTimestamp(record.event.Timestamp)
			if parseErr != nil || when.Before(opts.since) {
				return nil
			}
			return onRecord(record)
		})
	}
	// The pinned active segment is replayed separately below. Never reopen paths[0]:
	// rotation may have replaced it since the descriptor was pinned.
	for i := len(paths) - 1; i >= 1; i-- {
		file, err := openTailLogFile(paths[i])
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return err
		}
		if activeInfo != nil {
			info, statErr := file.Stat()
			if statErr != nil {
				_ = file.Close()
				return statErr
			}
			if os.SameFile(activeInfo, info) {
				_ = file.Close()
				continue
			}
		}
		err = replay(file)
		_ = file.Close()
		if err != nil {
			return err
		}
	}
	if active != nil && activeLimit >= 0 {
		if _, err := active.file.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := replay(io.LimitReader(active.file, activeLimit)); err != nil {
			return err
		}
	}
	return nil
}

type tailFile struct {
	file *os.File
	head string
}

func openTailFile(logPath string, end bool) (*tailFile, error) {
	file, err := openTailLogFile(logPath)
	if err != nil {
		return nil, err
	}
	head, err := tailFileHead(file)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if end {
		if _, err := seekTailBoundary(file); err != nil {
			_ = file.Close()
			return nil, err
		}
	} else if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, err
	}
	return &tailFile{file: file, head: head}, nil
}

// openTailFileAt opens the log at offset, or from the start when it is now shorter than that.
func openTailFileAt(logPath string, offset int64) (*tailFile, error) {
	opened, err := openTailFile(logPath, false)
	if err != nil {
		return nil, err
	}
	if info, err := opened.file.Stat(); err == nil && info.Size() >= offset {
		if _, err := opened.file.Seek(offset, io.SeekStart); err != nil {
			_ = opened.file.Close()
			return nil, err
		}
	}
	return opened, nil
}

// seekTailBoundary positions file after its last complete line. A writer can be between the JSON
// bytes and newline when tail starts; beginning after that fragment would permanently lose it.
func seekTailBoundary(file *os.File) (int64, error) {
	end, err := file.Seek(0, io.SeekEnd)
	if err != nil || end == 0 {
		return end, err
	}
	const blockSize = int64(64 * 1024)
	buffer := make([]byte, blockSize)
	for cursor := end; cursor > 0; {
		start := cursor - blockSize
		if start < 0 {
			start = 0
		}
		n, readErr := file.ReadAt(buffer[:cursor-start], start)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return 0, readErr
		}
		if index := bytes.LastIndexByte(buffer[:n], '\n'); index >= 0 {
			boundary := start + int64(index) + 1
			_, err = file.Seek(boundary, io.SeekStart)
			return boundary, err
		}
		cursor = start
	}
	_, err = file.Seek(0, io.SeekStart)
	return 0, err
}

func (t *tailFile) readNew(ctx context.Context, fn func(tailRecord) error) error {
	return scanTailLines(ctx, t.file, fn)
}

// scanTailLines stops at the first line after ctx is done, so Ctrl-C interrupts a long replay or
// the first read of a large log rather than waiting for it to finish.
func scanTailLines(ctx context.Context, reader io.Reader, fn func(tailRecord) error) error {
	buffered := bufio.NewReader(reader)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := buffered.ReadBytes('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				if seeker, ok := reader.(io.Seeker); ok && len(line) > 0 {
					_, _ = seeker.Seek(-int64(len(line)), io.SeekCurrent)
				}
				return nil
			}
			return err
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var event schema.Event
		if json.Unmarshal(line, &event) != nil {
			continue
		}
		if err := fn(tailRecord{event: event, raw: append([]byte(nil), line...)}); err != nil {
			return err
		}
	}
}

// tailFileChange is what replaced found at the log's path.
type tailFileChange int

const (
	tailFileSame    tailFileChange = iota
	tailFileRotated                // a new log: read it from the start
	tailFileCopied                 // a same-content copy (access changed): read on from the same offset
)

func (t *tailFile) replaced(logPath string) (tailFileChange, error) {
	file, err := openTailLogFile(logPath)
	if err != nil {
		return tailFileSame, err
	}
	defer file.Close()
	head, err := tailFileHead(file)
	if err != nil {
		return tailFileSame, err
	}
	oldInfo, oldErr := t.file.Stat()
	newInfo, newErr := file.Stat()
	if oldErr != nil {
		return tailFileSame, oldErr
	}
	if newErr != nil {
		return tailFileSame, newErr
	}
	if head != "" && t.head != "" && head != t.head {
		return tailFileRotated, nil
	}
	if !os.SameFile(oldInfo, newInfo) {
		// Rotation always starts a new, empty or different file. The same first line in a
		// different file is the copy RestrictSystemLog (or sharing it again) swaps in.
		if head != "" && head == t.head {
			return tailFileCopied, nil
		}
		return tailFileRotated, nil
	}
	if t.head == "" {
		t.head = head
	}
	return tailFileSame, nil
}

func tailFileHead(file *os.File) (string, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(file).ReadBytes('\n')
	if errors.Is(err, io.EOF) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if len(line) == 0 {
		return "", nil
	}
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:16]), nil
}

func emitTail(out io.Writer, opts tailOptions, record tailRecord) error {
	if !tailMatches(record.event, opts) {
		return nil
	}
	if opts.jsonOutput {
		_, err := fmt.Fprintf(out, "%s\n", record.raw)
		return err
	}
	_, err := fmt.Fprintln(out, renderTailLine(record.event, opts))
	return err
}

func tailMatches(event schema.Event, opts tailOptions) bool {
	if opts.harness != "" && !strings.EqualFold(asymptoteobserve.NormalizeHarnessName(event.Harness.Name), opts.harness) {
		return false
	}
	if opts.project != "" && !tailProjectMatches(event, opts.project) {
		return false
	}
	if opts.session != "" && (event.Session == nil || event.Session.ID != opts.session) {
		return false
	}
	if opts.action != "" {
		matched, _ := path.Match(opts.action, event.Event.Action)
		if !matched {
			return false
		}
	}
	return !opts.failures || tailFailure(event)
}

func tailFailure(event schema.Event) bool {
	kind := ""
	if action := asymptoteobserve.LineAction(event); action.Valid() {
		kind = action.Kind
	}
	if asymptoteobserve.Outcome(kind, []schema.Event{event}) == asymptoteobserve.OutcomeFailed {
		return true
	}
	if strings.HasPrefix(event.Event.Action, "approval.") {
		switch strings.TrimPrefix(event.Event.Action, "approval.") {
		case "denied", "rejected", "blocked", "declined":
			return true
		}
	}
	if event.Approval != nil {
		switch strings.ToLower(event.Approval.Decision) {
		case "deny", "denied", "reject", "rejected", "block", "blocked", "decline", "declined":
			return true
		}
	}
	return false
}

func tailProjectMatches(event schema.Event, want string) bool {
	wantPath := portableClean(want)
	for _, candidate := range tailProjectCandidates(event) {
		if candidate == "" {
			continue
		}
		if strings.EqualFold(portableClean(candidate), wantPath) || strings.EqualFold(portableBase(candidate), want) {
			return true
		}
	}
	return false
}

// portableClean is value as a clean forward-slash path, so a Windows path recorded with
// backslashes or a trailing separator compares equal to the same directory written either way.
func portableClean(value string) string {
	value = strings.ReplaceAll(strings.TrimSpace(value), "\\", "/")
	if value == "" {
		return ""
	}
	return path.Clean(value)
}

func tailProjectCandidates(event schema.Event) []string {
	var candidates []string
	if event.Session != nil {
		candidates = append(candidates, event.Session.WorkingDirectory)
	}
	candidates = append(candidates, event.Repository)
	if event.Run != nil {
		candidates = append(candidates, event.Run.Repository)
	}
	return candidates
}

func tailProject(event schema.Event) string {
	for _, candidate := range tailProjectCandidates(event) {
		if base := portableBase(candidate); base != "" && base != "." {
			return base
		}
	}
	return "-"
}

func portableBase(value string) string {
	value = strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(value), "\\", "/"), "/")
	if value == "" {
		return ""
	}
	return path.Base(value)
}

func renderTailLine(event schema.Event, opts tailOptions) string {
	when := event.Timestamp
	if parsed, err := asymptoteobserve.ParseTimestamp(event.Timestamp); err == nil {
		when = parsed.Local().Format("15:04:05")
	}
	when = termLine(when, 4096)
	harness := termLine(orDash(event.Harness.Name), 4096)
	project := termLine(tailProject(event), 4096)
	summary := termLine(tailSummary(event, opts.content), 4096)
	highlight := opts.color && event.Event.Action == "approval.requested"
	harnessField := harness
	if opts.color {
		harnessField = tailHarnessColor(harness) + harness + resetColor
		if highlight {
			// resetColor clears the whole style, so the highlight is put back for the rest of the line.
			harnessField += boldColor + beaconOrange
		}
	}
	line := when + " " + harnessField + " " + project + " " + summary
	if opts.width > 0 {
		line = ansi.Truncate(line, opts.width, "…")
	} else {
		line = ansi.Truncate(line, 4096, "…")
	}
	if !opts.color {
		return line
	}
	if highlight {
		line = boldColor + beaconOrange + line + resetColor
	}
	return line
}

func tailSummary(event schema.Event, content bool) string {
	action := event.Event.Action
	switch {
	case action == "approval.requested":
		target := ""
		if event.Tool != nil {
			target = event.Tool.Name
		}
		if event.Command != nil && event.Command.Command != "" {
			target = event.Command.Command
		}
		return strings.TrimSpace("? approval requested: " + target)
	case action == "command.executed":
		command := ""
		if event.Command != nil {
			command, _, _ = strings.Cut(event.Command.Command, "\n")
			command = termLine(command, 4096)
		}
		parts := []string{"$ " + command}
		if event.Command != nil && event.Command.ExitCode != nil {
			parts = append(parts, fmt.Sprintf("exit %d", *event.Command.ExitCode))
		}
		if event.Command != nil && event.Command.DurationMS > 0 {
			parts = append(parts, (time.Duration(event.Command.DurationMS) * time.Millisecond).String())
		}
		return strings.Join(parts, "   ") + tailFailedSuffix(event)
	case strings.HasPrefix(action, "file."):
		verb, filePath := strings.TrimPrefix(action, "file."), ""
		if event.File != nil {
			if event.File.Operation != "" {
				verb = event.File.Operation
			}
			filePath = event.File.Path
		}
		summary := strings.TrimSpace(verb + "  " + filePath)
		if event.File != nil {
			if added, removed := tailDiffCounts(event.File.Diff); added > 0 || removed > 0 {
				summary += fmt.Sprintf("   +%d −%d", added, removed)
			}
		}
		return summary
	case action == "mcp.tool_invoked":
		var name string
		if event.MCP != nil {
			name = strings.Trim(strings.TrimSpace(event.MCP.Server)+"."+strings.TrimSpace(event.MCP.Tool), ".")
		}
		if name == "" && event.Tool != nil {
			name = event.Tool.Name
		}
		return strings.TrimSpace("mcp   " + name + tailFailedSuffix(event))
	case strings.HasPrefix(action, "tool."):
		name := ""
		if event.Tool != nil {
			name = event.Tool.Name
		}
		if name == "" && event.MCP != nil {
			name = strings.Trim(strings.TrimSpace(event.MCP.Server)+"."+strings.TrimSpace(event.MCP.Tool), ".")
		}
		if name == "" && event.Command != nil {
			name = event.Command.Command
		}
		if name == "" && event.File != nil {
			name = event.File.Path
		}
		return strings.TrimSpace("tool  " + name + tailFailedSuffix(event))
	case action == "prompt.submitted":
		if content {
			text := event.Message
			if event.Prompt != nil && event.Prompt.Text != "" {
				text = event.Prompt.Text
			}
			return "prompt  " + termLine(text, 80)
		}
		return action
	case asymptoteobserve.TraceEventType(event) == "agent_message":
		// Every harness's reply (agent.message, assistant.message, agent.response and OpenCode's
		// agent.response.completed). The text is the retained output only, never the event's
		// message, which is a label such as "OpenCode assistant response completed".
		if content {
			if text := asymptoteobserve.RetainedOutputText(event.GenAI, asymptoteobserve.GenAIPartTypeText); text != "" {
				return "response  " + termLine(text, 80)
			}
		}
		return action
	default:
		return action
	}
}

func tailFailedSuffix(event schema.Event) string {
	if tailFailure(event) {
		return "   failed"
	}
	return ""
}

func tailDiffCounts(diff string) (added, removed int) {
	inHunk := false
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "@@") {
			inHunk = true
			continue
		}
		if !inHunk {
			continue
		}
		switch {
		case strings.HasPrefix(line, "+"):
			added++
		case strings.HasPrefix(line, "-"):
			removed++
		}
	}
	return added, removed
}

func tailHarnessColor(harness string) string {
	colors := [...]string{"\x1b[38;5;39m", "\x1b[38;5;42m", "\x1b[38;5;75m", "\x1b[38;5;141m", "\x1b[38;5;208m", "\x1b[38;5;213m"}
	var sum uint32
	for _, r := range harness {
		sum = sum*33 + uint32(r)
	}
	return colors[sum%uint32(len(colors))]
}

func init() {
	tailCmd.Flags().BoolVar(&tailOpts.userMode, "user", true, "Use per-user endpoint paths")
	tailCmd.Flags().BoolVar(&tailOpts.systemMode, "system", false, "Use system endpoint paths")
	tailCmd.Flags().StringVar(&tailOpts.logPath, "log-path", "", "Runtime JSONL log path (default: resolved from config)")
	tailCmd.Flags().StringVar(&tailOpts.since, "since", "", "Replay events since a duration, date, or RFC3339 timestamp before following")
	tailCmd.Flags().StringVar(&tailOpts.harness, "harness", "", "Only show events from this harness")
	tailCmd.Flags().StringVar(&tailOpts.project, "project", "", "Only show events from this project name or working directory")
	tailCmd.Flags().StringVar(&tailOpts.project, "cwd", "", "Alias for --project")
	tailCmd.Flags().StringVar(&tailOpts.session, "session", "", "Only show events from this session id")
	tailCmd.Flags().StringVar(&tailOpts.action, "action", "", "Only show event actions matching this glob")
	tailCmd.Flags().BoolVar(&tailOpts.failures, "failures", false, "Only show failed tools, non-zero commands, and denied approvals")
	tailCmd.Flags().BoolVar(&tailOpts.content, "content", false, "Show prompt and response text in the line output (hidden by default; --json always includes it)")
	tailCmd.Flags().BoolVar(&tailOpts.jsonOutput, "json", false, "Output each raw event as one JSON line, including prompt and response text")
	rootCmd.AddCommand(tailCmd)
}
