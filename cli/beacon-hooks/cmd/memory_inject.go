package cmd

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/memoryinject"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/sessionbrief"
)

// memoryInjectTimeout is the longest a session start waits for its memory block. It takes about
// 10 ms; past the limit the session starts without one.
var memoryInjectTimeout = time.Second

// memoryInjectSettingsPath is where the setting is read from. Tests replace it.
var memoryInjectSettingsPath = memoryinject.Path

var sessionBriefDirectory = sessionbrief.AccountDirectory

// sessionStartResponse is a SessionStart hook's reply on Claude Code and Codex: the project's
// approved memory as additionalContext when the person turned that on with `beacon memory inject
// enable`, and the empty reply otherwise.
//
// These two runtimes document additionalContext on this event. Every other runtime keeps the empty
// reply: several paste a hook's stdout into the model's context, where Beacon prints nothing on
// purpose (hookStdoutIsConsumedAsAgentContext), so a runtime joins this list only by a decision made
// for it. platformFlag is the runtime the payload came from, so Cursor, Grok or Cortex Code running
// Beacon's Claude Code hook gets nothing.
func sessionStartResponse(logger *logging.Logger, input map[string]interface{}) map[string]interface{} {
	if platformFlag != "claude" && platformFlag != "codex" {
		return emptyResponse
	}
	// A resumed or forked conversation already holds the block from when it began.
	source := getFirstStr(input, "source")
	if source == "resume" || source == "fork" {
		return emptyResponse
	}
	cwd := resolveCwd(input, platformFlag)
	if platformFlag == "claude" && (source == "startup" || source == "clear") {
		if brief := sessionbrief.Read(sessionBriefDirectory(), cwd, time.Now()); brief != "" {
			return additionalContext(brief)
		}
	}
	block, err := memoryBlock(cwd)
	if err != nil {
		logger.Warn("Project memory was not added to the session", "error", err.Error())
	}
	if err != nil || block == "" {
		return emptyResponse
	}
	return additionalContext(block)
}

func additionalContext(text string) map[string]interface{} {
	return map[string]interface{}{
		"hookSpecificOutput": map[string]interface{}{
			"hookEventName":     "SessionStart",
			"additionalContext": text,
		},
	}
}

// memoryBlock asks the beacon CLI for the block of the project at cwd. Where injection was never
// turned on that costs one failed read and starts nothing.
func memoryBlock(cwd string) (string, error) {
	if !filepath.IsAbs(cwd) {
		return "", nil
	}
	settings, err := memoryinject.Load(memoryInjectSettingsPath())
	if err != nil || !settings.AnyEnabled() {
		return "", err
	}
	if !filepath.IsAbs(settings.CLI) {
		return "", errors.New("the memory injection setting names no beacon executable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), memoryInjectTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, settings.CLI, "memory", "inject", "render", "--", cwd)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.WaitDelay = 100 * time.Millisecond
	if err := cmd.Run(); err != nil {
		return "", err
	}
	if stdout.Len() > memoryinject.MaxBlockBytes {
		return "", errors.New("the memory block is larger than its limit")
	}
	block := stdout.String()
	if block != "" && !strings.HasPrefix(block, memoryinject.BlockHeader) {
		// Not a block render wrote: the beacon at the recorded path may predate the command, and
		// cobra answers an unknown subcommand with help text and exit code 0.
		return "", errors.New("the beacon executable did not print a memory block; run `beacon memory inject enable` again with the current beacon")
	}
	return block, nil
}
