package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/memoryinject"
)

// `beacon memory inject` turns on adding approved memory to new sessions. The SessionStart hook
// does the adding: when the setting is on it runs the hidden `render` command here, because hook
// binaries carry no SQLite driver and start on every tool call.

var memoryInjectCmd = &cobra.Command{
	Use:   "inject",
	Short: "Add approved project memory to new Claude Code and Codex sessions (off by default)",
	Long: `Add a short list of the project's approved memories to each new session's context.

Off by default. When it is on, Beacon's SessionStart hook for Claude Code and Codex CLI adds the
title, kind and applicability of the project's latest approved memories, at most 20 and 4 KiB, and
says how to read one in full. It reads the local memory store only.`,
}

var memoryInjectEnableCmd = &cobra.Command{
	Use:          "enable",
	Short:        "Turn memory injection on for every project, or for one with --project",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         func(cmd *cobra.Command, _ []string) error { return runMemoryInjectSet(cmd, true) },
}

var memoryInjectDisableCmd = &cobra.Command{
	Use:          "disable",
	Short:        "Turn memory injection off everywhere, or for one project with --project",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         func(cmd *cobra.Command, _ []string) error { return runMemoryInjectSet(cmd, false) },
}

var memoryInjectStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show whether memory injection is on and what a session started here gets",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runMemoryInjectStatus,
}

var memoryInjectRenderCmd = &cobra.Command{
	Use:          "render <directory>",
	Short:        "Print the block for a session started in a directory (run by the SessionStart hook)",
	Args:         cobra.ExactArgs(1),
	Hidden:       true,
	SilenceUsage: true,
	RunE:         runMemoryInjectRender,
}

func init() {
	memoryCmd.AddCommand(memoryInjectCmd)
	memoryInjectCmd.AddCommand(memoryInjectEnableCmd, memoryInjectDisableCmd, memoryInjectStatusCmd, memoryInjectRenderCmd)
	for _, c := range []*cobra.Command{memoryInjectEnableCmd, memoryInjectDisableCmd, memoryInjectStatusCmd} {
		c.Flags().BoolVar(&memoryOpts.jsonOutput, "json", false, "Print machine-readable JSON")
	}
	memoryInjectEnableCmd.Flags().BoolVar(&memoryOpts.userMode, "user", true, "Read the per-user memory store (the default on the first enable; later ones keep the store set before)")
	memoryInjectEnableCmd.Flags().BoolVar(&memoryOpts.systemMode, "system", false, "Read the system memory store")
	memoryInjectEnableCmd.Flags().StringVar(&memoryOpts.logPath, "log-path", "", "Runtime JSONL log path whose memory store to read")
	memoryInjectEnableCmd.Flags().StringVar(&memoryOpts.projectPath, "project", "", "Turn it on only for the project at this path")
	memoryInjectDisableCmd.Flags().StringVar(&memoryOpts.projectPath, "project", "", "Turn it off only for the project at this path")
	memoryInjectStatusCmd.Flags().StringVar(&memoryOpts.projectPath, "project", "", "Project path to report on (defaults to the current directory)")
}

// memoryInjectStatus is what enable, disable and status report about one project.
type memoryInjectStatus struct {
	Enabled     bool     `json:"enabled"`
	AllProjects bool     `json:"all_projects"`
	ProjectID   string   `json:"project_id"`
	ProjectPath string   `json:"project_path"`
	Store       string   `json:"store,omitempty"`
	HookedInto  []string `json:"hooked_into"`
	Listed      int      `json:"memories_listed"`
	Block       string   `json:"block,omitempty"`
}

func runMemoryInjectSet(cmd *cobra.Command, on bool) error {
	path := memoryinject.Path()
	if path == "" {
		return errors.New("this account has no home directory to keep the setting in")
	}
	settings, err := memoryinject.Load(path)
	if err != nil && (on || memoryOpts.projectPath != "") {
		return fmt.Errorf("read %s: %w (run `beacon memory inject disable` to start over)", path, err)
	}
	switch {
	case memoryOpts.projectPath != "":
		project, err := learning.ResolveProject(memoryOpts.projectPath)
		if err != nil {
			return err
		}
		if settings.Projects == nil {
			settings.Projects = map[string]memoryinject.Project{}
		}
		settings.Projects[project.ID] = memoryinject.Project{Path: project.Path, Enabled: on}
	case on:
		settings.AllProjects = true
	default:
		// Off everywhere is the state before the first enable: no file.
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return printMemoryInjectStatus(cmd)
	}
	if on {
		settings.CLI = beaconExecutable()
		// Store is one setting for every project. An enable sets it the first time, and later only
		// when a flag names the store, so `enable --project .` after `enable --system` does not
		// quietly point every project at the user store.
		if settings.Store == "" || memoryInjectStoreNamed(cmd) {
			if settings.Store, err = filepath.Abs(memoryStore().Path()); err != nil {
				return err
			}
		}
	}
	if err := memoryinject.Save(path, settings); err != nil {
		return err
	}
	return printMemoryInjectStatus(cmd)
}

// memoryInjectStoreNamed reports whether the command line chose the memory store.
func memoryInjectStoreNamed(cmd *cobra.Command) bool {
	for _, name := range []string{"user", "system", "log-path"} {
		if f := cmd.Flags().Lookup(name); f != nil && f.Changed {
			return true
		}
	}
	return false
}

func runMemoryInjectStatus(cmd *cobra.Command, _ []string) error {
	return printMemoryInjectStatus(cmd)
}

func printMemoryInjectStatus(cmd *cobra.Command) error {
	settings, err := memoryinject.Load(memoryinject.Path())
	if err != nil {
		return fmt.Errorf("read %s: %w", memoryinject.Path(), err)
	}
	project, err := learning.ResolveProject(memoryOpts.projectPath)
	if err != nil {
		return err
	}
	status := memoryInjectStatus{
		Enabled:     settings.Enabled(project.ID),
		AllProjects: settings.AllProjects,
		ProjectID:   project.ID,
		ProjectPath: project.Path,
		Store:       settings.Store,
		HookedInto:  memoryInjectHookedInto(),
	}
	if status.Enabled {
		status.Block, status.Listed, err = learning.Open(settings.Store).SessionStartBlock(project.ID)
		if err != nil {
			return err
		}
	}
	out := cmd.OutOrStdout()
	if memoryOpts.jsonOutput {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(status)
	}
	printMemoryInjectText(out, settings, status)
	return nil
}

func printMemoryInjectText(out io.Writer, settings memoryinject.Settings, status memoryInjectStatus) {
	onOff := map[bool]string{true: "on", false: "off"}
	fmt.Fprintf(out, "Memory injection: %s for %s\n", onOff[status.Enabled], status.ProjectPath)
	fmt.Fprintf(out, "Other projects:   %s\n", onOff[status.AllProjects])
	for _, id := range slices.Sorted(maps.Keys(settings.Projects)) {
		if p := settings.Projects[id]; id != status.ProjectID {
			fmt.Fprintf(out, "  %-3s %s\n", onOff[p.Enabled], p.Path)
		}
	}
	if !status.Enabled {
		return
	}
	fmt.Fprintf(out, "Memory store:     %s\n", status.Store)
	if len(status.HookedInto) == 0 {
		fmt.Fprintln(out, "Beacon's hooks are not installed for Claude Code or Codex CLI, so no session gets it yet: run `beacon endpoint install`.")
	} else {
		fmt.Fprintf(out, "Added by:         the SessionStart hook in %s\n", strings.Join(status.HookedInto, " and "))
	}
	if status.Block == "" {
		fmt.Fprintln(out, "This project has no approved memory yet, so nothing is added.")
		return
	}
	fmt.Fprintf(out, "\nA session started here gets %d memories (%d bytes):\n\n%s", status.Listed, len(status.Block), status.Block)
}

// memoryInjectHookedInto names the runtimes whose Beacon SessionStart hook can add the block.
var memoryInjectHookedInto = func() []string {
	names := []string{}
	for _, level := range []hooks.Level{hooks.LevelUser, hooks.LevelProject} {
		if hooks.IsClaudeInstalled(hooks.ClaudeOptions{Level: level}) && !slices.Contains(names, "Claude Code") {
			names = append(names, "Claude Code")
		}
		if hooks.IsCodexInstalled(hooks.CodexOptions{Level: level}) && !slices.Contains(names, "Codex CLI") {
			names = append(names, "Codex CLI")
		}
	}
	return names
}

// runMemoryInjectRender prints the block the hook adds, or nothing when injection is off for the
// project. Everything it reads is named by the account's settings file, never by the environment.
func runMemoryInjectRender(cmd *cobra.Command, args []string) error {
	settings, err := memoryinject.Load(memoryinject.Path())
	if err != nil || !settings.AnyEnabled() {
		return err
	}
	project, err := learning.ResolveProject(args[0])
	if err != nil || !settings.Enabled(project.ID) {
		return err
	}
	block, _, err := learning.Open(settings.Store).SessionStartBlock(project.ID)
	if err != nil {
		return err
	}
	_, err = io.WriteString(cmd.OutOrStdout(), block)
	return err
}
