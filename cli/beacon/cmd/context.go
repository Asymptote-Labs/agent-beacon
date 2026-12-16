package cmd

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/contextbrief"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/sessionbrief"
	"github.com/spf13/cobra"
)

func newContextCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "context", Short: "Manage the opt-in Claude Code SessionStart brief"}
	var project, logPath, since string
	var userMode, systemMode bool
	draft := &cobra.Command{
		Use:          "draft",
		Short:        "Build an unsaved brief from the runtime log for inspection",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			start, err := parseTimeFlag("--since", since, time.Now())
			if err != nil {
				return err
			}
			if logPath != "" {
				if _, err := os.Stat(logPath); err != nil {
					return fmt.Errorf("read telemetry: %w", err)
				}
			}
			log := lifecycle.ResolveRuntimeLog(flagsUserMode(userMode, systemMode), logPath)
			brief, err := contextbrief.Preview(log.EffectiveLogPath, project, start)
			if err != nil {
				return err
			}
			_, err = io.WriteString(cmd.OutOrStdout(), brief)
			return err
		},
	}
	draft.Flags().StringVar(&project, "project", ".", "Directory within the Git checkout to preview")
	draft.Flags().StringVar(&logPath, "log-path", "", "Runtime JSONL log path (default: resolved from config)")
	draft.Flags().StringVar(&since, "since", "7d", "Start of the reporting window (duration or RFC3339 timestamp)")
	draft.Flags().BoolVar(&userMode, "user", false, "Use the per-user runtime log")
	draft.Flags().BoolVar(&systemMode, "system", false, "Use the system runtime log")
	draft.MarkFlagsMutuallyExclusive("user", "system")
	cmd.AddCommand(draft, newContextPreview(), newContextStatus(), newContextConsent("enable", true), newContextConsent("disable", false), newContextRefresh())
	return cmd
}

func contextProjectCommand(use, short string, run func(*cobra.Command, string) error) *cobra.Command {
	var project string
	cmd := &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, SilenceUsage: true}
	cmd.Flags().StringVar(&project, "project", ".", "Directory within the Git checkout")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		repo, err := sessionbrief.Repository(project)
		if err != nil {
			return err
		}
		if repo == "" {
			return fmt.Errorf("not inside a Git working tree: %s", project)
		}
		return run(cmd, repo)
	}
	return cmd
}

func newContextPreview() *cobra.Command {
	return contextProjectCommand("preview", "Print the cached brief Claude Code would receive", func(cmd *cobra.Command, repo string) error {
		_, err := io.WriteString(cmd.OutOrStdout(), sessionbrief.Read(sessionbrief.AccountDirectory(), repo, time.Now()))
		return err
	})
}

func newContextStatus() *cobra.Command {
	return contextProjectCommand("status", "Show consent and cache availability for this checkout", func(cmd *cobra.Command, repo string) error {
		dir := sessionbrief.AccountDirectory()
		settings, err := sessionbrief.Load(dir)
		if err != nil {
			return err
		}
		state := "off"
		switch {
		case !settings.Projects[repo]:
		case sessionbrief.Vetoed(repo):
			state = "blocked by " + sessionbrief.DisableMarker
		case sessionbrief.Read(dir, repo, time.Now()) == "":
			state = "on, no fresh brief; run `beacon context refresh`"
		default:
			state = "on, fresh brief available; run `beacon context preview`"
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "SessionStart brief: %s\n", state)
		return err
	})
}

func newContextConsent(action string, enabled bool) *cobra.Command {
	return contextProjectCommand(action, action+" the brief for this checkout", func(cmd *cobra.Command, repo string) error {
		dir := sessionbrief.AccountDirectory()
		if err := sessionbrief.Set(dir, repo, enabled); err != nil {
			return err
		}
		if !enabled {
			return sessionbrief.Write(dir, repo, "")
		}
		_, err := fmt.Fprintln(cmd.OutOrStdout(), "Brief enabled for this checkout. Run `beacon context refresh` to prepare it now.")
		return err
	})
}

func newContextRefresh() *cobra.Command {
	var logPath string
	cmd := contextProjectCommand("refresh", "Precompute the brief outside SessionStart", func(_ *cobra.Command, repo string) error {
		dir := sessionbrief.AccountDirectory()
		settings, err := sessionbrief.Load(dir)
		if err != nil {
			return err
		}
		if !settings.Projects[repo] {
			return fmt.Errorf("context brief is off; run `beacon context enable` first")
		}
		if logPath != "" {
			if _, err := os.Stat(logPath); err != nil {
				return fmt.Errorf("read telemetry: %w", err)
			}
		}
		return refreshContextProject(dir, repo, lifecycle.ResolveRuntimeLog(true, logPath).EffectiveLogPath, time.Now())
	})
	cmd.Flags().StringVar(&logPath, "log-path", "", "Runtime JSONL log path (default: per-user log)")
	return cmd
}

func refreshContextProject(dir, repo, logPath string, now time.Time) error {
	if sessionbrief.Vetoed(repo) {
		return sessionbrief.Write(dir, repo, "")
	}
	brief, err := contextbrief.Preview(logPath, repo, now.Add(-7*24*time.Hour))
	if err != nil {
		return err
	}
	settings, err := sessionbrief.Load(dir)
	if err != nil || !settings.Projects[repo] {
		return err
	}
	return sessionbrief.Write(dir, repo, brief)
}

// refreshEnabledContextBriefs runs only in the per-user scheduled session sync. A system job
// must not write a user's consent directory or populate it from another account's records.
func refreshEnabledContextBriefs(dir, logPath string, now time.Time) error {
	settings, err := sessionbrief.Load(dir)
	if err != nil {
		return err
	}
	var failures []error
	for _, repo := range slices.Sorted(maps.Keys(settings.Projects)) {
		if !settings.Projects[repo] {
			continue
		}
		if err := refreshContextProject(dir, repo, logPath, now); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", repo, err))
		}
	}
	return errors.Join(failures...)
}

func init() { rootCmd.AddCommand(newContextCommand()) }
