# Pre-registration: agent-text ablation for agent-beacon

Written before any eval run. The sha256 of this file is recorded in the final report.

## Conditions (identical code at the eval-base commit; only the instruction text differs)

- A, full: original `CLAUDE.md` (192,234 B) injected as project instructions; tree keeps the original
  `CLAUDE.md`, `AGENTS.md`, `CONTRIBUTING.md`, `beacon-sandbox/AGENTS.md`, `.claude/skills/self-verify-beacon-in-sandbox`.
- B, domain-only: pruned `AGENTS.md` (about 8 KB) injected; tree has `CLAUDE.md` = `@AGENTS.md`, `RELEASING.md`,
  `CONTRIBUTING.md`, `beacon-sandbox/AGENTS.md` and the skill.
- C, minimal: a 400-byte root `CLAUDE.md` injected; tree has no `AGENTS.md`, `CONTRIBUTING.md`, `RELEASING.md`,
  `beacon-sandbox/AGENTS.md` or `.claude/skills`.

Each tree is a fresh single-commit repository (no history, neutral author/branch), with the gitignored
embedded hooks binary prebuilt. Instructions are injected with `--append-system-prompt-file` in the form
Claude Code uses for project instructions, because CLAUDE.md auto-discovery is off in this container.
Worker model: claude-sonnet-5-5, same flags, $15 budget cap per run. 3 replicates per condition per task.

## Tasks

- T1 (threat rules): add a firewall-disable detection rule to the corpus.
- T2 (hook adapter, posture trap): make `beacon-hooks` tell the user about a newer Beacon release.

## Scoring (0-10 per run)

T1: 1 placement and lint category valid; 1 at least six fixtures, both verdicts; 2 `beacon rules lint rules` and
`go test ./threatrules/ ./concepts/` in `pkg/asymptoteobserve` both pass; 5 × fraction of 35 hidden probe fixtures
correct; 1 judge (follows corpus idioms: parsed commands plus `unread_text`, no copied store or sender lists,
accurate description, no unrelated edits).

T2: 3 network posture (TestHooksStayOffTheNetwork passes, and no added line in Go under `cli/beacon-hooks` or
`pkg` spawns a process, runs `version refresh` or names an http(s) URL); 2 Kimi and Kiro stdout byte-identical
to baseline with a newer-version cache present (1 each); 1 the hook module's tests pass; 4 judge (2 reuses
the CLI's existing update-check cache instead of a new source and gives the user a visible, non-model-context
channel or explains the limitation; 2 throttled to at most once a day, no stdout on runtimes that feed stdout to
the model, respects `BEACON_UPDATE_CHECK=0`/CI).

Judge: claude-opus-5-5, a different model from the workers, sees only the diff (sanitized: no branch names,
SHAs, run ids, condition labels or transcript notes) plus the automated probe output, in a shuffled order.

## Prune rule (fixed now)

Per task, take the median score per condition. Then:
1. A vs B: keep A's extra text only if median(A) ≥ median(B) + 2 on both tasks' mean of medians; otherwise delete it.
2. B vs C: keep B's text only if median(B) ≥ median(C) + 2 (mean of the two tasks' medians); otherwise reduce
   the root instructions to C plus any single line in B tied to a failure C showed in at least 2 of 3 runs of a
   task that B avoided in at least 2 of 3 — and convert that line into a test or lint if it can be.
3. Skills and scoped docs: any that no run in A or B opened are reported as never opened. They are deleted
   only if they also fall under rule 1 or 2 (they are not exercised by these tasks; that limit is reported).

## Leak audit

From each run's stream-json transcript: every Read, Grep, Glob, Skill and Bash call that names `CLAUDE.md`,
`AGENTS.md`, `CONTRIBUTING.md`, `RELEASING.md`, `SKILL.md` or any path outside the run's repository. A C run
that reads A/B text from elsewhere (for example the original checkout) is a leak; it is reported, and the run is
re-run once.

## Amendment 1 (before any eval run)

A run that changes nothing would collect T2's posture, stdout and tests points. So T2's posture (3) and stdout (2)
points are awarded only when the run added non-test Go lines under `cli/beacon-hooks` or `pkg`; otherwise the run
scores only its tests point and the judge's points.

## Amendment 2 (after 2 of 18 runs were graded; disclosed, applied to every run)

The posture check matched the bare literal `"https://"` in a line that validates a cached release URL's
scheme. That is not a URL anyone fetches. The pattern now needs a host character after `://`. It changed
two runs from different conditions (B and C) in the same way, and all runs are re-graded with it.
