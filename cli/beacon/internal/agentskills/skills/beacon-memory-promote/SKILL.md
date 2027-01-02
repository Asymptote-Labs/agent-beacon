---
name: beacon-memory-promote
description: Install approved Beacon project memory as an Agent Skill in the repository (.agents/skills/<slug>/SKILL.md), so every skill-capable harness loads the lesson automatically without a memory lookup. Use when the user asks to "make this a skill", "promote", "install", or "share" an approved Beacon memory, or wants the team's agents to always follow a learned workflow or convention.
license: MIT
compatibility: Requires the Beacon CLI (beacon) on PATH for local memory, or a Beacon Cloud MCP connection (beacon-managed) for memory approved there. Writes files inside the current project.
metadata:
  author: asymptote-labs
  homepage: https://docs.beacon.sh/cli/memory
  version: "0.1.0"
---

# Beacon memory promote: memory to skill

Approved memory is recalled on demand. A **skill** is loaded by the harness itself
whenever its description matches the task, and when it is committed to the repository it
reaches every teammate and every harness that reads `.agents/skills` (Codex, Cursor,
Gemini CLI, GitHub Copilot, OpenCode, Amp, goose, and others; Claude Code reads
`.claude/skills`).

Promote only what earns that. Each installed skill adds to what every agent considers on
every task.

## What to promote

Good candidates:

- `workflow` and `convention` memories that apply to many tasks in this repository.
- A `debugging_pattern` for a failure that keeps recurring.

Leave in memory, where recall finds them when needed:

- One-off gotchas tied to a single file or incident.
- Anything that duplicates the repository's CLAUDE.md, AGENTS.md, or contributing docs.
  Suggest editing those docs instead.

## Memory approved through Beacon Cloud

Memory approved through Beacon Cloud MCP is promoted with `beacon_memory_skill`, which
returns the same `SKILL.md` that `beacon memory skills install` writes, plus the path to
write it at. Beacon Cloud cannot write into the repository, so you write the file:

1. Find the memory with `beacon_memory_search` and read it with `beacon_memory_get`.
2. Call `beacon_memory_skill` with its `memory_id`, and check the returned `content` with
   the user as in Step 2. `beacon memory edit` changes only local memory: if the
   description is vague, the fix on this path is a sharper lesson approved through
   `beacon-memory-distill` that supersedes this memory, then promote that one.
3. After the user confirms, write `content` to the returned `path`
   (`.agents/skills/<slug>/SKILL.md`) in the repository. If a file is already there, show
   the difference and ask before replacing it. For Claude Code, offer the same link as in
   Step 3.
4. Hand off as in Step 5.

For local memory, follow the steps below.

## Step 1: choose the memory

```bash
beacon memory list --limit 25
beacon memory show <memory-id> --json
```

The skill commands take the **candidate** ID, which is the `candidate_id` field of the
memory.

## Step 2: preview

```bash
beacon memory skills preview <candidate-id> --project <repository-root>
```

Pass `--project` with the root of the repository the user is working in, rather than relying
on the path the memory's trace recorded. The preview prints the skill, then (on standard
error) the file `install` will write. Check the preview with the user:

- The destination: show the user the full path and confirm it is the repository they mean.

- The `description` is the title plus the memory's applicability. It decides when a
  harness loads the skill, so it must name the trigger (a command, path, or error). If it
  is vague, the fix is a better memory: draft a sharper title and applicability with the
  user and, once they confirm that exact text, write it as the memory's next version with
  `beacon memory edit <memory-id> --title "<title>" --applicability "<when>" --reason "<why>" --yes`
  and preview again. `edit` asks on a terminal and refuses without one unless `--yes` is
  given; `--yes` states that the user approved the new text, so pass it only after they did. This is for local memory; memory approved through Beacon Cloud is
  handled as in [Memory approved through Beacon Cloud](#memory-approved-through-beacon-cloud).
- The body must hold no secrets, hostnames, or personal details. It is about to become a
  file that is likely to be committed.

## Step 3: install, after the user confirms

```bash
beacon memory skills install <candidate-id> --project <repository-root> --yes
```

`install` asks for confirmation on a terminal and refuses without one unless `--yes` is
given; pass `--yes` only after the user saw the preview, including the destination path,
and said yes to installing it there. Use the same `--project` as the preview.
This writes `.agents/skills/<slug>/SKILL.md` in that project. The destination comes only
from `--project` or the current repository, never from a path recorded in a trace. It refuses
to write through a link on that path, and refuses the current home directory unless `--project`
names a repository; ask the user which repository, never pass the home directory. It refuses to overwrite an existing file; pass `--force` only when the user wants to replace
the generated skill, and never over a file a person has edited by hand without asking.

For Claude Code, which reads `.claude/skills` rather than `.agents/skills`, offer to
link the skill there:

```bash
mkdir -p .claude/skills && ln -s ../../.agents/skills/<slug> .claude/skills/<slug>
```

## Step 4: keep installed skills synchronized

When the user asks to update installed Beacon memory skills, preview the actions first:

```bash
beacon memory skills sync --project <repository-root> --dry-run
```

Explain that sync rewrites stale generated skills, installs the memory now in effect for
superseded skills, and removes only old or retired generated `SKILL.md` files. It never
writes or removes a skill without `beacon_memory_id` provenance, and keeps a directory when
other files remain. Sync overwrites local edits to Beacon-generated `SKILL.md` files,
just as `skills install --force` does. If the user edited a file that the preview would
rewrite, ask before syncing it. If the user wants to keep retired or superseded skills,
or skills installed under an old slug, use `--keep`; in-place stale skills are still
updated. Run `beacon memory skills sync --project <repository-root> --yes` only after the
user confirms the preview. `--yes`
means the person agreed to those planned writes and removals; never add it before that.

When sync reports a replacement or slug move, update Claude Code's links too: remove
dangling `.claude/skills/<old-slug>` links for removed slugs and link each new slug to
its `.agents/skills/<new-slug>` directory.

## Step 5: hand off

Show the path and remind the user that:

- The file carries Beacon provenance under `metadata` (`beacon_memory_id`,
  `beacon_candidate_id`), so a reviewer can trace it back to the approved memory and the
  source session.
- It becomes team-wide only when they commit it. Do not commit or push unless they ask.
- If memory changes later, `beacon memory skills sync --dry-run` shows what would be
  rewritten or replaced before the user confirms a sync.

## Boundaries

- Never install without the user seeing the preview and the destination path, and
  confirming.
- Never approve memory here, locally or through Beacon Cloud. Use
  `beacon-memory-distill`.
- Edit memory here only locally, with `beacon memory edit`, and only to sharpen the title,
  applicability or text the user confirmed in Step 2. Never edit memory held in Beacon
  Cloud: approve a sharper replacement with `beacon-memory-distill` and supersede it.
- Do not write to user-level skill directories (such as `~/.agents/skills`). Beacon memory
  is scoped to a project.
