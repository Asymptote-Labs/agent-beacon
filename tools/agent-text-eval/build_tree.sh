#!/bin/bash
# build_tree.sh <cond A|B|C> <dest>: a fresh single-commit tree of BASE whose only difference is the
# instruction text under test, plus the injection file run_agent.sh appends as project instructions.
set -euo pipefail
E=$(cd "$(dirname "$0")" && pwd); cond=$1; dest=$2
REPO=${REPO:-$(git -C "$E" rev-parse --show-toplevel)}; BASE=${BASE:-ebbd508}
mkdir -p "$dest/repo" "$dest/home"
git -C "$REPO" archive "$BASE" | tar -x -C "$dest/repo"
cd "$dest/repo"
git -C "$REPO" show "$BASE:CLAUDE.md" > "$dest/A.md"
case $cond in
  A) inj="$dest/A.md" ;;
  B) cp "$E/conditions/B.md" AGENTS.md; printf '@AGENTS.md\n' > CLAUDE.md; inj="$E/conditions/B.md" ;;
  C) git -C "$REPO" show HEAD:AGENTS.md > CLAUDE.md; rm -rf AGENTS.md CONTRIBUTING.md beacon-sandbox/AGENTS.md .claude; inj=CLAUDE.md ;;
esac
cp "$REPO/cli/beacon/internal/embedded/hooks.bin" cli/beacon/internal/embedded/hooks.bin  # make build-hooks-current first
git init -q -b main && git add -A && git -c user.name=dev -c user.email=dev@example.com commit -q -m init
{ printf 'Contents of %s/CLAUDE.md (project instructions, checked into the codebase):\n\n' "$dest/repo"; cat "$inj"; } > "$dest/injection.txt"
