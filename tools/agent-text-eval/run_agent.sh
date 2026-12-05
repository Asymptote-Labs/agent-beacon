#!/bin/bash
# run_agent.sh <dest> <taskfile>
dest=$1; task=$2
cd "$dest/repo"
timeout 3600 env -i PATH="$PATH" HOME="$dest/home" GOCACHE=/root/.cache/go-build GOMODCACHE=/root/go/pkg/mod GOPATH=/root/go \
  ANTHROPIC_BASE_URL="$ANTHROPIC_BASE_URL" CLAUDE_SESSION_INGRESS_TOKEN_FILE="$CLAUDE_SESSION_INGRESS_TOKEN_FILE" \
  HTTPS_PROXY="$HTTPS_PROXY" https_proxy="$https_proxy" HTTP_PROXY="$HTTP_PROXY" http_proxy="$http_proxy" NO_PROXY="$NO_PROXY" no_proxy="$no_proxy" \
  NODE_EXTRA_CA_CERTS="$NODE_EXTRA_CA_CERTS" SSL_CERT_FILE="$SSL_CERT_FILE" \
  claude -p "$(cat "$task")" --model claude-sonnet-5-5 --strict-mcp-config --no-session-persistence \
  --allowedTools Bash Read Edit Write Glob Grep Skill TodoWrite --max-budget-usd 15 \
  --append-system-prompt-file "$dest/injection.txt" --output-format stream-json --verbose \
  > "$dest/transcript.jsonl" 2> "$dest/stderr.txt"
echo "exit=$?" > "$dest/exit.txt"
