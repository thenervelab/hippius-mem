#!/usr/bin/env sh
# Tests hippius-mem/assets/hooks/hippius-mem-recall-token.sh -- the PostToolUse hook that
# stamps the recall token the edit-gate checks for. The token is the gate's only
# evidence that the agent consulted team memory, so the behaviour that matters
# is WHEN one is written:
#   1. Cursor: a recall that returned a result      -> token written
#   2. Cursor: a recall the user rejected           -> no token
#   3. Cursor: a recall that returned an MCP error  -> no token
#   4. Claude Code: a result                        -> token written
#   5. Claude Code field, an MCP error              -> no token
#   6. a result whose text only mentions isError    -> token written
#
# The Cursor payloads are the shapes cursor-agent 2026.09.28 sent on 2026-11-19,
# with the result text shortened: it fires PostToolUse for a rejected or failed
# call, where Claude Code fires it only after a success. Without cases 2 and 3 a
# failed recall opened the gate. Case 5 pins that `tool_response` is read too:
# its shape is the hook's guard, not an observation. Case 6 pins that the check
# reads the result's fields, not its text: a note about `isError` must not make
# a good recall look failed.
#
# The hook is copied into a throwaway fake repo, because it derives the repo
# root from its own location and writes the token under it.
set -eu

# shellcheck disable=SC1007 # intentional: CDPATH= prefixes `cd` (empties it for
# this command only); it is not a mistyped "VAR = value" assignment.
REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
REAL_HOOK="$REPO_ROOT/hippius-mem/assets/hooks/hippius-mem-recall-token.sh"

if [ ! -f "$REAL_HOOK" ]; then
  echo "FAIL: hook not found at $REAL_HOOK"
  exit 1
fi

# A template under TMPDIR: bare `mktemp -d` ignores TMPDIR on macOS.
WORK=$(mktemp -d "${TMPDIR:-/tmp}/recall-token-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

FAKE_REPO="$WORK/repo"
mkdir -p "$FAKE_REPO/.claude/hooks"
cp "$REAL_HOOK" "$FAKE_REPO/.claude/hooks/hippius-mem-recall-token.sh"
FAKE_HOOK="$FAKE_REPO/.claude/hooks/hippius-mem-recall-token.sh"
TOKEN_DIR="$FAKE_REPO/.hippius-mem/cache/recall-tokens"

# $1 case name, $2 expected token count, $3 payload. Each case starts from an
# empty token directory.
expect_tokens() {
  rm -rf "$TOKEN_DIR"
  _out=$(printf '%s' "$3" | bash "$FAKE_HOOK")
  if [ "$_out" != '{"continue":true}' ]; then
    echo "FAIL: $1: PostToolUse must always answer continue:true, got: $_out"
    exit 1
  fi
  _got=$(find "$TOKEN_DIR" -name '*.json' 2>/dev/null | wc -l | tr -d ' ')
  if [ "$_got" != "$2" ]; then
    echo "FAIL: $1: expected $2 token(s), found $_got"
    exit 1
  fi
  echo "PASS: $1"
}

expect_tokens "Cursor: a recall that returned a result writes the token" 1 \
  '{"session_id":"s1","tool_name":"MCP:recall","tool_output":"{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"pointers\\\":[],\\\"returned\\\":0}\"}]}"}'

expect_tokens "Cursor: a recall the user rejected writes no token" 0 \
  '{"session_id":"s2","tool_name":"MCP:recall","tool_output":{"rejected":true,"reason":"User rejected MCP: hippius-mem-recall"}}'

expect_tokens "Cursor: a recall that returned an MCP error writes no token" 0 \
  '{"session_id":"s3","tool_name":"MCP:recall","tool_output":"{\"content\":[{\"type\":\"text\",\"text\":\"failed to deserialize parameters\"}],\"isError\":true}"}'

expect_tokens "Claude Code: a recall that returned a result writes the token" 1 \
  '{"session_id":"s4","tool_name":"mcp__hippius-mem__recall","tool_response":{"pointers":[],"returned":0}}'

expect_tokens "an MCP error in tool_response writes no token" 0 \
  '{"session_id":"s5","tool_name":"mcp__hippius-mem__recall","tool_response":{"content":[],"isError":true}}'

expect_tokens "a result that only mentions isError in its text writes the token" 1 \
  '{"session_id":"s6","tool_name":"MCP:recall","tool_output":"{\"content\":[{\"type\":\"text\",\"text\":\"note: \\\"isError\\\":true means the call failed\"}]}"}'

expect_tokens "Grok camelCase: a recall that returned an MCP error in toolOutput writes no token" 0 \
  '{"sessionId":"s7","toolName":"hippius-mem__recall","toolOutput":{"content":[],"isError":true}}'

expect_tokens "Grok camelCase: a recall that succeeded writes the token" 1 \
  '{"sessionId":"s8","toolName":"hippius-mem__recall","toolResponse":{"pointers":[],"returned":0}}'

# Review issue 4: no session id and no transcript path -> no shared token.
expect_tokens "no session id and no transcript: no token another session could use" 0 \
  '{"tool_name":"mcp__hippius-mem__recall","tool_response":{"pointers":[],"returned":0}}'
expect_tokens "no session id: the transcript path keys the token" 1 \
  '{"transcript_path":"/t/one.jsonl","tool_name":"mcp__hippius-mem__recall","tool_response":{"pointers":[],"returned":0}}'

# A token file that is a link: nothing is written through it or over it.
mkdir -p "$TOKEN_DIR"
if command -v shasum >/dev/null 2>&1; then
  LINK_KEY=$(printf %s "s-link" | shasum -a 256 | cut -c1-16)
else
  LINK_KEY=$(printf %s "s-link" | sha256sum | cut -c1-16)
fi
echo keep >"$WORK/victim"
ln -s "$WORK/victim" "$TOKEN_DIR/$LINK_KEY.json"
printf '%s' '{"session_id":"s-link","tool_name":"mcp__hippius-mem__recall","tool_response":{"pointers":[],"returned":0}}' \
  | bash "$FAKE_HOOK" >/dev/null
if [ "$(cat "$WORK/victim")" != keep ] || [ ! -L "$TOKEN_DIR/$LINK_KEY.json" ]; then
  echo "FAIL: a linked token file was written"; exit 1
fi
echo "PASS: a linked token file is left alone"

echo "PASS: the recall token is written for a recall that returned a result, and only then"
