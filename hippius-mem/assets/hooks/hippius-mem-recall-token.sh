#!/usr/bin/env bash
#
# hippius-mem PostToolUse hook — companion to hippius-mem-recall-preflight.sh.
#
# Fires after a `recall` call and, when that call returned a result, stamps the
# recall token the edit-gate checks for. This is the seam that makes "the agent consulted team
# memory" observable to a later PreToolUse edit: hippius-mem's server does not
# emit such a token server-side, so we record it here in a hook instead.
#
# I/O (Claude Code hook protocol):
#   stdin (JSON):  { session_id, cwd, tool_name, ... }
#   stdout (JSON): {"continue":true}   (PostToolUse never blocks — the tool ran)
#
# Fail-open throughout: a token-writer failure must never surface as an error.

set -u

is_agy=0

pass_through() {
  if (( is_agy == 1 )); then
    printf '{}\n'
  else
    printf '{"continue":true}\n'
  fi
  exit 0
}
# shellcheck disable=SC2317,SC2329  # invoked indirectly via trap ERR; shellcheck
# renumbered this diagnostic (SC2317 up to 0.9.x, SC2329 from 0.10), so both
# codes are listed to stay clean whichever version a contributor has.
on_error() { pass_through; }
trap on_error ERR

input="$(cat || true)"
[[ -n "$input" ]] || pass_through

if ! command -v jq >/dev/null 2>&1; then
  [[ "$input" == *'"toolCall"'* ]] && is_agy=1
  pass_through
fi

if jq -e '.toolCall' <<<"$input" >/dev/null 2>&1; then
  is_agy=1
  # Antigravity invokes lazy-loaded MCP tools via `call_mcp_tool`. Only stamp a
  # recall token when the called server/tool is actually hippius-mem/recall.
  agy_tool="$(jq -r '.toolCall.name // empty' <<<"$input" 2>/dev/null || echo "")"
  if [[ "$agy_tool" == "call_mcp_tool" ]]; then
    agy_srv="$(jq -r '.toolCall.args.ServerName // empty' <<<"$input" 2>/dev/null || echo "")"
    agy_fn="$(jq -r '.toolCall.args.ToolName // empty' <<<"$input" 2>/dev/null || echo "")"
    if [[ "$agy_srv" != "hippius-mem" || "$agy_fn" != "recall" ]]; then
      pass_through
    fi
  fi
fi

# A recall that did not run, or that failed, is not evidence that the agent
# consulted team memory, so it writes no token. Claude Code fires PostToolUse
# only after a tool call succeeds, but the Cursor CLI also fires it for a call
# the user rejected and for one that returned an MCP error. Observed with
# cursor-agent 2026.09.28 on 2026-11-19, where both wrote a token and opened
# the edit-gate:
#   rejected: "tool_output": {"rejected":true,"reason":"User rejected MCP: ..."}
#   errored:  "tool_output": "{\"content\":[...],\"isError\":true}"
# The second is the MCP result as JSON text, which is also how Cursor sends a
# good result, so a string is parsed before it is read. `tool_response` is the
# field Claude Code documents for the result; camelCase variants cover Grok.
# Antigravity sets a top-level non-empty `.error` string when the tool failed.
#
# A result in a shape this does not know still writes a token. Refusing those
# would leave a host that sends no result at all with every edit blocked and
# no recall able to clear it.
recall_failed="$(jq -r '
  ((.error | (type == "string" and length > 0) or (type == "boolean" and .) or (type == "object" and length > 0))) or (
    [.tool_output, .toolOutput, .tool_response, .toolResponse, .toolResult, .result]
    | map(if type == "string" then (try fromjson catch null) else . end)
    | any(type == "object" and (.isError == true or .rejected == true))
  )
' <<<"$input" 2>/dev/null || echo false)"
[[ "$recall_failed" == "true" ]] && pass_through

# The session's identity: its id or, from a host that sends none, its
# transcript path. With neither there is nothing to tell one session from
# another, so per-session state is never shared under a stand-in name.
session_id="$(jq -r '([.session_id, .sessionId, .conversationId] | map(strings | select(length > 0)) | first) // ([.transcript_path, .transcriptPath] | map(strings | select(length > 0)) | first | select(. != null) | "transcript:" + .) // empty' <<<"$input" 2>/dev/null || echo "")"
# No identity: no token, which another session could otherwise use.
[[ -n "$session_id" ]] || pass_through

# cd + pwd -P so a Grok-compat symlink at .claude/.claude/hooks/ → ../hooks
# still yields <repo>, not <repo>/.claude.
# `hippius-mem hook run` names the repository; a script run from a file
# (the tests, a repo that still holds the full script) derives it from its
# own location.
repo_root="${HIPPIUS_MEM_HOOK_REPO_ROOT:-}"
if [[ -z "$repo_root" ]]; then
  hook_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-}")" && pwd -P 2>/dev/null || echo "")"
  [[ -n "$hook_dir" ]] && repo_root="$(cd "$hook_dir/../.." && pwd -P 2>/dev/null || echo "")"
fi
[[ -n "$repo_root" ]] || pass_through

# Key on the SESSION id (not the repo root) so each new session must recall
# before its first edit — a token must not carry across sessions. The edit-gate
# derives the same key. Hashing also sanitizes the id for use in a filename.
if command -v shasum >/dev/null 2>&1; then
  key="$(printf %s "$session_id" | shasum -a 256 | cut -c1-16)"
elif command -v sha256sum >/dev/null 2>&1; then
  key="$(printf %s "$session_id" | sha256sum | cut -c1-16)"
else
  pass_through
fi

# Whether the hook's state directory .hippius-mem/cache/<$1> can be written
# without following a link: no component may be a symbolic link or a
# non-directory. A cloned repository can ship `.hippius-mem` as a link to a
# directory of the user's; this hook must not write its files there. The same
# goes for a file of this session's in it: none whose name starts with $2 may be
# a link.
state_dir_safe() {
  local path="$repo_root" part
  for part in .hippius-mem cache "$1"; do
    path="$path/$part"
    [[ -L "$path" ]] && return 1
    [[ -e "$path" && ! -d "$path" ]] && return 1
  done
  for path in "$path/$2"*; do
    [[ -L "$path" ]] && return 1
  done
  return 0
}

state_dir_safe recall-tokens "$key" || pass_through
dir="$repo_root/.hippius-mem/cache/recall-tokens"
mkdir -p "$dir" 2>/dev/null || pass_through
now="$(date +%s)"
# Assemble the token with jq (a hard dependency by this point), NOT raw printf
# interpolation: a quote or backslash in a session id would produce invalid
# JSON, and the edit-gate's `.ts // 0` read would then treat the token as
# infinitely stale — a fail-CLOSED loop that re-recalling can never clear,
# because this hook would keep rewriting the same malformed token. Write via a
# sibling temp file + mv so a concurrent reader never sees a truncated file.
tmp_token="$dir/.$key.$$.tmp"
rm -f "$tmp_token" 2>/dev/null || true
if jq -n --argjson ts "$now" --arg sid "$session_id" '{ts: $ts, session_id: $sid}' \
  >"$tmp_token" 2>/dev/null; then
  mv -f "$tmp_token" "$dir/$key.json" 2>/dev/null || rm -f "$tmp_token" 2>/dev/null || true
else
  rm -f "$tmp_token" 2>/dev/null || true
fi

pass_through
