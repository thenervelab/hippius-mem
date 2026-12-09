#!/usr/bin/env sh
# Tests hippius-mem/assets/hooks/hippius-mem-remember-nudge.sh -- the Stop hook that prompts
# the agent once per session to record durable team learnings:
#   1. Claude Code (.session_id): first Stop nudges with decision:"block" + repo
#      guidance; second Stop in the same session passes through (.done marker).
#   2. Grok (.sessionId camelCase): session 1 nudges with decision:"deny", AND a
#      second Grok session (.sessionId="grok-2") ALSO nudges rather than hashing
#      "unknown" and silencing every later Grok session.
#   3. Loop guard: stop_hook_active:true and stopHookActive:true pass through
#      without nudging or writing a marker.
#   4. HIPPIUS_MEM_HOOKS_BYPASS=1 passes through cleanly.
set -eu

# shellcheck disable=SC1007
REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
REAL_HOOK="$REPO_ROOT/hippius-mem/assets/hooks/hippius-mem-remember-nudge.sh"

if [ ! -f "$REAL_HOOK" ]; then
  echo "FAIL: hook not found at $REAL_HOOK"
  exit 1
fi

BASH_BIN=$(command -v bash)
JQ_BIN=$(command -v jq)

WORK=$(mktemp -d "${TMPDIR:-/tmp}/remember-nudge-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
# shellcheck disable=SC1007
WORK=$(CDPATH= cd -- "$WORK" && pwd -P)

FAKE_REPO="$WORK/repo"
mkdir -p "$FAKE_REPO/.claude/hooks"
cp "$REAL_HOOK" "$FAKE_REPO/.claude/hooks/hippius-mem-remember-nudge.sh"
FAKE_HOOK="$FAKE_REPO/.claude/hooks/hippius-mem-remember-nudge.sh"

run_nudge() {
  _out=$1
  _payload=$2
  _bypass=${3:-}
  if [ -n "$_bypass" ]; then
    printf '%s' "$_payload" | env HIPPIUS_MEM_HOOKS_BYPASS="$_bypass" "$BASH_BIN" "$FAKE_HOOK" >"$_out"
  else
    (unset HIPPIUS_MEM_HOOKS_BYPASS; printf '%s' "$_payload" | "$BASH_BIN" "$FAKE_HOOK" >"$_out")
  fi
}

# --- Case 1: Claude Code snake_case .session_id nudges once with decision:block -
run_nudge "$WORK/claude-1" '{"session_id":"claude-sess-1","stop_hook_active":false}'
if ! "$JQ_BIN" -e '.decision == "block" and (.reason | contains("remember checkpoint")) and (.reason | contains("repo"))' "$WORK/claude-1" >/dev/null; then
  echo "FAIL: Claude Stop #1 did not block with remember checkpoint + repo instruction"
  cat "$WORK/claude-1"; exit 1
fi

run_nudge "$WORK/claude-2" '{"session_id":"claude-sess-1","stop_hook_active":false}'
if ! "$JQ_BIN" -e '.continue == true and (.decision == null)' "$WORK/claude-2" >/dev/null; then
  echo "FAIL: Claude Stop #2 in the same session did not pass through"
  cat "$WORK/claude-2"; exit 1
fi
echo "PASS: Claude .session_id nudges once with decision:block, then passes through"

# --- Case 2: Grok camelCase .sessionId nudges each distinct session ------------
run_nudge "$WORK/grok-s1-a" '{"sessionId":"grok-sess-1","stopHookActive":false}'
if ! "$JQ_BIN" -e '.decision == "deny" and (.reason | contains("remember checkpoint"))' "$WORK/grok-s1-a" >/dev/null; then
  echo "FAIL: Grok session 1 Stop #1 did not emit decision:deny"
  cat "$WORK/grok-s1-a"; exit 1
fi

run_nudge "$WORK/grok-s1-b" '{"sessionId":"grok-sess-1","stopHookActive":false}'
if ! "$JQ_BIN" -e '.continue == true and (.decision == null)' "$WORK/grok-s1-b" >/dev/null; then
  echo "FAIL: Grok session 1 Stop #2 did not pass through via per-session .done marker"
  cat "$WORK/grok-s1-b"; exit 1
fi

run_nudge "$WORK/grok-s2-a" '{"sessionId":"grok-sess-2","stopHookActive":false}'
if ! "$JQ_BIN" -e '.decision == "deny" and (.reason | contains("remember checkpoint"))' "$WORK/grok-s2-a" >/dev/null; then
  echo "FAIL: Grok session 2 was silenced by session 1 (sessionId fell back to unknown)"
  cat "$WORK/grok-s2-a"; exit 1
fi
echo "PASS: Grok .sessionId emits decision:deny and tracks distinct sessions independently"

# --- Case 3: stop_hook_active / stopHookActive loop guards ---------------------
run_nudge "$WORK/active-snake" '{"session_id":"loop-snake","stop_hook_active":true}'
if ! "$JQ_BIN" -e '.continue == true and (.decision == null)' "$WORK/active-snake" >/dev/null; then
  echo "FAIL: stop_hook_active:true did not pass through"
  cat "$WORK/active-snake"; exit 1
fi

run_nudge "$WORK/active-camel" '{"sessionId":"loop-camel","stopHookActive":true}'
if ! "$JQ_BIN" -e '.continue == true and (.decision == null)' "$WORK/active-camel" >/dev/null; then
  echo "FAIL: stopHookActive:true did not pass through"
  cat "$WORK/active-camel"; exit 1
fi
echo "PASS: stop_hook_active and stopHookActive loop guards pass through"

# --- Case 4: HIPPIUS_MEM_HOOKS_BYPASS=1 ----------------------------------------
run_nudge "$WORK/bypass" '{"session_id":"bypass-sess","stop_hook_active":false}' "1"
if ! "$JQ_BIN" -e '.continue == true and (.decision == null)' "$WORK/bypass" >/dev/null; then
  echo "FAIL: HIPPIUS_MEM_HOOKS_BYPASS=1 did not pass through"
  cat "$WORK/bypass"; exit 1
fi
echo "PASS: HIPPIUS_MEM_HOOKS_BYPASS=1 passes through cleanly"

echo "PASS: remember-nudge hook handles Claude and Grok sessions, loop guards, idempotency, and bypass"
