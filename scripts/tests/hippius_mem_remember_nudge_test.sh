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

# --- Case 5: no session id (review issue 4) ---------------------------------
# Neither id nor transcript (and no stop_hook_active): never block, so the
# nudge cannot loop.
run_nudge "$WORK/unknown-1" '{}'
run_nudge "$WORK/unknown-2" '{}'
if "$JQ_BIN" -e '.decision' "$WORK/unknown-1" >/dev/null \
  || "$JQ_BIN" -e '.decision' "$WORK/unknown-2" >/dev/null; then
  echo "FAIL: a stop with no session identity was blocked (it could loop)"
  cat "$WORK/unknown-1" "$WORK/unknown-2"; exit 1
fi
# A transcript path is the identity: once per transcript, not shared.
run_nudge "$WORK/tr-1" '{"transcript_path":"/t/a.jsonl"}'
run_nudge "$WORK/tr-2" '{"transcript_path":"/t/a.jsonl"}'
run_nudge "$WORK/tr-3" '{"transcript_path":"/t/b.jsonl"}'
if ! "$JQ_BIN" -e '.decision == "block"' "$WORK/tr-1" >/dev/null \
  || "$JQ_BIN" -e '.decision' "$WORK/tr-2" >/dev/null \
  || ! "$JQ_BIN" -e '.decision == "block"' "$WORK/tr-3" >/dev/null; then
  echo "FAIL: the nudge did not fire exactly once per transcript"
  cat "$WORK/tr-1" "$WORK/tr-2" "$WORK/tr-3"; exit 1
fi
echo "PASS: with no session id the nudge fires once per transcript and never loops"

# --- Case 6: a state directory linked out of the repository -------------------
LINK_REPO="$WORK/link-repo"
mkdir -p "$LINK_REPO/.claude/hooks" "$WORK/victim"
cp "$REAL_HOOK" "$LINK_REPO/.claude/hooks/hippius-mem-remember-nudge.sh"
ln -s "$WORK/victim" "$LINK_REPO/.hippius-mem"
printf '%s' '{"session_id":"link-sess"}' \
  | (unset HIPPIUS_MEM_HOOKS_BYPASS; "$BASH_BIN" "$LINK_REPO/.claude/hooks/hippius-mem-remember-nudge.sh") \
  >"$WORK/link-out"
if [ -n "$(ls -A "$WORK/victim")" ]; then
  echo "FAIL: the nudge marker was written through a linked .hippius-mem"
  ls -laR "$WORK/victim"; exit 1
fi
echo "PASS: nothing is written through a linked .hippius-mem"

# --- Case 7: a marker that is itself a link -----------------------------------
rm "$LINK_REPO/.hippius-mem"
mkdir -p "$LINK_REPO/.hippius-mem/cache/remember-nudge"
if command -v shasum >/dev/null 2>&1; then
  LINK_KEY=$(printf %s "link-sess" | shasum -a 256 | cut -c1-16)
else
  LINK_KEY=$(printf %s "link-sess" | sha256sum | cut -c1-16)
fi
# Dangling: `-f` is false for it, so only the link check stops the write.
ln -s "$WORK/created" "$LINK_REPO/.hippius-mem/cache/remember-nudge/$LINK_KEY.done"
printf '%s' '{"session_id":"link-sess"}' \
  | (unset HIPPIUS_MEM_HOOKS_BYPASS; "$BASH_BIN" "$LINK_REPO/.claude/hooks/hippius-mem-remember-nudge.sh") \
  >"$WORK/link-out"
if [ -e "$WORK/created" ]; then
  echo "FAIL: the nudge marker was written through a link"; exit 1
fi
echo "PASS: a linked nudge marker is not written through"

echo "PASS: remember-nudge hook handles Claude and Grok sessions, loop guards, idempotency, and bypass"
