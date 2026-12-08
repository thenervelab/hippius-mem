#!/usr/bin/env sh
# Tests .claude/hooks/hippius-mem-taste-check.sh -- the Stop hook that hands the
# agent `hippius-mem taste check`'s review packet once per session:
#   1. No edit in the transcript and no edit-hook lists -> passes through and
#      writes no marker (a later stop may still check).
#   2. An Edit in the transcript + a packet -> blocks once with the packet;
#      the next stop in the session passes through (marker).
#   3. stop_hook_active / stopHookActive -> pass through (loop guard).
#   4. A binary that does not know `taste check` (exits non-zero) -> passes
#      through without a marker; an empty packet passes through too.
#   5. Edits seen only through the edit hook's per-session lists (a subagent's
#      `.agent-*.taste`) count as edits.
#   6. Grok's camelCase envelope gets decision:"deny".
#   7. HIPPIUS_MEM_HOOKS_BYPASS=1 passes through.
set -eu

# shellcheck disable=SC1007
REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
REAL_HOOK="$REPO_ROOT/.claude/hooks/hippius-mem-taste-check.sh"

if [ ! -f "$REAL_HOOK" ]; then
  echo "FAIL: hook not found at $REAL_HOOK"
  exit 1
fi

BASH_BIN=$(command -v bash)
JQ_BIN=$(command -v jq)

WORK=$(mktemp -d "${TMPDIR:-/tmp}/taste-check-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
# shellcheck disable=SC1007
WORK=$(CDPATH= cd -- "$WORK" && pwd -P)

FAKE_REPO="$WORK/repo"
mkdir -p "$FAKE_REPO/.claude/hooks" "$WORK/bin" "$WORK/home"
cp "$REAL_HOOK" "$FAKE_REPO/.claude/hooks/hippius-mem-taste-check.sh"
FAKE_HOOK="$FAKE_REPO/.claude/hooks/hippius-mem-taste-check.sh"

# A stand-in CLI on PATH: its behaviour is chosen per case by FAKE_MODE.
#   packet  -> print a review packet for `taste check`
#   empty   -> print nothing
#   old     -> reject the subcommand like a binary from before `taste check`
cat >"$WORK/bin/hippius-mem" <<'EOF'
#!/usr/bin/env sh
[ "$1" = "taste" ] && [ "$2" = "check" ] || exit 2
case "${FAKE_MODE:-packet}" in
  packet) printf '[hippius-mem taste check]\nrust: Prefer enums over bool flags\n+pub fn a(flag: bool) {}\n' ;;
  empty) : ;;
  old) echo "unknown taste subcommand \`check\`" >&2; exit 1 ;;
esac
EOF
chmod +x "$WORK/bin/hippius-mem"

TRANSCRIPT_EDIT="$WORK/edit.jsonl"
TRANSCRIPT_NONE="$WORK/none.jsonl"
printf '%s\n' '{"type":"assistant","message":{"content":[{"type":"tool_use","id":"t1","name":"Edit","input":{"file_path":"src/lib.rs"}}]}}' >"$TRANSCRIPT_EDIT"
# A prose mention of the Edit tool is escaped JSON inside a string: no match.
printf '%s\n' '{"type":"user","message":{"content":"I will call \"name\":\"Edit\" later"}}' >"$TRANSCRIPT_NONE"

run_hook() {
  _out=$1
  _payload=$2
  _mode=${3:-packet}
  _bypass=${4:-}
  (
    unset HIPPIUS_MEM_HOOKS_BYPASS
    [ -n "$_bypass" ] && export HIPPIUS_MEM_HOOKS_BYPASS="$_bypass"
    printf '%s' "$_payload" | env HOME="$WORK/home" CARGO_HOME="$WORK/home/.cargo" \
      HIPPIUS_MEM_SYSTEM_PREFIX="$WORK/none" FAKE_MODE="$_mode" \
      PATH="$WORK/bin:$PATH" "$BASH_BIN" "$FAKE_HOOK" >"$_out"
  )
}

passes() { "$JQ_BIN" -e '.continue == true and (.decision == null)' "$1" >/dev/null; }

# --- Case 1: no edits -> pass, no marker ----------------------------------------
run_hook "$WORK/c1" "{\"session_id\":\"s1\",\"transcript_path\":\"$TRANSCRIPT_NONE\"}"
if ! passes "$WORK/c1"; then
  echo "FAIL: a session without edits was checked"; cat "$WORK/c1"; exit 1
fi
if [ -d "$FAKE_REPO/.hippius-mem/cache/taste-check" ] && [ -n "$(ls -A "$FAKE_REPO/.hippius-mem/cache/taste-check")" ]; then
  echo "FAIL: a stop without edits wrote a marker"; exit 1
fi
echo "PASS: no edits in the session -> pass through, no marker"

# --- Case 2: edits + packet -> block once ---------------------------------------
run_hook "$WORK/c2a" "{\"session_id\":\"s1\",\"transcript_path\":\"$TRANSCRIPT_EDIT\",\"stop_hook_active\":false}"
if ! "$JQ_BIN" -e '.decision == "block" and (.reason | contains("[hippius-mem taste check]")) and (.reason | contains("Prefer enums")) and (.reason | contains("once per session"))' "$WORK/c2a" >/dev/null; then
  echo "FAIL: an edited session with taste did not get the review packet"; cat "$WORK/c2a"; exit 1
fi
run_hook "$WORK/c2b" "{\"session_id\":\"s1\",\"transcript_path\":\"$TRANSCRIPT_EDIT\",\"stop_hook_active\":false}"
if ! passes "$WORK/c2b"; then
  echo "FAIL: the check fired twice in one session"; cat "$WORK/c2b"; exit 1
fi
echo "PASS: edits + taste -> blocks once with the packet, then passes through"

# --- Case 3: loop guards ----------------------------------------------------------
run_hook "$WORK/c3a" "{\"session_id\":\"s3\",\"transcript_path\":\"$TRANSCRIPT_EDIT\",\"stop_hook_active\":true}"
run_hook "$WORK/c3b" "{\"sessionId\":\"s3g\",\"transcriptPath\":\"$TRANSCRIPT_EDIT\",\"stopHookActive\":true}"
if ! passes "$WORK/c3a" || ! passes "$WORK/c3b"; then
  echo "FAIL: stop_hook_active / stopHookActive did not pass through"; cat "$WORK/c3a" "$WORK/c3b"; exit 1
fi
echo "PASS: stop_hook_active and stopHookActive pass through"

# --- Case 4: old binary / empty packet -> pass, no marker -------------------------
run_hook "$WORK/c4a" "{\"session_id\":\"s4\",\"transcript_path\":\"$TRANSCRIPT_EDIT\"}" old
run_hook "$WORK/c4b" "{\"session_id\":\"s4\",\"transcript_path\":\"$TRANSCRIPT_EDIT\"}" empty
if ! passes "$WORK/c4a" || ! passes "$WORK/c4b"; then
  echo "FAIL: an old binary or an empty packet blocked the stop"; cat "$WORK/c4a" "$WORK/c4b"; exit 1
fi
run_hook "$WORK/c4c" "{\"session_id\":\"s4\",\"transcript_path\":\"$TRANSCRIPT_EDIT\"}" packet
if ! "$JQ_BIN" -e '.decision == "block"' "$WORK/c4c" >/dev/null; then
  echo "FAIL: a failed or empty check left a marker that silenced the session"; cat "$WORK/c4c"; exit 1
fi
echo "PASS: old binary and empty packet pass through without spending the session's check"

# --- Case 5: edits known only from the edit hook's per-session lists --------------
if command -v shasum >/dev/null 2>&1; then
  SID5=$(printf %s "s5" | shasum -a 256 | cut -c1-16)
else
  SID5=$(printf %s "s5" | sha256sum | cut -c1-16)
fi
mkdir -p "$FAKE_REPO/.hippius-mem/cache/recall-tokens"
printf 'rust\n' >"$FAKE_REPO/.hippius-mem/cache/recall-tokens/$SID5.agent-0123456789abcdef.taste"
run_hook "$WORK/c5" '{"session_id":"s5"}'
if ! "$JQ_BIN" -e '.decision == "block"' "$WORK/c5" >/dev/null; then
  echo "FAIL: a subagent's edit (edit-hook list) did not count as an edit"; cat "$WORK/c5"; exit 1
fi
echo "PASS: edit-hook per-session lists count as edits"

# --- Case 6: Grok envelope -> deny ------------------------------------------------
run_hook "$WORK/c6" "{\"sessionId\":\"s6\",\"transcriptPath\":\"$TRANSCRIPT_EDIT\",\"stopHookActive\":false}"
if ! "$JQ_BIN" -e '.decision == "deny" and (.reason | contains("[hippius-mem taste check]"))' "$WORK/c6" >/dev/null; then
  echo "FAIL: Grok's envelope did not get decision:deny"; cat "$WORK/c6"; exit 1
fi
echo "PASS: Grok camelCase envelope gets decision:deny"

# --- Case 7: bypass ---------------------------------------------------------------
run_hook "$WORK/c7" "{\"session_id\":\"s7\",\"transcript_path\":\"$TRANSCRIPT_EDIT\"}" packet 1
if ! passes "$WORK/c7"; then
  echo "FAIL: HIPPIUS_MEM_HOOKS_BYPASS=1 did not pass through"; cat "$WORK/c7"; exit 1
fi
echo "PASS: HIPPIUS_MEM_HOOKS_BYPASS=1 passes through"

echo "PASS: taste-check Stop hook fires once per edited session, fails open, and never loops"
