#!/usr/bin/env sh
# Tests hippius-mem/assets/hooks/hippius-mem-taste-check.sh -- the Stop hook that hands the
# agent `hippius-mem taste check`'s review packet once per session, scoped to
# the files the session edited:
#   1. No edit in the transcript and no edit-hook lists -> passes through and
#      writes no marker (a later stop may still check).
#   2. An Edit in the transcript + a packet -> blocks once with the packet;
#      the next stop in the session passes through (marker). The check gets
#      `--files` naming only the edited file.
#   3. stop_hook_active / stopHookActive -> pass through (loop guard).
#   4. A binary that does not know `taste check`, or `--files` (exits
#      non-zero) -> passes through without a marker; an empty packet passes
#      through too.
#   5. Edits known only through the edit hook's per-session lists: the
#      session's `.edited` (every agent, subagents included) and a subagent's
#      `.agent-*.paths`; a `.taste` list alone names no file and does not count.
#   6. Grok's camelCase envelope gets decision:"deny".
#   7. HIPPIUS_MEM_HOOKS_BYPASS=1 passes through.
#   8. The session's starting commit (`.base`) is passed as `--base`, so work
#      the session committed is still reviewed; a malformed one is dropped.
#   9. The user's own dirty files never reach `--files`: only the session's.
set -eu

# shellcheck disable=SC1007
REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
REAL_HOOK="$REPO_ROOT/hippius-mem/assets/hooks/hippius-mem-taste-check.sh"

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
TOKENS="$FAKE_REPO/.hippius-mem/cache/recall-tokens"
mkdir -p "$TOKENS"

# A stand-in CLI on PATH: its behaviour is chosen per case by FAKE_MODE. It
# records its arguments and the `--files` list it was given under $FAKE_SEEN.
#   packet   -> print a review packet for `taste check`
#   empty    -> print nothing
#   old      -> reject the subcommand like a binary from before `taste check`
#   nofiles  -> reject `--files` like a binary from before it
cat >"$WORK/bin/hippius-mem" <<'EOF'
#!/usr/bin/env sh
[ "$1" = "taste" ] && [ "$2" = "check" ] || exit 2
: >"$FAKE_SEEN.args"
: >"$FAKE_SEEN.files"
prev=""
for a in "$@"; do
  printf '%s\n' "$a" >>"$FAKE_SEEN.args"
  if [ "$prev" = "--files" ]; then
    cat "$a" >"$FAKE_SEEN.files"
    if [ "${FAKE_MODE:-packet}" = "nofiles" ]; then
      echo "unknown argument \`--files\`" >&2
      exit 1
    fi
  fi
  prev=$a
done
case "${FAKE_MODE:-packet}" in
  packet) printf '[hippius-mem taste check]\nrust: Prefer enums over bool flags\n+pub fn a(flag: bool) {}\n' ;;
  empty) : ;;
  old) echo "unknown taste subcommand \`check\`" >&2; exit 1 ;;
esac
EOF
chmod +x "$WORK/bin/hippius-mem"

TRANSCRIPT_EDIT="$WORK/edit.jsonl"
TRANSCRIPT_NONE="$WORK/none.jsonl"
{
  printf '%s\n' "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"Edit\",\"input\":{\"file_path\":\"$FAKE_REPO/src/lib.rs\"}}]}}"
  # Not JSON: skipped, never an error.
  printf '%s\n' '"name":"Edit" garbage {'
} >"$TRANSCRIPT_EDIT"
# A prose mention of the Edit tool is escaped JSON inside a string: no match.
printf '%s\n' '{"type":"user","message":{"content":"I will call \"name\":\"Edit\" later"}}' >"$TRANSCRIPT_NONE"

sid_of() {
  if command -v shasum >/dev/null 2>&1; then
    printf %s "$1" | shasum -a 256 | cut -c1-16
  else
    printf %s "$1" | sha256sum | cut -c1-16
  fi
}

run_hook() {
  _out=$1
  _payload=$2
  _mode=${3:-packet}
  _bypass=${4:-}
  rm -f "$WORK/seen.args" "$WORK/seen.files"
  : >"$WORK/seen.args"
  : >"$WORK/seen.files"
  (
    unset HIPPIUS_MEM_HOOKS_BYPASS
    [ -n "$_bypass" ] && export HIPPIUS_MEM_HOOKS_BYPASS="$_bypass"
    printf '%s' "$_payload" | env HOME="$WORK/home" CARGO_HOME="$WORK/home/.cargo" \
      HIPPIUS_MEM_SYSTEM_PREFIX="$WORK/none" FAKE_MODE="$_mode" FAKE_SEEN="$WORK/seen" \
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

# A state file of the session that is a link: nothing is written through it.
LINKED="$FAKE_REPO/.hippius-mem/cache/taste-check/$(sid_of s-link).files"
mkdir -p "${LINKED%/*}"
echo keep >"$WORK/victim"
ln -s "$WORK/victim" "$LINKED"
run_hook "$WORK/c-link" "{\"session_id\":\"s-link\",\"transcript_path\":\"$TRANSCRIPT_EDIT\"}"
if ! passes "$WORK/c-link" || [ "$(cat "$WORK/victim")" != keep ]; then
  echo "FAIL: the check wrote through a linked state file"; cat "$WORK/c-link" "$WORK/victim"; exit 1
fi
rm "$LINKED"
echo "PASS: a linked state file is not written through"

# --- Case 2: edits + packet -> block once ---------------------------------------
run_hook "$WORK/c2a" "{\"session_id\":\"s1\",\"transcript_path\":\"$TRANSCRIPT_EDIT\",\"stop_hook_active\":false}"
if ! "$JQ_BIN" -e '.decision == "block" and (.reason | contains("[hippius-mem taste check]")) and (.reason | contains("Prefer enums")) and (.reason | contains("once per session"))' "$WORK/c2a" >/dev/null; then
  echo "FAIL: an edited session with taste did not get the review packet"; cat "$WORK/c2a"; exit 1
fi
if [ "$(cat "$WORK/seen.files")" != "$FAKE_REPO/src/lib.rs" ] || ! grep -qx -- '--files' "$WORK/seen.args"; then
  echo "FAIL: the check was not scoped to the transcript's edited file"; cat "$WORK/seen.args" "$WORK/seen.files"; exit 1
fi
if grep -qx -- '--base' "$WORK/seen.args"; then
  echo "FAIL: --base passed without a recorded session baseline"; cat "$WORK/seen.args"; exit 1
fi
run_hook "$WORK/c2b" "{\"session_id\":\"s1\",\"transcript_path\":\"$TRANSCRIPT_EDIT\",\"stop_hook_active\":false}"
if ! passes "$WORK/c2b"; then
  echo "FAIL: the check fired twice in one session"; cat "$WORK/c2b"; exit 1
fi
for _f in "$FAKE_REPO/.hippius-mem/cache/taste-check/"*.files; do
  if [ -e "$_f" ]; then
    echo "FAIL: the --files list was left behind: $_f"; exit 1
  fi
done
echo "PASS: edits + taste -> blocks once with the packet scoped to the edited file, then passes through"

# --- Case 3: loop guards ----------------------------------------------------------
run_hook "$WORK/c3a" "{\"session_id\":\"s3\",\"transcript_path\":\"$TRANSCRIPT_EDIT\",\"stop_hook_active\":true}"
run_hook "$WORK/c3b" "{\"sessionId\":\"s3g\",\"transcriptPath\":\"$TRANSCRIPT_EDIT\",\"stopHookActive\":true}"
if ! passes "$WORK/c3a" || ! passes "$WORK/c3b"; then
  echo "FAIL: stop_hook_active / stopHookActive did not pass through"; cat "$WORK/c3a" "$WORK/c3b"; exit 1
fi
echo "PASS: stop_hook_active and stopHookActive pass through"

# --- Case 4: old binary / no --files / empty packet -> pass, no marker -----------
run_hook "$WORK/c4a" "{\"session_id\":\"s4\",\"transcript_path\":\"$TRANSCRIPT_EDIT\"}" old
run_hook "$WORK/c4b" "{\"session_id\":\"s4\",\"transcript_path\":\"$TRANSCRIPT_EDIT\"}" empty
run_hook "$WORK/c4d" "{\"session_id\":\"s4\",\"transcript_path\":\"$TRANSCRIPT_EDIT\"}" nofiles
if ! passes "$WORK/c4a" || ! passes "$WORK/c4b" || ! passes "$WORK/c4d"; then
  echo "FAIL: an old binary or an empty packet blocked the stop"; cat "$WORK/c4a" "$WORK/c4b" "$WORK/c4d"; exit 1
fi
run_hook "$WORK/c4c" "{\"session_id\":\"s4\",\"transcript_path\":\"$TRANSCRIPT_EDIT\"}" packet
if ! "$JQ_BIN" -e '.decision == "block"' "$WORK/c4c" >/dev/null; then
  echo "FAIL: a failed or empty check left a marker that silenced the session"; cat "$WORK/c4c"; exit 1
fi
echo "PASS: old binary, no --files, and empty packet pass through without spending the session's check"

# --- Case 5: edits known only from the edit hook's per-session lists --------------
SID5=$(sid_of "s5")
printf 'rust\n' >"$TOKENS/$SID5.agent-0123456789abcdef.taste"
run_hook "$WORK/c5a" '{"session_id":"s5"}'
if ! passes "$WORK/c5a"; then
  echo "FAIL: a taste seen-list, which names no file, started an unscoped check"; cat "$WORK/c5a"; exit 1
fi
printf '%s\n' "$FAKE_REPO/src/sub.rs" >"$TOKENS/$SID5.agent-0123456789abcdef.paths"
printf '%s\n%s\n' "$FAKE_REPO/src/main.rs" "$FAKE_REPO/src/sub.rs" >"$TOKENS/$SID5.edited"
run_hook "$WORK/c5b" '{"session_id":"s5"}'
if ! "$JQ_BIN" -e '.decision == "block"' "$WORK/c5b" >/dev/null; then
  echo "FAIL: a subagent's edit (edit-hook list) did not count as an edit"; cat "$WORK/c5b"; exit 1
fi
if [ "$(cat "$WORK/seen.files")" != "$(printf '%s\n%s' "$FAKE_REPO/src/main.rs" "$FAKE_REPO/src/sub.rs")" ]; then
  echo "FAIL: the edit-hook lists were not merged into one deduplicated --files list"; cat "$WORK/seen.files"; exit 1
fi
echo "PASS: edit-hook per-session lists (subagents included) scope the check"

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

# --- Case 8: the session's starting commit is the base ---------------------------
SID8=$(sid_of "s8")
BASE8=0123456789abcdef0123456789abcdef01234567
printf '%s\n' "$FAKE_REPO/src/lib.rs" >"$TOKENS/$SID8.edited"
printf '%s\n' "$BASE8" >"$TOKENS/$SID8.base"
run_hook "$WORK/c8a" '{"session_id":"s8"}'
if ! "$JQ_BIN" -e '.decision == "block"' "$WORK/c8a" >/dev/null \
    || [ "$(grep -A1 -x -- '--base' "$WORK/seen.args" | tail -n 1)" != "$BASE8" ]; then
  echo "FAIL: the recorded session baseline was not passed as --base"; cat "$WORK/c8a" "$WORK/seen.args"; exit 1
fi
SID8B=$(sid_of "s8b")
printf '%s\n' "$FAKE_REPO/src/lib.rs" >"$TOKENS/$SID8B.edited"
printf '%s\n' '--upload-pack=evil' >"$TOKENS/$SID8B.base"
run_hook "$WORK/c8b" '{"session_id":"s8b"}'
if grep -qx -- '--base' "$WORK/seen.args" || grep -q 'evil' "$WORK/seen.args"; then
  echo "FAIL: a malformed baseline reached the check"; cat "$WORK/seen.args"; exit 1
fi
echo "PASS: the session's starting commit is passed as --base; a malformed one is dropped"

# --- Case 9: the user's dirty files are not the session's -------------------------
# The fake repo holds a user's uncommitted file the session never touched; only
# the session's own edit may reach the check.
mkdir -p "$FAKE_REPO/src"
printf 'user work\n' >"$FAKE_REPO/src/user_wip.rs"
SID9=$(sid_of "s9")
printf '%s\n' "$FAKE_REPO/src/lib.rs" >"$TOKENS/$SID9.edited"
run_hook "$WORK/c9" '{"session_id":"s9"}'
if grep -q 'user_wip' "$WORK/seen.files" || [ "$(cat "$WORK/seen.files")" != "$FAKE_REPO/src/lib.rs" ]; then
  echo "FAIL: files the session did not edit reached the check"; cat "$WORK/seen.files"; exit 1
fi
echo "PASS: only the session's own files reach the check"

# --- Case 10: no session id (review issue 4) --------------------------------
# The transcript path is the identity: the check fires once for it, and never
# loops on a host that sends no stop_hook_active.
run_hook "$WORK/c10a" "{\"transcript_path\":\"$TRANSCRIPT_EDIT\"}"
run_hook "$WORK/c10b" "{\"transcript_path\":\"$TRANSCRIPT_EDIT\"}"
if ! "$JQ_BIN" -e '.decision == "block"' "$WORK/c10a" >/dev/null \
  || "$JQ_BIN" -e '.decision' "$WORK/c10b" >/dev/null; then
  echo "FAIL: with only a transcript path the check did not fire exactly once"
  cat "$WORK/c10a" "$WORK/c10b"; exit 1
fi
run_hook "$WORK/c10c" '{}'
if "$JQ_BIN" -e '.decision' "$WORK/c10c" >/dev/null; then
  echo "FAIL: a stop with no session identity was blocked (it could loop)"
  cat "$WORK/c10c"; exit 1
fi
echo "PASS: with no session id the check fires once per transcript and never loops"

echo "PASS: taste-check Stop hook fires once per edited session, scoped to its files and starting commit, fails open, and never loops"
