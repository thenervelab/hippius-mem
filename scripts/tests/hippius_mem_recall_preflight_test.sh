#!/usr/bin/env sh
# Tests hippius-mem/assets/hooks/hippius-mem-recall-preflight.sh -- the PreToolUse edit-gate
# that BLOCKS the first in-repo Edit/Write/MultiEdit until a recall token proves
# the agent consulted team memory. The behaviour that matters and has no other
# guard: the gate must FAIL OPEN when hippius-mem is not available to the session
# at all, and only then. This gate ships committed in .claude/settings.json, so a
# teammate who clones the repo but never installed/registered hippius-mem would
# otherwise have every edit blocked and be told to call an MCP tool (recall) that
# does not exist in their session -- a hard brick. The four cases below pin:
#   1. no binary on PATH AND no MCP registration  -> ALLOW (visible degraded pass)
#   2. binary present, no recall token yet         -> BLOCK (the gate's whole point)
#   3. HIPPIUS_MEM_HOOKS_BYPASS=1                   -> ALLOW (clean pass-through)
#   4. hook under a linked git WORKTREE, server registered project-locally under
#      the MAIN repo path in ~/.claude.json         -> BLOCK (main-root probe)
#   5. fresh recall token, a note tied to the file  -> ALLOW carrying the note
#      on the first edit of the file, and not again on the second
#   6. no binary on PATH, server registered by `url` (the HTTP daemon) in
#      ~/.claude.json                               -> BLOCK (url wiring counts)
#   7. no binary on PATH, server registered in ~/.grok/config.toml
#                                                   -> BLOCK (Grok wiring counts)
#   16. coding taste: the first edit per language and agent is held back once
#       with the taste attached (or the taste rides the recall block), never
#       twice; subagents (agent_id) get their own; a SessionStart `compact`
#       re-delivers it; a down or warming daemon never adds a refusal
#
# The hook is copied into a sandbox fake-repo so repo_root resolves to a throwaway
# tree (the hook derives it from its own location), HOME points at an empty dir
# (no ~/.claude.json registration), and PATH is a symlink farm of just the tools
# the hook needs -- so whether `hippius-mem` is on PATH is fully controlled here
# rather than depending on what the test machine happens to have installed.
set -eu

# shellcheck disable=SC1007 # intentional: CDPATH= prefixes `cd` (empties it for
# this command only); it is not a mistyped "VAR = value" assignment.
REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
REAL_HOOK="$REPO_ROOT/hippius-mem/assets/hooks/hippius-mem-recall-preflight.sh"

if [ ! -f "$REAL_HOOK" ]; then
  echo "FAIL: hook not found at $REAL_HOOK"
  exit 1
fi

# Absolute bash + jq resolved now, while the real PATH is still intact; the runs
# below use a shrunk PATH that must not have to find them.
BASH_BIN=$(command -v bash)
JQ_BIN=$(command -v jq)

# A template under TMPDIR: bare `mktemp -d` ignores TMPDIR on macOS.
WORK=$(mktemp -d "${TMPDIR:-/tmp}/recall-preflight-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
# Resolve to the physical path: on macOS mktemp returns /var/... while the hook
# derives repo_root via `pwd -P` (/private/var/...). Matching them here keeps the
# in-tree check comparing like with like, so the JSON file_path lands in-tree.
# shellcheck disable=SC1007 # intentional CDPATH= prefix (see REPO_ROOT above).
WORK=$(CDPATH= cd -- "$WORK" && pwd -P)

# Fake repo: hook copied so `cd "$hook_dir/../.."` yields $FAKE_REPO, not the real
# tree. A fresh copy each run means the test always exercises the current hook.
FAKE_REPO="$WORK/repo"
mkdir -p "$FAKE_REPO/.claude/hooks"
cp "$REAL_HOOK" "$FAKE_REPO/.claude/hooks/hippius-mem-recall-preflight.sh"
FAKE_HOOK="$FAKE_REPO/.claude/hooks/hippius-mem-recall-preflight.sh"

# Empty HOME: no ~/.claude.json, so the registration probe finds nothing.
FAKE_HOME="$WORK/home"
mkdir -p "$FAKE_HOME"

# Tool farm: symlink only the externals the hook calls, so `hippius-mem` presence
# is decided purely by whether we add its stub dir to PATH.
BASE_BIN="$WORK/toolbin"
mkdir -p "$BASE_BIN"
for _t in jq cat dirname date shasum sha256sum cut grep mkdir rm readlink; do
  _p=$(command -v "$_t" 2>/dev/null || true)
  [ -n "$_p" ] && ln -s "$_p" "$BASE_BIN/$_t"
done

# A no-op `hippius-mem` on PATH makes the binary "present" (the hook only probes
# `command -v hippius-mem`, never runs it).
HM_BIN="$WORK/hmbin"
mkdir -p "$HM_BIN"
cat > "$HM_BIN/hippius-mem" <<'STUB'
#!/bin/sh
exit 0
STUB
chmod +x "$HM_BIN/hippius-mem"

# Build a hook payload with real jq so paths are always valid JSON.
make_json() {
  # shellcheck disable=SC2016 # $fp/$cwd/$sid are jq variables (bound by --arg),
  # not shell expansions; single quotes keep the shell from touching them.
  "$JQ_BIN" -nc \
    --arg fp "$FAKE_REPO/somefile.txt" \
    --arg cwd "$FAKE_REPO" \
    --arg sid "$1" \
    '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:$sid}'
}

# Run the hook hermetically: env -i so only HOME/PATH (+ optional bypass) reach it.
# $1 out file, $2 PATH, $3 session id, $4 optional bypass value.
run_hook() {
  _out=$1; _path=$2; _sid=$3; _bypass=${4:-}
  _json=$(make_json "$_sid")
  if [ -n "$_bypass" ]; then
    if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$_path" \
        HIPPIUS_MEM_SYSTEM_PREFIX="$WORK/empty-sys" \
        HIPPIUS_MEM_HOOKS_BYPASS="$_bypass" "$BASH_BIN" "$FAKE_HOOK" >"$_out" 2>&1
    then status=0; else status=$?; fi
  else
    if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$_path" \
        HIPPIUS_MEM_SYSTEM_PREFIX="$WORK/empty-sys" \
        "$BASH_BIN" "$FAKE_HOOK" >"$_out" 2>&1
    then status=0; else status=$?; fi
  fi
}

# --- Case 1: no binary + no registration -> visible fail-open (ALLOW) ----------
run_hook "$WORK/out-absent" "$BASE_BIN" "sess-absent"

if [ "$status" -ne 0 ]; then
  echo "FAIL: hook exited $status when hippius-mem is absent (must not error)"
  cat "$WORK/out-absent"; exit 1
fi
if ! grep -q '"continue"[[:space:]]*:[[:space:]]*true' "$WORK/out-absent"; then
  echo "FAIL: absent hippius-mem did not ALLOW the edit (expected continue:true)"
  cat "$WORK/out-absent"; exit 1
fi
if grep -q '"decision"' "$WORK/out-absent"; then
  echo "FAIL: absent hippius-mem BLOCKED the edit (would brick a fresh clone)"
  cat "$WORK/out-absent"; exit 1
fi
if ! grep -q 'INACTIVE on this machine: hippius-mem not found' "$WORK/out-absent"; then
  echo "FAIL: fail-open was silent; expected the visible degraded-pass message"
  cat "$WORK/out-absent"; exit 1
fi
echo "PASS: absent hippius-mem fails OPEN with a visible degraded-pass message"

# --- Case 2: binary present, no recall token -> BLOCK --------------------------
run_hook "$WORK/out-block" "$HM_BIN:$BASE_BIN" "sess-block"

if [ "$status" -ne 0 ]; then
  echo "FAIL: hook exited $status on the block path (must emit JSON, exit 0)"
  cat "$WORK/out-block"; exit 1
fi
if ! grep -q '"decision"[[:space:]]*:[[:space:]]*"block"' "$WORK/out-block"; then
  echo "FAIL: gate did not BLOCK when hippius-mem is present but no recall token"
  cat "$WORK/out-block"; exit 1
fi
# The Cursor CLI ignores the top-level `decision` and applies the edit; it
# refuses only on `hookSpecificOutput.permissionDecision`. The reason must ride
# that shape too, or the model is refused with nothing to act on.
# shellcheck disable=SC2016 # $r is a jq variable, not a shell expansion.
if ! "$JQ_BIN" -e '.reason as $r | .hookSpecificOutput
      | .hookEventName == "PreToolUse" and .permissionDecision == "deny"
        and .permissionDecisionReason == $r and ($r | length) > 0' \
    "$WORK/out-block" >/dev/null; then
  echo "FAIL: block did not carry hookSpecificOutput.permissionDecision=deny with the reason"
  cat "$WORK/out-block"; exit 1
fi
if ! grep -q 'RECALL-BEFORE-MUTATE not satisfied' "$WORK/out-block"; then
  echo "FAIL: block reason missing the recall instruction packet"
  cat "$WORK/out-block"; exit 1
fi
# The extended block message must name the server-down bypass path.
if ! grep -q 'settings.local.json' "$WORK/out-block"; then
  echo "FAIL: block message missing the server-down bypass guidance"
  cat "$WORK/out-block"; exit 1
fi
echo "PASS: present hippius-mem + no token BLOCKS with the recall + bypass guidance"

# --- Case 3: HIPPIUS_MEM_HOOKS_BYPASS=1 -> clean pass-through (ALLOW) ----------
run_hook "$WORK/out-bypass" "$HM_BIN:$BASE_BIN" "sess-bypass" "1"

if [ "$status" -ne 0 ]; then
  echo "FAIL: hook exited $status under bypass"
  cat "$WORK/out-bypass"; exit 1
fi
if ! grep -q '"continue"[[:space:]]*:[[:space:]]*true' "$WORK/out-bypass"; then
  echo "FAIL: bypass did not ALLOW the edit"
  cat "$WORK/out-bypass"; exit 1
fi
if grep -q '"decision"' "$WORK/out-bypass"; then
  echo "FAIL: bypass still BLOCKED the edit"
  cat "$WORK/out-bypass"; exit 1
fi
if grep -q 'INACTIVE' "$WORK/out-bypass"; then
  echo "FAIL: bypass emitted a degraded-pass instead of a clean pass-through"
  cat "$WORK/out-bypass"; exit 1
fi
echo "PASS: HIPPIUS_MEM_HOOKS_BYPASS=1 passes through cleanly"

# --- Case 4: worktree install, .projects keyed by the MAIN repo root -> BLOCK --
# A linked git worktree (e.g. .claude/worktrees/*) makes the hook resolve
# repo_root to the WORKTREE path, while ~/.claude.json .projects is keyed by the
# MAIN repo path. Without the main-root probe every registration probe misses
# and the gate silently degraded-passes for a session that IS registered
# project-locally -- unenforced exactly where it should block.
GIT_BIN_PATH=$(command -v git 2>/dev/null || true)
if [ -z "$GIT_BIN_PATH" ]; then
  echo "SKIP: git not available; worktree main-root probe case not exercised"
else
  # Sandboxed git identity/config so nothing leaks in from the tester's real
  # HOME or system gitconfig (gpg signing, hooks, templates, ...).
  WT_HOME="$WORK/home-wt"
  mkdir -p "$WT_HOME"
  git_q() {
    env HOME="$WT_HOME" GIT_CONFIG_NOSYSTEM=1 "$GIT_BIN_PATH" \
      -c user.name=t -c user.email=t@example.invalid \
      -c commit.gpgsign=false -c core.hooksPath=/dev/null \
      -c init.defaultBranch=main "$@"
  }

  MAIN_REPO="$WORK/mainrepo"
  WT_REPO="$MAIN_REPO/.claude/worktrees/wt"
  if git_q init -q "$MAIN_REPO" >/dev/null 2>&1 \
    && git_q -C "$MAIN_REPO" commit -q --allow-empty -m init >/dev/null 2>&1 \
    && git_q -C "$MAIN_REPO" worktree add "$WT_REPO" >/dev/null 2>&1
  then
    # Hook installed under the WORKTREE, so its repo_root is the worktree path.
    mkdir -p "$WT_REPO/.claude/hooks"
    cp "$REAL_HOOK" "$WT_REPO/.claude/hooks/hippius-mem-recall-preflight.sh"
    WT_HOOK="$WT_REPO/.claude/hooks/hippius-mem-recall-preflight.sh"

    # ~/.claude.json registers hippius-mem ONLY under .projects[<MAIN root>];
    # no global .mcpServers, no binary on PATH, no committed .mcp.json.
    # shellcheck disable=SC2016 # $root is a jq variable (bound by --arg), not
    # a shell expansion; single quotes keep the shell from touching it.
    "$JQ_BIN" -n --arg root "$MAIN_REPO" \
      '{projects: {($root): {mcpServers: {"hippius-mem": {command: "hippius-mem"}}}}}' \
      > "$WT_HOME/.claude.json"

    # git must be reachable inside the hermetic hook run for the main-root probe.
    WT_GIT_BIN="$WORK/gitbin"
    mkdir -p "$WT_GIT_BIN"
    ln -s "$GIT_BIN_PATH" "$WT_GIT_BIN/git"

    # shellcheck disable=SC2016 # jq variables (see make_json above).
    _json=$("$JQ_BIN" -nc \
      --arg fp "$WT_REPO/somefile.txt" \
      --arg cwd "$WT_REPO" \
      '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:"sess-worktree"}')
    if printf '%s' "$_json" | env -i HOME="$WT_HOME" GIT_CONFIG_NOSYSTEM=1 \
        PATH="$WT_GIT_BIN:$BASE_BIN" "$BASH_BIN" "$WT_HOOK" \
        >"$WORK/out-worktree" 2>&1
    then status=0; else status=$?; fi

    if [ "$status" -ne 0 ]; then
      echo "FAIL: hook exited $status on the worktree block path (must emit JSON, exit 0)"
      cat "$WORK/out-worktree"; exit 1
    fi
    if ! grep -q '"decision"[[:space:]]*:[[:space:]]*"block"' "$WORK/out-worktree"; then
      echo "FAIL: worktree edit with MAIN-root .projects registration did not BLOCK (gate fail-opened)"
      cat "$WORK/out-worktree"; exit 1
    fi
    if ! grep -q 'RECALL-BEFORE-MUTATE not satisfied' "$WORK/out-worktree"; then
      echo "FAIL: worktree block reason missing the recall instruction packet"
      cat "$WORK/out-worktree"; exit 1
    fi
    echo "PASS: worktree install + MAIN-root .projects registration BLOCKS via the main-root probe"
  else
    echo "SKIP: git worktree setup failed; worktree main-root probe case not exercised"
  fi
fi

# --- Case 5: fresh token + a note tied to the file -> ALLOW carrying it, once --
# A `hippius-mem` stub that answers `path-notes` the way the real command
# does, and records its arguments so the test can check what the hook asked.
PN_BIN="$WORK/pnbin"
mkdir -p "$PN_BIN"
cat > "$PN_BIN/hippius-mem" <<STUB
#!/bin/sh
printf '%s\\n' "\$*" >> "$WORK/pn-args"
[ "\$1" = "path-notes" ] && printf '%s\\n' '- [gotcha] quokka rebuild needs the lock (mem_1)'
exit 0
STUB
chmod +x "$PN_BIN/hippius-mem"

if command -v shasum >/dev/null 2>&1; then
  PN_KEY=$(printf %s "sess-notes" | shasum -a 256 | cut -c1-16)
else
  PN_KEY=$(printf %s "sess-notes" | sha256sum | cut -c1-16)
fi
mkdir -p "$FAKE_REPO/.hippius-mem/cache/recall-tokens"
printf '{"ts":%s}\n' "$(date +%s)" \
  > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$PN_KEY.json"

run_hook "$WORK/out-notes-1" "$PN_BIN:$BASE_BIN" "sess-notes"
if [ "$status" -ne 0 ] || grep -q '"decision"' "$WORK/out-notes-1"; then
  echo "FAIL: a fresh recall token did not ALLOW the edit"
  cat "$WORK/out-notes-1"; exit 1
fi
# Claude Code reads PreToolUse context from this nested field only.
# shellcheck disable=SC2016 # a jq program, not a shell expansion.
if ! "$JQ_BIN" -e '.hookSpecificOutput.hookEventName == "PreToolUse"
    and (.hookSpecificOutput.additionalContext | contains("quokka rebuild needs the lock"))' \
    "$WORK/out-notes-1" >/dev/null; then
  echo "FAIL: the first edit of a file did not carry the note tied to it"
  cat "$WORK/out-notes-1"; exit 1
fi
if ! grep -q -- "path-notes --repo-root $FAKE_REPO --file $FAKE_REPO/" "$WORK/pn-args"; then
  echo "FAIL: the hook did not ask for the edited file under the repository root"
  cat "$WORK/pn-args"; exit 1
fi

run_hook "$WORK/out-notes-2" "$PN_BIN:$BASE_BIN" "sess-notes"
if [ "$status" -ne 0 ] || ! grep -q 'recall evidence valid' "$WORK/out-notes-2"; then
  echo "FAIL: the second edit of the file was not a plain allow"
  cat "$WORK/out-notes-2"; exit 1
fi
if grep -q 'quokka rebuild needs the lock' "$WORK/out-notes-2"; then
  echo "FAIL: the note was repeated on the second edit of the same file"
  cat "$WORK/out-notes-2"; exit 1
fi
echo "PASS: a note tied to a file rides the first allow for that file, once"

# A lookup that could not ask the daemon (non-zero exit) must not mark the file
# seen: the next edit asks again and then carries the note.
DOWN_BIN="$WORK/downbin"
mkdir -p "$DOWN_BIN"
printf '#!/bin/sh\nexit 1\n' > "$DOWN_BIN/hippius-mem"
chmod +x "$DOWN_BIN/hippius-mem"
if command -v shasum >/dev/null 2>&1; then
  DOWN_KEY=$(printf %s "sess-down" | shasum -a 256 | cut -c1-16)
else
  DOWN_KEY=$(printf %s "sess-down" | sha256sum | cut -c1-16)
fi
printf '{"ts":%s}\n' "$(date +%s)" \
  > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$DOWN_KEY.json"

run_hook "$WORK/out-down" "$DOWN_BIN:$BASE_BIN" "sess-down"
if [ "$status" -ne 0 ] || ! grep -q 'recall evidence valid' "$WORK/out-down"; then
  echo "FAIL: a failed path-notes lookup did not leave a plain allow"
  cat "$WORK/out-down"; exit 1
fi
run_hook "$WORK/out-up" "$PN_BIN:$BASE_BIN" "sess-down"
if ! grep -q 'quokka rebuild needs the lock' "$WORK/out-up"; then
  echo "FAIL: a file whose lookup failed was marked seen and never asked again"
  cat "$WORK/out-up"; exit 1
fi
echo "PASS: a failed lookup is retried on the next edit of the file"

# --- Case 6: url wiring, no binary on PATH -> BLOCK ------------------------------
# `install` wires Claude Code to the loopback HTTP daemon with a `url` entry and
# no `command`. The gate used to read only `command`, so a session wired this way
# with the binary off the hook's PATH failed open and never asked for a recall.
URL_HOME="$WORK/url-home"
mkdir -p "$URL_HOME"
"$JQ_BIN" -n '{mcpServers: {"hippius-mem": {type: "http", url: "http://127.0.0.1:17432/mcp"}}}' \
  > "$URL_HOME/.claude.json"
_json=$(make_json "sess-url")
if printf '%s' "$_json" | env -i HOME="$URL_HOME" PATH="$BASE_BIN" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-url" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q '"decision"[[:space:]]*:[[:space:]]*"block"' "$WORK/out-url"; then
  echo "FAIL: a url-wired server with no binary on PATH did not BLOCK"
  cat "$WORK/out-url"; exit 1
fi
echo "PASS: a url-wired server counts as registered"

# --- Case 7: Grok's TOML registration, no binary on PATH -> BLOCK ---------------
# `install --agent grok` wires Grok by `url` in ~/.grok/config.toml, which the
# gate did not read, so a Grok session with the binary off PATH failed open.
GROK_HOME="$WORK/grok-home"
mkdir -p "$GROK_HOME/.grok"
printf '[mcp_servers.hippius-mem]\nurl = "http://127.0.0.1:17432/mcp"\n' \
  > "$GROK_HOME/.grok/config.toml"
_json=$(make_json "sess-grok")
if printf '%s' "$_json" | env -i HOME="$GROK_HOME" PATH="$BASE_BIN" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-grok" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q '"decision"[[:space:]]*:[[:space:]]*"block"' "$WORK/out-grok"; then
  echo "FAIL: a Grok-registered server with no binary on PATH did not BLOCK"
  cat "$WORK/out-grok"; exit 1
fi
echo "PASS: a Grok TOML registration counts as registered"

# --- Case 8: symlinked path canonicalization (e.g. macOS /tmp -> /private/tmp) --
# When the caller supplies file_path through a symlinked parent while repo_root
# resolved via `pwd -P`, canonicalizing the deepest existing ancestor must still
# classify the edit as in-repo and BLOCK (including for a not-yet-created subdir).
ln -s "$FAKE_REPO" "$WORK/repo-symlink"
# shellcheck disable=SC2016
_json=$("$JQ_BIN" -nc \
  --arg fp "$WORK/repo-symlink/newsubdir/somefile.txt" \
  --arg cwd "$WORK/repo-symlink" \
  '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:"sess-symlink"}')
if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$HM_BIN:$BASE_BIN" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-symlink" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q '"decision"[[:space:]]*:[[:space:]]*"block"' "$WORK/out-symlink"; then
  echo "FAIL: edit via symlinked repo parent bypassed the recall gate"
  cat "$WORK/out-symlink"; exit 1
fi
echo "PASS: symlinked repo path canonicalizes into repo_root and BLOCKS"

# --- Case 9: ../outside traversal must NOT match repo_root/* -------------------
mkdir -p "$WORK/outside"
# shellcheck disable=SC2016
_json=$("$JQ_BIN" -nc \
  --arg fp "../outside/other.txt" \
  --arg cwd "$FAKE_REPO" \
  '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:"sess-outside"}')
if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$HM_BIN:$BASE_BIN" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-outside" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || grep -q '"decision"' "$WORK/out-outside" \
  || ! grep -q '"continue"[[:space:]]*:[[:space:]]*true' "$WORK/out-outside"; then
  echo "FAIL: ../outside relative path falsely matched repo_root/*"
  cat "$WORK/out-outside"; exit 1
fi
echo "PASS: ../outside traversal passes through without blocking"

# --- Case 10: non-numeric HIPPIUS_MEM_RECALL_WINDOW_SECS and corrupt .ts -------
# Bare non-numeric tokens inside bash $(( ... )) are evaluated as variable names
# and crash under `set -u` without triggering `trap ERR`. Both must be guarded.
if command -v shasum >/dev/null 2>&1; then
  BAD_KEY=$(printf %s "sess-badnum" | shasum -a 256 | cut -c1-16)
else
  BAD_KEY=$(printf %s "sess-badnum" | sha256sum | cut -c1-16)
fi
printf '{"ts":"not_a_number"}\n' > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$BAD_KEY.json"
_json=$(make_json "sess-badnum")
if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$HM_BIN:$BASE_BIN" \
    HIPPIUS_MEM_RECALL_WINDOW_SECS="bogus_window" "$BASH_BIN" "$FAKE_HOOK" \
    >"$WORK/out-badnum" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q '"decision"[[:space:]]*:[[:space:]]*"block"' "$WORK/out-badnum"; then
  echo "FAIL: non-numeric window / corrupt token .ts crashed or failed to block cleanly"
  cat "$WORK/out-badnum"; exit 1
fi
# Also verify non-numeric window falls back to 1800s with a valid fresh token.
printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$BAD_KEY.json"
if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$HM_BIN:$BASE_BIN" \
    HIPPIUS_MEM_RECALL_WINDOW_SECS="bogus_window" "$BASH_BIN" "$FAKE_HOOK" \
    >"$WORK/out-badwin-fresh" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q 'recall evidence valid' "$WORK/out-badwin-fresh"; then
  echo "FAIL: non-numeric HIPPIUS_MEM_RECALL_WINDOW_SECS did not fall back to 1800s"
  cat "$WORK/out-badwin-fresh"; exit 1
fi
echo "PASS: non-numeric HIPPIUS_MEM_RECALL_WINDOW_SECS and corrupt .ts never crash under set -u"

# --- Case 10b: gate holes (a token from the future, NotebookEdit, a link into
# the tree, a state directory that links out of the repository) ---------------
sess_key() {
  if command -v shasum >/dev/null 2>&1; then
    printf %s "$1" | shasum -a 256 | cut -c1-16
  else
    printf %s "$1" | sha256sum | cut -c1-16
  fi
}
run_payload() { # $1 = output file, $2 = JSON payload
  if printf '%s' "$2" | env -i HOME="$FAKE_HOME" PATH="$HM_BIN:$BASE_BIN" \
      HIPPIUS_MEM_SYSTEM_PREFIX="$WORK/empty-sys" "$BASH_BIN" "$FAKE_HOOK" >"$1" 2>&1
  then status=0; else status=$?; fi
}
FUTURE_KEY=$(sess_key "sess-future")
printf '{"ts":%s}\n' "$(( $(date +%s) + 100000 ))" \
  > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$FUTURE_KEY.json"
run_payload "$WORK/out-future" "$(make_json "sess-future")"
if [ "$status" -ne 0 ] || ! grep -q '"decision"[[:space:]]*:[[:space:]]*"block"' "$WORK/out-future"; then
  echo "FAIL: a recall token dated in the future opened the gate for good"
  cat "$WORK/out-future"; exit 1
fi
# shellcheck disable=SC2016 # $fp/$cwd are jq variables bound by --arg.
run_payload "$WORK/out-notebook" "$("$JQ_BIN" -nc --arg fp "$FAKE_REPO/nb.ipynb" --arg cwd "$FAKE_REPO" \
  '{tool_name:"NotebookEdit", tool_input:{notebook_path:$fp}, cwd:$cwd, session_id:"sess-notebook"}')"
if [ "$status" -ne 0 ] || ! grep -q '"decision"[[:space:]]*:[[:space:]]*"block"' "$WORK/out-notebook"; then
  echo "FAIL: NotebookEdit of an in-repo notebook passed the gate"
  cat "$WORK/out-notebook"; exit 1
fi
printf 'fn a() {}\n' > "$FAKE_REPO/linked.rs"
ln -s "$FAKE_REPO/linked.rs" "$WORK/outside-link.rs"
# shellcheck disable=SC2016 # $fp/$cwd are jq variables bound by --arg.
run_payload "$WORK/out-link-in" "$("$JQ_BIN" -nc --arg fp "$WORK/outside-link.rs" --arg cwd "$WORK" \
  '{tool_name:"Write", tool_input:{file_path:$fp}, cwd:$cwd, session_id:"sess-link-in"}')"
if [ "$status" -ne 0 ] || ! grep -q '"decision"[[:space:]]*:[[:space:]]*"block"' "$WORK/out-link-in"; then
  echo "FAIL: an edit through a link from outside into the repository passed the gate"
  cat "$WORK/out-link-in"; exit 1
fi
rm -f "$FAKE_REPO/linked.rs" "$WORK/outside-link.rs"
echo "PASS: a future token, NotebookEdit and a link into the tree are all gated"

# A repository that ships .hippius-mem as a link: nothing is written through it.
LINK_REPO="$WORK/link-repo"
mkdir -p "$LINK_REPO/.claude/hooks" "$WORK/victim"
cp "$REAL_HOOK" "$LINK_REPO/.claude/hooks/hippius-mem-recall-preflight.sh"
ln -s "$WORK/victim" "$LINK_REPO/.hippius-mem"
# shellcheck disable=SC2016 # $fp/$cwd are jq variables bound by --arg.
_json=$("$JQ_BIN" -nc --arg fp "$LINK_REPO/a.rs" --arg cwd "$LINK_REPO" \
  '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:"sess-link-state"}')
if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$HM_BIN:$BASE_BIN" \
    "$BASH_BIN" "$LINK_REPO/.claude/hooks/hippius-mem-recall-preflight.sh" >"$WORK/out-link-state" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q 'symbolic link' "$WORK/out-link-state" \
  || [ -n "$(ls -A "$WORK/victim")" ]; then
  echo "FAIL: a state directory linked out of the repository was written through, or silently"
  cat "$WORK/out-link-state"; ls -laR "$WORK/victim"; exit 1
fi
echo "PASS: a state directory linked out of the repository is never written through"

# --- Case 10c: no session id (review issue 4) ----------------------------------
# With neither a session id nor a transcript path, one recall would open the
# gate for every such session: the gate does not apply and says so. A
# transcript path alone is an identity of its own.
# shellcheck disable=SC2016 # jq variables, not shell expansions
NOID_JSON=$("$JQ_BIN" -nc --arg fp "$FAKE_REPO/somefile.txt" --arg cwd "$FAKE_REPO" \
  '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd}')
run_payload "$WORK/out-noid" "$NOID_JSON"
if [ "$status" -ne 0 ] || grep -q '"decision"' "$WORK/out-noid" \
  || ! grep -q 'INACTIVE for this session' "$WORK/out-noid"; then
  echo "FAIL: an edit from a host with no session id was not a stated pass"
  cat "$WORK/out-noid"; exit 1
fi
# A token another id-less host could have planted under the old stand-in
# name must not open anything.
printf '{"ts":%s}\n' "$(date +%s)" >"$FAKE_REPO/.hippius-mem/cache/recall-tokens/$(sess_key unknown).json"
# shellcheck disable=SC2016 # jq variables, not shell expansions
TR_JSON=$("$JQ_BIN" -nc --arg fp "$FAKE_REPO/somefile.txt" --arg cwd "$FAKE_REPO" \
  '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, transcript_path:"/t/noid.jsonl"}')
run_payload "$WORK/out-tr" "$TR_JSON"
if ! grep -q '"decision"[[:space:]]*:[[:space:]]*"block"' "$WORK/out-tr"; then
  echo "FAIL: a session known only by its transcript path was not gated on its own recall"
  cat "$WORK/out-tr"; exit 1
fi
echo "PASS: a host with no session id never shares one recall token"

# --- Case 11: url-wired ~/.claude.json finds ~/.local/bin/hippius-mem for path-notes
LOCAL_HOME="$WORK/localbin-home"
mkdir -p "$LOCAL_HOME/.local/bin"
"$JQ_BIN" -n '{mcpServers: {"hippius-mem": {type: "http", url: "http://127.0.0.1:17432/mcp"}}}' \
  > "$LOCAL_HOME/.claude.json"
cat > "$LOCAL_HOME/.local/bin/hippius-mem" <<'STUB'
#!/bin/sh
[ "$1" = "path-notes" ] && printf '%s\n' '- [gotcha] gui-launched path note (mem_gui)'
exit 0
STUB
chmod +x "$LOCAL_HOME/.local/bin/hippius-mem"
if command -v shasum >/dev/null 2>&1; then
  GUI_KEY=$(printf %s "sess-gui-pn" | shasum -a 256 | cut -c1-16)
else
  GUI_KEY=$(printf %s "sess-gui-pn" | sha256sum | cut -c1-16)
fi
printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$GUI_KEY.json"
_json=$(make_json "sess-gui-pn")
if printf '%s' "$_json" | env -i HOME="$LOCAL_HOME" PATH="$BASE_BIN" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-gui-pn" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q 'gui-launched path note' "$WORK/out-gui-pn"; then
  echo "FAIL: url-wired session off PATH did not resolve ~/.local/bin/hippius-mem for path-notes"
  cat "$WORK/out-gui-pn"; exit 1
fi
echo "PASS: url-wired session resolves ~/.local/bin/hippius-mem for path-notes"

# --- Case 12: ~/.cursor/mcp.json + /opt/homebrew/bin fallback -------------------
CURSOR_HOME="$WORK/cursor-home"
BREW_SYS="$WORK/brew-sys"
mkdir -p "$CURSOR_HOME/.cursor" "$BREW_SYS/opt/homebrew/bin"
"$JQ_BIN" -n '{mcpServers: {"hippius-mem": {type: "http", url: "http://127.0.0.1:17432/mcp"}}}' \
  > "$CURSOR_HOME/.cursor/mcp.json"
_json=$(make_json "sess-cursor-url")
if printf '%s' "$_json" | env -i HOME="$CURSOR_HOME" PATH="$BASE_BIN" \
    HIPPIUS_MEM_SYSTEM_PREFIX="$WORK/empty-sys" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-cursor-url" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q '"decision"[[:space:]]*:[[:space:]]*"block"' "$WORK/out-cursor-url"; then
  echo "FAIL: ~/.cursor/mcp.json url wiring did not BLOCK"
  cat "$WORK/out-cursor-url"; exit 1
fi
cat > "$BREW_SYS/opt/homebrew/bin/hippius-mem" <<'STUB'
#!/bin/sh
[ "$1" = "path-notes" ] && printf '%s\n' '- [gotcha] homebrew path note (mem_brew)'
exit 0
STUB
chmod +x "$BREW_SYS/opt/homebrew/bin/hippius-mem"
if command -v shasum >/dev/null 2>&1; then
  BREW_KEY=$(printf %s "sess-brew-pn" | shasum -a 256 | cut -c1-16)
else
  BREW_KEY=$(printf %s "sess-brew-pn" | sha256sum | cut -c1-16)
fi
printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$BREW_KEY.json"
_json=$(make_json "sess-brew-pn")
if printf '%s' "$_json" | env -i HOME="$CURSOR_HOME" PATH="$BASE_BIN" \
    HIPPIUS_MEM_SYSTEM_PREFIX="$BREW_SYS" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-brew-pn" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q 'homebrew path note' "$WORK/out-brew-pn"; then
  echo "FAIL: /opt/homebrew/bin/hippius-mem was not resolved for path-notes"
  cat "$WORK/out-brew-pn"; exit 1
fi
echo "PASS: ~/.cursor/mcp.json url wiring and /opt/homebrew/bin fallback work"

# --- Case 13: `..` after a symlink resolves the way the kernel resolves it ------
# link -> <repo>/src, so link/../a.rs is <repo>/a.rs. A logical `cd` drops
# `link/..` as text first and lands outside the repo, skipping the gate.
mkdir -p "$FAKE_REPO/src" "$WORK/linkdir"
ln -s "$FAKE_REPO/src" "$WORK/linkdir/link"
# shellcheck disable=SC2016
_json=$("$JQ_BIN" -nc \
  --arg fp "$WORK/linkdir/link/../a.rs" \
  --arg cwd "$WORK/linkdir" \
  '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:"sess-dotdot"}')
if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$HM_BIN:$BASE_BIN" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-dotdot" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q '"decision"[[:space:]]*:[[:space:]]*"block"' "$WORK/out-dotdot"; then
  echo "FAIL: an in-repo edit through symlink/.. bypassed the recall gate"
  cat "$WORK/out-dotdot"; exit 1
fi
echo "PASS: symlink/.. resolves physically and BLOCKS"

# --- Case 14: a leading zero in the window is decimal, not octal ---------------
# 0900 is invalid octal (the hook died with no JSON); 0100 is valid octal (64).
if command -v shasum >/dev/null 2>&1; then
  OCT_KEY=$(printf %s "sess-octal" | shasum -a 256 | cut -c1-16)
else
  OCT_KEY=$(printf %s "sess-octal" | sha256sum | cut -c1-16)
fi
_json=$(make_json "sess-octal")
for _case in '0900:(900|8[0-9][0-9])' '0100:(100|[89][0-9])'; do
  _window=${_case%%:*}
  _left=${_case#*:}
  printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$OCT_KEY.json"
  if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$HM_BIN:$BASE_BIN" \
      HIPPIUS_MEM_RECALL_WINDOW_SECS="$_window" "$BASH_BIN" "$FAKE_HOOK" \
      >"$WORK/out-octal" 2>&1
  then status=0; else status=$?; fi
  if [ "$status" -ne 0 ] || ! grep -Eq "recall evidence valid; ${_left}s left" "$WORK/out-octal"; then
    echo "FAIL: recall window $_window was not read as decimal (status=$status)"
    cat "$WORK/out-octal"; exit 1
  fi
done
echo "PASS: a recall window with a leading zero is read as decimal"

# --- Case 15: a directory is never taken for the registered binary -------------
# `-x` is true for a directory. A bare `hippius-mem` command resolved against a
# cwd holding a hippius-mem/ directory (this repository's root does) hid the
# installed binary, so path notes never arrived.
DIR_CWD="$WORK/dir-cwd"
mkdir -p "$DIR_CWD/hippius-mem"
_n=0
for _cfg in .claude.json .cursor/mcp.json; do
  for _cmd in hippius-mem "$DIR_CWD/hippius-mem"; do
    _n=$((_n + 1))
    DIR_HOME="$WORK/dir-home-$_n"
    mkdir -p "$DIR_HOME/.cursor" "$DIR_HOME/.local/bin"
    cp "$LOCAL_HOME/.local/bin/hippius-mem" "$DIR_HOME/.local/bin/hippius-mem"
    # shellcheck disable=SC2016 # $c is a jq variable.
    "$JQ_BIN" -n --arg c "$_cmd" '{mcpServers: {"hippius-mem": {command: $c}}}' > "$DIR_HOME/$_cfg"
    if command -v shasum >/dev/null 2>&1; then
      DIR_KEY=$(printf %s "sess-dir-$_n" | shasum -a 256 | cut -c1-16)
    else
      DIR_KEY=$(printf %s "sess-dir-$_n" | sha256sum | cut -c1-16)
    fi
    printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$DIR_KEY.json"
    _json=$(make_json "sess-dir-$_n")
    if (cd "$DIR_CWD" && printf '%s' "$_json" | env -i HOME="$DIR_HOME" PATH="$BASE_BIN" \
        "$BASH_BIN" "$FAKE_HOOK") >"$WORK/out-dir" 2>&1
    then status=0; else status=$?; fi
    if [ "$status" -ne 0 ] || ! grep -q 'gui-launched path note' "$WORK/out-dir"; then
      echo "FAIL: $_cfg command '$_cmd' resolved to a directory, hiding the installed binary"
      cat "$WORK/out-dir"; exit 1
    fi
  done
done
echo "PASS: a directory is never taken for the registered binary"

# --- Case 16: coding taste injected once per language (+ cross-cutting once) ---
TASTE_BIN="$WORK/tastebin"
mkdir -p "$TASTE_BIN"
cat > "$TASTE_BIN/hippius-mem" <<STUB
#!/bin/sh
printf '%s\\n' "\$*" >> "$WORK/taste-args"
if [ "\$1" = "taste" ] && [ "\$2" = "for-file" ]; then
  case "\$*" in
    *--skip-cross-cutting*) printf '%s\\n' '[hippius-mem coding taste] ts-only taste' ;;
    *.rs*) printf '%s\\n' '[hippius-mem coding taste] rust + cross-cutting taste' ;;
  esac
fi
exit 0
STUB
chmod +x "$TASTE_BIN/hippius-mem"

if command -v shasum >/dev/null 2>&1; then
  TASTE_KEY=$(printf %s "sess-taste" | shasum -a 256 | cut -c1-16)
else
  TASTE_KEY=$(printf %s "sess-taste" | sha256sum | cut -c1-16)
fi
printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$TASTE_KEY.json"

run_taste_file() {
  _out="$1"; _file="$2"
  # shellcheck disable=SC2016 # jq variables
  _json=$("$JQ_BIN" -nc \
    --arg fp "$FAKE_REPO/$_file" \
    --arg cwd "$FAKE_REPO" \
    --arg sid "sess-taste" \
    '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:$sid}')
  if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$TASTE_BIN:$BASE_BIN" \
      "$BASH_BIN" "$FAKE_HOOK" >"$_out" 2>&1
  then status=0; else status=$?; fi
}

# The edit that first meets a language's taste is held back once, with the taste
# in the refusal, so the taste is in context BEFORE code in that language lands.
# Both refusal shapes must carry it: Claude Code shows the model
# permissionDecisionReason, Cursor honors only that shape.
assert_taste_hold() { # $1 = output file, $2 = expected taste text
  # shellcheck disable=SC2016 # $r / $t are jq variables.
  if [ "$status" -ne 0 ] || ! "$JQ_BIN" -e --arg t "$2" '.reason as $r
      | .decision == "block"
        and ($r | contains("This edit was NOT applied"))
        and ($r | contains($t))
        and .hookSpecificOutput.permissionDecision == "deny"
        and .hookSpecificOutput.permissionDecisionReason == $r' "$1" >/dev/null; then
    echo "FAIL: the first edit meeting new taste was not held back with '$2' attached"
    cat "$1"; exit 1
  fi
}
assert_plain_allow() { # $1 = output file
  if [ "$status" -ne 0 ] || grep -q '"decision"' "$1" \
    || grep -q 'coding taste' "$1" || ! grep -q 'recall evidence valid' "$1"; then
    echo "FAIL: expected a plain allow with no taste"
    cat "$1"; exit 1
  fi
}

# First .rs edit is held back with rust + cross-cutting taste...
run_taste_file "$WORK/out-taste-rs1" "src/a.rs"
assert_taste_hold "$WORK/out-taste-rs1" 'rust + cross-cutting taste'
# ...and the re-issued edit goes through: never refused twice for a language.
run_taste_file "$WORK/out-taste-rs1-retry" "src/a.rs"
assert_plain_allow "$WORK/out-taste-rs1-retry"
# A later .rs edit (different file) is not held back or re-sent taste either.
run_taste_file "$WORK/out-taste-rs2" "src/b.rs"
assert_plain_allow "$WORK/out-taste-rs2"
# First .ts edit in the same session is held back for ts taste, asked WITH
# --skip-cross-cutting since cross-cutting taste was already shown.
run_taste_file "$WORK/out-taste-ts1" "web/app.ts"
assert_taste_hold "$WORK/out-taste-ts1" 'ts-only taste'
if ! grep -q -- 'web/app.ts --skip-cross-cutting' "$WORK/taste-args"; then
  echo "FAIL: the .ts lookup did not skip cross-cutting taste"
  cat "$WORK/taste-args"; exit 1
fi
run_taste_file "$WORK/out-taste-ts1-retry" "web/app.ts"
assert_plain_allow "$WORK/out-taste-ts1-retry"
echo "PASS: coding taste is delivered before the first edit per language lands, holding it back once"

# --- Case 16b: no recall yet -> the recall block carries the taste; no 2nd hold
# The first edit of a session is refused for want of a recall anyway, so the
# taste rides that refusal instead of costing a refusal of its own.
if command -v shasum >/dev/null 2>&1; then
  TASTE_GATE_KEY=$(printf %s "sess-taste-gate" | shasum -a 256 | cut -c1-16)
else
  TASTE_GATE_KEY=$(printf %s "sess-taste-gate" | sha256sum | cut -c1-16)
fi
rm -f "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$TASTE_GATE_KEY.json"
run_taste_as() { # $1 = output file, $2 = file, $3 = session id, $4 = optional agent id
  # shellcheck disable=SC2016 # jq variables
  _json=$("$JQ_BIN" -nc \
    --arg fp "$FAKE_REPO/$2" \
    --arg cwd "$FAKE_REPO" \
    --arg sid "$3" \
    --arg aid "${4:-}" \
    '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:$sid}
     + (if $aid == "" then {} else {agent_id:$aid, agent_type:"general-purpose"} end)')
  if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$TASTE_BIN:$BASE_BIN" \
      "$BASH_BIN" "$FAKE_HOOK" >"$1" 2>&1
  then status=0; else status=$?; fi
}
run_taste_as "$WORK/out-taste-gate-1" "src/gate.rs" "sess-taste-gate"
# shellcheck disable=SC2016 # $r is a jq variable.
if [ "$status" -ne 0 ] || ! "$JQ_BIN" -e '.reason as $r
    | .decision == "block"
      and ($r | contains("RECALL-BEFORE-MUTATE not satisfied"))
      and ($r | contains("rust + cross-cutting taste"))
      and .hookSpecificOutput.permissionDecisionReason == $r' \
    "$WORK/out-taste-gate-1" >/dev/null; then
  echo "FAIL: the recall block did not carry the taste for the file"
  cat "$WORK/out-taste-gate-1"; exit 1
fi
# The agent recalls (token written), then retries: allowed, not held back again.
printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$TASTE_GATE_KEY.json"
run_taste_as "$WORK/out-taste-gate-2" "src/gate.rs" "sess-taste-gate"
assert_plain_allow "$WORK/out-taste-gate-2"
echo "PASS: taste rides the recall block when there is one, and is never held back twice"

# --- Case 16c: seen-lists are per agent: a subagent gets its own taste --------
# A subagent's hook input shares the parent's session_id and adds agent_id.
run_taste_as "$WORK/out-taste-sub-1" "src/sub.rs" "sess-taste-gate" "agent-sub-1"
assert_taste_hold "$WORK/out-taste-sub-1" 'rust + cross-cutting taste'
run_taste_as "$WORK/out-taste-sub-2" "src/sub.rs" "sess-taste-gate" "agent-sub-1"
assert_plain_allow "$WORK/out-taste-sub-2"
# A second subagent has a context of its own too.
run_taste_as "$WORK/out-taste-sub-3" "src/sub.rs" "sess-taste-gate" "agent-sub-2"
assert_taste_hold "$WORK/out-taste-sub-3" 'rust + cross-cutting taste'
# The main agent (no agent_id) is unaffected by what subagents were shown.
run_taste_as "$WORK/out-taste-sub-main" "src/main.rs" "sess-taste-gate"
assert_plain_allow "$WORK/out-taste-sub-main"
echo "PASS: coding taste seen-lists are kept per agent, so subagents get taste too"

# --- Case 16d: compaction resets the main agent's seen-lists -----------------
# The SessionStart hook (source "compact") clears them, so the taste lost with
# the compacted context is delivered again on the next edit.
REAL_BRIEF_HOOK="$REPO_ROOT/hippius-mem/assets/hooks/hippius-mem-session-brief.sh"
cp "$REAL_BRIEF_HOOK" "$FAKE_REPO/.claude/hooks/hippius-mem-session-brief.sh"
run_brief_source() { # $1 = source, $2 = session id
  # shellcheck disable=SC2016 # jq variables
  _json=$("$JQ_BIN" -nc --arg src "$1" --arg sid "$2" --arg cwd "$FAKE_REPO" \
    '{hook_event_name:"SessionStart", source:$src, session_id:$sid, cwd:$cwd}')
  # No hippius-mem on PATH: the brief itself passes through, the reset must not
  # depend on it.
  if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$BASE_BIN" \
      HIPPIUS_MEM_SYSTEM_PREFIX="$WORK/empty-sys" \
      "$BASH_BIN" "$FAKE_REPO/.claude/hooks/hippius-mem-session-brief.sh" >"$WORK/out-brief" 2>&1
  then status=0; else status=$?; fi
  if [ "$status" -ne 0 ] || ! grep -q '"continue"' "$WORK/out-brief"; then
    echo "FAIL: session-brief hook did not pass through on source $1"
    cat "$WORK/out-brief"; exit 1
  fi
}
# A resume is not a compaction: nothing is re-delivered.
run_brief_source "resume" "sess-taste-gate"
run_taste_as "$WORK/out-taste-resume" "src/resume.rs" "sess-taste-gate"
assert_plain_allow "$WORK/out-taste-resume"
printf 'rust\n' > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$TASTE_GATE_KEY.taste-partial"
run_brief_source "compact" "sess-taste-gate"
if [ -e "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$TASTE_GATE_KEY.taste-partial" ]; then
  echo "FAIL: compaction left the partial-taste counter behind"
  exit 1
fi
run_taste_as "$WORK/out-taste-compact-1" "src/compact.rs" "sess-taste-gate"
assert_taste_hold "$WORK/out-taste-compact-1" 'rust + cross-cutting taste'
run_taste_as "$WORK/out-taste-compact-2" "src/compact.rs" "sess-taste-gate"
assert_plain_allow "$WORK/out-taste-compact-2"
# The recall token survives the compaction: the gate stays open.
if [ ! -s "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$TASTE_GATE_KEY.json" ]; then
  echo "FAIL: compaction removed the recall token"
  exit 1
fi
# A subagent's own list is untouched by the main conversation's compaction.
run_taste_as "$WORK/out-taste-compact-sub" "src/sub2.rs" "sess-taste-gate" "agent-sub-1"
assert_plain_allow "$WORK/out-taste-compact-sub"
echo "PASS: compaction re-delivers coding taste to the main agent on its next edit"

# --- Case 17: a failed taste lookup does NOT mark the language seen ------------
TASTE_FAIL_BIN="$WORK/tastefailbin"
mkdir -p "$TASTE_FAIL_BIN"
cat > "$TASTE_FAIL_BIN/hippius-mem" <<'STUB'
#!/bin/sh
# A current binary: `taste for-file --help` works even with the daemon down.
[ "$3" = "--help" ] && exit 0
[ "$1" = "taste" ] && exit 1
exit 0
STUB
chmod +x "$TASTE_FAIL_BIN/hippius-mem"

if command -v shasum >/dev/null 2>&1; then
  TASTE_RETRY_KEY=$(printf %s "sess-taste-retry" | shasum -a 256 | cut -c1-16)
else
  TASTE_RETRY_KEY=$(printf %s "sess-taste-retry" | sha256sum | cut -c1-16)
fi
printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$TASTE_RETRY_KEY.json"

# First attempt fails (daemon down/503): must still allow and not cache `rust`.
# shellcheck disable=SC2016 # jq variables
_json=$("$JQ_BIN" -nc \
  --arg fp "$FAKE_REPO/src/retry.rs" \
  --arg cwd "$FAKE_REPO" \
  --arg sid "sess-taste-retry" \
  '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:$sid}')
if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$TASTE_FAIL_BIN:$BASE_BIN" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-taste-retry-1" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || grep -q 'coding taste' "$WORK/out-taste-retry-1" \
  || grep -q '"decision"' "$WORK/out-taste-retry-1"; then
  echo "FAIL: failed taste lookup did not fail open cleanly"
  cat "$WORK/out-taste-retry-1"; exit 1
fi
# Second attempt with healthy daemon delivers rust + cross-cutting taste.
if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$TASTE_BIN:$BASE_BIN" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-taste-retry-2" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q 'rust + cross-cutting taste' "$WORK/out-taste-retry-2"; then
  echo "FAIL: taste lookup was not retried after daemon failure"
  cat "$WORK/out-taste-retry-2"; exit 1
fi
echo "PASS: failed taste lookup fails open and retries on next edit"

# With no recall yet and the daemon down, the refusal is the plain recall block:
# a failed taste lookup adds nothing to it and marks nothing seen.
# shellcheck disable=SC2016 # jq variables
_json=$("$JQ_BIN" -nc \
  --arg fp "$FAKE_REPO/src/down.rs" \
  --arg cwd "$FAKE_REPO" \
  '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:"sess-taste-down-gate"}')
if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$TASTE_FAIL_BIN:$BASE_BIN" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-taste-down-gate" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q 'RECALL-BEFORE-MUTATE not satisfied' "$WORK/out-taste-down-gate" \
  || grep -q 'coding taste' "$WORK/out-taste-down-gate"; then
  echo "FAIL: a failed taste lookup changed the plain recall block"
  cat "$WORK/out-taste-down-gate"; exit 1
fi
echo "PASS: a failed taste lookup leaves the recall block unchanged"

# --- Case 17b: a lookup that keeps failing is tried at most twice per key -----
# A slow or broken daemon must not stall every later edit of that language.
TASTE_CAP_BIN="$WORK/tastecapbin"
TASTE_CAP_CALLS="$WORK/taste-cap-calls"
mkdir -p "$TASTE_CAP_BIN"
: > "$TASTE_CAP_CALLS"
cat > "$TASTE_CAP_BIN/hippius-mem" <<STUB
#!/bin/sh
[ "\$3" = "--help" ] && exit 0
if [ "\$1" = "taste" ]; then
  echo call >> "$TASTE_CAP_CALLS"
  exit 1
fi
exit 0
STUB
chmod +x "$TASTE_CAP_BIN/hippius-mem"

if command -v shasum >/dev/null 2>&1; then
  TASTE_CAP_KEY=$(printf %s "sess-taste-cap" | shasum -a 256 | cut -c1-16)
else
  TASTE_CAP_KEY=$(printf %s "sess-taste-cap" | sha256sum | cut -c1-16)
fi
printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$TASTE_CAP_KEY.json"

run_taste_cap() { # $1 = output file, $2 = PATH bin dir, $3 = file
  # shellcheck disable=SC2016 # jq variables
  _json=$("$JQ_BIN" -nc \
    --arg fp "$FAKE_REPO/$3" \
    --arg cwd "$FAKE_REPO" \
    --arg sid "sess-taste-cap" \
    '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:$sid}')
  if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$2:$BASE_BIN" \
      "$BASH_BIN" "$FAKE_HOOK" >"$1" 2>&1
  then status=0; else status=$?; fi
}

for _i in 1 2 3 4; do
  run_taste_cap "$WORK/out-taste-cap-$_i" "$TASTE_CAP_BIN" "src/cap$_i.rs"
  if [ "$status" -ne 0 ] || grep -q '"decision"' "$WORK/out-taste-cap-$_i"; then
    echo "FAIL: failing taste lookup blocked edit $_i"
    cat "$WORK/out-taste-cap-$_i"; exit 1
  fi
done
_calls=$(wc -l < "$TASTE_CAP_CALLS" | tr -d ' ')
if [ "$_calls" -ne 2 ]; then
  echo "FAIL: a failing taste lookup ran $_calls times; expected at most 2"
  exit 1
fi
# Once given up on, the key stays seen for the session, even if the daemon recovers.
run_taste_cap "$WORK/out-taste-cap-5" "$TASTE_BIN" "src/cap5.rs"
if [ "$status" -ne 0 ] || grep -q 'coding taste' "$WORK/out-taste-cap-5"; then
  echo "FAIL: taste was looked up again after the retry cap"
  cat "$WORK/out-taste-cap-5"; exit 1
fi
echo "PASS: a failing taste lookup is tried at most twice per language per session"

# --- Case 17c: a warming daemon (exit 75) never uses up the retry limit -------
# Early in a session the daemon answers 503 until its first sync ends; those
# lookups must not count, or the session would never get its taste.
TASTE_WARM_BIN="$WORK/tastewarmbin"
TASTE_WARM_CALLS="$WORK/taste-warm-calls"
mkdir -p "$TASTE_WARM_BIN"
: > "$TASTE_WARM_CALLS"
cat > "$TASTE_WARM_BIN/hippius-mem" <<STUB
#!/bin/sh
[ "\$3" = "--help" ] && exit 0
if [ "\$1" = "taste" ]; then
  echo call >> "$TASTE_WARM_CALLS"
  exit 75
fi
exit 0
STUB
chmod +x "$TASTE_WARM_BIN/hippius-mem"

if command -v shasum >/dev/null 2>&1; then
  TASTE_WARM_KEY=$(printf %s "sess-taste-warm" | shasum -a 256 | cut -c1-16)
else
  TASTE_WARM_KEY=$(printf %s "sess-taste-warm" | sha256sum | cut -c1-16)
fi
printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$TASTE_WARM_KEY.json"

run_taste_warm() { # $1 = output file, $2 = PATH bin dir, $3 = file
  # shellcheck disable=SC2016 # jq variables
  _json=$("$JQ_BIN" -nc \
    --arg fp "$FAKE_REPO/$3" \
    --arg cwd "$FAKE_REPO" \
    --arg sid "sess-taste-warm" \
    '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:$sid}')
  if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$2:$BASE_BIN" \
      "$BASH_BIN" "$FAKE_HOOK" >"$1" 2>&1
  then status=0; else status=$?; fi
}

for _i in 1 2 3 4; do
  run_taste_warm "$WORK/out-taste-warm-$_i" "$TASTE_WARM_BIN" "src/warm$_i.rs"
  if [ "$status" -ne 0 ] || grep -q '"decision"' "$WORK/out-taste-warm-$_i"; then
    echo "FAIL: a warming daemon blocked edit $_i"
    cat "$WORK/out-taste-warm-$_i"; exit 1
  fi
done
_calls=$(wc -l < "$TASTE_WARM_CALLS" | tr -d ' ')
if [ "$_calls" -ne 4 ]; then
  echo "FAIL: a warming daemon was asked $_calls times over 4 edits; expected 4"
  exit 1
fi
run_taste_warm "$WORK/out-taste-warm-5" "$TASTE_BIN" "src/warm5.rs"
if [ "$status" -ne 0 ] || ! grep -q 'rust + cross-cutting taste' "$WORK/out-taste-warm-5"; then
  echo "FAIL: taste was not delivered once the daemon finished warming"
  cat "$WORK/out-taste-warm-5"; exit 1
fi
echo "PASS: a warming daemon (exit 75) never uses up the taste retry limit"

# --- Case 17d: a partial answer (exit 76) is shown but not marked seen --------
# When the owner-signed view is not ready in time the daemon answers from the
# index alone and `taste for-file` exits 76. The hook shows that answer, asks
# again on the next edit of the language (so the full taste still arrives),
# and gives up after a bounded number of partial answers.
TASTE_PART_BIN="$WORK/tastepartbin"
TASTE_PART_CALLS="$WORK/taste-part-calls"
mkdir -p "$TASTE_PART_BIN"
: > "$TASTE_PART_CALLS"
cat > "$TASTE_PART_BIN/hippius-mem" <<STUB
#!/bin/sh
[ "\$3" = "--help" ] && exit 0
if [ "\$1" = "taste" ]; then
  echo call >> "$TASTE_PART_CALLS"
  printf '%s\\n' '[hippius-mem coding taste] partial rust taste'
  exit 76
fi
exit 0
STUB
chmod +x "$TASTE_PART_BIN/hippius-mem"

run_taste_sess() { # $1 = output file, $2 = PATH bin dir, $3 = file, $4 = session id
  if command -v shasum >/dev/null 2>&1; then
    _key=$(printf %s "$4" | shasum -a 256 | cut -c1-16)
  else
    _key=$(printf %s "$4" | sha256sum | cut -c1-16)
  fi
  printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$_key.json"
  # shellcheck disable=SC2016 # jq variables
  _json=$("$JQ_BIN" -nc \
    --arg fp "$FAKE_REPO/$3" \
    --arg cwd "$FAKE_REPO" \
    --arg sid "$4" \
    '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:$sid}')
  if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$2:$BASE_BIN" \
      "$BASH_BIN" "$FAKE_HOOK" >"$1" 2>&1
  then status=0; else status=$?; fi
}

run_taste_sess "$WORK/out-taste-part-1" "$TASTE_PART_BIN" "src/part1.rs" "sess-taste-part"
if [ "$status" -ne 0 ] || ! grep -q 'partial rust taste' "$WORK/out-taste-part-1"; then
  echo "FAIL: a partial taste answer was not shown"
  cat "$WORK/out-taste-part-1"; exit 1
fi
if grep -q '"decision"' "$WORK/out-taste-part-1"; then
  echo "FAIL: a partial taste answer held the edit back"
  cat "$WORK/out-taste-part-1"; exit 1
fi
run_taste_sess "$WORK/out-taste-part-2" "$TASTE_BIN" "src/part2.rs" "sess-taste-part"
if [ "$status" -ne 0 ] || ! grep -q 'rust + cross-cutting taste' "$WORK/out-taste-part-2"; then
  echo "FAIL: a partial answer marked the language seen, so the full taste never came"
  cat "$WORK/out-taste-part-2"; exit 1
fi
: > "$TASTE_PART_CALLS"
for _i in 1 2 3 4 5; do
  run_taste_sess "$WORK/out-taste-part-cap-$_i" "$TASTE_PART_BIN" "src/cap$_i.rs" "sess-taste-part-cap"
  if [ "$status" -ne 0 ] || grep -q '"decision"' "$WORK/out-taste-part-cap-$_i"; then
    echo "FAIL: a partial taste answer blocked edit $_i"
    cat "$WORK/out-taste-part-cap-$_i"; exit 1
  fi
done
_calls=$(wc -l < "$TASTE_PART_CALLS" | tr -d ' ')
if [ "$_calls" -ne 3 ]; then
  echo "FAIL: partial answers were asked for $_calls times over 5 edits; expected 3"
  exit 1
fi
echo "PASS: a partial taste answer (exit 76) is shown, retried, and bounded"

# --- Case 18: single-dot dotfiles (.sh / .json) never suppress language taste --
DOT_BIN="$WORK/dotbin"
mkdir -p "$DOT_BIN"
cat > "$DOT_BIN/hippius-mem" <<'STUB'
#!/bin/sh
if [ "$1" = "taste" ] && [ "$2" = "for-file" ]; then
  case "$*" in
    *run.sh*) printf '%s\n' '[hippius-mem coding taste] real shell taste' ;;
  esac
fi
exit 0
STUB
chmod +x "$DOT_BIN/hippius-mem"

if command -v shasum >/dev/null 2>&1; then
  DOT_KEY=$(printf %s "sess-dotfile" | shasum -a 256 | cut -c1-16)
else
  DOT_KEY=$(printf %s "sess-dotfile" | sha256sum | cut -c1-16)
fi
printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$DOT_KEY.json"

# Edit `.sh` first (must NOT mark `shell` as seen).
# shellcheck disable=SC2016 # jq variables
_dot_json=$("$JQ_BIN" -nc \
  --arg fp "$FAKE_REPO/.sh" \
  --arg cwd "$FAKE_REPO" \
  --arg sid "sess-dotfile" \
  '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:$sid}')
printf '%s' "$_dot_json" | env -i HOME="$FAKE_HOME" PATH="$DOT_BIN:$BASE_BIN" \
  "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-dot-1" 2>&1

# Now edit `scripts/run.sh`: must still inject shell taste.
# shellcheck disable=SC2016 # jq variables
_sh_json=$("$JQ_BIN" -nc \
  --arg fp "$FAKE_REPO/scripts/run.sh" \
  --arg cwd "$FAKE_REPO" \
  --arg sid "sess-dotfile" \
  '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:$sid}')
if printf '%s' "$_sh_json" | env -i HOME="$FAKE_HOME" PATH="$DOT_BIN:$BASE_BIN" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-dot-2" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! grep -q 'real shell taste' "$WORK/out-dot-2"; then
  echo "FAIL: editing .sh suppressed taste for scripts/run.sh"
  cat "$WORK/out-dot-2"; exit 1
fi
echo "PASS: single-dot dotfiles do not suppress real language taste"

# --- Case 19: a binary without `taste for-file` gets one upgrade notice -------
# A hippius-mem from before coding taste answers `taste ...` with "unknown
# subcommand" and exit 1, so taste silently never arrives. The hook probes once
# per session and says so once; a current binary never triggers the notice.
OLD_BIN="$WORK/oldbin"
OLD_PROBES="$WORK/old-probes"
mkdir -p "$OLD_BIN"
: > "$OLD_PROBES"
cat > "$OLD_BIN/hippius-mem" <<STUB
#!/bin/sh
[ "\$3" = "--help" ] && echo probe >> "$OLD_PROBES"
if [ "\$1" = "taste" ]; then
  echo "unknown subcommand \\\`taste\\\`" >&2
  exit 1
fi
exit 0
STUB
chmod +x "$OLD_BIN/hippius-mem"

run_upgrade_probe() { # $1 = output file, $2 = PATH bin dir, $3 = session, $4 = file
  if command -v shasum >/dev/null 2>&1; then
    _key=$(printf %s "$3" | shasum -a 256 | cut -c1-16)
  else
    _key=$(printf %s "$3" | sha256sum | cut -c1-16)
  fi
  [ -f "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$_key.json" ] ||
    printf '{"ts":%s}\n' "$(date +%s)" > "$FAKE_REPO/.hippius-mem/cache/recall-tokens/$_key.json"
  # shellcheck disable=SC2016 # jq variables
  _json=$("$JQ_BIN" -nc \
    --arg fp "$FAKE_REPO/$4" \
    --arg cwd "$FAKE_REPO" \
    --arg sid "$3" \
    '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:$sid}')
  if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$2:$BASE_BIN" \
      "$BASH_BIN" "$FAKE_HOOK" >"$1" 2>&1
  then status=0; else status=$?; fi
}

run_upgrade_probe "$WORK/out-old-1" "$OLD_BIN" "sess-old" "src/old1.rs"
if [ "$status" -ne 0 ] || ! grep -q 'upgrade hippius-mem' "$WORK/out-old-1" \
    || ! grep -q '"continue"[[:space:]]*:[[:space:]]*true' "$WORK/out-old-1"; then
  echo "FAIL: a binary without taste for-file did not get an upgrade notice on an allowed edit"
  cat "$WORK/out-old-1"; exit 1
fi
run_upgrade_probe "$WORK/out-old-2" "$OLD_BIN" "sess-old" "web/old2.ts"
if [ "$status" -ne 0 ] || grep -q 'upgrade hippius-mem' "$WORK/out-old-2"; then
  echo "FAIL: the upgrade notice repeated within one session"
  cat "$WORK/out-old-2"; exit 1
fi
_probes=$(wc -l < "$OLD_PROBES" | tr -d ' ')
if [ "$_probes" -ne 1 ]; then
  echo "FAIL: the taste support probe ran $_probes times in one session; expected 1"
  exit 1
fi
run_upgrade_probe "$WORK/out-new-1" "$TASTE_BIN" "sess-new-cli" "src/new1.rs"
if [ "$status" -ne 0 ] || grep -q 'upgrade hippius-mem' "$WORK/out-new-1"; then
  echo "FAIL: a current binary was told to upgrade"
  cat "$WORK/out-new-1"; exit 1
fi
echo "PASS: a binary without taste for-file gets one upgrade notice per session"

# --- Case: session edit record for the taste-check Stop hook ----------------------
# Every allowed in-repo edit, by the main agent or a subagent (agent_id), lands
# once in the SESSION's `.edited` list, and the first one records HEAD in
# `.base`, which a later commit does not move. A refused edit and an edit
# outside the repository are not recorded. Runs in a git repository of its own
# with git on PATH, so the cases above keep their git-free setup.
EDIT_REPO="$WORK/edit-repo"
mkdir -p "$EDIT_REPO/.claude/hooks" "$EDIT_REPO/src" "$WORK/edit-gitbin"
cp "$REAL_HOOK" "$EDIT_REPO/.claude/hooks/hippius-mem-recall-preflight.sh"
ln -s "$(command -v git)" "$WORK/edit-gitbin/git"
edit_git() {
  git -C "$EDIT_REPO" -c user.name=t -c user.email=t@example.invalid "$@" >/dev/null
}
edit_git init -q
printf 'fn a() {}\n' > "$EDIT_REPO/src/a.rs"
edit_git add src/a.rs
edit_git commit -q -m init
EDIT_HEAD=$(git -C "$EDIT_REPO" rev-parse HEAD)
EDIT_TOKENS="$EDIT_REPO/.hippius-mem/cache/recall-tokens"
mkdir -p "$EDIT_TOKENS"
if command -v shasum >/dev/null 2>&1; then
  EDIT_KEY=$(printf %s "sess-edits" | shasum -a 256 | cut -c1-16)
else
  EDIT_KEY=$(printf %s "sess-edits" | sha256sum | cut -c1-16)
fi
printf '{"ts":%s}\n' "$(date +%s)" > "$EDIT_TOKENS/$EDIT_KEY.json"
run_edit() { # $1 = output file, $2 = session, $3 = file path, $4 = agent id
  # shellcheck disable=SC2016 # jq variables
  _json=$("$JQ_BIN" -nc --arg fp "$3" --arg cwd "$EDIT_REPO" --arg sid "$2" --arg aid "${4:-}" \
    '{tool_name:"Edit", tool_input:{file_path:$fp}, cwd:$cwd, session_id:$sid}
     + (if $aid == "" then {} else {agent_id:$aid} end)')
  if printf '%s' "$_json" | env -i HOME="$FAKE_HOME" PATH="$HM_BIN:$BASE_BIN:$WORK/edit-gitbin" \
      HIPPIUS_MEM_SYSTEM_PREFIX="$WORK/empty-sys" \
      "$BASH_BIN" "$EDIT_REPO/.claude/hooks/hippius-mem-recall-preflight.sh" >"$1" 2>&1
  then status=0; else status=$?; fi
}
# A state file of the session that is a link: nothing is written through it, and
# the gate says that it is off.
echo keep >"$WORK/linked-victim"
ln -s "$WORK/linked-victim" "$EDIT_TOKENS/$EDIT_KEY.edited"
run_edit "$WORK/out-linked-file" "sess-edits" "$EDIT_REPO/src/a.rs"
if [ "$(cat "$WORK/linked-victim")" != keep ] || ! grep -q 'symbolic link' "$WORK/out-linked-file"; then
  echo "FAIL: a session file linked elsewhere was written through, or silently"
  cat "$WORK/out-linked-file" "$WORK/linked-victim"; exit 1
fi
rm "$EDIT_TOKENS/$EDIT_KEY.edited"
echo "PASS: a session file that is a link is never written through"
run_edit "$WORK/out-rec-1" "sess-edits" "$EDIT_REPO/src/a.rs"
# A commit between edits must not move the session's baseline.
printf 'fn a(x: bool) {}\n' > "$EDIT_REPO/src/a.rs"
edit_git commit -q -am "session work"
run_edit "$WORK/out-rec-2" "sess-edits" "$EDIT_REPO/src/a.rs"
run_edit "$WORK/out-rec-3" "sess-edits" "src/b.rs" "sub-1"
run_edit "$WORK/out-rec-4" "sess-edits" "$WORK/outside.rs"
# No recall token for this session: the edit is refused and not recorded.
run_edit "$WORK/out-rec-5" "sess-edits-refused" "$EDIT_REPO/src/c.rs"
for _o in "$WORK/out-rec-1" "$WORK/out-rec-2" "$WORK/out-rec-3"; do
  if ! grep -q '"continue"[[:space:]]*:[[:space:]]*true' "$_o"; then
    echo "FAIL: an edit with a fresh recall token was not allowed"; cat "$_o"; exit 1
  fi
done
_expected=$(printf '%s\n%s\n' "$EDIT_REPO/src/a.rs" "$EDIT_REPO/src/b.rs")
if [ "$(cat "$EDIT_TOKENS/$EDIT_KEY.edited" 2>/dev/null)" != "$_expected" ]; then
  echo "FAIL: the session edit list is not exactly the in-repo files, once each, subagent included"
  cat "$EDIT_TOKENS/$EDIT_KEY.edited"; exit 1
fi
if [ "$(cat "$EDIT_TOKENS/$EDIT_KEY.base" 2>/dev/null)" != "$EDIT_HEAD" ]; then
  echo "FAIL: the session baseline is not HEAD at the first edit"
  cat "$EDIT_TOKENS/$EDIT_KEY.base"; exit 1
fi
for _l in "$EDIT_TOKENS"/*.edited; do
  if [ "$_l" != "$EDIT_TOKENS/$EDIT_KEY.edited" ]; then
    echo "FAIL: a refused edit was recorded as a session edit"; ls "$EDIT_TOKENS"; exit 1
  fi
done
echo "PASS: allowed in-repo edits (subagents included) are recorded per session with the starting commit"

echo "PASS: recall-preflight gate fails open when absent, blocks when present, honors bypass, sees MAIN-root registration from a worktree, delivers path notes once (including via ~/.local/bin), delivers coding taste before the first edit per language and agent (again after compaction), flags a binary too old for taste once, canonicalizes symlinks and ../outside, guards non-numeric arithmetic, and counts url and Grok wiring"
