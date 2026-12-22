#!/usr/bin/env sh
# Tests hippius-mem/assets/hooks/hippius-mem-session-brief.sh -- the SessionStart hook that
# injects `hippius-mem brief` into session context:
#   1. Unset HOME passes through cleanly (exit 0, valid JSON) under `set -u`.
#   2. HTTP `.url`-wired ~/.claude.json (no `.command`, binary off PATH) still
#      discovers ~/.local/bin/hippius-mem (and $CARGO_HOME/bin/hippius-mem).
#   3. `cwd` from hook stdin JSON causes `hippius-mem brief` to run inside that
#      repository directory so profile/repo routing resolves the right project.
#   4. Special characters (quotes, backslashes, newlines) in brief output are
#      validly JSON-escaped in hookSpecificOutput.additionalContext.
#   5. HIPPIUS_MEM_HOOKS_BYPASS=1 passes through cleanly.
set -eu

# shellcheck disable=SC1007
REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
REAL_HOOK="$REPO_ROOT/hippius-mem/assets/hooks/hippius-mem-session-brief.sh"

if [ ! -f "$REAL_HOOK" ]; then
  echo "FAIL: hook not found at $REAL_HOOK"
  exit 1
fi

BASH_BIN=$(command -v bash)
JQ_BIN=$(command -v jq)

WORK=$(mktemp -d "${TMPDIR:-/tmp}/session-brief-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
# shellcheck disable=SC1007
WORK=$(CDPATH= cd -- "$WORK" && pwd -P)

FAKE_REPO="$WORK/repo"
mkdir -p "$FAKE_REPO/.claude/hooks"
cp "$REAL_HOOK" "$FAKE_REPO/.claude/hooks/hippius-mem-session-brief.sh"
FAKE_HOOK="$FAKE_REPO/.claude/hooks/hippius-mem-session-brief.sh"

# Hermetic tool dir without `hippius-mem` on PATH.
BASE_BIN="$WORK/toolbin"
mkdir -p "$BASE_BIN"
for _t in jq cat dirname basename; do
  _p=$(command -v "$_t" 2>/dev/null || true)
  [ -n "$_p" ] && ln -s "$_p" "$BASE_BIN/$_t"
done

# --- Case 1: unset HOME with no binary on PATH must exit 0 under `set -u` ------
if printf '{"session_id":"s1"}' | env -i PATH="$BASE_BIN" \
    HIPPIUS_MEM_SYSTEM_PREFIX="$WORK/empty-sys" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-no-home" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! "$JQ_BIN" -e '.continue == true' "$WORK/out-no-home" >/dev/null; then
  echo "FAIL: unset HOME crashed or emitted invalid JSON under set -u (status=$status)"
  cat "$WORK/out-no-home"; exit 1
fi
echo "PASS: unset HOME passes through cleanly under set -u"

# --- Case 2 & 3 & 4: url-wired ~/.claude.json + ~/.local/bin + cwd + escaping --
FAKE_HOME="$WORK/home"
PROJECT_DIR="$WORK/target-project"
mkdir -p "$FAKE_HOME/.local/bin" "$PROJECT_DIR"
"$JQ_BIN" -n '{mcpServers: {"hippius-mem": {type: "http", url: "http://127.0.0.1:17432/mcp"}}}' \
  > "$FAKE_HOME/.claude.json"

cat > "$FAKE_HOME/.local/bin/hippius-mem" <<'STUB'
#!/bin/sh
if [ "$1" = "brief" ]; then
  printf '# Brief from %s\n- quote: "ok" \\ backslash\n' "$(pwd -P)"
fi
exit 0
STUB
chmod +x "$FAKE_HOME/.local/bin/hippius-mem"

# Launch from $WORK (NOT $PROJECT_DIR) so only `cd "$target_dir"` lands in PROJECT_DIR.
# shellcheck disable=SC2016
_payload=$("$JQ_BIN" -nc --arg cwd "$PROJECT_DIR" '{session_id:"s2", cwd:$cwd}')
if (cd "$WORK" && printf '%s' "$_payload" | env -i HOME="$FAKE_HOME" PATH="$BASE_BIN" \
    "$BASH_BIN" "$FAKE_HOOK") >"$WORK/out-url-local" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ]; then
  echo "FAIL: url-wired ~/.local/bin brief exited $status"
  cat "$WORK/out-url-local"; exit 1
fi
# shellcheck disable=SC2016
if ! "$JQ_BIN" -e --arg proj "$PROJECT_DIR" '
  .hookSpecificOutput.hookEventName == "SessionStart"
  and (.hookSpecificOutput.additionalContext | contains("# Brief from " + $proj))
  and (.hookSpecificOutput.additionalContext | contains("quote: \"ok\" \\ backslash"))
' "$WORK/out-url-local" >/dev/null; then
  echo "FAIL: session-brief did not find ~/.local/bin/hippius-mem, cd to cwd, or JSON-escape output"
  cat "$WORK/out-url-local"; exit 1
fi
echo "PASS: url-wired ~/.claude.json resolves ~/.local/bin/hippius-mem, routes cwd, and escapes JSON"

# --- Case 2b: CARGO_HOME/bin fallback when ~/.local/bin is absent --------------
rm -f "$FAKE_HOME/.local/bin/hippius-mem"
CUSTOM_CARGO="$WORK/custom-cargo"
mkdir -p "$CUSTOM_CARGO/bin"
cat > "$CUSTOM_CARGO/bin/hippius-mem" <<'STUB'
#!/bin/sh
[ "$1" = "brief" ] && printf 'cargo-bin brief\n'
exit 0
STUB
chmod +x "$CUSTOM_CARGO/bin/hippius-mem"

if printf '%s' "$_payload" | env -i HOME="$FAKE_HOME" CARGO_HOME="$CUSTOM_CARGO" PATH="$BASE_BIN" \
    "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-cargo" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! "$JQ_BIN" -e '.hookSpecificOutput.additionalContext | contains("cargo-bin brief")' "$WORK/out-cargo" >/dev/null; then
  echo "FAIL: session-brief did not fall back to CARGO_HOME/bin/hippius-mem"
  cat "$WORK/out-cargo"; exit 1
fi
echo "PASS: session-brief falls back to CARGO_HOME/bin/hippius-mem"

# --- Case 5: HIPPIUS_MEM_HOOKS_BYPASS=1 passes through -------------------------
if printf '%s' "$_payload" | env -i HOME="$FAKE_HOME" CARGO_HOME="$CUSTOM_CARGO" PATH="$BASE_BIN" \
    HIPPIUS_MEM_HOOKS_BYPASS=1 "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-bypass" 2>&1
then status=0; else status=$?; fi
if [ "$status" -ne 0 ] || ! "$JQ_BIN" -e '.continue == true and (.hookSpecificOutput == null)' "$WORK/out-bypass" >/dev/null; then
  echo "FAIL: HIPPIUS_MEM_HOOKS_BYPASS=1 did not pass through cleanly"
  cat "$WORK/out-bypass"; exit 1
fi
echo "PASS: HIPPIUS_MEM_HOOKS_BYPASS=1 passes through cleanly"

# --- Case 6: local-only git worktree (no origin remote) passes --repo <dirname> -
GIT_BIN_PATH=$(command -v git 2>/dev/null || true)
if [ -n "$GIT_BIN_PATH" ]; then
  GIT_BIN_DIR="$WORK/gitbin"
  mkdir -p "$GIT_BIN_DIR"
  ln -s "$GIT_BIN_PATH" "$GIT_BIN_DIR/git"

  LOCAL_GIT_REPO="$WORK/-my-local-repo"
  mkdir -p "$LOCAL_GIT_REPO/subdir"
  env HOME="$FAKE_HOME" GIT_CONFIG_NOSYSTEM=1 "$GIT_BIN_PATH" -C "$LOCAL_GIT_REPO" init -q

  cat > "$CUSTOM_CARGO/bin/hippius-mem" <<'STUB'
#!/bin/sh
printf 'args:%s\n' "$*"
exit 0
STUB
  chmod +x "$CUSTOM_CARGO/bin/hippius-mem"

  # shellcheck disable=SC2016
  _local_payload=$("$JQ_BIN" -nc --arg cwd "$LOCAL_GIT_REPO/subdir" '{session_id:"s-local", cwd:$cwd}')
  if printf '%s' "$_local_payload" | env -i HOME="$FAKE_HOME" CARGO_HOME="$CUSTOM_CARGO" \
      GIT_CONFIG_NOSYSTEM=1 PATH="$GIT_BIN_DIR:$BASE_BIN" \
      "$BASH_BIN" "$FAKE_HOOK" >"$WORK/out-local-repo" 2>&1
  then status=0; else status=$?; fi
  if [ "$status" -ne 0 ] || ! "$JQ_BIN" -e '.hookSpecificOutput.additionalContext | contains("args:brief --repo=-my-local-repo")' "$WORK/out-local-repo" >/dev/null; then
    echo "FAIL: local git repo without origin remote did not pass --repo=-my-local-repo"
    cat "$WORK/out-local-repo"; exit 1
  fi
  echo "PASS: local git worktree without origin remote passes --repo <dirname> to brief"
fi

# --- Case 7: a directory is never taken for the registered binary --------------
# `-x` is true for a directory. A bare `hippius-mem` command resolved against a
# cwd holding a hippius-mem/ directory hid the installed binary, so no brief.
DIR_CWD="$WORK/dir-cwd"
mkdir -p "$DIR_CWD/hippius-mem"
_n=0
for _cfg in .claude.json .cursor/mcp.json; do
  for _cmd in hippius-mem "$DIR_CWD/hippius-mem"; do
    _n=$((_n + 1))
    DIR_HOME="$WORK/dir-home-$_n"
    mkdir -p "$DIR_HOME/.cursor" "$DIR_HOME/.local/bin"
    printf '#!/bin/sh\necho installed-binary brief\n' > "$DIR_HOME/.local/bin/hippius-mem"
    chmod +x "$DIR_HOME/.local/bin/hippius-mem"
    # shellcheck disable=SC2016 # $c is a jq variable.
    "$JQ_BIN" -n --arg c "$_cmd" '{mcpServers: {"hippius-mem": {command: $c}}}' > "$DIR_HOME/$_cfg"
    if (cd "$DIR_CWD" && printf '%s' "$_payload" | env -i HOME="$DIR_HOME" PATH="$BASE_BIN" \
        "$BASH_BIN" "$FAKE_HOOK") >"$WORK/out-dir" 2>&1
    then status=0; else status=$?; fi
    if [ "$status" -ne 0 ] || ! "$JQ_BIN" -e '.hookSpecificOutput.additionalContext | contains("installed-binary brief")' "$WORK/out-dir" >/dev/null; then
      echo "FAIL: $_cfg command '$_cmd' resolved to a directory, hiding the installed binary"
      cat "$WORK/out-dir"; exit 1
    fi
  done
done
echo "PASS: a directory is never taken for the registered binary"

echo "PASS: session-brief hook guards unset HOME, discovers GUI/url-wired binaries, routes cwd, and escapes JSON"
