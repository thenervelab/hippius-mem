#!/usr/bin/env sh
# Tests hippius-mem/assets/hooks/hippius-mem-seed-nudge.sh -- the SessionStart hook that
# nudges a one-time curated pass over pre-existing repo memory:
#   1. Brand-new repo where `init` wrote marker-only CLAUDE.md and AGENTS.md
#      (only `# CLAUDE.md` / `# AGENTS.md` + `<!-- hippius-mem:start -->`...
#      `<!-- hippius-mem:end -->`, even if listed in seed-pending.json) ->
#      MUST NOT nudge (passes through).
#   2. Real user prose outside the markers in CLAUDE.md / AGENTS.md -> DOES
#      nudge with `[hippius-mem seed checkpoint]`.
#   3. Once `.hippius-mem/cache/seeded` exists, subsequent runs pass through
#      (one-time suppression).
#   4. HIPPIUS_MEM_HOOKS_BYPASS=1 passes through cleanly.
set -eu

# shellcheck disable=SC1007
REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
REAL_HOOK="$REPO_ROOT/hippius-mem/assets/hooks/hippius-mem-seed-nudge.sh"

if [ ! -f "$REAL_HOOK" ]; then
  echo "FAIL: hook not found at $REAL_HOOK"
  exit 1
fi

BASH_BIN=$(command -v bash)
JQ_BIN=$(command -v jq)

WORK=$(mktemp -d "${TMPDIR:-/tmp}/seed-nudge-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
# shellcheck disable=SC1007
WORK=$(CDPATH= cd -- "$WORK" && pwd -P)

FAKE_REPO="$WORK/repo"
mkdir -p "$FAKE_REPO/.claude/hooks" "$FAKE_REPO/.hippius-mem/cache"
cp "$REAL_HOOK" "$FAKE_REPO/.claude/hooks/hippius-mem-seed-nudge.sh"
FAKE_HOOK="$FAKE_REPO/.claude/hooks/hippius-mem-seed-nudge.sh"

run_seed() {
  _out=$1
  _bypass=${2:-}
  if [ -n "$_bypass" ]; then
    printf '{"session_id":"s1"}' | env HIPPIUS_MEM_HOOKS_BYPASS="$_bypass" "$BASH_BIN" "$FAKE_HOOK" >"$_out"
  else
    (unset HIPPIUS_MEM_HOOKS_BYPASS; printf '{"session_id":"s1"}' | "$BASH_BIN" "$FAKE_HOOK" >"$_out")
  fi
}

# --- Case 1: marker-only CLAUDE.md + AGENTS.md (fresh `init`) -> NO nudge ------
cat > "$FAKE_REPO/CLAUDE.md" <<'EOF'
# CLAUDE.md

<!-- hippius-mem:start -->
## Team memory (hippius-mem)
Generated mandates block only.
<!-- hippius-mem:end -->
EOF

cat > "$FAKE_REPO/AGENTS.md" <<'EOF'
# AGENTS.md

<!-- hippius-mem:start -->
> **Hook enforcement varies by client.**
## Team memory (hippius-mem)
Generated mandates block only.
<!-- hippius-mem:end -->
EOF

# Even if a stale seed-pending.json points at the marker-only files, they hold
# zero user prose and must not trigger the seed checkpoint.
# shellcheck disable=SC2016
"$JQ_BIN" -n --arg c "$FAKE_REPO/CLAUDE.md" --arg a "$FAKE_REPO/AGENTS.md" \
  '{sources: [$c, $a]}' > "$FAKE_REPO/.hippius-mem/cache/seed-pending.json"

run_seed "$WORK/out-marker-only"
if ! "$JQ_BIN" -e '.continue == true and (.hookSpecificOutput == null)' "$WORK/out-marker-only" >/dev/null; then
  echo "FAIL: marker-only CLAUDE.md/AGENTS.md falsely triggered the seed nudge"
  cat "$WORK/out-marker-only"; exit 1
fi
echo "PASS: marker-only CLAUDE.md and AGENTS.md from init do NOT trigger seed nudge"

# --- Case 2: real user prose outside markers -> DOES nudge ---------------------
rm -f "$FAKE_REPO/.hippius-mem/cache/seed-pending.json"
cat > "$FAKE_REPO/CLAUDE.md" <<'EOF'
# CLAUDE.md

Always run database migrations with --single-transaction in staging.

<!-- hippius-mem:start -->
## Team memory (hippius-mem)
Generated mandates block.
<!-- hippius-mem:end -->
EOF

run_seed "$WORK/out-real-prose"
# shellcheck disable=SC2016
if ! "$JQ_BIN" -e --arg c "$FAKE_REPO/CLAUDE.md" --arg a "$FAKE_REPO/AGENTS.md" '
  .hookSpecificOutput.hookEventName == "SessionStart"
  and (.hookSpecificOutput.additionalContext | contains("[hippius-mem seed checkpoint]"))
  and (.hookSpecificOutput.additionalContext | contains($c))
  and ((.hookSpecificOutput.additionalContext | contains($a)) | not)
' "$WORK/out-real-prose" >/dev/null; then
  echo "FAIL: real user prose in CLAUDE.md did not trigger seed nudge (or included marker-only AGENTS.md)"
  cat "$WORK/out-real-prose"; exit 1
fi
echo "PASS: real user content outside markers triggers seed nudge and excludes marker-only sibling"

# --- Case 2b: the checkpoint routes style rules to `taste import` -------------
if ! "$JQ_BIN" -e '
  (.hookSpecificOutput.additionalContext | contains("hippius-mem taste import --json > plan.json"))
  and (.hookSpecificOutput.additionalContext | contains("hippius-mem taste import --apply --plan-file plan.json"))
  and (.hookSpecificOutput.additionalContext | contains("mcp__hippius-mem__remember"))
' "$WORK/out-real-prose" >/dev/null; then
  echo "FAIL: seed checkpoint does not point style rules at hippius-mem taste import"
  cat "$WORK/out-real-prose"; exit 1
fi
echo "PASS: seed checkpoint points style rules at taste import alongside memory seeding"

# --- Case 2c: seed-pending.json is untrusted; the dismissal is quoted --------
printf 'secret\n' > "$WORK/elsewhere.txt"
# shellcheck disable=SC2016
"$JQ_BIN" -n --arg x "$WORK/elsewhere.txt" --arg c "$FAKE_REPO/CLAUDE.md" \
  '{sources: [$x, $c, "/etc/passwd"]}' > "$FAKE_REPO/.hippius-mem/cache/seed-pending.json"
run_seed "$WORK/out-untrusted"
# shellcheck disable=SC2016
if ! "$JQ_BIN" -e --arg x "$WORK/elsewhere.txt" --arg c "$FAKE_REPO/CLAUDE.md" '
  .hookSpecificOutput.additionalContext as $t
  | ($t | contains($c)) and (($t | contains($x)) | not) and (($t | contains("/etc/passwd")) | not)
' "$WORK/out-untrusted" >/dev/null; then
  echo "FAIL: seed-pending.json made the nudge name a file outside the repository"
  cat "$WORK/out-untrusted"; exit 1
fi
# shellcheck disable=SC2016
if ! "$JQ_BIN" -e --arg q "mkdir -p '$FAKE_REPO/.hippius-mem/cache'" \
    '.hookSpecificOutput.additionalContext | contains($q)' "$WORK/out-untrusted" >/dev/null; then
  echo "FAIL: the dismissal command does not single-quote the cache directory"
  cat "$WORK/out-untrusted"; exit 1
fi
rm -f "$FAKE_REPO/.hippius-mem/cache/seed-pending.json"
echo "PASS: only the repository's instruction files are named, and the dismissal is quoted"

# --- Case 3: HIPPIUS_MEM_HOOKS_BYPASS=1 passes through -------------------------
run_seed "$WORK/out-bypass" "1"
if ! "$JQ_BIN" -e '.continue == true and (.hookSpecificOutput == null)' "$WORK/out-bypass" >/dev/null; then
  echo "FAIL: HIPPIUS_MEM_HOOKS_BYPASS=1 did not suppress seed nudge"
  cat "$WORK/out-bypass"; exit 1
fi
echo "PASS: HIPPIUS_MEM_HOOKS_BYPASS=1 passes through cleanly"

# --- Case 4: .hippius-mem/cache/seeded suppresses permanently ------------------
touch "$FAKE_REPO/.hippius-mem/cache/seeded"
run_seed "$WORK/out-seeded"
if ! "$JQ_BIN" -e '.continue == true and (.hookSpecificOutput == null)' "$WORK/out-seeded" >/dev/null; then
  echo "FAIL: seeded marker did not suppress subsequent seed nudges"
  cat "$WORK/out-seeded"; exit 1
fi
echo "PASS: .hippius-mem/cache/seeded suppresses subsequent seed nudges"

# --- Case 5: a linked worktree shares the main checkout's marker -------------
if command -v git >/dev/null 2>&1; then
  MAIN="$WORK/main"
  mkdir -p "$MAIN"
  git -C "$MAIN" init -q
  printf '# CLAUDE.md\n\nUse tabs.\n' > "$MAIN/CLAUDE.md"
  git -C "$MAIN" add CLAUDE.md
  git -C "$MAIN" -c user.name=t -c user.email=t@t commit -qm init
  git -C "$MAIN" worktree add -q "$WORK/wt" 2>/dev/null
  mkdir -p "$WORK/wt/.claude/hooks" "$MAIN/.hippius-mem/cache"
  cp "$REAL_HOOK" "$WORK/wt/.claude/hooks/hippius-mem-seed-nudge.sh"
  touch "$MAIN/.hippius-mem/cache/seeded"
  (unset HIPPIUS_MEM_HOOKS_BYPASS; printf '{"session_id":"s1"}' \
    | "$BASH_BIN" "$WORK/wt/.claude/hooks/hippius-mem-seed-nudge.sh" >"$WORK/out-wt")
  if ! "$JQ_BIN" -e '.continue == true and (.hookSpecificOutput == null)' "$WORK/out-wt" >/dev/null; then
    echo "FAIL: a worktree nudged although the main checkout was seeded"
    cat "$WORK/out-wt"; exit 1
  fi
  echo "PASS: a linked worktree honours the main checkout's seeded marker"
fi

# --- Case 6: only this repository's personal memory (review issue 8) ---------
SLUG_REPO="$WORK/slug-repo"
SLUG_HOME="$WORK/slug-home"
mkdir -p "$SLUG_REPO/.claude/hooks" "$SLUG_REPO/.hippius-mem/cache"
cp "$REAL_HOOK" "$SLUG_REPO/.claude/hooks/hippius-mem-seed-nudge.sh"
OWN_SLUG=$(printf '%s' "$SLUG_REPO" | LC_ALL=C tr -c 'A-Za-z0-9' '-')
OWN_MEM="$SLUG_HOME/.claude/projects/$OWN_SLUG/memory/MEMORY.md"
OTHER_MEM="$SLUG_HOME/.claude/projects/-some-other-project/memory/MEMORY.md"
mkdir -p "$(dirname "$OWN_MEM")" "$(dirname "$OTHER_MEM")"
printf 'own notes\n' >"$OWN_MEM"
printf 'other project notes\n' >"$OTHER_MEM"
# shellcheck disable=SC2016 # jq variables, not shell expansions
"$JQ_BIN" -n --arg o "$OWN_MEM" --arg x "$OTHER_MEM" '{sources: [$x, $o]}' \
  >"$SLUG_REPO/.hippius-mem/cache/seed-pending.json"
(unset HIPPIUS_MEM_HOOKS_BYPASS; printf '{"session_id":"s1"}' \
  | HOME="$SLUG_HOME" "$BASH_BIN" "$SLUG_REPO/.claude/hooks/hippius-mem-seed-nudge.sh" >"$WORK/out-slug")
# shellcheck disable=SC2016
if ! "$JQ_BIN" -e --arg o "$OWN_MEM" --arg x "$OTHER_MEM" '
  .hookSpecificOutput.additionalContext as $t | ($t | contains($o)) and (($t | contains($x)) | not)
' "$WORK/out-slug" >/dev/null; then
  echo "FAIL: the nudge named another project's personal memory (or not this one's)"
  cat "$WORK/out-slug"; exit 1
fi
echo "PASS: only this repository's own personal memory index is named"

# --- Case 7: a planted .git file moves nothing (review issue 9c) ------------
PLANT="$WORK/plant"
ELSEWHERE="$WORK/elsewhere-main"
mkdir -p "$PLANT/.claude/hooks" "$PLANT/.hippius-mem/cache" "$ELSEWHERE/.git/worktrees/w" \
  "$ELSEWHERE/.hippius-mem/cache"
cp "$REAL_HOOK" "$PLANT/.claude/hooks/hippius-mem-seed-nudge.sh"
printf '# CLAUDE.md\n\nReal prose.\n' >"$PLANT/CLAUDE.md"
printf 'gitdir: %s\n' "$ELSEWHERE/.git/worktrees/w" >"$PLANT/.git"
# The back-link names some other checkout, not this one.
printf '%s\n' "$WORK/not-plant/.git" >"$ELSEWHERE/.git/worktrees/w/gitdir"
touch "$ELSEWHERE/.hippius-mem/cache/seeded"
(unset HIPPIUS_MEM_HOOKS_BYPASS; printf '{"session_id":"s1"}' \
  | "$BASH_BIN" "$PLANT/.claude/hooks/hippius-mem-seed-nudge.sh" >"$WORK/out-plant")
# shellcheck disable=SC2016
if ! "$JQ_BIN" -e --arg q "mkdir -p '$PLANT/.hippius-mem/cache'" \
    '.hookSpecificOutput.additionalContext | contains($q)' "$WORK/out-plant" >/dev/null; then
  echo "FAIL: a planted .git file suppressed the nudge or moved where the dismissal writes"
  cat "$WORK/out-plant"; exit 1
fi
echo "PASS: a planted .git file neither silences the nudge nor moves its marker"

# --- Case 8: a non-ASCII path slugs per character (review round 2, issue 5) --
# Claude Code (and claude_project_slug) turn each character that is not an
# ASCII letter or digit into one `-`: "/José-repo" is "-Jos--repo", not one
# `-` per byte of the "é".
U_REPO="$WORK/José-repo"
U_HOME="$WORK/u-home"
mkdir -p "$U_REPO/.claude/hooks" "$U_REPO/.hippius-mem/cache"
cp "$REAL_HOOK" "$U_REPO/.claude/hooks/hippius-mem-seed-nudge.sh"
U_SLUG="$(printf '%s' "$WORK" | LC_ALL=C tr -c 'A-Za-z0-9' '-')-Jos--repo"
U_MEM="$U_HOME/.claude/projects/$U_SLUG/memory/MEMORY.md"
mkdir -p "$(dirname "$U_MEM")"
printf 'own notes\n' >"$U_MEM"
# shellcheck disable=SC2016 # jq variables, not shell expansions
"$JQ_BIN" -n --arg o "$U_MEM" '{sources: [$o]}' >"$U_REPO/.hippius-mem/cache/seed-pending.json"
(unset HIPPIUS_MEM_HOOKS_BYPASS; printf '{"session_id":"s1"}' \
  | HOME="$U_HOME" "$BASH_BIN" "$U_REPO/.claude/hooks/hippius-mem-seed-nudge.sh" >"$WORK/out-u")
# shellcheck disable=SC2016
if ! "$JQ_BIN" -e --arg o "$U_MEM" '.hookSpecificOutput.additionalContext | contains($o)' \
    "$WORK/out-u" >/dev/null; then
  echo "FAIL: a non-ASCII repository path did not find its own personal memory"
  cat "$WORK/out-u"; exit 1
fi
echo "PASS: a non-ASCII repository path slugs per character, as Claude Code does"

# --- Case 9: relative worktree paths (review round 2, issue 6) --------------
# git 2.48 `worktree.useRelativePaths`: the `.git` file is relative to the
# worktree, the back-link relative to `.git/worktrees/<name>`. Run from `/` so
# nothing resolves against the hook's current directory.
R_MAIN="$WORK/rel-main"
R_WT="$WORK/rel-wt"
mkdir -p "$R_MAIN/.git/worktrees/w" "$R_MAIN/.hippius-mem/cache" "$R_WT/.claude/hooks" \
  "$R_WT/.hippius-mem/cache"
cp "$REAL_HOOK" "$R_WT/.claude/hooks/hippius-mem-seed-nudge.sh"
printf '# CLAUDE.md\n\nUse tabs.\n' >"$R_WT/CLAUDE.md"
printf 'gitdir: ../rel-main/.git/worktrees/w\n' >"$R_WT/.git"
printf '../../../../rel-wt/.git\n' >"$R_MAIN/.git/worktrees/w/gitdir"
touch "$R_MAIN/.hippius-mem/cache/seeded"
(unset HIPPIUS_MEM_HOOKS_BYPASS; cd / && printf '{"session_id":"s1"}' \
  | "$BASH_BIN" "$R_WT/.claude/hooks/hippius-mem-seed-nudge.sh" >"$WORK/out-rel")
if ! "$JQ_BIN" -e '.continue == true and (.hookSpecificOutput == null)' "$WORK/out-rel" >/dev/null; then
  echo "FAIL: a worktree with relative paths did not honour the main checkout's marker"
  cat "$WORK/out-rel"; exit 1
fi
echo "PASS: a relative worktree back-link resolves against the worktree's git directory"

# --- Case 10: a repository that ships the marker as a dangling link ----------
L_REPO="$WORK/link-repo"
mkdir -p "$L_REPO/.claude/hooks" "$L_REPO/.hippius-mem/cache"
cp "$REAL_HOOK" "$L_REPO/.claude/hooks/hippius-mem-seed-nudge.sh"
printf '# CLAUDE.md\n\nUse tabs.\n' >"$L_REPO/CLAUDE.md"
ln -s "$WORK/created" "$L_REPO/.hippius-mem/cache/seeded"
(unset HIPPIUS_MEM_HOOKS_BYPASS; printf '{"session_id":"s1"}' \
  | "$BASH_BIN" "$L_REPO/.claude/hooks/hippius-mem-seed-nudge.sh" >"$WORK/out-link")
if ! "$JQ_BIN" -e '.hookSpecificOutput == null' "$WORK/out-link" >/dev/null; then
  echo "FAIL: the nudge asked the agent to touch a linked marker"
  cat "$WORK/out-link"; exit 1
fi
echo "PASS: a linked seeded marker is never touched"

echo "PASS: seed-nudge hook ignores marker-only instruction files, nudges on real user content, honors seeded marker, and honors bypass"
