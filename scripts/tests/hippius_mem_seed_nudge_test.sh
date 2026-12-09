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

echo "PASS: seed-nudge hook ignores marker-only instruction files, nudges on real user content, honors seeded marker, and honors bypass"
