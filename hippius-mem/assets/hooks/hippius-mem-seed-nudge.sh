#!/usr/bin/env bash
#
# hippius-mem SessionStart hook — the one-time "seed existing memory" nudge.
#
# When `init` provisions a repo that ALREADY holds knowledge (a hand-written
# CLAUDE.md / AGENTS.md, or a personal Claude Code memory index under
# ~/.claude/projects/), it records the source paths in
# .hippius-mem/cache/seed-pending.json — and a teammate cloning the repo may
# have hand-written prose in CLAUDE.md / AGENTS.md with no gitignored cache yet.
# On session start this hook reminds the agent ONCE to lift the genuinely
# team-durable facts into hippius-mem. Marker-only CLAUDE.md / AGENTS.md files
# (containing only bare `# ...` headings and the `<!-- hippius-mem:start -->`…
# `<!-- hippius-mem:end -->` block `init` wrote) are stripped and ignored so a
# brand-new `init` never triggers a false nudge. Once the pass is done, creating
# .hippius-mem/cache/seeded suppresses this hook permanently.
#
# SessionStart hooks CANNOT block (exit 2 is ignored) and fire on
# startup/resume/clear/compact. This one only ever INJECTS context and
# self-suppresses via the seeded marker, so firing on every source is harmless.
#
# I/O (Claude Code hook protocol):
#   stdin (JSON):  { session_id, source, cwd, hook_event_name, ... }
#   stdout (JSON): {"continue":true}
#                | {"hookSpecificOutput":{"hookEventName":"SessionStart",
#                                         "additionalContext":"..."}}

set -u

pass_through() { printf '{"continue":true}\n'; exit 0; }
# shellcheck disable=SC2317,SC2329  # invoked indirectly via trap ERR; shellcheck
# renumbered this diagnostic (SC2317 up to 0.9.x, SC2329 from 0.10), so both
# codes are listed to stay clean whichever version a contributor has.
on_error() { pass_through; }
trap on_error ERR

# Return 0 iff $1 holds non-whitespace prose outside the hippius-mem marker
# region and bare `# ...` Markdown headings (matching Rust's
# `instruction_md_has_user_content` in `hippius-mem/src/setup/mod.rs`).
instruction_has_user_content() {
  local file="$1"
  [[ -s "$file" ]] || return 1
  local content=""
  content="$(<"$file")" || return 1
  local start_marker="<!-- hippius-mem:start -->"
  local end_marker="<!-- hippius-mem:end -->"
  while [[ "$content" == *"$start_marker"*"$end_marker"* ]]; do
    local prefix="${content%%"$start_marker"*}"
    local rest="${content#*"$start_marker"}"
    local suffix="${rest#*"$end_marker"}"
    content="${prefix}${suffix}"
  done
  local line trimmed
  while IFS= read -r line || [[ -n "$line" ]]; do
    trimmed="${line#"${line%%[![:space:]]*}"}"
    trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
    [[ -z "$trimmed" ]] && continue
    [[ "$trimmed" == \#* ]] && continue
    return 0
  done <<<"$content"
  return 1
}

command -v jq >/dev/null 2>&1 || pass_through

input="$(cat || true)"
[[ -n "$input" ]] || pass_through

[[ "${HIPPIUS_MEM_HOOKS_BYPASS:-0}" == "1" ]] && pass_through

# The hook ships at <repo>/.claude/hooks/. cd + pwd -P so a Grok-compat
# symlink at .claude/.claude/hooks/ → ../hooks still yields <repo>.
# `hippius-mem hook run` names the repository; a script run from a file
# (the tests, a repo that still holds the full script) derives it from its
# own location.
repo_root="${HIPPIUS_MEM_HOOK_REPO_ROOT:-}"
if [[ -z "$repo_root" ]]; then
  hook_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-}")" && pwd -P 2>/dev/null || echo "")"
  [[ -n "$hook_dir" ]] && repo_root="$(cd "$hook_dir/../.." && pwd -P 2>/dev/null || echo "")"
fi
[[ -n "$repo_root" ]] || pass_through

cache="$repo_root/.hippius-mem/cache"
# Already curated -> never nudge again.
[[ -f "$cache/seeded" ]] && pass_through

pending="$cache/seed-pending.json"
raw_candidates=""
if [[ -f "$pending" ]]; then
  raw_candidates="$(jq -r '.sources[]? // empty' "$pending" 2>/dev/null || echo "")"
fi
for md_name in CLAUDE.md AGENTS.md; do
  if [[ -f "$repo_root/$md_name" ]]; then
    raw_candidates="${raw_candidates}${raw_candidates:+$'\n'}$repo_root/$md_name"
  fi
done
[[ -n "$raw_candidates" ]] || pass_through

sources=""
seen_paths=$'\n'
while IFS= read -r candidate || [[ -n "$candidate" ]]; do
  [[ -n "$candidate" ]] || continue
  [[ "$seen_paths" == *$'\n'"$candidate"$'\n'* ]] && continue
  seen_paths="${seen_paths}${candidate}"$'\n'
  case "${candidate##*/}" in
    CLAUDE.md|AGENTS.md)
      instruction_has_user_content "$candidate" || continue
      ;;
    *)
      [[ -s "$candidate" ]] || continue
      ;;
  esac
  sources="${sources}${sources:+$'\n'}  - $candidate"
done <<<"$raw_candidates"
[[ -n "$sources" ]] || pass_through

# Build the directive with `read -r -d ''` over an UNQUOTED heredoc: it expands
# $sources / $cache but, unlike `directive="$(cat <<EOF ...)"`, involves no command
# substitution, so a literal apostrophe in the body cannot break bash's parse (the
# gotcha the recall-preflight and remember-nudge hooks document). `read -d ''`
# slurps to EOF and returns non-zero there, hence `|| true`.
read -r -d '' directive <<EOF || true
[hippius-mem seed checkpoint]

This repo has existing memory not yet lifted into shared team memory:
$sources

Do a one-time curated pass: read those sources, call mcp__hippius-mem__recall
(passing \`repo\` set to this repository's name) to avoid duplicating what is
already stored, then mcp__hippius-mem__remember (passing \`repo\` set to this
repository's name, or "global" for team-wide facts) ONLY the genuinely
team-durable facts (decisions, gotchas, conventions, references) — skip
personal preferences, per-session trivia, and anything obvious from the code or
git history. One self-contained fact per note, with a keyword-rich summary.

Style rules (how code in a language should be written: naming, comments,
error handling, idioms) belong in coding taste, not in notes. Run
\`hippius-mem taste import --json > plan.json\` from the repository root: it
finds the rules in these files and in .claude/rules, .cursor/rules,
.github/copilot-instructions.md and similar, and writes nothing. Review the
plan (set \`include\` and \`topic\` per rule), then apply it with
\`hippius-mem taste import --apply --plan-file plan.json\`. Rules from the team
owner land directly; anyone else's become proposals for the owner. The source
files are left as they are.

When the pass is done (or if nothing is worth lifting), dismiss this checkpoint:
  mkdir -p "$cache" && touch "$cache/seeded"

Only the human may set the bypass: HIPPIUS_MEM_HOOKS_BYPASS=1.
EOF

# Feed the directive to jq as a raw string argument so every character in it is
# JSON-escaped correctly for the additionalContext field.
jq -n --arg ctx "$directive" \
  '{hookSpecificOutput:{hookEventName:"SessionStart", additionalContext:$ctx}}'
exit 0
