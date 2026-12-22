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
# .hippius-mem/cache/seeded suppresses this hook permanently. A linked git
# worktree also honours the main checkout's marker, so one pass covers every
# worktree of the repository (a separate clone still asks once). The main
# checkout is found from git's own worktree back-link (no git command, so no
# minimum git version), and the dismissal only ever writes this checkout's own
# .hippius-mem/cache: a planted `.git` file cannot move where it writes.
#
# seed-pending.json is a file in the checkout, so it is not trusted: only the
# repository's own CLAUDE.md / AGENTS.md and the Claude Code memory index of
# this repository (or its main checkout) are ever named, whatever it lists.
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

# Whether .hippius-mem/cache under $1 has no symlink or non-directory component.
state_dir_safe() {
  local path="$1" part
  for part in .hippius-mem cache; do
    path="$path/$part"
    [[ -L "$path" ]] && return 1
    [[ -e "$path" && ! -d "$path" ]] && return 1
  done
  return 0
}

state_dir_safe "$repo_root" || pass_through
cache="$repo_root/.hippius-mem/cache"
# A linked worktree's `.git` file names `<common>/.git/worktrees/<name>`, and
# git keeps the way back in that directory's `gitdir` file. The main checkout
# counts only when that back-link names this checkout's `.git`, so a `.git`
# file planted to point anywhere else is ignored. Either path may be relative
# (git 2.48 `worktree.useRelativePaths`): the `.git` file's to this checkout,
# the back-link to the worktree's directory under `.git/worktrees`.
main_root=""
if [[ -f "$repo_root/.git" ]]; then
  gitdir_line="$(head -n 1 "$repo_root/.git" 2>/dev/null || echo "")"
  worktree_dir="${gitdir_line#gitdir: }"
  [[ "$worktree_dir" == /* ]] || worktree_dir="$repo_root/$worktree_dir"
  if [[ "$gitdir_line" == "gitdir: "* && -f "$worktree_dir/gitdir" ]]; then
    back_link="$(head -n 1 "$worktree_dir/gitdir" 2>/dev/null || echo "")"
    [[ "$back_link" == /* ]] || back_link="$worktree_dir/$back_link"
    back_dir="$(cd "$(dirname "$back_link")" 2>/dev/null && pwd -P || echo "")"
    common_dir="$(cd "$worktree_dir/../.." 2>/dev/null && pwd -P || echo "")"
    if [[ "${back_link##*/}" == ".git" && "$back_dir" == "$repo_root" && "$common_dir" == /*/.git ]]; then
      main_root="${common_dir%/.git}"
    fi
  fi
fi
# The nudge has the agent `touch` this marker, which would write through a link
# that the repository shipped.
[[ -L "$cache/seeded" ]] && pass_through
# Already curated -> never nudge again.
[[ -f "$cache/seeded" ]] && pass_through
[[ -n "$main_root" && -f "$main_root/.hippius-mem/cache/seeded" ]] && pass_through

# Claude Code's per-project directory name for a path: every character that is
# not an ASCII letter or digit becomes `-` (as `claude_project_slug` in
# hippius-mem/src/setup/mod.rs). Per character, not per byte: the UTF-8
# continuation bytes (0x80-0xBF) are dropped first, so a multi-byte character
# leaves only its lead byte, which then becomes one `-`.
project_slug() {
  printf '%s' "$1" | LC_ALL=C tr -d '\200-\277' | LC_ALL=C tr -c 'A-Za-z0-9' '-'
}

# Whether $1 is a regular file (or link staying inside $repo_root) so a repo
# symlink to a file outside the repository (e.g. ~/.aws/credentials) is never
# read or suggested for team memory.
file_within_repo() {
  local cur="$1" hops=0
  [[ -e "$cur" ]] || return 1
  while [[ -L "$cur" ]]; do
    hops=$((hops + 1))
    (( hops <= 16 )) || return 1
    local resolved_dir target target_dir
    resolved_dir="$(cd "$(dirname "$cur")" 2>/dev/null && pwd -P || echo "")"
    target="$(readlink "$cur" 2>/dev/null || echo "")"
    [[ -n "$target" && -n "$resolved_dir" ]] || return 1
    [[ "$target" == /* ]] || target="$resolved_dir/$target"
    target_dir="$(cd "$(dirname "$target")" 2>/dev/null && pwd -P || echo "")"
    [[ -n "$target_dir" ]] || return 1
    case "$target_dir" in
      "$repo_root"|"$repo_root"/*) ;;
      *) return 1 ;;
    esac
    cur="$target_dir/${target##*/}"
  done
  [[ -f "$cur" ]]
}

# Whether $1 is a source this nudge may name (see the header).
allowed_source() {
  local path="$1"
  case "$path" in
    *$'\n'*|*/../*|*/./*) return 1 ;;
    "$repo_root/CLAUDE.md"|"$repo_root/AGENTS.md")
      file_within_repo "$path"
      return $?
      ;;
  esac
  [[ -n "${HOME:-}" ]] || return 1
  # Only this repository's own personal memory, never another project's.
  [[ "$path" == "$HOME/.claude/projects/$(project_slug "$repo_root")/memory/MEMORY.md" ]] && return 0
  [[ -n "$main_root" && "$path" == "$HOME/.claude/projects/$(project_slug "$main_root")/memory/MEMORY.md" ]] && return 0
  return 1
}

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
  allowed_source "$candidate" || continue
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

# The dismissal command quotes the directory for the shell: single quotes,
# with each embedded single quote written as '\''.
sq="'"
quoted_cache="'${cache//$sq/$sq\\$sq$sq}'"

# Build the directive with `read -r -d ''` over an UNQUOTED heredoc: it expands
# $sources / $quoted_cache but, unlike `directive="$(cat <<EOF ...)"`, involves no command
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
  mkdir -p $quoted_cache && touch $quoted_cache/seeded

Only the human may set the bypass: HIPPIUS_MEM_HOOKS_BYPASS=1.
EOF

# Feed the directive to jq as a raw string argument so every character in it is
# JSON-escaped correctly for the additionalContext field.
jq -n --arg ctx "$directive" \
  '{hookSpecificOutput:{hookEventName:"SessionStart", additionalContext:$ctx}}'
exit 0
