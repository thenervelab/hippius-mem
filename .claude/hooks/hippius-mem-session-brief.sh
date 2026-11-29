#!/usr/bin/env bash
#
# hippius-mem SessionStart hook — inject a tiered digest of the team's live
# memory (its conventions, decisions, and recent gotchas) as session context.
#
# Recall is pull-only: an agent only finds a note it already suspects exists.
# This brief hands it the durable rules and recent gotchas up front, closing the
# unknown-unknowns gap. It is a nicety, never load-bearing: any failure (no
# binary, no config, offline, empty memory) injects nothing and passes through,
# so it never blocks or noisily fails a session start. SessionStart hooks cannot
# block (exit 2 is ignored), which suits an advisory injection.
#
# I/O (Claude Code hook protocol):
#   stdin (JSON):  { session_id, source, cwd, hook_event_name, ... }
#   stdout (JSON): {"continue":true}
#                | {"hookSpecificOutput":{"hookEventName":"SessionStart",
#                                         "additionalContext":"..."}}

set -u

pass_through() {
  printf '{"continue":true}\n'
  exit 0
}
# shellcheck disable=SC2317,SC2329  # invoked indirectly via trap ERR; shellcheck
# renumbered this diagnostic (SC2317 up to 0.9.x, SC2329 from 0.10), so both
# codes are listed to stay clean whichever version a contributor has.
on_error() { pass_through; }
trap on_error ERR

command -v jq >/dev/null 2>&1 || pass_through
[[ "${HIPPIUS_MEM_HOOKS_BYPASS:-0}" == "1" ]] && pass_through

input="$(cat || true)"

# Derive the target repository directory from stdin JSON `cwd`, falling back to
# resolving <repo> from BASH_SOURCE[0] (.claude/hooks/ or Grok's symlinked
# .claude/.claude/hooks/). Running `hippius-mem brief` inside that directory
# lets profile routing and default repo scope bind the actual project.
target_dir=""
if [[ -n "$input" ]]; then
  target_dir="$(jq -r '.cwd // empty' <<<"$input" 2>/dev/null || echo "")"
fi
if [[ -z "$target_dir" || ! -d "$target_dir" ]]; then
  hook_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P 2>/dev/null || echo "")"
  target_dir=""
  [[ -n "$hook_dir" ]] && target_dir="$(cd "$hook_dir/../.." && pwd -P 2>/dev/null || echo "")"
fi

# Resolve the hippius-mem binary: prefer PATH, then `.mcpServers["hippius-mem"].command`
# in ~/.claude.json, then the standard installer locations (~/.local/bin and
# $CARGO_HOME/bin) for HTTP-daemon (`.url`-wired) installs launched from GUI apps.
resolve_hippius_mem_bin() {
  local b=""
  b="$(command -v hippius-mem 2>/dev/null || true)"
  if [[ -n "$b" && -x "$b" ]]; then
    printf '%s' "$b"
    return 0
  fi
  if [[ -n "${HOME:-}" && -f "${HOME:-}/.claude.json" ]]; then
    b="$(jq -r '.mcpServers["hippius-mem"].command // empty' "${HOME:-}/.claude.json" 2>/dev/null || true)"
    if [[ -n "$b" && -x "$b" ]]; then
      printf '%s' "$b"
      return 0
    fi
  fi
  if [[ -n "${HOME:-}" && -x "${HOME:-}/.local/bin/hippius-mem" ]]; then
    printf '%s' "${HOME:-}/.local/bin/hippius-mem"
    return 0
  fi
  local cargo_home="${CARGO_HOME:-}"
  [[ -z "$cargo_home" && -n "${HOME:-}" ]] && cargo_home="${HOME:-}/.cargo"
  if [[ -n "$cargo_home" && -x "$cargo_home/bin/hippius-mem" ]]; then
    printf '%s' "$cargo_home/bin/hippius-mem"
    return 0
  fi
  return 1
}

bin="$(resolve_hippius_mem_bin || true)"
[[ -n "$bin" && -x "$bin" ]] || pass_through

if [[ -n "$target_dir" && -d "$target_dir" ]]; then
  cd "$target_dir" 2>/dev/null || pass_through
fi

# Render the brief, time-boxed so a slow cold sync cannot delay session start.
# `timeout`/`gtimeout` may be absent (macOS without coreutils); fall back to a
# plain run. Any non-zero exit or empty output injects nothing.
if command -v timeout >/dev/null 2>&1; then
  brief="$(timeout 8s "$bin" brief 2>/dev/null || true)"
elif command -v gtimeout >/dev/null 2>&1; then
  brief="$(gtimeout 8s "$bin" brief 2>/dev/null || true)"
else
  brief="$("$bin" brief 2>/dev/null || true)"
fi
[[ -n "$brief" ]] || pass_through

# Feed the brief to jq as a raw string so every character is JSON-escaped for the
# additionalContext field.
jq -n --arg ctx "$brief" \
  '{hookSpecificOutput:{hookEventName:"SessionStart", additionalContext:$ctx}}'
exit 0
