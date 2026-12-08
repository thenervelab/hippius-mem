#!/usr/bin/env bash
#
# hippius-mem Stop hook: the coding-taste adherence check.
#
# Taste delivered on the first edit of a language says what the team wants; it
# does not show the agent whether its finished changes follow it. Once per
# session, when the session edited files and taste applies to what changed,
# this hands the agent `hippius-mem taste check`'s review packet (the rules for
# each changed language beside the changed hunks) and asks it to review and fix
# before it finishes. Whether a hunk breaks a rule is the agent's judgment; the
# hook only makes sure the question is asked.
#
# Loop safety is the whole risk with Stop hooks (blocking forces another turn,
# which triggers Stop again). Three guards prevent a loop:
#   - honor `stop_hook_active` / `stopHookActive`: a stop that is already a
#     hook-driven continuation passes through.
#   - a per-session marker, written BEFORE the block: the check fires at most
#     once per session, even if the agent stops again without fixing anything.
#   - every failure passes through: no jq, no hippius-mem, a binary too old to
#     know `taste check`, a daemon that is down, or any error in this script.
#
# "The session edited files" is read from the transcript (an Edit / Write /
# MultiEdit / NotebookEdit tool call by the main agent), or, for edits a
# subagent made or a host without a transcript, from the per-session lists the
# edit hook (hippius-mem-recall-preflight.sh) keeps. A stop with no edits
# writes no marker, so a later stop in the same session can still check.
#
# I/O (Claude Code & Grok hook protocol):
#   stdin (JSON):  { session_id / sessionId, stop_hook_active / stopHookActive,
#                    transcript_path / transcriptPath, ... }
#   stdout (JSON): {"continue":true} | {"decision":"block"|"deny","reason":"..."}

set -u

pass_through() { printf '{"continue":true}\n'; exit 0; }
# shellcheck disable=SC2317,SC2329  # invoked indirectly via trap ERR; shellcheck
# renumbered this diagnostic (SC2317 up to 0.9.x, SC2329 from 0.10), so both
# codes are listed to stay clean whichever version a contributor has.
on_error() { pass_through; }
trap on_error ERR

command -v jq >/dev/null 2>&1 || pass_through

input="$(cat || true)"
[[ -n "$input" ]] || pass_through

[[ "${HIPPIUS_MEM_HOOKS_BYPASS:-0}" == "1" ]] && pass_through

# Already inside a stop-hook continuation -> do not block again (loop guard).
active="$(jq -r '.stop_hook_active // .stopHookActive // false' <<<"$input" 2>/dev/null || echo false)"
[[ "$active" == "true" ]] && pass_through

session_id="$(jq -r '.session_id // .sessionId // "unknown"' <<<"$input" 2>/dev/null || echo unknown)"
transcript="$(jq -r '.transcript_path // .transcriptPath // empty' <<<"$input" 2>/dev/null || echo "")"

# cd + pwd -P so a Grok-compat symlink at .claude/.claude/hooks/ -> ../hooks
# still yields <repo>, not <repo>/.claude.
hook_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P 2>/dev/null || echo "")"
repo_root=""
[[ -n "$hook_dir" ]] && repo_root="$(cd "$hook_dir/../.." && pwd -P 2>/dev/null || echo "")"
[[ -n "$repo_root" ]] || pass_through

# Hash the session id for file names so a stray "/" or ".." in it cannot
# escape the cache dir. The same hash names the edit hook's per-session files.
if command -v shasum >/dev/null 2>&1; then
  sid="$(printf %s "$session_id" | shasum -a 256 | cut -c1-16)"
elif command -v sha256sum >/dev/null 2>&1; then
  sid="$(printf %s "$session_id" | sha256sum | cut -c1-16)"
else
  pass_through
fi

dir="$repo_root/.hippius-mem/cache/taste-check"
marker="$dir/$sid.done"
[[ -f "$marker" ]] && pass_through

# Did this session edit anything? The transcript names each tool call as
# `"name":"Edit"`; prose that mentions a tool has its quotes escaped (\"), so
# it cannot match. The edit hook's `.paths` / `.taste` lists (also the
# subagents' `.agent-*` ones) exist only once an edit was attempted.
edited=0
if [[ -n "$transcript" && -f "$transcript" ]]; then
  if grep -Eq '"name":[[:space:]]*"(Edit|Write|MultiEdit|NotebookEdit)"' "$transcript" 2>/dev/null; then
    edited=1
  fi
fi
if (( edited == 0 )); then
  for seen in "$repo_root/.hippius-mem/cache/recall-tokens/$sid".*; do
    case "$seen" in
      *.paths|*.taste) [[ -f "$seen" ]] && edited=1 ;;
    esac
  done
fi
(( edited == 1 )) || pass_through

# Resolve the CLI like the edit hook does: PATH first, then the standard
# installer targets, so a session launched from a GUI app without the user's
# PATH still finds it.
resolve_hippius_mem_bin() {
  local b=""
  b="$(command -v hippius-mem 2>/dev/null || true)"
  if [[ -n "$b" && -x "$b" ]]; then
    printf '%s' "$b"
    return 0
  fi
  local candidate
  local cargo_home="${CARGO_HOME:-}"
  [[ -z "$cargo_home" && -n "${HOME:-}" ]] && cargo_home="${HOME:-}/.cargo"
  for candidate in \
    "${HOME:+${HOME}/.local/bin/hippius-mem}" \
    "${cargo_home:+${cargo_home}/bin/hippius-mem}" \
    "${HIPPIUS_MEM_SYSTEM_PREFIX:-}/opt/homebrew/bin/hippius-mem" \
    "${HIPPIUS_MEM_SYSTEM_PREFIX:-}/usr/local/bin/hippius-mem"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      printf '%s' "$candidate"
      return 0
    fi
  done
  return 1
}
hm_bin="$(resolve_hippius_mem_bin || true)"
[[ -n "$hm_bin" ]] || pass_through

# `taste check` exits 0 with no output when nothing changed, no taste applies,
# or the daemon cannot be asked. Any non-zero exit (a binary from before
# `taste check`, which rejects the subcommand) passes through. stderr is
# dropped: it carries only diagnostics.
packet=""
if ! packet="$("$hm_bin" taste check --repo-root "$repo_root" </dev/null 2>/dev/null)"; then
  pass_through
fi
[[ -n "${packet//[[:space:]]/}" ]] || pass_through

# Record first so a retried block still fires exactly once.
mkdir -p "$dir" 2>/dev/null || pass_through
: >"$marker" 2>/dev/null || pass_through

# Claude Code honors `decision: "block"` (snake_case envelope); Grok honors
# `decision: "deny"` (camelCase envelope), as in hippius-mem-remember-nudge.sh.
decision="block"
if jq -e '(.sessionId != null and .session_id == null) or (.hookEventName != null and .hook_event_name == null)' <<<"$input" >/dev/null 2>&1; then
  decision="deny"
fi

# The packet goes to jq as an argument, which JSON-escapes every character.
jq -n --arg d "$decision" --arg r "$packet

This check fires once per session. Only the human may set the bypass:
HIPPIUS_MEM_HOOKS_BYPASS=1." '{decision: $d, reason: $r}'
exit 0
