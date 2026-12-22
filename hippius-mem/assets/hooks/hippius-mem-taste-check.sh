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
# The review covers only the files this session edited, never the whole
# working tree: the user may have uncommitted work of their own, and the agent
# must not be told it is the agent's to rewrite. The files are the union of
#   - `<session>.edited`, which the edit hook (hippius-mem-recall-preflight.sh)
#     appends to on every allowed in-repo edit, by the main agent or any
#     subagent (it is keyed on the session alone);
#   - the edit hook's path-notes lists (`<session>.paths`, and the subagents'
#     `<session>.agent-*.paths`), which an edit hook from before `.edited`
#     existed still writes;
#   - the main agent's Edit / Write / MultiEdit / NotebookEdit calls in the
#     transcript (covers NotebookEdit, which the edit hook does not see).
# The diff starts from `<session>.base`, the commit the edit hook saw at the
# session's first edit, so work the session committed before stopping is still
# reviewed. A stop with no edited files writes no marker, so a later stop in
# the same session can still check.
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

# The session's identity: its id or, from a host that sends none, its
# transcript path. With neither there is nothing to tell one session from
# another, so per-session state is never shared under a stand-in name.
session_id="$(jq -r '([.session_id, .sessionId, .conversationId] | map(strings | select(length > 0)) | first) // ([.transcript_path, .transcriptPath] | map(strings | select(length > 0)) | first | select(. != null) | "transcript:" + .) // empty' <<<"$input" 2>/dev/null || echo "")"
# Without an identity the check could fire at every stop (a host that also
# sends no `stop_hook_active` would loop): skip it, failing open.
[[ -n "$session_id" ]] || pass_through
transcript="$(jq -r '.transcript_path // .transcriptPath // empty' <<<"$input" 2>/dev/null || echo "")"

# cd + pwd -P so a Grok-compat symlink at .claude/.claude/hooks/ -> ../hooks
# still yields <repo>, not <repo>/.claude.
# `hippius-mem hook run` names the repository; a script run from a file
# (the tests, a repo that still holds the full script) derives it from its
# own location.
repo_root="${HIPPIUS_MEM_HOOK_REPO_ROOT:-}"
if [[ -z "$repo_root" ]]; then
  hook_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-}")" && pwd -P 2>/dev/null || echo "")"
  [[ -n "$hook_dir" ]] && repo_root="$(cd "$hook_dir/../.." && pwd -P 2>/dev/null || echo "")"
fi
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

# Whether the hook's state directory .hippius-mem/cache/<$1> can be written
# without following a link: no component may be a symbolic link or a
# non-directory. A cloned repository can ship `.hippius-mem` as a link to a
# directory of the user's; this hook must not write its files there. The same
# goes for a file of this session's in it: none whose name starts with $2 may be
# a link.
state_dir_safe() {
  local path="$repo_root" part
  for part in .hippius-mem cache "$1"; do
    path="$path/$part"
    [[ -L "$path" ]] && return 1
    [[ -e "$path" && ! -d "$path" ]] && return 1
  done
  for path in "$path/$2"*; do
    [[ -L "$path" ]] && return 1
  done
  return 0
}

state_dir_safe taste-check "$sid" || pass_through
state_dir_safe recall-tokens "$sid" || pass_through
dir="$repo_root/.hippius-mem/cache/taste-check"
marker="$dir/$sid.done"
[[ -f "$marker" ]] && pass_through

# Which files did this session edit? See the header for the three sources.
# The transcript names each tool call as `"name":"Edit"`; prose that mentions
# a tool has its quotes escaped (\"), so the grep prefilter cannot match it,
# and `fromjson?` skips any line that is not a JSON object.
tokens_dir="$repo_root/.hippius-mem/cache/recall-tokens"
edited_files=""
for list in "$tokens_dir/$sid.edited" "$tokens_dir/$sid.paths" "$tokens_dir/$sid".agent-*.paths; do
  [[ -f "$list" ]] || continue
  edited_files+="$(cat "$list" 2>/dev/null || true)"$'\n'
done
if [[ -n "$transcript" && -f "$transcript" ]]; then
  edited_files+="$(grep -E '"name":[[:space:]]*"(Edit|Write|MultiEdit|NotebookEdit)"' "$transcript" 2>/dev/null \
    | jq -rR 'fromjson? | objects | .message.content? | arrays | .[]
              | select(type == "object" and .type == "tool_use"
                       and (.name | IN("Edit", "Write", "MultiEdit", "NotebookEdit")))
              | .input.file_path // .input.notebook_path // empty | strings' 2>/dev/null || true)"
fi
edited_files="$(printf '%s\n' "$edited_files" | grep -v '^[[:space:]]*$' | sort -u || true)"
[[ -n "$edited_files" ]] || pass_through

# The commit the session started at, as the edit hook recorded it. Anything
# that is not a bare object id is ignored: `taste check` then diffs against
# HEAD (and says so when a recorded commit has since vanished).
base=""
if [[ -s "$tokens_dir/$sid.base" ]]; then
  base="$(head -n 1 "$tokens_dir/$sid.base" 2>/dev/null || true)"
  [[ "$base" =~ ^[0-9a-f]{40,64}$ ]] || base=""
fi

# Resolve the CLI like the edit hook does: PATH first, then the standard
# installer targets, so a session launched from a GUI app without the user's
# PATH still finds it.
resolve_hippius_mem_bin() {
  local b=""
  # The binary that is running this hook, when `hippius-mem hook run` started it.
  if [[ -n "${HIPPIUS_MEM_HOOK_BIN:-}" && -x "${HIPPIUS_MEM_HOOK_BIN:-}" ]]; then
    printf '%s' "$HIPPIUS_MEM_HOOK_BIN"
    return 0
  fi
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

# `taste check --files` reviews only the listed files; it exits 0 with no
# output when none of them changed, no taste applies, or the daemon cannot be
# asked. Any non-zero exit (a binary from before `taste check` or `--files`,
# which rejects the subcommand or flag) passes through: an unscoped check would
# hand the agent the user's own uncommitted files as its work. stderr is
# dropped: it carries only diagnostics.
mkdir -p "$dir" 2>/dev/null || pass_through
files_list="$dir/$sid.files"
printf '%s\n' "$edited_files" >"$files_list" 2>/dev/null || pass_through
check_args=(taste check --repo-root "$repo_root" --files "$files_list")
[[ -n "$base" ]] && check_args+=(--base "$base")
packet=""
if ! packet="$("$hm_bin" "${check_args[@]}" </dev/null 2>/dev/null)"; then
  rm -f "$files_list" 2>/dev/null || true
  pass_through
fi
rm -f "$files_list" 2>/dev/null || true
[[ -n "${packet//[[:space:]]/}" ]] || pass_through

# Record first so a retried block still fires exactly once per session.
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
