#!/usr/bin/env bash
#
# hippius-mem Stop hook — the "remember after" half of the discipline.
#
# Once per session, prompt the agent to persist any DURABLE learning (decision,
# gotcha, convention, reference) to team memory so the next agent does not
# rediscover it. Whether something is worth remembering is a judgment a hook
# cannot make, so this does not force a WRITE — it forces the DECISION to be
# made explicitly (an "answer, don't skip" nudge).
#
# Loop safety is the whole risk with Stop hooks (blocking forces another turn,
# which triggers Stop again). Two guards prevent a loop:
#   - honor `stop_hook_active` / `stopHookActive`: if this stop is already a
#     hook-driven continuation, pass through.
#   - a per-session marker file: fire the block AT MOST once per session.
# The marker is written BEFORE the block so a retry still nudges exactly once.
#
# I/O (Claude Code & Grok hook protocol):
#   stdin (JSON):  { session_id / sessionId, stop_hook_active / stopHookActive, ... }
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
# Support both Claude Code snake_case and Grok camelCase fields.
active="$(jq -r '.stop_hook_active // .stopHookActive // false' <<<"$input" 2>/dev/null || echo false)"
[[ "$active" == "true" ]] && pass_through

# The session's identity: its id or, from a host that sends none, its
# transcript path. With neither there is nothing to tell one session from
# another, so per-session state is never shared under a stand-in name.
session_id="$(jq -r '([.session_id, .sessionId, .conversationId] | map(strings | select(length > 0)) | first) // ([.transcript_path, .transcriptPath] | map(strings | select(length > 0)) | first | select(. != null) | "transcript:" + .) // empty' <<<"$input" 2>/dev/null || echo "")"
# Without an identity the nudge could fire at every stop (a host that also
# sends no `stop_hook_active` would loop): skip it.
[[ -n "$session_id" ]] || pass_through
# cd + pwd -P so a Grok-compat symlink at .claude/.claude/hooks/ → ../hooks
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

# Whether the hook's state directory .hippius-mem/cache/<$1> can be written
# without following a link: no component may be a symbolic link or a
# non-directory. A cloned repository can ship `.hippius-mem` as a link to a
# directory of the user's; this hook must not write its files there.
state_dir_safe() {
  local path="$repo_root" part
  for part in .hippius-mem cache "$1"; do
    path="$path/$part"
    [[ -L "$path" ]] && return 1
    [[ -e "$path" && ! -d "$path" ]] && return 1
  done
  return 0
}

state_dir_safe remember-nudge || pass_through
dir="$repo_root/.hippius-mem/cache/remember-nudge"
mkdir -p "$dir" 2>/dev/null || pass_through
# Hash the session id for the filename so a stray "/" or ".." in it cannot
# escape the cache dir (defensive — ids are UUIDs today).
if command -v shasum >/dev/null 2>&1; then
  sid="$(printf %s "$session_id" | shasum -a 256 | cut -c1-16)"
elif command -v sha256sum >/dev/null 2>&1; then
  sid="$(printf %s "$session_id" | sha256sum | cut -c1-16)"
else
  pass_through
fi
marker="$dir/$sid.done"
# Writing through a planted link would empty the file it points to.
[[ -L "$marker" ]] && pass_through

# Already nudged this session -> let the stop proceed.
[[ -f "$marker" ]] && pass_through

# Record first so even a retried block nudges exactly once per session.
: >"$marker" 2>/dev/null || pass_through

# Claude Code honors `decision: "block"` (snake_case envelope); Grok honors
# `decision: "deny"` (camelCase envelope without snake_case keys), matching
# hippius-mem-recall-preflight.sh.
decision="block"
if jq -e '(.sessionId != null and .session_id == null) or (.hookEventName != null and .hook_event_name == null)' <<<"$input" >/dev/null 2>&1; then
  decision="deny"
fi

# Feed the reason straight into jq (-R raw, -s slurp = one string), NOT via a
# `reason="$(cat <<EOF ...)"`. Inside `$(...)` bash mis-tracks a literal
# apostrophe in the heredoc body ("teammate's") against a later single quote and
# fails to parse the whole script — a real break `bash -n` catches but shellcheck
# does not. A heredoc feeding jq's stdin directly has no command substitution, so
# the apostrophe is inert.
jq -Rs --arg d "$decision" '{decision: $d, reason: .}' <<'EOF'
[hippius-mem remember checkpoint]

Before finishing: did this session produce a DURABLE, team-relevant learning —
a decision, gotcha, convention, reference, or coding-taste / language preference
correction — that a teammate's agent would benefit from and that is NOT already
obvious from the code or git history?

  - If yes (general learning): call mcp__hippius-mem__remember (or
    hippius-mem__remember) now, passing `repo` set to this repository's name
    (from the `origin` remote or repo directory name, or "global" for a
    team-wide fact — required on the shared HTTP daemon). One fact per note;
    write a keyword-rich summary so recall can find it later.
  - If yes (coding taste / style correction not yet captured): call
    mcp__hippius-mem__taste with `action: "append"`, `topic` set to the
    language (e.g. "rust", "typescript") or category ("comments", "structure",
    "general"), and `rule` set to the preference (team-global by default; pass
    `repo` only for a repo-specific override).
  - If no: say "no durable learning to record" and stop.

Fires once per session. Only the human may set the bypass:
HIPPIUS_MEM_HOOKS_BYPASS=1.
EOF
exit 0
