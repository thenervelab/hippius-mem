#!/usr/bin/env bash
#
# hippius-mem PreToolUse hook for Edit/Write/MultiEdit/NotebookEdit.
#
# Enforces "recall before you mutate": an in-repo file edit is BLOCKED until the
# agent has called `mcp__hippius-mem__recall` within the refresh window, so it
# consults team memory (past decisions, gotchas) before acting and does not
# repeat a mistake a teammate already recorded. An evidence-gate pattern: the
# edit is gated on proof the agent gathered the relevant context first.
#
# I/O contract (Claude Code hook protocol):
#   stdin (JSON):  { tool_name, tool_input.file_path, cwd, session_id, ... }
#   stdout (JSON): {"continue":true}
#                | {"continue":true,"additionalContext":"...",
#                   "hookSpecificOutput":{"additionalContext":"..."}}
#                | {"decision":"block","reason":"...",
#                   "hookSpecificOutput":{"permissionDecision":"deny", ...}}
#                  (`decision` is "deny" for Grok: see block_with_reason)
#
# Decision tree:
#   1. HIPPIUS_MEM_HOOKS_BYPASS=1        -> pass-through
#   2. tool not Edit/Write/MultiEdit/     -> pass-through
#      NotebookEdit (or a host alias)
#   3. target outside THIS repo tree      -> pass-through (never block scratch/siblings);
#      (a path that is a symbolic link       a link into the tree, or a tree path
#       counts where it points, too)          that links out, is in the tree
#      state dir links out of the repo    -> fail-open, VISIBLY: nothing is written
#                                            through it
#   4. hippius-mem absent this session    -> fail-open, VISIBLY (degraded_pass):
#      (no binary on PATH AND no MCP          this gate ships committed in
#       server registered)                    .claude/settings.json, so a teammate
#                                            who cloned the repo but never installed
#                                            or registered the server must not have
#                                            every edit blocked and be told to call
#                                            an MCP tool (recall) their session lacks
#   5. fresh recall token                 -> allow + warn (remaining window)
#      missing / stale token              -> BLOCK with instruction packet
#                                            (+ the file's coding taste, if new)
#   6. first edit meeting coding taste    -> BLOCK once per language per agent,
#      not yet shown to this agent           taste attached, "re-issue the edit"
#                                            (no taste / lookup failed -> as 5)
#   internal error                        -> fail-open (a buggy hook must never
#                                            brick all edits)
#   no jq / no sha tool                   -> fail-open, but VISIBLY: a static
#                                            additionalContext names the missing
#                                            tool, so a machine where the gate is
#                                            inert says so in-session instead of
#                                            silently never enforcing
#
# The token this gate checks is written by the PostToolUse companion hook
# (hippius-mem-recall-token.sh) after each successful `recall` — that is what
# makes "the agent recalled" observable to this gate.
#
# This is a nudge for a cooperating agent, not a security boundary: any
# `recall` opens it, the token is a plain file at a path derived from the
# session id, and a shell command (Bash) edits files without passing here.

set -u

REFRESH_WINDOW="${HIPPIUS_MEM_RECALL_WINDOW_SECS:-1800}"
[[ "$REFRESH_WINDOW" =~ ^[0-9]{1,18}$ ]] || REFRESH_WINDOW=1800
# Base 10: bash arithmetic reads a leading zero as octal.
REFRESH_WINDOW=$((10#$REFRESH_WINDOW))

is_agy=0

pass_through() {
  if (( is_agy == 1 )); then
    printf '{"decision":"allow"}\n'
  else
    printf '{"continue":true}\n'
  fi
  exit 0
}
# The message goes out twice. Claude Code reads PreToolUse context only from
# `hookSpecificOutput.additionalContext` and ignores an unknown top-level key
# (https://code.claude.com/docs/en/hooks, read 2026-11-18); the top-level copy
# is the shape this hook has always printed, kept for hosts that read it.
# Antigravity PreToolUse hooks expect `{ "decision": "allow" }`.
allow_with_warn() {
  if (( is_agy == 1 )); then
    printf '{"decision":"allow"}\n'
    exit 0
  fi
  jq -n --arg m "$1" \
    '{continue:true, additionalContext:$m,
      hookSpecificOutput:{hookEventName:"PreToolUse", additionalContext:$m}}'
  exit 0
}
# The refusal goes out in two shapes, because no one shape is honored by every
# host that loads this hook from `.claude/settings.json`.
#
# Top-level `decision`: Claude honors `block`; Grok and Antigravity honor `deny`.
# Pick from the envelope style: Grok's hook JSON is camelCase (`toolName`),
# Antigravity's wraps tool metadata in `toolCall`, Claude's is snake_case.
#
# `hookSpecificOutput.permissionDecision`: the Cursor CLI ignores the top-level
# `decision` and applies the edit, with nothing shown to the model. It refuses
# the edit and hands the model the reason when the hook prints this shape
# (observed with cursor-agent 2026.09.28 on 2026-11-19, against a gate that
# prints only this shape). Claude Code documents the same shape for PreToolUse
# (https://code.claude.com/docs/en/hooks, read 2026-11-18).
block_with_reason() {
  if (( is_agy == 1 )); then
    jq -n --arg r "$1" '{decision:"deny", reason:$r}'
    exit 0
  fi
  local decision="block"
  if jq -e '.toolName' <<<"$input" >/dev/null 2>&1; then
    decision="deny"
  fi
  jq -n --arg r "$1" --arg d "$decision" \
    '{decision:$d, reason:$r,
      hookSpecificOutput:{hookEventName:"PreToolUse", permissionDecision:"deny",
        permissionDecisionReason:$r}}'
  exit 0
}

# Fail-open like pass_through, but say so: without jq/sha this gate is inert on
# this machine FOREVER, and a silently disabled gate is the failure mode it
# exists to prevent. Hand-assembled static JSON (no jq available here); the only
# interpolation is the tool name this script passes itself.
degraded_pass() {
  if (( is_agy == 1 )); then
    printf '{"decision":"allow"}\n'
    exit 0
  fi
  local msg="[hippius-mem recall gate] INACTIVE on this machine: $1 not found, so recall-before-mutate is NOT being enforced. Install it to restore the gate."
  [[ -n "${2:-}" ]] && msg="$2"
  printf '{"continue":true,"additionalContext":"%s","hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"%s"}}\n' "$msg" "$msg"
  exit 0
}

# Canonicalize an absolute path by resolving its deepest existing ancestor
# directory via `cd -P && pwd -P` (so macOS `/tmp` -> `/private/tmp` and `/var` ->
# `/private/var` symlinks match `repo_root`), then collapsing `.` and `..`
# segments in any not-yet-created suffix (so `../other-repo/foo.rs` or a new
# subdirectory under `repo_root` classifies accurately without touching disk).
canonicalize_path() {
  local target="$1"
  local probe="$target"
  local suffix=""
  while [[ -n "$probe" && "$probe" != "/" && ! -d "$probe" ]]; do
    local base="${probe##*/}"
    suffix="${base}${suffix:+/$suffix}"
    local parent="${probe%/*}"
    if [[ "$parent" == "$probe" ]]; then
      probe=""
    elif [[ -z "$parent" ]]; then
      probe="/"
    else
      probe="$parent"
    fi
  done
  local phys=""
  if [[ -n "$probe" && -d "$probe" ]]; then
    phys="$(cd -P "$probe" 2>/dev/null && pwd -P || echo "")"
  fi
  [[ -n "$phys" ]] || phys="$probe"
  local joined="$phys"
  if [[ -n "$suffix" ]]; then
    [[ "$joined" == "/" ]] && joined="/$suffix" || joined="$joined/$suffix"
  fi
  local clean=""
  local rest="${joined#/}"
  while [[ -n "$rest" ]]; do
    local seg="${rest%%/*}"
    if [[ "$rest" == */* ]]; then
      rest="${rest#*/}"
    else
      rest=""
    fi
    case "$seg" in
      ""|".") ;;
      "..") clean="${clean%/*}" ;;
      *) clean="$clean/$seg" ;;
    esac
  done
  printf '%s' "${clean:-/}"
}

# Where an existing symbolic link at $1 finally points, canonicalized like
# canonicalize_path; prints nothing when $1 is not a link. An editor writes
# through a link, so `/tmp/x.rs -> <repo>/src/a.rs` edits the repository.
# At most 40 hops, the kernel's own limit; a loop prints nothing.
resolve_link() {
  local path="$1" hops=0 target=""
  [[ -L "$path" ]] || return 0
  while [[ -L "$path" ]]; do
    (( hops++ < 40 )) || return 0
    target="$(readlink "$path" 2>/dev/null || true)"
    [[ -n "$target" ]] || return 0
    case "$target" in
      /*) path="$target" ;;
      *)  path="${path%/*}/$target" ;;
    esac
    path="$(canonicalize_path "$path")"
  done
  printf '%s' "$path"
}

# Whether $1 is inside the repository tree.
in_repo() {
  case "$1" in
    "$repo_root"|"$repo_root"/*) return 0 ;;
    *) return 1 ;;
  esac
}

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

# Fail-open on any unexpected error: never let a hook bug block editing.
# shellcheck disable=SC2317,SC2329  # invoked indirectly via trap ERR; shellcheck
# renumbered this diagnostic (SC2317 up to 0.9.x, SC2329 from 0.10), so both
# codes are listed to stay clean whichever version a contributor has.
on_error() { pass_through; }
trap on_error ERR

input="$(cat || true)"
[[ -n "$input" ]] || pass_through

if ! command -v jq >/dev/null 2>&1; then
  [[ "$input" == *'"toolCall"'* ]] && is_agy=1
  degraded_pass "jq"
fi

if jq -e '.toolCall' <<<"$input" >/dev/null 2>&1; then
  is_agy=1
fi

[[ "${HIPPIUS_MEM_HOOKS_BYPASS:-0}" == "1" ]] && pass_through

tool_name="$(jq -r '.tool_name // .toolName // .toolCall.name // empty' <<<"$input" 2>/dev/null || echo "")"
file_path="$(jq -r '.tool_input.file_path // .tool_input.notebook_path // .toolInput.file_path // .toolInput.notebook_path // .toolInput.path // .toolCall.args.Path // .toolCall.args.TargetFile // .toolCall.args.path // .toolCall.args.file_path // empty' <<<"$input" 2>/dev/null || echo "")"
cwd="$(jq -r '.cwd // empty'                        <<<"$input" 2>/dev/null || echo "")"
# The session's identity: its id or, from a host that sends none, its
# transcript path. With neither there is nothing to tell one session from
# another, so per-session state is never shared under a stand-in name.
session_id="$(jq -r '([.session_id, .sessionId, .conversationId] | map(strings | select(length > 0)) | first) // ([.transcript_path, .transcriptPath] | map(strings | select(length > 0)) | first | select(. != null) | "transcript:" + .) // empty' <<<"$input" 2>/dev/null || echo "")"
[[ -n "$cwd" ]] || cwd="${PWD:-.}"

case "$tool_name" in
  Edit|Write|MultiEdit|NotebookEdit|search_replace|edit_file|write_file|replace_file_content|multi_replace_file_content|write_to_file) : ;;
  *) pass_through ;;
esac

[[ -n "$file_path" ]] || pass_through

# Enforce only for edits inside THIS repo. The hook ships at
# <repo>/.claude/hooks/. Grok resolves command paths relative to
# settings.json, so it execs via a symlink at .claude/.claude/hooks/ →
# ../hooks; cd into the script dir then pwd -P so that path still yields
# <repo>.
# `hippius-mem hook run` names the repository; a script run from a file
# (the tests, a repo that still holds the full script) derives it from its
# own location.
repo_root="${HIPPIUS_MEM_HOOK_REPO_ROOT:-}"
if [[ -z "$repo_root" ]]; then
  hook_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-}")" && pwd -P 2>/dev/null || echo "")"
  [[ -n "$hook_dir" ]] && repo_root="$(cd "$hook_dir/../.." && pwd -P 2>/dev/null || echo "")"
fi
# Empty repo_root would make `"$repo_root"/*` expand to `/*` and treat every
# absolute path as in-tree. Fail-open like the sibling hooks.
[[ -n "$repo_root" ]] || pass_through
case "$file_path" in
  /*) file_abs="$file_path" ;;
  *)  file_abs="$cwd/$file_path" ;;
esac
file_abs="$(canonicalize_path "$file_abs")"
link_abs="$(resolve_link "$file_abs")"
if ! in_repo "$file_abs"; then
  # A link from outside into the tree edits the tree: gate it as the file it
  # points to.
  if [[ -z "$link_abs" ]] || ! in_repo "$link_abs"; then
    pass_through
  fi
  file_abs="$link_abs"
fi

# Fail OPEN, VISIBLY, when hippius-mem is not available to THIS session at all.
# This gate ships committed in .claude/settings.json, so a teammate who clones
# the repo but has NOT installed/registered hippius-mem would otherwise have
# every in-repo Edit/Write blocked and be told to call mcp__hippius-mem__recall
# -- an MCP tool that does not exist in their session, a hard brick with no way
# to satisfy the gate. Same on a machine that never registered the server. Mirror
# the missing-jq/sha path: allow the edit, but say the gate is inactive.
#
# "Available" = EITHER a hippius-mem binary on PATH OR the MCP server registered
# (as a `command`, or as a `url` for the loopback HTTP daemon, which needs no
# binary on this hook's PATH) somewhere this session could load the recall
# tool from -- global ~/.claude.json
# .mcpServers, project-local .projects["<repo>"].mcpServers (probed under this
# root AND, from a linked git worktree, under the MAIN repository root, since
# .projects is keyed by the main checkout's path), or a committed .mcp.json at
# the repo root (the same resolution the sibling session-brief hook relies
# on). We fail open ONLY when NONE of those is present, so the normal case
# (hippius-mem installed but the agent simply has not recalled yet) still BLOCKS.
# A server that IS registered but currently DOWN/erroring is deliberately NOT
# caught here -- it is indistinguishable from "registered and healthy" without
# invoking it (slow, could hang) -- and is instead covered by the server-down
# bypass guidance in the block message below.
# Resolve the hippius-mem CLI binary: prefer PATH, then a registered `command`
# in ~/.claude.json or ~/.cursor/mcp.json, then the standard user and system
# installer targets (~/.local/bin, $CARGO_HOME/bin, /opt/homebrew/bin, and
# /usr/local/bin) so HTTP-daemon sessions launched from GUI apps without user
# PATH edits still detect hippius-mem and deliver file-scoped path notes.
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
  if [[ -n "${HOME:-}" && -f "${HOME:-}/.claude.json" ]]; then
    b="$(jq -r '.mcpServers["hippius-mem"].command // empty' "${HOME:-}/.claude.json" 2>/dev/null || true)"
    if [[ "$b" == *[/\\]* && -f "$b" && -x "$b" ]]; then
      printf '%s' "$b"
      return 0
    fi
  fi
  if [[ -n "${HOME:-}" && -f "${HOME:-}/.cursor/mcp.json" ]]; then
    b="$(jq -r '.mcpServers["hippius-mem"].command // empty' "${HOME:-}/.cursor/mcp.json" 2>/dev/null || true)"
    if [[ "$b" == *[/\\]* && -f "$b" && -x "$b" ]]; then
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
  local sys_prefix="${HIPPIUS_MEM_SYSTEM_PREFIX:-}"
  if [[ -x "${sys_prefix}/opt/homebrew/bin/hippius-mem" ]]; then
    printf '%s' "${sys_prefix}/opt/homebrew/bin/hippius-mem"
    return 0
  fi
  if [[ -x "${sys_prefix}/usr/local/bin/hippius-mem" ]]; then
    printf '%s' "${sys_prefix}/usr/local/bin/hippius-mem"
    return 0
  fi
  return 1
}

# Version skew: a hippius-mem built before coding taste (0.11.0) has no
# `taste for-file`, so every taste lookup fails and the agent silently gets no
# taste. Probe the binary once per session with `--help`, which answers without
# the daemon, cache the answer in `$2`, and print a one-line notice on the edit
# that ran the probe when the subcommand is missing. Later edits only check
# that the cache file exists.
taste_upgrade_notice() {
  local bin="$1" cache="$2"
  [[ -n "$bin" && ! -s "$cache" ]] || return 0
  if "$bin" taste for-file --help </dev/null >/dev/null 2>&1; then
    printf 'ok\n' >"$cache" 2>/dev/null || true
    return 0
  fi
  printf 'old\n' >"$cache" 2>/dev/null || true
  printf '%s' "[hippius-mem] The installed hippius-mem ($bin) predates team style (taste) profiles, so none are shown on edits; tell the user to upgrade hippius-mem (re-run its installer, scripts/install.sh)."
}

hippius_mem_reachable() {
  resolve_hippius_mem_bin >/dev/null 2>&1 && return 0
  claude_json="${HOME:-}/.claude.json"
  if [[ -n "${HOME:-}" && -f "$claude_json" ]]; then
    [[ -n "$(jq -r '.mcpServers["hippius-mem"] | (.command // .url // empty)' "$claude_json" 2>/dev/null || true)" ]] && return 0
    [[ -n "$(jq -r --arg r "$repo_root" '.projects[$r].mcpServers["hippius-mem"] | (.command // .url // empty)' "$claude_json" 2>/dev/null || true)" ]] && return 0
    # In a linked git WORKTREE (e.g. .claude/worktrees/*) or under a symlinked
    # launch path, repo_root above resolves to the WORKTREE path while
    # .projects is keyed by the MAIN repo path -- the probe above misses and
    # the gate would silently fail open for a session that IS registered
    # project-locally. Resolve the main root via the shared .git dir and probe
    # that key too. Any git failure (absent, old, not a repo) just skips this
    # extra probe -- an optional probe must never error the hook.
    main_root=""
    if command -v git >/dev/null 2>&1; then
      common_dir="$(git -C "$repo_root" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || echo "")"
      if [[ -z "$common_dir" ]]; then
        # Older gits lack --path-format and may print a path relative to
        # repo_root; resolve it the same way repo_root itself was resolved.
        common_dir="$(git -C "$repo_root" rev-parse --git-common-dir 2>/dev/null || echo "")"
        if [[ -n "$common_dir" && "$common_dir" != /* ]]; then
          common_dir="$(cd "$repo_root/$common_dir" 2>/dev/null && pwd -P || echo "")"
        fi
      fi
      [[ "$common_dir" == */.git ]] && main_root="${common_dir%/.git}"
    fi
    if [[ -n "$main_root" && "$main_root" != "$repo_root" ]]; then
      [[ -n "$(jq -r --arg r "$main_root" '.projects[$r].mcpServers["hippius-mem"] | (.command // .url // empty)' "$claude_json" 2>/dev/null || true)" ]] && return 0
    fi
  fi
  cursor_json="${HOME:-}/.cursor/mcp.json"
  if [[ -n "${HOME:-}" && -f "$cursor_json" ]]; then
    [[ -n "$(jq -r '.mcpServers["hippius-mem"] | (.command // .url // empty)' "$cursor_json" 2>/dev/null || true)" ]] && return 0
  fi
  agy_json="${HOME:-}/.gemini/config/mcp_config.json"
  if [[ -n "${HOME:-}" && -f "$agy_json" ]]; then
    [[ -n "$(jq -r '.mcpServers["hippius-mem"] | (.command // .url // empty)' "$agy_json" 2>/dev/null || true)" ]] && return 0
  fi
  antigravity_json="${HOME:-}/.gemini/antigravity/mcp_config.json"
  if [[ -n "${HOME:-}" && -f "$antigravity_json" ]]; then
    [[ -n "$(jq -r '.mcpServers["hippius-mem"] | (.command // .url // empty)' "$antigravity_json" 2>/dev/null || true)" ]] && return 0
  fi
  if [[ -f "$repo_root/.mcp.json" ]]; then
    [[ -n "$(jq -r '.mcpServers["hippius-mem"] | (.command // .url // empty)' "$repo_root/.mcp.json" 2>/dev/null || true)" ]] && return 0
  fi
  # Grok runs this hook too, and `install --agent grok` registers the server as
  # a `[mcp_servers.hippius-mem]` table (a `url` to the daemon) in its own TOML
  # config, which jq cannot read; the table header alone means registered.
  grok_toml="${HOME:-}/.grok/config.toml"
  if [[ -n "${HOME:-}" && -f "$grok_toml" ]]; then
    grep -Eq '^[[:space:]]*\[mcp_servers\.("hippius-mem"|hippius-mem)\][[:space:]]*$' "$grok_toml" && return 0
  fi
  return 1
}
hippius_mem_reachable || degraded_pass "hippius-mem"

# A host that sends neither a session id nor a transcript path gives the gate
# nothing to key a recall on: one recall would open it for every such session,
# and no token could ever be tied to this one. The gate does not apply there
# (it fails open, as when the server is unreachable) and says so.
[[ -n "$session_id" ]] \
  || degraded_pass "" "[hippius-mem recall gate] INACTIVE for this session: the host sent no session id or transcript path, so a recall cannot be tied to this session. Recall before you edit anyway."

# Token is keyed by the SESSION id (the companion PostToolUse hook writes it
# under the same key), so each new session must recall before its first edit
# rather than inheriting a previous session's token. The repo is still scoped by
# the token dir path; the freshness window below re-forces recall on long sessions.
if command -v shasum >/dev/null 2>&1; then
  key="$(printf %s "$session_id" | shasum -a 256 | cut -c1-16)"
elif command -v sha256sum >/dev/null 2>&1; then
  key="$(printf %s "$session_id" | sha256sum | cut -c1-16)"
else
  degraded_pass "shasum/sha256sum"
fi
token_file="$repo_root/.hippius-mem/cache/recall-tokens/$key.json"
state_dir_safe recall-tokens "$key" \
  || degraded_pass "" "[hippius-mem recall gate] INACTIVE in this repository: .hippius-mem/cache/recall-tokens (or a directory above it, or this session's file in it) is a symbolic link or not a directory, so the gate keeps no state here. Remove it to restore the gate."

# Load the packet with `read -r -d ''` (delimiter NUL; absent, so it slurps the
# whole quoted heredoc and returns non-zero at EOF, hence `|| true`). This avoids
# the `instruction="$(cat <<EOF ...)"` command-substitution, where a literal
# apostrophe in a heredoc body breaks bash's parse (shellcheck misses it).
read -r -d '' instruction <<'EOF' || true
[hippius-mem recall gate]

RECALL-BEFORE-MUTATE not satisfied. Before editing files in this repo, consult
team memory so you do not repeat a past mistake or contradict a prior decision.

Required action:
  1. Call recall (mcp__hippius-mem__recall, hippius-mem__recall, or
     call_mcp_tool with ServerName: "hippius-mem", ToolName: "recall") with
     `text` set to a query describing what you are about to do (the feature,
     bug, file, or subsystem) AND `repo` set to this repository's name (from
     the `origin` remote or repo directory name, or "global" for team-wide only
     — required on the shared HTTP daemon). Read the returned summaries and
     `get` any that look relevant.
  2. Retry your Edit/Write call.

One recall opens the gate for the whole refresh window.
Server down / recall keeps erroring? Then the token cannot refresh and edits stay
blocked. Do not bypass this gate yourself: tell the human what failed and ask.
Only the human may set the bypass (not audit-logged), HIPPIUS_MEM_HOOKS_BYPASS=1,
in this project's .claude/settings.local.json (the session project root, not a
worktree's).
EOF

# Gate verdict. It is decided here but acted on further down, after the coding
# taste lookup, so that an edit blocked for want of a recall can carry the
# taste for its file (see "Coding taste delivery" below).
#
# -s (exists AND non-empty): a zero-byte token — a truncated write from a
# failed companion hook — would make `jq -r '.ts // 0'` emit NOTHING with exit
# 0, and the empty arithmetic below would ERR-trap the gate silently open.
# Blocking is safe here: a recall re-writes a fresh, valid token and clears it.
gate_reason=""
remaining=0
if [[ ! -s "$token_file" ]]; then
  gate_reason="$instruction"
else
  token_ts="$(jq -r '.ts // 0' "$token_file" 2>/dev/null || echo 0)"
  [[ "$token_ts" =~ ^[0-9]{1,18}$ ]] || token_ts=0
  if (( token_ts <= 0 )); then
    gate_reason="$instruction"
  else
    now="$(date +%s)"
    [[ "$now" =~ ^[0-9]{1,18}$ ]] || pass_through
    age=$(( now - token_ts ))
    if (( age < 0 )); then
      # A token from the future never ages; the companion hook writes `now`,
      # so this is a hand-made or clock-skewed token. A recall rewrites it.
      gate_reason="$instruction"
    elif (( age >= REFRESH_WINDOW )); then
      gate_reason="$instruction

(prior recall was ${age}s ago; window is ${REFRESH_WINDOW}s — recall again.)"
    else
      remaining=$(( REFRESH_WINDOW - age ))
    fi
  fi
fi

# Path notes & coding taste: on the first edit of each file, ask the local
# daemon for team notes tagged `path:<this file or a directory above it>` and
# hand them to the agent. Similarly, on the first edit of a language (or first
# edit overall for cross-cutting taste), ask for matching `taste:<topic>`
# profiles once. Recall only finds notes the agent thought to search for; these
# deliver the ones tied to the code it is about to change. A failed lookup
# leaves the verdict the edit would have had anyway, so neither lookup can
# block an edit by failing.
#
# The seen-lists keep notes from being repeated on every edit. A key is listed
# only when the CLI exits 0, meaning the daemon answered (with notes or none).
# Non-zero means the daemon could not be asked (down, or still syncing), so the
# next edit asks again.
taste_lang_key() {
  local base="${1##*/}"
  local lower=""
  lower="$(jq -rn --arg s "$base" '$s | ascii_downcase' 2>/dev/null || printf '%s' "$base")"
  case "$lower" in
    dockerfile|dockerfile.*) printf 'docker'; return ;;
    makefile|gnumakefile)    printf 'make'; return ;;
    cmakelists.txt)          printf 'cmake'; return ;;
    justfile)                printf 'just'; return ;;
    gemfile|rakefile|vagrantfile) printf 'ruby'; return ;;
    .bashrc|.zshrc|.profile|.bash_profile|.zprofile) printf 'shell'; return ;;
  esac
  # Single-dot dotfiles (e.g. `.sh`, `.json`, `.toml`) carry no extension in
  # `language_for_path`; return `_none` so they never suppress real `*.sh` /
  # `*.json` taste later in the session.
  case "$lower" in
    .*.*) ;;
    .*)   printf '_none'; return ;;
  esac
  case "$lower" in
    *.rs)                               printf 'rust' ;;
    *.ts|*.tsx|*.mts|*.cts)             printf 'typescript' ;;
    *.js|*.jsx|*.mjs|*.cjs)             printf 'javascript' ;;
    *.py|*.pyi)                         printf 'python' ;;
    *.go)                               printf 'go' ;;
    *.c|*.h)                            printf 'c' ;;
    *.cc|*.cpp|*.cxx|*.hh|*.hpp|*.hxx)  printf 'cpp' ;;
    *.cs)                               printf 'csharp' ;;
    *.java)                             printf 'java' ;;
    *.kt|*.kts)                         printf 'kotlin' ;;
    *.swift)                            printf 'swift' ;;
    *.rb)                               printf 'ruby' ;;
    *.php)                              printf 'php' ;;
    *.zig)                              printf 'zig' ;;
    *.sol)                              printf 'solidity' ;;
    *.sh|*.bash|*.zsh|*.fish)           printf 'shell' ;;
    *.sql)                              printf 'sql' ;;
    *.nix)                              printf 'nix' ;;
    *.lua)                              printf 'lua' ;;
    *.ex|*.exs)                         printf 'elixir' ;;
    *.erl|*.hrl)                        printf 'erlang' ;;
    *.hs)                               printf 'haskell' ;;
    *.ml|*.mli)                         printf 'ocaml' ;;
    *.clj|*.cljs|*.cljc)                printf 'clojure' ;;
    *.scala|*.sc)                       printf 'scala' ;;
    *.dart)                             printf 'dart' ;;
    *.r)                                printf 'r' ;;
    *.jl)                               printf 'julia' ;;
    *.html|*.htm)                       printf 'html' ;;
    *.css|*.scss|*.sass|*.less)         printf 'css' ;;
    *.vue)                              printf 'vue' ;;
    *.svelte)                           printf 'svelte' ;;
    *.toml)                             printf 'toml' ;;
    *.yaml|*.yml)                       printf 'yaml' ;;
    *.json|*.jsonc)                     printf 'json' ;;
    *.md|*.mdx)                         printf 'markdown' ;;
    *.tf|*.tfvars|*.hcl)                printf 'terraform' ;;
    *.proto)                            printf 'protobuf' ;;
    *.graphql|*.gql)                    printf 'graphql' ;;
    *.ps1)                              printf 'powershell' ;;
    *)                                  printf '_none' ;;
  esac
}

# The seen-lists are kept per AGENT, not per session. A subagent's tool calls
# carry the parent's `session_id` plus an `agent_id` naming the subagent
# (https://code.claude.com/docs/en/hooks, "Common input fields", read
# 2026-12-08), and a subagent starts with a context of its own: keyed on the
# session alone, it would never be shown the taste or path notes the main agent
# was already shown. The recall token stays per session, as it always was.
# Without an `agent_id` (the main agent, or a host that sends none) the lists
# are the session's. The SessionStart hook clears the main agent's lists after
# a compaction (hippius-mem-session-brief.sh): what they record as delivered is
# no longer in its context.
hash16() {
  if command -v shasum >/dev/null 2>&1; then
    printf %s "$1" | shasum -a 256 | cut -c1-16
  else
    printf %s "$1" | sha256sum | cut -c1-16
  fi
}
seen_base="${token_file%.json}"
agent_id="$(jq -r '.agent_id // .agentId // empty' <<<"$input" 2>/dev/null || echo "")"
if [[ -n "$agent_id" ]]; then
  seen_base="${seen_base}.agent-$(hash16 "$agent_id")"
fi

# Coding taste delivery. Taste must be in the agent's context BEFORE it writes
# code in a language; riding the allow of that edit is too late, because the
# edit was composed without it. So the edit that first meets new taste is
# refused with the taste attached and an instruction to re-issue the edit
# following it. When the edit is refused anyway for want of a recall, the
# taste rides that refusal and no extra refusal is spent. Either way the
# language is marked seen when its taste is delivered, so this refuses at most
# once per language (and once for cross-cutting taste) per agent. It never
# refuses when no taste applies, nor when the lookup fails: a daemon that is
# down, too slow, or still warming yields no taste and the edit's verdict is
# what it would have been without this.
#
# Antigravity is left out, as before: its decision shape gives the model no
# context, so it has never been sent taste.
path_notes=""
taste_notes=""
taste_partial=0
hm_bin=""
if (( is_agy == 0 )); then
  hm_bin="$(resolve_hippius_mem_bin || true)"
fi
if [[ -n "$hm_bin" ]]; then
  # Before the first recall the token directory may not exist yet, and the
  # lists are now written on the blocked path too: taste shown with a recall
  # block must be marked seen there, or the retried edit would be refused for
  # it a second time.
  mkdir -p "${seen_base%/*}" 2>/dev/null || true
  taste_seen_file="${seen_base}.taste"
  taste_fail_file="${seen_base}.taste-fail"
  lang_key="$(taste_lang_key "$file_abs")"
  cc_seen=0
  if grep -Fxq -- "_cross_cutting" "$taste_seen_file" 2>/dev/null; then
    cc_seen=1
  fi
  need_taste=0
  if [[ "$lang_key" != "_none" ]]; then
    if ! grep -Fxq -- "$lang_key" "$taste_seen_file" 2>/dev/null; then
      need_taste=1
    fi
  elif (( cc_seen == 0 )); then
    need_taste=1
  fi
  # A failed lookup (daemon down or too slow) is retried on a later edit, but
  # only up to `taste_max_tries` times per key and agent: past that the key is
  # marked seen, so a persistently slow daemon cannot stall every edit. Exit 75
  # means the daemon is still on its first sync (it answers 503 quickly): that
  # is retried without counting, or an early session would never get its taste.
  # Exit 76 means the answer was printed from the index alone because the
  # owner-signed view was not ready in time: it rides the allowed edit (never
  # holding it back), and the key is not marked seen until `taste_max_partial`
  # such answers (the view finishes building in the background, so the next
  # edit usually gets it all, held back once as usual).
  taste_max_tries=2
  taste_max_partial=3
  taste_partial_file="${seen_base}.taste-partial"
  taste_key="$lang_key"
  (( cc_seen == 0 )) && taste_key="${lang_key}+_cross_cutting"
  if (( need_taste == 1 )); then
    taste_ok=0
    taste_rc=0
    if (( cc_seen == 1 )); then
      taste_notes="$("$hm_bin" taste for-file --repo-root "$repo_root" --file "$file_abs" --skip-cross-cutting 2>/dev/null)" || taste_rc=$?
    else
      taste_notes="$("$hm_bin" taste for-file --repo-root "$repo_root" --file "$file_abs" 2>/dev/null)" || taste_rc=$?
    fi
    if (( taste_rc == 0 )); then
      taste_ok=1
    elif (( taste_rc == 75 )); then
      taste_notes=""
    elif (( taste_rc == 76 )); then
      taste_partial=1
      printf '%s\n' "$taste_key" >>"$taste_partial_file" 2>/dev/null || true
      taste_partials="$(grep -Fxc -- "$taste_key" "$taste_partial_file" 2>/dev/null || true)"
      (( ${taste_partials:-0} >= taste_max_partial )) && taste_ok=1
    else
      taste_notes=""
      printf '%s\n' "$taste_key" >>"$taste_fail_file" 2>/dev/null || true
      taste_fails="$(grep -Fxc -- "$taste_key" "$taste_fail_file" 2>/dev/null || true)"
      (( ${taste_fails:-0} >= taste_max_tries )) && taste_ok=1
    fi
    if (( taste_ok == 1 )); then
      [[ "$lang_key" != "_none" ]] && printf '%s\n' "$lang_key" >>"$taste_seen_file" 2>/dev/null || true
      (( cc_seen == 0 )) && printf '%s\n' "_cross_cutting" >>"$taste_seen_file" 2>/dev/null || true
    fi
  fi
fi

if [[ -n "$gate_reason" ]]; then
  if [[ -n "$taste_notes" ]]; then
    block_with_reason "$gate_reason

Coding taste for the file you are editing, shown now so your retried edit
follows it (it is not shown again for this language):

$taste_notes"
  fi
  block_with_reason "$gate_reason"
fi

if [[ -n "$hm_bin" ]]; then
  seen_file="${seen_base}.paths"
  if ! grep -Fxq -- "$file_abs" "$seen_file" 2>/dev/null; then
    if path_notes="$("$hm_bin" path-notes --repo-root "$repo_root" --file "$file_abs" 2>/dev/null)"; then
      printf '%s\n' "$file_abs" >>"$seen_file" 2>/dev/null || true
    else
      path_notes=""
    fi
  fi
fi

if [[ -n "$taste_notes" ]] && (( taste_partial == 0 )); then
  read -r -d '' taste_hold <<'EOF' || true
[hippius-mem coding taste gate]

This edit was NOT applied. It was held back once so that you see the team's
coding taste for this language before code in it lands. Re-issue the edit,
revised to follow the preferences below where they apply. This happens at most
once per language, so the re-issued edit goes through.
EOF
  hold_message="$taste_hold"
  if [[ -n "$path_notes" ]]; then
    hold_message="$hold_message

$path_notes"
  fi
  block_with_reason "$hold_message

$taste_notes"
fi

# Session edit record, read by the taste-check Stop hook
# (hippius-mem-taste-check.sh): it must review what THIS session changed, not
# the user's other uncommitted files, and still find work the session
# committed. So each allowed in-repo edit appends its file to `<session>.edited`
# and the session's first one records `HEAD` in `<session>.base` (the empty
# tree before the first commit). Both are keyed on the session alone, not per
# agent, so a subagent's edits land in the same list the Stop hook reads. Only
# allowed edits are recorded (a refused one changed nothing); the path-notes
# `.paths` list cannot serve, as it is written only when that lookup succeeds.
# Best effort: a failure here only narrows the review, never blocks the edit.
record_session_edit() {
  local base="$1" path="$2"
  mkdir -p "${base%/*}" 2>/dev/null || true
  if [[ ! -s "$base.base" ]] && command -v git >/dev/null 2>&1; then
    local head=""
    head="$(git -C "$repo_root" rev-parse --verify --quiet HEAD 2>/dev/null || true)"
    [[ -n "$head" ]] || head="4b825dc642cb6eb9a060e54bf8d69288fbee4904"
    # noclobber makes the create atomic: of two agents' first edits racing,
    # the earlier baseline wins and the later write fails harmlessly.
    (set -o noclobber; printf '%s\n' "$head" >"$base.base") 2>/dev/null || true
  fi
  grep -Fxq -- "$path" "$base.edited" 2>/dev/null \
    || printf '%s\n' "$path" >>"$base.edited" 2>/dev/null || true
}
record_session_edit "${token_file%.json}" "$file_abs"

message="hippius-mem: recall evidence valid; ${remaining}s left in window. Recall again if the task shifts."
upgrade_notice="$(taste_upgrade_notice "${hm_bin:-}" "${token_file%.json}.taste-cli")"
if [[ -n "$upgrade_notice" ]]; then
  message="$message
$upgrade_notice"
fi
if [[ -n "$path_notes" ]]; then
  message="$message

$path_notes"
fi
if [[ -n "$taste_notes" ]]; then
  message="$message

Coding taste for this file (partial: the full team taste is shown on a later
edit in this language):

$taste_notes"
fi
allow_with_warn "$message"
