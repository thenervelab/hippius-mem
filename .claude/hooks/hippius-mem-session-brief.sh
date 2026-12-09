#!/usr/bin/env bash
# hippius-mem hook shim (set 2): runs the `session-brief` hook that ships inside
# the installed hippius-mem binary, so upgrading hippius-mem upgrades this
# hook. Written by `hippius-mem init`. Does nothing when hippius-mem is not
# installed. An edited copy is left alone and no longer upgraded.
hook_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-}")" && pwd -P 2>/dev/null || echo "")"
[[ -n "$hook_dir" ]] || exit 0
repo_root="$(cd "$hook_dir/../.." && pwd -P 2>/dev/null || echo "")"
[[ -n "$repo_root" ]] || exit 0
bin="$(command -v hippius-mem 2>/dev/null || true)"
if [[ -z "$bin" ]]; then
  for candidate in "${HOME:-}/.local/bin/hippius-mem" \
    "${CARGO_HOME:-${HOME:-}/.cargo}/bin/hippius-mem" \
    /opt/homebrew/bin/hippius-mem /usr/local/bin/hippius-mem; do
    if [[ -x "$candidate" ]]; then
      bin="$candidate"
      break
    fi
  done
fi
[[ -n "$bin" ]] || exit 0
if ! "$bin" hook supports session-brief >/dev/null 2>&1; then
  printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"[hippius-mem] The installed hippius-mem is older than the hooks in this repository, so they are not running. Tell the user to upgrade hippius-mem (re-run its installer)."}}'
  exit 0
fi
HIPPIUS_MEM_HOOK_REPO_ROOT="$repo_root" exec "$bin" hook run session-brief
