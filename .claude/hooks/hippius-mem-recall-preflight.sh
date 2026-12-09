#!/usr/bin/env bash
# hippius-mem hook shim (set 2): runs the `recall-preflight` hook that ships inside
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
"$bin" hook supports recall-preflight >/dev/null 2>&1 || exit 0
HIPPIUS_MEM_HOOK_REPO_ROOT="$repo_root" exec "$bin" hook run recall-preflight
