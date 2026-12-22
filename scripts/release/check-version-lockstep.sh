#!/bin/sh
# Fail unless the three versions a release needs are the same, and are the tag's
# when a tag is given.
#
# Usage: check-version-lockstep.sh [repository root [tag]]
#
# dist's `v{VERSION}` tag releases only the apps whose version matches it, so a
# bump that misses dist-lean/dist.toml ships without the Intel Mac archive and
# says nothing. version-lockstep.yml runs this on pull requests and on main, and
# sign-release.yml before a release is signed.
set -eu

root=${1:-.}

# The first top-level `version = "..."`. A manifest without one (workspace
# inheritance, say) fails, so that this check is updated and not bypassed.
version_in() {
  found=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/$1" | head -n 1)
  if [ -z "$found" ]; then
    echo "::error::no version found in $1; update scripts/release/check-version-lockstep.sh" >&2
    exit 1
  fi
  printf '%s\n' "$found"
}

app=$(version_in hippius-mem/Cargo.toml)
core=$(version_in hippius-mem-core/Cargo.toml)
lean=$(version_in dist-lean/dist.toml)

if [ "$app" != "$core" ] || [ "$app" != "$lean" ]; then
  echo "::error::versions differ: hippius-mem/Cargo.toml=$app hippius-mem-core/Cargo.toml=$core dist-lean/dist.toml=$lean. Bump all three together, or the release silently lacks the Intel Mac archive." >&2
  exit 1
fi
if [ "$#" -ge 2 ] && [ "$2" != "v$app" ]; then
  echo "::error::the tag is $2, but all three versions are $app; the tag must be v$app" >&2
  exit 1
fi
echo "all three versions are $app"
