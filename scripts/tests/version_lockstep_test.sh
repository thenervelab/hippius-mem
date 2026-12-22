#!/bin/sh
# Tests scripts/release/check-version-lockstep.sh, and that the signing workflow
# runs it before anything is signed.
set -eu

# shellcheck disable=SC1007 # CDPATH= empties CDPATH for this `cd` only.
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/hippius-mem" "$work/hippius-mem-core" "$work/dist-lean"

# check <app version> <core version> <lean version>
check() {
  printf '[package]\nversion = "%s"\n' "$1" >"$work/hippius-mem/Cargo.toml"
  printf '[package]\nversion = "%s"\n' "$2" >"$work/hippius-mem-core/Cargo.toml"
  printf '[package]\nversion = "%s"\n' "$3" >"$work/dist-lean/dist.toml"
  sh "$repo/scripts/release/check-version-lockstep.sh" "$work" >/dev/null 2>&1
}

check 1.2.3 1.2.3 1.2.3 || { echo "FAIL: equal versions were refused"; exit 1; }
for versions in "1.2.4 1.2.3 1.2.3" "1.2.3 1.2.4 1.2.3" "1.2.3 1.2.3 1.2.2"; do
  # shellcheck disable=SC2086 # three words, one per manifest
  if check $versions; then
    echo "FAIL: accepted different versions: $versions"; exit 1
  fi
done
echo "PASS: only equal versions are accepted"

check 1.2.3 1.2.3 1.2.3
sh "$repo/scripts/release/check-version-lockstep.sh" "$work" v1.2.3 >/dev/null ||
  { echo "FAIL: the tag of these versions was refused"; exit 1; }
for tag in v1.3.0 1.2.3 v1.2.3-rc.1 ""; do
  if sh "$repo/scripts/release/check-version-lockstep.sh" "$work" "$tag" >/dev/null 2>&1; then
    echo "FAIL: accepted versions 1.2.3 for the tag '$tag'"; exit 1
  fi
done
echo "PASS: a tag of another version is refused"

check 1.2.3 1.2.3 1.2.3
printf '[package]\nversion.workspace = true\n' >"$work/hippius-mem-core/Cargo.toml"
if sh "$repo/scripts/release/check-version-lockstep.sh" "$work" >/dev/null 2>&1; then
  echo "FAIL: accepted a manifest with no version of its own"; exit 1
fi
echo "PASS: a manifest with no version of its own is refused"

sh "$repo/scripts/release/check-version-lockstep.sh" "$repo" >/dev/null ||
  { echo "FAIL: this repository's versions differ"; exit 1; }
# shellcheck disable=SC2016 # the workflow's own text, not ours to expand
if ! sed -n '/^  preflight:/,/^  sign:/p' "$repo/.github/workflows/sign-release.yml" |
  grep -q '^        run: sh scripts/release/check-version-lockstep.sh . "$GITHUB_REF_NAME"$'; then
  echo "FAIL: sign-release.yml's preflight does not check the versions against the tag"; exit 1
fi
echo "PASS: this repository passes, and signing waits for the check"
