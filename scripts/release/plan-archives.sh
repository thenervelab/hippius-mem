#!/bin/sh
# Print the archive names a cargo-dist plan says the release has.
#
# Usage: plan-archives.sh <plan.json   (dist's manifest, as release.yml's
#                                       `plan` job passes it to sign-release.yml)
#
# Prints one name per line, sorted: every artifact of kind `executable-zip`,
# the per-target archives the builds upload. sign-checksums.sh signs exactly
# these, so an archive the plan does not name, or a planned one that is
# missing, stops the release. Fails if the plan names none, or names one that
# is not a plain `<name>.tar.xz` (a format this pipeline does not sign), so a
# change in dist's manifest fails the release instead of signing a partial
# list. Needs jq.
set -eu

die() {
  printf 'plan-archives: %s\n' "$1" >&2
  exit 1
}

# Exactly one JSON document: several would be read as the union of their
# archives.
filter='[inputs] | if length != 1 then error("expected one JSON document") else .[0] end | (.artifacts // {}) | to_entries[] | select(.value.kind == "executable-zip") | .key'
names=$(jq -rn "$filter") ||
  die "the plan is not one dist manifest with readable \"artifacts\""
[ -n "$names" ] || die "the plan names no archive (no artifact of kind executable-zip)"
if printf '%s\n' "$names" | LC_ALL=C grep -Evq '^[A-Za-z0-9][A-Za-z0-9._+-]*\.tar\.xz$'; then
  die "the plan names an archive that is not <name>.tar.xz: $(printf '%s\n' "$names" | LC_ALL=C grep -Ev '^[A-Za-z0-9][A-Za-z0-9._+-]*\.tar\.xz$' | head -n 1)"
fi
printf '%s\n' "$names" | LC_ALL=C sort -u
