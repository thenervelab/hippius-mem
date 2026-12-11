#!/bin/sh
# Write and sign the release checksum list.
#
# Usage: sign-checksums.sh <artifacts-dir> <out-dir>
#
# <artifacts-dir> holds one directory per build artifact, as
# download-artifact writes them without merge-multiple:
# <artifacts-dir>/artifacts-build-local-<targets joined by _>/<archive>.tar.xz
# and its .sha256. Hashes every archive into <out-dir>/checksums.txt
# (`sha256sum` format, sorted by name), signs that
# file with ML-DSA-87 under the release context string into
# <out-dir>/checksums.txt.sig, and checks the signature against the keys
# pinned in hippius-mem-core/release-keys/. A signature no pinned key accepts
# fails the run, so a wrong or rotated secret stops the release instead of
# publishing checksums no build will trust.
#
# Before signing:
#   - the archive names must be exactly EXPECT_ARCHIVES (from the dist plan,
#     see plan-archives.sh): an extra or a missing archive stops the release;
#   - each archive must be in exactly one build artifact, and be built for
#     one of the targets that artifact's name lists, so another job cannot
#     replace it by uploading the same file name;
#   - each archive must match the `<archive>.sha256` its build job wrote.
# These catch mix-ups and narrow what a hostile job in the same run can do;
# they do not close it: an archive and its .sha256 travel in the same
# artifact, and a job that can delete and re-upload another job's artifact
# can still change the bytes.
#
# This script runs with the private key in its environment, and the archives
# are built from the whole dependency graph. It only reads their bytes: it
# never unpacks or runs anything from them, because a binary from a
# compromised dependency could read the key from its environment or its
# parent's, or choose what is signed. scripts/tests/sign_checksums_test.sh
# fails if that changes.
#
# Environment:
#   RELEASE_MLDSA_KEY        PEM private key (encrypted PKCS#8 from
#                            `openssl genpkey -algorithm ML-DSA-87 -aes256`)
#   RELEASE_MLDSA_PASSWORD   its password
#   EXPECT_ARCHIVES          the archive names the plan lists, separated by
#                            spaces or newlines
#   OPENSSL                  OpenSSL 3.5+ binary (default: openssl)
#   RELEASE_KEYS_DIR         pinned public keys (default: the repo's), for tests
#
# See hippius-mem-core/src/release_sig.rs for the verifying side.
set -eu

CONTEXT="hippius-mem release checksums v1"
OPENSSL="${OPENSSL:-openssl}"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
RELEASE_KEYS_DIR="${RELEASE_KEYS_DIR:-$here/../../hippius-mem-core/release-keys}"
NAME='^[A-Za-z0-9][A-Za-z0-9._+-]*\.tar\.xz$'

die() {
  printf 'sign-checksums: %s\n' "$1" >&2
  exit 1
}

[ "$#" -eq 2 ] || die "usage: sign-checksums.sh <artifacts-dir> <out-dir>"
artifacts=$1
out=$2

"$OPENSSL" list -signature-algorithms 2>/dev/null | grep -q 'ML-DSA-87' ||
  die "$OPENSSL has no ML-DSA-87; OpenSSL 3.5 or later is required"
[ -n "${RELEASE_MLDSA_KEY:-}" ] || die "RELEASE_MLDSA_KEY is not set"
[ -n "${RELEASE_MLDSA_PASSWORD:-}" ] || die "RELEASE_MLDSA_PASSWORD is not set"
[ -n "${EXPECT_ARCHIVES:-}" ] || die "EXPECT_ARCHIVES is not set"
[ -d "$artifacts" ] || die "$artifacts is not a directory"

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum -- "$@"; }
else
  sha256() { shasum -a 256 -- "$@"; }
fi

mkdir -p "$out"
out=$(CDPATH='' cd -- "$out" && pwd)

expected=$(printf '%s\n' "$EXPECT_ARCHIVES" | tr ' ' '\n' | grep -v '^$' | LC_ALL=C sort -u)
if printf '%s\n' "$expected" | LC_ALL=C grep -Evq "$NAME"; then
  die "EXPECT_ARCHIVES names something that is not <name>.tar.xz"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' INT TERM

# Whether archive stem $1 ends in `-<target>` for a target in $2
# (`_<target>_<target>_`). Target triples contain `-` and may contain `_`.
built_for() {
  rest=$1
  while :; do
    case "$rest" in
      *-*) rest=${rest#*-} ;;
      *) return 1 ;;
    esac
    case "$rest" in
      *-*) ;;
      *) continue ;;
    esac
    case "$2" in
      *"_${rest}_"*) return 0 ;;
    esac
  done
}

for f in "$artifacts"/*.tar.xz; do
  [ -e "$f" ] && die "$(basename "$f") is not inside a build artifact's directory"
done
: >"$tmp/index"
for dir in "$artifacts"/*/; do
  [ -d "$dir" ] || continue
  dir=${dir%/}
  artifact=$(basename "$dir")
  printf '%s\n' "$artifact" | LC_ALL=C grep -Eq '^artifacts-build-local-[A-Za-z0-9._-]+$' ||
    die "$artifact is not a build artifact"
  targets="_${artifact#artifacts-build-local-}_"
  for f in "$dir"/*.tar.xz; do
    [ -e "$f" ] || continue
    name=$(basename "$f")
    [ -f "$f" ] || die "$name in $artifact is not a file"
    printf '%s\n' "$name" | LC_ALL=C grep -Eq "$NAME" ||
      die "$name in $artifact is not <name>.tar.xz"
    built_for "${name%.tar.xz}" "$targets" ||
      die "$name is in $artifact, which was not built for its target"
    printf '%s %s\n' "$name" "$artifact" >>"$tmp/index"
  done
done
present=$(cut -d ' ' -f 1 "$tmp/index" | LC_ALL=C sort)
[ -n "$present" ] || die "no archives in $artifacts"
twice=$(printf '%s\n' "$present" | uniq -d | tr '\n' ' ')
[ -z "$twice" ] || die "in more than one build artifact: $twice"
if [ "$present" != "$expected" ]; then
  extra=$(printf '%s\n' "$present" | LC_ALL=C grep -vxF "$expected" | tr '\n' ' ' || true)
  missing=$(printf '%s\n' "$expected" | LC_ALL=C grep -vxF "$present" | tr '\n' ' ' || true)
  die "the archives are not the ones the plan lists (not planned: ${extra:-none}; missing: ${missing:-none})"
fi

# Each archive against the .sha256 its build job wrote, then into the list.
# Only the first field of the .sha256 is compared, so either `sha256sum`
# layout (" " or " *" before the name) works. `read` returns non-zero on a
# last line with no newline but still assigns it, so its status is ignored
# and the value decides.
printf '%s\n' "$present" | while IFS= read -r name; do
  artifact=$(awk -v n="$name" '$1 == n { print $2 }' "$tmp/index")
  file="$artifacts/$artifact/$name"
  [ -f "$file.sha256" ] || die "$name has no $name.sha256 from its build job"
  hash=$(sha256 "$file")
  hash=${hash%% *}
  built=""
  read -r built _ <"$file.sha256" || :
  [ "$hash" = "$built" ] || die "$name does not match $name.sha256 from its build job"
  printf '%s  %s\n' "$hash" "$name"
done >"$out/checksums.txt"

(
  umask 077
  printf '%s\n' "$RELEASE_MLDSA_KEY" >"$tmp/release.key"
)

"$OPENSSL" pkeyutl -sign -rawin \
  -inkey "$tmp/release.key" -passin env:RELEASE_MLDSA_PASSWORD \
  -in "$out/checksums.txt" -out "$out/checksums.txt.sig" \
  -pkeyopt "context-string:$CONTEXT"
rm -f "$tmp/release.key"

verified=""
for pub in "$RELEASE_KEYS_DIR"/*.pub.der; do
  [ -f "$pub" ] || continue
  if "$OPENSSL" pkeyutl -verify -rawin -pubin -keyform DER -inkey "$pub" \
    -in "$out/checksums.txt" -sigfile "$out/checksums.txt.sig" \
    -pkeyopt "context-string:$CONTEXT" >/dev/null 2>&1; then
    verified=$pub
    break
  fi
done
[ -n "$verified" ] || die "the signature does not verify under any key in $RELEASE_KEYS_DIR; check the RELEASE_MLDSA_KEY secret"

printf 'signed %s archive(s); verified under %s\n' \
  "$(wc -l <"$out/checksums.txt" | tr -d ' ')" "$(basename "$verified")"
cat "$out/checksums.txt"
