#!/bin/sh
# Write and sign the release checksum list.
#
# Usage: sign-checksums.sh <artifacts-dir> <out-dir>
#
# Hashes every archive in <artifacts-dir> into <out-dir>/checksums.txt
# (`sha256sum` format, sorted by name), signs that file with ML-DSA-87 under
# the release context string into <out-dir>/checksums.txt.sig, and checks the
# signature against the keys pinned in hippius-mem-core/release-keys/. A
# signature no pinned key accepts fails the run, so a wrong or rotated secret
# stops the release instead of publishing checksums no build will trust.
#
# Environment:
#   RELEASE_MLDSA_KEY        PEM private key (encrypted PKCS#8 from
#                            `openssl genpkey -algorithm ML-DSA-87 -aes256`)
#   RELEASE_MLDSA_PASSWORD   its password
#   OPENSSL                  OpenSSL 3.5+ binary (default: openssl)
#   RELEASE_KEYS_DIR         pinned public keys (default: the repo's), for tests
#
# See hippius-mem-core/src/release_sig.rs for the verifying side.
set -eu

CONTEXT="hippius-mem release checksums v1"
OPENSSL="${OPENSSL:-openssl}"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
RELEASE_KEYS_DIR="${RELEASE_KEYS_DIR:-$here/../../hippius-mem-core/release-keys}"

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

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum -- "$@"; }
else
  sha256() { shasum -a 256 -- "$@"; }
fi

mkdir -p "$out"
out=$(CDPATH='' cd -- "$out" && pwd)

(
  cd "$artifacts"
  # Archives only: installers and formulae are built later, in another job.
  set --
  for f in *.tar.xz *.tar.gz *.zip; do
    [ -f "$f" ] && set -- "$@" "$f"
  done
  [ "$#" -gt 0 ] || die "no archives in $artifacts"
  printf '%s\n' "$@" | LC_ALL=C sort | while IFS= read -r f; do sha256 "$f"; done
) >"$out/checksums.txt"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' INT TERM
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
