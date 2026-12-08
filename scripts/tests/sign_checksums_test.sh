#!/usr/bin/env sh
# Tests scripts/release/sign-checksums.sh, the release job that writes and signs
# checksums.txt. Each case uses throwaway ML-DSA-87 keys made here:
#   1. archives only, sorted, signed under the context string, and verified
#      against the pinned key
#   2. a key that is not pinned        -> fails, nothing trusted is published
#   3. a wrong password                -> fails
#   4. no archives                     -> fails
#   5. no key in the environment       -> fails
#
# Needs OpenSSL 3.5+ (`OPENSSL`, default `openssl`). Without it the test
# prints SKIP and passes, unless REQUIRE_MLDSA=1, which CI sets.
set -eu

# shellcheck disable=SC1007 # CDPATH= empties CDPATH for this `cd` only.
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
script="$repo/scripts/release/sign-checksums.sh"
OPENSSL="${OPENSSL:-openssl}"
export OPENSSL
CONTEXT="hippius-mem release checksums v1"

if ! "$OPENSSL" list -signature-algorithms 2>/dev/null | grep -q 'ML-DSA-87'; then
  if [ "${REQUIRE_MLDSA:-0}" = 1 ]; then
    echo "FAIL: $OPENSSL has no ML-DSA-87 and REQUIRE_MLDSA=1" >&2
    exit 1
  fi
  echo "SKIP: $OPENSSL has no ML-DSA-87 (needs OpenSSL 3.5+)"
  exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' INT TERM
fails=0
pass() { echo "PASS: $1"; }
fail() {
  echo "FAIL: $1" >&2
  fails=$((fails + 1))
}

mkdir -p "$tmp/pinned" "$tmp/other" "$tmp/artifacts" "$tmp/empty"
"$OPENSSL" genpkey -algorithm ML-DSA-87 -aes256 -pass pass:correct-horse -out "$tmp/release.key" 2>/dev/null
"$OPENSSL" pkey -in "$tmp/release.key" -passin pass:correct-horse -pubout -outform DER -out "$tmp/pinned/release.pub.der"
"$OPENSSL" genpkey -algorithm ML-DSA-87 -out "$tmp/other.key" 2>/dev/null
"$OPENSSL" pkey -in "$tmp/other.key" -pubout -outform DER -out "$tmp/other/other.pub.der"

printf 'linux\n' >"$tmp/artifacts/hippius-mem-x86_64-unknown-linux-gnu.tar.xz"
printf 'mac\n' >"$tmp/artifacts/hippius-mem-aarch64-apple-darwin.tar.xz"
printf 'not an archive\n' >"$tmp/artifacts/hippius-mem-installer.sh"
printf 'x\n' >"$tmp/artifacts/hippius-mem-aarch64-apple-darwin.tar.xz.sha256"

key_pem=$(cat "$tmp/release.key")

run() { # <keys-dir> <password> <artifacts> <out>
  RELEASE_KEYS_DIR="$1" RELEASE_MLDSA_KEY="$key_pem" RELEASE_MLDSA_PASSWORD="$2" \
    sh "$script" "$3" "$4" >"$tmp/log" 2>&1
}

# 1
if run "$tmp/pinned" correct-horse "$tmp/artifacts" "$tmp/out1"; then
  names=$(awk '{print $2}' "$tmp/out1/checksums.txt" | tr '\n' ' ')
  if [ "$names" = "hippius-mem-aarch64-apple-darwin.tar.xz hippius-mem-x86_64-unknown-linux-gnu.tar.xz " ]; then
    pass "1 lists the archives only, sorted"
  else
    fail "1 listed: $names"
  fi
  if "$OPENSSL" pkeyutl -verify -rawin -pubin -keyform DER -inkey "$tmp/pinned/release.pub.der" \
    -in "$tmp/out1/checksums.txt" -sigfile "$tmp/out1/checksums.txt.sig" \
    -pkeyopt "context-string:$CONTEXT" >/dev/null 2>&1; then
    pass "1 signature verifies under the context string"
  else
    fail "1 signature does not verify"
  fi
  if (cd "$tmp/artifacts" && { sha256sum -c "$tmp/out1/checksums.txt" >/dev/null 2>&1 ||
    shasum -a 256 -c "$tmp/out1/checksums.txt" >/dev/null 2>&1; }); then
    pass "1 hashes match the archives"
  else
    fail "1 hashes do not match"
  fi
else
  fail "1 signing failed: $(cat "$tmp/log")"
fi

# 2
if run "$tmp/other" correct-horse "$tmp/artifacts" "$tmp/out2"; then
  fail "2 accepted a signature no pinned key verifies"
elif grep -q 'does not verify under any key' "$tmp/log"; then
  pass "2 refuses a key that is not pinned"
else
  fail "2 failed for another reason: $(cat "$tmp/log")"
fi

# 3
if run "$tmp/pinned" wrong "$tmp/artifacts" "$tmp/out3"; then
  fail "3 signed with a wrong password"
else
  pass "3 refuses a wrong password"
fi

# 4
if run "$tmp/pinned" correct-horse "$tmp/empty" "$tmp/out4"; then
  fail "4 signed an empty artifact directory"
elif grep -q 'no archives' "$tmp/log"; then
  pass "4 refuses an empty artifact directory"
else
  fail "4 failed for another reason: $(cat "$tmp/log")"
fi

# 5
if RELEASE_KEYS_DIR="$tmp/pinned" RELEASE_MLDSA_KEY="" RELEASE_MLDSA_PASSWORD=x \
  sh "$script" "$tmp/artifacts" "$tmp/out5" >"$tmp/log" 2>&1; then
  fail "5 ran without a key"
else
  pass "5 refuses to run without a key"
fi

[ "$fails" -eq 0 ] || exit 1
