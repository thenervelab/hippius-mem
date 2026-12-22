#!/usr/bin/env sh
# Tests the release signing path: scripts/release/sign-checksums.sh (the step
# that holds the private key), scripts/release/plan-archives.sh, and
# .github/workflows/sign-release.yml.
#
# First, with no OpenSSL needed, checks that nothing built by the release is
# unpacked or run in the release or signing workflows (a binary from a
# compromised dependency could read the key, or choose what is signed):
#   L1. sign-checksums.sh, plan-archives.sh and check-version-lockstep.sh
#       unpack nothing, run no command named by a variable except "$OPENSSL",
#       no quoted `./path`, and no runner (`env`, `xargs`, `find -exec`,
#       `command`, `nohup`, an interpreter)
#   L2. no step of sign-release.yml or release.yml unpacks an archive or runs
#       a release binary, and sign-release.yml runs no script (by `sh`,
#       `bash` or `./`) other than those three
#   L3. only the `sign` job uses an environment or a secret
# The lints read the text, so they are a quick guard against the usual forms;
# the tripwire in the numbered cases (stub unpackers first on PATH, archives
# that record themselves if run) is what catches execution however written.
#
# Then, with jq (P cases) and OpenSSL 3.5+ (numbered cases) and throwaway
# ML-DSA-87 keys made here:
#   P1. the plan's executable-zip artifacts, sorted, and nothing else
#   P2. a plan with no archive, a .zip archive, a path, two JSON documents,
#       or no JSON -> fails
#   1. archives as planned: sorted list, signed under the context string,
#      verified against the pinned key; nothing in them unpacked or run
#   2. a key that is not pinned        -> fails, nothing trusted is published
#   3. a wrong password                -> fails
#   4. no archives, or an archive outside any build artifact's directory
#      -> fails
#   5. no key in the environment       -> fails
#   6. an archive that differs from its build job's .sha256 -> fails
#   7. an archive with no .sha256, or an empty one -> fails
#   8. a .sha256 with no final newline, or in binary layout -> accepted
#   9. an archive the plan does not list, or a planned one missing -> fails
#  10. no EXPECT_ARCHIVES             -> fails
#  11. one archive name in two build artifacts, or in an artifact not built
#      for its target, or a directory that is not a build artifact -> fails
#
# Without jq the P cases print SKIP. Without OpenSSL 3.5 the numbered cases
# print SKIP and pass, unless REQUIRE_MLDSA=1, which CI sets.
set -eu

# shellcheck disable=SC1007 # CDPATH= empties CDPATH for this `cd` only.
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
script="$repo/scripts/release/sign-checksums.sh"
plan_script="$repo/scripts/release/plan-archives.sh"
lockstep_script="$repo/scripts/release/check-version-lockstep.sh"
sign_workflow="$repo/.github/workflows/sign-release.yml"
release_workflow="$repo/.github/workflows/release.yml"
OPENSSL="${OPENSSL:-openssl}"
export OPENSSL
CONTEXT="hippius-mem release checksums v1"

fails=0
pass() { echo "PASS: $1"; }
fail() {
  echo "FAIL: $1" >&2
  fails=$((fails + 1))
}

# What unpacks an archive or runs something from it. `:` may follow a word
# (`-passin env:VAR` is an OpenSSL argument), and `command -v` only looks up.
unpack='(^|[^A-Za-z_.-])(tar|xz|unxz|gzip|gunzip|unzip|bsdtar|cpio|chmod|exec|eval|source|sh|bash|dash|zsh|env|xargs|nohup|find|timeout|nice|setsid|busybox|perl|python|python3|ruby|node|\.)([^A-Za-z_.:-]|$)|--version|-exec|(^|[^A-Za-z_.-])command[[:space:]]+[^-[:space:]]'

# L1: each script's code, comments and quoted text removed, so only command
# words remain.
for f in "$script" "$plan_script" "$lockstep_script"; do
  name=$(basename "$f")
  code=$(sed -e 's/^[[:space:]]*#.*//' -e 's/[[:space:]]#[[:space:]].*//' "$f")
  words=$(printf '%s\n' "$code" | sed -e "s/'[^']*'//g" -e 's/"[^"]*"//g')
  if printf '%s\n' "$words" | grep -Eq "$unpack"; then
    fail "L1 $name unpacks or executes something: $(printf '%s\n' "$words" | grep -En "$unpack")"
  else
    pass "L1 $name unpacks nothing"
  fi
  if printf '%s\n' "$code" | grep -Eq "[\"'][[:space:]]*\.\.?/"; then
    fail "L1 $name runs a quoted ./path: $(printf '%s\n' "$code" | grep -En "[\"'][[:space:]]*\.\.?/")"
  else
    pass "L1 $name runs no quoted ./path"
  fi
  # A command word that is a variable: at the start of a line, or after
  # `if`, `!`, `then`, `do`, `|`, `&&`, `||`, `;`, `(` or `$(`.
  dynamic=$(printf '%s\n' "$code" |
    grep -Eo '(^|[;&|(!]|\$\(|(^|[[:space:]])(if|then|do|else))[[:space:]]*"?\$\{?[A-Za-z_][A-Za-z_0-9]*' |
    grep -Ev '\$\{?OPENSSL$' || true)
  if [ -n "$dynamic" ]; then
    fail "L1 $name runs a command named by a variable: $dynamic"
  else
    pass "L1 $name runs no command named by a variable except \$OPENSSL"
  fi
done

# L2: the workflows' `run:` text (comments removed). release.yml makes the
# downloaded `dist` tool executable; that is cargo-dist, not a build output.
for wf in "$sign_workflow" "$release_workflow"; do
  name=$(basename "$wf")
  body=$(sed -e 's/^[[:space:]]*#.*//' -e 's/[[:space:]]#[[:space:]].*//' "$wf" |
    grep -v 'chmod +x ~/.cargo/bin/dist' || true)
  hits=$(printf '%s\n' "$body" |
    grep -En '(^|[^A-Za-z_.-])(tar|unxz|gunzip|unzip|bsdtar|cpio|xargs|nohup)[[:space:]]|xz -d|--version|-exec[[:space:]]|chmod|/hippius-mem([[:space:]]|$)|verify-artifacts|\./dist-archives' || true)
  if [ -n "$hits" ]; then
    fail "L2 $name unpacks an archive or runs a build output: $hits"
  else
    pass "L2 $name unpacks and runs no build output"
  fi
done
others=$(sed -e 's/^[[:space:]]*#.*//' -e 's/[[:space:]]#[[:space:]].*//' "$sign_workflow" |
  grep -Eo '(^|[^A-Za-z_.-])(sh|bash|dash|\.)?[[:space:]]*\.?/?scripts/[A-Za-z0-9_./-]+' |
  sed 's/^[^A-Za-z.\/]*//' |
  grep -Ev '^sh scripts/release/(sign-checksums|plan-archives|check-version-lockstep)\.sh$' || true)
if [ -n "$others" ]; then
  fail "L2 sign-release.yml runs a script this test does not check: $others"
else
  pass "L2 sign-release.yml runs only the scripts checked above"
fi

# L3: each job's block of sign-release.yml.
jobs=$(awk '/^jobs:/ { injobs = 1; next } injobs && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { sub(":.*", ""); sub("^ +", ""); print }' "$sign_workflow")
job() { # <name>
  awk -v want="  $1:" '
    /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { injob = ($0 == want) }
    injob { print }
  ' "$sign_workflow"
}
for j in $jobs; do
  [ "$j" = sign ] && continue
  if job "$j" | grep -Eq 'environment:|secrets\.'; then
    fail "L3 job $j uses an environment or a secret"
  fi
done
if job sign | grep -q 'environment: release-signing'; then
  pass "L3 only the sign job uses an environment or a secret"
else
  fail "L3 the sign job does not use the release-signing environment"
fi

# P cases.
if command -v jq >/dev/null 2>&1; then
  plan_case() { # <json>
    printf '%s' "$1" | sh "$plan_script" 2>&1
  }
  good_plan='{"artifacts":{
    "hippius-mem-x86_64-unknown-linux-gnu.tar.xz":{"kind":"executable-zip"},
    "hippius-mem-aarch64-apple-darwin.tar.xz":{"kind":"executable-zip"},
    "hippius-mem-x86_64-unknown-linux-gnu.tar.xz.sha256":{"kind":"checksum"},
    "hippius-mem-installer.sh":{"kind":"installer"},
    "hippius-mem-lean-x86_64-apple-darwin.tar.xz":{"kind":"executable-zip"}}}'
  got=$(plan_case "$good_plan" | tr '\n' ' ')
  if [ "$got" = "hippius-mem-aarch64-apple-darwin.tar.xz hippius-mem-lean-x86_64-apple-darwin.tar.xz hippius-mem-x86_64-unknown-linux-gnu.tar.xz " ]; then
    pass "P1 the plan's archives, sorted, and nothing else"
  else
    fail "P1 listed: $got"
  fi
  for bad in '{"artifacts":{"x.sh":{"kind":"installer"}}}' \
    '{"artifacts":{"x.zip":{"kind":"executable-zip"}}}' \
    '{"artifacts":{"../x.tar.xz":{"kind":"executable-zip"}}}' \
    '{"artifacts":{"a.tar.xz":{"kind":"executable-zip"}}}{"artifacts":{"b.tar.xz":{"kind":"executable-zip"}}}' \
    'not json'; do
    if plan_case "$bad" >/dev/null; then
      fail "P2 accepted the plan $bad"
    else
      pass "P2 refuses the plan $bad"
    fi
  done
else
  echo "SKIP: jq not found; plan cases not run"
fi

if ! "$OPENSSL" list -signature-algorithms 2>/dev/null | grep -q 'ML-DSA-87'; then
  if [ "${REQUIRE_MLDSA:-0}" = 1 ]; then
    echo "FAIL: $OPENSSL has no ML-DSA-87 and REQUIRE_MLDSA=1" >&2
    exit 1
  fi
  echo "SKIP: $OPENSSL has no ML-DSA-87 (needs OpenSSL 3.5+); signing cases not run"
  [ "$fails" -eq 0 ] || exit 1
  exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' INT TERM

mkdir -p "$tmp/pinned" "$tmp/other" "$tmp/artifacts" "$tmp/empty" "$tmp/trip"
# OpenSSL opens a console on standard input even when -passin gives it the
# passphrase, and fails ("unable to get passphrase") when that is a socket, as
# it is under some agents and editors.
exec </dev/null
key_setup_failed() { # <key file>
  echo "FAIL: key setup: openssl pkey could not read $1" >&2
  "$OPENSSL" version -a >&2 || :
  echo "first line of $1: $(head -n 1 "$1" 2>&1)" >&2
  exit 1
}
"$OPENSSL" genpkey -algorithm ML-DSA-87 -aes256 -pass pass:correct-horse -out "$tmp/release.key"
"$OPENSSL" pkey -in "$tmp/release.key" -passin pass:correct-horse -pubout -outform DER \
  -out "$tmp/pinned/release.pub.der" || key_setup_failed "$tmp/release.key"
"$OPENSSL" genpkey -algorithm ML-DSA-87 -out "$tmp/other.key"
"$OPENSSL" pkey -in "$tmp/other.key" -pubout -outform DER -out "$tmp/other/other.pub.der" ||
  key_setup_failed "$tmp/other.key"

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum -- "$@"; }
else
  sha256() { shasum -a 256 -- "$@"; }
fi

# Tripwires: any unpacking tool the script runs records itself.
for tool in tar xz unxz unzip gzip bsdtar; do
  printf '#!/bin/sh\necho %s >>"%s/ran"\nexit 1\n' "$tool" "$tmp" >"$tmp/trip/$tool"
  chmod +x "$tmp/trip/$tool"
done

# Archives as download-artifact writes dist's build artifacts without
# merge-multiple: one directory per artifact, named for its targets, holding
# the archive and its .sha256. Each archive's content is a script that
# records itself if anything ever runs it.
archive() { # <dir> <artifact> <triple>
  mkdir -p "$1/artifacts-build-local-$2"
  _a="$1/artifacts-build-local-$2/hippius-mem-$3.tar.xz"
  printf '#!/bin/sh\necho %s >>"%s/ran"\n' "$3" "$tmp" >"$_a"
  chmod +x "$_a"
  (cd "$1/artifacts-build-local-$2" && sha256 "hippius-mem-$3.tar.xz" >"hippius-mem-$3.tar.xz.sha256")
}
LINUX=artifacts-build-local-x86_64-unknown-linux-gnu
MAC=artifacts-build-local-aarch64-apple-darwin
archive "$tmp/artifacts" x86_64-unknown-linux-gnu x86_64-unknown-linux-gnu
archive "$tmp/artifacts" aarch64-apple-darwin aarch64-apple-darwin
printf 'not an archive\n' >"$tmp/artifacts/$LINUX/hippius-mem-installer.sh"
planned="hippius-mem-x86_64-unknown-linux-gnu.tar.xz hippius-mem-aarch64-apple-darwin.tar.xz"

key_pem=$(cat "$tmp/release.key")

run() { # <keys-dir> <password> <artifacts> <out>
  PATH="$tmp/trip:$PATH" EXPECT_ARCHIVES="$planned" \
    RELEASE_KEYS_DIR="$1" RELEASE_MLDSA_KEY="$key_pem" RELEASE_MLDSA_PASSWORD="$2" \
    sh "$script" "$3" "$4" >"$tmp/log" 2>&1
}

# A copy of the artifacts to change in one way.
variant() { # <name>
  rm -rf "${tmp:?}/${1:?}"
  cp -R "$tmp/artifacts" "$tmp/$1"
}

# Runs a variant that must be refused with a message matching <pattern>.
refused() { # <case> <dir> <pattern> <what>
  if run "$tmp/pinned" correct-horse "$2" "$tmp/out-$1"; then
    fail "$1 signed $4"
  elif grep -q "$3" "$tmp/log"; then
    pass "$1 refuses $4"
  else
    fail "$1 ($4) failed for another reason: $(cat "$tmp/log")"
  fi
}

# Runs a variant that must be signed.
accepted() { # <case> <dir> <what>
  if run "$tmp/pinned" correct-horse "$2" "$tmp/out-$1"; then
    pass "$1 accepts $3"
  else
    fail "$1 refused $3: $(cat "$tmp/log")"
  fi
}

# 1
if run "$tmp/pinned" correct-horse "$tmp/artifacts" "$tmp/out1"; then
  names=$(awk '{print $2}' "$tmp/out1/checksums.txt" | tr '\n' ' ')
  if [ "$names" = "hippius-mem-aarch64-apple-darwin.tar.xz hippius-mem-x86_64-unknown-linux-gnu.tar.xz " ]; then
    pass "1 lists the planned archives only, sorted"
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
  if (cd "$tmp/artifacts" && for d in "$MAC" "$LINUX"; do (cd "$d" && sha256 ./*.tar.xz); done) |
    sed 's| \./| |' | cmp -s - "$tmp/out1/checksums.txt"; then
    pass "1 hashes match the archives"
  else
    fail "1 hashes do not match"
  fi
else
  fail "1 signing failed: $(cat "$tmp/log")"
fi
if [ -e "$tmp/ran" ]; then
  fail "1 ran something from an archive or an unpacking tool: $(cat "$tmp/ran")"
else
  pass "1 nothing in an archive was unpacked or run"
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
refused 4 "$tmp/empty" 'no archives' "an empty artifact directory"
variant loose
cp "$tmp/loose/$MAC/hippius-mem-aarch64-apple-darwin.tar.xz" "$tmp/loose/"
refused 4 "$tmp/loose" "is not inside a build artifact's directory" \
  "an archive outside any build artifact's directory"

# 5
if PATH="$tmp/trip:$PATH" EXPECT_ARCHIVES="$planned" RELEASE_KEYS_DIR="$tmp/pinned" \
  RELEASE_MLDSA_KEY="" RELEASE_MLDSA_PASSWORD=x \
  sh "$script" "$tmp/artifacts" "$tmp/out5" >"$tmp/log" 2>&1; then
  fail "5 ran without a key"
else
  pass "5 refuses to run without a key"
fi

# 6
variant swapped
printf 'other bytes\n' >>"$tmp/swapped/$MAC/hippius-mem-aarch64-apple-darwin.tar.xz"
refused 6 "$tmp/swapped" 'does not match hippius-mem-aarch64-apple-darwin.tar.xz.sha256' \
  "an archive that differs from its build job's .sha256"

# 7
variant unhashed
rm "$tmp/unhashed/$LINUX/hippius-mem-x86_64-unknown-linux-gnu.tar.xz.sha256"
refused 7 "$tmp/unhashed" 'has no hippius-mem-x86_64-unknown-linux-gnu.tar.xz.sha256' \
  "an archive with no .sha256"
variant emptysum
: >"$tmp/emptysum/$LINUX/hippius-mem-x86_64-unknown-linux-gnu.tar.xz.sha256"
refused 7 "$tmp/emptysum" 'does not match hippius-mem-x86_64-unknown-linux-gnu.tar.xz.sha256' \
  "an empty .sha256"

# 8
variant nonewline
f="$tmp/nonewline/$MAC/hippius-mem-aarch64-apple-darwin.tar.xz.sha256"
printf '%s' "$(cat "$f")" >"$f"
[ "$(tail -c 1 "$f")" = "z" ] || fail "8 fixture still ends with a newline"
accepted 8 "$tmp/nonewline" "a .sha256 with no final newline"
variant binary
f="$tmp/binary/$MAC/hippius-mem-aarch64-apple-darwin.tar.xz.sha256"
sed 's/  / */' "$f" >"$f.new" && mv "$f.new" "$f"
grep -q ' \*hippius' "$f" || fail "8 fixture is not in binary layout"
accepted 8 "$tmp/binary" "a .sha256 in binary layout"

# 9
variant extra
archive "$tmp/extra" riscv64gc-unknown-linux-gnu riscv64gc-unknown-linux-gnu
refused 9 "$tmp/extra" 'not planned: hippius-mem-riscv64gc-unknown-linux-gnu.tar.xz' \
  "an archive the plan does not list"
variant short
rm -r "${tmp:?}/short/$MAC"
refused 9 "$tmp/short" 'missing: hippius-mem-aarch64-apple-darwin.tar.xz' \
  "a release missing a planned archive"

# 10
if PATH="$tmp/trip:$PATH" RELEASE_KEYS_DIR="$tmp/pinned" RELEASE_MLDSA_KEY="$key_pem" \
  RELEASE_MLDSA_PASSWORD=correct-horse \
  sh "$script" "$tmp/artifacts" "$tmp/out10" >"$tmp/log" 2>&1; then
  fail "10 signed with no plan list"
elif grep -q 'EXPECT_ARCHIVES is not set' "$tmp/log"; then
  pass "10 refuses to sign with no plan list"
else
  fail "10 failed for another reason: $(cat "$tmp/log")"
fi

# 11
variant twice
mkdir -p "$tmp/twice/artifacts-build-local-aarch64-apple-darwin_x86_64-unknown-linux-gnu"
printf 'other bytes\n' >"$tmp/twice/artifacts-build-local-aarch64-apple-darwin_x86_64-unknown-linux-gnu/hippius-mem-aarch64-apple-darwin.tar.xz"
(cd "$tmp/twice/artifacts-build-local-aarch64-apple-darwin_x86_64-unknown-linux-gnu" &&
  sha256 hippius-mem-aarch64-apple-darwin.tar.xz >hippius-mem-aarch64-apple-darwin.tar.xz.sha256)
refused 11 "$tmp/twice" 'in more than one build artifact: hippius-mem-aarch64-apple-darwin.tar.xz' \
  "an archive name in two build artifacts"
variant moved
mv "$tmp/moved/$MAC/hippius-mem-aarch64-apple-darwin.tar.xz" \
  "$tmp/moved/$MAC/hippius-mem-aarch64-apple-darwin.tar.xz.sha256" "$tmp/moved/$LINUX/"
refused 11 "$tmp/moved" "hippius-mem-aarch64-apple-darwin.tar.xz is in $LINUX, which was not built for its target" \
  "an archive in an artifact not built for its target"
variant stranger
mkdir -p "$tmp/stranger/artifacts-zz"
refused 11 "$tmp/stranger" 'artifacts-zz is not a build artifact' \
  "a directory that is not a build artifact"

if [ -e "$tmp/ran" ]; then
  fail "something from an archive or an unpacking tool ran: $(cat "$tmp/ran")"
fi

[ "$fails" -eq 0 ] || exit 1
