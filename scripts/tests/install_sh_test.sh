#!/usr/bin/env sh
# Tests scripts/install.sh WITHOUT network access, by putting stub `curl` and
# `uname` earlier on PATH than the real ones. The installer is the first thing
# a new user runs, so a wrong target triple or a swallowed download failure is
# a first-impression bug with no other test guarding it.
#
# --dry-run must resolve the target triple, build the download URL, print it,
# and exit before touching the network. So the assertions here are: (1) the
# printed URL names the expected target triple, and (2) curl is never
# actually invoked. Asserting against a file curl writes would be wrong here
# on purpose — if --dry-run correctly exits before downloading, curl never
# runs and never writes anything, so that assertion could only pass by
# accident. Assert against the script's stdout instead; the curl stub stays
# in place as a tripwire in case a future change starts calling curl under
# --dry-run.
#
# --dry-run only resolves a URL on the default prebuilt-binary path.
# --from-source and --update always build for real, and --add-team always
# mutates the config for real, so combining any of the three with --dry-run
# must be refused outright (exit non-zero, no download attempted), not
# silently fall through to the real action. That refusal is covered below
# for all three.
set -eu

# shellcheck disable=SC1007 # intentional: CDPATH= prefixes `cd` (empties it
# for this command only), it is not a mistyped "VAR = value" assignment.
REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

STUBS="$WORK/stubs"
mkdir -p "$STUBS"

# Stub uname so the script believes it is on Linux x86_64.
cat > "$STUBS/uname" <<'STUB'
#!/usr/bin/env sh
case "$1" in
  -s) echo Linux ;;
  -m) echo x86_64 ;;
  *)  echo Linux ;;
esac
STUB
chmod +x "$STUBS/uname"

# Stub curl as a tripwire only: none of Cases 1-13 should ever reach a
# download, so this stub should never actually run there. If it does, record
# the call so the assertions below notice. Case 14 deliberately drives the
# installer past the download and uses its own stub directory, so this
# tripwire and $WORK/curl-calls stay untouched by it.
cat > "$STUBS/curl" <<STUB
#!/usr/bin/env sh
echo "\$@" >> "$WORK/curl-calls"
exit 0
STUB
chmod +x "$STUBS/curl"

PATH="$STUBS:$PATH"
export PATH
# Restored after cases that shrink PATH to a stubs-only directory.
_orig_path=$PATH

# Redirect the per-user config path into the sandbox. Every case but the last
# is expected to stop before Step 3; Case 14 reaches it on purpose, in a
# session with no controlling terminal, and asserts nothing is written. If a
# regression ever let another case reach a prompt, the write would land on
# this throwaway file cleaned up with $WORK, never on this machine's real
# ~/.config/hippius-mem/hippius-mem.toml.
HIPPIUS_MEM_CONFIG="$WORK/unused-config.toml"
export HIPPIUS_MEM_CONFIG

# Runs install.sh with the given args, writing combined stdout+stderr to $1
# and leaving its exit status in $status — without letting `set -e` abort
# this test script on a non-zero installer exit (some of the cases below
# expect exactly that).
run_installer() {
  _out=$1
  shift
  # Absolute /bin/sh so cases that shrink PATH to a stubs-only dir (missing
  # curl / missing sha256 tool) still have a shell to run the installer.
  # RUN_PREFIX (one executable that execs its arguments, e.g. Case 14's
  # headless launcher) and RUN_CWD let a case change how the installer is
  # launched without a second copy of this status capture; both default to
  # no-ops. INSTALLER runs another copy of the script (default: this
  # checkout's).
  # shellcheck disable=SC2086 # RUN_PREFIX is intentionally a bare single token
  if (cd "${RUN_CWD:-.}" && ${RUN_PREFIX:-} /bin/sh "${INSTALLER:-$REPO_ROOT/scripts/install.sh}" "$@") >"$_out" 2>&1; then
    status=0
  else
    status=$?
  fi
}

# --- Case 1: plain --dry-run resolves the expected target triple -----------
run_installer "$WORK/out-plain" --dry-run

if [ "$status" -ne 0 ]; then
  echo "FAIL: install.sh --dry-run exited $status"
  cat "$WORK/out-plain"
  exit 1
fi

if ! grep -q "x86_64-unknown-linux-gnu" "$WORK/out-plain"; then
  echo "FAIL: installer did not resolve the x86_64-unknown-linux-gnu artifact"
  cat "$WORK/out-plain"
  exit 1
fi

if ! grep -q "https://github.com/thenervelab/hippius-mem/releases/latest/download/hippius-mem-x86_64-unknown-linux-gnu.tar.xz" "$WORK/out-plain"; then
  echo "FAIL: installer did not print this repo's GitHub Release download URL"
  cat "$WORK/out-plain"
  exit 1
fi

echo "PASS: install.sh --dry-run resolves the expected target triple"

# --- Case 2: --dry-run refuses to combine with --from-source ---------------
# --from-source always skips the prebuilt-binary path, so there is no URL for
# --dry-run to resolve; the combination must be refused, not silently ignored
# by falling through to a real source build.
run_installer "$WORK/out-from-source" --dry-run --from-source

if [ "$status" -eq 0 ]; then
  echo "FAIL: install.sh --dry-run --from-source exited 0 (expected a refusal)"
  cat "$WORK/out-from-source"
  exit 1
fi

if [ -f "$WORK/curl-calls" ]; then
  echo "FAIL: install.sh --dry-run --from-source invoked curl (should refuse before doing anything)"
  cat "$WORK/curl-calls"
  exit 1
fi

echo "PASS: install.sh --dry-run --from-source refuses the combination"

# --- Case 3: --dry-run refuses to combine with --update --------------------
# --update always rebuilds from source too, for the same reason as Case 2.
run_installer "$WORK/out-update" --dry-run --update

if [ "$status" -eq 0 ]; then
  echo "FAIL: install.sh --dry-run --update exited 0 (expected a refusal)"
  cat "$WORK/out-update"
  exit 1
fi

if [ -f "$WORK/curl-calls" ]; then
  echo "FAIL: install.sh --dry-run --update invoked curl (should refuse before doing anything)"
  cat "$WORK/curl-calls"
  exit 1
fi

echo "PASS: install.sh --dry-run --update refuses the combination"

# --- Case 4: --dry-run refuses to combine with --add-team ------------------
# --add-team always mutates the config for real (a different kind of "real
# thing" than a build, but still not a no-op), for the same reason as Cases
# 2 and 3.
run_installer "$WORK/out-add-team" --dry-run --add-team

if [ "$status" -eq 0 ]; then
  echo "FAIL: install.sh --dry-run --add-team exited 0 (expected a refusal)"
  cat "$WORK/out-add-team"
  exit 1
fi

if [ -f "$WORK/curl-calls" ]; then
  echo "FAIL: install.sh --dry-run --add-team invoked curl (should refuse before doing anything)"
  cat "$WORK/curl-calls"
  exit 1
fi

echo "PASS: install.sh --dry-run --add-team refuses the combination"

# --- Case 5: plain --dry-run on a platform with no prebuilt binary ---------
# try_binary_install()'s three early `return 1` paths (unresolvable target
# triple, missing curl, missing sha256sum/shasum) all happen BEFORE its own
# DRY_RUN check, which needs the constructed URL and so cannot run any
# earlier. Without a guard at the CALL SITE, plain --dry-run (no other flag)
# on a platform lacking a release artifact would silently fall through to a
# REAL Rust bootstrap + `cargo install` — the same bug class as Cases 2-4,
# just triggered by an environment condition instead of a flag.
#
# This case uses its own stub set, prepended ahead of the ones above, so
# that even if the bug under test reproduces, nothing real ever runs:
# `cargo` is a tripwire (records the call instead of building — this is the
# assertion that actually proves no build started, not just that the
# process exited), and `hippius-mem` is a harmless no-op stub so
# `command -v hippius-mem` can never resolve to a real, already-installed
# binary elsewhere on PATH and invoke it for real.
STUBS_UNSUPPORTED="$WORK/stubs-unsupported"
mkdir -p "$STUBS_UNSUPPORTED"

cat > "$STUBS_UNSUPPORTED/uname" <<'STUB'
#!/usr/bin/env sh
case "$1" in
  -s) echo SunOS ;;
  -m) echo sparc64 ;;
  *)  echo SunOS ;;
esac
STUB
chmod +x "$STUBS_UNSUPPORTED/uname"

cat > "$STUBS_UNSUPPORTED/curl" <<STUB
#!/usr/bin/env sh
echo "\$@" >> "$WORK/curl-calls"
exit 0
STUB
chmod +x "$STUBS_UNSUPPORTED/curl"

# Tripwire: if the installer ever reaches a real build attempt, this stub
# intercepts `cargo install` and records it instead of a real build running.
cat > "$STUBS_UNSUPPORTED/cargo" <<STUB
#!/usr/bin/env sh
echo "\$@" >> "$WORK/cargo-calls"
exit 0
STUB
chmod +x "$STUBS_UNSUPPORTED/cargo"

# Defensive no-op: prevents `command -v hippius-mem` from resolving to a
# real, already-installed binary elsewhere on PATH if the bug reproduces.
cat > "$STUBS_UNSUPPORTED/hippius-mem" <<'STUB'
#!/usr/bin/env sh
exit 0
STUB
chmod +x "$STUBS_UNSUPPORTED/hippius-mem"

_orig_path=$PATH
PATH="$STUBS_UNSUPPORTED:$PATH"
export PATH

run_installer "$WORK/out-unsupported" --dry-run

PATH=$_orig_path
export PATH

if [ "$status" -eq 0 ]; then
  echo "FAIL: install.sh --dry-run exited 0 on an unsupported platform (expected a refusal)"
  cat "$WORK/out-unsupported"
  exit 1
fi

if [ -f "$WORK/curl-calls" ]; then
  echo "FAIL: install.sh --dry-run invoked curl on an unsupported platform (should refuse before doing anything)"
  cat "$WORK/curl-calls"
  exit 1
fi

if [ -f "$WORK/cargo-calls" ]; then
  echo "FAIL: install.sh --dry-run fell through to a real build on an unsupported platform"
  cat "$WORK/cargo-calls"
  exit 1
fi

echo "PASS: install.sh --dry-run refuses when no prebuilt binary exists for this platform"

# --- Case 6: --dry-run with curl missing must refuse, not build ------------
# Same call-site guard as Case 5, triggered by try_binary_install's missing-curl
# early-out instead of an unknown uname. PATH is stubs-only so the real curl
# later on the machine cannot satisfy `command -v curl`.
STUBS_NO_CURL="$WORK/stubs-no-curl"
mkdir -p "$STUBS_NO_CURL"

# Shebangs are /bin/sh (not `env sh`): these cases shrink PATH to this
# directory so the real curl/sha256 tools cannot be found, which also
# hides `sh` itself.
cat > "$STUBS_NO_CURL/uname" <<'STUB'
#!/bin/sh
case "$1" in
  -s) echo Linux ;;
  -m) echo x86_64 ;;
  *)  echo Linux ;;
esac
STUB
chmod +x "$STUBS_NO_CURL/uname"

cat > "$STUBS_NO_CURL/cargo" <<STUB
#!/bin/sh
echo "\$@" >> "$WORK/cargo-calls"
exit 0
STUB
chmod +x "$STUBS_NO_CURL/cargo"

cat > "$STUBS_NO_CURL/hippius-mem" <<'STUB'
#!/bin/sh
exit 0
STUB
chmod +x "$STUBS_NO_CURL/hippius-mem"

PATH="$STUBS_NO_CURL"
export PATH

run_installer "$WORK/out-no-curl" --dry-run

PATH=$_orig_path
export PATH

if [ "$status" -eq 0 ]; then
  echo "FAIL: install.sh --dry-run exited 0 when curl is missing (expected a refusal)"
  cat "$WORK/out-no-curl"
  exit 1
fi

if ! grep -q "curl not found" "$WORK/out-no-curl"; then
  echo "FAIL: missing-curl --dry-run did not explain that curl is missing"
  cat "$WORK/out-no-curl"
  exit 1
fi

if [ -f "$WORK/cargo-calls" ]; then
  echo "FAIL: install.sh --dry-run fell through to a real build when curl is missing"
  cat "$WORK/cargo-calls"
  exit 1
fi

echo "PASS: install.sh --dry-run refuses when curl is missing"

# --- Case 7: --dry-run with no sha256 tool must refuse, not build ----------
STUBS_NO_SHA="$WORK/stubs-no-sha"
mkdir -p "$STUBS_NO_SHA"

cat > "$STUBS_NO_SHA/uname" <<'STUB'
#!/bin/sh
case "$1" in
  -s) echo Linux ;;
  -m) echo x86_64 ;;
  *)  echo Linux ;;
esac
STUB
chmod +x "$STUBS_NO_SHA/uname"

cat > "$STUBS_NO_SHA/curl" <<STUB
#!/bin/sh
echo "\$@" >> "$WORK/curl-calls"
exit 0
STUB
chmod +x "$STUBS_NO_SHA/curl"

cat > "$STUBS_NO_SHA/cargo" <<STUB
#!/bin/sh
echo "\$@" >> "$WORK/cargo-calls"
exit 0
STUB
chmod +x "$STUBS_NO_SHA/cargo"

cat > "$STUBS_NO_SHA/hippius-mem" <<'STUB'
#!/bin/sh
exit 0
STUB
chmod +x "$STUBS_NO_SHA/hippius-mem"

PATH="$STUBS_NO_SHA"
export PATH

run_installer "$WORK/out-no-sha" --dry-run

PATH=$_orig_path
export PATH

if [ "$status" -eq 0 ]; then
  echo "FAIL: install.sh --dry-run exited 0 when no sha256 tool is present (expected a refusal)"
  cat "$WORK/out-no-sha"
  exit 1
fi

if ! grep -q "neither sha256sum nor shasum" "$WORK/out-no-sha"; then
  echo "FAIL: missing-sha --dry-run did not explain that no checksum tool is present"
  cat "$WORK/out-no-sha"
  exit 1
fi

if [ -f "$WORK/curl-calls" ]; then
  echo "FAIL: install.sh --dry-run invoked curl when no sha256 tool is present"
  cat "$WORK/curl-calls"
  exit 1
fi

if [ -f "$WORK/cargo-calls" ]; then
  echo "FAIL: install.sh --dry-run fell through to a real build when no sha256 tool is present"
  cat "$WORK/cargo-calls"
  exit 1
fi

echo "PASS: install.sh --dry-run refuses when no sha256 tool is present"

# --- Cases 8-13: the --solo / --bundle onboarding flags ---------------------
# Every case here refuses (or errors) at argument-validation time — BEFORE the
# binary is ever acquired — so, exactly like the --dry-run cases above, none of
# them may invoke curl or start a build. They run under the default stub PATH
# (Linux x86_64, curl tripwire present), which is what is in effect after Case 7
# restored $_orig_path. Testing a *bare* --solo / --bundle is deliberately NOT
# done: that would run quickstart / join for real, which these offline tests
# must never do. The refusal cases give full coverage of the new argument gates.

# --- Case 8: --dry-run --solo refuses --------------------------------------
# --solo runs `hippius-mem quickstart` for real, so there is no download URL for
# --dry-run to resolve; the combination must be refused (same class as Cases 2-4).
run_installer "$WORK/out-dry-solo" --dry-run --solo
if [ "$status" -eq 0 ]; then
  echo "FAIL: install.sh --dry-run --solo exited 0 (expected a refusal)"
  cat "$WORK/out-dry-solo"
  exit 1
fi
if [ -f "$WORK/curl-calls" ]; then
  echo "FAIL: install.sh --dry-run --solo invoked curl (should refuse before doing anything)"
  cat "$WORK/curl-calls"
  exit 1
fi
echo "PASS: install.sh --dry-run --solo refuses the combination"

# --- Case 9: --dry-run --bundle refuses ------------------------------------
# --bundle runs `hippius-mem join --bundle` for real, same reasoning as Case 8.
run_installer "$WORK/out-dry-bundle" --dry-run --bundle "$WORK/whatever.toml"
if [ "$status" -eq 0 ]; then
  echo "FAIL: install.sh --dry-run --bundle exited 0 (expected a refusal)"
  cat "$WORK/out-dry-bundle"
  exit 1
fi
if [ -f "$WORK/curl-calls" ]; then
  echo "FAIL: install.sh --dry-run --bundle invoked curl (should refuse before doing anything)"
  cat "$WORK/curl-calls"
  exit 1
fi
echo "PASS: install.sh --dry-run --bundle refuses the combination"

# --- Case 10: --solo and --bundle are mutually exclusive -------------------
# One starts a solo trial vault, the other joins an existing team; asking for both
# is contradictory and must be refused before any acquisition.
run_installer "$WORK/out-solo-bundle" --solo --bundle "$WORK/whatever.toml"
if [ "$status" -eq 0 ]; then
  echo "FAIL: install.sh --solo --bundle exited 0 (expected a refusal)"
  cat "$WORK/out-solo-bundle"
  exit 1
fi
if ! grep -q "mutually exclusive" "$WORK/out-solo-bundle"; then
  echo "FAIL: install.sh --solo --bundle did not explain the mutual exclusion"
  cat "$WORK/out-solo-bundle"
  exit 1
fi
if [ -f "$WORK/curl-calls" ]; then
  echo "FAIL: install.sh --solo --bundle invoked curl (should refuse before doing anything)"
  cat "$WORK/curl-calls"
  exit 1
fi
echo "PASS: install.sh --solo --bundle refuses the combination"

# --- Case 11: --solo and --update are mutually exclusive -------------------
# --solo is a fresh onboarding flow; --update rebuilds an existing install.
run_installer "$WORK/out-solo-update" --solo --update
if [ "$status" -eq 0 ]; then
  echo "FAIL: install.sh --solo --update exited 0 (expected a refusal)"
  cat "$WORK/out-solo-update"
  exit 1
fi
if [ -f "$WORK/curl-calls" ]; then
  echo "FAIL: install.sh --solo --update invoked curl (should refuse before doing anything)"
  cat "$WORK/curl-calls"
  exit 1
fi
echo "PASS: install.sh --solo --update refuses the combination"

# --- Case 12: --bundle with no value errors --------------------------------
run_installer "$WORK/out-bundle-noval" --bundle
if [ "$status" -eq 0 ]; then
  echo "FAIL: install.sh --bundle (no value) exited 0 (expected an error)"
  cat "$WORK/out-bundle-noval"
  exit 1
fi
if ! grep -q "requires a value" "$WORK/out-bundle-noval"; then
  echo "FAIL: install.sh --bundle (no value) did not explain the missing value"
  cat "$WORK/out-bundle-noval"
  exit 1
fi
echo "PASS: install.sh --bundle with no value errors out"

# --- Case 13: --bundle <missing file> refuses before acquisition -----------
# A typo'd bundle path must fail fast — before any download or build — not after.
run_installer "$WORK/out-bundle-missing" --bundle "$WORK/no-such-bundle.toml"
if [ "$status" -eq 0 ]; then
  echo "FAIL: install.sh --bundle <missing> exited 0 (expected a refusal)"
  cat "$WORK/out-bundle-missing"
  exit 1
fi
if ! grep -q "invite bundle not found" "$WORK/out-bundle-missing"; then
  echo "FAIL: install.sh --bundle <missing> did not explain the missing bundle file"
  cat "$WORK/out-bundle-missing"
  exit 1
fi
if [ -f "$WORK/curl-calls" ]; then
  echo "FAIL: install.sh --bundle <missing> invoked curl (should refuse before doing anything)"
  cat "$WORK/curl-calls"
  exit 1
fi
echo "PASS: install.sh --bundle refuses a missing bundle file before acquiring anything"

# Tripwire, checked once more covering every run above: none of them
# should ever have invoked curl, and none should have started a build.
if [ -f "$WORK/curl-calls" ]; then
  echo "FAIL: install.sh invoked curl during a --dry-run test (it must never download)"
  cat "$WORK/curl-calls"
  exit 1
fi

if [ -f "$WORK/cargo-calls" ]; then
  echo "FAIL: install.sh invoked cargo during a --dry-run test (it must never build)"
  cat "$WORK/cargo-calls"
  exit 1
fi

echo "PASS: install.sh resolves the expected target triple and refuses invalid --dry-run combinations"

# --- Case 14: a headless run takes the no-TTY branch and exits 0 -----------
# `[ -e /dev/tty ]` used to gate Step 3. The device node exists on every
# Linux/macOS box even when the process has no controlling terminal (a CI
# runner, an agent's detached subprocess), so the installer entered the
# interactive branch and died at the first `printf >/dev/tty` under set -e.
# This case drives the script all the way to Step 3 in a session with no
# controlling terminal and expects the warning branch, not the prompt.
#
# Reaching Step 3 needs a binary, so this case gets its OWN stub directory
# (the shared curl stub above is a never-run tripwire for Cases 1-13): a curl
# that names no latest release, so the prebuilt path falls through to building
# this checkout, and a cargo that stands in for the source build by planting a
# do-nothing `hippius-mem` where the installer looks for it, recording the
# call so the assertions can prove that path ran. The launcher sandboxes
# HOME, XDG_CONFIG_HOME, CARGO_HOME, and HIPPIUS_MEM_BIN_DIR into $WORK so
# nothing on this machine is read or replaced (the installer's stale-binary
# step would otherwise overwrite a real $HIPPIUS_MEM_BIN_DIR/hippius-mem with
# the stub), and the run starts in $WORK (not a git repo) so Step 4 skips
# `init`.
HEADLESS_STUBS="$WORK/stubs-headless"
mkdir -p "$HEADLESS_STUBS" "$WORK/home"
cp "$STUBS/uname" "$HEADLESS_STUBS/uname"
cat > "$HEADLESS_STUBS/curl" <<STUB
#!/usr/bin/env sh
echo "\$@" >> "$WORK/curl-calls-headless"
exit 0
STUB
cat > "$HEADLESS_STUBS/cargo" <<STUB
#!/usr/bin/env sh
echo "\$@" >> "$WORK/cargo-calls-headless"
mkdir -p "\$CARGO_HOME/bin"
printf '#!/bin/sh\\nexit 0\\n' > "\$CARGO_HOME/bin/hippius-mem"
chmod +x "\$CARGO_HOME/bin/hippius-mem"
STUB
chmod +x "$HEADLESS_STUBS/curl" "$HEADLESS_STUBS/cargo"

# Detaching from the controlling terminal needs util-linux `setsid -w` (the
# Linux CI runner) or python3's start_new_session (macOS). Probe each for
# real rather than by name: BusyBox setsid has no -w, and macOS ships a
# python3 shim that exits non-zero when the command line tools are missing.
# Neither available means SKIP, decided here before $status is touched.
if setsid -w true >/dev/null 2>&1; then
  DETACH="setsid -w"
elif python3 -c 'import subprocess' >/dev/null 2>&1; then
  DETACH="python3 -c 'import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:], start_new_session=True).returncode)'"
else
  DETACH=""
fi

if [ -z "$DETACH" ]; then
  echo "SKIP: neither setsid -w nor python3 available to detach from the terminal; headless case not run"
else
  # A script, so run_installer can take it as a single-token RUN_PREFIX: it
  # applies the sandbox env, drops the controlling terminal, and execs the
  # installer command it is handed.
  cat > "$WORK/headless-launch" <<LAUNCH
#!/usr/bin/env sh
export HOME="$WORK/home"
export XDG_CONFIG_HOME="$WORK/home/.config"
export CARGO_HOME="$WORK/cargo"
export HIPPIUS_MEM_BIN_DIR="$WORK/home/.local/bin"
export PATH="$HEADLESS_STUBS:\$PATH"
exec $DETACH "\$@"
LAUNCH
  chmod +x "$WORK/headless-launch"

  RUN_PREFIX="$WORK/headless-launch"
  RUN_CWD="$WORK"
  run_installer "$WORK/out-headless"
  unset RUN_PREFIX RUN_CWD

  headless_fail() {
    echo "FAIL: $1"
    cat "$WORK/out-headless"
    exit 1
  }
  if [ "$status" -ne 0 ]; then
    headless_fail "headless install.sh exited $status (expected 0 through the no-TTY branch)"
  fi
  if ! grep -q "no TTY available" "$WORK/out-headless"; then
    headless_fail "headless install.sh did not take the no-TTY branch"
  fi
  if grep -q "primary team" "$WORK/out-headless"; then
    headless_fail "headless install.sh entered the interactive prompt branch"
  fi
  if ! grep -q "NOT WRITTEN" "$WORK/out-headless"; then
    headless_fail "headless install.sh did not flag the missing config in its Done block"
  fi
  if grep -q "/dev/tty" "$WORK/out-headless"; then
    headless_fail "headless install.sh printed a /dev/tty error (a redirect outside tty_available)"
  fi
  if [ ! -f "$WORK/cargo-calls-headless" ]; then
    headless_fail "headless install.sh never reached the source-build path (cargo stub not invoked)"
  fi
  if [ -e "$HIPPIUS_MEM_CONFIG" ]; then
    headless_fail "headless install.sh wrote a config without a prompt"
  fi
  echo "PASS: install.sh with no controlling terminal takes the no-TTY branch and exits 0"
fi

# --- Case 15: prebuilt binary failing `--version` falls back to source build -
# Simulates a downloaded prebuilt binary that passes sha256 verification and
# unpacks cleanly, but cannot execute on this host (e.g. Ubuntu 22.04 / Debian
# 12 with glibc < 2.38, or missing AVX2). `try_binary_install` must reject it
# BEFORE placing it into $BIN_DIR, log a clear message, and fall through to the
# source build (which also includes `--features embeddings,dashboard,http-mcp,console`).
SMOKE_DIR="$WORK/smoke"
SMOKE_STUBS="$SMOKE_DIR/stubs"
SMOKE_PKG="$SMOKE_DIR/pkg/hippius-mem-x86_64-unknown-linux-gnu"
mkdir -p "$SMOKE_STUBS" "$SMOKE_PKG" "$SMOKE_DIR/home/.config/hippius-mem"

# Broken prebuilt inside the tarball: exits 127 on `--version`.
cat > "$SMOKE_PKG/hippius-mem" <<'STUB'
#!/bin/sh
echo "broken-prebuilt" >&2
exit 127
STUB
chmod +x "$SMOKE_PKG/hippius-mem"

SMOKE_ARCHIVE="hippius-mem-x86_64-unknown-linux-gnu.tar.xz"
if tar -cJf "$SMOKE_DIR/$SMOKE_ARCHIVE" -C "$SMOKE_DIR/pkg" "hippius-mem-x86_64-unknown-linux-gnu" 2>/dev/null; then
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$SMOKE_DIR" && sha256sum "$SMOKE_ARCHIVE" > "$SMOKE_ARCHIVE.sha256")
  else
    (cd "$SMOKE_DIR" && shasum -a 256 "$SMOKE_ARCHIVE" > "$SMOKE_ARCHIVE.sha256")
  fi

  cp "$STUBS/uname" "$SMOKE_STUBS/uname"
  cat > "$SMOKE_STUBS/curl" <<STUB
#!/usr/bin/env sh
case "\$*" in
  *redirect_url*) printf '%s' https://github.com/thenervelab/hippius-mem/releases/tag/v9.9.9; exit 0 ;;
esac
_dest=""
while [ \$# -gt 0 ]; do
  case "\$1" in
    -o) shift; _dest=\$1 ;;
  esac
  shift
done
case "\$_dest" in
  *.sha256) cp "$SMOKE_DIR/$SMOKE_ARCHIVE.sha256" "\$_dest" ;;
  *.tar.xz) cp "$SMOKE_DIR/$SMOKE_ARCHIVE" "\$_dest" ;;
  */checksums.txt) cp "$SMOKE_DIR/$SMOKE_ARCHIVE.sha256" "\$_dest" ;;
  */checksums.txt.sig) echo signature > "\$_dest" ;;
  *) exit 1 ;;
esac
STUB
  cat > "$SMOKE_STUBS/cargo" <<STUB
#!/usr/bin/env sh
echo "\$@" >> "$SMOKE_DIR/cargo-calls"
mkdir -p "\$CARGO_HOME/bin"
cat > "\$CARGO_HOME/bin/hippius-mem" <<'GOOD'
#!/bin/sh
exit 0
GOOD
chmod +x "\$CARGO_HOME/bin/hippius-mem"
STUB
  chmod +x "$SMOKE_STUBS/curl" "$SMOKE_STUBS/cargo"

  # Existing config so Step 3 needs no TTY prompt.
  printf 'team = "t"\n' > "$SMOKE_DIR/home/.config/hippius-mem/hippius-mem.toml"

  cat > "$SMOKE_DIR/launch" <<LAUNCH
#!/usr/bin/env sh
export HOME="$SMOKE_DIR/home"
export XDG_CONFIG_HOME="$SMOKE_DIR/home/.config"
export HIPPIUS_MEM_CONFIG="$SMOKE_DIR/home/.config/hippius-mem/hippius-mem.toml"
export CARGO_HOME="$SMOKE_DIR/cargo"
export HIPPIUS_MEM_BIN_DIR="$SMOKE_DIR/bin"
export PATH="$SMOKE_STUBS:\$PATH"
exec "\$@"
LAUNCH
  chmod +x "$SMOKE_DIR/launch"

  RUN_PREFIX="$SMOKE_DIR/launch"
  RUN_CWD="$SMOKE_DIR"
  run_installer "$SMOKE_DIR/out"
  unset RUN_PREFIX RUN_CWD

  if [ "$status" -ne 0 ]; then
    echo "FAIL: failing-prebuilt install.sh exited $status (expected fallback to source build)"
    cat "$SMOKE_DIR/out"; exit 1
  fi
  if ! grep -q "prebuilt binary could not run on this host (likely older glibc or CPU); falling back to source build" "$SMOKE_DIR/out"; then
    echo "FAIL: install.sh did not warn about the unrunnable prebuilt binary"
    cat "$SMOKE_DIR/out"; exit 1
  fi
  if [ -e "$SMOKE_DIR/bin/hippius-mem" ]; then
    echo "FAIL: try_binary_install placed the broken prebuilt into HIPPIUS_MEM_BIN_DIR before smoke-testing"
    exit 1
  fi
  if [ ! -f "$SMOKE_DIR/cargo-calls" ] || ! grep -q "embeddings,dashboard,http-mcp,console" "$SMOKE_DIR/cargo-calls"; then
    echo "FAIL: install.sh did not fall back to source build with console feature enabled"
    cat "$SMOKE_DIR/cargo-calls" 2>/dev/null || true; exit 1
  fi
  echo "PASS: unrunnable prebuilt binary is rejected before install and falls back to source build (with console)"
else
  echo "SKIP: tar -cJf (xz) unavailable; prebuilt smoke-test fallback case not run"
fi

# --- Cases 16-18, 20-23: the prebuilt path end to end --------------------------
# A working prebuilt with a matching checksum, from a release that carries
# checksums.txt.sig and lists the archive in checksums.txt, is installed into
# $HIPPIUS_MEM_BIN_DIR with no build (16). A checksum that does not match (17)
# or is missing (18), or a release with no signature or whose checksums.txt
# does not list the archive (20), stops with an error: nothing is installed or
# built. With no latest release that can be resolved (21, 22) a checkout is
# built, and outside one the installer stops. Harmless reasons build the release
# tag outside a checkout (23), and Intel Macs build without embeddings (24).
# Every file comes from the one tag `releases/latest` redirected to. Each runs in its own sandbox like Case 15: stub curl serving
# the archive, stub cargo recording the fallback, an existing config so Step 3
# needs no terminal.
# Arguments after the mode go to the installer. PC_UNAME replaces the uname stub, PC_HOST
# is the host rustc reports.
prebuilt_case() { # <name> <good|mismatch|nosum|unsigned|unlisted|nolatest|foreign|badtag|noasset|noassetunsigned|malformed|broken> [flag...]
  _pc="$WORK/prebuilt-$1"
  _pkg="$_pc/pkg/hippius-mem-x86_64-unknown-linux-gnu"
  mkdir -p "$_pc/stubs" "$_pkg" "$_pc/home/.config/hippius-mem"
  cat >"$_pkg/hippius-mem" <<'STUB'
#!/bin/sh
# prebuilt-from-archive
exit 0
STUB
  if [ "$2" = broken ]; then
    printf '#!/bin/sh\nexit 127\n' >"$_pkg/hippius-mem"
  fi
  chmod +x "$_pkg/hippius-mem"
  _arc="hippius-mem-x86_64-unknown-linux-gnu.tar.xz"
  tar -cJf "$_pc/$_arc" -C "$_pc/pkg" "hippius-mem-x86_64-unknown-linux-gnu" || return 2
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$_pc" && sha256sum "$_arc" >"$_arc.sha256")
  else
    (cd "$_pc" && shasum -a 256 "$_arc" >"$_arc.sha256")
  fi
  # The signed list names every archive of the release; `unlisted` stands
  # for a list that does not name this one.
  { cat "$_pc/$_arc.sha256"; printf '%064d  %s\n' 1 other.tar.xz; } >"$_pc/checksums.txt"
  if [ "$2" = unlisted ]; then
    printf '%064d  %s\n' 1 other.tar.xz >"$_pc/checksums.txt"
  fi
  # Right hash, wrong archive, and one space: macOS's `sha256sum -c` calls the
  # line badly formatted and exits 0 without hashing anything.
  if [ "$2" = malformed ]; then
    printf '%s %s\n' "$(cut -c1-64 "$_pc/$_arc.sha256")" "$_arc" >"$_pc/$_arc.sha256"
    printf 'x' >>"$_pc/$_arc"
  fi
  if [ "$2" = mismatch ]; then
    printf '%064d  %s\n' 0 "$_arc" >"$_pc/$_arc.sha256"
  fi
  cp "${PC_UNAME:-$STUBS/uname}" "$_pc/stubs/uname"
  cat >"$_pc/stubs/curl" <<STUB
#!/bin/sh
echo "\$@" >> "$_pc/curl-calls"
case "\$*" in
  *redirect_url*)
    case "$2" in
      nolatest) exit 22 ;;
      foreign) printf '%s' https://github.com/someone-else/hippius-mem/releases/tag/v9.9.9 ;;
      badtag) printf '%s' 'https://github.com/thenervelab/hippius-mem/releases/tag/v9.9.9;x' ;;
      *) printf '%s' https://github.com/thenervelab/hippius-mem/releases/tag/v9.9.9 ;;
    esac
    exit 0 ;;
esac
_dest=""
while [ \$# -gt 0 ]; do
  case "\$1" in
    -o) shift; _dest=\$1 ;;
  esac
  shift
done
case "\$_dest" in
  *.sha256) [ "$2" = nosum ] && exit 22; cp "$_pc/$_arc.sha256" "\$_dest" ;;
  *.tar.xz) case "$2" in noasset*) exit 22 ;; esac; cp "$_pc/$_arc" "\$_dest" ;;
  */checksums.txt) cp "$_pc/checksums.txt" "\$_dest" ;;
  */checksums.txt.sig) case "$2" in *unsigned) exit 22 ;; esac; echo signature > "\$_dest" ;;
  *) exit 1 ;;
esac
STUB
  cat >"$_pc/stubs/cargo" <<STUB
#!/bin/sh
echo "\$@" >> "$_pc/cargo-calls"
mkdir -p "\$CARGO_HOME/bin"
printf '#!/bin/sh\nexit 0\n' > "\$CARGO_HOME/bin/hippius-mem"
chmod +x "\$CARGO_HOME/bin/hippius-mem"
STUB
  printf '#!/bin/sh\necho "host: %s"\n' "${PC_HOST:-x86_64-unknown-linux-gnu}" >"$_pc/stubs/rustc"
  chmod +x "$_pc/stubs/curl" "$_pc/stubs/cargo" "$_pc/stubs/rustc"
  printf 'team = "t"\n' >"$_pc/home/.config/hippius-mem/hippius-mem.toml"
  cat >"$_pc/launch" <<LAUNCH
#!/bin/sh
export HOME="$_pc/home"
export XDG_CONFIG_HOME="$_pc/home/.config"
export HIPPIUS_MEM_CONFIG="$_pc/home/.config/hippius-mem/hippius-mem.toml"
export CARGO_HOME="$_pc/cargo"
export HIPPIUS_MEM_BIN_DIR="$_pc/bin"
export PATH="$_pc/stubs:\$PATH"
exec "\$@"
LAUNCH
  chmod +x "$_pc/launch"
  RUN_PREFIX="$_pc/launch"
  RUN_CWD="$_pc"
  shift 2
  run_installer "$_pc/out" "$@"
  unset RUN_PREFIX RUN_CWD
  return 0
}

prebuilt_fail() {
  echo "FAIL: $1"
  cat "$2"
  exit 1
}

if ! prebuilt_case good good; then
  echo "SKIP: tar -cJf (xz) unavailable; prebuilt install cases not run"
else
  _pc="$WORK/prebuilt-good"
  [ "$status" -eq 0 ] || prebuilt_fail "a good prebuilt install exited $status" "$_pc/out"
  grep -q 'prebuilt-from-archive' "$_pc/bin/hippius-mem" 2>/dev/null ||
    prebuilt_fail "the verified prebuilt was not installed into HIPPIUS_MEM_BIN_DIR" "$_pc/out"
  [ ! -f "$_pc/cargo-calls" ] ||
    prebuilt_fail "a good prebuilt still started a source build" "$_pc/out"
  if grep -v redirect_url "$_pc/curl-calls" | grep -v -q '/releases/download/v9.9.9/'; then
    prebuilt_fail "a file was not fetched from the resolved tag: $(cat "$_pc/curl-calls")" "$_pc/out"
  fi
  [ "$(grep -c redirect_url "$_pc/curl-calls")" -eq 1 ] ||
    prebuilt_fail "the latest release was resolved more than once" "$_pc/out"
  echo "PASS: a prebuilt whose checksum matches is installed with no source build, every file from one resolved tag"

  # A copy outside a checkout, as `curl | sh` runs it.
  mkdir -p "$WORK/copy"
  cp "$REPO_ROOT/scripts/install.sh" "$WORK/copy/install.sh"

  for _mode in mismatch malformed nosum unsigned unlisted; do
    case "$_mode" in
      mismatch | malformed) _why='CHECKSUM MISMATCH' ;;
      nosum) _why='could not download its checksum file' ;;
      *) _why='release v9.9.9 is not signed' ;;
    esac
    for _where in checkout copy; do
      [ "$_where" = checkout ] || INSTALLER="$WORK/copy/install.sh"
      prebuilt_case "$_where-$_mode" "$_mode"
      unset INSTALLER
      _pc="$WORK/prebuilt-$_where-$_mode"
      [ "$status" -ne 0 ] ||
        prebuilt_fail "$_where: a release that fails a check ($_mode) exited 0" "$_pc/out"
      grep -q "ERROR: .*$_why.*Nothing was installed.*--from-source" "$_pc/out" ||
        prebuilt_fail "$_where: a release that fails a check ($_mode) was not explained" "$_pc/out"
      [ ! -e "$_pc/bin/hippius-mem" ] ||
        prebuilt_fail "$_where: an archive that fails a check ($_mode) was installed" "$_pc/out"
      [ ! -f "$_pc/cargo-calls" ] ||
        prebuilt_fail "$_where: a release that fails a check ($_mode) started a source build" "$_pc/out"
    done
  done
  echo "PASS: a bad or missing checksum and an unsigned release stop the installer with nothing installed or built"

  prebuilt_case nolatest nolatest
  _pc="$WORK/prebuilt-nolatest"
  [ "$status" -eq 0 ] || prebuilt_fail "a no-latest-release run exited $status" "$_pc/out"
  grep -q 'could not find the latest release of .* building this checkout from source instead (not a published release)' "$_pc/out" ||
    prebuilt_fail "an unresolvable latest release was not reported" "$_pc/out"
  grep -v redirect_url "$_pc/curl-calls" | grep -q . &&
    prebuilt_fail "files were downloaded with no resolved tag" "$_pc/out"
  [ -f "$_pc/cargo-calls" ] ||
    prebuilt_fail "an unresolvable latest release did not fall back to the source build" "$_pc/out"
  echo "PASS: with no resolvable latest release nothing is downloaded and the source build says what it builds"

  # 22: a redirect to another repository, or to a tag with characters a tag
  # name here never has, is not a release: nothing is downloaded.
  for _mode in foreign badtag; do
    prebuilt_case "$_mode" "$_mode"
    _pc="$WORK/prebuilt-$_mode"
    [ "$status" -eq 0 ] || prebuilt_fail "a $_mode-redirect run exited $status" "$_pc/out"
    grep -q 'building this checkout from source instead (not a published release)' "$_pc/out" ||
      prebuilt_fail "a $_mode redirect was not refused" "$_pc/out"
    grep -v redirect_url "$_pc/curl-calls" | grep -q . &&
      prebuilt_fail "files were downloaded after a $_mode redirect" "$_pc/out"
    [ -f "$_pc/cargo-calls" ] ||
      prebuilt_fail "a $_mode redirect did not fall back to the source build" "$_pc/out"
  done
  echo "PASS: a redirect to another repository or an odd tag name downloads nothing"

  # 23: outside a checkout. With no known release there is nothing to fall
  # back to; a harmless reason builds the tag the prebuilt would have been; only
  # --from-source builds main.
  INSTALLER="$WORK/copy/install.sh"
  for _mode in nolatest foreign badtag; do
    prebuilt_case "copy-$_mode" "$_mode"
    _pc="$WORK/prebuilt-copy-$_mode"
    [ "$status" -ne 0 ] || prebuilt_fail "an unknown release ($_mode) exited 0" "$_pc/out"
    grep -q 'ERROR: could not find the latest release' "$_pc/out" ||
      prebuilt_fail "an unknown release ($_mode) was not reported" "$_pc/out"
    [ ! -f "$_pc/cargo-calls" ] ||
      prebuilt_fail "an unknown release ($_mode) started a source build" "$_pc/out"
  done
  cat >"$WORK/uname-other" <<'STUB'
#!/bin/sh
case "$1" in -s) echo FreeBSD ;; *) echo amd64 ;; esac
STUB
  chmod +x "$WORK/uname-other"
  for _mode in noasset broken otheros; do
    if [ "$_mode" = otheros ]; then
      PC_UNAME="$WORK/uname-other"
      prebuilt_case copy-otheros good
      unset PC_UNAME
    else
      prebuilt_case "copy-$_mode" "$_mode"
    fi
    _pc="$WORK/prebuilt-copy-$_mode"
    [ "$status" -eq 0 ] || prebuilt_fail "a harmless fallback ($_mode) exited $status" "$_pc/out"
    grep -q 'installing from git: release v9.9.9' "$_pc/out" ||
      prebuilt_fail "a harmless fallback ($_mode) did not say it builds the release" "$_pc/out"
    grep -q -- '--tag v9.9.9 .*embeddings,dashboard,http-mcp,console' "$_pc/cargo-calls" ||
      prebuilt_fail "a harmless fallback ($_mode) did not build the release tag" "$_pc/out"
  done
  prebuilt_case copy-noassetunsigned noassetunsigned
  _pc="$WORK/prebuilt-copy-noassetunsigned"
  [ "$status" -ne 0 ] || prebuilt_fail "an unsigned release with no archive exited 0" "$_pc/out"
  grep -q 'ERROR: release v9.9.9 is not signed' "$_pc/out" ||
    prebuilt_fail "an unsigned release with no archive was not reported" "$_pc/out"
  [ ! -f "$_pc/cargo-calls" ] ||
    prebuilt_fail "an unsigned release with no archive was built from source" "$_pc/out"
  prebuilt_case copy-from-source good --from-source
  _pc="$WORK/prebuilt-copy-from-source"
  [ "$status" -eq 0 ] || prebuilt_fail "--from-source exited $status" "$_pc/out"
  grep -q 'installing from git: the current main branch' "$_pc/out" ||
    prebuilt_fail "--from-source did not say it builds main" "$_pc/out"
  if [ ! -f "$_pc/cargo-calls" ] || grep -q -- '--tag' "$_pc/cargo-calls"; then
    prebuilt_fail "--from-source did not build main" "$_pc/out"
  fi
  # Without curl the release cannot be found, so nothing else may start.
  mkdir -p "$WORK/stubs-nocurl"
  ln -sf "$(command -v dirname)" "$WORK/stubs-nocurl/dirname"
  # shellcheck disable=SC2016 # $1 belongs to the stub
  printf '#!/bin/sh\ncase "$1" in -s) echo Linux ;; *) echo x86_64 ;; esac\n' >"$WORK/stubs-nocurl/uname"
  chmod +x "$WORK/stubs-nocurl/uname"
  if env PATH="$WORK/stubs-nocurl" /bin/sh "$WORK/copy/install.sh" >"$WORK/out-copy-nocurl" 2>&1; then
    status=0
  else
    status=$?
  fi
  if [ "$status" -eq 0 ] || ! grep -q 'ERROR: curl not found' "$WORK/out-copy-nocurl"; then
    prebuilt_fail "a copy without curl was not refused" "$WORK/out-copy-nocurl"
  fi
  unset INSTALLER
  echo "PASS: outside a checkout a harmless fallback builds the release tag, and only --from-source builds main"

  # 24: ort-sys has no Intel Mac library, so embeddings would fail to link.
  cat >"$WORK/uname-intel-mac" <<'STUB'
#!/bin/sh
case "$1" in -s) echo Darwin ;; *) echo x86_64 ;; esac
STUB
  chmod +x "$WORK/uname-intel-mac"
  PC_UNAME="$WORK/uname-intel-mac"
  unset ORT_LIB_LOCATION ORT_LIB_PATH CARGO_BUILD_TARGET
  PC_HOST=x86_64-apple-darwin
  prebuilt_case intel good --from-source
  _pc="$WORK/prebuilt-intel"
  [ "$status" -eq 0 ] || prebuilt_fail "an Intel Mac source build exited $status" "$_pc/out"
  if ! grep -q 'dashboard,http-mcp,console' "$_pc/cargo-calls" || grep -q embeddings "$_pc/cargo-calls"; then
    prebuilt_fail "an Intel Mac source build asked for embeddings" "$_pc/out"
  fi
  grep -q 'recall by keywords only' "$_pc/out" ||
    prebuilt_fail "an Intel Mac source build did not say recall is keyword-only" "$_pc/out"
  INSTALLER="$WORK/copy/install.sh"
  prebuilt_case intel-fallback noasset
  unset INSTALLER
  _pc="$WORK/prebuilt-intel-fallback"
  if ! grep -q -- '--tag v9.9.9 .*dashboard' "$_pc/cargo-calls" || grep -q embeddings "$_pc/cargo-calls"; then
    prebuilt_fail "an Intel Mac fallback did not build the tag without embeddings" "$_pc/out"
  fi
  for _var in ORT_LIB_PATH ORT_LIB_LOCATION; do
    export "$_var=$WORK/onnxruntime"
    prebuilt_case "intel-$_var" good --from-source
    unset "$_var"
    _pc="$WORK/prebuilt-intel-$_var"
    [ "$status" -eq 0 ] || prebuilt_fail "an Intel Mac build with $_var exited $status" "$_pc/out"
    grep -q 'embeddings,dashboard,http-mcp,console' "$_pc/cargo-calls" ||
      prebuilt_fail "$_var did not turn embeddings on for an Intel Mac" "$_pc/out"
  done
  # A Rosetta shell on Apple Silicon: uname says x86_64, cargo builds arm64.
  PC_HOST=aarch64-apple-darwin
  prebuilt_case rosetta good --from-source
  unset PC_UNAME PC_HOST
  _pc="$WORK/prebuilt-rosetta"
  grep -q 'embeddings,dashboard,http-mcp,console' "$_pc/cargo-calls" ||
    prebuilt_fail "a Rosetta shell lost embeddings on Apple Silicon" "$_pc/out"
  echo "PASS: an Intel Mac source build leaves embeddings out unless an ONNX Runtime is named"
fi

# --- Case 19: a truncated download runs nothing ------------------------------
# `curl | sh` hands sh whatever arrived. Cut the script after its prebuilt
# path (where an unwrapped script would already have logged and resolved a
# URL under --dry-run) and just before its last line: neither may run a single
# command.
_full=$(wc -l <"$REPO_ROOT/scripts/install.sh" | tr -d ' ')
for _cut in 760 $((_full - 1)); do
  head -n "$_cut" "$REPO_ROOT/scripts/install.sh" >"$WORK/truncated.sh"
  if /bin/sh "$WORK/truncated.sh" --dry-run >"$WORK/out-truncated" 2>&1; then :; fi
  if grep -q '^==>' "$WORK/out-truncated" || grep -q 'https://' "$WORK/out-truncated"; then
    echo "FAIL: install.sh cut after $_cut lines still ran commands"
    cat "$WORK/out-truncated"
    exit 1
  fi
done
[ ! -f "$WORK/curl-calls" ] || {
  echo "FAIL: a truncated install.sh invoked curl"
  exit 1
}
echo "PASS: a truncated install.sh runs nothing"

# --- Done block tells Hermes to restart (source guard; --dry-run never
# reaches Done) --------------------------------------------------------------
if ! grep -q "Hermes: restart the agent so memory.provider and the plugin load" \
  "$REPO_ROOT/scripts/install.sh"; then
  echo "FAIL: install.sh Done block must tell Hermes to restart"
  exit 1
fi
echo "PASS: install.sh tells Hermes to restart after install"
