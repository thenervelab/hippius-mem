#!/bin/sh
#
# scripts/install.sh — one-line installer for hippius-mem.
#
# Binary-first bootstrap, source build as fallback. Run it any of these ways:
#   sh scripts/install.sh          # from a local clone (recommended)
#   ./scripts/install.sh
#   sh ~/.cache/hippius-mem/install.sh         # a downloaded copy; the README has the commands
#
# It will:
#   1. Try a prebuilt binary first: resolve the target triple from `uname`,
#      download the matching release artifact + sha256 checksum from this
#      repo's GitHub Releases (thenervelab/hippius-mem), verify the
#      checksum, and unpack the binary into ~/.local/bin (or
#      $HIPPIUS_MEM_BIN_DIR). Every target gets the full `hippius-mem` app
#      (semantic recall) except x86_64-apple-darwin, which gets
#      `hippius-mem-lean` (lexical-only recall — no bundled ONNX Runtime
#      library for that target; see README "Retrieval honesty" /
#      docs/SECURITY.md#retrieval-honesty). Falls through to the source
#      build (step 2) when: the target has no artifact, a sha256 tool is
#      missing (or curl, inside a clone; outside one the installer needs it), no matching GitHub Release asset exists yet, the binary
#      cannot run on this host, or --from-source or --update was passed.
#      STOPS with an error, installing nothing, when a published release
#      fails a check: the checksum does not match or cannot be fetched, the
#      release carries no checksums.txt.sig, or its checksums.txt does not list
#      the archive (an unsigned release; the signature itself is not checked
#      here, `hippius-mem self-update` checks it).
#   2. Source build (fallback, or forced with --from-source): install Rust via
#      rustup if `cargo` is missing ("Rust is not installed…"), then build +
#      install `hippius-mem` with semantic recall, the browse dashboard, the
#      loopback HTTP MCP daemon, and founder invite/sub-token minting
#      (--features embeddings,dashboard,http-mcp,console) — from the local
#      clone if run inside
#      one, else straight from git so a downloaded copy needs no checkout: the latest
#      release's tag as a fallback, the main branch with --from-source. An Intel
#      Mac build leaves `embeddings` out unless ORT_LIB_PATH or
#      ORT_LIB_LOCATION is set. The ~130 MB
#      model downloads the first time an embedder is built: during --solo
#      (quickstart's probe builds the store), or when the server first starts.
#      `hippius-mem install` starts the shared daemon when the config allows it.
#      `join` does not build an embedder. The dashboard adds no runtime download.
#   3. Prompt for the primary (catch-all) team's five values + auto-generate its
#      author_seed_hex, then optionally loop to add org-routed [[teams]] profiles
#      (read from /dev/tty, so `curl | sh` still prompts). Writes
#      $HIPPIUS_MEM_CONFIG (default ~/.config/hippius-mem/hippius-mem.toml) at
#      0600. Skipped if the config already exists or no TTY is available.
#   4. Wire agents: `hippius-mem install --all-detected` (Claude plus any other
#      local MCP client whose config directory already exists) and, when the cwd is
#      a separate git repo, `hippius-mem init` (that repo).
#   5. Validate with `hippius-mem doctor --offline`.
#
# --from-source: skip the binary fast path (step 1) unconditionally and go
# straight to the source build (step 2), even when a matching prebuilt
# artifact exists. Outside a clone it builds git's main branch, which may be
# ahead of the latest release.
#
# --update (after changing the code): ALWAYS takes the source build (step 2), never
# the binary fast path (step 1) — the whole point of --update is to rebuild the
# operator's locally-changed working tree, and the binary fast path only ever
# installs the latest PUBLISHED release, which would silently discard those local
# changes. It skips the secret prompts and keeps your existing config, then re-runs
# the same idempotent install/init (Step 4) so the setup — global registration,
# CLAUDE.md sections, hooks — tracks the freshly rebuilt binary (init manages no
# .mcp.json entry; it only removes a stale one), and
# re-runs doctor --offline. It also skips the Rust bootstrap and requires a local clone, since
# the rebuild is of your working tree.
#
# --add-team: append one org-routed [[teams]] profile to an EXISTING config. The
# fresh install (Step 3) only writes a config when none exists, so this is how you
# add a team later. Prompts for the one profile, appends it 0600-safe, validates,
# and exits — no build, no re-wire.
#
# --solo: fresh SOLO trial with no team bucket. Installs the binary + wiring, then
# hands off to `hippius-mem quickstart` (a local, no-gateway trial vault) instead of
# prompting for team secrets. quickstart writes the trial config, wires Claude Code,
# and runs doctor itself, so Step 3-5 are skipped. Upgrade to a paid bucket later with
# `hippius-mem upgrade`.
#
# --bundle <file>: JOIN a team from a founder's invite bundle in one flow. Installs the
# binary, runs `hippius-mem join --bundle <file>` (which writes the config carrying the
# team's namespace/bucket/sub-token — so no interactive team prompts, and no chance
# of a typo'd namespace), then wires Claude Code and runs doctor --offline. The bundle carries the
# exact team namespace, so a joiner never types it.
#
# Written in POSIX sh (no bashisms) so `curl | sh` works on dash/ash/busybox.
#
# Everything below is one function, `main`, called on the file's last line. A
# `curl | sh` whose download stops early hands sh a file with no call to
# `main` (or a body that does not parse), so a truncated script runs nothing
# instead of whatever commands happened to arrive. The body is deliberately
# not re-indented.

main() {
set -eu

REPO_URL="https://github.com/thenervelab/hippius-mem"
# Prebuilt archives live on this repo's GitHub Releases (cargo-dist host).
RELEASES_REPO="thenervelab/hippius-mem"
BIN_DIR="${HIPPIUS_MEM_BIN_DIR:-$HOME/.local/bin}"
INIT_HERE=1
INIT_NO_HOOKS=0
UPDATE=0
ADD_TEAM=0
FROM_SOURCE=0
DRY_RUN=0
SOLO=0
BUNDLE_FILE=""
SOURCE_ROOT=""
BIN_TMP_DIR=""
LATEST_TAG=""

# Restore terminal echo on exit (stty -echo is on during a secret prompt) and
# remove any in-flight binary-download temp dir. An interrupt must also *abort*:
# a bare INT trap that only restores echo lets the script fall through to the
# next read with an empty value, so Ctrl-C would silently write a half-filled
# config instead of stopping. Exit 130 (= 128 + SIGINT) is the conventional
# abort code.
cleanup() {
  # Subshell first, then silence: a failed `</dev/tty` redirect reports
  # before a later `2>/dev/null` takes effect, so the un-subshelled form
  # ends every headless run with a stray "cannot open /dev/tty" line.
  ( stty echo </dev/tty ) 2>/dev/null || true
  if [ -n "$BIN_TMP_DIR" ]; then
    rm -rf "$BIN_TMP_DIR" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'cleanup; printf "\naborted.\n" >&2; exit 130' INT TERM

log() { printf '==> %s\n' "$1"; }
warn() { printf 'WARNING: %s\n' "$1" >&2; }
die() {
  printf 'ERROR: %s\n' "$1" >&2
  exit 1
}

# Whether the controlling terminal can be opened, in both directions the
# prompts below use. `[ -e /dev/tty ]` is the wrong test: the device node
# exists on every Linux and macOS box, including a headless CI runner or an
# agent's detached subprocess, where opening it fails with ENXIO because the
# process has no controlling terminal. Under `set -e` that used to abort the
# script at the first `printf >/dev/tty` of the prompt instead of taking the
# no-TTY branch. Probing an actual open is exactly the condition the prompts
# need. Run in a subshell so a failed redirect on the `:` special builtin
# cannot exit this shell.
tty_available() {
  ( : </dev/tty >/dev/tty ) 2>/dev/null
}

# Shared post-install reminders every "Done." block prints. The installer only
# provisions the repo it was RUN in (and skips the dogfood clone), so the recall/
# remember hooks — the headline enforcement — are absent from every OTHER project
# until the user runs `init` there; spell that out. Also repeat the PATH warning
# (so the very next `hippius-mem ...` command is not "command not found"). Bare
# `hippius-mem` reads now fall back to the user-global config when no env var and no
# cwd `./hippius-mem.toml` are present, so no HIPPIUS_MEM_CONFIG export is needed —
# just show where the config lives. Reads the caller-set $BIN and $CONFIG_PATH.
print_client_reconnect_hints() {
  printf '    Claude Code: run /mcp in an open session to reconnect.\n'
  printf '    Other clients: reconnect or restart them.\n'
  printf '    If memory tools are missing, run: hippius-mem install --agent <client>\n'
  printf '    Hermes: restart the agent so memory.provider and the plugin load.\n'
}

print_common_done_hints() {
  _done_bindir=$(dirname "$BIN")
  case ":$PATH:" in
    *":$_done_bindir:"*) ;;
    *)
      printf '    PATH: %s is not on your PATH — add it first, or the commands below are "command not found":\n' "$_done_bindir"
      printf '%s\n' "      export PATH=\"$_done_bindir:\$PATH\""
      ;;
  esac
  printf '    Hooks apply only to projects you have provisioned. Once in each project you work in, run:\n'
  printf '      cd <your project> && hippius-mem init\n'
  printf '    A project provisioned before needs nothing: its hooks follow this binary.\n'
  printf '    Your config lives at %s (bare hippius-mem commands find it automatically).\n' "$CONFIG_PATH"
}

# Per-user config path. Defined up here (not in Step 3) because --add-team appends
# to it before the build ever runs. A pre-set HIPPIUS_MEM_CONFIG wins so every mode
# (fresh install, --add-team, --update's doctor) targets the file the user already
# chose — matching how the binary itself resolves config — and only falls back to
# the XDG default when unset. The export re-publishes it so the wiring commands
# (install/init/doctor) resolve the same path.
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/hippius-mem"
CONFIG_PATH="${HIPPIUS_MEM_CONFIG:-$CONFIG_DIR/hippius-mem.toml}"
export HIPPIUS_MEM_CONFIG="$CONFIG_PATH"

# --- prompt/escape helpers (defined before arg handling so --add-team can use them) ---

# Prompt on the terminal and print one hidden secret on stdout (captured via
# command substitution). Echo is disabled around the read so the secret is not
# shown; the prompt and the closing newline go to /dev/tty, not stdout, so they
# do not contaminate the captured value.
read_secret() {
  printf '%s' "$1" >/dev/tty
  # `stty` MUST target the terminal, not stdin: in the advertised `gh api ... | sh`
  # pipe-to-sh mode stdin IS the pipe, so a bare `stty -echo` fails (swallowed by
  # `|| true`) and the secret would echo to the terminal while the prompt claims it
  # is hidden. Redirecting from /dev/tty disables echo on the real terminal.
  stty -echo </dev/tty 2>/dev/null || true
  _secret_value=""
  read -r _secret_value </dev/tty
  stty echo </dev/tty 2>/dev/null || true
  printf '\n' >/dev/tty
  printf '%s' "$_secret_value"
}

# Mint a fresh 32-byte sr25519 signing seed as 64 lowercase hex chars. Every 32-byte
# value is a valid seed, so raw CSPRNG bytes need no rejection sampling. Prefer openssl,
# fall back to /dev/urandom via od (both POSIX-common) so a minimal box still works.
gen_seed() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  elif [ -r /dev/urandom ]; then
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
  else
    die "cannot generate author_seed_hex: need openssl or a readable /dev/urandom"
  fi
}

# Escape a value for a TOML basic (double-quoted) string: backslash first, then
# the quote, so a secret containing `"` or `\` cannot break the string or inject a
# key. `read -r` is line-based, so a value cannot contain a raw newline.
toml_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

# Turn a comma-separated list into a TOML array of quoted, escaped strings:
#   "github.com/a, github.com/b" -> ["github.com/a", "github.com/b"]
# Splits with parameter expansion (no IFS word-splitting), so it stays lint-clean
# and never glob-expands an entry.
toml_string_array() {
  _arr=""
  _rest=$1
  while [ -n "$_rest" ]; do
    case "$_rest" in
      *,*)
        _item=${_rest%%,*}
        _rest=${_rest#*,}
        ;;
      *)
        _item=$_rest
        _rest=""
        ;;
    esac
    _item=$(printf '%s' "$_item" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    [ -z "$_item" ] && continue
    _item=$(toml_escape "$_item")
    if [ -z "$_arr" ]; then _arr="\"$_item\""; else _arr="$_arr, \"$_item\""; fi
  done
  printf '[%s]' "$_arr"
}

# Reject an orgs pattern the resolver can never match, mirroring config.rs
# `validate_org_pattern`: no URL scheme, no `git@` userinfo, no `.git` suffix, and
# exactly `host/org` or `host/org/repo`. Catching it here turns the silent misroute
# (the repo falls through to the catch-all) into an at-entry hint. The Rust loader
# is the authoritative gate; this is the fast feedback. Prints a fix hint to stderr
# and returns 1 when the pattern is malformed.
check_org_pattern() {
  _p=$(printf '%s' "$1" | sed 's#/*$##') # strip trailing slashes, as the resolver does
  case "$_p" in
    *://* | *@*)
      warn "org \"$1\": looks like a URL or clone address — use the bare host/org form (e.g. github.com/acme)"
      return 1
      ;;
    *.git)
      warn "org \"$1\": drop the .git suffix — use host/org or host/org/repo"
      return 1
      ;;
    /* | *//*)
      warn "org \"$1\": no leading or doubled '/' — use host/org or host/org/repo"
      return 1
      ;;
  esac
  # The host is the first segment. normalize_remote strips a :port and rejects a
  # <2-char host, so a pattern violating either never binds a remote.
  _host=${_p%%/*}
  case "$_host" in
    *:*)
      warn "org \"$1\": the host must not carry a :port — drop it (e.g. github.com/acme)"
      return 1
      ;;
  esac
  if [ "${#_host}" -lt 2 ]; then
    warn "org \"$1\": host segment must be at least 2 characters (e.g. github.com/acme)"
    return 1
  fi
  # Segment count = slash count + 1; accept only host/org (1 slash) or
  # host/org/repo (2 slashes). Empty segments were already rejected above.
  _slashes=$(printf '%s' "$_p" | tr -cd '/' | wc -c | tr -d ' ')
  case "$_slashes" in
    1 | 2) return 0 ;;
    *)
      warn "org \"$1\": must be host/org or host/org/repo (e.g. github.com/acme)"
      return 1
      ;;
  esac
}

# Prompt for the orgs line, re-prompting until every comma-separated item is a
# valid host/org[/repo]. Echoes the accepted line on stdout (captured by the
# caller); prompts go to /dev/tty and hints to stderr so stdout stays clean. An
# empty line is returned as-is — the caller's `[]` check rejects an org-less team.
read_orgs() {
  while :; do
    printf '  orgs (comma-separated, e.g. github.com/acme): ' >/dev/tty
    read -r _orgs </dev/tty
    _bad=0
    _rest=$_orgs
    while [ -n "$_rest" ]; do
      case "$_rest" in
        *,*)
          _item=${_rest%%,*}
          _rest=${_rest#*,}
          ;;
        *)
          _item=$_rest
          _rest=""
          ;;
      esac
      _item=$(printf '%s' "$_item" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
      [ -z "$_item" ] && continue
      check_org_pattern "$_item" || _bad=1
    done
    if [ "$_bad" -eq 0 ]; then
      printf '%s' "$_orgs"
      return 0
    fi
    warn "re-enter the orgs line (or press Ctrl-C to abort)"
  done
}

# Prompt for one org-routed [[teams]] profile and append it to $CONFIG_PATH.
# Returns 1 without writing when no valid org is given — an empty `orgs` would make
# the profile a second catch-all that fails validation on the next launch. Appending
# preserves the file's existing 0600 mode. Shared by the fresh-install loop and
# --add-team so both emit a byte-identical block.
append_team_profile() {
  printf '  name (this team namespace): ' >/dev/tty
  read -r _t_name </dev/tty
  _t_orgs=$(read_orgs)
  _t_orgs_toml=$(toml_string_array "$_t_orgs")
  if [ "$_t_orgs_toml" = "[]" ]; then
    warn "no valid org given; an org-routed team needs at least one — skipping this profile"
    return 1
  fi
  printf '  bucket: ' >/dev/tty
  read -r _t_bucket </dev/tty
  printf '  access_key_id: ' >/dev/tty
  read -r _t_akid </dev/tty
  _t_secret=$(read_secret '  secret: ')
  _t_key=$(read_secret '  team_key_hex (64 hex chars, founder only; empty when joining): ')
  # Same rule as the primary: a fresh per-machine signing seed, never pasted.
  _t_seed=$(gen_seed)
  {
    printf '\n[[teams]]\n'
    printf 'name = "%s"\n' "$(toml_escape "$_t_name")"
    printf 'orgs = %s\n' "$_t_orgs_toml"
    printf 'bucket = "%s"\n' "$(toml_escape "$_t_bucket")"
    printf 'access_key_id = "%s"\n' "$(toml_escape "$_t_akid")"
    printf 'secret = "%s"\n' "$(toml_escape "$_t_secret")"
    printf 'team_key_hex = "%s"\n' "$_t_key"
    printf 'author_seed_hex = "%s"\n' "$_t_seed"
  } >>"$CONFIG_PATH"
  log "added org-routed team profile \"$_t_name\""
}

while [ $# -gt 0 ]; do
  case "$1" in
    --no-init-here) INIT_HERE=0 ;;
    --no-hooks) INIT_NO_HOOKS=1 ;;
    --update) UPDATE=1 ;;
    --add-team) ADD_TEAM=1 ;;
    --solo) SOLO=1 ;;
    --bundle)
      shift
      [ $# -gt 0 ] || die "--bundle requires a value (the invite bundle file path)"
      BUNDLE_FILE=$1
      ;;
    --from-source) FROM_SOURCE=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h | --help)
      printf '%s\n' "\
Usage: install.sh [options]

  (default)       Try a prebuilt release binary; fall back to a source build.
  --solo          Solo trial, no team bucket: install the binary + wiring, then
                  hand off to \`hippius-mem quickstart\` (a local, no-gateway trial
                  vault). No team prompts. Upgrade later with \`hippius-mem upgrade\`.
  --bundle <file> Join a team from a founder's invite bundle: install the binary,
                  run \`hippius-mem join --bundle <file>\`, then wire Claude Code and
                  run doctor --offline. The bundle carries the team namespace — no prompts.
  --from-source   Skip the prebuilt and build from this checkout, or outside one
                  from git's main branch, which may be ahead of the release.
  --update        Rebuild this checkout from source and re-wire Claude Code.
                  Keeps your existing config. Use after local code changes.
                  To pick up the latest published release, re-run with no
                  flags (not --update).
  --add-team      Append one org-routed [[teams]] profile to the existing
                  config. No download, no rebuild.
  --dry-run       Print the prebuilt download URL and exit. Only valid on
                  the default path (not with --update, --from-source,
                  --add-team, --solo, or --bundle).
  --no-init-here  Do not run \`hippius-mem init\` in the current repo.
  --no-hooks      Pass --no-hooks to init (no recall/remember hooks).

Config is written to \$HIPPIUS_MEM_CONFIG, defaulting to
\${XDG_CONFIG_HOME:-\$HOME/.config}/hippius-mem/hippius-mem.toml.
Prebuilts land in \$HIPPIUS_MEM_BIN_DIR (default ~/.local/bin);
source builds land in ~/.cargo/bin."
      exit 0
      ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done

# --dry-run is only meaningful on the default prebuilt-binary path: that is
# the only mode with a download URL to resolve and print. --from-source and
# --update always build for real instead, and --add-team always mutates the
# config for real instead — none of the three has a URL for --dry-run to
# print, so refuse the combination rather than silently doing the real thing.
if [ "$DRY_RUN" -eq 1 ]; then
  if [ "$FROM_SOURCE" -eq 1 ] || [ "$UPDATE" -eq 1 ] || [ "$ADD_TEAM" -eq 1 ] || [ "$SOLO" -eq 1 ] || [ -n "$BUNDLE_FILE" ]; then
    die "--dry-run only applies to the default prebuilt-binary path: --from-source and --update always build for real, --add-team edits the config for real, and --solo / --bundle run quickstart / join for real, so none of them has a download URL for --dry-run to resolve"
  fi
fi

# --- --solo / --bundle: mutually exclusive onboarding modes, validated early ---
# Both run a real onboarding subcommand (quickstart / join --bundle) after the binary
# is on PATH, so like --add-team they are incompatible with the other modes. Validated
# up front — before any download or build — so a bad combination fails fast and cannot
# leave a half-installed binary behind.
if [ "$SOLO" -eq 1 ] && [ -n "$BUNDLE_FILE" ]; then
  die "--solo and --bundle are mutually exclusive: --solo starts a local trial vault, --bundle joins an existing team"
fi
if [ "$SOLO" -eq 1 ] || [ -n "$BUNDLE_FILE" ]; then
  _mode=$([ "$SOLO" -eq 1 ] && echo "--solo" || echo "--bundle")
  [ "$UPDATE" -eq 0 ] || die "$_mode and --update are mutually exclusive: $_mode is a fresh onboarding flow, --update rebuilds an existing install"
  [ "$ADD_TEAM" -eq 0 ] || die "$_mode and --add-team are mutually exclusive"
fi
# A --bundle file must exist before we install anything, so a typo fails fast.
if [ -n "$BUNDLE_FILE" ] && [ "$BUNDLE_FILE" != "-" ]; then
  [ -f "$BUNDLE_FILE" ] || die "invite bundle not found: $BUNDLE_FILE"
fi

# --- --add-team: append one profile to an existing config, then stop --------
# Runs before the binary/source acquisition steps on purpose: adding a team is a
# config edit, not a reinstall, so it must be fast and must not fetch or rebuild
# anything.
if [ "$ADD_TEAM" -eq 1 ]; then
  [ "$UPDATE" -eq 0 ] || die "--add-team and --update are mutually exclusive"
  # --add-team does no wiring or acquisition, so those flags are inert — say so
  # rather than let them look effective.
  if [ "$INIT_NO_HOOKS" -eq 1 ] || [ "$INIT_HERE" -eq 0 ] || [ "$FROM_SOURCE" -eq 1 ]; then
    warn "--no-hooks / --no-init-here / --from-source have no effect with --add-team (it performs no wiring or acquisition)"
  fi
  [ -f "$CONFIG_PATH" ] || die "no config at $CONFIG_PATH — run the installer (without --add-team) to create one first"
  tty_available || die "--add-team needs a terminal to prompt for the profile"
  log "adding an org-routed [[teams]] profile to $CONFIG_PATH"
  append_team_profile || die "nothing added (a [[teams]] profile needs at least one org)"
  if command -v hippius-mem >/dev/null 2>&1; then
    log "hippius-mem doctor --offline"
    hippius-mem doctor --offline || warn "doctor reported an issue — check the profile you just added"
  else
    warn "hippius-mem not on PATH — skipped validation; run 'hippius-mem doctor --offline' once it is installed"
  fi
  printf '\n'
  log "Done. Reconnect with /mcp, or restart Hermes, so the new profile takes effect."
  exit 0
fi

# --- binary fast path -------------------------------------------------------

# Map `uname -s`-`uname -m` to the cargo-dist target triple used in the release
# artifact filenames (docs/RELEASING.md's matrix). Empty output means: no
# prebuilt artifact for this machine, fall through to a source build.
resolve_target() {
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) echo "aarch64-apple-darwin" ;;
    Darwin-x86_64) echo "x86_64-apple-darwin" ;;
    Linux-x86_64) echo "x86_64-unknown-linux-gnu" ;;
    Linux-aarch64) echo "aarch64-unknown-linux-gnu" ;;
    *) echo "" ;;
  esac
}

# Print the SHA-256 of file $1, or nothing when it cannot be hashed. Hashed here
# rather than with `sha256sum -c`: the one macOS ships exits 0 for a checksum
# file with no well-formed line, without reading the archive.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum <"$1"
  else
    shasum -a 256 <"$1"
  fi | sed -n '1s/^\([0-9a-f]\{64\}\).*/\1/p'
}

# Set $LATEST_TAG to the tag `releases/latest` redirects to, or return 1 when
# that cannot be found out. Resolved once and every file and source build uses
# that tag: each releases/latest/download request resolves "latest" again, so a
# release published mid-install would mix two releases' files.
resolve_latest_tag() {
  [ -z "$LATEST_TAG" ] || return 0
  _page=$(curl --proto '=https' --tlsv1.2 -fsS -o /dev/null -w '%{redirect_url}' \
    "https://github.com/$RELEASES_REPO/releases/latest" 2>/dev/null) || return 1
  _tag=${_page##*/releases/tag/}
  [ "$_page" = "https://github.com/$RELEASES_REPO/releases/tag/$_tag" ] || return 1
  case "$_tag" in
    *[!0-9A-Za-z.+-]*) return 1 ;;
    v[0-9]*) LATEST_TAG=$_tag ;;
    *) return 1 ;;
  esac
}

# Stop because a published release failed a check. Building something else
# instead would hide it, and a script or agent would not notice the warning.
refuse_release() {
  _source="the unreleased main branch"
  [ -z "$SOURCE_ROOT" ] || _source="this checkout"
  die "$1. Nothing was installed. Try again later; if it keeps happening, report it at $REPO_URL/issues. To build $_source instead, run the installer with --from-source"
}

# Download $LATEST_TAG's checksums.txt and checksums.txt.sig into directory $1.
# Every release since 0.12.0 has both. This script cannot check the ML-DSA
# signature itself (no system tool has ML-DSA), so this refuses a release
# published without one by mistake; it does not stop a publisher who uploads a
# forged .sig. `self-update` checks the signature. Only the latest release is
# ever used here, so older unsigned releases are not affected.
require_signature() {
  _base="https://github.com/$RELEASES_REPO/releases/download/$LATEST_TAG"
  if ! curl --proto '=https' --tlsv1.2 -fsSL -o "$1/checksums.txt" "$_base/checksums.txt" ||
    ! curl --proto '=https' --tlsv1.2 -fsSL -o "$1/checksums.txt.sig" "$_base/checksums.txt.sig" ||
    [ ! -s "$1/checksums.txt.sig" ]; then
    refuse_release "release $LATEST_TAG is not signed (could not download its checksums.txt and checksums.txt.sig)"
  fi
}

# Whether checksum file $1 lists $_archive with the hash $_hash.
lists_archive() {
  grep -qxF -e "$_hash  $_archive" -e "$_hash *$_archive" "$1"
}

# Binary fast path: resolve the target triple, download the latest release
# artifact + its sha256 checksum from this repo's GitHub Releases, verify,
# and unpack into $BIN_DIR. Falls through (returns 1, after a `warn`
# explaining why) to the source build when: no matching artifact, no curl,
# no sha256 tool, no matching GitHub Release asset yet, or a binary that does
# not run here. A release that fails a check ends the script (refuse_release).
# On success sets the caller-visible $BIN to the installed binary and returns 0.
#
# Never called at all under --update (see the caller below) — --update always
# rebuilds from source, since installing the latest published release would
# silently discard the operator's local code changes.
try_binary_install() {
  # Which source a fallback builds: this checkout, or the latest release's tag.
  _from="the latest release"
  [ -z "$SOURCE_ROOT" ] || _from="this checkout"
  _target=$(resolve_target)
  if [ -z "$_target" ]; then
    warn "no prebuilt binary for $(uname -s)/$(uname -m) — building $_from from source instead"
    return 1
  fi

  if ! command -v curl >/dev/null 2>&1; then
    [ -n "$SOURCE_ROOT" ] || die "curl not found — it is needed to find the latest release. Install curl and run the installer again"
    warn "curl not found — cannot fetch a prebuilt binary; building $_from from source instead"
    return 1
  fi

  if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    warn "neither sha256sum nor shasum found — cannot verify a prebuilt binary; building $_from from source instead"
    return 1
  fi

  _app="hippius-mem"
  if [ "$_target" = "x86_64-apple-darwin" ]; then
    _app="hippius-mem-lean"
    log "x86_64-apple-darwin ships no ONNX Runtime library, so hippius-mem-lean has lexical-only recall (keyword match, not semantic paraphrase-matching) — see README \"Retrieval honesty\""
  fi

  _archive="${_app}-${_target}.tar.xz"
  _url="https://github.com/$RELEASES_REPO/releases/latest/download/$_archive"
  log "looking for a prebuilt binary: $_archive"

  # --dry-run: stop here, after target-triple resolution and URL construction,
  # before any download. Useful to operators independently of testing.
  if [ "$DRY_RUN" -eq 1 ]; then
    log "dry run — resolved download URL (no download will be attempted):"
    printf '%s\n' "$_url"
    exit 0
  fi

  if ! resolve_latest_tag; then
    [ -n "$SOURCE_ROOT" ] || refuse_release "could not find the latest release of $RELEASES_REPO"
    warn "could not find the latest release of $RELEASES_REPO — building $_from from source instead (not a published release)"
    return 1
  fi
  _url="https://github.com/$RELEASES_REPO/releases/download/$LATEST_TAG/$_archive"
  if [ -n "$SOURCE_ROOT" ]; then
    _instead="building this checkout from source instead (not release $LATEST_TAG)"
  else
    _instead="building release $LATEST_TAG from source instead"
  fi

  BIN_TMP_DIR=$(mktemp -d) || {
    warn "mktemp failed — $_instead"
    return 1
  }

  if ! curl --proto '=https' --tlsv1.2 -fsSL -o "$BIN_TMP_DIR/$_archive" "$_url"; then
    warn "no release artifact at $_url yet (no matching GitHub Release asset for this target) — $_instead"
    rm -rf "$BIN_TMP_DIR"
    BIN_TMP_DIR=""
    return 1
  fi

  if ! curl --proto '=https' --tlsv1.2 -fsSL -o "$BIN_TMP_DIR/$_archive.sha256" "$_url.sha256"; then
    refuse_release "downloaded $_archive but could not download its checksum file, so it cannot be verified"
  fi

  _hash=$(sha256_of "$BIN_TMP_DIR/$_archive")
  if [ -z "$_hash" ] || ! lists_archive "$BIN_TMP_DIR/$_archive.sha256"; then
    refuse_release "CHECKSUM MISMATCH for $_archive — the download does not match its published sha256"
  fi

  require_signature "$BIN_TMP_DIR"
  if ! lists_archive "$BIN_TMP_DIR/checksums.txt"; then
    refuse_release "release $LATEST_TAG is not signed properly: its checksums.txt does not list $_archive"
  fi

  if ! tar -xf "$BIN_TMP_DIR/$_archive" -C "$BIN_TMP_DIR"; then
    warn "failed to unpack $_archive — $_instead"
    rm -rf "$BIN_TMP_DIR"
    BIN_TMP_DIR=""
    return 1
  fi

  _extracted=$(find "$BIN_TMP_DIR" -type f -name hippius-mem | head -n 1)
  if [ -z "$_extracted" ]; then
    warn "unpacked $_archive but it did not contain a hippius-mem binary — $_instead"
    rm -rf "$BIN_TMP_DIR"
    BIN_TMP_DIR=""
    return 1
  fi

  chmod +x "$_extracted" 2>/dev/null || {
    warn "failed to make extracted binary executable — $_instead"
    rm -rf "$BIN_TMP_DIR"
    BIN_TMP_DIR=""
    return 1
  }
  if ! "$_extracted" --version >/dev/null 2>&1; then
    warn "prebuilt binary could not run on this host (likely older glibc or CPU); falling back to source build — $_instead"
    rm -rf "$BIN_TMP_DIR"
    BIN_TMP_DIR=""
    return 1
  fi

  # Guarded explicitly (not left to `set -e`): this function runs as the condition
  # of `elif try_binary_install; then` in the caller, and in dash/macOS /bin/sh a
  # function invoked as an if/elif condition has `set -e` suppressed for its ENTIRE
  # body, not just the top-level call. An unguarded failure here would silently
  # continue, report success, and leave Steps 3-5 to crash against a missing or
  # half-installed binary instead of falling through to the source build.
  mkdir -p "$BIN_DIR" || {
    warn "failed to create $BIN_DIR — $_instead"
    rm -rf "$BIN_TMP_DIR"
    BIN_TMP_DIR=""
    return 1
  }
  # Install atomically: copy into a temp name in $BIN_DIR (same filesystem, so the
  # rename is atomic), make it executable, then mv it onto the final path. A plain
  # `cp` onto $BIN_DIR/hippius-mem would truncate-then-write a possibly-running
  # binary in place (a live serve session, or a parallel install), which can crash
  # it mid-read; the temp+mv swaps the inode in one step instead.
  _bin_staged="$BIN_DIR/.hippius-mem.install.$$"
  cp "$_extracted" "$_bin_staged" || {
    warn "failed to install the binary into $BIN_DIR — $_instead"
    rm -f "$_bin_staged"
    rm -rf "$BIN_TMP_DIR"
    BIN_TMP_DIR=""
    return 1
  }
  chmod +x "$_bin_staged" || {
    warn "failed to make the staged binary executable — $_instead"
    rm -f "$_bin_staged"
    rm -rf "$BIN_TMP_DIR"
    BIN_TMP_DIR=""
    return 1
  }
  mv -f "$_bin_staged" "$BIN_DIR/hippius-mem" || {
    warn "failed to move the binary into place at $BIN_DIR — $_instead"
    rm -f "$_bin_staged"
    rm -rf "$BIN_TMP_DIR"
    BIN_TMP_DIR=""
    return 1
  }
  rm -rf "$BIN_TMP_DIR"
  BIN_TMP_DIR=""

  BIN="$BIN_DIR/hippius-mem"
  log "installed prebuilt binary: $BIN ($_target)"

  case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) warn "$BIN_DIR is not on PATH — add it, e.g.: export PATH=\"$BIN_DIR:\$PATH\"" ;;
  esac

  return 0
}

# Detect whether this script sits inside a hippius-mem source clone — the "dogfood"
# checkout. Computed HERE, before the binary is acquired, so it is set on BOTH the
# prebuilt and the source-build paths: the source build uses it to `cargo install
# --path` the clone, and Step 4 uses it to SKIP running `init` inside the clone
# itself (provisioning the vendor checkout is not what the operator wants). Leaving
# it unset on the prebuilt path made that skip inconsistent — a prebuilt install run
# from inside the clone would wrongly `init` the clone. `$0` with no slash (the
# `gh api ... | sh` pipe) leaves it empty, as before.
case "$0" in
  */*) SCRIPT_DIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd || true) ;;
  *) SCRIPT_DIR="" ;;
esac
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/../hippius-mem/Cargo.toml" ]; then
  SOURCE_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
fi

# --- Step 1+2: obtain the binary --------------------------------------------
# --update implies --from-source: the binary fast path only ever installs the
# latest PUBLISHED release, never the operator's locally-changed working tree, so
# --update must never take it (regardless of --from-source, which is redundant but
# harmless when combined with --update).
BIN=""
if [ "$FROM_SOURCE" -eq 1 ]; then
  log "--from-source given — skipping the binary fast path"
elif [ "$UPDATE" -eq 1 ]; then
  log "--update given — skipping the binary fast path (it would install the latest published release, not your local changes); rebuilding from source instead"
elif try_binary_install; then
  : # $BIN set by try_binary_install
fi

# --dry-run only ever resolves a URL inside try_binary_install, on success.
# If DRY_RUN reaches here with $BIN still unset, try_binary_install returned
# 1 from one of its early outs — no matching release target, no curl, or no
# sha256 tool (each already warn()ed the specific reason above) — before it
# ever got to its own DRY_RUN check, which needs the constructed URL and so
# cannot run any earlier. There is nothing left for --dry-run to resolve;
# stop here rather than silently falling through to the real Rust bootstrap
# and `cargo install` below.
if [ "$DRY_RUN" -eq 1 ] && [ -z "$BIN" ]; then
  die "--dry-run: the prebuilt-binary path was unavailable on this machine (see the warning above for why) — there is no download URL to resolve, and --dry-run does not run the source-build fallback"
fi

if [ -z "$BIN" ]; then
  # Outside a clone, a fallback builds the release the prebuilt would have been,
  # never main: only --from-source asks for unreleased code. Resolved before
  # anything is installed.
  if [ "$FROM_SOURCE" -eq 0 ] && [ "$UPDATE" -eq 0 ] && [ -z "$SOURCE_ROOT" ]; then
    resolve_latest_tag ||
      refuse_release "could not find the latest release of $RELEASES_REPO to build (this needs curl and access to github.com)"
    # An unsigned release is refused here too, although no archive is used.
    BIN_TMP_DIR=$(mktemp -d) || die "mktemp failed"
    require_signature "$BIN_TMP_DIR"
    rm -rf "$BIN_TMP_DIR"
    BIN_TMP_DIR=""
  fi

  # --- Step 1: Rust ----------------------------------------------------------
  if ! command -v cargo >/dev/null 2>&1; then
    # An update rebuilds an existing install, so cargo must already be here. Bootstrapping
    # Rust silently under --update would mask a broken PATH rather than surface it.
    [ "$UPDATE" -eq 1 ] && die "cargo not found — run './scripts/install.sh' (without --update) to bootstrap Rust first"
    log "Rust is not installed — installing it now via rustup"
    command -v curl >/dev/null 2>&1 || die "curl is required to install Rust"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
    # Load cargo into THIS shell for the remaining steps (the installer only edits
    # the login profile, which this non-login shell has not sourced).
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
  fi
  command -v cargo >/dev/null 2>&1 || die "cargo still not found after the rustup install"

  # --- Step 2: build + install ----------------------------------------------
  # Prefer a local clone (fast, offline) when this script sits inside one;
  # otherwise install straight from git so a downloaded copy needs no checkout.
  # $SOURCE_ROOT was resolved up front (before the binary acquisition) so both
  # acquisition paths agree on the dogfood checkout.

  # --update rebuilds the working tree in place; without a clone there is nothing to
  # rebuild from, so fail loudly rather than silently reinstalling the git HEAD.
  if [ "$UPDATE" -eq 1 ] && [ -z "$SOURCE_ROOT" ]; then
    die "--update rebuilds a local clone's working tree, and this script is not inside one — cd into your clone and re-run, or without a clone re-run the installer with --from-source (builds git's main branch) or with no flags (latest prebuilt release)"
  fi

  _features="embeddings,dashboard,http-mcp,console"
  _recall="semantic recall on"
  # ort-sys ships no ONNX Runtime for Intel Macs, so the build would fail to
  # link. What counts is the target cargo builds for: `uname` says x86_64 in a
  # Rosetta shell on Apple Silicon too.
  _build_target=${CARGO_BUILD_TARGET:-$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')}
  [ -n "$_build_target" ] || _build_target=$(resolve_target)
  if [ "$_build_target" = "x86_64-apple-darwin" ] && [ -z "${ORT_LIB_PATH:-}${ORT_LIB_LOCATION:-}" ]; then
    _features="dashboard,http-mcp,console"
    _recall="keyword-only recall"
    warn "no ONNX Runtime library exists for Intel Macs, so this build ranks recall by keywords only. For semantic recall, set ORT_LIB_PATH to an ONNX Runtime you built — see README \"Retrieval honesty\""
  fi

  if [ -n "$SOURCE_ROOT" ]; then
    if [ "$UPDATE" -eq 1 ]; then
      log "updating hippius-mem — rebuilding from local clone: $SOURCE_ROOT ($_recall)"
    else
      log "building from local clone: $SOURCE_ROOT ($_recall)"
    fi
    cargo install --path "$SOURCE_ROOT/hippius-mem" --features "$_features" --locked --force
  elif [ -n "$LATEST_TAG" ]; then
    log "installing from git: release $LATEST_TAG of $REPO_URL ($_recall)"
    cargo install --git "$REPO_URL" --tag "$LATEST_TAG" hippius-mem --features "$_features" --locked --force
  else
    log "installing from git: the current main branch of $REPO_URL, which may be ahead of the latest release ($_recall)"
    cargo install --git "$REPO_URL" hippius-mem --features "$_features" --locked --force
  fi
  # `cargo install` always writes $CARGO_HOME/bin (default ~/.cargo/bin).
  # `command -v hippius-mem` can still resolve a leftover prebuilt in
  # $BIN_DIR (~/.local/bin) if that directory is earlier on PATH — then
  # Steps 4-5 would re-wire the stale binary. Prefer the just-installed
  # cargo path, and replace any leftover $BIN_DIR copy so a later PATH
  # lookup cannot pick the old prebuilt either.
  _cargo_bin="${CARGO_HOME:-$HOME/.cargo}/bin/hippius-mem"
  if [ -x "$_cargo_bin" ]; then
    BIN="$_cargo_bin"
  else
    BIN=$(command -v hippius-mem) || die "hippius-mem not on PATH after install — is ${_cargo_bin%/*} on your PATH?"
  fi
  if [ -e "$BIN_DIR/hippius-mem" ] && [ "$BIN_DIR/hippius-mem" != "$BIN" ]; then
    # Atomic replace (temp+mv, same dir): a plain cp would overwrite a
    # possibly-running $BIN_DIR copy in place. On failure the stale copy is left
    # untouched rather than half-written.
    _stale_staged="$BIN_DIR/.hippius-mem.install.$$"
    if cp "$BIN" "$_stale_staged" 2>/dev/null &&
      chmod +x "$_stale_staged" 2>/dev/null &&
      mv -f "$_stale_staged" "$BIN_DIR/hippius-mem" 2>/dev/null; then
      log "replaced stale $BIN_DIR/hippius-mem with the just-built binary"
    else
      rm -f "$_stale_staged" 2>/dev/null || true
      warn "could not replace stale $BIN_DIR/hippius-mem — PATH may still resolve the old prebuilt"
    fi
  fi
fi
log "binary: $BIN"

# jq is used by the runtime hooks, not by this script — warn, do not fail. Checked
# here (shared by both the binary and source paths) rather than inside the
# source-build block above, since the hooks need jq at runtime regardless of how
# the binary was obtained.
command -v jq >/dev/null 2>&1 ||
  warn "jq not found; the recall/remember hooks need it at runtime (brew install jq | apt-get install -y jq)"

# --- --solo: hand off to quickstart, then stop ------------------------------
# The binary is on PATH now; quickstart writes a local (no-gateway) trial-vault
# config, wires Claude Code (install + init in the cwd), and runs doctor itself —
# so Steps 3-5 below are all quickstart's job here, and we exit right after.
if [ "$SOLO" -eq 1 ]; then
  if [ "$INIT_NO_HOOKS" -eq 1 ] || [ "$INIT_HERE" -eq 0 ]; then
    warn "--no-hooks / --no-init-here have no effect with --solo (quickstart does its own wiring)"
  fi
  log "solo trial — handing off to hippius-mem quickstart (local, no-gateway vault)"
  "$BIN" quickstart
  printf '\n'
  log "Done (solo trial)."
  printf '    binary:  %s\n' "$BIN"
  printf '    config:  %s (local trial vault — no Hippius bucket yet)\n' "$CONFIG_PATH"
  print_client_reconnect_hints
  print_common_done_hints
  printf '    Move the trial into a paid Hippius bucket when ready:\n'
  printf '      hippius-mem upgrade --bucket <name> --access-key-id <id>\n'
  exit 0
fi

# --- --bundle: join a team from a founder's invite bundle -------------------
# join --bundle writes the config (carrying the team namespace/bucket/key/sub-token
# from the bundle) but does NOT wire Claude Code — so we fall through to Step 4
# (wiring) and Step 5 (doctor) below. Because the config now exists, Step 3 will not
# prompt. Passing the exported HIPPIUS_MEM_CONFIG means join writes exactly where the
# rest of the installer expects it.
if [ -n "$BUNDLE_FILE" ]; then
  log "joining a team from invite bundle: $BUNDLE_FILE"
  "$BIN" join --bundle "$BUNDLE_FILE"
fi

# --- Step 3: per-user config (prompted secrets) ---------------------------
# CONFIG_DIR/CONFIG_PATH and the prompt/escape helpers are defined near the top so
# --add-team can reuse them; here we only write the primary profile on a fresh box.
if [ -n "$BUNDLE_FILE" ]; then
  log "config written from the invite bundle at $CONFIG_PATH — wiring Claude Code next"
elif [ -f "$CONFIG_PATH" ]; then
  log "config already present at $CONFIG_PATH — keeping it (delete it to re-enter secrets, or add a team with --add-team)"
elif ! tty_available; then
  warn "no TTY available; skipping the config prompt — no config will be written."
  warn "recommended: run \`hippius-mem setup --web\` (opens a local 127.0.0.1 browser wizard so secrets"
  warn "never enter chat or shell history), or pass --bundle <file> (compact \`hmem1:...\` token or TOML"
  warn "invite bundle), or --solo for a local trial vault (no prompt either)."
  warn "last resort: create $CONFIG_PATH (0600) with team/bucket/access_key_id/secret"
  warn "(plus team_key_hex on the founder's machine) and a unique author_seed_hex (openssl rand -hex 32), then re-run. The team namespace must"
  warn "byte-match your teammates' exactly, or your notes land in a separate partition."
else
  log "primary team — the catch-all: repos matching no other team use it (secrets hidden)"
  log "JOINING a team? Stop here (Ctrl-C) and re-run with the founder's invite: --bundle <file>"
  log "Setup asks for the team NAMESPACE, the bucket, an S3 sub-token (access_key_id + secret)"
  log "and the team key. Only the founder's own machines hold the team key: if you are joining"
  log "without an invite, leave it empty, then run 'hippius-mem join' and send the founder your address."
  log "The namespace is the note-key prefix: it MUST byte-match your teammates' exactly"
  log "(same case, no stray spaces) or your notes silently land in a separate partition."
  printf 'team (primary namespace — must match teammates exactly): ' >/dev/tty
  read -r team </dev/tty
  printf 'bucket: ' >/dev/tty
  read -r bucket </dev/tty
  printf 'access_key_id (S3 sub-token id): ' >/dev/tty
  read -r access_key_id </dev/tty
  secret=$(read_secret 'secret (S3 sub-token secret): ')
  team_key_hex=$(read_secret 'team_key_hex (64 hex chars, founder only; empty when joining): ')
  # The signing seed is this machine's op-log identity and must be UNIQUE per machine, so
  # we mint a fresh one here rather than have the user paste (and risk reusing) it.
  author_seed_hex=$(gen_seed)
  log "generated a fresh author_seed_hex — this machine's unique op-log signing identity"

  # Escape the free-form values for TOML so a `"` or `\` cannot break the config;
  # the hex key/seed are alphabet-constrained and need none.
  e_team=$(toml_escape "$team")
  e_bucket=$(toml_escape "$bucket")
  e_access_key_id=$(toml_escape "$access_key_id")
  e_secret=$(toml_escape "$secret")

  # umask 077 in a subshell so the file is never group/world readable, even for
  # the instant between create and the explicit chmod below. The directory is
  # the config file's own, which differs from $CONFIG_DIR when
  # HIPPIUS_MEM_CONFIG names another place.
  mkdir -p "$(dirname "$CONFIG_PATH")"
  (
    umask 077
    cat >"$CONFIG_PATH" <<EOF
# hippius-mem per-user config. Holds secrets — never commit. Mode 0600.
team = "$e_team"
bucket = "$e_bucket"
access_key_id = "$e_access_key_id"
secret = "$e_secret"
team_key_hex = "$team_key_hex"
author_seed_hex = "$author_seed_hex"
EOF
  )
  chmod 600 "$CONFIG_PATH"
  log "wrote $CONFIG_PATH (0600)"

  # Optionally add org-routed team profiles beyond the primary catch-all. Each is a
  # self-contained [[teams]] block appended to the 0600 file (append keeps the mode).
  while :; do
    printf 'add an org-routed team profile? [y/N]: ' >/dev/tty
    read -r add_more </dev/tty
    case "$add_more" in
      y | Y | yes | YES) ;;
      *) break ;;
    esac
    # An empty-orgs answer warns and returns 1; `|| true` keeps the loop going so the
    # next iteration re-offers the prompt rather than aborting under `set -e`.
    append_team_profile || true
  done
fi

# --- Step 4: wire Claude Code (the "setup") --------------------------------
# install/init are idempotent and run on EVERY invocation, --update included, so the
# setup — global registration in ~/.claude.json, the CLAUDE.md sections, and
# hooks — is refreshed to match the just-built binary. That is what "an update
# also updates the setup" means here: the rebuild and the re-wire happen together, no
# separate step.
[ "$UPDATE" -eq 1 ] && log "refreshing the setup to match the rebuilt binary"
log "hippius-mem install --all-detected (Claude plus any agent already on this machine)"
"$BIN" install --all-detected

# Provision the current repo when it is a git repo distinct from the source
# clone (running init inside the source is the maintainers' dogfood path).
CWD_ROOT=$(git rev-parse --show-toplevel 2>/dev/null || echo "")
if [ "$INIT_HERE" -eq 1 ] && [ -n "$CWD_ROOT" ] && [ "$CWD_ROOT" != "${SOURCE_ROOT:-}" ]; then
  log "hippius-mem init (provision $CWD_ROOT)"
  if [ "$INIT_NO_HOOKS" -eq 1 ]; then
    (cd "$CWD_ROOT" && "$BIN" init --no-hooks)
  else
    (cd "$CWD_ROOT" && "$BIN" init)
  fi
else
  log "skipping repo init (not in a separate git repo, or --no-init-here)"
fi

# --- Step 5: validate ------------------------------------------------------
if [ -f "$CONFIG_PATH" ]; then
  log "hippius-mem doctor --offline"
  "$BIN" doctor --offline || warn "doctor reported an issue — check the config above"
fi

printf '\n'
log "Done."
printf '    binary:  %s\n' "$BIN"
# Only the no-TTY branch of Step 3 reaches here without a config; say so on the
# same line an agent or a human reads for the config path, so an exit-0 "Done."
# is never mistaken for a working install.
if [ -f "$CONFIG_PATH" ]; then
  printf '    config:  %s\n' "$CONFIG_PATH"
else
  printf '    config:  %s NOT WRITTEN (no TTY to prompt; see the warning above — the server cannot start without it)\n' "$CONFIG_PATH"
fi
print_client_reconnect_hints
print_common_done_hints
printf '    Latest published release: re-run this script with no flags.\n'
printf '    After local code changes: sh scripts/install.sh --update\n'
}

main "$@"
