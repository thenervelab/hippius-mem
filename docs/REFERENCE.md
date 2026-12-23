# Reference

Install details, configuration, multi-team routing, MCP tools, operating model,
dashboard, architecture, Cargo features, scope by phase, and operational limits.
Part of [hippius-mem](../README.md) · [Teams](TEAMS.md) · Reference · [Security](SECURITY.md) · [Agent support](AGENTS-SUPPORT.md) · [Invariants](INVARIANTS.md)

## Install details

The [README install](../README.md#install) covers the normal path (`git clone`
or a downloaded `scripts/install.sh`: prebuilt when one exists, source build
otherwise). Agents should follow [FOR-AGENTS.md](../FOR-AGENTS.md) instead of
this section. This page is the fine print.

<details>
<summary><b>What <code>init</code> and <code>install</code> write</b></summary>

Both wire Claude Code so an agent obeys the team-memory rules automatically. Both are
idempotent and preserve anything else already in the files.

| Command | Scope | Writes |
|---------|-------|--------|
| `hippius-mem init` | current repo | a marker-delimited mandates block in `CLAUDE.md` **and** `AGENTS.md` (the latter with a hook-scope preamble for agents that do not run our hooks — see [Agent support](AGENTS-SUPPORT.md)); the six hooks (recall gate + token, remember nudge, seed nudge, session brief, taste check) as shims in `.claude/hooks/` merged into `.claude/settings.json` (a shim runs its hook inside the installed binary, `hippius-mem hook run <name>`, so a newer binary upgrades every repository's hooks without another `init`). Each registration is anchored to the repository, `"${CLAUDE_PROJECT_DIR:-.}"/.claude/hooks/<name>.sh`, so a hook runs this repository's shim whatever directory the host starts it in; a host that does not set `CLAUDE_PROJECT_DIR` keeps the old cwd-relative path, so started inside another checkout it runs that checkout's hook, as before. Registrations an earlier release wrote as a bare relative path are rewritten to that form at the next session start (only those strings change; commit the modified `.claude/settings.json`), a command you edited is left alone, and copies an earlier release's `init` added again are folded into one (an entry is a copy only when it repeats, field for field, one of ours under the same matcher; a registration you added under another matcher stays). The refresh runs once per session start, from whichever session-start hook arrives first. The edit gate matches `Edit`, `Write`, `MultiEdit`, `NotebookEdit` and `search_replace`. The block carries a `<!-- hippius-mem:revision N sha256:<digest> -->` line, and a binary never replaces a block with a newer revision than its own whose digest matches its mandates text (`--allow-overwrite-tracked` overrides); a block whose text does not match its line is treated as edited. The digest guards against hand edits, not against someone writing a matching line over other text (it is not a signature; the block is whatever the file's committer wrote), and `--allow-overwrite-tracked` restores the block. `init` reports on stderr any block it left alone or treated as edited. Markers count only on a line of their own, outside code fences. Session start also deletes the hooks' per-session files under `.hippius-mem/cache` that are older than seven days; `.hippius-mem/`, `.fastembed_cache/`, and `hippius-mem.toml` in `.gitignore`. It does **not** write a `.mcp.json` server entry — it *removes* any stale one (a project entry only shadows the global registration), leaving the repo free to commit `.mcp.json` for other servers. It does **not** write `~/.claude.json`; MCP registration is `install --agent claude`. Flags: `--no-hooks`, `--allow-overwrite-tracked`, `--uninstall`. |
| `hippius-mem install` | user-global | requires `--agent` or `--all-detected` (a TTY prompt for a bare `install`). Supported `--agent` names: `claude`, `claude-desktop`, `grok`, `codex`, `gemini`, `hermes`, `openclaw`, `cursor`, `windsurf`, `antigravity`, `agy` (alias `antigravity-cli`), `opencode`, `vscode` (alias `copilot`), `zed`, `cline`, `roo` (alias `roo-code`), `amp`, `kiro`. `--all-detected` writes the mandates block in `~/.claude/CLAUDE.md` and the server in `~/.claude.json`, plus any other supported client whose product directory already exists. On an `http-mcp` build HTTP-capable clients get a loopback `url` (`http://127.0.0.1:17432/mcp`) plus a standing bearer token, and `install` writes a user LaunchAgent / systemd unit for `hippius-mem serve` — but only after `/health` succeeds and the daemon proves it holds the token (`/token-proof`), for any S3 config: one or more team profiles, catch-all or org-routed. Only a single catch-all profile points HTTP-capable clients at the URL; with a second `[[teams]]` entry or an org-routed sole profile every client stays on bare `hippius-mem` (stdio), which proxies through the daemon for its launch repository's team (see `serve`). A `storage = "local"` trial vault gets no daemon and keeps every client on standalone stdio. `--uninstall --agent grok` does not stop the daemon while another HTTP client is still wired. Hermes is a memory-provider plugin under `$HERMES_HOME` (`--hermes-home` / `--hermes-profile` / `--hermes-all-profiles`), not an MCP entry. `--agent claude` is Claude-only. See [Agent support](AGENTS-SUPPORT.md). With `HOME` set to another directory it leaves the login service your own home set up alone, and wires stdio entries; the message says how to stop that service if its home is gone. It does **not** install the `hippius-mem` binary; `scripts/install.sh` (or `cargo install`) does that. |
| `hippius-mem serve` | machine | loopback streamable-HTTP MCP daemon (`--features http-mcp`). Default bind `127.0.0.1:17432`, path `/mcp`, bearer token in `mcp-token` next to the config file. N agent sessions share one process (and one ONNX load). Because one process serves every repository with no per-client cwd, **`recall`, `brief`, and `remember` on the daemon require `repo` (`"<repo-name>"` or `"global"`)** and refuse an omitted `repo`. Parses flags and binds the port **before** booting the store. Hosts every configured team profile in one process, sharing one ONNX embedder, with each team's vault kept separate. Authenticated `GET /teams` lists the profiles it serves; `POST /call/{tool}`, `GET /path-notes`, `GET /taste-for-file` and `GET /brief` take `?team=<name>`. With more than one profile, or an org-routed sole profile, untagged `/mcp`, `/call` and `/path-notes` answer `400`: those clients go through the stdio proxy below. The CLI `call` / `recall` / `get` / `remember` take `--team <name>` and otherwise resolve the team from the current directory. Unauthenticated `GET /health` answers `hippius-mem-mcp ok`; unauthenticated `GET /token-proof?nonce=` answers a keyed hash of the token for that nonce. When the port is taken, `serve` exits 0 only if the daemon there proves it holds the same token, and fails otherwise. HTTP sessions idle for 24 hours before eviction. At most 64 `recall`, `get` and `brief` calls and 64 calls of other tools run at once per team: over that, `/call` answers `503` and MCP a tool error, and the call was not started. Every route refuses (`403`) a request whose `Host` is missing or not loopback, and one carrying an `Origin` that is not an `http(s)` loopback page (a web page's request; MCP clients send none). At start the daemon raises its open-file limit toward the hard limit (up to 8192; a launchd agent starts at 256) and sizes its connection limits from the result. A connection that has not yet sent this user's token is short-lived: at most half of the descriptors left after 64 kept for the daemon's own files and agents may be held by such connections (96 at a limit of 256, never more than 512), the oldest is closed for a newer one past half that, each request's headers must arrive within 10 seconds of their first byte, and the next request must start within 5 seconds; when accepting fails for want of descriptors, the older half of them is closed. A connection that sent the token may wait 10 minutes between requests. Nothing times out a request while it is handled, its response while it is written, or a streamed (SSE) response until the stream ends; a connection's next request is then held to the same limits. These limits bound slow and idle clients, not a flood of raw connection attempts, which fills the kernel's accept backlog first. The token file must be a regular file owned by the user and not readable by group or others, holding 32 lowercase hex characters; `serve` and the clients refuse anything else and say to delete it and run `install`. When its stderr is the user service's `serve.err.log` beside the config (a regular file owned by the user), the daemon makes it private and empties it if it is past 8 MiB; this happens only when the daemon starts, so a daemon that runs for weeks grows the log until its next start. On shutdown it closes MCP sessions and waits up to 10 seconds for the tool calls they started. Bare `hippius-mem` remains the stdio server: at start it resolves the launch repository's team profile and, when a daemon on the loopback port proves it holds this user's token (`/token-proof`) and serves that profile (`GET /teams`), proxies every tool call to it without loading ONNX; otherwise it boots standalone. `HIPPIUS_MEM_NO_DAEMON=1` forces standalone. After changing team profiles, restart the daemon (`hippius-mem install --agent <client>`) or sessions for a new profile fall back to standalone. |

On every server boot (cwd inside a git repo; best-effort, never aborting the server) the
server also self-heals the launch repo — unless the resolved repo root **is `$HOME`**
(a dotfiles `$HOME` repo picked up by `git rev-parse --show-toplevel` walking up from a
non-git directory), in which case boot skips entirely: provisioning `$HOME` would write
Claude Code **user-scope** config (`~/.claude/settings.json`) from per-repo consent. In
a **provisioned** repo — a hippius-mem block exists in `CLAUDE.md` or `AGENTS.md` — it
refreshes the committed blocks so the mandates track the running binary (`CLAUDE.md`
only when Claude Code is the active agent per `CLAUDECODE`; `AGENTS.md` for any
client), and — in Claude Code sessions only, since hooks are Claude Code artifacts —
repairs **broken hook pairs**, additively. A *pair* is one hook's script file plus its
`.claude/settings.json` registration; a pair is broken when exactly one half is
present, and repair restores **only the missing half of that pair**: a registered hook
whose script vanished gets its script back, an installed script whose registration is
gone gets its registration back. An existing script's *content* is never rewritten (a
patched script is yours), a registration whose command merely *references* the script —
env-wrapped, absolute path — counts as present (no duplicate entry is appended), and a
pair with **both** halves absent is a standing choice that stays removed, even while a
sibling pair is repaired. One kind of script is replaced: a full hook script that
0.12.0 or earlier wrote and nobody edited (its bytes match that release's) becomes the
shim that runs the hook inside the binary, and a hook added since the set the repository
was offered is installed. A session-start hook does the same for its repository, which is
how clients of the shared HTTP daemon get it. The Grok path shim is re-planted only when at least one pair
exists and the shim has drifted. A `--no-hooks` repo has no pairs and is never given
hooks by boot. If `.claude/settings.json` does not parse, repair skips entirely with
one warning naming the file — nothing is written until you fix it. A committed, clean
instruction file is never silently downgraded. In an **un-provisioned** repo boot
writes nothing by default: it logs a warning and adds one nudge line to the MCP
handshake instructions; setting `auto_init = true` (see
[Configuration](#configuration)) is the standing consent for boot to run the same
provisioning `init` performs — and note the setting must land in the config file the
server actually loads (the nudge names it; for the standard install that is the
user-global XDG config pinned by `HIPPIUS_MEM_CONFIG`, **not** a repo-local
`hippius-mem.toml`). When `auto_init` does run, three guards hold: only a **Claude
Code** session provisions (the hooks and `.claude/settings.json` are Claude Code
artifacts other agents cannot run — the nudge itself is shown to every client); a
`$HOME` repo root is skipped outright (above); and a conservative **preflight**
refuses the whole provisioning — zero writes — unless every file it would touch is
safe: `.claude/settings.json` absent or parseable, and `CLAUDE.md`, `AGENTS.md`, and
`.gitignore` each **absent or git-tracked-and-clean** (an untracked draft or
uncommitted edits refuse — nobody is watching an unattended boot, so it never splices
into work in progress; explicit `init` still can). A refused or failed attempt logs
the reason and the handshake line states it verbatim, so you can fix the named file
or fall back to `hippius-mem init`.

</details>

<details>
<summary><b>Manual install (without the installer)</b></summary>

```bash
# 1. Build (pick the retrieval mode) and put it on PATH. `dashboard` adds the browse UI,
#    matching what scripts/install.sh's source path builds; drop it for a smaller binary
#    without `dashboard`. `--locked` matches the installer.
cargo install --path hippius-mem --features embeddings,dashboard,http-mcp,console --locked   # semantic recall + UI + shared HTTP daemon (~130 MB model on first run)
# On Intel macOS leave `embeddings` out: it cannot link there without your own ONNX Runtime.
# or `cargo build --release` for a lexical-only build — see
# [Retrieval honesty](SECURITY.md#retrieval-honesty).

# 2. Provision + register (from your project directory).
hippius-mem init      # CLAUDE.md + AGENTS.md + hooks + .gitignore (removes any stale .mcp.json entry)
hippius-mem install --all-detected    # Claude + every supported client whose config directory exists
hippius-mem install --agent claude    # Claude only
hippius-mem install --agent hermes    # Hermes memory provider (not MCP)
# (or register by hand: claude mcp add hippius-mem -- "$(command -v hippius-mem)")

# 3. Point it at a config (see Configuration) and validate the bundle.
export HIPPIUS_MEM_CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}/hippius-mem/hippius-mem.toml"
hippius-mem doctor            # live seal→put→get→open probe
hippius-mem doctor --offline  # field/key validation without the network
```

> [!NOTE]
> Bare `hippius-mem` speaks the MCP stdio protocol on **stdout**; `hippius-mem serve`
> speaks streamable HTTP on loopback. Diagnostics go to **stderr**
> via `tracing` (control verbosity with `RUST_LOG`: a level such as `RUST_LOG=info` or
> `RUST_LOG=3`, or per-target directives such as `RUST_LOG=warn,hippius_mem=info`; unset
> means `info`, set-but-empty means off, builds compile out `debug`/`trace`
> events, the installed `serve` daemon sets `RUST_LOG=warn`, and a directive the server
> cannot read — such as a span-scoped `target[span]=level` — is skipped with a `WARN` line
> while the rest applies), so stdout stays a clean protocol channel.

</details>

<details>
<summary><b>Updating, adding a team, and installer flags</b></summary>

- **Latest published release, in place:** `hippius-mem self-update` (0.12.0 and
  later). It installs the newest signed release over an installer install,
  keeps the old binary for `--rollback`, restarts `serve` if it was running, and runs
  `doctor --offline`. Homebrew and source installs are told the command to run
  instead. See the `self-update` entry under the CLI subcommands. `status`,
  `doctor`, `brief` and the dashboard say when a newer release is out (the
  `update_check` config switch turns that off). A provisioned
  project needs nothing after an update: its hook shims run the hooks inside the new
  binary, and a session start there adds any hook the release introduced.
- **Latest published release, with re-wiring:** re-run `sh scripts/install.sh` with no flags.
  It keeps your existing config (secrets are never re-prompted), prefers a
  fresh prebuilt from this repo's GitHub Releases, and re-runs the same
  wiring. `--update` is the wrong flag for this — that one always rebuilds
  your working tree from source.
- **After you change the code:** `sh scripts/install.sh --update` rebuilds this
  checkout, keeps config, and re-wires so the setup tracks the new binary
  (`--update` requires a local clone). In an open Claude session run `/mcp` afterward.
- **Other provisioned repos after an update** need nothing. A repo set up by 0.12.0 or
  earlier switches its unedited hook scripts to shims the next time a session starts there;
  commit that change. If `hippius-mem doctor --offline` still warns about `hooks:` after
  that, someone edited the file it names: `hippius-mem init` replaces it.
- **Clients after an update:** run `hippius-mem install --agent <client>` for the clients you
  use (the Hermes plugin is a copy, and `doctor` warns when it is not the current one), then
  reconnect them: `/mcp` in Claude Code, a restart for Hermes.
- **If you installed with the release's own `hippius-mem-installer.sh` up to 0.14.0,** the
  binary is in `$CARGO_HOME/bin` (usually `~/.cargo/bin`). Later installers put it in
  `~/.local/bin`, or in `HIPPIUS_MEM_INSTALL_DIR` itself when that is set. Run
  `~/.local/bin/hippius-mem install --agent <client>`, then remove the old copy.
- **Add a team later:** `sh scripts/install.sh --add-team` appends one org-routed
  `[[teams]]` profile to your existing config (no rebuild). The script validates with
  `doctor --offline` — run a full `hippius-mem doctor` once afterwards to live-probe
  the new credentials. See
  [Routing memory to multiple teams](#routing-memory-to-multiple-teams).
- **Join a team in one flow:** `sh scripts/install.sh --bundle <file>` installs the
  binary, runs `hippius-mem join --bundle <file>` (the config comes from the bundle —
  no team prompts, no namespace typo), then wires Claude Code and validates with
  `doctor --offline`. Run a full `hippius-mem doctor` once afterwards to live-probe
  the minted credentials.
- **All flags:** `--solo` starts a local trial vault; `--bundle <file>` joins from an
  invite bundle; `--from-source` skips the prebuilt; `--no-init-here` skips
  provisioning the current repo; `--no-hooks` installs without the recall/remember
  hooks; `--dry-run` prints the prebuilt download URL and exits.
- **Boot-time nudges and `auto_init`.** The server reminds you about un-provisioned
  repos at session start: booting in one logs a warning and adds a nudge line to the
  MCP handshake, and `auto_init = true` (in the config file the server loads) makes
  boot run the same provisioning as `init` automatically, behind the guards described
  in "What `init` and `install` write" above.

</details>

### Uninstall

A full install leaves four things on a machine: the **per-repo** wiring, the
**user-global** wiring, the **binary**, and the (secret-bearing) **config file**. Remove
them in that order.

1. **Per repo — `hippius-mem init --uninstall`.** Run it in each repo you provisioned. It
   removes the marker-delimited mandates block from `CLAUDE.md` **and** `AGENTS.md`, drops
   the six hooks from `.claude/settings.json`, and removes any repo-scope `.mcp.json`
   server entry. It reads `.claude/settings.json` before deleting anything, so a file it
   cannot parse stops the uninstall with nothing removed. A `CLAUDE.md` or `AGENTS.md`
   is deleted only if `init` created it (recorded in `.hippius-mem/created-by-init`) and
   only the heading `init` wrote is left. It also writes
   `.hippius-mem/no-auto-init`, so `auto_init` does not provision the repository again;
   a later `hippius-mem init` removes that marker. (The `.gitignore` lines it added survive on purpose — the config they
   ignore may still exist; delete them by hand once the config is gone.)
2. **User-global wiring — `hippius-mem install --uninstall --all-detected`** (or
   `--agent <names>`). This removes hippius-mem from each selected client. For Claude
   Code, it leaves the rest of `~/.claude.json` untouched and drops the
   `<!-- hippius-mem:start -->…<!-- hippius-mem:end -->` block from `~/.claude/CLAUDE.md`.
   For Hermes profiles or a custom home, pass the same `--hermes-*` flags as at install.
3. **The binary.** `rm ~/.local/bin/hippius-mem` (or `$HIPPIUS_MEM_BIN_DIR`) for a
   prebuilt install; `cargo uninstall hippius-mem` for a source install.
4. **The config file (holds secrets).** For a trial, it also holds the key to the vault:
   delete it only if you no longer need the vault's notes.
   `rm "${XDG_CONFIG_HOME:-$HOME/.config}/hippius-mem/hippius-mem.toml"` (or wherever
   `HIPPIUS_MEM_CONFIG` points). The disposable caches under `~/.cache/hippius-mem` can
   go too. Do **not** delete `~/.local/share/hippius-mem` as a cache: `local/` (or your
   `local_root`) holds the **only copy** of a trial vault's notes, and `state/` holds this
   machine's confirmed roster and head watermarks. Keep `state/` on the founder machine.

## Configuration

The server loads a TOML file, then overlays `HIPPIUS_MEM_*` environment variables,
which win over file values.

**Where the file lives** (this is the usual source of a first-run
`bucket is required but empty` error):

| How you launched | Path used |
|------------------|-----------|
| `HIPPIUS_MEM_CONFIG` is set | that path, always |
| Claude Code via `hippius-mem install` | the user-global file below — `~/.claude.json` pins `HIPPIUS_MEM_CONFIG` |
| `scripts/install.sh` / `quickstart` / `join --bundle` write | `${XDG_CONFIG_HOME:-$HOME/.config}/hippius-mem/hippius-mem.toml` |
| a bare command (`doctor`, `brief`, `call`, the hooks, …) with no env var | the user-global file above when anything is at its path; else `./hippius-mem.toml` in the cwd, **only** when no credential or key variable (`HIPPIUS_MEM_ACCESS_KEY_ID`, `_SECRET`, `_TEAM_KEY_HEX`, `_AUTHOR_SEED_HEX`, `_MNEMONIC`) is set; else no file (defaults plus environment) |
| `hippius-mem serve` (the daemon) with no env var | the user-global file, else no file: a cwd `./hippius-mem.toml` is never read |

The installer writes the XDG path. Claude Code finds it because the MCP entry
pins the env var, and a bare CLI command finds it too, from any directory.

Commands that change an existing config (`join --bundle`, `team create`, `team route`, the
dashboard, `upgrade`, and `quickstart` when it undoes a failed run) take turns through an
empty lock file beside it, named `.<config file name>.lock` (`.hippius-mem.toml.lock` by
default). It holds no data and is left in place. `install.sh --add-team` is a shell script
that appends without that lock, so don't run it at the same time as one of these commands.

**A repository's `hippius-mem.toml` never outranks your own config.** A cloned
repository can ship a `hippius-mem.toml`; loaded in place of yours, it would choose
the bucket, the team (and with it which of your vaults the daemon answers from) and
the endpoint your credentials are sent to. So when you have a user-global config, or
your credentials come from the environment, a `./hippius-mem.toml` in the working
directory is ignored, and every command says so on one line naming the file and how
to use it on purpose (`HIPPIUS_MEM_CONFIG=<that file>`). Only on a machine with no
config of its own is the working-directory file used, and then a line names the file
loaded. A global path that exists but cannot be read or parsed (a broken file, a
dangling link, a directory, a permission error) is an error naming it, never a reason
to fall back to the working-directory file. A symbolic link is followed, and its
target is what is checked and read.

**A custom config path is invisible to hooks and bare commands.** `install` pins the
path it was run with into the MCP entries and the daemon's service unit, but hooks
and commands you start from a shell read only `HIPPIUS_MEM_CONFIG` from that shell. If
your config is not at the default path above and the variable is not exported in your
shell profile, they see no config of their own, so inside a repository that ships a
`hippius-mem.toml` they load that file (and `call` sends its `team` to your daemon).
`doctor` warns when the installed daemon's unit pins a file that may not be the one
your shell resolves (both are compared after resolving symbolic links and relative
spellings, or as text when one does not exist). Export `HIPPIUS_MEM_CONFIG=<your config>` in your shell profile,
or keep the config at the default path.

**`HIPPIUS_MEM_CONFIG` is trusted input.** Whoever sets it chooses the config,
including tooling that exports variables when you enter a directory (`direnv`, an
agent's or IDE's per-project env file). Do not let a repository you do not trust set
it. A relative value is resolved against the process's working directory; pin an
absolute path.

**File checks (Unix).** The config must be a regular file (a directory there is an
error). A config file owned by a user other than you or root is refused: that user
could rewrite it, and choose your bucket, team and keys. A root-owned file (`/etc`, a
container secret mount, a link into a package store) is accepted, because root can
already change your files; it is warned about only when other users may change it.
Who trips the refusal: whoever owns the file, or whoever set `HIPPIUS_MEM_CONFIG` to
it. To repair it, copy the file to one you own (`chmod 600`), or have root take
ownership. `sudo hippius-mem ...` against your own file is refused for the same
reason (root would load a file you can change); run it as yourself. The same applies
to a container that runs as root with your config bind-mounted from the host: the
file is still owned by your uid, so it is refused. Run the container as your uid
(`--user "$(id -u):$(id -g)"`), or copy the config into the image or a root-owned
secret mount instead of bind-mounting your own file. A file you own
that other users can read or write still loads, with a warning asking for `chmod 600`,
printed once per process. `doctor` also reports the bearer-token file and each team's
state directory when other users can reach them.

(This resolution is identical on macOS and Linux.)

| TOML field | Env var | Meaning |
|------------|---------|---------|
| `s3_endpoint` | `HIPPIUS_MEM_S3_ENDPOINT` | S3 gateway URL (default `https://s3.hippius.com`). |
| `s3_region` | `HIPPIUS_MEM_S3_REGION` | Gateway region label (default `decentralized`; a Hippius marker, not an AWS region). |
| `storage` | — | Storage backend: `s3` (the default — notes live in the Hippius bucket) or `local` (the no-gateway trial vault `quickstart` writes; `upgrade` rewrites it to `s3`). File only, no env var. |
| `local_root` | — | Root directory of the `local` trial vault. Default: `$XDG_DATA_HOME` (else `~/.local/share`) under `hippius-mem/local/<name>` — deliberately the durable XDG *data* base, not the purgeable cache base, because the trial vault is the **only** copy of those notes. Ignored when `storage = "s3"`. File only, no env var. |
| `bucket` | `HIPPIUS_MEM_BUCKET` | Team-owned bucket holding the memory blobs. |
| `access_key_id` | `HIPPIUS_MEM_ACCESS_KEY_ID` | S3 sub-token id used to sign requests. |
| `secret` | `HIPPIUS_MEM_SECRET` | S3 sub-token secret. 🔒 Redacted in logs. |
| `team` | `HIPPIUS_MEM_TEAM` | Namespace scoping every note — the **primary profile's** name (the object-key prefix). |
| `orgs` | — | Git-remote patterns the primary profile owns — the **bare** `host/org` or `host/org/repo` (no scheme, no `git@`, no `.git`; a URL is rejected at startup). Empty (default) makes the primary a **catch-all** that matches every repo. File only, no env var. |
| `catch_all` | — | Force the primary to be the catch-all even when it has `orgs`. Effective catch-all = `catch_all` OR empty `orgs`. File only, no env var. |
| `team_key_hex` | `HIPPIUS_MEM_TEAM_KEY_HEX` | 64 hex characters decoding to the 32-byte shared team encryption key (epoch 0). The founder's config and local trial vaults hold it; a member that joined from an invite leaves it unset and loads every key from the wraps addressed to it. 🔒 Redacted in logs. |
| `author_seed_hex` | `HIPPIUS_MEM_AUTHOR_SEED_HEX` | 64 hex characters decoding to this developer's 32-byte sr25519 signing seed. Every op is signed with it (the SS58 identity is derived from it, so there is no separate address to configure), and a domain-separated X25519 encryption key is also derived from it so provisioned machines — including `hippius-mem serve` running without `HIPPIUS_MEM_MNEMONIC` — unwrap rotated team-key epochs automatically. 🔒 Redacted in logs. |
| `founder_ss58` | `HIPPIUS_MEM_FOUNDER_SS58` | SS58 of the team's pinned founder. When set, the founder-consistency check trusts *this* address rather than whichever manifest has the lowest version, closing the genesis-manifest-takeover gap locally. `None` (default) keeps trust-on-genesis (a startup warning is logged). Not a secret. |
| `founder_pq_fingerprint` | `HIPPIUS_MEM_FOUNDER_PQ_FINGERPRINT` | The pinned founder's ML-DSA-65 key fingerprint (64 hex characters), as `team create` and `doctor` print it. Only used with `founder_ss58`: manifests by the founder that are not signed with this ML-DSA key are ignored, and team-key wraps without a hybrid signature are refused. Set it once `doctor` reports the live manifest as hybrid; an older team whose manifests are all classical reads as having no member list until the founder publishes a hybrid one. `team create` and `join --bundle` write it. Not a secret. |
| `anchor_threshold` | `HIPPIUS_MEM_ANCHOR_THRESHOLD` | Ops per anchored Merkle batch (default 16). A batch holds at most 4096 ops; more pending ops are anchored as several batches, lowest Lamport values first. A malformed override is ignored with a warning, keeping the file/default value. |
| `require_signed_anchors` | `HIPPIUS_MEM_REQUIRE_SIGNED_ANCHORS` | Reject **unsigned** (legacy, pre-signing) anchor records on the audit/proof read paths — the opt-in strict phase of anchor-record signing. Default `false` keeps the migration posture. **Enable only once `reconcile`'s `unsigned_anchor_records` gauge reads 0** — the runbook (every member runs `hippius-mem admin resign-anchors`, watch the gauge, then flip) is in [Operating model](#operating-model), and why enabling early converts real detections into silence is in [Security](SECURITY.md#threat-model--honest-limits). Env values are case-insensitive: unset keeps the file value; `1`/`true`/`yes`/`on` turn it on; `0`/`false`/`no`/`off`/empty turn it off; anything else keeps the file value and warns. |
| `update_check` | `HIPPIUS_MEM_UPDATE_CHECK` | Look up the latest hippius-mem release so `status`, `doctor`, `brief` and the dashboard can say a newer one is available. Default `true`. The `serve` daemon makes the lookup at most once a day: one anonymous HTTPS request to GitHub's releases API that carries nothing about the machine, team or notes. Offline, it gives up within 20 seconds, quietly, and is retried an hour later; it never delays the daemon's shutdown. The result is kept in `$XDG_CACHE_HOME/hippius-mem/update-check.json` (else `~/.cache/...`); the commands only read that file and never wait on the network. A long-running process (the daemon, the dashboard) stops showing the notice once its own binary file is replaced, since it can no longer tell what is installed. `self-update --check` refreshes it too. Nothing is installed: agents are told to pass the notice on and not to run `self-update` unasked. `false` stops the lookup and hides the notice (the daemon deletes the file when it starts). Env values: `1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`, case-insensitive; anything else keeps the file value and warns. |
| `auto_init` | `HIPPIUS_MEM_AUTO_INIT` | Provision an **un-provisioned** launch repo automatically at server boot — the standing opt-in behind the boot nudge. Default `false`: boot writes nothing into a repo it finds un-provisioned (no hippius-mem block in `CLAUDE.md`/`AGENTS.md`) and instead nudges — a boot warning plus one line in the MCP handshake instructions — toward `hippius-mem init`. Set it in the config file the **server loads** (the nudge names it; the MCP registration pins `HIPPIUS_MEM_CONFIG` to the user-global XDG config, so a repo-local `hippius-mem.toml` is never read in that flow) or export `HIPPIUS_MEM_AUTO_INIT=1`. When enabled, boot runs the same provisioning `init` performs, behind three guards (Claude-Code-session-only, `$HOME` skip, and an all-files-safe preflight that refuses with zero writes rather than splice into work in progress) — the guards are described in [Install details](#install-details). Env values are case-insensitive: unset keeps the file value; `1`/`true`/`yes`/`on` turn it on; `0`/`false`/`no`/`off`/empty turn it off; anything else keeps the file value and warns. |
| `mcp_redact` | — | Offer the `redact` tool over MCP. Default `true`. `false` removes it from the tool list of the stdio server, the daemon and the stdio proxy, and each refuses a call to it by name; `hippius-mem redact` on the command line still works. Config file only, read when a server starts: restart the daemon after changing it (`hippius-mem install --agent <client>`), or until then it keeps the value it started with (the stdio proxy refuses the call either way). |
| `chain_ws_url` | `HIPPIUS_MEM_CHAIN_WS_URL` | WebSocket URL of a Hippius node. Only honoured when the `chain` feature is compiled in; when set, Merkle roots are anchored on-chain instead of locally. |
| `semantic_embeddings` | `HIPPIUS_MEM_SEMANTIC_EMBEDDINGS` | Rank `recall` with the local dense model instead of the lexical fallback. **Defaults to on in a `--features embeddings` build** and off in a lean build; set `false` to force the lexical fallback. Without the feature a `true` value warns and falls back to lexical. With the feature but no private directory to cache the model in (`HOME` and `XDG_CACHE_HOME` unset or relative, and neither `HF_HOME` nor `FASTEMBED_CACHE_DIR` set), or when `hippius-mem/fastembed` there is a symbolic link, not a directory, or another user's, it also falls back to lexical, warns in the log, and every `recall` carries a `semantic_unavailable` warning. A model file that does not match the digest pinned in the binary is a startup error. |
| `embedding_model` | `HIPPIUS_MEM_EMBEDDING_MODEL` | Which local model semantic recall uses: `bge-small` (default) or `minilm` (`all-MiniLM-L6-v2`). Only under `--features embeddings`; an unknown name is a startup error. A team shares one index checkpoint, which holds one model's vectors: a member on the other model embeds the whole corpus on a cold start that finds it newest, so keep a team on one model. |
| `relevance_floor` | `HIPPIUS_MEM_RELEVANCE_FLOOR` | Override the minimum cosine at which a candidate counts as a match, in `[0.0, 1.0]`. Lower = looser; higher = stricter. Defaults to the model's calibrated floor (MiniLM `0.25`, bge-small `0.51`). |
| `max_epoch` | `HIPPIUS_MEM_MAX_EPOCH` | A floor for the next rotation, and the range of epochs startup tries when it cannot list the bucket (default 0). Startup loads the key of every epoch with a wrap addressed to this member that the founder or recovery key signed, found with one listing, so it needs no edit after a rotation. A malformed override is ignored with a warning. Capped at 1024 (the fallback tries one wrapped key per epoch `0..=max_epoch`); a higher value is rejected at startup. |
| — | `HIPPIUS_MEM_STATE_DIR` | Base directory for this machine's local **state**: `hippius-mem/state/<team>/` holds `head-watermarks.json` (the per-author head high-water marks that back `reconcile`'s `head_regressions`), `confirmed-roster.json` and `admin.lock` (the locally confirmed team roster history and the per-team exclusive lock for founder/admin and `admin share-epoch-keys` commands, separate from the manifest marker and `writer.lock`), plus `writer.lock`, `writer-tip-v3-<bucket>.json` and `writer-tip.json` (the cross-process writer lock that serializes same-machine writers on every backend; this version's tip file, one per bucket (the bucket name, or a local vault's root, not the endpoint URL) with one entry per author key, so two author seeds, or one team name used against two buckets, each keep their own chain, and sessions that reach one bucket through different endpoint URLs (a trailing slash, a host alias, a proxy) share one tip; an author has one entry per endpoint, and a write uses another endpoint's newer entry only after a GET finds that entry's op in its bucket, so two gateways that each hold a bucket of the same name never chain to each other's ops or erase each other's entries (exact where the gateway's GET is read-after-write consistent; an entry whose unconfirmed op has not landed and whose committed op id is unknown is ignored); and the single-tip file hippius-mem 0.7.1 and earlier read, kept current for them during a rollout). A `writer-tip-v2-<location>.json` left by a pre-release 0.8.0 build is not read and can be deleted. Env var only, no TOML field. Unset resolves the first of `XDG_STATE_HOME`, `XDG_DATA_HOME`, `$HOME/.local/share` that is set, so on a default macOS/Linux box the files live under `~/.local/share/hippius-mem/state/`. Deleting a team's `head-watermarks.json` is the documented remedy for the benign regressions in [Security](SECURITY.md#threat-model--honest-limits); it also disables rollback detection until this machine verifies a head again (the lock and tip files are recreated on demand). To clear `confirmed-roster.json` deliberately, use `hippius-mem admin roster reset --yes` rather than editing or deleting it by hand. A state file that is corrupt or was written by a newer release is kept as `<file>.unusable` and a new one is started. |
| — | `HIPPIUS_MEM_CACHE_DIR` | Root of the **disposable** encrypted blob cache (per-team subdirectory). Env var only, no TOML field. Unset uses `$XDG_CACHE_HOME`, else `~/.cache`, under `hippius-mem/<team>`; `off` or an empty value disables caching. Safe to delete — it is rebuilt from the bucket, and unlike the state directory nothing verified is lost with it. Created owner-only (`0700`); when a process starts, and about once an hour while a long-running server writes, the oldest-written entries are removed while the team's cache holds more than 2 GiB. |
| — | `HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT` | Opt out of the `https://`-only requirement on `s3_endpoint`, for a local or dev gateway (e.g. MinIO over http). Env var only. Env values are case-insensitive: only `1`/`true`/`yes`/`on` opt out; unset/empty/`0`/`false`/`no`/`off` keep the requirement, and anything else keeps it and warns. Every load that accepts an `http://` endpoint warns. Note bodies are E2E-encrypted regardless, but over http the object **keys and metadata** (note ids, key epochs, member SS58s) travel in cleartext — do not set this against a production gateway. |
| — | `HIPPIUS_MEM_API_TOKEN` | The bucket owner's hippius-console **API token** (console → Settings → API Token). Env var or `--api-token-file` only — **never stored in the config file**. 🔒 Secret. Used by `mint-token`, `invite`, `team invite` and `team create` to mint S3 sub-tokens; checked before `HIPPIUS_MEM_MNEMONIC`. Accounts created in the console (email or social sign-in) have no recovery phrase the user holds, so this is their only way to mint. |
| — | `HIPPIUS_MEM_MNEMONIC` | The developer's BIP-39 mnemonic. Env var only — **never stored in the config file**. 🔒 Secret. For minting (`mint-token`, `invite`) it works only for a **wallet-created** console account; a Drive phrase or any other wallet's phrase signs in as a different, empty account and the mint fails with "One or more buckets not found" — use `HIPPIUS_MEM_API_TOKEN` instead. Elsewhere it is optional: a second identity, after `author_seed_hex`, for opening epochs wrapped to a mnemonic or matching a member key that was published from one. `join` always publishes the `author_seed_hex` key, so provisioned machines load rotated epochs without the mnemonic in their service units. See [Operating model](#operating-model). |
| — | `HIPPIUS_MEM_RECALL_WINDOW_SECS` | Read by the **hooks**, not the server: how long one `recall` holds the PreToolUse edit-gate open for the session (default 1800 s). Env var only. See [Teams § Using it day to day](TEAMS.md#using-it-day-to-day). |
| — | `HIPPIUS_MEM_NO_DAEMON` | `1` / `true` / `yes` makes bare `hippius-mem` (stdio) boot standalone instead of proxying through the shared `serve` daemon. Env var only. |
| — | `HIPPIUS_MEM_DAEMON_PORT` | Loopback port the stdio proxy probes for the shared daemon (default `17432`). Env var only. |
| — | `HIPPIUS_MEM_HOOKS_BYPASS` | Read by the **hooks**, not the server: `1` bypasses the recall edit-gate for emergencies. Env var only. Use sparingly — the gate is the enforcement half of the recall discipline. |

<details>
<summary><b>Example <code>hippius-mem.toml</code></b></summary>

```toml
bucket = "acme-memory"
access_key_id = "AKID..."
secret = "<s3-sub-token-secret>"
team = "acme"
team_key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
author_seed_hex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
# chain_ws_url = "wss://rpc.hippius.network"   # only with --features chain
# semantic_embeddings = true                    # only with --features embeddings
# embedding_model = "bge-small"                  # default; or "minilm"
# relevance_floor = 0.51                         # override the model's calibrated floor
```

</details>

### Routing memory to multiple teams

One machine often spans both **company** work (shared with teammates) and **personal**
projects (yours alone). hippius-mem keeps them apart by binding **exactly one profile per
repo**, chosen from the repo's git `origin` remote at startup — so each context writes to
its own bucket under its own key, and notes never cross between them.

The two roles a profile plays:

- **Company / team memory** — an org-routed `[[teams]]` profile whose `orgs` match your
  company's git org (e.g. `github.com/acme`). Its bucket is **shared**
  with teammates, so everyone on the team reads and writes the same encrypted memory. On a
  member's machine leave `team_key_hex` out: the key arrives in a wrap from the founder.
  Repos under that org route here.
- **Personal memory** — the **catch-all**: the top-level (primary) profile, which has no
  `orgs`. Every repo that matches no company profile — side projects, forks, client repos,
  a repo with no remote — lands here, under **your own** bucket and key. Nothing here is
  shared; it is private to you (though you can use the same personal profile across your own
  machines by reusing its `team_key_hex`).

So a typical setup is *personal as the catch-all, company as an org-routed team* — exactly
the example below. Add `[[teams]]` blocks, each a **self-contained profile** with its own
bucket, sub-token, key, and seed. A repo routes to the **first** profile whose `orgs` match
its remote; a repo matching none falls to the personal catch-all; a repo matching none with
**no** catch-all gets **no memory** for that session (the tools say why — nothing leaks into
a team).

```toml
# ~/.config/hippius-mem/hippius-mem.toml

# PERSONAL (private) — the primary/top-level profile. With no `orgs` it is the
# catch-all, so unmatched repos (and repos with no git remote) land here, under your
# own bucket and key. Not shared with anyone.
team = "personal"
bucket = "alice-personal-mem"
access_key_id = "AKID..."
secret = "<secret>"
team_key_hex = "…64 hex…"
author_seed_hex = "…64 hex…"

# COMPANY (shared) — repos under this org route here; the bucket + team_key_hex are
# shared with teammates, so the whole team reads/writes the same memory.
[[teams]]
name = "acme"                      # also the note namespace (object-key prefix)
orgs = ["github.com/acme"]         # repos under this org route here
bucket = "acme-memory"
access_key_id = "AKID..."
secret = "<secret>"
team_key_hex = "…64 hex…"
author_seed_hex = "…64 hex…"

[[teams]]
name = "clientx"
orgs = ["github.com/clientx"]
bucket = "clientx-memory"
access_key_id = "AKID..."
secret = "<secret>"
team_key_hex = "…64 hex…"
author_seed_hex = "…64 hex…"
```

- **Team commands route the same way.** `invite`, `join`, `provision`, `publish-membership`,
  `members`, `rotate`, `remove`, `recover` and the `admin` commands act on the profile the
  current directory's git remote routes to, as `doctor` and the server do: run them from a
  checkout of that team's repository (`invite` also accepts `--team <profile>` to select a
  configured profile explicitly from anywhere).
- **`name` is the note namespace** (the object-key prefix). A flat config's namespace is its
  `team` value, so upgrading a flat config to `[[teams]]` leaves existing notes in place.
- **`orgs`** entries are the **bare** `host/org` (a whole org) or `host/org/repo` (one repo),
  matched against the repo's normalized `origin` remote — the scp (`git@host:org/repo.git`),
  https, and `ssh://` URL forms all fold to `host/org/repo`. Write the bare form, **not** a
  URL or clone address:

  | ✅ correct | ❌ wrong |
  |-----------|---------|
  | `github.com/thenervelab` | `https://github.com/thenervelab` (has a scheme) |
  | `github.com/acme/app` | `git@github.com:acme/app.git` (userinfo + `.git`) |
  | `gitlab.example.com/grp/sub` | `github.com` (missing the org) |

  A pattern carrying a scheme, `git@`, a `.git` suffix, a `:port` on the host, an empty
  segment (leading or doubled `/`), a sub-2-character host, or the wrong number of
  `/`-segments matches **no** remote, so its repos would silently fall through to the
  catch-all. The loader mirrors the resolver's own remote normalization and rejects such a
  pattern at startup (`org pattern … is malformed`), naming the bare form to use — it no
  longer misroutes silently.
- **At most one catch-all.** A profile with empty `orgs` (or `catch_all = true`) is the
  catch-all; configuring two is a startup error.
- **Backward compatible.** A flat config with no `orgs` and no `[[teams]]` is a single
  catch-all profile — identical to previous behavior.
- **Add a profile later.** The example above is what a fresh install writes when you answer
  its prompts, but you can append a company `[[teams]]` profile to an existing config at any
  time with `sh scripts/install.sh --add-team` — no need to hand-edit (see
  [Install](../README.md#install)).

> [!NOTE]
> **`HIPPIUS_MEM_*` env overrides apply only to the primary (top-level) profile**, not to
> `[[teams]]` blocks — an env var is single-valued. Configure additional profiles in the
> file.

> [!IMPORTANT]
> **The team key is a shared secret.** `team_key_hex` is a 64-hex-character (32-byte)
> secret shared by every team member. All notes are encrypted under it, so any member
> can decrypt any member's notes — **guard it like a password.** Only the founder's config
> holds it. Invites do not carry it: the founder wraps every epoch key to each member's
> published member key (hybrid X25519 + ML-KEM-768 when the member published one), a
> member loads them from its wraps at startup, and it is pending until the founder has
> provisioned it. Rotation wraps a new epoch to the current members only. See
> [Phase 3](SECURITY.md#phase-3--identity-teams-and-key-distribution).

**Getting an S3 sub-token.** The `access_key_id` / `secret` pair is a Hippius
object-store sub-token scoped to the team bucket. A sub-token can only be minted by the
account that **owns** the bucket, so the **founder** (bucket owner) mints them: in
hippius-console (S3 → Sub Tokens), or with `hippius-mem mint-token` / `team invite`, which
call `POST /api/objectstore/sub-tokens/` with `Authorization: Token <console API token>`
(console → Settings → API Token) and get back `{ access_key_id, secret }` with
`read`/`write` actions on the bucket. A wallet-created account can authenticate with its
recovery phrase instead; hippius-mem then runs the console's challenge/verify sign-in to
obtain the same token. Mint one per developer and hand each out — every
developer then holds their own sub-token, but the founder's account owns all of them.

## Operating model

What is driveable from the shipped binary versus what is still only a library call,
stated plainly.

<details open>
<summary><b>✅ Wired into the binary</b></summary>

- **The MCP server** — the twelve memory tools, the default mode (no subcommand). On
  startup it syncs the index from the op-log and best-effort bootstraps the epoch
  key-ring. On a **local trial vault**, concurrent sessions follow an
  N-reader-1-writer rule: the first live session takes the vault's write role
  (an exclusive advisory `flock`) and keeps full read-write; every later
  concurrent session boots successfully in **read-only** mode — `recall` / `get`
  / `history` / `reconcile` / `refresh` work, while `remember` / `edit` /
  `forget` / `redact` / `link` refuse in-band with a message naming the
  write-locked profile. Read-only is not for life: every write attempt
  re-contests the freed role, so once the writing session exits, the next
  write in a surviving session silently takes the role and succeeds — no
  restart needed. "Read-only" scopes **op-log appends** only: every session,
  reader included, still writes concurrency-safe snapshot-checkpoint objects
  (`{team}/_snapshots/`) to the vault on each sync; the guaranteed invariant
  is *at most one op-log appender*. Every session, reader or writer, also
  holds a shared liveness lock so `upgrade` can tell the vault is in use.
  Both locks are OS advisory `flock`s released the moment a process exits, so
  a crashed session can never leave a stale lock behind.
- **`status [--json]`** — read-only, secret-free inspection of the current machine and
  working directory: binary version and compiled Cargo features (`embeddings`, `dashboard`,
  `http_mcp`, `console`), config path/validity, configured team profiles (with role,
  `author_ss58`, `orgs`), every supported coding agent's `detected` / `wired` / transport
  state, current git repository status (with any URL credentials stripped from `origin_url`,
  whether cwd is the `hippius-mem` vendor checkout, and whether mandates/hooks/`jq` are
  present), and prioritized `next_steps` commands. Always available (no feature gate).
- **`setup [--web | --solo [--team <name>] | --invite <path|->] [--orgs <host/org,...>] [--agent <list> | --all-detected] [--init] [--port <n>] [--no-open] [--json]`** —
  unified guided onboarding entry point for humans and coding agents:
  - `--web`: launches the local loopback dashboard (`127.0.0.1`) in setup handoff mode
    (works even before any `hippius-mem.toml` exists), lets the human enter mnemonics, S3
    credentials, or invite tokens directly in their browser so secrets never enter agent
    chat, argv, or shell history, waits until they click **Finish & Return to CLI**, and
    emits a secret-free outcome (optionally wiring agents via `--agent` / `--all-detected`
    and provisioning the repo via `--init`).
  - `--solo`: quiet local trial vault creation (reusing `quickstart`'s core) with pure
    JSON output when `--json` is set.
  - `--invite <path|->`: joins a team from either a compact single-line `hmem1:...` token
    or a legacy TOML invite bundle (refuses raw secret tokens passed directly on argv).
  - With no mode flag on a TTY, runs an interactive setup menu.
- **`team <subcommand>`** — unified, `--json`-capable team and member lifecycle CLI
  (all legacy top-level commands remain supported):
  - `team list [--json]`: list all configured team profiles, storage backends, org routing,
    and founder/member roles.
  - `team create|found --name <team> --bucket <bucket> [--orgs <host/org,...>] [--endpoint <url>] [--access-key-id <id> [--secret-file <path>] | --api-token-file <path> | --mnemonic-file <path>] [--founder-label <name>] [--no-probe] [--json]`:
    one-command team founding — preflight-validates the candidate config before minting a
    sub-token, generates `team_key_hex` + `author_seed_hex`, pins `founder_ss58`, writes the
    `0600` config, probes the created profile (rolling back on probe failure), and publishes
    the founder's member key + key check.
  - `team join [--bundle [<path|->]] [--orgs <host/org,...>] [--agent <list> | --all-detected] [--init] [--json]`:
    join via compact `hmem1:...` token or legacy TOML bundle.
  - `team invite [--name <label>] [--team <profile>] [--format compact|toml] [--out <path>] [--expires <days>d|never] [--token-expires <days>d] [--allow-unpinned] [--api-token-file <path> | --mnemonic-file <path>] [--json]`
    (`console` feature): mint a per-teammate S3 sub-token and emit a compact one-line
    `hmem1:...` token by default (or legacy TOML with `--format toml`). The sub-token
    becomes the joiner's credential. It is requested limited to the team's prefix, which
    the gateway may not enforce, so treat it as reaching the whole bucket. It does not
    expire unless `--token-expires <days>d` (at most 365) is passed, after which the member
    loses bucket access. A new invite does not restore it (`join` refuses an existing
    profile): the founder mints a replacement with `mint-token --bucket <bucket> --out
    <file>`, and the member replaces `access_key_id` and `secret` in the team's profile
    with it and runs `doctor`. `--expires` (default 14 days, at most
    365; `never` for none) is an advisory join deadline checked by the joiner's clock; see
    [SECURITY.md](SECURITY.md). A profile that pins no `founder_ss58` is refused unless
    `--allow-unpinned`. The invite safety code and the values it covers (team, bucket,
    gateway, founder pin, fingerprint, access key id, join deadline, credential expiry,
    max epoch) are printed to stderr to compare with the joiner, all 24 digits; `--json` adds `join_by`, `credential_expires_at` and
    `safety_code`. Passing `--out <path>`
    writes the invite to a new `0600` file (refusing existing files and dangling symlinks)
    so the secret stays off stdout/chat; `--json` requires `--out`. Records pending invite
    metadata (`token_label`, `access_key_id`) in local `<state_dir>/<team>/member-labels.json`.
  - `team members [--team <profile>] [--json]`: inspect the live roster with human-friendly
    labels, roles, confirmation status, roster code, security warnings, and pending invites.
  - `team add-member <ss58> [--name <label>] [--team <profile>] [--roster-code <code|none>] [--close-team] [--carry-lifecycle [--exclude-note <mem_id>]... | --no-carry] [--no-provision] [--json]`:
    incrementally add ONE member to the roster and automatically provision wrapped epoch keys
    (refuses to close an open team silently unless `--close-team` is explicitly passed).
  - `team remove-member <name-or-ss58> [--team <profile>] [--roster-code <code|none>] [--carry-lifecycle [--exclude-note <mem_id>]... | --no-carry] [--json]`:
    resolve a member by human label or SS58, shrink membership, rotate the team key, clear
    the stale local label, and list every sub-token that may be the member's (the one
    linked to them on this machine and each pending invite with their name; `--json`:
    `revocation_candidates`) so the founder can check each in Hippius Console. The lifecycle flags are
    those of `remove`; hides that could not be carried are listed (`failed_carries` with
    `--json`) and the command exits non-zero after printing the result.
  - `team label <ss58> <name> [--team <profile>] [--json]`: assign or update a local
    human-friendly display name in `<state_dir>/<team>/member-labels.json` (public metadata
    only — never stores secrets).
  - `team route <team> (--orgs <host/org,...> | --catch-all) [--json]`: update a profile's
    git-remote org routing without hand-editing `0600` TOML.
- **`quickstart [--team <name>] [--no-wire]` / `upgrade`** — the solo-trial lifecycle.
  `quickstart` writes a local (no-gateway) trial-vault config, probes it with `doctor`,
  and wires Claude Code (unless `--no-wire`); it refuses if a config already exists.
  `upgrade --bucket <name> --access-key-id <id> [--team <name>] [--endpoint <url>]` flips
  that trial vault to a paid Hippius S3 bucket — probes the destination, copies every
  object, then rewrites the config to `storage = "s3"` (the S3 secret is prompted on the
  terminal or read from stdin, never argv). `upgrade` refuses while **any** live
  session — the writer, a read-only one, or an open dashboard — is still bound
  to the trial vault (close every running Claude Code session using it first),
  and holds the vault's locks for the whole migration so no session can bind
  mid-copy. That refusal guarantee is provided by the `upgrade` **binary you
  run**, so it holds when that binary is the same version as (or newer than)
  every live session's: an older `upgrade` binary predates the liveness lock,
  cannot see read-only sessions or dashboards, and would migrate under them —
  so upgrade the binary first and always run `upgrade` from the newest
  installed one. See [Install](../README.md#install).
- **`init` / `install`** — provision agents so they obey the team-memory
  rules automatically. `init` writes the mandates block, the six hooks, and the
  `.gitignore` lines into the current repo (and removes any stale project `.mcp.json`
  entry — the server is registered global-only). `init` does not write `~/.claude.json`.
  `init --no-hooks` skips the hooks, and `--uninstall` removes from this repo (`init`) or the
  selected clients (`install`) what the command wrote. A git-tracked, unmodified instruction
  file is regenerated only with `--allow-overwrite-tracked`.
  `install` requires `--agent` (`claude`, `claude-desktop`, `grok`, `codex`,
  `gemini`, `hermes`, `openclaw`, `cursor`, `windsurf`, `antigravity`, `agy`
  [alias `antigravity-cli`], `opencode`, `vscode` [alias `copilot`], `zed`,
  `cline`, `roo` [alias `roo-code`], `amp`, `kiro`) or
  `--all-detected`: user-global `~/.claude/CLAUDE.md` + `~/.claude.json`, plus
  every other supported client whose config directory already exists. Hermes is
  a memory-provider plugin (`--agent hermes`); `--hermes-home <path>`,
  `--hermes-profile <name>` or `--hermes-all-profiles` choose which Hermes homes get it.
  On each boot the server also refreshes the committed `CLAUDE.md` block when Claude
  Code is the active agent (best-effort). See [Install](../README.md#install) and
  [Agent support](AGENTS-SUPPORT.md).
- **`mint-token` / `invite`** — `mint-token --bucket <name>` mints a per-developer S3 sub-token as the
  bucket owner; `invite [--name <label>] [--team <profile>] [--compact] [--out <path>] [--expires <days>d|never] [--token-expires <days>d] [--allow-unpinned] [--api-token-file <path> | --mnemonic-file <path>]`
  mints one **and** emits the paste-ready invite bundle (`--compact` emits the single-line
  `hmem1:<base64>` token; `--out <path>` writes it to a new `0600` file so secrets stay off
  stdout; `--expires` sets how long the invite can be joined with, `--token-expires` how long
  its sub-token works, and `--allow-unpinned` permits an invite with no founder pin) that a
  teammate consumes with `setup --invite`, `team join --bundle`, or legacy
  `join --bundle` (see [Add a teammate](TEAMS.md#add-a-teammate-runbook)). Both only compiled
  with the `console` feature. Both sign in with the owner's console API token (`--api-token-file`
  or `HIPPIUS_MEM_API_TOKEN`; console → Settings → API Token), or for a wallet-created account
  its recovery phrase (`--mnemonic-file` or `HIPPIUS_MEM_MNEMONIC`). The two file flags are
  mutually exclusive; without either, `HIPPIUS_MEM_API_TOKEN` wins over `HIPPIUS_MEM_MNEMONIC`,
  and on a terminal a phrase taken from `HIPPIUS_MEM_MNEMONIC` is confirmed first (the prompt
  names the account it signs in as; paste an API token to use that instead). With no credential
  at all, a hidden prompt accepts either. `HIPPIUS_MEM_CONSOLE_URL` overrides the console base
  URL they talk to (default `https://api.hippius.com`). Because the API token grants full access
  to the account, it is only ever sent to the default URL or a loopback mock: any other
  `HIPPIUS_MEM_CONSOLE_URL` is refused unless `HIPPIUS_MEM_ALLOW_CUSTOM_CONSOLE_URL=1` is also
  set, which prints the host it is sent to. The same applies to a recovery phrase, and a
  plain `http` URL is refused off loopback even with the opt-in.
- **`dashboard [--setup] [--port <n>] [--no-open]`** — serves the loopback, token-gated
  local UI (**Notes** | **Team** | **Setup**) and opens your browser at it (`--no-open`
  suppresses that; a headless/SSH environment auto-skips it). Boots even with **no
  `hippius-mem.toml` yet** (opening straight into the Setup Wizard; `--setup` opens Setup
  even when configured) and live-reloads config after browser setup. Opening a local
  trial vault registers the dashboard as a live session on it (the shared
  liveness lock, held while the vault stays open), so `upgrade` refuses to
  migrate underneath it; a vault already mid-migration refuses to open (409)
  until the upgrade finishes. Only compiled with the
  `dashboard` feature. See [Dashboard](#dashboard).
- **`publish-membership --members <ss58,...> [--roster-code <code|none>]`** — publishes a
  founder-signed team manifest to close membership. Like `provision`, `rotate`, `remove`,
  `recover`, and `admin share-epoch-keys`, it requires this machine's confirmed roster history
  (`confirmed-roster.json`) unless this is first-time setup (the team has no objects under
  `_manifest/` and none under `_keys/`) or `--roster-code <code|none>` is passed matching the
  strictly elected tip. When it drops a member whose hides a note depends on, it needs
  `--carry-lifecycle [--exclude-note <mem_id>]...` or `--no-carry`, as `remove` below does.
- **`join [--replace-key | --bundle [<path|->] [--orgs <host/org,...>]]` / `provision [--no-recovery | --rotate-recovery [--force]] [--require-hybrid] [--accept-rekey <ss58>]... [--retire-v2 | --retire-classical] [--roster-code <code|none>]` / `members`** — the
  onboarding flow. `--require-hybrid` refuses, before any write, to seal an X25519-only wrap
  to a member that has published no ML-KEM-768 key (see SECURITY.md, "Hybrid post-quantum
  wraps"); without it, such a member is skipped with a warning when the team manifest has an
  ML-DSA signature. `--retire-classical` stops every reader from accepting a key wrap or rekey
  record with no ML-DSA signature (see
  [Retire classical-only signatures](TEAMS.md#retire-classical-only-signatures)). `join --bundle` consumes a founder's invite bundle, writing the local
  config (a fresh machine's primary profile, or an org-routed `[[teams]]` profile on an
  existing config with `--orgs`); a conflicting profile name or `s3_endpoint` is refused with
  guidance, never silently overwritten. Easiest path: run
  `hippius-mem join --bundle` with no path, PASTE the bundle at the prompt, then press
  Ctrl-D on an empty line to finish; with
  stdin piped instead of a terminal, no-path `--bundle` reads to EOF exactly like
  `--bundle -`. Bare `join` publishes this machine's signed member key derived from
  `author_seed_hex` when no verified member key is published yet, or keeps an existing
  published key that matches `author_seed_hex` or `HIPPIUS_MEM_MNEMONIC` (when set)
  without rewriting it. If a different key is already published, bare `join` refuses
  before any write unless `--replace-key` is explicitly passed (`--replace-key` is valid
  on bare `join` only and is refused with `--bundle`; `join --bundle` and `upgrade` never
  replace a different published key). Passing `--replace-key` overwrites the published
  member key with `author_seed_hex` and, when the team manifest commits to the member's
  previous keys, signs that the new keys replace them. No team key is wrapped to the new
  key until the founder compares its fingerprint with the member and runs
  `hippius-mem provision --accept-rekey <ss58>`, which also rewraps the epochs the founder
  holds to it (see [TEAMS.md](TEAMS.md#a-member-replaces-their-keys)). On a team whose
  manifest commits to no keys for the member, epochs already wrapped to the old key stay
  unreadable without the old mnemonic or seed until the founder runs `hippius-mem rotate`.
  The founder runs
  `provision` to wrap every epoch key it holds (the founding key, and each rotated epoch
  its `author_seed_hex` or `HIPPIUS_MEM_MNEMONIC` loads) to every published,
  manifest-authorized member key, so a member
  who joins after a rotation reads the older epochs too. Only the founder (or the manifest's recovery key) may run it: anyone else is
  refused before anything is written, because readers refuse a wrap they signed. Ordinary
  `provision` never replaces a wrap a reader accepts, so a re-run writes only the missing
  wraps (the exceptions, each only when the epoch's key check proves the key: a wrap in an
  older format, and a wrap sealed to keys a member replaced with an accepted re-key); it also names a first recovery key when none is active and preserves an existing
  recovery key on re-runs (`--no-recovery` skips recovery-key handling). Passing
  `--rotate-recovery` replaces an existing recovery key: BEFORE publishing the new recovery
  key, it audits live members' wraps signed by the retiring recovery key, verifies each
  epoch's held key (against the founder's wrap and/or published key check) and each
  recipient's published member key, verifies that for every migrated epoch other than epoch 0
  the founder has a usable wrap of its own, seals and verifies founder-signed replacements in
  memory, writes founder slots first with a pre-write check and read-back verification, and
  before publishing the new manifest re-checks the live manifest, re-audits recovery-signed
  wraps, and re-reads every planned replacement slot and relied-on existing founder-signed
  founder wrap. Because the retiring recovery key stays active throughout the migration,
  founder and member wraps covered by those checks stay readable if the command stops between
  steps (subject to the non-atomic storage windows documented in `docs/SECURITY.md`), and
  re-running `provision --rotate-recovery` finishes the job. A failure after the
  first write stops the command before the new key is published; some wraps may already have
  been replaced. If any check made before the first write fails, `--rotate-recovery` refuses
  without writing anything and lists every affected epoch, member, and reason: if the founder has no accepted wrap of its own for a migrated epoch other than
  epoch 0 (for example, when holding the key only through a member's key share), run
  `hippius-mem provision --no-recovery` first to write the founder's wrap and then run
  `provision --rotate-recovery` again; if the founder's slot already holds an accepted
  founder-signed wrap that none of the supplied identities can open, configure the matching
  founder seed or `HIPPIUS_MEM_MNEMONIC` (ordinary `provision` does not replace an accepted
  wrap); if the held key does not match the team's published key check, compare
  `hippius-mem doctor` on a trusted machine before changing anything. Passing `--force`
  (valid only together with `--rotate-recovery`) prints a pre-write warning before any write,
  skips slots whose key or member key cannot be verified without writing to them, still
  migrates verified member slots in an epoch where only the founder-wrap check failed (without
  writing the founder's slot, warning that the founder may need a member to share that key
  again), and publishes the new recovery key; once published, skipped recovery-signed wraps
  stop being accepted and a later `provision` may replace them. `--force` never bypasses
  authorization failures, storage errors, read-back failures, pre-publish slot verification
  failures, or concurrent slot/manifest changes. If the command keeps stopping because bucket
  objects change during migration, stop other clients that may be writing, revoke any
  credential you no longer trust, and run the command again. A wrap does not
  record the x25519 key it is sealed to, so a member (the founder included) who re-keys with
  `join --replace-key` cannot read the epochs already wrapped to the old key without the old
  mnemonic or seed; only epochs minted afterwards via `rotate` reach the new key. `members` prints the founder-signed membership (one SS58 per line, or a note
  that the team is open).
- **`recover [--force] [--roster-code <code|none>]`** — the founder-key-loss escape hatch:
  rotate the founder identity itself through the team's published recovery key (the seed is
  prompted on the terminal or read from stdin, never accepted via argv). On a team that has
  not rotated past epoch 0, it publishes the recovery manifest directly. On a rotated team,
  BEFORE publishing the new manifest it:
  1. Audits live members' accepted wraps at epochs above 0, verifies each held epoch key and
     member key, and plans recovery-key-signed replacements for every live member that holds
     an accepted wrap at that epoch (plus the new founder). Without `--force`, any unverified
     or missing old-epoch key, contradiction, or unusable old-epoch recipient stops before the
     first write. `--force` skips ONLY those old-epoch issues (warning before any write that
     notes sealed under skipped epochs may become unreadable).
  2. Always mints a brand-new epoch signed by the recovery key (the new founder) using the
     claim-first rotation order, publishes the new founder's member key if missing, publishes
     the new epoch's key check, and wraps the new epoch for every live member with a usable
     member key (plus the new founder). Every live member holding
     an accepted wrap at any epoch above 0 must have a usable key; `--force` never skips
     this.
  3. Verifies every planned replacement and the new epoch against both the live and planned
     manifests, writes in a fixed order without deleting any wrap, re-checks the roster,
     slots, and planned manifest's elected epoch before publishing, and checks the elected
     epoch again after publishing.
  If a team was previously recovered with an older version and its confirmed history on this
  machine shows wraps signed by an earlier provisioner above the newest accepted epoch,
  guarded publishing/provisioning commands (except `rotate` and `recover`) stop before
  writing and ask for `hippius-mem rotate` first. `admin roster show` and `doctor` warn read-only when they can
  tell.
- **`report [--since <7d|Nd|Nw>] [--json]`** — renders the team ROI digest to stdout: reused notes
  (all-time), then windowed activity (default window 7d). Unlike `brief`, a real error
  (bad config, unbuildable store) is not silenced. `--json` prints the same report as JSON.
- **`gc [--dry-run] [--grace-hours N] [--json]`** — reclaims orphaned note-ciphertext blobs left by
  a cancelled or crashed write (default grace 24h; a real sweep refuses less than 2h). Administrative — run by an operator or
  cron, not on every session start. A write that failed with "may not be stored yet" keeps
  an unreferenced blob until the next write on that machine completes it; if `gc` reclaims
  that blob first, the next write drops the unconfirmed write instead, and it is lost. Fails closed while any author's op-log chain is
  quarantined (a partial referenced set could reap live notes); a persistent quarantine
  is remediated with `admin quarantine` below. `--json` also prints the counts to stdout as
  JSON, with or without `--dry-run`.
- **`profile [--json]`** — times each phase of a cold session start against the bound team's
  real bucket and prints a table: store build (config, keys, embedding model), the
  refresh probe, op-log read + verify, checkpoint load, cold sync, re-sync, and recall.
  Each row splits wall time from time spent inside S3 calls, with LIST/GET counts and
  bytes fetched. The gateway is wrapped read-only under the local cache, so the command
  never writes to the bucket. For the offline, per-phase CPU cost over a synthetic
  5,000-note corpus, run `cargo bench -p hippius-mem-core --bench sync_phases`. `--json`
  prints one object per phase, with times in microseconds.
- **`eval [--sample N] [--json]`** — measures recall quality on the bound team's real vault,
  through the same read-only layer. For a sample of notes (default 200) it takes a
  sentence from the body that does not restate the summary (bodies are not indexed) and
  records where recall ranks that note: rank 1, top 5, top 12, not returned, and mean
  reciprocal rank. It then runs a fixed set of off-topic queries and prints how many
  pointers they return, how many of those count as strong matches, and the relevance of
  the best one beside a found note's. It needs no
  labels. Read it as a comparison between two runs on the same vault, not as an absolute
  score: a body sentence shares its author's vocabulary with the summary, so it flatters
  the ranker. Run it before and after any change to ranking constants. `--json` prints the
  counts instead of percentages; neither form prints note text.
- **`recall <text>`, `get <mem_id>...`, `remember --type <t> --summary <s>`, `call <tool>
  [<json> | -]`** — the memory tools from a command line, for scripts, hooks and agents
  without an MCP client. Each sends one request to the shared HTTP daemon's
  bearer-protected `POST /call/{tool}` route, which runs the same tool an MCP call runs,
  and prints the JSON result. `call` reaches all twelve tools with raw JSON arguments.
  `recall` takes `--k <n>` (how many pointers to return), `--type`, `--tag`, `--author`,
  `--since` and `--until`; `remember` takes a repeatable `--tag <tag>`, and `--force` to
  store a near-duplicate. `get` with
  several ids exits with an error, after printing what it read, when one could not be read
  or did not fit in the answer. `recall` and `remember` take `--repo`, defaulting to the
  repository of the current directory (`--repo global` for team-wide). Outside a
  repository, both require `--repo`. `remember` reads the body from stdin when `--body` is omitted or `-`, and refuses an empty one. An argument starting with `--`
  that is not a flag is an error; put `--` before text that starts with dashes. A failed
  tool prints its message to stderr and exits non-zero. On the route itself, a failed
  call answers `409` when the write was refused because its target changed since it was
  read (`expected_version`) or already exists (`taste` `create_only`, or a `taste` `set` without `expected_version`), and `422` for any
  other failure, such as bad input. The answer is the message as text, or with
  `?errors=json` an object with its `code` and `message`. The daemon runs each call to
  completion even if the command stops waiting.
  They never build a store: a second writer under the same identity can fork the op
  chain on an S3 vault, so with no daemon they fail and say so. All take `--port`,
  `--token-file` and `--team <name>` (which of the daemon's vaults to use).
- **`garden [--json]`** — lists what in the vault needs a person's attention, from the
  converged index (summaries and tags only): notes per scope (`global` is the team-wide
  pool every repository reads), notes another live note supersedes or duplicates,
  pairs a `contradicts` link joins while neither note is replaced, pairs in one scope whose summaries share at least 80% of their words (tags are not
  counted; a pair with different summaries that share only words common in the scope
  can be missed), and notes
  that nobody changed or reused for two recency half-lives of their type. Each list
  shows at most 20 entries beside its full count. It writes nothing to the bucket (the
  store is built over the same read-only layer as `eval`): forgetting, linking or moving
  a note is still a person's or an agent's call. It builds a store and syncs it, so it
  takes about as long as a cold start.
- **`hook <run|supports|list> [<name>]`** — runs a hook that ships inside the binary.
  The shims `init` writes into `.claude/hooks/` call `hook run <name>` with the hook's
  stdin and `HIPPIUS_MEM_HOOK_REPO_ROOT` set to their repository; the binary runs the
  embedded script with `bash` and exits with its status. `hook supports <name>` exits 0
  when the binary has that hook (a shim asks before relying on it, and lets the session
  go on when the binary is older; the session-brief shim then tells the agent to have
  the user upgrade). `hook list` prints the names. A session-start hook first brings its
  repository up to the binary: it refreshes the mandates blocks, replaces unedited full
  hook scripts from 0.12.0 or earlier with shims, and installs hooks added since the
  set the repository was offered. A script or shim someone edited is left as it is, and
  a hook someone removed stays removed. The full scripts of earlier releases trigger
  the same upgrade when they call this binary: `brief` at session start, `path-notes`
  and `taste for-file` on an edit.
- **`verify-history <file | ->`** — checks the anchor proofs in a saved `history` result
  (`hippius-mem call history '{"id":"mem_..."}' > note.json`), offline: no config, key
  or network. For each op it recomputes the Merkle path from the op's hash to the root
  in its proof, and exits non-zero if any proof fails or if no op carries a proof at
  all. A valid proof covers the op hash only: the op id, kind and author printed beside
  it are labels from the file, which a `history` result gives no way to check. It shows
  the op is included under that root. For a root anchored on-chain the output names the block and
  extrinsic to compare it with; for a locally recorded root it says the check is
  internal consistency only. It also prints which key's anchor record backed each
  proof and flags one that is not the op's author (an author anchors only its own ops),
  likewise a label from the file; a record that names the op's author may still be an
  unsigned one anyone could write, unless the team runs with `require_signed_anchors`. It does not contact a chain and does not check signatures.
- **`self-update [--check [--json] | --rollback | --version <x.y.z> [--allow-downgrade]]`** —
  replaces this binary with a signed release; it never runs by itself. It only
  replaces a prebuilt binary that an installer placed (`~/.local/bin` or
  `$HIPPIUS_MEM_BIN_DIR`): under Homebrew it prints `brew upgrade
  thenervelab/tap/hippius-mem`, in `$CARGO_HOME/bin` (a source install) it says to re-run
  the installer, with `--from-source` for the unreleased `main` branch (or `sh scripts/install.sh --update` in a local
  clone), and in a Cargo `target/` directory it refuses. `--check --json` prints
  `installed`, `binary`, `latest`, `release_url`, `update_available` and `how_to_update`
  (`null` when there is nothing newer).
  It downloads `checksums.txt`, `checksums.txt.sig` and this platform's archive
  with `curl`, and refuses the release unless the ML-DSA-87 signature verifies
  under a release key compiled into the binary and the archive matches the signed
  SHA-256 (see [Releasing § Release signing](RELEASING.md#5-release-signing)).
  Releases before 0.12.0 are unsigned and are refused. Only then does `tar` unpack
  the binary from those verified bytes (into a private, randomly named scratch
  directory), and it must run and report the release's version within a minute. It replaces the binary
  with one rename, keeps the old one as `hippius-mem.previous`, restarts the
  `serve` daemon if it was running (a stopped one stays stopped), and runs
  `doctor --offline`. If the restart fails, or doctor fails (or does not finish within a
  minute) where the old binary passed it, the old binary goes back; if the daemon does not
  restart after that either, the error says it may be down.
  `--check` prints the installed and latest versions and writes nothing next to the binary
  (it does record the latest version for the update notice, see `update_check`);
  `--rollback` swaps `hippius-mem.previous` back in (run it again to undo);
  `--version` installs a given release, older ones only with `--allow-downgrade`.
  Prints the release's **Upgrading** notes and link when it is done. The notes come
  from the GitHub release page and are not covered by the signature: they are
  printed indented under a line saying so, with control characters removed, and
  the link is built from the version. When GitHub's API rate-limits the lookup,
  the latest version is read from the `releases/latest` redirect instead (no notes
  then).
- **`path-notes --repo-root <dir> --file <path> [--port <n>] [--token-file <path>]`** — prints the notes tied
  to one file by a `path:<file or directory>` tag, for the edit hook to inject (see
  [Teams § Using it day to day](TEAMS.md)). The repository name comes from the git
  remote of `--repo-root`. It asks the shared HTTP daemon's bearer-protected
  `/path-notes` route and never builds a store, so it answers in milliseconds. It exits
  0 when the question was answered (with notes or none) and non-zero when the daemon
  could not be asked (not running, still syncing, no or wrong token), so the hook asks
  again on the next edit. It looks for the daemon on the default port and for its token
  in the file `HIPPIUS_MEM_TOKEN_FILE` names, else beside the config `HIPPIUS_MEM_CONFIG`
  names (or the default config); `serve` picks its token file the same way. For a daemon
  started with another `--port` or `--token-file`, pass the same `--port` and
  `--token-file`; the edit hook passes neither flag, so for it export
  `HIPPIUS_MEM_TOKEN_FILE` where both the daemon and the agent run. `recall`, `get`,
  `remember` and `call` take both flags too. Builds without `http-mcp` accept the command
  and print nothing.
- **`taste <list|get|append|remove|set|consolidate|proposals|accept|deny|repudiate|adopt|for-file|import|check>`** — the `taste`
  tool from a command line, through the shared HTTP daemon like `call`: `taste list
  [--repo <name>]`, `taste get [<topic>] [--file <path>]`, `taste append <topic>
  [--section <heading>] [--summary <text>] [--rationale <text>] <rule...>`, `taste remove <topic> <rule...>`,
  and `taste set <topic> [--body <text> | -]` (body from stdin when omitted; replacing an existing profile requires
  `--expected-version <version>` from `taste get`). `taste consolidate <topic> [--repo <name>]`
  prints the read-only consolidation report for one profile (default `global`). Writes
  default to `--repo global`; reads include the current repository's overrides. Run by
  anyone but the team owner, a write is filed as a proposal and prints `proposed` (or `seconded` /
  `already_proposed` when an identical proposal is pending). Every subcommand takes
  `--port`, `--token-file` and `--team`; `hippius-mem taste --help` lists each one's full
  flags.
  `taste proposals` lists pending proposals, each with the `version` the owner reviews, and
  recent decisions; the owner decides one with `taste accept <id> --expected-version <version>
  [--rule <text>]` or `taste deny <id> --expected-version <version> --reason <text>` (a
  proposal that changed since it was listed is refused: list again; `--rule` picks one change
  of a direct write that holds several). The owner bounds founders'
  taste with `taste repudiate [--founder <ss58>]` (stop counting what a former founder,
  or every unbounded one, signs from now on) and `taste adopt --founder <ss58>` (count
  what a predecessor key signed so far on a machine pinned to the new founder), each with
  `--through <op hash>` to name the last op of that key's chain that counts; both
  print the tool's JSON with `former_founders`. `--personal` addresses your own
  taste instead (`taste append rust --personal <rule...>`: saved on this machine at once,
  nothing proposed; `set` needs `--expected-version` to replace a profile, as for the
  team's); `--team-only` leaves personal profiles out of `list` and `get`.
  `taste for-file --repo-root <dir> --file <path> [--skip-cross-cutting] [--tokens <n>]` is
  what the edit hook runs: it prints the rendered taste block for that file and exits 0,
  exits 75 while the daemon is still on its first sync (the hook asks again without
  counting it), exits 76 after printing an answer built from the index alone because
  the owner-signed view was not ready within 350 ms (`degraded` on `/taste-for-file`;
  the hook shows it on the allowed edit, never holding it back, and asks again on up
  to three edits in that language before marking it shown), and exits non-zero
  otherwise (the hook tries at most twice per language per agent). Warnings the daemon
  returns (an owner profile a teammate redacted) follow the taste block as their own
  `[hippius-mem coding taste warnings]` block, one `> `-quoted line each. It finds the daemon and its token like `path-notes`. A profile that does
  not fit the token budget keeps its newest rules (the last of each section, where
  `append` puts them) and drops its oldest, under a marker naming the note id to `get`;
  one whose body did not load within 700 ms is shown as "body unavailable" with its id,
  never as its summary; an empty profile is left out. Your personal taste follows in a
  separately labelled block in whatever budget the team block left, without the rules team
  taste already states.
- **`taste import [--root <dir>] [--repo <name|global>] [--json] [--plan-file <path>]
  [--apply] [--limit <n>] [--port <n>] [--token-file <path>] [--team <name>]`** — turns the style rules a repository keeps in agent
  instruction files into coding taste. It reads `CLAUDE.md`, `AGENTS.md` and
  `GEMINI.md` at any depth, `.claude/rules/**/*.md`, `.claude/skills/*/SKILL.md`,
  `.cursor/rules/**/*.mdc` (and `.md`), `.cursorrules`,
  `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md`,
  `.windsurfrules`, `.windsurf/rules/`, `.devin/rules/`, `.clinerules` and
  `.grok/rules/`, skipping `.git`, build output, `node_modules`, `.claude/worktrees`
  and the hippius-mem mandates block (`<TEAM_MEMORY_MANDATES>` and the
  `<!-- hippius-mem:start -->` region). Candidate rules are list items and
  imperative sentences outside code fences. Each gets a topic guessed from the
  file's frontmatter globs (`globs:`, `paths:`, `applyTo:`, so `**/*.rs` gives
  `rust`), the file or skill name, the headings above it, or a capitalized language
  name in the rule itself, with a `confidence` (`high`, `medium`, `low`). Rules from
  a general file (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`) are included only with at
  least `medium` confidence; every guessed rule of a dedicated rules file is
  included. Without `--apply` it prints the plan (a table, or JSON with `--json`)
  and writes nothing. The plan's scope is `--repo` when given, else the
  repository's name (its `origin`, or its directory), else `global` outside a
  repository; a repository whose name is `global` in any case is refused without
  `--repo`, since that name always means team-wide. Edit the JSON (`include`,
  `topic`, `section`, `repo` per rule) and pass it back with `--plan-file`. `--apply` sends each included rule
  through the `taste` tool's `append`, so the owner's rules land, a teammate's become
  proposals, and a rule already in the profile is reported `unchanged`. A rule that
  ends with its own `(why: …)` in the source is sent with that reason as its
  `rationale`; where a rule came from is never stored as its reason. Each output line
  names its source file and line instead. At most `--limit` rules (default 50) are
  sent per run; the rest are counted in the output. Rules go to the current
  repository's scope unless `--repo global` (or a per-rule `repo`) says otherwise.
  Source files are never modified.
- **`taste check [--base <ref>] [--files <list-file>] [--repo-root <dir>] [--tokens <n>]
  [--port <n>] [--token-file <path>] [--team <name>]`** — prints a
  review packet for the working tree's changes against `--base` (default `HEAD`;
  staged and unstaged changes plus untracked, non-ignored files, the latter only on
  macOS, Linux x86_64 and Linux aarch64, and named without their content elsewhere; deleted files are left out). For each changed language it fetches the taste that applies from the
  daemon's `/taste-for-file` route (repository override, then team-global), and the
  cross-cutting profiles once, then lists the changed hunks of the languages with
  rules (every changed file when cross-cutting taste exists), all within `--tokens`
  (default 6000; long files are cut with a note). Git cannot say who made a change,
  so run by hand the packet says it covers the whole working tree and asks for a
  review: report violations, fix only your own. `--files` names a file listing one
  path per line (absolute, or relative to the repository root) and restricts the
  packet to those files, presented as files a session edited, diffed from `--base`
  (the commit the session started at) to the working tree, so work the session
  committed is still shown. A listed file renamed since is followed to its new name;
  one deleted, unchanged, or outside the repository is left out. The packet says
  those files may also hold earlier uncommitted changes and asks the agent to fix
  violations only in its own changes and report the rest. With `--files`, a `--base`
  that no longer exists (rebase, reset) falls back to `HEAD` with a note in the
  packet; without it, an unknown `--base` is an error. It prints nothing and exits 0
  when nothing changed, no taste applies, the repository is not a git checkout, or
  the daemon cannot be asked (a note goes to stderr). The Stop hook
  `hippius-mem-taste-check.sh` runs it once per session that edited files, with
  `--files` and `--base` from the edit hook's per-session record: every allowed
  in-repo edit, the main agent's and its subagents', is appended to
  `.hippius-mem/cache/recall-tokens/<session>.edited`, and the session's first one
  stores `HEAD` in `<session>.base`. A session with no recorded edited file is not
  checked; a binary without `--files` makes the hook pass through rather than run an
  unscoped check.
- **`admin quarantine [--json | --remove <object-key> [--yes]]`** — inspects a persistent op-log
  quarantine: classifies each quarantined author as **fork** (two-plus signed ops naming
  the same predecessor; the losing branch lost convergence and is removable) versus
  **gap** (a dangling tail whose predecessor object is missing; refused — those are
  honest writes, and deleting them cannot heal the gap), naming every dropped op's exact
  `_oplog/` object key plus the surviving chain's tip. `--json` prints that inspection to
  stdout as JSON, with an empty `authors` list when nothing is quarantined. `--remove <object-key> --yes`
  deletes exactly one fork-losing op object, only after two fresh verified reads BOTH
  report it as a dropped fork-loser leaf — each read re-fetches and re-verifies the
  candidate's bytes (never a cached copy) and the two reads must agree on its hash, so
  neither a transient listing omission nor a bucket swapping bytes between the reads
  triggers a delete; multi-op losing branches are dismantled leaf-first, and a final
  keys-only listing taken immediately before the delete must match the inspection
  ("the log moved since inspection" refuses and asks for a re-run, so a successor
  appearing mid-flight is never stranded). It then re-reads and reports whether the
  author's chain is whole. Without `--yes` the plan prints as a clearly labeled
  dry-run. **Confirm before `--yes`:** "fork loser" proves the branch lost convergence,
  not that it is illegitimate — two machines writing under one identity is routine
  (MCP registration is user-global), an un-synced machine's losing branch is a
  teammate's genuine writes, and no read can tell that apart from a planted fork.
  Deletion is permanent (the op object now, its note ciphertext eventually via gc), so
  first confirm every machine under that identity has synced or the lost writes were
  re-issued; the plan output repeats this warning. Everything shown is signed plaintext
  op metadata — never note content.
- **`admin resign-anchors`** — re-signs THIS author's own legacy (unsigned, pre-signing)
  anchor records in place, so `reconcile`'s `unsigned_anchor_records` readiness gauge
  can actually reach 0 (nothing else ever rewrites an anchor record, and `gc` never
  touches `_anchors/`). Each record is rewritten at its same key as a byte-superset —
  every field untouched, only the signature added — and verified to read back validly
  signed; a record whose present signature does NOT verify is skipped with a warning
  (tamper — re-signing would launder it), and other authors' records are skipped
  (**every member runs this themselves**; only they hold their signer). Run
  `reconcile` first and investigate any `missing_ops` before resigning: signing
  adopts every unsigned record under your key, including one a bucket writer planted
  (the documented pre-strict residual), and a clean Accept-mode reconcile rules that
  out. The migration runbook: every member runs `admin resign-anchors` → watch
  `reconcile`'s `unsigned_anchor_records` reach 0 → enable `require_signed_anchors`.
- **`admin share-epoch-keys [--roster-code <code|none>]`** (member; uses `author_seed_hex`, plus
  `HIPPIUS_MEM_MNEMONIC` when set): for every epoch
  this member holds a founder-signed wrap of and the founder holds none, writes a key share
  to `{team}/_keyshares/{epoch:020}/{member}`. Because key shares are sealed to the live
  manifest's founder, this command uses the same local confirmed-roster check and
  `--roster-code` option as founder commands. The founder's next `provision` opens its own
  founder-signed wrap with each share, loads the key, and wraps it
  to the founder and every member. The repair for an epoch minted before the founder had a
  member key; see [Repair an epoch the founder cannot read](TEAMS.md#repair-an-epoch-the-founder-cannot-read).
  It fails, naming the epochs, when the founder lacks an epoch whose wrap on this machine
  is not founder-signed or does not open with this machine's identity.
- **`admin rekey [--roster-code <code|none>]`** (founder): moves every note off the team's
  older epochs (for example epochs whose wraps are X25519-only) to a fresh epoch whose wraps
  are all hybrid. It rotates with `--require-hybrid` (refusing before any write while a member
  has published no ML-KEM-768 key), publishes the new epoch as the team's rekey target
  (`{team}/_rekey/{epoch:020}`, signed by the founder), re-seals the founder's own notes, and
  re-seals the notes of authors no longer in the member list. Run again while that rekey is
  unfinished, it resumes without rotating, even after a `remove` or `rotate` moved the epoch
  on. See
  [Rekey: retire old epochs](TEAMS.md#rekey-retire-old-epochs).
  - `--status` (any member, read-only): the notes still under older epochs, by author, and
    whether each author is a member. `--status --json` prints the same as JSON.
  - `--finish` (founder): refuses while any note (live or forgotten, including notes of
    authors no longer in the team) is under an older epoch, and refuses when a note's current
    ciphertext does not open under its epoch. Otherwise prints the older epochs' note blobs,
    checkpoints, key shares, key checks and wraps it would delete and exits non-zero.
    `--finish --confirm` deletes them, wraps last, after checking again that no note moved
    back, then writes the finished mark (`{team}/_rekey/{epoch:020}.finished`); only then are
    the older epochs retired from `provision`. Safe to run again after a failure or crash.
- **`admin reseal`** (member): re-seals this member's own notes that sit under an epoch older
  than the rekey target. `hippius-mem serve` (and the stdio server) does the same after its
  warmup on every start; this command does it on demand.
- **`admin roster show [--json] | confirm <code|none> | restore [--yes] | reset --yes`** — manage this
  machine's local confirmed roster history (`state/<team>/confirmed-roster.json`) under the
  per-team exclusive `admin.lock`:
  - `show`: read-only (no lock, no writes). Inspects the bucket strictly against the local
    confirmed roster and prints team, pinned founder, anchor, live founder, version, chain
    length, members, recovery key status, and — when confirmable — the 32-hex-character
    roster code (or `none` when no manifest exists), plus a warning if the local file has
    reached 75% of the 32 MiB size limit or if the confirmed history shows post-recovery
    wraps from an earlier provisioner above the newest accepted epoch. On missing entries,
    conflicts, an unfinished publish, or an invalid local file, it explains the status and
    next command without printing a confirmable code. `--json` prints the team, the status
    and the manifest with its roster code (`null` when there is none to confirm) as JSON,
    and an unfinished publish under `pending`. `extended` says the bucket has moved on
    since this machine confirmed.
  - `confirm <code|none>`: confirms the strictly elected tip manifest (or explicit `none`
    when no valid manifest exists) and writes `confirmed-roster.json` without changing the
    bucket. Refuses if a confirmed chain, pending publish, conflict, or invalid local file
    already exists.
  - `restore [--yes]`: without `--yes`, prints the per-slot dry-run plan (keep, create, or
    replace unauthorized bytes) in ascending version order without writing. With `--yes`,
    re-publishes missing or unauthorized slots from the locally confirmed chain (and any
    `pending` manifest), reads back every write, runs a final strict resolution, and
    finalizes `pending` only after strict resolution elects it as the tip. Refuses before any
    write if any slot holds a different authorized manifest or if the bucket holds an
    authorized conflicting history.
  - `reset --yes`: atomically renames `confirmed-roster.json` to a unique backup file in the
    same state directory without reading, deleting, or overwriting older backups, and leaves
    the bucket unchanged. Works even if the local file is unreadable.
- **`admin keycheck publish [--replace]`**: publishes the team-key check
  (`{team}/_keycheck/{epoch}`, see [Security](SECURITY.md#team-key-check)) for every epoch
  this machine holds a key for: the configured key, plus the rotated epochs that
  `author_seed_hex` (or `HIPPIUS_MEM_MNEMONIC`, when set) unwraps. Run it once on a team that predates the check, from a
  machine whose key is the team's. Without `--replace` it never overwrites an existing
  check: one that is another key's (or unusable) is reported and the command fails.
  `--replace` overwrites it, which is the recovery from a wrong check and a decision
  that this machine's key is the team's: every client with another key is refused
  afterwards. Either way, an epoch whose oldest notes this machine's key mostly fails to
  open publishes nothing and fails the command ("opens fewer than half of the oldest
  notes"): that key is not the one the team's notes were sealed under. An epoch with no
  notes publishes. There is no override; on an epoch whose notes were sealed under a wrong
  key, `rotate` moves the team to a new epoch. `provision` and `rotate` publish the check
  themselves, under the same rule.
- **`rotate [--members <ss58,...>] [--require-hybrid] [--roster-code <code|none>]`** — founder-only: rotates the team key to a fresh
  epoch wrapped to the manifest's members (hybrid X25519 + ML-KEM-768 wraps to every member that
  has published an ML-KEM key; `--require-hybrid` refuses before any write when one has not)
  and advances the write epoch, then says that
  every member must restart their MCP server / `serve` daemon (which unwraps the new epoch
  from `author_seed_hex`, or `HIPPIUS_MEM_MNEMONIC` for mnemonic-joined members).
  `--members` publishes a shrunk membership first, and then takes the same `--carry-lifecycle`,
  `--exclude-note` and `--no-carry` as `remove` below. Rotation uses a claim-first order and
  never deletes wraps: it verifies the founder's wrap in memory, re-resolves the roster
  immediately before claiming, on a format-3 team publishes a manifest of its own (the same
  members, recording the new epoch as introduced at that version; refused as a roster
  conflict with nothing written when the roster changed since it sealed the wraps, and
  written only into an empty version slot), claims the epoch by writing and reading back the founder's
  wrap at `{team}/_keys/{epoch}/{founder}` first (checking for an existing object first on
  gateways that do not enforce create-only writes), activates the epoch in memory, publishes
  the new epoch's team-key check (treating another key's check as a conflict before writing
  any member wrap), distributes member wraps via `provision_wraps` (keeping already-accepted
  wraps), and re-reads the founder's slot afterward on every gateway. On partial failure or
  conflict it prints the epoch, the confirmed `wrapped` and `missing` member sets (where
  known), and the exact recovery command (`provision` for partly-distributed epochs,
  `doctor` first when the founder's slot could not be
  checked, `provision` then `doctor` for unknown claims, `doctor` then `rotate` for conflicts), and
  exits non-zero. All founder commands must run on one machine; two founder machines running
  concurrently on a gateway that does not enforce create-only writes can still conflict
  (detected where possible, not prevented). It derives the founder's member identity from
  `author_seed_hex` (or `HIPPIUS_MEM_MNEMONIC` when set), and publishes the founder's member
  key first when the founder has not run `join` (stdout says so), so the new epoch is always
  wrapped to the founder; a rotation with no wrap for the founder, or whose identity does
  not match the founder's published member key, is refused before anything is written.
- **`remove <ss58> [--roster-code <code|none>]`** — founder-only: revoke the removed member's S3 sub-token in the
  console **first** (until revoked they can still change the bucket directly, and
  revoking later does not undo that), then run `remove` to validate the target
  against the published roster, re-publish membership without them, rotate the key (the
  same path as `rotate --members`), and print a reminder to revoke their sub-token now if
  it was not revoked already. Before anything is written it runs the publish's own
  checks and lists every note hidden only by the departing member's `forget` or `redact`;
  when there is one, it refuses until you pass `--carry-lifecycle` (re-issue those hides
  under your signature; `--exclude-note <mem_id>`, repeatable, leaves one out) or
  `--no-carry` (re-issue none, so those notes come back). The carry goes entry by entry:
  a failed entry is printed as `FAILED`, the roster is published and the key rotated
  regardless, the sub-token reminder prints, and the command then exits non-zero naming
  the `repair-lifecycle` command for each failed note. Every `redact` left out
  (`--no-carry` or `--exclude-note`) gets a warning naming its note id; a redacted
  note's text is never printed. If the list cannot be read, nothing is carried or
  published, and `--no-carry`, which needs no list, still works. A hide appended after
  the list was printed is not carried and is reported as new.
  `rotate --members`, `publish-membership`, `team remove-member` and
  `team add-member --close-team` take the same flags and behave the same (on an open
  team, every author the first manifest leaves out is departing); `team remove-member
  --json` lists failed notes in `failed_carries`. The dashboard's remove and add calls
  take `carry_lifecycle` (`true` or `false`) and `exclude_notes` and answer 200 with
  `failed_carries` when the change went ahead. The dashboard's **Remove** button first
  lists what the member's `forget` and `redact` alone hide (a redacted note's text is
  never shown), lets you carry them (untick a note to let it come back) or carry none,
  and then shows the outcome: each failed note with its `repair-lifecycle` command, and
  the sub-tokens that may be the member's. Carrying none always asks for confirmation.
  When the list cannot be read, the form offers to retry; removing anyway sends no
  choice, so the removal reads the list itself, goes ahead only when no note would come
  back, and otherwise refuses (HTTP 409) and changes nothing. Carrying none stays
  available there as a separate, confirmed button. Adding a member with the page's "publish first manifest"
  box has no such control: when that would drop a hide, the add is refused with the
  list, and `team add-member --close-team` takes the choice. A member list may leave the founder out: the manifest
  always lists the founder. Uses `author_seed_hex` (or `HIPPIUS_MEM_MNEMONIC` when set),
  like `rotate`. Safe to re-run with the same address. See
  [Remove a member](TEAMS.md#remove-a-member).
- **`admin repair-lifecycle --member <ss58> [--note <mem_id>]...`** — for a member
  removed without carrying their `forget` and `redact`. Without `--note`, a dry run: lists
  the notes their ops would hide again, each with the original op's hash and Lamport time.
  The list can include ops they appended after their removal, since they chose each op's
  Lamport time and order and nothing in the log tells those apart, so check each note.
  `--note <mem_id>`, once per note, re-issues that note's `forget` or `redact` under your
  signature; nothing is carried without being named, and a `--note` not in the list is an
  error (an empty list included). A named `redact` whose ciphertext is still in the bucket
  also deletes it for good. Refuses a current member, and a key that no membership
  manifest in the bucket signed by the current founder key lists (after a founder
  recovery, the earlier founder's manifests do not count).
- **`brief [--tokens N] [--repo <name>] [--port <n>] [--token-file <path>]`** — prints a
  token-bounded SessionStart digest of the team's live memory (conventions/decisions
  first, then newest gotchas, then a compact index) for the installed session-brief hook
  to inject. Best-effort: it never blocks or fails a session start. The hook gives it
  8 seconds, so on an `http-mcp` build it first asks the shared HTTP daemon's
  bearer-protected `/brief` route, which renders from the index the daemon already holds:
  it waits about 2 seconds for teammates' newest notes and 1.5 seconds for the
  owner-signed taste view, then answers with what it has while both finish in the
  background. It finds the daemon and its token like `path-notes`. A daemon still on its
  first sync, or one slower than 6 seconds, means no brief for that session start. Only
  with no daemon to ask (not running, no token, or one from before 0.13.0) does `brief`
  open the store itself, which loads the model and syncs the whole op-log and can take
  longer than the hook waits on a large team.
- **`import claude-mem [--project P]... | [--all-projects] [--type T,...] [--all]
  [--since YYYY-MM-DD] [--query TEXT] [--limit N] [--db PATH] [--dry-run] [--yes] [--ledger-vault-ok]`** —
  lifts durable observations from a local claude-mem SQLite store into shared team
  memory. Without `--project` it reads only the project of the repository it runs in
  (outside one it refuses; `--all-projects` reads every project). It prints how many
  observations it would import per project and asks before the first write (`--yes`
  skips the question and is required when stdin is not a terminal). Observations that
  look like they hold a key or credential (access keys, S3 secrets, `sk-` keys, JWTs,
  Bearer tokens, English BIP-39 recovery phrases) are not imported; their ids and the reason are
  printed, never the text. When nothing matches, the projects present are listed.
  `--limit` counts new observations, after already-imported ones are skipped, and the
  final count is printed. The database is another tool's file: a symbolic link is not
  followed, fields over 64 KiB are cut, and more than 200,000 matching rows or 256 MiB of
  text is refused.
  Idempotent across re-runs: every imported note carries a provenance tag, and a local
  ledger, kept per vault, remembers every tag ever imported so a tombstoned note is
  never resurrected. A ledger written for another vault, or one that cannot be read,
  stops the import; `--ledger-vault-ok` accepts one for the same vault (moved to a bucket by `upgrade`, or
  spelled another way). Moving the ledger aside instead makes the import forget what it
  imported, so notes deleted since come back. Only compiled with the `import` feature.
- **`doctor [--offline] [--strict] [--json]`** — validates a configured bundle and proves the encryption
  boundary. It names the config file it loaded, loads the config (checking required fields and that `team_key_hex` /
  `author_seed_hex` each decode to 32 bytes), reports the non-secret coordinates
  (bucket, `access_key_id` masked to its first four characters, author SS58; for a
  local vault, `storage: local` in place of the first two; a
  non-default `s3_endpoint` is a warning), and — when `~/.hermes` or `HERMES_HOME`
  is present — checks the Hermes memory-provider plugin (including that
  `plugin.yaml` lists `system_prompt_block`), sidecar, and `memory.provider`.
  An unwired Hermes home fails the run (so `doctor --offline` is not a green
  light for a Hermes agent that skipped `install --agent hermes`, or that still
  has the 0.2.0 plugin yaml);
  another active provider is a warning, not a failure. Run inside a git repo, it
  also warns (never fails) when a file under `.claude/hooks/` is not the shim this
  binary installs, and names it: it was edited, or it is a full script from 0.12.0 or
  earlier that no session has upgraded yet. `hippius-mem init` replaces them,
  overwriting local edits; a removed hook is not reported. When
  `.claude/hooks` is present it also warns if `jq` is missing from `PATH`. On S3 team
  profiles, unless `--offline`, it also reports one read-only `confirmed_roster:` status line comparing this
  machine's local confirmed roster history against the bucket (never acquiring `admin.lock`,
  never writing `confirmed-roster.json`, and never failing `doctor` on an unconfirmed member
  machine). Then — unless `--offline`
  — it runs a live seal→put→get→open probe whose stored object the gateway
  returns as ciphertext that round-trips, proving the note-content encryption
  boundary holds. It then compares `team_key_hex` with the team's published key check
  for epoch 0, and tries it on that epoch's 16 oldest notes (one GET each), reporting the
  result; the run fails when the check is another key's, or when no usable check is
  published, the team has not rotated past epoch 0, and the key opens fewer than half of
  the notes tried. Beside a matching check, or after a rotation, that probe result is a
  warning: the check decides, and epoch 0's oldest notes may have been sealed under another
  key. Always available (no
  feature gate). Without `--offline` doctor **writes**: the probe objects go under
  `<team>/_doctor/` and `<team>/_probe/` and are deleted again (a leftover one, where the
  credential cannot delete, is ignored by `upgrade`'s empty-destination check), and
  this machine's head-watermark state advances as `reconcile` advances it: on a team
  with a published manifest whose history could be read, only for keys its verified
  manifests ever listed (or this machine's own); on an open team, or when the manifest
  history could not be read (`reconcile`'s `former_members_unknown`), for every key
  whose verified head it reads. With the membership not resolved at all, no mark moves
  and a line says so. Op-log evidence from a removed member or an unlisted key is
  named on a `NOTE:` line, not as a finding, matching `reconcile`'s membership split.
  A check that cannot run because a read failed says so on a `WARN: could not run`
  line. `doctor` also warns when the installed daemon's service unit pins a config file
  other than the one this shell resolves (see [Configuration](#configuration)).
  `--json` also prints the result to stdout as one JSON object: `ok` (whether the exit code
  is 0), `error`, `version`, `offline`, `config_file`, `profile`, `strict_findings` (what
  `--strict` fails on, listed with or without it) and `messages`, every line the run logs at
  `info` or above as `{level, message}`, whatever `RUST_LOG` hides on stderr. Read `ok`,
  `error` and `strict_findings` in a script; the wording of a message can change between
  releases.
  `--strict` makes the run fail on a check that could not run and on a security
  finding: a key wrap that fails its signature, sits in the wrong slot or was sealed by
  an unauthorized provisioner, and a current member's broken op-log chain, truncated
  tail or rolled-back head (the evidence that fails `reconcile`'s `ok`). A rolled-back
  head is counted only when it is another author's and still stands when the heads are
  read a second time; one of this machine's own identity (whose mark is recorded as
  soon as its own write succeeds, so a listing that has not caught up reads as a
  regression) and one the re-read no longer shows are reported as advice. Two sessions
  of one teammate's identity racing their head writes from different machines leave a
  lower head that stands on both reads, so `--strict` still fails on it until that
  identity writes again. The marks
  live in the team's state directory, so a runner that keeps that directory between
  runs (a long-lived machine, or a CI job that caches it) remembers the higher heads;
  a fresh one has none and cannot see a rollback at all. A mismatch between this
  machine's member key and the one the manifest commits to is a warning only, since a
  re-key the founder has not accepted yet looks the same; so are config files other
  users can read. It reports
  what the bucket holds, so anyone with write access to the bucket can make it fail:
  by planting a bad wrap under `_keys/`, by deleting or rewriting a current member's op
  or head objects, or by planting an object a check cannot read. Advice lines
  (X25519-only wraps, a removed member still holding a key, keyless epochs) never fail
  it.
- **Startup epoch-key bootstrap** — best-effort on boot: the server loads every
  team-key epoch this machine can unwrap via its per-machine `author_seed_hex` X25519
  key (and via `HIPPIUS_MEM_MNEMONIC` when set), so a provisioned member or
  `hippius-mem serve` daemon starts able to read and write rotated-epoch notes
  automatically without requiring `HIPPIUS_MEM_MNEMONIC` in daemon service units. A
  fresh or un-provisioned bucket is warned and skipped, never fatal.

</details>

<details>
<summary><b>📚 Library-only (no subcommand yet)</b></summary>

- **Write-epoch selection** — `MemoryStore::set_current_epoch` (which epoch new writes
  seal under) is a library method, not exposed on the binary; `rotate`, `remove`,
  `join`, and the server's startup bootstrap advance it automatically to the newest
  key they hold.

</details>

> [!NOTE]
> **The operable default** is an **open** team (every signature-verified op converges):
> the founder holds `team_key_hex`, invites a teammate, and runs `provision` once the
> teammate has joined. Publish a manifest with `publish-membership` (or add each member with
> `team add-member`) to close the team to a fixed member set, and rotate the key with
> `rotate` / `remove` when someone leaves.

## MCP tools

| Tool | Purpose | Returns |
|------|---------|---------|
| `remember` | Store a note: `note_type` (`decision`/`convention`/`gotcha`/`reference`/`context`), optional `repo` (a repository name, or `"global"` for a team-wide note; omitted, the repository the server was launched in, or team-global when it has none; the shared `serve` daemon refuses an omitted `repo`, and so does a session launched in a repository named `global` in any case, since `global` always means team-wide), optional `tags`, `summary`, `body`, optional `force`. A note's scope is fixed once written. Repository names are matched without regard to ASCII case when notes are read (`recall`, `brief`, path notes, taste), so `Widget` and `widget` are one repository; the stored name is never rewritten, and writing under a spelling that differs only in case from one already used adds a `repo_case_mismatch` warning naming the existing spelling. A summary is checked (length, one line, no invisible characters) before anything is embedded. A summary that is a **near-duplicate** of an existing live note is refused, naming that note and the three remedies (edit it, `link` with a `rel`, or retry with `force: true`); on a lexical (non-`embeddings`) build the gate only catches near-identical wording. Appends a signed `Remember` op. | The new note's `mem_...` id and the `repo` it was written to. |
| `recall` | Search team memory: `text`, `repo` (a repository name, or `"global"` for team-wide only; optional on stdio where an omitted `repo` defaults to the launch repository, **required** on the shared `serve` daemon which refuses an omitted `repo`), optional `k`, optional `token_budget` (keeps, in rank order, every pointer whose summary still fits; one that does not is skipped, not the end of the list, except the best match, which is kept with its summary cut to the budget and ending in `…`; `total_matched` above `returned` says more were left out). Optional filters, all of which a note must meet: `note_type`, `tags` (every one, ASCII case ignored), `author` (SS58), `updated_since` and `updated_until` (`YYYY-MM-DD`, UTC, both days included). They apply before `k` and the weak-match cap and do not change scores. | Ranked pointers — `id`, `summary`, `score`, `repo`, `note_type`, `author`, `updated`. **Never bodies.** `score` is comparable across queries (a fresh note covering the whole query scores `0.8` on keywords alone, up to `1.0` when the model agrees); every strong match is returned plus at most three weak ones, each marked `weak: true`, so a query nothing answers returns a few marked guesses, not a full page. See [Retrieval honesty](SECURITY.md#retrieval-honesty). |
| `brief` | Session digest: `repo` (scoped as for `recall`; **required** on the shared `serve` daemon, which refuses an omitted `repo`), optional `token_budget` (default 1500). Renders the notes of `repo` plus team-global ones, the repository's own first: a dedicated `## Taste` section for `taste:<topic>` profiles, then conventions and decisions, then gotchas, then a compact index. Gotchas keep up to 30% of the budget and the index up to 10%, so a long list of decisions cannot crowd them out. Each line ends with the note's id in parentheses, the id to `get`. | `{ brief }`, markdown; empty when no note is in scope. |
| `get` | Hydrate one note by `id`, or up to 20 by `ids`. | For `id`, the full note, including its `body` and current `version` (pass back as `expected_version` on `edit`). For `ids`, `{ notes, errors, omitted }`: an id that cannot be read is listed in `errors` with the reason, and once the notes reach 64 KiB, or the reads 60 seconds, the ids left are listed in `omitted`, to fetch in another call (the first note is returned whatever its size). |
| `refresh` | Replay the shared team op-log into this machine's index, pulling in teammates' new notes and applying their tombstones. | The number of live notes indexed. |
| `forget` | Tombstone a note by `id` (logical delete). Syncs teammates' latest ops first (best effort), so a note just edited on another machine is not brought back by that edit. Appends a signed `Forget` op; the note stops surfacing in `recall`, but its content blob is kept for the audit trail. | `{ forgotten: true }`. |
| `redact` | ⚠️ **Permanently** scrub a note's content by `id` (leaked secret, PII, deletion request). Appends a signed `Redact` op, then deletes every ciphertext version — **irreversible**, stronger than `forget`. The signed op (and its anchored leaf) survive, so the redaction stays provable in `history`. Pass the note's current `version` (from `get`) as `expected_version` unless you signed every version of it yourself (its `remember` and every `edit`, from the op log; while any author's chain is quarantined the version is always required): without it, or when the note changed since that `get`, the call is refused with a message to `get` it again and check it is the note to scrub. A given version is checked against the index before anything else is read. The version stops a blind or stale redaction, not a determined one; `mcp_redact = false` is the control for a team that does not want agents to redact. A note whose body cannot be read here takes the `cid` of its newest `remember`, `edit` or `reseal` entry in `history`, or the `hippius-mem redact` command. With `mcp_redact = false` the tool is not listed and a call to it is refused; the CLI keeps it. | `{ redacted: true }`. |
| `link` | Assert a directed link from one note to another by `id`, with an optional `rel` (`supersedes`/`contradicts`/`refines`/`duplicates`; omitted = plain link). A `supersedes`/`duplicates` target is **demoted** in `recall` (still returned, tagged) so the newer note wins. Appends a signed `Relate` op (`Link` for a plain link). The target must be a live note this machine knows (after a best-effort sync), or the call is refused naming `to`. Links are **grow-only** — there is no unlink op; remedy a mislink with a `supersedes` link or by `forget`ting the note. | `{ linked: true }`. |
| `history` | Full op history of a note — who did what, in convergence order — plus its converged links and whether it was forgotten/redacted. Each anchored op carries a Merkle inclusion proof. | Ordered op entries (with per-op anchor proofs; an entry whose effective Lamport value differs from its signed `lamport` also carries `effective_lamport`, the value it is ordered by), the note's links, and its `tombstoned`/`redacted` flags. Each proof names `anchored_by`, the key of the anchor record it came from: the op author's own signed record when one covers the op, else a current member's signed on-chain record, else an unsigned (legacy) record naming the op's author, which anyone can write under the default `require_signed_anchors = false`, else any other. |
| `reconcile` | Integrity check: reconcile the visible op-log against the anchored Merkle roots, reporting any anchored op now missing and any root that disagrees with its leaves. **Local mode detects accidental/partial op-log loss only, not adversarial suppression**: that needs the `chain` feature plus chain readback. | `{ ok, checked_batches, total_anchored_ops, unsigned_anchor_records, skipped_malformed_objects, skipped_malformed_ops, missing_ops, root_mismatches, quarantined_authors, suppressed_tails, head_regressions, former_member_evidence, non_member_evidence, former_members_unknown, invalid_signature_anchor_records, local_batches, chain_verified_batches, lamport_outliers, lamport_jumps, verification }`. `ok` is true exactly when the five evidence vectors (`missing_ops`, `root_mismatches`, `quarantined_authors`, `suppressed_tails`, `head_regressions`) are all empty. On a team with a manifest those five hold only entries attributed to a current member, or to a founder or recovery key of this machine's verified manifest chain (their `Reseal` ops converge, so they count as current): an entry naming a removed member's key goes to `former_member_evidence`, one naming any other key to `non_member_evidence` (each an object with the same five vectors), and neither affects `ok` (see [Security](SECURITY.md#threat-model--honest-limits)); an open team counts every key. The boundary binds signed evidence: under the default `require_signed_anchors = false` an unsigned anchor record may name any key, so one naming a current member is attributed to that member and still fails `ok`; strict mode drops it. `former_members_unknown` is `true` when the list of earlier manifests could not be read; removed members' evidence is then in `non_member_evidence`, and `ok` is unaffected. `invalid_signature_anchor_records` lists `{ author_key, anchor_seq }` of records whose signature does not verify, dropped from every check, and never affects `ok`; `local_batches` counts records with a local anchor reference, and `chain_verified_batches` the on-chain records the chain pass found to agree in root, signer and batch metadata (always `0` from the bucket-only pass); `unsigned_anchor_records` is the strict-mode readiness gauge (see `require_signed_anchors` in [Configuration](#configuration)) and never affects `ok`; `skipped_malformed_objects` counts `_anchors/` objects that failed a structural check and were skip-and-warned rather than aborting the read, and also never affects `ok`; `skipped_malformed_ops` counts `_oplog/` objects that do not decode as an op, are over the op size cap, or sit under a non-canonical key, likewise without affecting `ok`; `lamport_outliers` lists the ops whose effective Lamport value (the signed value bounded by the author's own chain to at most 2^24 above its predecessor, which is what every reader orders by) differs from the value they signed, each with both values; they still converge, the list is the same on every reader, and it does not affect `ok`; `lamport_jumps` is a best-effort hint: it lists, with their authors as suspects, current members' ops that signed their effective value but sit more than one above anything their writer can be shown to have followed (its own previous op, and every other current member's op, fork losers included): such an op raises the team clock by up to 2^24, after which honest edits rank by how many ops each writer has written since rather than by what each had seen, until their chains catch up (see [SECURITY.md](SECURITY.md)); an empty list does not show that nobody raised the clock (a second member, or the team's own later writes, hide a raise), an honest op is listed when an op its writer followed was deleted, and the list does not affect `ok`; `verification` records which pass (bucket-only vs chain) produced the report. |
| `edit` | Update a note in place by `id` (any of `summary`/`body`/`tags`/`note_type`; omitted fields keep their value, and an edit that changes nothing writes nothing and returns `edited: false`; a coding-taste note keeps its `note_type`), preserving its identity, `created`, and links. A note's repository scope is fixed when it is written and `edit` cannot move it. An edit that omits a field is applied to the version it read, and is retried once against a newer one if the note changed meanwhile, so it never writes back an old value of a field it did not name. Optionally pass `expected_version` for a compare-and-swap that refuses the edit (note unchanged) if it changed since you read it. Concurrent edits from sessions on one machine are ordered by the writer lock, so of two that read the same version only the first succeeds. The server also syncs any author whose published head moved, so an edit committed on another machine before the call conflicts; one committed on another machine while the call runs is not seen and converges last-writer-wins (a cross-machine compare-and-swap would need a conditional write, see the 0.8.0 upgrade notes in the changelog). A change appends a signed `Edit` op. | `{ edited }`, `false` when nothing changed. |
| `taste` | Manage living coding-taste profiles per language (`rust`, `typescript`, `python`, …) or cross-cutting category (`general`, `comments`, `structure`, `naming`, `testing`, `errors`, `git`, or any custom slug). Stored wire-compatibly as `NoteType::Convention` with a `taste:<topic>` tag; a note of any other type that carries such a tag is not a taste profile. Actions: `list` (compact list in scope), `get` (full bodies by `topic` or `file_path`), `append` (safely add a rule/correction with automatic duplicate detection and optimistic concurrency; creates the profile if missing), `remove` (retract one rule by its text, ignoring bullet marker, whitespace and case; drops a section the removal leaves empty; refuses a rule that is not there, and the profile's last rule, which `forget` deletes with the profile), `set` (replace the full profile body; replacing an existing profile requires its `version` from `get` as `expected_version`, and is otherwise refused as a conflict so a blind write never drops a teammate's rules; `create_only: true` refuses when the profile already exists), `consolidate` (read-only, open to everyone: for one `topic` in exactly the scope `repo` names, default `global`, returns the `profile` with its `version` and a `consolidation` report: `rule_count`, `estimated_tokens` against `token_budget` (the edit hook's 1200-token per-file budget) with `over_budget`, `near_duplicates` (`kind` `exact` or `near`: content-word Jaccard similarity of at least 0.6 after dropping stopwords, polarity words and a plural `s`), `contradictions` (`always_never`: the same subject with opposite polarity, `always`/`use`/implicit against `never`/`don't`/`avoid`/`do not`; `preference_reversed`: `prefer A over B` against `prefer B over A`), `empty_sections` (heading and line), and `truncated` when a list hit 50 entries; each finding names both rules by `index`, `rule` and `section`. Findings are candidates from cheap deterministic heuristics, not verdicts; the agent writes a cleaned body and applies it with `set` and `expected_version`, which stays owner-governed). **Rules and sections:** every operation on a profile body (`append`, `remove`, duplicate folding, `consolidate`, generated summaries, proposals) reads it the same way: a rule is a list item (`-`, `*`, `•`, or numbered `1.` / `2)`) outside a ```` ``` ```` fenced code block, and a section is an ATX heading of any level (`#` to `######`) titled by its text; a closing run of `#` is dropped only after whitespace, so `## C#` is the section `C#` and `## Errors ##` is `Errors`. **Rationale:** `append` with `rationale` stores the rule as `- <rule> (why: <reason>)`, one line cut at 240 characters; rule equality (dedupe, `remove`, proposals) ignores the `(why: …)` part, appending a rule that exists with a different reason replaces the reason in place, `remove` drops the reason with its rule, and accepting a proposal stores its `rationale` with the rule. **Summary:** a profile with no chosen summary (tagged `taste-summary:auto`, or still holding the old `Coding taste for <topic>` default) gets one generated from its body on every write: the rule count and up to three rules from the end of the body (where `append` adds them), each cut cleanly, at most 300 characters, rationales left out. Passing `summary` pins it (the tag is removed) and it is never regenerated; passing back the current summary unchanged, or the default text, keeps it generated. `list` adds each profile's `estimated_tokens` and a `taste_over_budget` warning for any profile whose full delivery exceeds the budget. When teammates created the same profile concurrently, `append`, `remove` and `set` fold the other copies' rules into the newest one and mark those copies as `duplicates` of it, so no rule is lost. Profiles stored under repository names that differ only by case (written by an earlier release) are copies of one profile in the same way: reads show the newest (latest `updated`, then lowest id) with a `taste_case_variants` warning naming the other spellings, and the next write folds the others' rules into it under its spelling. Writes default to `global`; pass `repo` for a repository-specific override. The edit hook delivers matching language + cross-cutting taste via `GET /taste-for-file` (`hippius-mem taste for-file`) before the first edit in a language lands: it rides the recall-gate refusal when there is one, and otherwise that edit is refused once with the taste attached and an instruction to re-issue it. It does this once per language per agent (a subagent's `agent_id` gets its own list) and again after a context compaction; no taste, or a down, slow or warming daemon, never adds a refusal. Every body line is quoted with `> ` so teammate text stays inside the reference block, an over-budget profile keeps its newest rules, and a body not loaded within 700 ms is labelled unavailable with its id; a failing lookup is tried at most twice per language per agent, and the Dashboard includes a dedicated **Taste** tab for browsing and editing profiles. **Owner governance:** taste counts only when the team owner signed it. The owner is the founder of the signed member manifest, else the pinned founder; the recovery key is not the owner. Every read (`list`, `get`, `for-file`, `brief`, the Dashboard) shows the owner-signed profiles only, built by converging the owner's own ops, so a teammate's `edit` or `forget` of an owner profile changes no taste: it is listed under `unsanctioned` and its changes wait as proposals. A non-owner's `append`, `remove` or `set` files one proposal per changed rule instead of writing (`outcome: "proposed"`; optional `rationale`); an identical pending proposal gets a +1 (`outcome: "seconded"`): the seconder's own proposal note naming it and its proposer in a `seconds: <id> <proposer>` line, folded into that proposer's version's `seconders` (a second written before seconds named a proposer counts only when one teammate created the note). Reading a proposal (a `recall` then `get`, which appends a usage `Reinforce`) never counts as seconding it; a second whose proposal was withdrawn stays as a proposal of its own. A proposal is a `NoteType::Context` note tagged `taste-proposal:<topic>`, so no new note type or op kind is needed. `proposals` lists pending proposals (including rules an older client wrote straight into a profile, `source: "direct_write"`) and recent decisions. `accept` and `deny` (owner only; `id` and `expected_version`, `deny` needs `reason`, `rule` picks one change of a multi-change direct write) apply the change and sign the decision onto the proposal (onto a new note superseding it when the note changed since the owner's machine read it, so an applied change never stays pending); a decision decides only the version by the proposer it names, so other teammates' versions of the same note stay pending; a status a non-owner writes is ignored. `expected_version` is the entry's `version` from `proposals`, a digest of its note, source, topic, scope, change, rule, section, rationale and proposer: a proposal rewritten after the owner listed it no longer matches and is refused with an instruction to list again, so what is decided is exactly what was reviewed. A note a founder signed as anything but a proposal (a profile a teammate rewrote into one, say) is never listed as a proposal. The `message` of `accept` and `deny` names the proposal by id and never quotes teammate text or the proposal's repository. While the op-log cannot be read (`taste_view_degraded`), `append`, `remove`, `set`, `accept`, `deny`, `repudiate` and `adopt` are refused with a retry message, and a machine that does not know the owner applies no team taste rather than treating the team as open. Only an op-log read in the running process that found no owner, within the last minute, counts as knowing the team is open: within that minute an open team's taste reads and writes reuse the verdict without reading the op-log, and a failed read keeps the team open; after a restart, or once the minute has passed, a failed read applies no team taste (a team read open before can have gained an owner since). Accepting the removal of a profile's last rule deletes the profile (the owner forgets every copy); it is refused, with no decision recorded, when a teammate edited or forgot a copy since. A team with no owner stays open: writes apply at once with a `taste_open_team` warning. `outcome` is one of `saved`, `unchanged` (the profile already says this), `proposed`, `seconded`, `already_proposed` (the caller already has this exact proposal pending; nothing new is filed), `accepted`, `denied`, `adopted` or `repudiated`. **Personal taste:** `scope: "personal"` addresses the caller's own profiles (same topics, `global` or per-`repo`), stored in `personal-taste.json` in this team profile's state directory (`$HIPPIUS_MEM_STATE_DIR`, else `$XDG_STATE_HOME`, `$XDG_DATA_HOME` or `~/.local/share`, then `hippius-mem/state/<team>/`), written atomically under a lock file, never uploaded, never in the op-log, and never visible to teammates. `append`, `remove` and `set` there apply instantly for anyone and file no proposal (`set` with an empty body deletes the profile; replacing or deleting an existing one requires its `version` as `expected_version`, and `create_only: true` refuses it, as for the team's); a personal `append` stores its `rationale` as `(why: …)` and replaces a stored reason in place, as a team `append` does. `list` and `get` without `scope` return team `profiles` plus `personal_profiles` (each `scope: "personal"`); `scope: "team"` leaves them out; `proposals`, `accept` and `deny` are team only. A non-owner's team `append` that is proposed is also saved to their personal taste (`saved_personally: true`, `personal_profile`), and their team `remove` also drops a personal copy (`removed_personally: true`); the owner's writes and an open team's never make a personal copy. Delivery (`for-file`) renders the team block first (repository override, then global) and then a block labelled as the user's own preferences that apply where team taste is silent, in the budget the team block left; a personal rule team taste already holds (same normalization as `append`) is not rendered again, so an accepted proposal shows once (`get` returns `personal_profiles` as stored, for editing). The personal copy is not pruned on acceptance: if the owner later drops the team rule, the user's own preference still applies. `brief` adds a `## Your personal taste` section after the team brief, in the budget left. **Founder recovery:** taste signed by every founder in this machine's verified manifest chain counts, so a predecessor's profiles and decisions survive a recovery and the owner can still edit or forget them. A machine re-pinned to the new founder (as `recover` instructs) cannot verify the predecessor; there it counts once the owner runs `adopt` with `founder` (the predecessor's address). `repudiate` (owner only; optional `founder`, default every unbounded former founder) stops counting whatever a former founder signs from then on. Both write an owner-signed context note tagged `taste-founder:<address>` and `taste-through:<op hash>` under a reserved note id (a fixed 64-bit mark in the id's random part), so the signed op itself shows it is a bound; that key's ops count only up to that op in its own hash-linked chain. The op is `through` when given (with `founder`; it must be an op that key signed), else the strictest bound of that key this machine knows (readable, or lost and read before: the one whose chain prefix the others contain; refused, asking for `through`, when they do not nest), else the key's newest op, which counts everything it signed up to now; it is refused without `through` when the key's only bound was lost on a machine that never read it. The result's `message` says which. The bounds of that key the new one is at least as strict as, and lost ones it fully replaces, are then forgotten. `repudiate`, `adopt` and every owner `append`, `remove`, `set`, `accept` and `deny` first re-sign, under a reserved id, each readable bound the owner signed before bounds carried one (once; `repudiate` and `adopt` list it with basis `Reissued`, the other writes carry a `taste_bounds_reissued` warning naming the keys). Removing a former founder from the team drops everything it signed. `list` returns `former_founders`. Losing a bound's content (a `redact`, or its ciphertext deleted or overwritten) cannot lift it. When a founder-signed bound version cannot be read: on a machine that read it before (each machine keeps which founder versions were bounds and what they said in `taste-state.json` in this team profile's state directory, written under a lock file and merged with what other processes wrote, in a private directory), the key it named counts for nothing unless a readable bound covers it, and a `taste_bound_unreadable` warning names the note, who redacted it, the key and the op it limited the key to; on any other machine its reserved id still marks it as a bound, so every founder older than its signer counts for nothing, and the warning says what it said is unknown. Either way the key is listed as not `bounded` in `former_founders`. The owner restores it with one command, `hippius-mem taste repudiate` (`repudiate` with no `founder`) on a machine that read the lost bound, or `adopt`/`repudiate` with `founder` and `through` on one that did not; the warning names the command. It signs the bounds again and forgets the lost note, so every machine reads the new bound. Only a founder's own `Remember` under a reserved id makes a bound: an owner `Edit` of a teammate's note under one never does, and `accept`, `deny`, owner taste writes and the `edit` tool never sign over a teammate's note under a reserved id (a decision goes onto a new note; `edit` is refused). Failing closed is a deliberate trade with a known cost: any member with bucket write access can delete a bound's ciphertext, with no signed op, no cost and no attribution, and every machine that never read the bound then counts no taste from founders older than its signer (a predecessor's profiles and decisions) until the owner's repair; it can be repeated after each repair. The durable remedy is removing that member and rotating the team key; the owner can also write the predecessor's profiles again under its own key, so a wipe loses nothing. A bound written before bounds carried a reserved id is known for one only on machines that read it until the owner re-signs it (see above). Any other unreadable note changes nothing (most are ordinary notes); a known or marked bound that fails to fetch for a reason that may pass fails the view (`taste_view_degraded`), any other version that does is skipped. **Redaction:** a teammate's `redact` of an owner profile is reported in `list` as `redacted` (with who redacted it) and as a `taste_profile_redacted` warning; the owner's next write recreates it, or the owner's `forget` of that note (its id is in the warning) retires it and ends the warning. Only a version the machine knew was a profile (it read or wrote it before the scrub; kept across restarts in `taste-state.json`, which records profiles and bounds only) is reported: a redact deletes the only record of a note's kind, so a redacted note of unknown kind is not reported rather than warned about for ever. **Proposals:** a member's `forget`, `edit` or tag change of someone else's proposal neither hides nor rewrites it (an edit shows as that member's own proposal, listed beside the proposer's with its own `version`, and never collects the proposer's seconds); only the proposer or the owner (deciding that proposer's version) removes it. | `{ action, outcome?, message?, owner?, may_write?, vault_read_only?, profiles \| profile, personal_profiles?, personal_profile?, saved_personally?, removed_personally?, proposals?, decided?, pending_proposals?, unsanctioned?, consolidation?, redacted?, former_founders?, detected_language?, created?, deduplicated?, removed?, warnings? }`. |

A client that needs an answer sooner than the server would stop waiting on a sync can send
`hippius-mem/syncWaitMs` (milliseconds) in the request's `_meta` on `recall` and `brief`.

A failed call returns `isError: true` with a message that says what to do. The same message is
in `structuredContent` next to a code a program can branch on:
`{ "error": { "code", "message" } }`.

| Code | Meaning |
|------|---------|
| `bad_input` | A parameter is missing or not valid. |
| `not_found` | No note, or no pending proposal, has that id, or no taste profile that topic. |
| `conflict` | What the call names changed since `expected_version` was read. Read it again. |
| `already_exists` | What the call would create exists. |
| `near_duplicate` | `remember` found a note that says almost the same. |
| `read_only` | Another process holds the write role of a local vault. |
| `busy` | Another writer was in the way; try again. |
| `not_owner` | Only the team owner may do this. |
| `unauthorized` | This key may not do this. |
| `key_unavailable` | This machine lacks the key for the epoch, holds a wrong one, or waits for `provision`. The message says which. |
| `outcome_unknown` | The write may have landed, or may still land with the next write from this machine. Do not repeat it: that can store it twice. |
| `integrity` | Stored data failed a hash or decryption check. |
| `storage` | The bucket reported an error. |
| `internal` | A bug, or the server is shutting down. |
| `failed` | Any other failure. |

Size limits on `remember` and `edit`, refused with an error naming the limit: `summary` is one
line of at most 512 characters, `body` at most 131072 characters, `tags` at most 64 of at most
128 characters each. Characters are Unicode scalar values, not bytes, so a body of 131072
four-byte characters (512 KiB of UTF-8) is accepted. "One line" means no control character,
no U+2028 or U+2029 separator and no invisible or bidirectional format character: every Unicode
default-ignorable code point except U+200C and U+200D (the joiners) and U+FE0F (the emoji
presentation selector), plus U+FFF9 to U+FFFB. That set includes the text presentation selector
U+FE0E that pasted symbols such as "↩︎" often carry, and the Hangul fillers U+3164 and U+FFA0.
A refused `summary` or tag is not rewritten: the error names the field and the code point as
`U+XXXX`, so the caller removes it. An `edit` that leaves an older, larger body, an older summary
or an older tag set unchanged is not refused, including one stored with a character an earlier
release accepted. Sync skips, with a warning, any stored note version larger than 4 MiB; a
note within these limits is stored in under 1 MiB.

Every write tool (`remember`, `edit`, `forget`, `link`, `redact`) adds a `warnings` array of
`{ code, message }` entries for what went degraded during that call, and only that call:
`unserialized_write` (no cross-process writer lock), `tip_not_recorded` or `head_not_published`
(an update that failed after the op was durable), or `team_key_unverified` (no key check is
published and this machine's key opened fewer than half of the notes it tried). `recall` and
`refresh` add `undecodable_notes` when notes are left out of recall because their ciphertext
failed its integrity check, and `keyless_notes` when notes are left out because this process
holds no key for the epoch they are sealed under (the `serve` daemon after a rotation, or a
member the founder has not provisioned yet); its message names the epochs. They add
`semantic_unavailable` when `semantic_embeddings` is on but the model is not loaded because the
machine has no usable private directory to cache it in (its message says why), so recall ranks by
keywords only. The key is absent when there is nothing to report. A write the server
refuses (another process holding the writer lock for over 30 s, a team key that does not match
the published check, or an append the gateway did not confirm) fails with an error instead; only
the last may have stored the note, and the error says not to re-issue it. `get` on a note whose stored ciphertext was altered, replaced or sealed under
another key fails with "failed its integrity check", not "not found", and `get` on a note sealed
under an epoch this process holds no key for fails with "no team key for epoch N".

> [!TIP]
> **The `recall`/`get` split is the context-efficiency mechanism:** an agent searches
> with `recall`, reads the summaries, and calls `get` only for the notes it actually
> needs. `remember`/`edit`/`forget`/`link` mutate through the signed op-log; `refresh`
> pulls teammates' mutations into the local index; `history` exposes the verifiable
> chain of custody; `reconcile` cross-checks that the op-log still matches what was
> anchored.

## Dashboard

A local web UI for browsing team memory, managing teams and members, and onboarding
without pasting secrets into chat or shell history. **The [installer](../README.md#install)
already includes it**, so it is one command:

```bash
hippius-mem dashboard            # → your browser opens at the dashboard (or Setup if unconfigured)
hippius-mem dashboard --setup    # → jump straight to the Setup & Agent Wiring tab
# add --port <n> to pin the port (default is an ephemeral one)
# add --no-open to just print the URL instead of launching a browser
```

It starts a loopback server and **opens your default browser** at the one-shot token URL
(through a private page that forwards to it, so the token is not on a command line). If the
browser does not open — or you passed `--no-open`, or you are on a headless/SSH box (where
auto-open is skipped) — the URL is printed to **stderr**: open
`http://127.0.0.1:<port>/?t=<token>` by hand within 10 minutes. Over SSH, tunnel first:
`ssh -L <port>:127.0.0.1:<port> <host>`. When it did ask the system to open the page, it
also prints that page's `file://` path: if the system opened it in another app (an editor
registered for `.html` files) or nothing happened, open that path in your browser, or
re-run with `--no-open`. On Linux the page goes in a short-lived owner-only directory in
your home directory (`~/hippius-mem-dashboard-<random>`, removed once the link is used or
expires, or on Ctrl-C; one a killed dashboard left behind is removed by the next start
when it is still exactly what the dashboard made and older than 10 minutes), because snap browsers such as Ubuntu's Firefox cannot read `/tmp`; elsewhere it
goes in the temporary directory. The link works once: opening it again without the
dashboard's cookie (from another app, say) ends the session, and the page says why;
re-run `hippius-mem dashboard`. After Ctrl-C the dashboard waits up to 10 seconds for
requests still running; a second Ctrl-C stops it at once.

The dashboard is compiled behind the `dashboard` Cargo feature (it pulls in `axum`; the
default stdio server never links it). A hand build therefore needs the feature explicitly:

```bash
cargo install --path hippius-mem --features embeddings,dashboard,http-mcp,console
```

![The Hippius Memory dashboard](images/dashboard.webp)

- **One screen, three panes.** The left rail lists every vault in your config (your
  personal/catch-all profile plus each `[[teams]]`), with the vault this repo's git
  remote routes to badged **"This repo"**, and under it the open vault's **repos** with
  their note counts (`global` is the team-wide bucket). The middle shows the notes; the
  right pane shows the selected note. A vault's store is built and synced **lazily on
  first open**, so launch is instant. To show every vault regardless of where you launch
  it, the dashboard reads your **global** config
  (`${XDG_CONFIG_HOME:-$HOME/.config}/hippius-mem/hippius-mem.toml`) rather than a
  repo-local `./hippius-mem.toml` (that file scopes the MCP server to one team per repo)
  — it falls back to the cwd-local file only when no global config exists. Set
  `HIPPIUS_MEM_CONFIG` to point it at a specific config instead.
- **Summary first.** Above the list: live notes by type, the last 7 days of activity
  (added, edited, linked, forgotten, redacted — the same numbers as `hippius-mem
  report`), and the notes most reused by teammates.
- **Search and filters.** The search box ranks with recall across every repo of the
  vault, or only the selected repo. It composes with the type chips and with a tag
  filter (click a tag on a note). The top bar shows whether recall is **semantic** or
  **lexical** and when the vault last synced; click the sync pill to check for
  teammates' new notes.
- **Note detail.** Body, tags, author, version, and timestamps open instantly. **Load
  links and audit trail** fetches the note's links and its signed op history, each op
  marked **anchored** or **pending** — on request, because it re-reads and verifies the
  whole op-log.
- **Keyboard.** `/` focuses search, `j` / `k` (or the arrow keys) move through notes,
  `g` shows the 8px layout grid.
- **Four tabs: Notes, Taste, Team, Setup.**
  - **Notes:** read-only browsing, search, and audit verification (no `remember` / `edit` /
    `forget` / `redact` / `link` from the UI — note curation stays with your agent through
    MCP tools). Browsing and the repo and type filters work on the notes the vault sent
    when it opened; only a search asks the server again.
  - **Taste:** browse and edit taste profiles, and (as owner) accept or deny proposals.
    These are writes: a save or a decision appends a signed op, as the `taste` tool does,
    through the running `serve` daemon when it serves the vault. Proposers and authors
    show by the name this machine gave them and both ends of their address; hover for the
    full address, click to copy it.
  - **Team:** inspect the active vault's roster with human-friendly labels
    (`<state_dir>/<team>/member-labels.json`), review full untruncated SS58 addresses and
    confirm rosters by typing the roster code, and (as founder) mint one-line `hmem1:...`
    or TOML invites, incrementally add/remove members, provision/rotate keys, and edit
    git-remote org routing. An address typed for add, label or remove must be a valid
    Hippius address (checksum and network). The invite form takes the join deadline
    (`--expires`: default 14 days, or `never`; checked by the joiner's own clock and
    advisory, since the invite is not signed) and, only when ticked, a credential expiry
    (`--token-expires`, which the console may enforce: the member then loses bucket
    access until a new credential is installed by hand). The result shows both, the key
    prefix the sub-token was requested for (the gateway may not enforce it), and the
    24-digit safety code as six groups: compare every group with the teammate.
  - **Setup:** works even when no config exists yet — join a team via invite token/bundle,
    found a new team, start or upgrade a solo trial, wire/unwire any of the 18 supported
    coding agents, and run `hippius-mem init` on the current repo. When launched by
    `hippius-mem setup --web`, a handoff banner lets the human click **Finish & Return to
    CLI** to hand a secret-free summary back to the waiting terminal or coding agent.

> [!IMPORTANT]
> The dashboard serves your notes **decrypted** and accepts browser-direct onboarding
> secrets, so it binds **loopback only** (`127.0.0.1`) and is gated by three per-launch
> CSPRNG secrets:
>
> - a **single-use bootstrap token** in the printed URL (`/?t=…`), dead once exchanged and
>   10 minutes after launch if never used. The browser is opened on a private page
>   (mode `0600`, in a `0700` directory under the temporary directory, deleted at the
>   exchange) that forwards to the URL, so the token is never on a process command line.
>   The same token presented again by a browser without the session means someone else
>   has seen it: the session is ended and an error is logged; restart the dashboard.
> - an `HttpOnly; SameSite=Strict` **session cookie**, set by the exchange.
> - an **API key**, in the page the exchange answers with only, kept in the page's own
>   storage and required as the `x-hippius-dashboard-key` header on every `/api/*`
>   request, because browsers also send the cookie to every other port of `127.0.0.1`.
>
> Every `POST` also needs an exact `Host`-bound loopback `Origin` and
> `Sec-Fetch-Site: same-origin` (blocking cross-port loopback CSRF). The session ends
> after 30 minutes without a request (`SESSION_TTL`), 12 hours after launch whatever the
> activity (`SESSION_MAX`), or with the process — restart `hippius-mem dashboard` for a
> fresh URL. The listener has the `serve` daemon's connection limits: a connection that
> has not presented the session is held to short deadlines and a cap.
> Secret-bearing requests in Setup/Team forms (console tokens, recovery phrases, S3
> secrets, invite tokens) are read into buffers wiped when they drop, and the invite
> token goes back in a buffer wiped once sent. This is best-effort: copies the HTTP
> library and the browser keep are out of reach. They are never logged or persisted
> beyond `hippius-mem.toml` (mode `0600`) — founder mnemonics are **never** written to
> disk. The page is fully self-contained with strict CSP (nonced styles, zero
> `innerHTML`, zero external network loads).

## Architecture

The server is organized into **four planes**:

```mermaid
flowchart TB
    Agent["🤖 Coding agent<br/>(MCP client)"]

    subgraph Server["hippius-mem MCP server"]
        direction LR
        Identity["🔑 Identity<br/>SS58 + x25519 per dev"]
        Index["🔎 Index<br/>hybrid recall · pointers only"]
        Blob["📦 Blob<br/>XChaCha20-Poly1305 ciphertext"]
        Audit["⛓ Audit<br/>signed hash-chained op-log + Merkle"]
    end

    Bucket[("🪣 Shared team bucket<br/>Hippius S3 gateway")]
    Chain[("⚓ Hippius chain<br/>Merkle anchors · opt-in")]

    Agent -->|"remember · recall · get · …"| Server
    Index -->|"pointers, never bodies"| Agent
    Blob -->|"put / get ciphertext"| Bucket
    Audit -->|"append signed ops"| Bucket
    Audit -.->|"anchor roots (chain feature)"| Chain
    Bucket ==>|"refresh: replay + converge"| Index
```

| Plane | Responsibility | Status |
|-------|----------------|--------|
| **Index** | Hybrid retrieval over note summaries: a lexical keyword leg and a semantic leg (cosine over `Embedder` vectors) when the embedder carries signal beyond it, fused by magnitude into one relevance, then scaled by damped recency and reuse; maps a note id to its object key, content hash, scope, tags, and recency. Returns pointers, never bodies. The `Embedder` is pluggable: the default `HashEmbedder` (a deterministic keyword-overlap proxy that reports `contributes_semantic_leg() == false`, so a lean build ranks **keyword-only**) or, under `--features embeddings`, the dense `FastEmbedder` (local `bge-small-en-v1.5`), which does run the semantic leg. Index snapshots persist those vectors, so a cold process does not re-embed the corpus when the snapshot was written with the same embedding model; a keyword-only build computes and stores none. | ✅ In-memory (`InMemoryIndex` behind the `MemoryIndex` trait). Rebuildable from the bucket. |
| **Blob** | Stores each note as XChaCha20-Poly1305 ciphertext at key `{team}/{repo}/{mem_id}/ver_{ulid}` on the Hippius S3 gateway (the version segment is a `ver_`-prefixed ULID, newest-wins). | ✅ `S3BlobStore`; `MemoryBlobStore` fake for tests. |
| **Audit** | Tamper-evident trail: per-developer signed op-log batched into a periodic Merkle anchor. Op-log + convergence + Merkle anchoring are always on; on-chain submission is the opt-in `chain` feature. | ✅ Phase 2. See [SECURITY.md](SECURITY.md#phase-2--shared-op-log-convergence-and-verifiable-history). |
| **Identity** | Per-developer SS58 author identity (stamped on every note) and the per-developer S3 sub-token used to write. Mnemonic-derived SS58 + x25519, author bound to key, founder-signed team manifest, team-key wrapping/rotation. | ✅ Phase 3. See [SECURITY.md](SECURITY.md#phase-3--identity-teams-and-key-distribution). |

A note is a single self-contained fact. Each carries a one-line `summary` (surfaced
by `recall`) and a full `body` (returned only by `get`). Notes are scoped by `team`
(the shared namespace) and `repo` (`global` for team-wide), which is the cheap first
filter applied before semantic ranking.

> [!TIP]
> **The index is a derived, disposable cache** — it can be rebuilt at any time from
> the shared team op-log. `MemoryStore::sync` (the `refresh` tool) replays the signed,
> hash-chained op-log, converges it, and rebuilds the local index from the converged
> state — applying teammates' tombstones, not just their additions. This is how a
> machine with an empty index discovers what teammates have written.

### Cargo features

| Feature | Compiles | Needs at runtime |
|---------|----------|------------------|
| `chain` | `SubxtAnchor` — submits Merkle roots on-chain via signed `System::remark_with_event`. | A funded sr25519 account and a reachable Hippius node. |
| `console` | `ConsoleClient` + `eth_signer_from_mnemonic` + the `mint-token` and `invite` CLIs (api.hippius.com sub-token minting). | A network and the bucket owner's console API token (or a wallet-created account's mnemonic). |
| `dashboard` | The `hippius-mem dashboard` command — a loopback, token-gated `axum` web UI for browse / search / history over your vaults (read-only for notes; taste profiles and team management write), which opens your browser on launch (see [Dashboard](#dashboard)). Bundled by the installer. | Nothing beyond a browser; binds `127.0.0.1` only. |
| `embeddings` | `FastEmbedder` — the dense `Embedder` (`bge-small-en-v1.5` via local ONNX Runtime, or `minilm` via `embedding_model`), selected when `semantic_embeddings` is set. | A one-time model download into a private cache (~130 MB for the default `bge-small`; `minilm` is ~90 MB), checked against SHA-256 digests pinned in the binary (see [Retrieval honesty](SECURITY.md#retrieval-honesty)); embedding then runs locally. |
| `http-mcp` | `hippius-mem serve`, the `call` / `recall` / `get` / `remember` commands, and working `path-notes` (does nothing without it). | A free loopback port. The client commands need a running `serve` daemon and its token. |
| `s3-integration` | The `S3BlobStore` live round-trip test (stays `#[ignore]`d). | A real gateway endpoint and sub-token credentials. |
| `import` | The `hippius-mem import claude-mem` command — lifts durable observations from a local claude-mem `SQLite` store into team memory (see [Operating model](#operating-model)). | Links `rusqlite` (bundled `SQLite`); reads the claude-mem db read-only. |

**Default vs release size.** None of the features above are on by default, so a
plain `cargo build -p hippius-mem` stays on the lexical `HashEmbedder` and never
links ONNX Runtime, axum, alloy, subxt, or SQLite. The installer and
cargo-dist release artifacts enable `embeddings,dashboard,http-mcp,console` on purpose, without `embeddings` on Intel macOS (semantic
recall + local UI + shared HTTP daemon + console invite/minting; see [Retrieval honesty](SECURITY.md#retrieval-honesty)). Day-to-day
development should prefer the default (or `dashboard` alone) and avoid
`--all-features` unless you are exercising every optional surface — each combo
adds compile cost and grows `target/`. `Cargo.lock` still lists optional crates
even when you do not build them; that is lockfile resolution, not the linked
binary.

## Scope by phase

An honest statement of what is built now versus planned.

- ✅ **Phase 1.** Single-machine memory engine — `remember`/`recall`/`get` with
  client-side XChaCha20-Poly1305 encryption, an in-memory hybrid index, and the S3 blob
  store — plus shared blob storage and cross-machine discovery.
- ✅ **Phase 2 — done.** Developer-signed append-only op-log in the shared bucket,
  convergence with tombstones (replacing blob-listing rebuild), Merkle batch anchoring
  with opt-in on-chain submission (`chain` feature), and the `refresh` / `forget` /
  `link` / `history` tools.
- ✅ **Phase 3 — done.** Mnemonic-derived identity (SS58 + x25519, author bound to key),
  founder-signed team manifest with membership filtering, team-key wrapping /
  provisioning / forward-readable rotation, and `console`-gated sub-token minting
  (`mint-token` CLI).
- 🚧 **Phase 4 (current) — done, except disk-based ANN.** Built: **epoch-tagged note
  encryption** with an in-store key-ring (each note seals under its write epoch's key;
  readers decrypt with whichever epoch key they hold, so notes from an old epoch stay
  readable after rotation); **authoritative sync** (`MemoryStore::sync` prunes the *live*
  index down to the converged set via `MemoryIndex::retain`, so a removed member's or
  tombstoned note is dropped on the next sync — not only on a cold rebuild);
  **cold-start index snapshot/restore** plus **incremental op-log tailing** (restore the
  latest snapshot and converge only newer ops, with a full-rebuild fallback when a
  late/out-of-order op or membership change is detected); the **`reconcile` integrity
  tool** (local op-log-vs-anchors check; trust-minimized suppression detection via
  `reconcile_with_chain` under `chain`); the **`edit` tool**; a **convergence/partition
  stress suite**; and **criterion benches** for the measured perf pass.
  ⏳ Still deferred: **disk-based ANN (LanceDB)** for scale.

## Operational limits

Stated plainly, with a plan, not an apology.

**The index is in-memory and rebuilt from the op-log.** `InMemoryIndex` holds nothing
durable of its own; every `recall` result exists because `sync` replayed and converged
the signed op-log — restoring the latest snapshot and tailing only the newer ops when
one exists, or a full cold rebuild when it does not (see
[Architecture](#architecture)). There is no persistent index today.

**`history` and `sync` re-verify op signatures on every call.** `OpLogStore::read_all`
re-derives trust from the ops themselves rather than trusting a previous read: it
verifies each op's signature and walks each author's hash chain every time (see
[Threat model — honest limits](SECURITY.md#threat-model--honest-limits)). That
re-verification is what makes the untrusted-bucket model hold, and it is also the cost
that scales with op-log length.

**Measured ceiling.** A ~590-op log took ~20 s to fetch cold, because the Hippius
gateway saturates on the fan-out of many small op objects before the client does. This
is recorded in-repo, not only in team memory: `hippius-mem-core/src/oplog/store.rs`
(the doc comment on `OPLOG_FETCH_CONCURRENCY`) reports the same log took ~35 s at 16
in-flight GETs and ~20 s at 64 — the gateway saturating, not the client — from the
measurement pass in PR #37. Op-log length, not note count or bucket size, drives
cold-sync latency: the log records every mutation (including edits and tombstones), so
a long-lived team accumulates more ops than notes.

**Listing the log.** A sync that finds a teammate's write lists every op key, at most
1,000 per request. That took 17 to 22 s one page after another at 23,000 ops. Since #231
the key space is cut into ranges and up to eight are listed at a time, which took 2 to
6 s on the same team (the gateway's speed varies between runs). A gateway that answers a
range out of order gets the sequential listing instead. What remains is one GET per op on
a machine that has never read the log: 23,000 ops at the rate above is an estimated 13
minutes, once per machine.

**What this means operationally.** Cold-sync latency degrades with a team's op-log
length well before the index, encryption, or anything else in the pipeline becomes the
bottleneck — a team with a long history sees slow cold syncs first. This lands hardest
on a brand-new machine joining an established team's bucket, or any restart with no
local snapshot. The Phase 4 checkpoint/snapshot path (see
[Scope by phase](#scope-by-phase)) makes every *subsequent* sync on that machine
incremental, so the cost is paid once per machine, not once per sync.

**Plan of record.** Port the op-log to S4/hippius-log when it lands: a log-native store
removes the many-small-objects-over-S3 fan-out this measurement blames, rather than
tuning around it. LanceDB ANN for the index (already the deferred item above) is the
next answer after that, for `recall`'s cost rather than cold sync's. Both are named as
the plan, not scheduled work in this program — S4/hippius-log does not exist yet to
port to.

