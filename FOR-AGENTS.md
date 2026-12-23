# Agent setup for hippius-mem

You are a coding agent. The human wants **hippius-mem** installed and working
in their environment. Follow this playbook end to end. Do not skip steps. Do
not invent credentials. Do not print, log, commit, or paste secrets into the
repo, the shell history on argv, or chat.

This file is the installer for agents. Humans can follow
[README.md](README.md) instead.

## Goal

When you finish, all of the following are true:

1. The `hippius-mem` binary is on `PATH` (or at a path you recorded).
2. A config file exists at
   `${XDG_CONFIG_HOME:-$HOME/.config}/hippius-mem/hippius-mem.toml` with mode
   `0600`. It is **never** written into a git checkout.
3. The agent the human is using is wired: MCP for most clients, the
   memory-provider plugin for Hermes.
4. The **human's project repo** (not this source checkout) is provisioned with
   `hippius-mem init`.
5. `hippius-mem doctor --offline` succeeds.

## Hard rules

- **Secrets stay off the tree.** Never write `hippius-mem.toml`, invite
  bundles, mnemonics, `team_key_hex`, S3 `secret`, or `author_seed_hex` into
  the project. `init` gitignores only `hippius-mem.toml` among these; bundles and
  mnemonics are not ignored, so keep them outside every git checkout. After a
  successful join, ask the human to delete the bundle and its copies.
- **Do not echo secrets.** Prompt via `/dev/tty` or the installer's own
  prompts. If you must pass a secret, use the installer / CLI, not `echo` on
  argv.
- **Do not init this vendor clone.** `install.sh` skips `init` when cwd is
  this checkout *only if* it can see the script inside the clone
  (`SOURCE_ROOT`). `curl | sh` has no `SOURCE_ROOT` and **will init cwd**.
  `--no-init-here` skips `init` for default / `--bundle` / `--update`. It has
  **no effect** with `--solo`: that runs `quickstart`, which always inits the
  cwd git repo. Never run `--solo`, `quickstart`, or unadorned `curl | sh`
  from this checkout.
- **Do not create a Hippius account for them.** If they have no team bucket,
  use the local trial (`--solo`).
- **Prefer the installer.** Do not hand-roll `cargo install` unless the
  installer cannot run.

## 0. Detect state (one command)

First check if `hippius-mem` is already installed and inspect everything in one shot:

```sh
command -v hippius-mem && hippius-mem status --json
```

`hippius-mem status --json` is read-only and secret-free. It tells you:
- `features` (whether `embeddings`, `dashboard`, `http_mcp`, `console` are compiled in)
- `config_exists`, `config_valid`, `config_path`, and all configured `profiles` (with `is_founder`, `author_ss58`, `orgs`)
- `agents`: every supported coding agent with `detected` and `wired` status
- `repo`: whether cwd is a git repo, whether it is this vendor checkout (`is_vendor_checkout`), whether mandates/hooks/`jq` are present
- `next_steps`: exact recommended commands for the current state

Branch on the result:
- Binary missing → [1. Install the binary](#1-install-the-binary).
- Binary present, `config_valid: false` → [2. Configure (zero-leak secret handoff)](#2-configure).
- Binary and config valid → [3. Wire the client](#3-wire-the-client) (if your client has `wired: false`), [4. Provision the human's project](#4-provision-the-humans-project) (if `mandates_installed: false`), then [5. Verify](#5-verify).

Also detect the **project repo** you should provision: the human's working
directory if `repo.is_git_repo` is true and `repo.is_vendor_checkout` is false.
If you are running inside a clone of `thenervelab/hippius-mem`, that clone is
the vendor tree; the project to provision is wherever they actually work.

## 1. Install the binary

Need git, a network, and a POSIX shell (plus curl, unless you
run it inside a clone that has Rust). Rust/cargo is **not** required when a runnable prebuilt exists
for this OS/arch: `scripts/install.sh` fetches the latest GitHub Release from
`thenervelab/hippius-mem`, verifies the sha256, smoke-tests `hippius-mem
--version` before placing the binary, and installs it. A checksum that does not
match or cannot be fetched, or a release without a signature file, stops the
install with a non-zero exit: tell the human, and do not retry with
`--from-source` unless they agree. Otherwise (no release
asset, or a Linux host with older glibc < 2.38 / no AVX2 where `--version`
cannot run) the installer automatically builds this checkout, or without one
the latest release's tag, from source and bootstraps
rustup if `cargo` is missing (`cargo install` with `--features
embeddings,dashboard,http-mcp,console`, without `embeddings` on Intel macOS). Trust the installer's own report:
`sh scripts/install.sh --dry-run` prints the prebuilt URL it would try, and a
real run logs why when it falls back to a source build.

The ~130 MB embedding model is downloaded the first time an embedder is
built. `quickstart` downloads it during its probe. With an S3 config that can
use the shared daemon, `hippius-mem install` starts `serve`, which loads the
model; `join` does not. If the daemon is not ready within 8 seconds, `install`
removes the service and uses stdio. In that case, let a stdio session finish
downloading the model, then run `hippius-mem install --agent <client>` again
and reconnect. If `quickstart` fails with an `Embedding(...)` error, it removes
the new config, so fix the cause (often access to the Hugging Face CDN) and run
it again.

**From a clone of this repo** (preferred — the human can read the script):

```sh
if git rev-parse --is-inside-work-tree >/dev/null 2>&1 \
  && [ -f "$(git rev-parse --show-toplevel)/hippius-mem/Cargo.toml" ]; then
  CLONE=$(git rev-parse --show-toplevel)
else
  git clone https://github.com/thenervelab/hippius-mem
  CLONE=$PWD/hippius-mem
fi
```

Pick **one** onboarding mode. `--no-init-here` is for commands run *inside*
the clone. `--solo` must run from the **human's project** — `quickstart`
always inits the cwd git repo, and `--no-init-here` does not stop it.

| Situation | Command |
|---|---|
| Human has no team / no Hippius bucket yet | `cd <their-project> && sh "$CLONE/scripts/install.sh" --solo` |
| Human wants browser-guided onboarding (join, found a team, or upgrade — zero secrets in chat) | Install binary (`cd "$CLONE" && sh scripts/install.sh --no-init-here`), then run `hippius-mem setup --web --json` (step 2) |
| Human has an invite file (`hmem1:...` compact token or TOML bundle) and no config yet | `cd "$CLONE" && sh scripts/install.sh --bundle <file> --no-init-here` |
| Human is the founder and has the four team values (namespace, bucket, team key, S3 sub-token) | `cd "$CLONE" && sh scripts/install.sh --no-init-here` (prompts on `/dev/tty`) |
| Update to the latest published release (keeps the config) | [Upgrade an existing install](#upgrade-an-existing-install) |
| Rebuild this checkout's source (does not pull) | `cd "$CLONE" && sh scripts/install.sh --update --no-init-here` |

If a config already exists and the human has an invite (`hmem1:...` or TOML bundle),
do not delete the config. Either launch `hippius-mem setup --web --json` so they can
paste it in the browser and pick routing, or ask which repositories should use the
new team and run `hippius-mem setup --invite <file> --orgs <host/org[,...]> --json`
(legacy equivalent: `hippius-mem join --bundle <file> --orgs <host/org[,...]>`). Do
not guess the routing. A duplicate team name or a different gateway is refused.

You will `init` the human's project in step 4 (except `--solo`, which already
did).

**Without a clone:** never `curl | sh`. Without a clone `SOURCE_ROOT` is empty
and `init` runs in **cwd** unless you pass `--no-init-here`. Download the file into the human's own home directory (not a fixed
name in the shared `/tmp`, where another local user could put a file of
their own first), then pass flags:

```sh
mkdir -p ~/.cache/hippius-mem
curl -fsSL https://raw.githubusercontent.com/thenervelab/hippius-mem/main/scripts/install.sh -o ~/.cache/hippius-mem/install.sh
cd <their-project> && sh ~/.cache/hippius-mem/install.sh --solo
```

For `--bundle` / four-values without a clone:

```sh
sh ~/.cache/hippius-mem/install.sh --bundle <file> --no-init-here
# or: sh ~/.cache/hippius-mem/install.sh --no-init-here   # prompts on /dev/tty
```

then `init` their project in step 4. The script reads secrets from
`/dev/tty`, not stdin.

If `~/.local/bin` or `~/.cargo/bin` is not on `PATH`, add it for this session
and tell the human to add it permanently. The installer prints that reminder.

Intel macOS prebuilts are lexical-only (`hippius-mem-lean`), and
`--from-source` does not help there: ort-sys ships no ONNX Runtime for that
target, so the installer builds without embeddings unless `ORT_LIB_PATH` is set. See README "Retrieval honesty".

## 2. Configure

Skip this section if `--solo` or `--bundle` already wrote a valid config (`hippius-mem status --json` shows `config_valid: true`).

**Recommended for agents whenever secrets are involved (join a team, create/found a team, or upgrade):**
Use the **loopback browser handoff**. The human enters their invite token, S3 credentials, or hippius-console API token directly into `127.0.0.1` in their browser — **zero secrets ever enter chat, your context window, argv, or shell history**:

```sh
hippius-mem setup --web --json
```

`setup --web` launches the local dashboard in setup mode (works even with no config yet), opens the browser (or prints the one-shot URL on stderr if headless), waits until the human completes setup and clicks **Finish & Return to CLI**, and returns secret-free JSON (`team`, `bucket`, `author_ss58`, `config_path`).

**Solo trial (no Hippius bucket yet):** first ask the human which namespace to use (default `trial`; permanent — `upgrade` cannot rename it):

```sh
hippius-mem setup --solo --team <name> --json
```

(Legacy equivalent: `cd <their-project> && hippius-mem quickstart --team <name>`; avoid running bare `quickstart` inside this vendor clone.)
Upgrade later via `hippius-mem dashboard --setup` (Upgrade tab) or `hippius-mem upgrade --bucket <name> --access-key-id <id>`.

**Join a team from a saved invite file (no TTY needed):** works with BOTH the new compact single-line `hmem1:...` invite token and legacy TOML bundles:

```sh
hippius-mem setup --invite <file> --json
# Adding a 2nd team to an existing config:
hippius-mem setup --invite <file> --orgs <host/org[,...]> --json
```

It mints a per-machine `author_seed_hex` (and X25519 key), writes the `0600` config, publishes the member key, and returns `author_ss58` so the human can share it with their founder. Ask the human to delete the invite file afterwards. Do not ask for or invent a mnemonic to get the install working.

**Team & member management (`hippius-mem team` & `hippius-mem dashboard`):**

- Inspect roster, human labels, roles, confirmation status, and pending invites (read-only):
  `hippius-mem team members --json`
- Assign a human-friendly label to a member SS58:
  `hippius-mem team label <ss58> <name> --json`
- Update a team's git org routing without hand-editing `0600` TOML:
  `hippius-mem team route <team> --orgs <host/org,...> --json`
- Open the full local UI for browsing notes, managing teams/members, minting invites, and wiring agents:
  `hippius-mem dashboard`

**Founder and admin commands need the human's explicit request.** An install,
an update or a failed check is not a request. Do not run `team create`,
`team invite`, `team add-member`, `team remove-member`, `publish-membership`,
`provision`, `rotate`, `remove`, `recover`, `admin rekey` (any form except
`--status`), `admin share-epoch-keys`,
`admin keycheck publish`, `admin quarantine --remove`, `admin repair-lifecycle --note`,
`gc` (without `--dry-run`), or
`admin roster confirm`, `restore` or `reset` unless the human asks for that
exact action. When the human asks you to mint an invite, prefer either the
local dashboard (`hippius-mem dashboard`) or `hippius-mem team invite --name <label> --out <0600-path> --json` so the invite secret never enters stdout/chat.

**Minting authenticates as the bucket owner with the console API token.** `team invite`,
`invite`, `mint-token` and `team create` (without `--access-key-id`) sign in to
api.hippius.com with the owner's hippius-console **API token** (console → Settings → API
Token). Have the human save it to a `0600` file themselves and pass
`--api-token-file <path>`, or set `HIPPIUS_MEM_API_TOKEN` in their own shell, or use the
dashboard. Never ask them to paste it into chat: it grants full access to their account.
Console accounts (email or social sign-in) have **no recovery phrase** the human holds, so
do not ask for one, and never substitute a Drive phrase or another wallet's phrase:
it signs in as a different, empty account and the mint fails with
`One or more buckets not found` (the error names the account the phrase opened).
`--mnemonic-file` / `HIPPIUS_MEM_MNEMONIC` is only for a wallet-created account.

- **Never confirm a roster for the human.** Show them every member, the
  founder and the version (`hippius-mem team members --json` or `admin roster show`),
  and let them confirm via CLI or the Dashboard's **Confirm This Roster** button.
- **"Nothing to confirm"** means no manifest or wrapped team key was found. It
  does not mean the bucket has no notes. Do not run `confirm none` or publish a
  first manifest to clear the message. If the human expected a manifest, stop
  and check the team, bucket, endpoint and `founder_ss58`.
- **`admin rekey --finish --confirm` deletes data for the whole team.** It
  removes the older key epochs, and the note copies sealed under them, from
  the bucket. Run it only when the human asks for it after reading
  `hippius-mem admin rekey --status` with them. `hippius-mem admin reseal`
  only re-seals the human's own notes and is safe to run.
- **`provision --retire-classical` cannot be undone.** It is for the founder only. Run it
  only when the human asks for it and confirms that every member's machine runs 0.15.0 or
  later. A machine on an older release stops seeing membership changes, removals included,
  and says so only in its log. If the command lists something in the way, it changed
  nothing: show the human the list.
- **Never set or change `founder_ss58` or `founder_pq_fingerprint` yourself.**
  They are the team's trust anchors. `team create` and `join --bundle` write
  them; for an older team, `hippius-mem doctor` prints the fingerprint to add
  once the team's manifest is hybrid, and the human checks it with the
  founder before adding it. A wrong value makes the team read as having no
  member list.
- **A first manifest filters out notes by every author it does not list.**
  Follow [Publish the first manifest](docs/TEAMS.md#publish-the-first-manifest)
  with the human.

Then continue with steps 3–5. Do not stop here.

## 3. Wire the client

The shipped binary speaks MCP over **loopback streamable HTTP** (`hippius-mem
serve`, one process shared by sessions) and over **stdio**. `install` writes
the right shape for each supported client (`claude`, `claude-desktop`, `grok`,
`codex`, `gemini`, `hermes`, `openclaw`, `cursor`, `windsurf`, `antigravity`,
`agy` [alias `antigravity-cli`], `opencode`, `vscode` [alias `copilot`], `zed`,
`cline`, `roo` [alias `roo-code`], `amp`, `kiro`). Hermes is different: it is a
**memory-provider plugin**, not an MCP server.

A successful installer run, or a `quickstart` without `--no-wire`, already ran
`hippius-mem install --all-detected`. If a client was skipped, setup stopped
early: ask before you change its config or provider, wire the human's client
with `--agent`, then finish steps 4 and 5. From an
agent session, never run a bare `hippius-mem install` — that no longer silently
rewrites every local client's config. Name the human's client:

```sh
hippius-mem install --agent hermes          # Hermes memory provider
hippius-mem install --agent grok,codex      # those two only
hippius-mem install --agent agy,opencode    # Antigravity CLI + OpenCode
hippius-mem install --agent cursor,vscode   # Cursor + VS Code
hippius-mem install --agent windsurf,zed    # Windsurf + Zed
hippius-mem install --agent antigravity     # Antigravity IDE only
hippius-mem install --agent claude-desktop  # Claude Desktop only
hippius-mem install --agent cline,roo       # Cline + Roo Code
hippius-mem install --agent amp,kiro        # Sourcegraph Amp + AWS Kiro
hippius-mem install --agent claude          # Claude Code only
hippius-mem install --all-detected          # Claude + every product dir that exists
```

`--agent <name,...>` **will** create those clients' config files. Detection
is directory presence and will not invent `~/.codex` or `~/.cursor` on a machine
that has never run them. Hermes honours `HERMES_HOME` and `--hermes-profile`; a
flow-style `memory: { ... }` or `mcp_servers: { ... }` mapping is refused
(block YAML only). Do not put mandates in `SOUL.md`.

**Grok.** Native entry is `~/.grok/config.toml`. It also shares
`.claude/settings.json`; `hippius-mem init` in the project (step 4) plants the
hook shim. Re-run `hippius-mem init` if the shim is missing.

**HTTP daemon clients, after install.** On a single catch-all S3 profile,
HTTP-capable clients point at `http://127.0.0.1:17432/mcp`. A second team profile
or an org-routed sole profile keeps them on stdio, and each stdio session proxies
through the same daemon for its repository's team; a local trial vault keeps them
on standalone stdio. All of that is expected. If tools are missing on an HTTP client, run
`hippius-mem install --agent <client>`, then reconnect. Never run `serve` on a
`storage = "local"` vault: it can hold the vault's write lock and block
`upgrade`.

**HTTP daemon and `repo` (REQUIRED).** Clients sharing `hippius-mem serve`
connect to one process with no per-client cwd, so `recall`, `brief`, and
`remember` on the HTTP daemon **require** `repo` and refuse an omitted `repo`.
Always pass `repo` set to the repository's name (from the `origin` git remote
or repo directory) or `"global"`.

**Any unlisted stdio MCP client without an adapter.** Register this entry,
substituting the real absolute paths (`command -v hippius-mem` and the config
path from step 2):

```json
{
  "mcpServers": {
    "hippius-mem": {
      "command": "/absolute/path/to/hippius-mem",
      "args": [],
      "env": {
        "HIPPIUS_MEM_CONFIG": "/absolute/path/to/hippius-mem.toml"
      }
    }
  }
}
```

Write it in the client's **user** config, not as a committed project file,
unless the human asks for a repo-local MCP entry. Do not hand-paste JSON into
Claude Code, Claude Desktop, Grok, Codex, Gemini, Hermes, OpenClaw, Cursor,
Windsurf, Antigravity IDE, Antigravity CLI (`agy`), OpenCode, VS Code, Zed,
Cline, Roo Code, Amp, or Kiro — those all have native adapters; use
`hippius-mem install --agent …`. Hermes in particular must not get an MCP
entry: `install --agent hermes` drops a memory-provider plugin into
`$HERMES_HOME/plugins/hippius-mem/` and sets `memory.provider`.

For semantic (paraphrase-matching) recall the binary must be the
`--features embeddings` build, which is what `scripts/install.sh` produces
everywhere except Intel macOS.
A lean build ranks by keyword overlap only.

Client matrix (hooks vs honor-system): [docs/AGENTS-SUPPORT.md](docs/AGENTS-SUPPORT.md).

## 4. Provision the human's project

In **their** project directory, once:

```sh
cd <their-project> && hippius-mem init
```

This writes the mandates block into `CLAUDE.md` and `AGENTS.md`, installs the
recall/remember hooks for Claude Code (and Grok via the shim), and gitignores
local state. It does **not** write `~/.claude.json` — MCP registration is
`hippius-mem install --agent claude` (step 3). Do not rely on `init` to wire
Grok, Codex, Gemini, Hermes, or OpenClaw.

Do this for every project they want the loop in. `auto_init = true` in the
user-global config works only when Claude Code starts the **stdio** server and
its safety checks pass. The HTTP daemon never provisions a project, so run
`init` in each one. Leave `auto_init` off unless they ask.

To update the binary later, follow [Upgrade an existing install](#upgrade-an-existing-install).
A provisioned project needs no `init` after it.
If `init` refuses to update a mandates block, ask before you use
`--allow-overwrite-tracked`. A clean hook check does not prove that the mandates
are current.

`--no-hooks` is only for environments that must not run Claude Code hooks.

The hooks need `jq` at runtime. Check `command -v jq`; if it is missing,
install it (`brew install jq` / `apt-get install -y jq`). Without it the
recall gate passes every edit through and only reports itself inactive
(`hippius-mem doctor` warns when `.claude/hooks` is installed and `jq` is
missing from `PATH`, though it does not fail the run).

## 5. Verify

```sh
hippius-mem doctor --offline
```

That is the installer's validation. After a team join or a live bucket,
also run `hippius-mem doctor` (no flag) to probe the gateway with the minted
credentials. `--offline` fails if the Hermes wiring is incomplete, but only warns
if Hermes uses another memory provider. It checks one Hermes home: `HERMES_HOME`
if that directory exists, otherwise `~/.hermes`. Ask before you switch providers,
and do not treat a warning or a skipped Hermes check as success.

If the human is on Hermes, **restart the agent** after doctor succeeds. The
memory-provider plugin loads on the next process; this session will not pick
it up.

If doctor fails, read the error; the usual first-run miss is an empty
`bucket` because the config file the server loaded is not the one you wrote.
See [docs/REFERENCE.md § Configuration](docs/REFERENCE.md#configuration).

## Upgrade an existing install

Do this only when the human asks. An "update available" notice is not a request: tell the
human once and carry on.

1. **Look.** Run `hippius-mem self-update --check` and `hippius-mem status --json`. Note the
   installed version and every client with `wired: true`.
2. **Read** the `### Upgrading` notes in [CHANGELOG.md](CHANGELOG.md) for every release after
   the installed one. If they give an order for the team's machines, show it to the human
   before you go on.
3. **Update the binary:** `hippius-mem self-update`. It checks the release signature, keeps
   the old binary, and restarts the shared daemon if it was running. If the new binary does
   not start, it puts the old one back.
   - **Homebrew or source install:** it changes nothing and prints the command to run.
   - **0.11.0 or older:** there is no `self-update`. Download the installer again
     ([step 1](#1-install-the-binary)) and run
     `sh ~/.cache/hippius-mem/install.sh --no-init-here`. It wires every client it detects,
     not only the ones already wired, so ask first.
   - **A signature or checksum check fails:** stop and tell the human.
   - **The binary moved** from `~/.cargo/bin` to `~/.local/bin`: use the new path in step 4,
     then ask the human before you delete the old copy. While the old one is first on `PATH`,
     hooks still run it.
4. **Refresh the clients:** `hippius-mem install --agent <the wired clients>`. This updates
   the Hermes plugin and the rules outside the repositories, and starts the daemon again.
5. **Ask the human to reconnect every client:** `/mcp` in Claude Code, a restart for Hermes,
   a reconnect or restart for the others. Until then an open session keeps the old tools.
6. **Projects need no `init`.** Coming from 0.12.0 or older, the next session in a project may
   change its hook files and `.claude/settings.json`; coming from 0.13.0, only
   `.claude/settings.json`. Show the human that diff to commit. A committed `CLAUDE.md` or
   `AGENTS.md` keeps its old rules block: ask, then run
   `hippius-mem init --allow-overwrite-tracked` to update it.
7. **Check:** `hippius-mem doctor --offline`, then `hippius-mem doctor` for a team bucket. A
   `hooks:` warning that is still there after a session has started in the project means that
   someone edited the file it names. `init` overwrites it, so ask first and review the diff
   with the human.

To undo, run `hippius-mem self-update --rollback`, then steps 4 and 5 again.

Never run `provision`, `provision --retire-classical` or `admin rekey` as part of an upgrade.
They act on the whole team, and the founder decides when.

If a tool answers ``unknown field `ids` `` or ``unknown field `note_type` ``, the shared daemon
is still an older version: do step 4.

## 6. After setup — how the agent must behave

hippius-mem only works if you use it. In the provisioned project:

1. **Recall before you act.** Before the first edit, and again when the task
   shifts, call `recall` (tool name may be `mcp__hippius-mem__recall` or
   plain `recall`) with `text` set to a query for the feature, bug, or
   subsystem and `repo` set to this repository's name (from the `origin`
   remote or directory name, or `"global"` for team-wide only — required on
   the shared HTTP daemon). Read the summaries; `get` any that look relevant.
   Narrow a search with `note_type`, `tags`, `author`, `updated_since` or
   `updated_until`. Open several notes at once with `get` and `ids` (up to 20),
   and ask again for any id listed in `omitted`.
2. **Remember after you learn.** Store a durable note with `note_type` of
   `decision`, `gotcha`, `convention`, or `reference`, always passing `repo`
   (`"<repo-name>"` or `"global"` — likewise required on `brief` and
   `remember` on the HTTP daemon) — one self-contained fact per note, with a
   keyword-rich summary. Do not store session trivia or anything already
   obvious from the code or git.
3. **Subagents.** When you spawn a subagent, tell it to recall (passing
   `repo`) before changes and remember (passing `repo`) durable findings.
4. **Coding taste.** When the human corrects your style (comments, naming,
   structure, error handling, language idioms) or states a lasting
   preference, save it with the `taste` tool: `action: "append"`, `topic` set
   to the language (`"rust"`, `"typescript"`, ...) or category
   (`"comments"`, `"structure"`, `"general"`, ...), and `rule` set to the
   preference in one line. Say in one line what happened, from the result's
   `outcome`: `saved` means it is in team taste; `proposed`, `seconded` or
   `already_proposed` means it waits for the team owner (only the founder key
   changes team taste) and, when `saved_personally` is true, already applies
   to this user's own agents. Never call a proposal saved. For a preference
   only this user wants, pass `scope: "personal"`. When they withdraw
   a preference, use `action: "remove"` with the same `topic` and `rule`.
   Taste is team-wide unless you pass `repo` for a repository override. Where
   no hook injects taste for you (see below), call `taste` with
   `action: "get"`, `file_path`, and `repo` before writing code in a
   language. Hermes has no `taste` tool: run `hippius-mem taste` in a shell.
5. **When a call fails, read the message.** It usually names the fix. The kind of
   failure is in `structuredContent.error.code`:

   | Code | What to do |
   |---|---|
   | `conflict` | The note changed. `get` it again, merge your change, retry with the new `version`. |
   | `near_duplicate` | `edit` or `link` the note it names. Pass `force: true` only for a different fact. |
   | `already_exists` | Read what is there, then change it with its `version`. |
   | `busy` | Too many calls at once. Try again shortly. |
   | `read_only` | Another session holds the local vault. Try again when it ends. |
   | `outcome_unknown` | The write may have happened, or may still happen. Do not repeat it. |
   | `key_unavailable`, `unauthorized`, `not_owner` | Tell the human. You cannot fix it. |

   The full list is in [docs/REFERENCE.md](docs/REFERENCE.md).

Claude Code and Grok: hooks enforce (1), nudge (2), deliver the matching coding
taste before the first edit in each language lands (that edit is refused once
with the taste attached; re-issue it), and at stop hand the agent
`hippius-mem taste check`'s review of the files the session edited. Cursor CLI
also runs the edit gate, but its Stop hooks did not run in tested `-p`
sessions, and the Cursor editor was not tested. Antigravity runs the edit gate
only. Follow all five rules in every client.

## If something is blocked

| Problem | What to do |
|---|---|
| No Hippius bucket | `--solo` / `quickstart` from **their** project, not this clone. Do not block on an account. |
| Human does not have the four team values | Ask for an invite bundle from their founder. Do not invent a namespace. |
| Intel macOS and they need semantic recall | No supported build: recall there is lexical. A source build has it only with an ONNX Runtime the human built (`ORT_LIB_PATH`). Tell them; do not retry `--from-source`. |
| `bucket is required but empty` | Wrong config path. Pin `HIPPIUS_MEM_CONFIG`. |
| MCP tools missing in this session | Restart the client after `hippius-mem install`. Adapters write native files (Grok/Codex TOML, etc.), not the generic JSON snippet. |
| Hermes still has no recall/remember after install | Restart Hermes. The memory-provider plugin loads on the next process; this session will not pick it up. Do not paste MCP JSON into Hermes. |
| Installer says `no TTY available; skipping the config prompt` | No terminal, so the four-values prompt cannot run. The installer still wires detected clients, skips `doctor`, and exits 0 with a `config: ... NOT WRITTEN` line, so do not read its `Done.` as success. In order of preference: have the human run the same `install.sh` command in their own terminal; get an invite bundle **file** and use `--bundle <file>` / `join --bundle <file>` (reads the file, no prompt); or `--solo` / `quickstart` for a trial, which need no TTY. Hand-writing the toml is the last resort the installer itself describes, and only with values the human supplied verbatim: a namespace that differs by one byte partitions their notes silently. |
| `a config already exists at …` from `quickstart` / `--solo` | Look at the file before deciding. If it holds a `bucket` and `secret`, it is the human's real config: keep it, run `hippius-mem doctor`, and continue from [Wire the client](#3-wire-the-client). If it is a `storage = "local"` config, **keep it: it holds the key to the trial vault.** When the probe returns an error, `quickstart` removes its new config, so a config left behind usually means that a later step failed or the run was stopped. Run `hippius-mem doctor`, fix the error, then continue from step 3. Delete the file only if the human confirms that the vault holds nothing they need. |
| You are in the hippius-mem source repo | Install from here; `init` the human's other project, not this one. |
