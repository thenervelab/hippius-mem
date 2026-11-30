<div align="center">

# Hippius Memory

### Team memory for coding agents that your security team will actually approve.

**Encrypted on your machine, stored in your Hippius bucket, every change
cryptographically provable — so a lesson learned once is never learned twice.**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/thenervelab/hippius-mem)](https://github.com/thenervelab/hippius-mem/releases)
[![Rust](https://img.shields.io/badge/Rust-1.99.1-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Protocol](https://img.shields.io/badge/MCP-stdio_+_HTTP-6E56CF)](https://modelcontextprotocol.io/)
[![Encryption](https://img.shields.io/badge/encryption-XChaCha20--Poly1305-2EA043)](docs/REFERENCE.md#configuration)
[![Audit](https://img.shields.io/badge/audit-signed_op--log_%2B_Merkle-blue)](docs/SECURITY.md#phase-2--shared-op-log-convergence-and-verifiable-history)
[![Status](https://img.shields.io/badge/status-active-success)](docs/REFERENCE.md#scope-by-phase)

</div>

> [!TIP]
> **Using a coding agent?** Point it at **[FOR-AGENTS.md](FOR-AGENTS.md)**.
> That file is the installer: it puts the binary on your PATH, writes config,
> wires the client you are in, and provisions your project. You should
> not have to do the steps below by hand.

```sh
git clone https://github.com/thenervelab/hippius-mem
cd hippius-mem && sh scripts/install.sh
```

*(needs the four team values from your founder — or an invite bundle; see [Install](#install). No bucket yet? `sh scripts/install.sh --solo`.)*

---

AI coding agents start every session from zero. They forget the decision you made last
week, the gotcha that cost you an afternoon, the convention the team agreed on — and
each teammate's agent rediscovers all of it independently.

**Hippius Memory fixes that.** It is an [MCP](https://modelcontextprotocol.io/) server
that gives your agents one shared, long-term memory — built so that adopting it is a
security *non-event*:

- **Encrypted on your machine.** Notes are sealed with XChaCha20-Poly1305 in-process,
  **before** they leave it; the storage gateway only ever sees ciphertext.
- **Stored in your bucket.** One team-owned bucket on the
  [Hippius](https://hippius.com) S3 gateway — decentralized storage, no vendor database,
  no third-party memory service holding your notes.
- **Every change provable.** Each mutation is a signed, hash-chained op with a Merkle
  inclusion proof anyone can verify — no need to trust the server, or us.

An agent recalls what is relevant *before* it acts and remembers what is worth keeping
*after* it learns — automatically, because installing it wires in the hooks that enforce
the loop.

**Pricing.** The `hippius-mem` binary itself is free — Apache-2.0, no per-seat fee:
install a prebuilt from [GitHub Releases](https://github.com/thenervelab/hippius-mem/releases)
or build from source. What you pay for is what you already pay for: your team's
Hippius storage subscription, since the bucket your memory lives in is a Hippius
bucket — hippius-mem adds no seat, account, or subscription of its own. There is
**no free tier**; to try it without a bucket, use the local trial vault
(`--solo`, [below](#install)).

## Install

You need **four** team values before you run the installer: the **team namespace**, the
**bucket**, the shared **team key** (`team_key_hex`), and your **S3 sub-token**
(`access_key_id` + `secret`) — the founder mints and hands those out. The namespace is
the note-key prefix and must **byte-match your teammates' exactly** (same case, no stray
spaces), or your notes silently land in a separate partition. Joining an existing team?
Skip the typing entirely: have your founder send a one-paste invite bundle
(`hippius-mem invite`) and run `sh scripts/install.sh --bundle <file>` — the bundle
carries the exact namespace. See the runbooks in [docs/TEAMS.md](docs/TEAMS.md) and the
field-by-field [Configuration](docs/REFERENCE.md#configuration).

```sh
git clone https://github.com/thenervelab/hippius-mem
cd hippius-mem && sh scripts/install.sh
```

Or, without a full clone:

```sh
curl -fsSL https://raw.githubusercontent.com/thenervelab/hippius-mem/main/scripts/install.sh | sh
```

The script reads secrets from `/dev/tty`, not the pipe, so it still prompts safely.
`--update` and `--from-source` need a local clone; download the script to a file first
if you need those flags on the curl path.

The script is idempotent. In order it:

1. **Obtains the binary.** Tries a prebuilt from this repo's
   [GitHub Releases](https://github.com/thenervelab/hippius-mem/releases)
   for your OS/arch, verifies the sha256, and installs it to `~/.local/bin`
   (or `$HIPPIUS_MEM_BIN_DIR`). No Rust toolchain is required on that path.
   It builds from this checkout whenever no artifact exists, the prebuilt
   cannot execute on this host (for example older Linux glibc < 2.38 or a CPU
   without AVX2), curl or a sha256 tool is missing, or you pass `--from-source`
   (`cargo install --path hippius-mem --features
   embeddings,dashboard,http-mcp,console --locked`; rustup is bootstrapped only
   when `cargo` is missing). The ~130 MB embedding model downloads on first
   serve. Intel macOS prebuilts are lexical-only — see
   [Retrieval honesty](#retrieval-honesty). Cutting a release is documented
   in [docs/RELEASING.md](docs/RELEASING.md).
2. **Writes config** (first run only) at
   `${XDG_CONFIG_HOME:-$HOME/.config}/hippius-mem/hippius-mem.toml` (mode `0600`),
   prompting for `team`, `bucket`, `access_key_id`, `secret`, `team_key_hex` and
   minting this machine's unique `author_seed_hex`.
3. **Wires agents:** `hippius-mem install` (Claude Code plus every local MCP
   client whose config directory already exists) and, when you run it inside a
   project repo, `hippius-mem init`.
4. **Validates** with `hippius-mem doctor --offline`.

**Then enable the hooks in each project you work in.** The installer provisions only
the repo it was run in (and skips this vendor clone), so the recall/remember hooks — the
headline enforcement — are absent everywhere else until you turn them on. In every other
project, once:

```sh
cd <your project> && hippius-mem init
```

The installer's final "Done" block prints this reminder too, along with a PATH line
if the binary directory isn't on your `PATH` yet — and the server itself nudges at
session start when it boots in an un-provisioned repo (setting `auto_init = true`
makes boot provision it automatically). Joining instead of founding?
`sh scripts/install.sh --bundle <file>` installs, joins from the founder's invite
bundle, wires Claude Code, and validates with `doctor --offline` in one flow — run a
full `hippius-mem doctor` once afterwards to live-probe the minted credentials.
Updating, adding a second team, the full flag list, and the `auto_init` fine print
are in [docs/REFERENCE.md § Install details](docs/REFERENCE.md#install-details);
config-file resolution — the usual source of a first-run `bucket is required but
empty` error — is under
[docs/REFERENCE.md § Configuration](docs/REFERENCE.md#configuration).

**Solo trial (no team bucket yet).** No bucket? `sh scripts/install.sh --solo` installs
the binary, wires Claude Code, and hands off to `hippius-mem quickstart` — a local-only
trial vault, with **no team prompts**. When you have a Hippius bucket,
`hippius-mem upgrade --bucket <name> --access-key-id <id>` copies it up (the S3 secret is
prompted, never passed on argv). (Already have the binary on PATH? `hippius-mem
quickstart` alone does the same thing.)

### Wire other agents

`hippius-mem install` requires `--agent` or `--all-detected`. A bare
`install` prompts on a TTY and otherwise refuses — it will not silently
rewrite every local client's config. `scripts/install.sh` passes
`--all-detected`.

To name a subset, or to re-run after installing another client:

```sh
hippius-mem install --all-detected          # Claude + whatever is already installed
hippius-mem install --agent grok            # Grok Build only
hippius-mem install --agent cursor,vscode   # Cursor + VS Code
hippius-mem install --agent claude          # Claude Code only
hippius-mem install --agent hermes          # Hermes memory provider
```

| Client | Wired when | Config the installer writes |
|--------|------------|-----------------------------|
| Claude Code | `--all-detected` or `--agent claude` | `~/.claude.json` + `~/.claude/CLAUDE.md` |
| Grok Build | `~/.grok` exists, or `--agent grok` | `~/.grok/config.toml` |
| Codex CLI | `~/.codex` exists, or `--agent codex` | `~/.codex/config.toml` |
| Gemini CLI | `~/.gemini` exists and holds more than the Antigravity IDE's directory (an empty one counts), or `--agent gemini` | `~/.gemini/settings.json` |
| Hermes | `$HERMES_HOME` / `~/.hermes`, or `--agent hermes` | `$HERMES_HOME/plugins/hippius-mem/` + `memory.provider` (not MCP) |
| OpenClaw | `~/.openclaw` exists, or `--agent openclaw` | `~/.openclaw/openclaw.json` |
| Cursor | `~/.cursor` exists, or `--agent cursor` | `~/.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf` exists, or `--agent windsurf` | `~/.codeium/windsurf/mcp_config.json` |
| Antigravity IDE (not the `agy` CLI) | `~/.gemini/antigravity` exists, or `--agent antigravity` | `~/.gemini/antigravity/mcp_config.json` |
| VS Code | VS Code user dir exists, or `--agent vscode` | VS Code user `mcp.json` (`servers`) |
| Zed | Zed config dir exists, or `--agent zed` | Zed `settings.json` (`context_servers`) |
| Grok Bot | not supported | cloud VM — no local stdio; see [docs/AGENTS-SUPPORT.md](docs/AGENTS-SUPPORT.md) |

Detection is directory presence, never PATH: `install` will not create
`~/.codex` on a machine that has never run Codex. After wiring, reopen
the agent (Grok: `/mcps` then refresh) so it picks up the new server. Hermes:
`hermes config set memory.provider hippius-mem` if another provider was already
active.

The full capability matrix (hooks vs honor-system, matchers, Grok Bot) is in
[docs/AGENTS-SUPPORT.md](docs/AGENTS-SUPPORT.md).

Manual install (no installer) and exactly what `init` / `install` write are in
[docs/REFERENCE.md § Install details](docs/REFERENCE.md#install-details).

## How it works

Two habits make shared memory actually work — and hippius-mem makes them automatic:

1. **Recall before acting.** Before your agent edits code, it searches team memory for
   anything relevant — a past decision, a known gotcha — so it does not repeat a mistake
   or contradict a decision someone already made.
2. **Remember after learning.** When a session turns up something durable, the agent
   saves it as a one-line-summarized note the whole team can find later.

A worked example of the loop — `recall` surfacing a teammate's gotcha, the agent
avoiding it, and the new wrinkle being `remember`ed — is in
[docs/TEAMS.md § Using it day to day](docs/TEAMS.md#using-it-day-to-day).

`hippius-mem init` installs Claude Code hooks that **enforce** the loop: the first file
edit of a session is blocked until the agent has recalled, and a prompt at the end nudges
it to remember anything worth keeping. There is nothing for a human to remember to do.

Under the hood, notes live in one bucket your team owns on the Hippius S3 gateway,
encrypted before they leave the machine; `recall` returns short **pointers** so an agent
pulls only what it needs into its context window; and every change is a signed,
independently verifiable event. The [Architecture](docs/REFERENCE.md#architecture) and
[Security](docs/SECURITY.md) docs have the cryptographic detail.

## Features

| | |
|---|---|
| **One shared brain** | One bucket, one op-log, one namespace — every member's agent, on every machine, reads the same memory. |
| **Encrypted client-side** | Notes are sealed with XChaCha20-Poly1305 **before** they leave the process; the gateway only ever sees ciphertext. |
| **Verifiable history** | Every change is a signed, hash-chained op with a Merkle inclusion proof anyone can check — no need to trust the server. |
| **Context-efficient** | `recall` returns pointers + summaries; `get` hydrates a body only when the agent actually needs it. |
| **Semantic recall, local and private** | The recommended install builds a local dense model (`bge-small-en-v1.5`, embedded in-process — no text leaves the machine) so paraphrases match; a lean `cargo build` without `--features embeddings` falls back to a zero-dependency lexical index. See [Retrieval honesty](#retrieval-honesty). |
| **Cryptographic identity** | A per-machine signing seed stamps every note with its true author (authorship is bound to the key); a per-developer mnemonic (SS58 + x25519) drives membership and key distribution. |

## Dashboard

`hippius-mem dashboard` opens a read-only view of your team memory in the browser:
every vault and repo, search, activity, and each note's signed audit trail. It runs on
`127.0.0.1` only and is bundled by the installer. See
[Dashboard](docs/REFERENCE.md#dashboard).

![The Hippius Memory dashboard: vaults and repos on the left, notes in the middle, the selected note with its audit trail on the right](docs/images/dashboard.webp)

## Retrieval honesty

Whether recall matches a **paraphrase** depends on the binary you installed, not on a
config flag: a `--features embeddings` build (what `scripts/install.sh` and the
recommended `cargo install` produce) compiles in a local `bge-small-en-v1.5` model, so
paraphrases match and no note text leaves the machine — while a lean build, such as the
Intel macOS prebuilt (`hippius-mem-lean`, for which ONNX Runtime ships no
library), ranks by keyword overlap only, so a reworded situation can miss its note.
`--from-source` does not change that on Intel macOS: the embeddings build fails to link
there unless `ORT_LIB_LOCATION` names an ONNX Runtime you built. The measured gap, the ranking rules, and the per-target table
are the canonical reference in
[docs/SECURITY.md § Retrieval honesty](docs/SECURITY.md#retrieval-honesty).

## Documentation

| Doc | What's inside |
|-----|---------------|
| **[FOR-AGENTS.md](FOR-AGENTS.md)** | Point a coding agent here. It installs the binary, writes config, wires the client, and provisions your project. |
| **[docs/TEAMS.md](docs/TEAMS.md)** | Working as a team: the day-to-day recall/remember discipline, what belongs in team memory, and the found / add / remove runbooks. |
| **[docs/REFERENCE.md](docs/REFERENCE.md)** | Install details, the configuration table + example TOML, multi-team routing, the MCP tools table, operating model, dashboard, architecture, Cargo features, and scope by phase. |
| **[docs/SECURITY.md](docs/SECURITY.md)** | The threat model and its honest limits, the encryption boundary, how history is stored and verified (signed op-log, Merkle anchoring, key distribution), and retrieval honesty. |
| **[docs/AGENTS-SUPPORT.md](docs/AGENTS-SUPPORT.md)** | Which agents get hooks vs honor-system, how `install --agent` / `--all-detected` wires each client, and why Grok Bot is document-only. |
| **[docs/INVARIANTS.md](docs/INVARIANTS.md)** | Core product promises → the test that pins each one → the CI job that runs it, plus the promotion loop for mutants and extra stress seeds. |
| **[CHANGELOG.md](CHANGELOG.md)** | Released versions and what changed in each. |
| **[docs/RELEASING.md](docs/RELEASING.md)** | Cutting a version tag: cargo-dist GitHub Releases, the four target artifacts, Homebrew tap, and the dist profile. |

## License

[Apache License 2.0](LICENSE). Report vulnerabilities privately via
[GitHub Security Advisories](.github/SECURITY.md).
