# Agent support matrix

hippius-mem's recall/remember loop is delivered through three layers: instruction
text (the mandates block), Claude Code hooks, and the MCP tool surface itself.
Which layers an agent gets depends on what it reads and how it connects. This page
is the truth table.

`hippius-mem init` writes a marker-delimited mandates block into two files at the
repo root:

- `CLAUDE.md` — read natively by Claude Code (and by Grok Build, which also
  loads `AGENTS.md`).
- `AGENTS.md` — read by convention by other agents (Cursor, Codex CLI, opencode,
  Hermes, OpenClaw, and most AGENTS.md-aware tools). This variant adds a
  hook-scope preamble: the hooks run under Claude Code — and under Grok, via
  the committed shim described below. The edit gate alone also runs in Cursor CLI
  and Antigravity. For any other client the mandates are honor-system.

Both blocks are idempotent (re-running `init` is byte-identical), preserve any
user content outside the `<!-- hippius-mem:start/end -->` markers, refuse to
silently rewrite a git-tracked, clean file (`--allow-overwrite-tracked` opts in),
are refreshed best-effort on stdio server boot (`AGENTS.md` for any client;
`CLAUDE.md` only when Claude Code is the active agent), and are removed by
`init --uninstall`. Boot does more than refresh the blocks: it repairs broken
hook pairs additively, skips a `$HOME` repo root outright, nudges when the launch
repo is un-provisioned, and — under `auto_init = true` — provisions it, behind
conservative guards. The full boot behavior is in
[Reference § Install details](REFERENCE.md#install-details). The HTTP daemon does
none of this, so run `init` once in each project.

After that the project's hooks follow the binary. `init` writes a shim per hook
into `.claude/hooks/`; the shim runs the hook that ships inside the installed
`hippius-mem` (`hippius-mem hook run <name>`), so upgrading the binary upgrades
the hooks of every project at once. At session start a hook also refreshes the
project's mandates blocks and installs any hook the release added. A project
provisioned by 0.12.0 or earlier holds full scripts instead: the ones nobody
edited are replaced by shims the next time a session starts there, and you
commit that change once. A script or shim you edited is
never replaced, and no longer follows the binary; `hippius-mem doctor --offline`
names it, and `init` overwrites it. A teammate whose binary is older than the
shims is told at session start to upgrade; their hooks do not run until then.

## Installing the MCP server per agent

`hippius-mem install` requires `--agent` or `--all-detected`. A bare
`install` prompts on a TTY and refuses otherwise — it will not silently
rewrite every local client's config. `--all-detected` is Claude plus every
supported local client whose product directory already exists (`claude`,
`claude-desktop`, `grok`, `codex`, `gemini`, `hermes`, `openclaw`, `cursor`,
`windsurf`, `antigravity`, `agy` [alias `antigravity-cli`], `opencode`,
`vscode` [alias `copilot`], `zed`, `cline`, `roo` [alias `roo-code`], `amp`,
`kiro`).

```sh
hippius-mem install --all-detected        # Claude + every detected client dir
hippius-mem install --agent grok,codex    # those two only
hippius-mem install --agent agy,opencode  # Antigravity CLI + OpenCode
hippius-mem install --agent cursor,vscode # Cursor + VS Code
hippius-mem install --agent windsurf,zed  # Windsurf + Zed
hippius-mem install --agent antigravity   # Antigravity IDE only
hippius-mem install --agent cline,roo     # Cline + Roo Code
hippius-mem install --agent amp,kiro      # Sourcegraph Amp + AWS Kiro
hippius-mem install --agent claude        # Claude Code only
hippius-mem install --agent hermes        # Hermes memory provider (not MCP)
```

Detection is **directory presence**, never PATH: a machine that has never run
Codex or Cursor does not get `~/.codex` or `~/.cursor` invented for it.

On any `http-mcp` build (every release binary, including the Intel Mac lean
build), HTTP-capable MCP
clients are pointed at a **loopback streamable-HTTP** daemon (`hippius-mem serve`,
`http://127.0.0.1:17432/mcp`) so N sessions share one process and one ONNX
load — but only when that is sound. The daemon is one process for every HTTP
client and has no per-client cwd, so on the daemon **`recall`, `brief`, and
`remember` all require an explicit `repo` (`"<repo-name>"` or `"global"`)** and
refuse an omitted `repo`. `install` starts the daemon for any S3 config, one or
more team profiles, and it hosts every profile with one ONNX load. Only a
**single catch-all S3 profile** points HTTP-capable clients at the URL. With a
second `[[teams]]` entry or an org-routed sole profile, clients stay on bare
`hippius-mem` (stdio), which resolves the launch repository's team and proxies
through the daemon (about 13 MB per session instead of a full ONNX load), or
boots standalone when no daemon serves that team. A `storage = "local"` trial
vault (whose exclusive write role a never-exiting service would hold for good)
gets no daemon and stays on standalone stdio.
`install` starts the user service and waits for `/health`, and for the daemon
to prove it holds this user's token (`/token-proof`), before rewriting
configs; a start failure or a wrong proof leaves stdio entries. Uninstalling one HTTP client
leaves the daemon running for the others. Client configs that embed the
bearer token are written `0600`. Clients configured on stdio spawn one child
per session. Hermes is a memory-provider plugin, not MCP. Bare
`hippius-mem` is still the stdio server.

A build without `http-mcp` keeps the previous payload for every adapter:
the absolute binary path, no args, and `HIPPIUS_MEM_CONFIG` pinned to the
absolute config path. That pin is required — on macOS the binary does not find
`~/.config/hippius-mem/hippius-mem.toml` from an arbitrary cwd.

| Client | `--agent` token | Config file written | Notes |
|---|---|---|---|
| Claude Code | `claude` | `~/.claude.json` `mcpServers` | HTTP `url` on http-mcp builds; also writes `~/.claude/CLAUDE.md` |
| Claude Desktop | `claude-desktop` | `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS), `%APPDATA%\Claude\claude_desktop_config.json` (Windows), `${XDG_CONFIG_HOME:-~/.config}/Claude/claude_desktop_config.json` (Linux) `mcpServers` | Stdio; desktop app, no repo `AGENTS.md` |
| Grok Build | `grok` | `~/.grok/config.toml` `[mcp_servers.hippius-mem]` | HTTP `url` on http-mcp builds. Also loads `~/.claude.json` via Claude compat |
| Codex CLI | `codex` | `~/.codex/config.toml` `[mcp_servers.hippius-mem]` | HTTP `url` on http-mcp builds (`http_headers`) |
| Gemini CLI | `gemini` | `~/.gemini/settings.json` `mcpServers` | Separate from Antigravity (`--agent antigravity` / `--agent agy`). Detected by `~/.gemini`, unless only Antigravity directories (`antigravity`, `antigravity-cli`, `config`) are in it |
| Hermes | `hermes` | `$HERMES_HOME/plugins/hippius-mem/` + `memory.provider` | Memory-provider plugin, not MCP. Honours `HERMES_HOME` and `--hermes-profile`. Block-style YAML only; a flow `{ ... }` mapping is refused. Do not put mandates in `SOUL.md` |
| OpenClaw | `openclaw` | `~/.openclaw/openclaw.json` `mcp.servers` | Messaging gateway; honor-system + MCP, no edit-gate |
| Cursor | `cursor` | `~/.cursor/mcp.json` `mcpServers` | HTTP `url` on http-mcp builds; editor + `cursor-agent` CLI (see note below on `.claude/settings.json` hooks) |
| Windsurf | `windsurf` | `~/.codeium/windsurf/mcp_config.json` `mcpServers` | Stdio; reads `AGENTS.md`, honor-system + MCP |
| Antigravity IDE | `antigravity` | `~/.gemini/antigravity/mcp_config.json` `mcpServers` | Stdio; reads `AGENTS.md` + `.agents/hooks.json` recall edit-gate |
| Antigravity CLI (`agy`) | `agy` (alias `antigravity-cli`) | `~/.gemini/config/mcp_config.json` `mcpServers` | Stdio; detected by `~/.gemini/antigravity-cli` or `~/.gemini/config/config.json`; reads `AGENTS.md` + `.agents/hooks.json` recall edit-gate |
| OpenCode | `opencode` | `${XDG_CONFIG_HOME:-~/.config}/opencode/opencode.jsonc` (if present) or `opencode.json` `mcp` | HTTP `type: "remote"` (`url` + `headers`) on http-mcp builds, stdio `type: "local"` (`command: [bin]` + `environment`) otherwise; JSONC comments preserved |
| VS Code | `vscode` (alias `copilot`) | `~/Library/Application Support/Code/User/mcp.json` (macOS), `%APPDATA%\Code\User\mcp.json` (Windows), `${XDG_CONFIG_HOME:-~/.config}/Code/User/mcp.json` (Linux) `servers` | HTTP `url` on http-mcp builds; JSONC comments preserved; GitHub Copilot / VS Code MCP (`servers` root key) |
| Zed | `zed` | `${XDG_CONFIG_HOME:-~/.config}/zed/settings.json` (macOS/Linux), `%APPDATA%\Zed\settings.json` (Windows) `context_servers` | Stdio; flat Zed `context_servers` schema (`command`, `args`, `env`), JSONC comments preserved |
| Cline | `cline` | `.../Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` (or `~/.cline/data/settings/cline_mcp_settings.json`) `mcpServers` | Stdio; VS Code extension + Cline CLI |
| Roo Code | `roo` (alias `roo-code`) | `.../Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json` `mcpServers` | Stdio; VS Code extension |
| Sourcegraph Amp | `amp` | `${XDG_CONFIG_HOME:-~/.config}/amp/settings.json` `amp.mcpServers` | Stdio; JSONC comments preserved; reads `AGENTS.md` |
| AWS Kiro | `kiro` | `~/.kiro/settings/mcp.json` `mcpServers` | HTTP `url` + `headers` on http-mcp builds, stdio otherwise |
| Grok Bot | none | none | Cloud VM; local stdio cannot run there. See [Grok Bot](#grok-bot) |

There is deliberately no user-global `AGENTS.md`: no cross-agent convention for
one exists (Codex uses `~/.codex/AGENTS.md`, other tools use their own private
directories, and the agents.md spec has only an open proposal for
`~/.config/agents/AGENTS.md`), so `install` never writes those files.

## Truth table

| Capability | Claude Code | Grok Build | Codex / Gemini / Cursor / Windsurf / Antigravity / VS Code / Zed | Hermes | OpenClaw | Bare MCP / Grok Bot |
|---|---|---|---|---|---|---|
| Mandates text in context | yes (`CLAUDE.md`) | yes (`AGENTS.md` + `CLAUDE.md`) | yes (`AGENTS.md`, honor-system preamble) | no (cwd is often `$HOME`; plugin injects the brief) | yes if the workspace has `AGENTS.md` | no |
| Recall edit-gate | yes | yes (committed `.claude/.claude/hooks` shim + dual matcher) | no (`cursor-agent` CLI loads `.claude/settings.json` hooks; see note below. Antigravity: yes, through `.agents/hooks.json`) | n/a (prefetch before every model call) | no | no |
| Recall token writer | yes (`mcp__hippius-mem__recall`) | yes (`hippius-mem__recall` **or** the Claude name) | no (`cursor-agent` CLI and Antigravity excepted) | `prefetch` → `recall` | no | no |
| Remember nudge / seed / brief | yes | yes, via the same hook scripts | no (`cursor-agent` CLI runs SessionStart brief) | `system_prompt_block` → `brief`; `remember` tool | no | no |
| Coding taste on edit | yes (edit hook delivers matching profiles before the first edit per language lands: on the recall-gate refusal, or one refusal of that edit; once per agent via `agent_id`, again after a `compact` SessionStart) | yes, via the same hook scripts (refusal as `decision: deny`; per agent only if the host sends `agent_id`, else per session) | no: the agent calls `taste` `get` itself, as the mandates tell it to (`cursor-agent` CLI: the one-time refusal carries the taste in `permissionDecisionReason`, the only shape it honors) | profile summaries only, in the brief's Taste section | no | no |
| Coding taste check at stop | yes (Stop hook, once per session that edited files: `hippius-mem taste check`'s rules-plus-hunks packet for the files that session (and its subagents) edited, from the commit it started at, as a block the agent must answer; fails open) | yes, via the same hook script (`decision: deny`; scoped to the files the session edited, from the edit hook's per-session record and the transcript) | no: nothing runs at stop; an agent can run `hippius-mem taste check` itself (`cursor-agent` CLI: Stop hooks did not fire in `-p` runs) | no | no | no |
| MCP tools | yes | yes | yes, once `install --agent` (or `--all-detected`) has wired their config | no (memory provider; `remember`/`recall`/`get`/`edit`/`forget`/`redact`/`link` tools) | yes, once registered | only if the operator pasted a config |
| Enforcement model | mechanical + text | mechanical when hooks load; text otherwise | text only (`cursor-agent` CLI and Antigravity: mechanical edit gate) | mechanical (provider prefetch) | text only | tool descriptions only |

> [!NOTE]
> **Why Grok is different.** Grok reads `AGENTS.md` *and* shares
> `.claude/settings.json`, resolving each hook command relative to that file —
> which the committed `.claude/.claude/hooks → ../hooks` shim (a Unix symlink
> `init` plants) makes land on the real shims. The hooks accept both
> Claude's snake_case envelope (`tool_name`) and Grok's camelCase (`toolName`),
> and the PostToolUse matcher lists both `mcp__hippius-mem__recall` and
> `hippius-mem__recall`. Without the second name, a repo provisioned only for
> Claude can **block Grok edits forever** (the gate fires via the Edit alias,
> the token writer never does). Caveats: boot's hook-pair repair (including
> re-planting a drifted shim) runs only in Claude Code stdio sessions, so a Grok-only
> repo restores a lost shim by re-running `hippius-mem init`; and on Windows no
> shim exists (it is a symlink).

> [!NOTE]
> **Cursor CLI.** `cursor-agent` loads a repo's `.claude/settings.json` hooks by
> itself, with no `install --agent` step and no column above. Run against
> `cursor-agent` 2026.09.28 on 2026-11-19: the session brief reaches the model,
> the edit-gate refuses an edit made before a recall, and a recall the user
> rejected or that failed does not open the gate. Two limits: the Stop hook did
> not fire in non-interactive (`-p`) runs, so nothing nudges a remember and no taste check runs there,
> and a `-p` run without `--force` rejects the `recall` MCP call, so its edits
> stay refused. The Cursor editor was not tested. The hook commands are written as
> `"${CLAUDE_PROJECT_DIR:-.}"/.claude/hooks/<name>.sh`; whether `cursor-agent` sets
> `CLAUDE_PROJECT_DIR` has not been checked, and without it the command falls back to
> the path relative to the directory the hook starts in, as before.

> **Hook working directory.** Claude Code may start a hook outside the repository (for
> example in your home directory), and Grok resolves a relative command against the
> settings file's directory; both set `CLAUDE_PROJECT_DIR` to the workspace root, which
> is why the registered commands start from it. Antigravity starts its hooks in the
> directory holding `.agents/hooks.json`, so its `../.claude/hooks/...` commands are
> unchanged.

## What the degraded modes mean in practice

**AGENTS.md-reading agents (the Cursor editor, Codex CLI, generic
AGENTS.md-aware tools — Grok, Hermes and the Cursor CLI excepted; for the
CLI see the note above).** The mandates text is the entire
floor. Nothing blocks the agent's first edit if it skipped `recall`, nothing
prompts it to `remember` at session end, nothing points it at seedable
pre-existing knowledge, and no ambient brief of team memory is injected at
session start — the agent starts cold and must pull-recall. An agent that
follows instructions well will still run the loop, because the block tells it
to; an agent that ignores instructions loses the loop silently. Expect lower
recall discipline from these sessions and review their output accordingly.

**Hermes.** After `install --agent hermes`, the loop is mechanical: `prefetch`
runs `recall` before every model call, `system_prompt_block` injects the
session brief, and the agent writes with the `remember` tool. No `AGENTS.md`
and no hooks. Conversation turns are not auto-remembered. Restart Hermes after
install — the plugin loads on the next process. `doctor --offline` fails on
incomplete wiring, but only warns when Hermes uses another provider. It checks
one Hermes home: `HERMES_HOME` if that directory exists, otherwise `~/.hermes`.

**Bare MCP clients (read neither `CLAUDE.md` nor `AGENTS.md`).** The only
steering is the MCP tool descriptions themselves, which say to recall before
acting and to remember durable facts. There is no repo-level mandate in context
at all, so whether the loop happens depends entirely on the client's own
prompting. Team memory still works as a queryable store; it just is not
self-enforcing.

### Antigravity CLI (`agy`)

`hippius-mem install --agent agy` (and `--all-detected` when
`~/.gemini/antigravity-cli` or `~/.gemini/config/config.json` exists) wires a
stdio server directly into `~/.gemini/config/mcp_config.json`. You can also
verify it with `agy mcp list`, and restart `agy` to pick up changes.

`hippius-mem init` writes `.agents/hooks.json` in the repo so Antigravity
enforces the recall-before-edit gate (`PreToolUse` on `edit_file` /
`write_file` / `replace_file_content` / `multi_replace_file_content` /
`write_to_file`, cleared by `PostToolUse` on `call_mcp_tool` for
`hippius-mem/recall`).

Non-interactive runs (`agy -p`) cannot ask for permission: a call that is not
allowed can end the run with exit code 0 and no answer. To allow only reading,
add these rules to that run's settings:

```sh
--settings '{"permissions":{"allow":["mcp(hippius-mem/recall)","mcp(hippius-mem/get)"]}}'
```

In the tested version, adding a recall instruction to the global `GEMINI.md`
stopped `agy -p` runs that lacked this permission. With a project `AGENTS.md`,
both tools were allowed and `agy` used team memory.

## Concurrent writers

On an `http-mcp` build, Claude / Grok / Codex / Cursor / OpenCode / VS Code /
Kiro share one `hippius-mem serve` process, so they no longer fork the op chain
against each other. Claude Desktop, Gemini, OpenClaw, Windsurf, Antigravity
IDE/CLI, Zed, Cline, Roo Code, Amp, Hermes, a lean (no-`http-mcp`) build, and
any client still on stdio still spawn **one process per session**. Processes on
one machine take the
cross-process writer lock in the state directory (`writer.lock`, any storage
backend), so their writes are ordered and chain correctly, under one identity or
several. A write that waits more than 30 s for another process to release the
lock fails with a "writer lock ... stayed held" error and writes nothing: retry it. Two
machines under one identity remain unserialized, and concurrent writes there can
fork the op chain and permanently drop the losing branch. The losing machine's
later writes are dropped as well, sequential ones included, until its process
restarts; each still returns an id with no error. Readers keep the longer
branch, so the team view can flip to the other branch wholesale. Give each
machine its own identity (console sub-key onboarding) or accept that a
successful write may not stay visible.

## Wiring the server into a generic MCP client

The server speaks MCP over stdio **or** loopback streamable HTTP. Prefer HTTP
when the client supports it and `hippius-mem serve` is running, so sessions
share one process:

Grok (`~/.grok/config.toml`):

```toml
[mcp_servers.hippius-mem]
url = "http://127.0.0.1:17432/mcp"

[mcp_servers.hippius-mem.headers]
Authorization = "Bearer <contents of ~/.config/hippius-mem/mcp-token>"
```

Codex (`~/.codex/config.toml`) uses `http_headers`, not `headers` — the latter is ignored and the daemon 401s:

```toml
[mcp_servers.hippius-mem]
url = "http://127.0.0.1:17432/mcp"

[mcp_servers.hippius-mem.http_headers]
Authorization = "Bearer <contents of ~/.config/hippius-mem/mcp-token>"
```

Any client that can only launch a stdio server can still use the bare binary —
configure the command as the absolute path with no arguments, and pin the
config path in the environment (a stdio server has no predictable cwd to
resolve the default relative `hippius-mem.toml` against):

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

When Claude Code uses stdio, `hippius-mem install` writes this entry into
`~/.claude.json`. On stdio, Grok and Codex take the TOML equivalent:

```toml
[mcp_servers.hippius-mem]
command = "/absolute/path/to/hippius-mem"
args = []

[mcp_servers.hippius-mem.env]
HIPPIUS_MEM_CONFIG = "/absolute/path/to/hippius-mem.toml"
```

For semantic (paraphrase-matching) recall, point the entry at a binary built
with `--features embeddings`; a lean build ranks lexically.

## Grok Bot

Grok Bot is a persistent **cloud computer**, not a local CLI. `~/.claude.json`
and a stdio `hippius-mem` do not exist on that VM. There is no adapter for it.
If the Bot UI later accepts a custom remote MCP URL, that is a different
threat model from the loopback `hippius-mem serve` daemon (which binds
127.0.0.1 only). Until then, Grok Bot is document-only.

A coding agent installing hippius-mem for a user should follow
[FOR-AGENTS.md](../FOR-AGENTS.md), not this page. This page is the truth table
of what each client gets *after* install.

This page is linked from the [README docs index](../README.md#documentation) and
from [Reference § What init and install write](REFERENCE.md#install-details).
