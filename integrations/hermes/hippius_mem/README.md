# hippius-mem Hermes memory provider

Encrypted, team-owned memory on Hippius, wired as a Hermes **memory provider**
(not an MCP server). Prefetch before every model call is `recall` (scoped to
the active git repository, or `"global"` outside one). The session brief is the
team's live conventions and gotchas. The agent curates memory with explicit
lifecycle tools — conversation turns are not auto-extracted.

## Setup

```sh
hippius-mem install --agent hermes
```

That copies this plugin into `$HERMES_HOME/plugins/hippius-mem/`, writes
`$HERMES_HOME/hippius-mem.json` (absolute binary + `HIPPIUS_MEM_CONFIG`), and
sets `memory.provider: hippius-mem` in `$HERMES_HOME/config.yaml`.

Honours `HERMES_HOME`. Multi-agent hosts:

```sh
hippius-mem install --agent hermes --hermes-profile ops
hippius-mem install --agent hermes --hermes-all-profiles
```

If another memory provider is already active, install refuses rather than
clobbering it. Switch explicitly:

```sh
hermes config set memory.provider hippius-mem
hippius-mem install --agent hermes
```

**After you update hippius-mem,** run `hippius-mem install --agent hermes` again and
restart Hermes. The plugin is a copy and does not update by itself.

## What it does not do

- It does **not** register `mcp_servers.hippius-mem`. Hermes already budgets
  built-in memory tightly; the full MCP tool schema would blow that.
- It does **not** auto-`remember` each turn. Durable team facts only.
- It does **not** share one `author_seed_hex` across a fleet. Each host
  `join --bundle`s its own invite (minted one per host with
  `hippius-mem invite --name <host>` from the founder).

- It does **not** offer `taste`, `history`, `reconcile` or `refresh` as tools. Use the
  `hippius-mem taste` command for coding taste.

## Runtime cost

One `hippius-mem` stdio subprocess per Hermes session. While `hippius-mem serve`
runs and serves the team, that subprocess is a thin proxy to it. Otherwise it
opens the vault itself, ~205 MB RSS with the embeddings build (the ONNX model),
and cron jobs and subagents each pay that again.

## Tools

| Tool | Parameters |
|---|---|
| `remember` | `note_type`, `summary`, `body` (optional `repo`, `tags`, `force`) |
| `recall` | `text` (optional `k`, `repo`, `token_budget`, `note_type`, `tags`, `author`, `updated_since`, `updated_until`) |
| `get` | `id`, or `ids` for up to 20 notes |
| `edit` | `id` (optional `summary`, `body`, `tags`, `note_type`, `expected_version`) |
| `forget` | `id` |
| `redact` | `id` (optional `expected_version`, from `get`; required for a note a teammate wrote or edited) |
| `link` | `from`, `to` (optional `rel`) |
