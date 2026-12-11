# AGENTS.md

**Installing or managing hippius-mem for a user?** Stop and follow
[FOR-AGENTS.md](FOR-AGENTS.md). That playbook installs the binary, writes
config, wires the client, and provisions their project. Quick summary of
the agent-first flow:
- Inspect everything read-only (secret-free): `hippius-mem status --json`
- Onboard / enter secrets safely via local browser handoff (zero secrets in chat/context): `hippius-mem setup --web --json` (or `--solo` / `--invite <file>`)
- Manage teams, compact `hmem1:...` invites, and human-labeled members: `hippius-mem team --help` or `hippius-mem dashboard`

The block below is for agents **working in this repository**.

<!-- hippius-mem:start -->
> **Hook enforcement varies by client.** This file is read by agents other than
> Claude Code. When the hooks are installed (the default; `init --no-hooks` opts
> out), they run under Claude Code — and under Grok, which shares
> `.claude/settings.json` through the committed `.claude/.claude/hooks` shim (a
> Unix symlink; no shim exists on Windows). Cursor CLI also runs the edit gate,
> with limits, and Antigravity (`agy` / Antigravity IDE) runs the edit gate via
> `.agents/hooks.json`. In any other client, or without the hooks, the mandates
> below are honor-system: follow them unprompted. Tool names below use Claude
> Code's `mcp__hippius-mem__` prefix; in your client the same tools may appear
> as plain `recall` / `remember` / `get` or via a lazy MCP dispatcher such as
> `call_mcp_tool` (`ServerName: "hippius-mem"`) — map accordingly.
<!-- hippius-mem:revision 1 sha256:66d03bdfcd5acdeda2863cf5de2aa4471eff0416d9720679191fac528d4cae94 -->
<TEAM_MEMORY_MANDATES>
## Team memory (hippius-mem)

This repo runs a shared team-memory MCP server (`mcp__hippius-mem__*`). Its whole
value is that past mistakes and decisions are not rediscovered. Two disciplines make
that real; both are also enforced by `.claude/hooks/hippius-mem-*.sh`. The hooks DO
fire for subagent (Task-tool) tool calls, but the recall window is session-wide
(keyed on the session id), so a subagent normally rides the controller's recall and
the edit-gate blocks it only when the whole session has not recalled; the Stop
remember-nudge only reaches the top-level session. The subagent directive below is
therefore what makes a subagent recall for its own task and record what it learns.

**Always pass `repo`:** on `recall`, `remember`, and `brief`, ALWAYS pass `repo` set
to this repository's name (from the `origin` git remote or repo directory name) — or
`"global"` when explicitly querying/recording team-wide knowledge only. The shared
loopback HTTP daemon (`hippius-mem serve`, `127.0.0.1:17432`) serves every repository
from one process with no per-client cwd, so it requires `repo` on `recall`, `brief`,
and `remember` and refuses an omitted `repo`.

### Recall BEFORE you act

Before your FIRST `Edit`/`Write`/`MultiEdit` in this repo — and again whenever the
task shifts substantively — you MUST call `mcp__hippius-mem__recall` with `text` set
to a query describing what you are about to do (the feature, bug, file, or
subsystem) and `repo` set to this repository's name (or `"global"`), read the
returned summaries, and `get` any that look relevant. Acting without recalling risks
repeating a documented gotcha or contradicting a recorded decision. The PreToolUse
edit-gate blocks the first edit until a recall token exists (written by the
PostToolUse companion hook); one recall opens the gate for the refresh window
(`HIPPIUS_MEM_RECALL_WINDOW_SECS`, default 1800s). The emergency
bypass, `HIPPIUS_MEM_HOOKS_BYPASS=1`, is the human's decision: never set it yourself. If
recall keeps failing, tell the human and ask.

### Remember AFTER you learn

When a session produces a DURABLE, team-relevant learning — `note_type` of
`decision`, `gotcha`, `convention`, or `reference` — that a teammate's agent would
benefit from and that is NOT already obvious from the code or git history — call
`mcp__hippius-mem__remember`.
One self-contained fact per note; write a keyword-rich `summary` so recall can find
it. Always pass `repo` (the repository's name) for a fact about one repository, and
`repo: "global"` for one the whole team needs in every repository: the shared HTTP
daemon refuses an omitted `repo`, and on stdio a note written without `repo` uses the
name from the launch repository's `origin` remote, or becomes **team-wide** when there
is none. Never store credentials, keys, invite bundles or personal data in any field. Do
NOT record per-session trivia, restatements of the code, or anything derivable from
git — noise poisons recall. A `Stop` hook prompts this once per session; the
judgment of whether there is anything worth saving is yours.

### Coding taste & language preferences

Whenever the user corrects your code style, comments, module structure, naming,
error handling, or language idioms — or states a durable preference ("in Rust
always...", "never write comments that...", "prefer X over Y") — immediately
capture it with `mcp__hippius-mem__taste` (`action: "append"`, `topic` set to
the language such as `"rust"` / `"typescript"` or cross-cutting category such as
`"comments"` / `"structure"` / `"general"`, and `rule` set to the concise
preference), and briefly confirm in one line what happened, using the result's
`outcome`: `saved` → `Saved to taste:rust (global).`; `proposed` or `seconded`
→ `Proposed to the team owner for taste:rust (global); saved to your personal
taste meanwhile.` (the personal half only when `saved_personally` is true);
`already_proposed` or `unchanged` → say nothing new was filed.
Only the team owner (the founder key) changes team taste directly; anyone
else's write is a proposal, and their `append` is also kept in their own
personal taste so it applies to their agents at once; never tell the user a
proposal was saved for the team. For a preference only this user wants, pass
`scope: "personal"`: kept on this machine, applied instantly, nothing proposed.
When the user withdraws a preference, retract it with `action: "remove"` and
the same `topic` and `rule` instead of rewriting the profile with `set`. The
owner reviews proposals with `action: "proposals"` and decides each with
`"accept"` or `"deny"` (`id`, its `version` as `expected_version`, and a
`reason` to deny), only when the user asks.
Taste defaults to team-global (`global`); pass `repo`
only when the preference is a repository-specific override. On clients
whose edit hook cannot inject context automatically (such as Antigravity or
Codex), call `mcp__hippius-mem__taste` (`action: "get"`, `file_path` or `topic`,
and `repo` set to this repository's name so repo overrides layer over global)
alongside `recall` before writing code in a language.

To move existing style rules out of `CLAUDE.md`, `AGENTS.md`, `.claude/rules`,
`.cursor/rules` or skills into taste, run `hippius-mem taste import --json >
plan.json`, review the plan (`include` and `topic` per rule), then run
`hippius-mem taste import --apply --plan-file plan.json`; never hand-copy rules
one by one. Imported rules are scoped to the current repository unless `--repo
global` is passed. Before finishing a task that changed code, run `hippius-mem taste
check` (the Stop hook does this once per session where it is installed), review
the hunks it prints against the rules shown, fix what violates them, and tell
the user about any rule you chose not to follow and why.

### Subagent directive (MANDATORY)

When you spawn a subagent for any repo task, include this line in its prompt:
"Call `mcp__hippius-mem__recall` (passing `repo` set to this repository's name)
about the task before making changes, and `mcp__hippius-mem__remember` (passing
`repo`) any durable decision/gotcha you discover."

### Recall quality depends on the build

Semantic (paraphrase-matching) recall — the point of "catch a past mistake even when
phrased differently" — requires the server binary built with `--features embeddings`.
Use the hippius-mem installer, which includes it where supported. Do not build the
server from this project, and ask before replacing the installed binary; a lean build silently ranks lexically (keyword overlap only), so a
reworded situation may miss its stored note. See README "Retrieval honesty".

### Account for memory that already exists (four tiers)

hippius-mem is not the only memory in a repo. Before treating team memory as the
whole picture, account for all four tiers — your harness loads its own tier-1 file
and personal memory natively (Claude Code reads `CLAUDE.md`, AGENTS.md readers read
`AGENTS.md`); consult what is loaded, and open the tier-1 sibling your harness does
NOT auto-load when it exists, rather than assuming it is in context:

1. **Repo-committed** — `CLAUDE.md` / `AGENTS.md` (root + nested). Team-wide, in git. Loaded natively.
2. **Personal-local** — `~/.claude/projects/<repo>/memory/MEMORY.md` + files. Your machine only. Loaded natively.
3. **Third-party** — any other memory MCP/plugin the repo wires up (e.g. `claude-mem`).
4. **Team-shared** — hippius-mem (`mcp__hippius-mem__*`). Cross-machine, encrypted.

**Recall spans all tiers:** "recall before you act" means consult the natively-loaded
CLAUDE.md + `MEMORY.md` AND run a hippius-mem `recall` — not only the latter.

**Routing (avoid duplicating a fact across tiers):** team-durable, cross-machine facts
→ hippius-mem; personal/machine-specific → native memory; repo-invariant rules that
must ship with the code → `CLAUDE.md` / `AGENTS.md`; style rules → coding taste
(`taste`), not `CLAUDE.md` or notes.

**Seeding:** on a repo that ALREADY has memory (an existing `CLAUDE.md` / `AGENTS.md` /
`MEMORY.md`), do a one-time pass lifting genuinely team-relevant facts into hippius-mem
(deduped), so the team benefits from what one machine already learned.
</TEAM_MEMORY_MANDATES>
<!-- hippius-mem:end -->
