# Teams

A team is one shared bucket, one shared encryption key, and one `team` namespace.
Everyone writes to the same op-log under their own signing identity, and any member's
agent on any machine reads the same memory. This page covers both **how the team
uses memory day to day** and the three lifecycle flows — **found** the team, **add** a
teammate, **remove** one.

Part of [hippius-mem](../README.md) · Teams · [Reference](REFERENCE.md) · [Security](SECURITY.md) · [Agent support](AGENTS-SUPPORT.md)

## Using it day to day

The whole point is that a mistake, decision, or gotcha one teammate's agent hits is
**not rediscovered** by the next. Two habits make that real, and `hippius-mem init`
installs hooks that enforce both — so they hold even when nobody remembers to.

**1 · Recall before you act.** Before an agent edits code — a feature, a bug, a
subsystem — it calls `recall` with a description of what it is about to do and
`repo` set to this repository's name (or `"global"` for team-wide only), reads
the returned summaries, and `get`s any that look relevant. That is how it avoids
repeating a documented gotcha or contradicting a recorded decision.

**2 · Remember after you learn.** When a session turns up something durable and
team-relevant, the agent calls `remember` (passing `repo` set to the
repository's name, or `"global"` for a team-wide fact) — **one self-contained
fact per note**, with a keyword-rich `summary` so `recall` can find it later.
(Always pass `repo` on `recall`, `remember`, and `brief` — the shared HTTP
daemon `hippius-mem serve` serves every repository from one process and refuses
an omitted `repo`.)

```text
# A typical loop
recall "S3 sub-token bucket scope"   → surfaces a gotcha: the bucket must match the
                                        sub-token's scope or every request 403s
… agent avoids the 403, does the work, discovers a new wrinkle …
remember (gotcha) "hippius-mem.toml bucket must equal the sub-token's scoped bucket"
```

> [!IMPORTANT]
> **The hooks make the discipline non-optional.** `init` writes five hooks into
> `.claude/hooks/`; three of them enforce the recall/remember loop: a **PreToolUse** gate
> that BLOCKS the first file edit of a session
> until a `recall` has happened (one recall opens a window,
> `HIPPIUS_MEM_RECALL_WINDOW_SECS`, default 1800 s), a **PostToolUse** hook that records
> the recall, and a **Stop** hook that nudges once per session to `remember` anything
> durable. Escape hatch for emergencies: `HIPPIUS_MEM_HOOKS_BYPASS=1`. The hooks fire
> for Task-tool subagents too, but the recall window is session-wide, so a subagent
> normally rides the controller's recall and the Stop nudge never reaches it — which
> is why the mandates block `init` adds tells every spawned subagent, in its own
> prompt, to recall and remember for its own task.
>
> **Path notes.** Recall finds a note only when an agent searches for it. To tie a note
> to code, tag it `path:<file or directory>` relative to the repository root and set its
> `repo` (for example `path:hippius-mem-core/src/index`). When an edit passes the gate,
> the hook shows the notes tied to that file, most specific first and at most five, once
> per file per session, so a subagent editing a file its parent already edited is not
> shown them again. A note that another note supersedes is left out. The repository is
> the name in the checkout's `origin` remote, and paths are relative to the directory
> that holds `.claude/`. It needs the shared HTTP daemon (`hippius-mem serve`) on its
> default port; a session on the stdio server gets none.

**What belongs in team memory — and what does not.** Keep `recall` signal-rich; noise
poisons it.

| Store as a team memory (`remember`) | Do **not** store |
|-------------------------------------|------------------|
| A decision and its rationale ("we anchor per-batch, not per-op, because…") | Restatements of what the code already says |
| A gotcha that cost someone time ("the gateway 403s unless the bucket matches the sub-token scope") | Anything derivable from `git log` / the diff |
| A convention the team agreed ("error types follow the typed-enum shape") | Per-session trivia ("ran the tests, they passed") |
| A reference (a dashboard, a ticket, an external doc) | Secrets, tokens, or keys |

> [!TIP]
> **Route each fact to the right tier so it is not duplicated.** Team-durable,
> cross-machine facts → hippius-mem (`remember`). Repo-invariant rules that must ship
> with the code → `CLAUDE.md` (committed). Personal or machine-specific notes → your own
> `~/.claude` memory. hippius-mem is the *cross-machine, encrypted, team* tier.

**Seeing teammates' notes.** `recall` and `get` auto-refresh: before they answer, they
cheaply probe the shared op-log and replay it (applying teammates' additions **and**
tombstones) only if it has grown since the last check, and at most once per short
window — so a long session stays current without repeated full syncs. `refresh` is
still there to force a replay on demand (and `history`/`reconcile` always read the
op-log directly, so they never go stale).

**Fixing and removing notes.** `edit` updates a note in place (optionally with a
compare-and-swap that refuses if it changed since you read it: concurrent edits from one
machine's sessions are ordered and the later one conflicts, an edit committed on another
machine before the call conflicts, and one committed on another machine during the call
converges last-writer-wins). `forget` tombstones a
note so it stops surfacing in `recall` while its signed op stays in the audit trail.
`redact` **permanently** scrubs a note's content (leaked secret, PII, deletion request)
yet keeps the signed op provable in `history`. See [MCP tools](REFERENCE.md#mcp-tools).

> [!WARNING]
> **Recall quality depends on the build.** Semantic (paraphrase-matching) recall needs a
> `--features embeddings` build; a lean build (including the Intel macOS prebuilt) ranks
> **lexically** (keyword overlap only), so a reworded situation may miss its stored note.
> `scripts/install.sh` installs the GitHub Release prebuilt: embeddings everywhere
> except Intel macOS (`hippius-mem-lean`). Intel mac has no semantic build: ort-sys
> ships no ONNX Runtime for that target, so `--from-source` and a `--features embeddings`
> build fail to link there unless `ORT_LIB_LOCATION` names an ONNX Runtime you built.
> The measured gap and ranking rules are the canonical reference in
> [Retrieval honesty](SECURITY.md#retrieval-honesty).

## Found the team (the first member)

> [!IMPORTANT]
> **Founder build.** The founder's runbook (`invite`, `mint-token`) is gated behind the
> `console` Cargo feature. All published GitHub Release prebuilts (Linux, Apple Silicon,
> Windows, and the Intel-mac `hippius-mem-lean` artifact) as well as `scripts/install.sh`
> source builds (`--from-source` / `--update`) include `console` out of the box. Only if
> you built from source by hand without `console` do you need to rebuild with the feature
> on (keeping semantic recall, the dashboard, and the HTTP daemon):
> ```sh
> cargo install --path hippius-mem --features embeddings,dashboard,http-mcp,console --locked
> ```
> Everything below that says "built `--features console`" is included in the standard
> release and installer builds. Teammates who only `join` never need `mint-token`/`invite`.

1. **Get a bucket and a sub-token.** Create (or reuse) a team-owned bucket — your
   (the founder's) account **owns** it, which is exactly what lets you mint sub-tokens
   against it, both for yourself now and for each teammate later. Mint your own
   sub-token: with the founder build above, run
   `HIPPIUS_MEM_MNEMONIC="<founder mnemonic>" hippius-mem mint-token --bucket
   <team-bucket>` (both are required: the bucket names what the token is scoped to,
   the mnemonic authorizes the mint), or take the `{ access_key_id, secret }` from
   the hippius-console flow (see
   [Getting an S3 sub-token](REFERENCE.md#configuration)).
2. **Generate the shared team key.** It is 32 random bytes as 64 hex characters —
   `openssl rand -hex 32`. That string is `team_key_hex`: every member encrypts and
   decrypts under it, so guard it like a password and share it only out of band (or use
   wrapped-key distribution — see [The team key](REFERENCE.md#configuration) and
   [Phase 3](SECURITY.md#phase-3--identity-teams-and-key-distribution)).
3. **Write the config.** Put the S3 coordinates, a chosen `team` namespace,
   `team_key_hex`, and *your own* `author_seed_hex` (mint one: `openssl rand -hex 32`)
   in the user-global config the server actually reads: `$HIPPIUS_MEM_CONFIG` if set,
   else `${XDG_CONFIG_HOME:-~/.config}/hippius-mem/hippius-mem.toml`. A repo-local
   `hippius-mem.toml` is **not** read by the registered MCP server.
4. **Wire your agent.** `hippius-mem install` registers the MCP server user-globally
   for Claude Code; then run `hippius-mem init` in each repo that should use team
   memory (writes the hooks and the `CLAUDE.md`/`AGENTS.md` mandates block).
   `scripts/install.sh` does all of this in one pass.
5. **Validate.** Run `hippius-mem doctor` to check the config and prove the encryption
   boundary (a live seal→put→get→open probe).
6. **Start the server.** The team is **open** — every signature-verified op converges —
   until you close it. That is deliberate: a team can dogfood before it is formalized.

## Add a teammate (runbook)

Onboarding is **two-sided**: the **founder** (who owns the bucket) mints the credential,
and the **joiner** consumes it. The split is not optional — a sub-token can only be
minted by the account that **owns the bucket**, so a joiner signed in as themselves
cannot mint one against the shared team bucket. The whole flow is **two commands**:

**The founder runs — once per teammate:**

```sh
HIPPIUS_MEM_MNEMONIC="<founder mnemonic>" hippius-mem invite --name alice
```

Built `--features console`, run from the founder's own valid config. It mints a fresh
per-teammate sub-token against the team bucket (individually revocable later) and
prints **one paste-ready TOML bundle** holding everything the joiner needs: `bucket`,
`team`, `team_key_hex`, the new `{ access_key_id, secret }`, plus — when applicable —
`s3_endpoint`, `max_epoch` (rotated team), and the pinned `founder_ss58`. The secret is
shown **once**; share the bundle with that one teammate over a secure out-of-band
channel (never git or a chat log), then delete it.

**The joiner runs — on their own machine:**

```sh
hippius-mem join --bundle       # then PASTE the bundle at the prompt (easiest)
```

Just paste the block you were sent, then press Ctrl-D on an empty line to finish.
A saved file or a pipe works the same way:

```sh
hippius-mem join --bundle invite.toml     # or:  pbpaste | hippius-mem join --bundle -
```

That one command reads the bundle (pasted at the prompt, a file, or `-`/piped stdin),
generates this machine's own `author_seed_hex` from the OS CSPRNG (never prompted for,
never taken from the bundle — it is the joiner's unique op-log identity), and writes
the config **0600**:

- **Fresh machine** (no config yet): the bundle becomes the primary profile at
  `$HIPPIUS_MEM_CONFIG` (or `${XDG_CONFIG_HOME:-~/.config}/hippius-mem/hippius-mem.toml`).
- **Existing config**: the bundle is appended as an org-routed `[[teams]]` profile —
  pass `--orgs github.com/acme` so repos route to it. A conflicting profile name or a
  different `s3_endpoint` is **refused with guidance**, never silently overwritten.

It also publishes this machine's signed X25519 `MemberKey`, always derived from
`author_seed_hex` (even when `HIPPIUS_MEM_MNEMONIC` is set), so the founder can
`provision` / `rotate` wrapped epoch keys directly to this machine. Then verify
and start:

```sh
hippius-mem doctor        # validates the bundle + live encryption-boundary probe
```

On boot the server (including the background `hippius-mem serve` daemon, which
runs without `HIPPIUS_MEM_MNEMONIC` in its service unit) unwraps rotated epoch
keys automatically using `author_seed_hex` (plus `HIPPIUS_MEM_MNEMONIC` if set)
and syncs the index from the shared op-log, so the machine comes up already
aware of teammates' notes and rotated epochs.

### Fallback: manual onboarding (no `invite` bundle)

If the founder cannot run `invite` (no console-feature build), the same flow by hand:

1. **Founder mints a sub-token** in hippius-console (S3 → Sub Tokens → Create Sub
   Token, `read`+`write`, scoped to the team bucket) or via
   `HIPPIUS_MEM_MNEMONIC="<founder mnemonic>" hippius-mem mint-token --bucket
   <team-bucket>`. One sub-token per teammate; the secret is shown once.
2. **Founder hands the joiner four values out of band**: the `bucket` name, the `team`
   namespace, the shared `team_key_hex`, and that teammate's `{ access_key_id, secret }`.
3. **Joiner gets their own signing seed.** The installer mints a fresh
   `author_seed_hex` automatically; by hand, `openssl rand -hex 32`. Unique per
   machine, never shared.
4. **Joiner writes the config.** The four handed values plus their own
   `author_seed_hex` into `hippius-mem.toml` (or `HIPPIUS_MEM_*`); optionally the chain
   anchor (`chain_ws_url`, `chain` feature). (A founder using wrapped-key distribution
   can set `HIPPIUS_MEM_MNEMONIC` instead of pasting `team_key_hex`.)
5. **Joiner verifies with `hippius-mem doctor`** — bundle validation plus the live
   seal→put→get→open probe (use `--offline` to skip the network probe) — and starts
   the server.

**Optionally close the team.** Once the roster is fixed, the founder runs `hippius-mem
publish-membership --members <ss58,...>` (each teammate's SS58 is printed by their
`doctor`) so only listed members' ops converge.

> [!IMPORTANT]
> **Two keys, two jobs — do not conflate them.** The **sub-token** (`access_key_id` +
> `secret`) is *write permission* on the bucket; it is bound to the bucket **owner's**
> account, so the founder mints every one. The **`author_seed_hex`** is the teammate's
> *op-log identity*, generated on their own machine and never shared — it owns nothing on
> the backend. That decoupling is what lets everyone write to one founder-owned bucket
> while each note still carries its true author, and it is why hippius-s3 needs no
> per-teammate accounts.

## Remove a member

One console click **first**, then one command.

1. **Revoke the removed member's S3 sub-token FIRST** in the hippius-console (S3 → Sub
   Tokens). If they were onboarded with `invite --name <label>`, their sub-token carries
   that label in the console's list (`invite` without `--name` labels the token
   `hippius-mem-invite`; a token from bare `mint-token` defaults to `hippius-mem`).
   The revocation stays manual because a sub-token is gateway-side state the CLI cannot
   reach.
2. **Then run `remove`** from the founder's machine:

```sh
hippius-mem remove <their-ss58>
```

`remove` prints a reminder when it finishes to revoke the sub-token right away if you
have not already done so.

> [!CAUTION]
> **Revoke the sub-token before running `remove`.** Until it is revoked, its holder can
> still read, write and delete objects in the team bucket directly, and revoking it later
> does **not** undo changes already made. `remove` only stops their new ops from
> converging and rotates the team key; it does not replace revoking their access. Stated
> in full under [Threat model](SECURITY.md#threat-model--honest-limits).

**What `remove` does** — after you revoke their sub-token, `remove` runs the rest of the
removal runbook in one step:

1. **Validates the removal** against the founder-signed roster: it refuses on an open
   team (no manifest — publish one first with `hippius-mem publish-membership`) and on
   the founder themselves (that is team dissolution, not member removal). An address
   already absent from the roster is not refused — see **Resumable** below.
2. **Re-publishes membership** without them — exactly the published roster minus the
   target — so their future ops stop converging.
3. **Rotates the team key** to a new epoch wrapped to the *remaining* members only
   (the same path as `rotate --members`). Older epochs stay wrapped, so previously
   shared notes remain readable; writes sealed under the new epoch are unreadable to
   the removed member. It then prints the ACTION REQUIRED block: every remaining
   member restarts their MCP server / `hippius-mem serve` daemon, which loads the
   new epoch's key automatically via this machine's provisioned `author_seed_hex`
   X25519 key (without needing `HIPPIUS_MEM_MNEMONIC` in daemon service units; a
   member whose key was published from `HIPPIUS_MEM_MNEMONIC` rather than
   `author_seed_hex` passes `HIPPIUS_MEM_MNEMONIC`). No config edit is needed:
   startup loads keys up to the newest epoch the founder provisioned. Any server
   whose identity holds no wrap for the new epoch (such as the removed member's, or
   an un-provisioned machine) refuses every note write with an error naming the new
   epoch instead of sealing notes under the old key the removed member holds.

`remove` and `rotate` derive the founder's X25519 member identity directly from
`author_seed_hex` (or from `HIPPIUS_MEM_MNEMONIC` when set, for founders who originally
`join`ed with a mnemonic), so `HIPPIUS_MEM_MNEMONIC` is not required. When the founder has
not run `join`, they publish the founder's member key first and say so, so the new epoch is
always wrapped to the founder, and the rotation never waits for another member to `join`.
They never replace a member key the founder already published: when the active identity
(`author_seed_hex` or `HIPPIUS_MEM_MNEMONIC`) does not match the member key the founder
previously published, they refuse before writing anything, because the epochs already
wrapped to the published key would stay wrapped to it.

**Resumable.** Steps 2 and 3 are not atomic (they are `rotate --members`'s semantics):
the rotation can fail (a storage fault, or another rotation taking the same epoch) after
the shrunk membership already landed; the error says so and names `hippius-mem rotate`.
`remove` is safe to re-run with the exact same address:

- If the target is already absent from the roster (a prior partial run already
  published the shrink, or the address was never a member), it prints `membership
  already excludes <ss58> (resuming)` instead of refusing, and it does **not** rotate:
  this invocation changed no membership, and every rotation forces a team-wide
  restart. A half-done run is therefore finished with plain `hippius-mem rotate`, not
  by re-running `remove`.
- A fresh removal always rotates, whether or not the target ever held a wrap (a member
  who joined by invite bundle holds `team_key_hex` directly and appears in no wrap).
- The manual sub-token-revoke reminder prints on every run, success or not, resumed
  or not, rotated or not — the membership shrink alone is reason enough to revoke
  it.
- `hippius-mem doctor` independently flags a rotation that never finished: "removed
  member `<ss58>` still holds the current epoch key" warns whenever the live roster
  and the current epoch's wrapped-key recipients disagree, so a half-done removal
  is caught even on a machine that never saw the original run's output. While the team
  is still at epoch 0 it also warns "`<ss58>` was removed from the roster, but the team
  key was never rotated" for every member an earlier manifest listed: the founding key
  reaches invite-bundle members as `team_key_hex`, not as a wrap, so the first check
  cannot see them. A rotated epoch's key travels only in wraps, so the first check covers
  every later epoch. Run `hippius-mem rotate` to clear either warning. Both checks read
  the bucket: the wraps, and the manifests the live founder key signed (not those of a
  founder key replaced by `recover`). A removed member whose sub-token is not yet revoked
  can delete those objects and silence them, so rotate after every removal rather than
  wait for `doctor`. When the manifest history cannot be read, `doctor` says the second
  check did not run.
- The closing banner says whether this run rotated. A run that did not (the target was
  already off the roster) says so and names `hippius-mem rotate`.

## Repair an epoch the founder cannot read

Before 0.8.1, a founder that had never run `join` could `rotate` or `remove` and receive no
wrap of the new epoch: once that command exited, the founder could not read the notes the
team sealed under it, and its writes were refused. `doctor` on the founder's machine names
such an epoch. Only the founder (or the recovery key) may wrap an epoch, so the repair goes
through a member who holds it:

1. On the founder's machine: run `hippius-mem join` (no mnemonic needed — publishes the
   founder's `author_seed_hex` member key if none is published yet, or keeps a matching
   published key unchanged; pass `HIPPIUS_MEM_MNEMONIC="<founder mnemonic>"` if the
   founder already published a mnemonic-derived member key). If a different member key
   is already published, bare `join` refuses rather than overwriting it — do **not** use
   `--replace-key` unless you intentionally want to re-key (older wraps stay unreadable
   without the old key, and the founder must run `rotate` for a new epoch).
2. On a member's machine that holds the epoch: run `hippius-mem admin share-epoch-keys`
   (with `HIPPIUS_MEM_MNEMONIC="<member mnemonic>"` set if that machine's published
   member key was derived from a mnemonic). For every epoch the founder holds no wrap of,
   it writes a key share to `{team}/_keyshares/{epoch}/{member}`: the AEAD key of the
   member's own founder-signed wrap, sealed to the founder's member key. The identity
   that opens the wrap must still match that machine's currently published member key —
   if the member replaced their published key after that epoch was wrapped, the founder
   could not open the share, so `admin share-epoch-keys` skips the epoch and fails
   instead of writing an unusable share.
3. On the founder's machine: run `hippius-mem provision` (with
   `HIPPIUS_MEM_MNEMONIC="<founder mnemonic>"` if the founder's member key came from a
   mnemonic). It opens the founder-signed wrap with each share, so the key it loads is
   the one the founder sealed (a share cannot substitute another key), and wraps it to the
   founder and to every member. Restart the founder's server. The shares under
   `{team}/_keyshares/` can then be deleted: each opens only a wrap whose key the founder
   now holds, and every later `provision` lists them until they are gone.

An epoch whose every founder-signed wrap was overwritten (by a member's `provision` before
0.8.1) cannot be repaired this way: no wrap the founder signed holds its key any more. On
such an epoch `admin share-epoch-keys` fails and names it, and `doctor` on the founder's
machine says the epoch cannot be recovered when no member can share it.

> [!NOTE]
> **Where this is headed.** The paste-ready-bundle onboarding exists today as the CLI
> pair `hippius-mem invite` → `hippius-mem join --bundle` (the runbook above); a
> hippius-console "Memory key" wizard that mints the same bundle from the browser
> is the remaining step. Note-content encryption stays entirely inside this server regardless:
> no plaintext note content leaves it for the gateway. (The signed op-log envelope
> carries cleartext metadata — team/repo names, author SS58, timestamps — by design;
> see [Encryption boundary](SECURITY.md#encryption-boundary).)
>
> Onboarding a member onto **wrapped-key distribution** (so they fetch the team key
> cryptographically rather than receiving `team_key_hex` out of band) is driveable from
> the binary: the member runs `hippius-mem join` (no mnemonic needed), then
> the founder runs `hippius-mem provision`. See [Operating model](REFERENCE.md#operating-model).

