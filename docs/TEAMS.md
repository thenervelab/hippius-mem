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
> **The hooks make the discipline non-optional.** `init` writes six hooks into
> `.claude/hooks/`; three of them enforce the recall/remember loop: a **PreToolUse** gate
> that BLOCKS the first file edit of a session
> until a `recall` has happened (one recall opens a window,
> `HIPPIUS_MEM_RECALL_WINDOW_SECS`, default 1800 s), a **PostToolUse** hook that records
> the recall, and a **Stop** hook that nudges once per session to `remember` anything
> durable. The other three are two **SessionStart** hooks (the session brief, and a
> one-time seed checkpoint) and a second **Stop** hook that, once per session that edited
> files, asks the agent to review its changes against the team's coding taste
> (`hippius-mem taste check`). Escape hatch for emergencies: `HIPPIUS_MEM_HOOKS_BYPASS=1`. The hooks fire
> for Task-tool subagents too, but the recall window is session-wide, so a subagent
> normally rides the controller's recall and the Stop nudge never reaches it — which
> is why the mandates block `init` adds tells every spawned subagent, in its own
> prompt, to recall and remember for its own task.
>
> **Path notes.** Recall finds a note only when an agent searches for it. To tie a note
> to code, tag it `path:<file or directory>` relative to the repository root and set its
> `repo` (for example `path:hippius-mem-core/src/index`). When an edit passes the gate,
> the hook shows the notes tied to that file, most specific first and at most five, once
> per file per agent: a subagent (which Claude Code identifies by `agent_id`) is shown
> them for a file its parent already edited, and the main agent is shown them again
> after its context is compacted. A note that another note supersedes is left out. The repository is
> the name in the checkout's `origin` remote, and paths are relative to the directory
> that holds `.claude/`. It needs the shared HTTP daemon (`hippius-mem serve`) on its
> default port; a session on the stdio server gets none.

**What belongs in team memory — and what does not.** Keep `recall` signal-rich; noise
poisons it.

| Store as a team memory (`remember`) | Do **not** store |
|-------------------------------------|------------------|
| A decision and its rationale ("we anchor per-batch, not per-op, because…") | Restatements of what the code already says |
| A gotcha that cost someone time ("the gateway 403s unless the bucket matches the sub-token scope") | Anything derivable from `git log` / the diff |
| A convention the team agreed ("releases are cut from main only") | Per-session trivia ("ran the tests, they passed") |
| A reference (a dashboard, a ticket, an external doc) | Secrets, tokens, or keys |

**Style rules go to coding taste, not notes.** How code should be written (naming,
comments, error handling, language idioms) is saved with the `taste` tool, per language
or topic, and the edit hook shows it before an agent's first edit in that language. Only
the team owner (the founder key) changes team taste: a teammate's rule is a proposal the
owner accepts or denies (`hippius-mem taste proposals`, then `accept <id>` or
`deny <id> --reason <text>`, each with `--expected-version <version>` as listed, or the
Dashboard **Taste** tab), and meanwhile it is kept in
that teammate's personal taste, on their machine only. A team with no signed member
manifest and no pinned founder has no owner, so every write applies at once. To move
rules out of `CLAUDE.md`, `.claude/rules`, `.cursor/rules` or skills, run
`hippius-mem taste import`. See [Reference](REFERENCE.md#mcp-tools).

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
> ships no ONNX Runtime for that target, so `--from-source` leaves embeddings out and a `--features
> embeddings` build fails to link there unless `ORT_LIB_PATH` names an ONNX Runtime you built.
> The measured gap and ranking rules are the canonical reference in
> [Retrieval honesty](SECURITY.md#retrieval-honesty).

## Found the team (the first member)

> [!TIP]
> **One-command or browser setup (recommended).** You no longer need to hand-generate
> keys or edit `hippius-mem.toml` by hand:
> - **Browser wizard (secret-safe):** run `hippius-mem setup --web` (or `hippius-mem dashboard --setup`) → **Create / Found a Team**. Enter your team name, bucket, and either your console API token (console → Settings → API Token; mints a fresh S3 sub-token automatically, zeroized immediately and never stored) or existing S3 credentials.
> - **One-command CLI:**
>   ```sh
>   hippius-mem team create --name acme --bucket <team-bucket>
>   ```
>   Prompts (hidden) for your console API token — console → Settings → API Token; or pass it with `--api-token-file <path>` / `HIPPIUS_MEM_API_TOKEN`, or `--access-key-id <id>` to use an existing sub-token — generates `team_key_hex` + `author_seed_hex`, pins `founder_ss58`, writes the `0600` config, publishes your member key + key check, and verifies connectivity.
>
> **Founder build.** Automatic sub-token minting (`team create`, `team invite`, `invite`, `mint-token`) is gated behind the `console` Cargo feature, which is included in all published GitHub Release prebuilts and `scripts/install.sh` source builds.

### Manual steps (reference)

1. **Get a bucket and a sub-token.** Create (or reuse) a team-owned bucket — your
   (the founder's) account **owns** it, which is exactly what lets you mint sub-tokens
   against it, both for yourself now and for each teammate later. Mint your own
   sub-token: with the founder build above, run
   `hippius-mem mint-token --bucket <team-bucket> --api-token-file <path>` (the bucket
   names what the token is scoped to; your console API token, from console → Settings →
   API Token, authorizes the mint), or take the `{ access_key_id, secret }` from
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
cannot mint one against the shared team bucket.

**The invite carries no team key.** Joining publishes the joiner's member key, and the
joiner's machine is **pending** (it reads and writes nothing; every write says why) until the
founder wraps the team key to it:

- **The team has a member list:** the founder runs
  `hippius-mem team add-member <joiner-ss58> --name <label>`, which adds the joiner to the
  list and wraps every team key the founder holds to them.
- **Pinned founder but no member list:** no wrap is sealed to anyone until the team publishes
  a member list (`team add-member` refuses and says so), so the founder first follows
  [Publish the first manifest](#publish-the-first-manifest) (listing every existing author
  and the joiner), then runs `hippius-mem provision`.
- **Open team (no member list, no pinned founder):** `hippius-mem provision` wraps the key to
  **every** published member key, and anyone holding an invite's sub-token can publish one.
  It prints each member it wrapped to: check that list. Publishing a member list closes this.

The joiner's machine loads the keys from those wraps on its next refresh or write (or when
its sessions restart). An invite made
by a release before 0.10.0 carries the team key and is refused: the founder upgrades and
sends a new one.

**The founder runs — once per teammate (CLI or Dashboard):**

In the local dashboard (`hippius-mem dashboard` → **Team → Invite a Teammate**), or on the CLI:

```sh
# Prints a single-line `hmem1:...` invite token (prompts hidden for your console
# API token on a TTY — console → Settings → API Token):
hippius-mem team invite --name alice

# Non-interactive: read the API token from a 0600 file (or set HIPPIUS_MEM_API_TOKEN):
hippius-mem team invite --name alice --api-token-file ~/.hippius-console-token

# Agent-friendly: write the invite straight to a 0600 file so the secret never hits stdout:
hippius-mem team invite --name alice --out /tmp/alice.invite --json

# Legacy multi-line TOML bundle (still fully supported):
HIPPIUS_MEM_API_TOKEN="<console API token>" hippius-mem invite --name alice
```

> [!NOTE]
> **Which credential mints?** The sub-token is minted by the account that owns the
> bucket. Accounts created in hippius-console (email or social sign-in) are made by the
> backend and have no recovery phrase you hold, so use the console **API token**. A
> recovery phrase (`--mnemonic-file` / `HIPPIUS_MEM_MNEMONIC`) works only for a
> wallet-created account. A Drive phrase, or any other wallet's phrase, signs in as a
> different, empty account: the mint fails with `One or more buckets not found`, and
> hippius-mem names the account that phrase opened.

The invite mints a fresh per-teammate sub-token against the team bucket (individually revocable later) and records Alice's label + public `access_key_id` locally so `team members` and `team remove-member` remind you which sub-token to revoke later. The secret is shown **once**; share it over a secure out-of-band channel, then delete it.

The sub-token becomes Alice's own credential when she joins. It is requested limited to
the team's prefix in the bucket, but the gateway may not enforce that: treat an invite
token as reaching the whole bucket (see [SECURITY.md](SECURITY.md)). It does not expire
unless you pass `--token-expires <days>d`, and then Alice loses access to the bucket at
that time. A new invite does not restore it; instead you run `hippius-mem mint-token
--bucket <bucket> --out <file>`, send her the file over a secure channel, and she
replaces `access_key_id` and `secret` in the team's profile with its values, deletes the
file and runs `hippius-mem doctor`. `--expires` (default 14 days, `30d` for longer, at most
365, `never` for none) is only a join deadline written into the invite: `join` refuses
the invite after it by Alice's clock, and the sub-token keeps working until you revoke
it. `team members` shows each pending invite's age and join deadline so you can revoke
the stale ones. An invite is refused for a profile that pins no founder (`founder_ss58`)
unless you pass `--allow-unpinned` (the dashboard has no such override).

The invite is not signed, so whoever can change it on the way can swap the founder it
pins or the gateway it points to. `team invite`, `team join`, `setup` and the dashboard
print an invite safety code (24 digits) followed by the values it covers (team, bucket,
gateway, founder address, post-quantum fingerprint, access key id, join deadline,
credential expiry, maximum epoch).
Read the code to each other over a different channel than the invite travelled before the
teammate starts using the team, all six groups: every digit must match, since a forged
invite can be made to match the first few groups quickly; if it differs, compare the values below it.
A release before 0.14.0 shows no safety code, so if either of you runs an older
binary there is nothing to compare: read the full values to each other instead, or
upgrade first.

**The joiner runs — on their own machine:**

```sh
# Secret-safe browser wizard (recommended, especially when driven by a coding agent):
hippius-mem setup --web

# Or CLI (accepts BOTH single-line `hmem1:...` tokens AND legacy TOML bundles):
hippius-mem team join --bundle             # paste and press Ctrl-D
hippius-mem team join --bundle invite.txt  # from file
hippius-mem join --bundle                  # legacy alias (also accepts `hmem1:...`)
```

**Adding the joiner to a closed / rotated team (one command, no retyping the full roster!):**

Once the joiner sends their `author_ss58` (printed by `team join` and copyable from the Dashboard), the founder adds them incrementally and wraps all epoch keys in one step (or clicks **Add Member & Provision Keys** in the Dashboard):

```sh
hippius-mem team add-member <alice-ss58> --name alice
```

And to remove them later by human name or SS58:

```sh
hippius-mem team remove-member alice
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

The config it writes has no `team_key_hex`. It also publishes this machine's signed
`MemberKey` (X25519 + ML-KEM-768), always derived from
`author_seed_hex` (even when `HIPPIUS_MEM_MNEMONIC` is set), so the founder can
`provision` / `rotate` wrapped epoch keys directly to this machine. Then verify
and start:

```sh
hippius-mem doctor        # validates the bundle + live encryption-boundary probe
```

On boot the server (including the background `hippius-mem serve` daemon, which
runs without `HIPPIUS_MEM_MNEMONIC` in its service unit) unwraps rotated epoch
keys automatically using `author_seed_hex` (plus `HIPPIUS_MEM_MNEMONIC` if set)
and syncs the index from the shared op-log. Once the founder has listed (when the team has
a manifest) and provisioned the machine, it comes up aware of teammates' notes and rotated
epochs.

### Fallback: manual onboarding (no `invite` bundle)

If the founder cannot run `invite` (no console-feature build), the same flow by hand:

1. **Founder mints a sub-token** in hippius-console (S3 → Sub Tokens → Create Sub
   Token, `read`+`write`, scoped to the team bucket) or via
   `hippius-mem mint-token --bucket <team-bucket> --api-token-file <path>`. One sub-token per teammate; the secret is shown once.
2. **Founder hands the joiner three values out of band**: the `bucket` name, the `team`
   namespace, and that teammate's `{ access_key_id, secret }`. Not the team key: the joiner
   receives it in a wrap (step 6).
3. **Joiner gets their own signing seed.** The installer mints a fresh
   `author_seed_hex` automatically; by hand, `openssl rand -hex 32`. Unique per
   machine, never shared.
4. **Joiner writes the config.** The four handed values plus their own
   `author_seed_hex` into `hippius-mem.toml` (or `HIPPIUS_MEM_*`); optionally the chain
   anchor (`chain_ws_url`, `chain` feature).
5. **Joiner verifies with `hippius-mem doctor`** — bundle validation plus the live
   seal→put→get→open probe (use `--offline` to skip the network probe) — runs
   `hippius-mem join` to publish their member key, and sends the founder their `author_ss58`.
6. **Founder provisions the joiner**: `hippius-mem team add-member <ss58>`. The joiner's
   machine loads the key on its next refresh or write.

**Optionally close the team.** Follow [Publish the first manifest](#publish-the-first-manifest).
A team can keep sharing notes without a manifest, but `remove` needs one. With a pinned
founder, so do wrapped-key distribution and plain `rotate`.

### Publish the first manifest

Publishing a manifest changes what **every** machine that trusts it shows: notes and
changes by an author who is not listed are filtered out, **including old ones**. Nothing
is deleted, and they are shown again after the founder publishes a list that includes that
author. Before you publish:

1. **Choose one founder machine.** Its `author_ss58` (from `hippius-mem doctor --offline`)
   must be the team's founder. Run every founder command there, and do not use the founder's
   `author_seed_hex` on another machine.
2. **Check `founder_ss58` on every machine.** It must be the founder's address, in the
   profile for this team. A machine that pins a different founder does not trust the
   manifest. Without a manifest, `doctor` cannot tell you that a pin is wrong.
3. **List every author whose notes the team needs.** Each machine and agent can have its
   own address. Run `hippius-mem doctor --offline` on each one and note its `author_ss58`.
   Include addresses from older machines, and find out who owns any address you do not
   recognize before you decide whether to list it. The founder is always included.
4. **Run `hippius-mem admin roster show`** from a checkout of the team's repository. If the
   team has published a manifest or rotated its key before, but `show` finds no manifest,
   stop and check the team, bucket, endpoint and `founder_ss58`.
5. **Publish the complete list:**

   ```sh
   hippius-mem publish-membership --members <ss58,ss58,...>
   ```

   Every later `publish-membership` replaces the whole list, so always pass all members.
   An author the list leaves out is treated like a removed member: when their `forget`
   or `redact` alone hides a note, the publish lists those notes and refuses until you
   pass `--carry-lifecycle` or `--no-carry` (see [Remove a member](#remove-a-member)).
   `team add-member --close-team` does the same.
6. **Check the result.** Run `hippius-mem members` on each machine, then restart its
   sessions and check that the expected notes are still found. If an author is missing, the
   founder publishes the complete list again with that author included.
7. **Pin the founder's ML-DSA key.** `members` prints each member's ML-DSA-65 fingerprint
   as the manifest records it; compare it with the one that member's `hippius-mem join`
   printed. Then run `hippius-mem doctor` on each machine: once the live manifest is hybrid
   it prints the founder's fingerprint. Check it with the founder and add it to the team's
   profile as `founder_pq_fingerprint = "<64 hex>"`. A team created with `team create` and
   members who joined with its invites have it already. Do not set it before the manifest is
   hybrid, or the machine reads the team as having no member list. See
   [SECURITY.md](SECURITY.md) ("Hybrid signatures on the trust root").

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
have not already done so. `team remove-member` lists every sub-token that may be the
member's: the one linked to them on this machine and each pending invite with their name,
since that link is made from the name alone. Check each in Hippius Console.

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
   target — so their ops stop converging, past ones included: a note only they forgot
   or redacted comes back unless you keep it hidden. **Removal no longer reverts their
   hides on its own, nor keeps them on its own.** When they hid anything, `remove` lists
   those notes (id, forget or redact, and a forgotten note's summary) and refuses, with
   nothing changed, until you choose:
   - `--carry-lifecycle` re-issues each listed `forget`/`redact` under your signature
     (add `--exclude-note <mem_id>` for each note you want back);
   - `--no-carry` re-issues none: their forgets and redactions stop applying and those
     notes come back for the team. Use it only when every listed note is a `forget`,
     for example when you remove someone for hiding the team's notes. A `redact`
     usually withdrew a secret or personal data, and it comes back for every member
     while its ciphertext is still in the bucket (a redaction whose ciphertext is
     already gone shows as a note that cannot be decoded, which `status` and `doctor`
     count). The output warns once for each such redaction, naming the note id.
   - To undo someone's forgets but keep their redactions, pass `--carry-lifecycle` with
     an `--exclude-note <mem_id>` for each forgotten note you want back.

   A hide that fails to re-issue is reported as `FAILED`. The removal is still
   published, the key still rotated and the sub-token reminder still printed, and then
   the command exits non-zero (`--json` lists the failed notes); finish each with
   `hippius-mem admin repair-lifecycle --member <their-ss58> --note <mem_id>`. For a
   member removed by an older release, run that command without `--note` first: it only
   lists candidates, and the list can include ops they appended after their removal, so
   check each note before naming it (see [Reference](REFERENCE.md)).
3. **Rotates the team key** to a new epoch wrapped to the *remaining* members only
   (the same path as `rotate --members`). On a format-3 team the rotation first
   publishes one more manifest, with the same members, that records the new epoch as
   introduced at that manifest's version, before it writes any key; so a removal
   leaves two new manifests: the shrunk member list, then the rotation's. If the
   rotation stops after that manifest and before any key is written, run `rotate`
   again: it mints the next epoch, and the one recorded without a key is never used.
   Older epochs stay wrapped, so previously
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

**Resumable and claim-first.** Steps 2 and 3 are not atomic (they are `rotate --members`'s
semantics). During step 3, the founder first claims the new epoch by writing and reading back
its own wrap at `{team}/_keys/{epoch}/{founder}` (never deleting any wrap), immediately makes
the epoch active for the founder, publishes the key check, distributes remaining members'
wraps (keeping already-accepted wraps), and re-reads the founder's slot afterward to detect a
concurrent change. If rotation does not finish, `rotate`, `rotate --members`, and `remove`
report the exact outcome, print the epoch and (where known) which members have and do not
have a wrap, and exit non-zero:

- **Not claimed** (stopped before or at the claim check, e.g. `EpochTaken` or a roster change):
  when membership already landed, the key is **not** yet rotated — fix the cause and run
  `hippius-mem rotate` (without `--members`; do **not** re-run `remove`).
- **Claim outcome unknown** (claim write or read-back failed, or read-back disagreed with a
  reported create): no member wraps were written. Run `hippius-mem provision`, then
  `hippius-mem doctor`; if the epoch was not created, run `hippius-mem rotate` again (do
  **not** re-run `remove`). If the claim wrap actually landed on S3, `provision` in a new
  process loads the epoch from the founder's wrap and distributes it to remaining members
  only.
- **Claimed, not finished:** the new epoch **is** active for the founder, and members
  without a wrap cannot write until they receive one. Follow the steps in the error:
  - If distribution failed but the founder's slot was checked, run `hippius-mem provision`
    (do **not** run `rotate` or `remove`), then have members restart.
  - If the founder's slot could not be checked, run `hippius-mem doctor` first. If it
    reports a problem with this epoch's key, run `hippius-mem rotate` and do **not** run
    `provision`. Otherwise run `hippius-mem provision`, then have members restart.
- **Rotation conflict** (another key's key check was found before member distribution, the
  founder's wrap slot was missing or changed after distribution, or, on an open team, a
  member's slot already held a wrap another member signed): another change reached this
  epoch and members may hold different keys. First run `hippius-mem doctor` on this machine,
  and then run `hippius-mem rotate` to move to a new epoch (do **not** run `provision` for
  this epoch and do **not** re-run `remove`).

`remove` is safe to re-run with the exact same address:

- If the target is already absent from the roster (a prior partial run already
  published the shrink, or the address was never a member), it prints `membership
  already excludes <ss58> (resuming)` instead of refusing, and it does **not** rotate:
  this invocation changed no membership, and every rotation forces a team-wide
  restart. Finish an unrotated shrink with plain `hippius-mem rotate`, or finish a
  claimed-but-partly-distributed rotation with `hippius-mem provision` — never by
  re-running `remove`.
- A run interrupted after it re-issued some hides keeps them: they are ops of yours, so a
  re-run with `--no-carry`, or one that excludes those notes, does not bring them back.
  `hippius-mem history <mem_id>` shows what the earlier run re-issued.
- A hide the departing member appended after the list was printed is not carried, and
  the output names it as new, with the `repair-lifecycle` command that carries it.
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

## Rekey: retire old epochs

Epochs created before hybrid wraps keep their X25519-only wraps, and every note sealed under
them stays there. To move the whole team off them (see [Security](SECURITY.md) for what this
does and does not protect):

1. Every member upgrades to 0.10.0 or later and starts it once, so each has published an
   ML-KEM-768 key (`hippius-mem doctor` lists members without one). A process on an older
   release cannot read the `Reseal` ops the rekey writes.
2. The founder runs `hippius-mem admin rekey`. It rotates to a fresh epoch with
   `--require-hybrid`, publishes that epoch as the rekey target, re-seals the founder's own
   notes, and re-seals the notes of authors no longer in the member list (signed by the
   founder, and shown as such in `history`). Running it again resumes the unfinished rekey,
   even after a `remove` or `rotate`; it starts a new one only after `--finish --confirm`.
3. Every member restarts their MCP server (or runs `hippius-mem admin reseal`). On start, a
   member's process loads the new epoch and re-seals every note that member wrote, live or
   forgotten, under it.
4. `hippius-mem admin rekey --status` lists the notes still under older epochs, by author,
   and whether each author is a member.
5. When nothing is left, the founder runs `hippius-mem admin rekey --finish`. It verifies
   that every note's new copy opens and prints what it would delete, then exits non-zero.
   `hippius-mem admin rekey --finish --confirm` deletes the older epochs' note blobs,
   checkpoints, key shares, key checks and, last, wraps, then marks the rekey finished. If it
   stops part way, run it again.

After `--finish --confirm` the old epochs' keys are gone from the bucket for every member.
Copies made earlier (of the bucket, of a member's local cache, or a `team_key_hex` an old
invite handed out) are not affected.

## Upgrade the team to 0.15.0

From 0.14.0, machines can upgrade in any order: both releases read each other's notes and
member lists. From an older release, follow
[the 0.14.0 upgrade order](#manifest-format-3-and-the-upgrade-order) as well.

**Every member, on each machine:**

1. Run `hippius-mem self-update` (Homebrew and source installs get the command to run).
2. Run `hippius-mem install --agent <client>` for each client you use. This updates the
   Hermes plugin, which is a copy.
3. Reconnect your agents (`/mcp` in Claude Code, restart Hermes). An open session keeps the
   old tools until then.
4. Run `hippius-mem doctor`. If it says your member key has no ML-KEM-768 key, run
   `hippius-mem join` and tell the founder: you get no new team key until then.

**The founder, after that:**

1. Do the same on every machine that holds the founder seed or the recovery seed.
2. Run `hippius-mem doctor` and fix what it lists about members and keys.

The team can stay like this. The next step is optional:
[retire classical-only signatures](#retire-classical-only-signatures). It cannot be undone,
and it cuts off the updates of every machine that is still on 0.14.0 or older.

## Manifest format 3 and the upgrade order

Since 0.14.0 every team manifest is published in format 3 (format 4 once the founder
[retires classical-only signatures](#retire-classical-only-signatures)). Its founder signature also
covers whether the manifest carries the hybrid (post-quantum) signature, a digest of each
member's published encryption keys, and whether the founder has retired `/v2` key wraps (see
[SECURITY.md](SECURITY.md#phase-3--identity-teams-and-key-distribution)). A release before
0.14.0 cannot verify a format-3 manifest: it skips it with the warning "skipping a team
manifest that fails signature/identity verification" and keeps using the newest manifest it
can verify, so it misses every membership change from then on. Until a member's machine is
upgraded it keeps accepting the ops of a member the founder removed in format 3. Coming from
a release before 0.14.0, upgrade in this order:

1. Upgrade every member's machines.
2. Upgrade every machine that holds the founder seed or the recovery seed (the founder's
   administering machines and wherever the recovery seed is used), all of them before any
   of them publishes a manifest. Once a format-3 manifest is live, a manifest in the old
   layout signed by the founder or recovery key is refused by every upgraded reader as a
   rollback, with the warning "published by an older release: upgrade that machine", and
   the format-3 manifest stays live. If a machine was missed, upgrade it, then on it:
   1. Run `hippius-mem admin roster show`.
   2. If it reports a `pending` manifest at a version the bucket holds a different manifest
      for (the old release could not see the format-3 manifest and tried to publish at its
      version), `hippius-mem admin roster restore --yes` refuses with a roster conflict.
      Compare the current roster (members, founder, version) with a trusted record, then run
      `hippius-mem admin roster reset --yes` and `hippius-mem admin roster confirm <code>`
      with the current roster code.
   3. Publish the change again. Members on older releases may have followed an old-layout
      manifest until they upgrade.
3. On the founder's machine, run `hippius-mem provision --no-recovery`. It rewrites, in the
   current format, the `/v2` wraps and the wraps that lack a hybrid signature, but only for
   an epoch whose key check, published before the run, matches the key the founder holds;
   a wrap it cannot show holds the same key is kept, with a warning naming the epoch. It
   publishes missing key checks after its wrap pass, so on a team without checks run it a
   second time.
4. Publish membership changes as usual. The first manifest the founder publishes commits to
   the encryption keys of every listed member whose member key carries an ML-KEM key, and
   records every key epoch that already exists as introduced at an unknown version. From
   then on each `rotate` publishes a manifest of its own (the same members) recording its
   new epoch at that manifest's version; on a team that is not on format 3 yet, `rotate`
   publishes no manifest.

A manifest naming a format newer than the release reading it is skipped with a warning that
its signer cannot be checked and that, if the founder runs a newer hippius-mem, this machine
needs one too; upgrade that machine if so.

### Retire `/v2` key wraps

Readers open `/v2` wraps (the format releases up to 0.9.1 wrote) until the founder retires
the format. When `hippius-mem doctor` reports no `/v2` wraps left, run:

```bash
hippius-mem provision --retire-v2
```

It runs the usual wrap pass, then checks that no current member or the founder holds a
`/v2` wrap and that the founder's own current-format wraps open every epoch. If either
fails it lists each epoch and member in the way and retires nothing; run `hippius-mem
provision` (publishing a missing key check with `hippius-mem admin keycheck publish` where
it says so) and try again. Once it succeeds, the manifest records the retirement, no reader
opens a `/v2` wrap, and no later manifest can undo it. The command then runs the wrap pass
once more, so a member whose `/v2` wrap was hidden while the check ran gets a current-format
wrap at once; if that pass cannot prove an epoch's key, that member waits for the next
`provision`. Someone with write access to the
bucket can delay retirement by putting a saved `/v2` wrap back into a member's slot; the
next `provision` rewrites it when the key is proven, and `--retire-v2` then succeeds.
Nothing else waits on retirement.

### Retire classical-only signatures

Key wraps and rekey records carry an sr25519 and an ML-DSA (post-quantum) signature. Readers
still accept older ones that have only sr25519, unless they pin `founder_pq_fingerprint` (a
pin covers wraps, not rekey records). The founder can end that, once and for all.

**Before you run it:**

1. Ask every member to confirm that `hippius-mem --version` says 0.15.0 or later on **each**
   of their machines. Check your own other machines, and any that holds the recovery seed.
   `doctor` cannot show you this. A machine left on an older release cannot read the member
   list this publishes. It keeps the old list, misses every later change, removals included,
   and says so only in its log.
2. Finish any rekey you have started.

Then run:

```bash
hippius-mem provision --retire-classical
```

It first does a normal `provision`, so it can write key wraps. If the team has no recovery
key it also makes one and prints its seed once: save it, or pass `--no-recovery`. Then it
does what `--retire-v2` does, and checks that every member's wraps, and your own, have the
ML-DSA signature, that your recovery key can still recover the team, and that no rekey from
an older release is unfinished.

If something is in the way, it lists it and retires nothing. Do what it says beside each item
and run it again. On a team that had no key checks, the first run publishes them and the
second can use them.

The retirement cannot be undone.

### A member replaces their keys

`hippius-mem join --replace-key` publishes a member key with new encryption keys. When the
live manifest commits to the member's previous keys, the new record carries the member's
signed statement naming the commitment it replaces, with a counter above every earlier
statement of theirs. No wrap is sealed to the new keys yet. The founder's next
`hippius-mem provision` prints the re-key with the committed and the new key fingerprints:

```text
member 5F... published new encryption keys that sign that they replace the ones the team
manifest commits to (committed 1a2b..., published 3c4d...); ...
```

Compare the new fingerprint, out of band, with the one `hippius-mem doctor` shows on the
member's machine until the founder accepts, then accept:

```bash
hippius-mem provision --accept-rekey <member-ss58>
```

That publishes a manifest committing to the new keys, then runs the wrap pass: for every
epoch the founder holds, the member's wrap to the old keys is replaced with one to the new
keys, provided the epoch's key check (published before this run) proves the key the founder
holds. The same pass upgrades an X25519-only wrap to a hybrid one once the commitment names
the member's ML-KEM key (for example after a member whose key predated hybrid wraps
republished it). An epoch without such a check keeps the wrap to the old keys, with a warning naming
it; run `hippius-mem provision` again after its check exists. Anyone who saved a copy of an
old wrap, or still holds the old keys, can still open those epochs: run
`hippius-mem rotate` too when the old keys may be in someone else's hands, so that new notes
are sealed under an epoch only the new keys open.

A member key whose keys differ from the commitment and that carries no newer statement (for
example an older record of that member put back into the bucket) gets no wrap: `provision`
and `rotate` skip that member with a warning naming this repair, and carry on for everyone
else. On the member's machine, `doctor` and session start warn when the manifest commits
the member to keys that machine does not hold. When the bucket shows an older record of a
member whose re-key the founder accepted (someone put it back), the member's next session
start republishes the record the manifest commits to from the member's current identity,
and the founder's next `provision` restores that member's wraps to the committed keys;
until then, wraps put back with the old record open only for the old keys. Session start
never republishes over a record whose signed re-key statement is still pending (a re-key
made on another of the member's machines); that one waits for the founder's
`--accept-rekey`. A release before 0.14.0 cannot verify a
member key carrying the statement, so the founder must be on 0.14.0 or later to provision a
member who re-keyed.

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

## Confirmed team roster (founder & key-sharing commands)

Commands that sign a team roster or grant/wrap a team key — `publish-membership`,
`provision`, `rotate`, `remove`, `recover`, and `admin share-epoch-keys` — verify the
bucket's manifest chain strictly against a local file (`state/<team>/confirmed-roster.json`)
before making any bucket write. Ordinary member commands (`join`, `sync`, `remember`,
`recall`, `serve`, `doctor`, `brief`, `members`) do **not** require confirmation.

- **Run ALL founder commands on one machine:** keep one administering machine with a
  durable state directory (`HIPPIUS_MEM_STATE_DIR` or the platform state directory) and
  run every founder command there. A machine cannot know about changes made on another
  machine if the bucket does not show them, even when both machines have a confirmed
  roster. The check still accepts properly signed newer manifests from the bucket and
  appends them to the local history before the next write, but that does **not** make
  running founder commands across several machines safe.
- **Durable state directory (containers and ephemeral hosts):** `confirmed-roster.json`
  must live on persistent storage. In a container or ephemeral environment without a
  persistent state directory, there is no local confirmed roster between runs, so each
  new container must be given the roster code from your trusted administering machine
  (`--roster-code <code|none>` or `admin roster confirm <code|none>`).
- **One-time confirmation before first use (including after upgrading):** an existing
  manifest marker from an earlier release does not count as confirmation. Before
  confirming, inspect `admin roster show` and check **every member**, the **live
  founder**, and the **version** — not only the code. When another trusted machine exists,
  compare both the roster code and every member with it. On a machine with no other
  trusted machine, the code shown there does **not** prove anything on its own; it only
  records the roster you reviewed:

```sh
hippius-mem admin roster show
hippius-mem admin roster confirm <roster-code>
```

- **A team without a manifest:** when `admin roster show` says there is nothing to confirm,
  do not run `admin roster confirm`. Notes work as before. This result covers only
  manifests and wrapped team keys, not notes, so it does not mean that the bucket is empty.
  First-time setup needs no roster code, so follow
  [Publish the first manifest](#publish-the-first-manifest) before any founder command. If
  the team **has** published a manifest or rotated its key before, do not run founder
  commands: check the team, bucket, endpoint and `founder_ss58` first.

  If there is no valid manifest but there are objects under `_manifest/` or
  `_keys/`, the code is the literal `none` (`hippius-mem admin roster confirm none`). If a
  manifest is published later, review every member, founder, and version and confirm the
  new manifest before the next founder command.
- **Coding taste after a founder recovery:** taste the old founder signed keeps counting
  on machines that verified the manifest chain from the old founder to the new one. A
  machine re-pinned to the new founder cannot verify the old one and shows none of that
  taste until the new owner runs `hippius-mem taste adopt --founder <old founder ss58>`
  once. If the old founder key may be in someone else's hands, run
  `hippius-mem taste repudiate` so nothing it signs from now on counts; removing the old
  founder from the team drops everything it signed. `taste list` shows `former_founders`
  and where each one is bounded.
- **Founder recovery order (`recover`):**
  1. Run `hippius-mem recover` on a machine that holds the team's epoch keys (ideally the
     machine that holds `confirmed-roster.json`, or a teammate's machine that can unwrap
     existing epochs). On a rotated team (including after an earlier recovery that did not
     rotate, when local confirmed history shows earlier-provisioner wraps), `recover`
     automatically migrates verified old-epoch wraps to the new founder's key and mints a
     fresh epoch before publishing the recovery manifest, so new writes stay on a fresh epoch
     without a separate `rotate` step. If no machine with old-epoch keys is available (or if
     earlier-provisioner wraps from an unrotated recovery cannot be migrated),
     `hippius-mem recover --force` skips only unmigratable old epochs (warning before writing
     that notes sealed under those epochs may stay unreadable) while still minting a fresh
     epoch for future writes.
  2. Save the newly printed recovery seed offline (if the publish does not finish after
     saving `pending`, or if post-publish epoch verification fails, `recover` still prints
     the new seed and founder details once — keep both the old and new seeds).
  3. If the publish did not finish, check `hippius-mem admin roster show` and run
     `hippius-mem admin roster restore --yes` if needed (if `recover --force` skipped
     old-epoch wraps and `restore` refuses, follow the unfinished `recover --force` steps
     below). If post-publish epoch verification warned that the new epoch was not confirmed,
     follow its banner and run `hippius-mem rotate` as the new founder before anyone restarts
     or writes.
  4. Update `founder_ss58` to the new founder address on **every** machine, replace
     `founder_pq_fingerprint` there too (it names the previous founder's ML-DSA key: remove
     it, then set the value `hippius-mem doctor` prints for the new founder), set
     `author_seed_hex` (or `HIPPIUS_MEM_AUTHOR_SEED_HEX`) to the consumed recovery seed on
     the administering machine **only** (never copy it to another machine), and restart every
     member session before writing. The previous founder remains on the roster until you
     remove it with `hippius-mem remove <old_founder_ss58>` (revoke its S3 sub-token first if
     the previous founder key may be exposed). If the publish had not finished, run
     `hippius-mem provision --rotate-recovery` after step 3 to mint a recovery seed that is
     certain.
  5. Continue founder commands on that machine **without** running `admin roster reset`:
     once `founder_ss58` matches the recovered tip founder, the existing confirmed history
     stays intact on disk and continues to be verified in full.
  6. **If the machine with the confirmed roster was lost:** set up the replacement
     administering machine, run `hippius-mem admin roster show`, verify every member, the
     founder, and the version carefully, confirm the roster (`admin roster confirm <code>`),
     and then run `recover` and follow steps 2–4 above.
  7. **Teams recovered with 0.8.1 or earlier:** if your team used `recover` with 0.8.1 or
     earlier after rotating its key, and has not run `rotate` since, perform this one-time
     upgrade sequence: stop all sessions, upgrade the founder machine first, confirm the
     roster (`admin roster show` then `admin roster confirm <code>`), run
     `hippius-mem rotate`, then upgrade and restart the other machines. This cannot protect
     notes that were already saved, and some older notes may stay unreadable. After
     upgrading, `admin roster show`, `admin roster confirm`, and `doctor` also display a
     separate, unconfirmed read-only warning if bucket manifests suggest an earlier founder
     with wraps above the newest accepted epoch (it never blocks commands or changes exit
     codes). If local confirmed history confirms earlier-provisioner wraps above the newest
     accepted epoch, guarded commands other than `rotate` and `recover` refuse before
     writing until `rotate` completes.
- **Interrupted publishes, removal, and rotation:** before publishing a new manifest, the
  command saves it locally as `pending`, verifies the target slot is empty, publishes
  (create-only where the gateway enforces it, so a manifest another machine published
  meanwhile is not overwritten) and reads it back verbatim, verifies strict resolution elects it as the tip, and only then
  clears `pending`. If a step fails after `pending` is saved:
  - For `remove` or `rotate --members`, the team key has **not** been rotated yet. Run
    `hippius-mem admin roster show`, then `hippius-mem admin roster restore --yes` if
    needed, and then run `hippius-mem rotate` (not `remove` again, because once the
    manifest finishes, `remove` sees the member as already removed and skips rotation).
  - For `recover`, `provision`, or `provision --rotate-recovery`, keep both the old and
    the newly printed recovery seed and finish the publish via `admin roster show` /
    `admin roster restore --yes`. After `recover`, do step 4 above next. Then run
    `hippius-mem provision --rotate-recovery` to get a seed that is certain.
  - **If `recover --force` stopped after saving `pending` and `admin roster restore` refuses**
    because old-epoch wraps skipped by `--force` remain in the bucket:
    1. Keep **BOTH** recovery seeds (the old recovery seed you entered and the new recovery
       seed printed by `recover`).
    2. Run `hippius-mem admin roster show` and compare every member, the live founder, and
       the version against a trusted record; make sure the pending manifest is **not** in the
       bucket. If `show` reports that the pending manifest **is** in the bucket and elected
       as the tip, stop here and run `hippius-mem admin roster restore --yes` — recovery is
       then finished, the old recovery seed is now the new founder's `author_seed_hex`, and
       the **NEW** seed is now the live recovery seed.
    3. Only if the pending manifest is not in the bucket, run
       `hippius-mem admin roster reset --yes`. This keeps a unique backup of
       `confirmed-roster.json` without changing the bucket, and removes this machine's local
       confirmed history (note that if `founder_ss58` is pinned to a recovered founder or
       earlier manifests are absent, resetting removes the local handover history used by the
       confirmed post-recovery wrap check; only the unconfirmed read-only hint may still
       appear).
    4. Run `hippius-mem admin roster show` again and compare every member, the live founder,
       and the version against your trusted record. If the pending manifest (with the new
       founder and pending version) appeared in the bucket in the meantime, do **not** run
       `recover` again: confirm it only if every member, founder, and version is right, update
       `founder_ss58` on every machine and `author_seed_hex` on the administering machine,
       and note that the **NEW** seed is now the live recovery seed (then run
       `hippius-mem provision --rotate-recovery`).
    5. Otherwise, confirm the **CURRENT** roster (`hippius-mem admin roster confirm <code>`)
       only if every member, founder, and version is right, then run `hippius-mem recover`
       (or `recover --force`) again with the **OLD** recovery seed, which is still the live
       recovery seed.
- **Restoring missing manifests (`admin roster restore`):** if a previously confirmed
  manifest is missing from the bucket (or replaced by invalid bytes), founder commands stop
  without writing. Retry once in case bucket listing lags; if the entry is still missing,
  inspect the plan with `hippius-mem admin roster restore`, then apply with
  `hippius-mem admin roster restore --yes`. `restore` never signs new manifests and refuses
  before writing if the bucket holds an authorized conflicting history.
- **Deliberate reset (`admin roster reset --yes`):** to clear a corrupt local file or start
  fresh intentionally, run `hippius-mem admin roster reset --yes`. This atomically renames
  `confirmed-roster.json` to a unique backup in the same state directory (never deleting or
  overwriting older backups) and changes nothing in the bucket; follow it with
  `admin roster show` and `admin roster confirm <code|none>`.
- **Scripted / non-interactive use:** pass `--roster-code <code|none>` (or
  `--roster-code=<code|none>`) directly to `publish-membership`, `provision`, `rotate`,
  `remove`, `recover`, or `admin share-epoch-keys`. The code is checked once before the
  command's first write, fails closed on mismatch, and never overrides a missing confirmed
  entry, a conflict, or an unfinished publish.

> [!NOTE]
> **Where this is headed.** The paste-ready-bundle onboarding exists today as the CLI
> pair `hippius-mem invite` → `hippius-mem join --bundle` (the runbook above); a
> hippius-console "Memory key" wizard that mints the same bundle from the browser
> is the remaining step. Note-content encryption stays entirely inside this server regardless:
> no plaintext note content leaves it for the gateway. (The signed op-log envelope
> carries cleartext metadata — team/repo names, author SS58, timestamps — by design;
> see [Encryption boundary](SECURITY.md#encryption-boundary).)
>
> Only the founder's config and local trial vaults hold `team_key_hex`. **Wrapped-key distribution** delivers
> every key to members, rotated ones included: the member runs `hippius-mem join` (no mnemonic needed), then the
> founder runs `hippius-mem provision`. See [Operating model](REFERENCE.md#operating-model).

