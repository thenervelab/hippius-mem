# Security

The encryption boundary, threat model, and how history is stored and verified.

Part of [hippius-mem](../README.md) · [Teams](TEAMS.md) · [Reference](REFERENCE.md) · Security · [Invariants](INVARIANTS.md)

## Encryption boundary

What leaves your machine encrypted, and what deliberately does not:

- **Sealed: note content.** A note's content is encrypted in-process with
  XChaCha20-Poly1305 under the current team-key epoch **before** the ciphertext is
  written to the bucket, so the gateway — and anyone who can read the bucket — only
  ever sees ciphertext. `hippius-mem doctor` proves this boundary end-to-end with a
  live seal→put→get→open probe whose stored object round-trips as ciphertext.
- **Cleartext by design: the op-log envelope.** The signed op recording each change
  carries its metadata in the clear — team/repo names, the author's SS58 address,
  timestamps, the op hashes, the op kind
  (`Remember`/`Edit`/`Forget`/`Redact`/`Link`/`Relate`/`Reinforce`/`Reseal`), note ids, and
  typed link relations. That is deliberate: it is what lets any reader — including
  one holding no decryption key — verify signatures, hash chains, membership, and
  Merkle inclusion proofs, so the audit trail stays independently checkable without
  disclosing note content. The practical consequence: whoever can read the bucket
  can see *who wrote, when, under which team/repo namespace*, each note's lifecycle
  (created, edited, forgotten, redacted), the shape of the link graph between notes,
  and — because a `get` that follows a recent `recall` of the same note appends a
  signed `Reinforce` op — which notes each identity read and found useful, and
  when. Never *what* a note says.

## Threat model — honest limits

The shared bucket is treated as **untrusted**: a peer or the storage provider may add,
edit, or drop objects. Trust is re-derived from signatures and hash chains on every
read. What that does and does not buy you, stated plainly.

> [!WARNING]
> These are real, deliberate limits — not oversights. Read them before you rely on the
> audit trail for anything adversarial.

**The hooks are a discipline aid, not a security boundary.** The recall edit gate
nudges a cooperating agent to recall before it edits files; it does not stop an agent
that means to get around it (a `Bash` command can write files without passing the gate,
for one). `init`, session start and the hooks never read, copy or write through a
symbolic link that leaves the repository, whether the link is a directory (`.claude`,
`.claude/hooks`, `.agents`, `.hippius-mem/cache`) or a file (`CLAUDE.md`, `AGENTS.md`,
`.gitignore`, `.mcp.json`, `.claude/settings.json`, `.agents/hooks.json`, the hook
scripts); a file read is checked to be the file inspected (same device and inode on
Unix). The hooks keep their per-session state only in a cache directory with no linked
component. `install --agent hermes` refuses a linked Hermes `config.yaml`, plugin
directory or sidecar, as the other adapters do, and a `--hermes-profile` that is a path
rather than a name.

**What the audit trail does *not* guarantee:**

- **Removing a member does not revoke their access by itself.** Membership filtering
  stops a removed member's *new ops from converging*, but they keep their S3 sub-token
  and the current team key until **both** are dealt with: **revoke their S3 sub-token at
  the gateway FIRST**, and **then** run `hippius-mem remove` (or `rotate --members`) to
  shrink the roster and rotate the team key. Until the sub-token is revoked, its holder
  can still read, write and delete objects in the bucket directly, and revoking it later
  does **not** undo changes already made. Revoking first removes that member's access; it
  does not protect against a compromised gateway or another credential. Until the team
  key is rotated, they can also decrypt notes sealed under the un-rotated key.
- **After a rotation, a process that cannot load the new key stops writing.** A process
  unwraps rotated epoch keys at startup using the per-machine X25519 encryption key
  derived from `author_seed_hex` (and also from `HIPPIUS_MEM_MNEMONIC` when set), so
  once a machine's `MemberKey` has been published (`join --bundle` / `join`) and wrapped
  by the founder (`provision` / `rotate` / `remove`), `hippius-mem serve` unlocks
  rotated epochs automatically on restart without requiring `HIPPIUS_MEM_MNEMONIC` in
  LaunchAgent or systemd service units. A process whose identity holds no wrap for the
  new epoch (a removed member, a machine that never published its `MemberKey`, or a
  member whose key came solely from `HIPPIUS_MEM_MNEMONIC` running without it) refuses
  every note write (`remember`, `edit`: `EpochSuperseded`, naming the new epoch;
  `forget`, `link` and `redact` seal no body and still run on the notes it can read)
  and does not show notes sealed under the new epoch (`get` says "no team key for epoch
  N", `recall` and `refresh` carry a `keyless_notes` warning, `brief` leaves them out
  without one, and `forget`, `link` and `redact` cannot find them), until its key is
  provisioned and loaded. Every process, daemon or not, lists the team's wraps before it
  seals each note body, so it does not seal a note under the older key a removed member
  holds once the new epoch's wraps are in the bucket; the one exception is a write whose
  listing ran just before those wraps landed. An epoch counts as rotated only when a wrap
  at it is signed by the founder or the recovery key the manifest names, so an object
  planted under `_keys/` neither stops writes nor moves the next rotation's epoch.
- **Which config file loads is trusted input, and a repository does not choose it.** A
  bare command or hook run inside a cloned repository ignores that repository's
  `hippius-mem.toml` whenever a config of the user's own is visible to it: a file at the
  default user-global path, `HIPPIUS_MEM_CONFIG` in its environment, or credentials and
  keys in `HIPPIUS_MEM_*` variables. A warning names the skipped file. `serve` never
  reads a working-directory file. The residuals:
  - With none of those visible, the working-directory file is used (named on a warning
    line), so a run inside an untrusted repository uses that repository's settings.
    That covers a machine with no config at all, and also a user whose config sits at a
    custom path pinned only into the MCP entries and the daemon unit by `install`: hooks
    and bare commands do not inherit that pin, so for them a repository's file chooses
    the bucket `brief`, `taste` and `path-notes` read and the `team` that `call` asks the
    daemon for. `doctor` warns when the installed daemon unit pins a different file than
    the shell resolves; exporting `HIPPIUS_MEM_CONFIG` in the shell profile (or keeping
    the config at the default path) closes it. Stdio-only installs, which have no
    daemon unit, get no such warning.
  - `HIPPIUS_MEM_CONFIG` always wins, so anything that sets environment variables per
    directory (`direnv`, an agent's per-project env file) chooses the config.
  
  A config file owned by a user other than this one or root is refused (root can already
  rewrite this user's files, so a root-owned file adds no one); one this user owns that
  others may read or write only warns. See [Configuration](REFERENCE.md#configuration).
- **The `serve` daemon's loopback port is shared by every user of the machine.** Clients
  wired to the HTTP daemon send this user's bearer token and every tool call to
  `127.0.0.1:17432`. `install`, `serve` (when the port is taken) and the `call`,
  `path-notes`, `taste` and `brief` commands check that the daemon there proves it holds this user's token
  (`/token-proof`) before they wire, yield the port, or send the token. The MCP clients
  wired to it (Claude, Grok, Codex, Cursor, VS Code) do not: when this user's daemon is not running (stopped, crashed,
  or before login), another local user who binds the port receives their token and calls.
  On a machine with other users, wire agents over stdio: `install` from a build without
  the `http-mcp` feature wires every client that way. A per-user Unix socket would remove
  the shared port; it is not in this release.
- **What the daemon refuses, and what it does not stop.** Every route refuses a
  request whose `Host` is missing, repeated or not a loopback name (DNS rebinding) and
  one carrying an `Origin` that is not an `http(s)` loopback page, which is what a web
  page's request carries; a request with no `Origin` (every MCP client and hippius-mem
  command we know of) is unaffected. A page served from a loopback port (a local dev
  server) passes the `Origin` check and still needs the bearer token for everything but
  `/health` and `/token-proof`. A client with the token can run at most 64 `recall`,
  `get` and `brief` calls and 64 other tool calls per team at once. A connection is
  accepted before these checks run.
  Connections that have not yet sent this user's token are limited, and the limits are
  sized from the daemon's open-file limit, which it raises toward the hard limit when it
  starts (a launchd agent starts at 256): unproven connections get at most half of what
  is left after 64 descriptors kept for the store, logs, bucket connections and this
  user's agents, and never more than 512 (96 at a limit of 256). Past a soft cap of half
  that, the oldest is closed for a newer one once it is two seconds old, and past the
  hard cap whatever its age. When accepting fails anyway because descriptors ran out, the
  older half of the unproven connections is closed and accepting goes on. Each must send
  a request's headers within 10 seconds of their first byte and start its next request
  within 5 seconds. So a process without the token cannot hold the connections, or the
  descriptors, this user's agents need, but it can keep the daemon busy accepting and
  closing them. Two residuals remain. A connection is unproven until its first request
  with the token arrives: `hippius-mem`'s clients first ask `/token-proof` (no token) and
  only then send the call, so during a flood an agent's fresh connection can be closed in
  that round trip. The client then retries once on a new connection, which is safe
  because nothing but the challenge was sent; a connection closed after the call was
  sent is not retried (the call may have run), and that tool call fails. And a flood of raw connection attempts fills
  the kernel's accept backlog before the daemon sees them, which delays or refuses every
  client's connect; no server-side limit prevents that, as for any TCP server. A
  connection that sent the token is not limited in number and may wait 10 minutes
  between requests; nothing times out a request while it is handled or its response
  written, or a streamed response until it ends (an unproven connection's stream is
  held to its limits like any response). The token file is created 0600 with no window in
  which it is readable, and `serve` and every client refuse one that is not a regular
  file owned by the user with no group or other access, or that does not hold 32
  lowercase hex characters; a refused token stops the daemon, so its user service
  restarts and fails until the user repairs the file. Log lines escape control
  characters, line and paragraph separators, bidirectional controls and backslashes, so
  a value from a request, path or repository name cannot forge or disguise a line.
- **The dashboard is reachable by every local process and every page the browser
  opens.** It binds loopback only, checks `Host` (DNS rebinding) on every request,
  refuses a repeated `Host` or `Origin`, and
  requires a same-origin loopback `Origin` and `Sec-Fetch-Site` on every `POST`. A
  request must carry the session cookie, and every `/api/*` request also the API key
  header: browsers send `127.0.0.1` cookies to every port, so a local web server the
  browser visits receives the cookie, but the key is only in this origin's page and
  storage. Both come from one exchange of a single-use bootstrap token that expires 10
  minutes after launch unused; the browser is opened on a private file that forwards to
  it (an owner-only file in an owner-only directory: under the home directory on Linux,
  where snap browsers can read it, and the temporary directory elsewhere; a start removes
  ones a killed dashboard left, only when a directory is exactly what the dashboard makes:
  the name pattern, this user's, mode 0700, holding only the page, never through a link,
  and older than 10 minutes), so the token
  is not on a process command line, but it is printed when no browser opens (or with
  `--no-open`) and stays in that terminal's scrollback. Whoever uses the link first gets
  the session: someone who sees the URL and uses it before the user's browser holds the
  session until a second use of the link ends it. With `--no-open` that window lasts
  until the user opens the link, up to the 10 minutes. A used token presented again
  without the session ends the session for everyone (logged as an error): this is what
  ends an onlooker's session when the user arrives second, and it also means anyone who
  saw the URL can force a restart of the dashboard, as can the user's own browser when
  it arrives at the link again without the cookie (for example from another app).
  The session ends after 30 idle minutes and 12 hours after launch. Before a taste
  write the dashboard asks the `serve` daemon's port whether it serves the vault, so it
  never writes beside the daemon; anything there that does not answer properly refuses
  the write (503), including a process that fails the daemon's token check, since an
  older `serve` of this user's does not answer it and would still write. So any local
  process (another user's included) that holds the daemon's port can block this user's
  dashboard taste writes: a denial only, because the token is sent to nothing that has
  not first proved it holds it, and the same process could already keep the daemon
  itself from binding. The user repairs it by stopping that process or, when it is not
  theirs, by running their daemon on another port (`serve --port <n>`, with
  `HIPPIUS_MEM_DAEMON_PORT=<n>` set for the dashboard); the refusal says so. The listener has the
  daemon's connection limits above, a connection counting as proven once a request on
  it presents the session. Teammate-written text (summaries, bodies, taste rules,
  proposer and author fields) is inserted as text, never markup, under a strict CSP, and
  a field of the wrong shape shows as unknown rather than stopping the page. Secrets
  posted to it (console tokens, recovery phrases, S3 secrets, invite tokens) are wiped
  from the buffers this code owns; the HTTP library's socket buffers and the browser's
  memory are out of reach. A trial-vault upgrade stops new vault binds from before it
  mints the sub-token until the migration ends (a page request meanwhile answers 409).
  The remove form lists the member's hides when it opens, but the removal reads the
  list again when it runs: a hide the member appended in between was never shown, and
  is carried with the rest when you chose to carry (only the notes you unticked are left
  out) and comes back when you chose none. The removal's full output, in the result,
  lists what it carried.
- **`redact` over MCP: a check of intent, not a permission.** An agent may omit
  `expected_version` only for a note whose every version (its `remember` and every
  `edit`, read from the verified op log) it signed itself; editing a teammate's
  note does not make it the agent's own, and while any author's chain is quarantined
  the version is always required, since the ops the read dropped could be the note's.
  Otherwise it must pass the `version` it read with `get`, and a version that is no
  longer current is refused, from the index alone, before the op log is read. That stops a blind
  redaction of an id taken from injected text, and one of a note changed since the agent
  read it. It does not stop an agent determined or instructed to redact: one `get`
  supplies the version. A teammate's edit that lands between the check and the
  redaction is scrubbed with the note. A team that does not want agents to redact sets
  `mcp_redact = false`: the stdio server and the stdio proxy then neither list nor run
  `redact`, and the daemon does the same once restarted, since it reads its own config
  when it starts (`hippius-mem install --agent <client>` restarts it). `hippius-mem
  redact` on the command line is unaffected. The switch is read from the config the
  server loads (`HIPPIUS_MEM_CONFIG`, which `install` pins to the user-global file), and
  a repository's own `hippius-mem.toml` cannot turn it back on: the config lookup never
  lets a working-directory file outrank an explicit or user-global config.
- **`reconcile`'s anchoring checks detect accidental loss, not adversarial suppression.**
  They cross-check the visible op-log against anchored Merkle roots and flag an anchored
  op that has gone missing or a record whose root disagrees with its leaves — i.e.
  accidental or partial op-log loss. They do **not** catch a bucket that drops an op
  together with its anchor record (nothing is left to reconcile against). The `chain`
  feature does **not** close that particular gap either: `reconcile_with_chain` reads
  the committed root back from the chain the bucket cannot forge, which catches a record
  the bucket *kept* but never actually committed — but it too iterates only the records
  the bucket still serves, so an omitted record is never examined. Two other checks can
  still catch it, neither of which needs an anchor record. When the dropped op is
  **mid-chain**, the next op's `prev_op_hash` dangles and the break surfaces as
  `quarantined_authors`. When it is the author's **tail**, `suppressed_tails` below
  reports it — *unless* that author's head does not name the tail, whether because the
  bucket dropped or rolled it back or because a best-effort publish had already failed;
  those are that check's own stated residuals. Those two cases are exhaustive for one
  author's chain: for no `prev_op_hash` to dangle, the dropped set must be a suffix of
  the chain, and a suffix is a tail truncation. So what survives every check is a tail
  whose anchor record is gone AND whose head does not name it — because the bucket dropped
  the head, served a stale one, or because a best-effort publish had already failed and left
  the previous tip named. It is never some separate mid-history class. Of those three, the
  first two are reported by `head_regressions` on a machine that had already verified the
  higher head, so what survives there is only the failed-publish case; on a machine with no
  mark for the author, all three survive.
- **`reconcile`'s `suppressed_tails` narrows tail truncation; it does not close it.**
  Nothing in the hash chain points at an author's newest op, so a truncated view used to
  be indistinguishable from one where the tail was never written. Every write now
  publishes a signed `HeadPointer` at `{team}/_heads/{author_key}` naming that author's
  current tip, and `reconcile` reports an author whose head names a tip the visible log
  does not contain. Because the claim is signed, the bucket cannot forge or edit it —
  suppression now requires *dropping or rolling back a signed object* rather than
  silently omitting one. Three residuals remain, all silent. Two need an active bucket: one
  that drops the head object along with the tail op leaves no claim to contradict, and one
  that serves an **older, still-validly-signed** head names a tip that IS visible. The third
  needs no attacker at all — publishing the head is deliberately best-effort, since the op is
  already durable and failing a write over a redundant pointer would be worse, so a publish
  that fails leaves the *previous* tip named. The code treats a lagging head as healthy by
  design (only a head **ahead** of the visible log is evidence), so a tail lost after a failed
  publish is silent for exactly that reason. The first two are covered by
  `head_regressions` below, and only on a machine that had already verified the higher
  head; a machine syncing for the first time stays blind. **An empty `suppressed_tails`
  is therefore not proof that no tail was truncated.** A non-empty one is not proof of an
  attack either: the op may merely have failed to fetch or not been listed on that read
  (self-clearing),
  or it may have been quarantined by a chain break, in which case the same author appears
  in `quarantined_authors`. That pair proves exactly two things — this author's chain broke
  on this read, and the tip they signed is not in the surviving set — and **not** why the tip
  is missing: it may have been quarantined, dropped outright, or merely unfetched. Do not
  conclude "quarantined, so still in the bucket"; hiding a mid-chain op *and* the tail of a
  four-op chain fires the pair with a `claimed_tip` the read never saw. It is also **not** a
  fork signature. A bucket dropping one mid-chain op quarantines the whole post-gap run
  including the tail, so while that author's head survives and is current the pair appears —
  but if the bucket also drops or rolls back the head, or a best-effort publish had already
  failed, the same drop presents as quarantine alone, so quarantine without a tail entry does
  not rule it out either. An equivocating fork produces the pair when the planted branch wins
  the tiebreak, and when a fork is combined with tail truncation. Either way the pair is a
  reason to look harder, not to stand down.
- **`reconcile`'s `head_regressions` protects a returning machine, never a fresh one.**
  Every other check in the report takes both its inputs from the bucket, which is why a
  bucket that DROPS an author's head object, or serves an OLDER but still-validly-signed
  one, is silent in all of them: there is no claim left to contradict, or the claim it
  serves is consistent with the truncated view. This check adds the one input the bucket
  does not control. Each machine remembers, in a local file
  (`<state-dir>/hippius-mem/state/<team>/head-watermarks.json`, deliberately **not** under
  the disposable blob cache), the highest signed head it has already verified per author.
  `<state-dir>` is the first of `HIPPIUS_MEM_STATE_DIR`, `XDG_STATE_HOME`, `XDG_DATA_HOME`
  and `$HOME/.local/share` that is set — so on a default macOS or Linux box, where neither
  XDG variable is exported, the file is under `~/.local/share/hippius-mem/state/`, not
  under `~/.local/state/`. An entry means the bucket now
  serves a head below that mark, or no verifiable head for that author at all. Only the
  key-holder can **sign** a head, so the bucket cannot have fabricated the higher one.
  The limits below are all real, and the list is not closed by a count.
  **It does not follow that the bucket withdrew anything** — the
  key-holder can also publish a *lower* head, and two ordinary cases do; a third produces
  the same entry with no lower head published anywhere. *Two writers
  under one identity on different machines*: `publish_head` is an unconditional PUT with no
  compare-and-swap, and MCP registration is user-global, so concurrent agent sessions run
  under the same identity — a head PUT landing after another's higher one moves
  the served head backward with every op still present, and it clears on the next write
  above the higher Lamport. Two processes on **one machine** no longer do this: a
  cross-process advisory lock, held across the head PUT as well as the append, orders them
  on every backend. That lock also closes the worse same-machine outcome — the same two
  processes minting two ops against one `prev_op_hash` and self-forking the chain, reported
  by `quarantined_authors` below, which does **not** clear and whose losing branch is
  dropped from convergence for good. Across machines both remain open, and no local lock
  can close them; sub-key onboarding — giving each machine its own author identity via
  the `invite` → `join --bundle` pair, see
  [Add a teammate](TEAMS.md#add-a-teammate-runbook) — is the answer there. So is a machine where no state directory resolves, or where the lock timed
  out waiting on a peer — both warned at the point they happen, and both degrade to the
  behaviour every earlier release had rather than failing the write.
  *A restarted process re-seeding from a short view* mints a
  lower Lamport and publishes a **brand new** head below the mark, so there is no
  rolled-back object to find; if the view was short because of a truncation, the entry is
  a true detection naming the wrong artifact. *Ordinary backend read-lag against your own
  identity*, with no concurrency at all: this machine records its mark the moment its own
  head PUT succeeds, the heads prefix is then re-read by `LIST`, and the target gateways
  are only eventually consistent — so a `remember` followed immediately by a `reconcile`
  can find no head listed for you while the head you just published is durable in the
  bucket, and the report names your own address with no served head. That one self-clears
  on the next read that lists the key. A hostile bucket dropping or rolling back
  the head produces the same evidence, and that is the step it must take to hide a
  truncated tail. Do **not** "fix" this by exempting your own author key: that discards
  the case where the bucket rolls back *your* head, which is the point.
  **A machine that never saw the higher head cannot detect the rollback** — a first sync,
  a new teammate, a reimaged laptop, a fresh container, a cleared state directory, or any
  deployment where no state directory resolves. That limit is irreducible: the knowledge
  is not on the machine, and no amount of local state puts it there. **It proves a
  lowered head, not a suppressed op** — whether the ops the remembered head named are
  still readable is what `suppressed_tails` answers, and the two vectors are
  independent. **Two further benign causes present identically**: a team
  re-created from scratch under the same name and the same author identity restarts at a
  lower Lamport, so marks from the previous incarnation outrank every head the new one
  publishes; and the mark file is keyed on the **team name alone**, so the same name
  pointed at a restored backup, a staging mirror, or a different endpoint has the same
  effect. The remedy for all of them is to delete that team's state file. **And it does
  not cover the third `suppressed_tails` residual at all** — a head publish that merely
  failed leaves the previous tip named without the served head ever moving backward, so
  there is nothing
  to regress against. This machine's own mark advances only after a head publish actually
  succeeds, precisely so that honest case is never misreported as a rollback. Anyone who
  can write local disk can delete or rewrite this file and thereby disable the check or
  manufacture a false entry; that is out of scope, because such an attacker already
  controls the process doing the verifying. Any keypair can sign a head, so on a team
  with a manifest `reconcile` keeps marks only for keys the reader's verified manifest
  chain listed (members, removed members, founder and recovery keys) and for its own
  identity: a head signed by any other key neither sets nor moves a mark, and a mark
  held for one is dropped with a warning. When the earlier manifests cannot be read,
  every key is observed as before rather than drop a removed member's mark on a failed
  read. `doctor` still observes every key.
- **`reconcile`'s `quarantined_authors` proves a broken chain, never its cause.** Each
  entry names an author whose ops the verified read could not link into one
  genesis-rooted chain, and how many ops it therefore dropped; `ok` is false whenever
  the vector is non-empty. Like `suppressed_tails` and `head_regressions`, it needs no
  anchor record; of those three, this one and `suppressed_tails` are the two that are
  evidence about *ops* (a head regression is evidence about a head), so it can
  implicate an op that was never anchored. But at author granularity a hostile fork, a mid-chain object the bucket
  dropped for good, an object this read merely failed to fetch or did not see listed,
  an honest writer's own cancelled-but-durable append, and **two honest processes
  writing under one identity** are **indistinguishable**. That last one is routine
  rather than exotic: MCP registration is user-global, so every concurrent agent
  session boots a server from the same config and therefore the same author key. On a
  single machine those writers are now serialized — a cross-process advisory lock orders
  them and refreshes each one's chain tip before it mints — so this cause is closed
  there, on every backend, whenever a local state directory resolves and the lock is
  taken within its timeout. It stays open for one identity writing from **two machines**,
  which no local lock can see; onboarding each machine with its own author key
  (`invite` → `join --bundle`, see [Add a teammate](TEAMS.md#add-a-teammate-runbook))
  removes the shared chain entirely. Each race that does happen costs the losing
  branch's ops, which are dropped from convergence for good and must be re-issued.
  The loss is larger than the race itself. The losing process keeps chaining to its
  own branch, so its later writes are dropped too, sequential ones included, until
  that process restarts and syncs onto the kept branch. Every one of those writes
  returns an id and no error or warning. Readers keep the longer branch, so once the
  losing branch outgrows the other the team view flips to it wholesale, and notes
  every machine could read before disappear. A successful write under one identity on
  two machines is therefore not a promise that the note stays visible.
  A mid-chain drop ALSO populates `suppressed_tails` for the same author whenever that
  author's head survives and is current, because the post-gap run it quarantines includes
  that author's tip — but a dropped, rolled-back or merely lagging head leaves the same
  drop showing as quarantine alone. See that field for why the pair narrows the cause
  without naming it. The two fetch/listing
  causes clear themselves on a later read, and a cancelled-but-durable append now
  usually clears itself too — the writer best-effort deletes the orphaned op object
  right after the failed append returns (`OpLogStore::reclaim_failed_append`). That
  delete is not instantaneous with the append landing, so a concurrent read can
  still observe the orphan first; the reclaim is also itself best-effort, so if it
  fails the orphan stays in the append-only bucket exactly as before, holding `ok`
  false on every subsequent call — `hippius-mem admin quarantine` is the in-product
  remediation for that case: it classifies the break (fork vs gap) and, behind its
  rails, deletes a fork's losing-branch op object so the chain reads whole again. The
  rails: a double read whose two passes each re-fetch and re-verify the candidate's
  bytes and must agree on its hash (a listing omission or a byte swap between the
  reads refuses), gap refusal, leaf-first ordering, and a pre-delete freshness listing
  that refuses when the author's log moved since inspection (so a successor landing
  mid-flight is never stranded); the LIST-to-DELETE instant itself stays open — the
  command is lock-free by design, like the sweep. A hostile fork, a real deletion, and
  a same-identity race never clear on their own (the first is likewise removable once
  classified; a gap's dangling tail is not — deleting honest writes cannot heal a
  gap). **What no rail can check:** "fork loser" proves only that the branch lost
  convergence over the current listing, never who wrote it — a not-yet-synced
  machine's honest writes under a shared identity classify exactly like a planted
  fork, and deleting them destroys a teammate's real work permanently (the op object
  now, its note ciphertext eventually via gc). Confirm every machine under the
  identity has synced, or re-issue the lost writes, before confirming a removal; the
  command's plan output warns about exactly this before `--yes`. It also
  cannot see an author suppressed *whole* (no ops, no chain to break); a chain truncated
  cleanly at its tail is invisible to *this* vector too, and is covered instead by
  `suppressed_tails` above, within the residuals stated there — and, for the two of those
  residuals that need an active bucket, by `head_regressions`, within the limits stated
  there.
- **`reconcile` counts only evidence attributed to a current member, and in the default
  mode that boundary binds signed evidence only.** Signed anchor records, head pointers
  and forked chains are checked against the key that signed them, and any keypair can
  sign: a never-member, or a removed member who kept bucket credentials, could
  otherwise plant a signed record with fabricated leaves or a head naming a tip nobody
  wrote and hold `ok: false` for every member indefinitely. On a team with a manifest,
  each entry of `missing_ops`, `root_mismatches`, `quarantined_authors`,
  `suppressed_tails` and `head_regressions` is classified by the key it names. A key
  counts as current when the manifest in force lists it, or when it is a founder or
  recovery key of a manifest version in this reader's verified chain: those keys'
  `Reseal` ops converge for this reader even when no manifest lists them as members, so
  tampering with those ops changes what members read. These delegate keys come only
  from the verified manifest chain, never from bucket contents. A current key's entry
  stays in the vector and fails `ok`; a key some manifest signed by the live founder key
  ever listed moves to `former_member_evidence`; any other key's moves to
  `non_member_evidence`. Neither of those two, nor `invalid_signature_anchor_records`
  (records whose signature does not verify, so they name nobody), affects `ok`; all
  three stay in the report. If the list of earlier manifests cannot be read,
  `reconcile` still runs, files a removed member's evidence under
  `non_member_evidence` and sets `former_members_unknown`; the verdict is the same.
  **Default-mode residual:** the classification trusts the key an entry names, and
  under the default `require_signed_anchors = false` an *unsigned* record may name any
  key. Anyone with bucket write access can plant an unsigned record that claims a
  current member's key with fabricated leaves; it is attributed to that member, counts,
  and holds `ok: false` for every member until strict mode is enabled (see the next
  bullet). Strict mode drops unsigned records, so there the boundary holds against
  removed members and keys that were never members. The cost, accepted: suppression of
  a removed member's ops no longer fails `ok`; those ops do not converge for any member
  either. After a founder recovery, a machine re-pinned to the new founder (as `recover`
  instructs) verifies its manifest chain from the pin, so the predecessor founder is
  not a delegate there: its re-seals do not converge on that machine, and its evidence
  is reported as a former member's or, if no manifest the new founder signed listed it,
  as never listed. A machine still pinned to the predecessor, or unpinned, keeps it as a
  delegate and counts its evidence. Either label means "not counted", not "forged". An
  open team (no manifest) has no boundary: every key's evidence counts, as before.
  `history` applies the same idea to proofs: it prefers the op author's own signed
  anchor record, then a current member's signed on-chain record, then an unsigned
  record naming the op's author, and names the key behind each proof in `anchored_by`.
- **Anchor-record signing is mid-migration by default: new records are signed, legacy
  unsigned records are still read until a deployment opts into strictness.** Every
  `AnchorRecord` persisted since signing landed carries
  an sr25519 signature over a domain-tagged transcript of all its fields, verified on
  read against the record's own `author_key`; a record whose signature does not verify
  is dropped as tamper. But records written before signing existed carry no signature,
  and rejecting them outright would erase every existing team's proof material — so an
  unsigned record still reads under the default posture. The honest residual while it
  does: a bucket writer can still plant a **fresh unsigned** self-consistent
  record with fabricated `leaves` under a chosen `author_key`, making `reconcile` emit
  a false `missing_ops` entry attributed to that author — a false *alarm* (`ok: false`
  when the log is healthy), never a false `ok: true` for a suppressed op, and never a
  forgery of the op-log itself, which is signed end-to-end. **Strict mode closes the
  unsigned half of that residual, per deployment:** setting `require_signed_anchors =
  true` (env `HIPPIUS_MEM_REQUIRE_SIGNED_ANCHORS`) makes the audit/proof read paths
  treat an unsigned record exactly like a tampered one — skipped with a warning, never
  able to raise evidence or back a `history` proof. It does not stop a writer from
  signing a record with fabricated leaves under *their own* key: that record verifies.
  What keeps such a record from failing everyone's audit is the membership boundary
  above, not strict mode, and it holds only on a team with a manifest. A current member
  can still raise a false `missing_ops` under their own key, attributable to them. The
  trade is sharper than "genuine
  pre-signing records stop being read": **enabling strictness while `reconcile` still
  reports `unsigned_anchor_records > 0` converts real detections into silence.** An op
  whose SOLE anchor is a legacy unsigned record, if the bucket suppresses the op from
  the op-log (and drops the author's head object, which mutes `suppressed_tails`), is
  a `missing_ops` finding (`ok: false`) under the permissive default — the unsigned
  record still names the suppressed leaf — but reconciles CLEAN (`ok: true`) under
  strict mode, because the only record that committed the op was itself skipped. So
  enable strictness only once the gauge reads 0 — and the gauge is reachable: **every
  member runs `hippius-mem admin resign-anchors`**, which re-signs that member's own
  legacy records in place (same key, byte-identical fields plus the signature; a
  record whose signature does not verify is skipped as tamper rather than laundered,
  and other authors' records are left for their owners) and verifies each resigned
  record reads back validly signed. Then watch `reconcile`'s
  `unsigned_anchor_records` reach 0 (that count tallies unsigned records under either
  posture, and never affects `ok`) and flip the switch. One caveat: resigning cannot
  distinguish a genuine pre-signing record from a fresh unsigned record a bucket
  writer planted under your key, so run `reconcile` and investigate any `missing_ops`
  BEFORE resigning — a clean permissive-mode reconcile rules a fabricated-leaves
  plant out. The default remains permissive: a team that never flips the switch keeps
  exactly the phase-1 behavior and the residual above.
- **A snapshot's `embedding` is not verified. Its `summary`, `tags`, `updated` and
  `note_type` are, by each machine for itself.** A snapshot (checkpoint) is an
  optimization that lets `sync` restore the index without re-embedding every note, and,
  for a process that has synced before, without re-decoding every note blob.
  Each record's body is cross-checked against the signed op-log before it is indexed:
  `note_id`, `object_key`, `cid`, `lamport`, `key_epoch`, `author` and `scope` must
  match what the op-log attests, and a record that disagrees is decoded from its blob
  instead. A signed op says nothing about a note's *text*: the other four fields live
  only in the note blob, so a holder of the current team-key epoch (a current team
  member) can rewrite them in a checkpoint. Releases up to 0.7.0 indexed that rewrite,
  and `recall` showed it. Now a process indexes a checkpoint record as it stands only
  when it has itself decoded the same revision's blob, checked against the op-attested
  content hash, and read the same four fields; any other record is decoded from its
  blob. The check is local and kept in memory: nothing about it is shared or signed, so
  each process decodes every live note once, on its first sync. On a machine that has
  synced before, the local blob cache serves those reads from disk (one run each on a
  vault of 6,917 notes on 2026-11-19: 37 s against 11 s for a machine's first cold
  start, 5 s against 7 s for the next). A machine with no blob cache directory reads
  every live note from the bucket in each new process. A note whose blob cannot be
  fetched during that pass is left out of the index until a later sync fetches it,
  where the checkpoint used to supply it. Teammates on 0.7.0 or older still index a
  forged record and copy it into the checkpoints they write, so a team is covered once
  every member has upgraded. This is **not** a hostile-bucket exposure: the bucket
  holds no epoch key and cannot seal a snapshot record at all; a snapshot it tampers
  with fails authentication and is skipped.

  A checkpoint's key names the Lamport time it claims to cover, and `sync` restores
  only one at or below the tip of the member view it has just verified. A member can
  still upload one under a Lamport far beyond the log; it is ignored, not deleted,
  since a save prunes only below the key it writes. A load downloads at most five
  candidates newest-first; one that does not open or is over the read cap is
  remembered and skipped by that process's later syncs, so junk checkpoints cost a
  few downloads, not a full rebuild on every sync.

  The persisted `embedding` is still taken on the checkpoint's word: nothing ties a
  vector to its summary, so a current member can plant one that makes a note rank for a
  chosen query, or drop out of the semantic leg (the keyword leg still matches its true
  words). The recorded `vector_space` is a name any author can copy; it guards against
  a model mismatch, not against this. Checking a vector means running the model again,
  which is the cost the checkpoint saves. A vector is reused only for a record whose
  summary is the one the blob holds.

  **How long a forged vector lasts.** It stays in a machine's index until the note is
  edited or that machine rebuilds its index in full, and honest members copy it into
  the checkpoints they write. Releases up to 0.4.2 rebuilt in full on almost every sync
  (any `Relate` or `Reinforce` in the op-log tail forced it), which cleared a forgery
  as a side effect; that rebuild was removed because it stalled `recall` for minutes
  (#125), so a forged vector now persists. A full rebuild still clears it: it embeds
  again every vector the machine took from a checkpoint; no command forces one. A
  machine that computed a note's vector itself keeps it over a checkpoint's.

  **Redacted notes in retained checkpoints.** `redact` does not rewrite checkpoints,
  and the three most recent are retained. With full rebuilds gone, a checkpoint is
  rewritten only as the op-log advances, so a redacted note's sealed summary and vector
  can remain readable to team-key holders in an older checkpoint for longer than
  before, without bound on a quiet team. The bucket alone cannot read them.
- **The incremental snapshot path gates on epoch-key *presence* before correctness.**
  `sync` takes the fast snapshot-restore path only when it holds the current epoch's key
  to open the checkpoint; a member lacking that key falls back to a full replay. That
  gate checks only that a key exists. The per-record cross-check above is what checks
  correctness, within the limits just described.
- **The per-author hash chain catches in-chain tampering, not suppression.** It detects
  in-place edits, mid-chain deletion, and intra-author reordering; it does **not** detect
  tail-truncation, whole-author suppression, or split-view / equivocation. When it does
  fire, the affected author's unlinkable ops are dropped so the rest of the team still
  converges — reported by `reconcile`'s `quarantined_authors` and by a `doctor` line,
  with the caveats above. Tail-truncation **and whole-author suppression** are both covered
  *outside* the chain, by the signed head pointer described above and by the local head
  watermarks that back it, each within the residuals stated there: `suppressed_tails`
  requires no surviving op of the author, so an author with a signed head and **no** visible
  op is reported (with no `visible_lamport` at all), and if the bucket drops that author's
  head as well, `head_regressions` is what reports it — on a machine that had already
  verified it. **Split-view / equivocation is not covered anywhere.**
- **Anchoring is after-the-fact, so never-anchored ops have no commitment.** `reconcile`
  can only check ops that were batched and anchored; an op dropped before its batch
  anchored leaves no anchored leaf, so its absence is indistinguishable from "never
  written". A lower anchor threshold shrinks this window but never closes it.
- **Local-mode inclusion proofs prove internal consistency only.** With the default
  `NoopAnchor`, a `history` Merkle proof verifies against a root from the same bucket
  this server controls — it shows the op is consistent with a root the server asserts,
  not that the root was independently committed. Trust-minimization requires `chain`
  anchoring **and** a verifier that fetches the root from the chain.
- **The genesis manifest object is not pinned by default.** Founder consistency is
  enforced by treating the lowest-version manifest's founder as authoritative, so an
  attacker who overwrites the *genesis manifest object itself* can reset the trusted
  founder — **unless** you set `founder_ss58` in the config, which pins the trusted
  founder locally (a value the bucket cannot rewrite) and closes this gap today.
  On-chain anchoring is the trust-minimized variant of the same defense (future work).
- **The locally saved membership marker is a best-effort safeguard, not a guarantee.** It
  does not replace keeping the founder pin current. After `recover`, update
  `founder_ss58` on every machine before running any founder command, and revoke a
  removed member's sub-token before running `remove`.
- **The on-chain `remark` fee/weight is unverified.** The on-chain `remark` fee/length
  limits and public-node submission policy were not verified against the live Hippius
  runtime; the implementation targets the generic FRAME `System::remark_with_event`
  contract.
- **Coverage-guided fuzzing is deliberately not run.** Hostile bytes reach every
  deserializer that reads from the bucket — `Op`, `TeamManifest`, `WrappedKey`,
  `AnchorRecord`, `HeadPointer`, and the local `HeadWatermarks` file — through the
  property test in `hippius-mem-core/tests/integration/wire_fuzz.rs`, which runs in the normal suite
  on the pinned toolchain on every PR. It is **not** a coverage-guided fuzzer.
  `cargo-fuzz` requires nightly Rust and this workspace pins stable (see
  `rust-toolchain.toml`), so adopting it means a second toolchain in CI, a `fuzz/` crate
  outside the workspace lock, and a failure channel someone has to triage. That trade was
  weighed and declined; the absence is a decision, not an oversight, and it is reversible.
  What the property test does not reach is recorded honestly in its own module doc — most
  concretely, `AnchorRecord`'s empty-leaves and duplicate-leaf filters are not reachable by
  byte mutation and rest on dedicated unit tests instead. A coverage-guided fuzzer would
  reach them, and that is the strongest argument for revisiting this.
- **Coding taste is owner-signed, and redaction is the limit.** Agents are shown only
  taste profiles the team owner (the founder key) signed, so a member cannot change taste
  by editing or forgetting a profile. A member can still `redact` an owner profile: its
  content is gone until the owner's next write recreates it, and the redaction is reported
  (`taste list` `redacted`) only by a process that had read or written that profile
  before. Losing a founder bound's content (a member's `redact`, or a deleted or
  overwritten ciphertext, which needs no op at all) does not lift it. A bound is written
  under a reserved note id, which the signed op carries, so every machine knows an
  unreadable founder-signed version with that id was a bound: a machine that read it
  (each machine keeps which founder versions were bounds, and what they said, in
  `taste-state.json` in the team's private state directory) counts the key it named for
  nothing, and any other machine counts every founder older than its signer for nothing,
  until the owner bounds the key again; a `taste_bound_unreadable` warning names the
  bound. Only a founder's own `Remember` under such an id makes a bound: an owner's edit
  of a teammate's note under one (a decision on a proposal) never does, and the owner's
  decisions, taste writes and `edit` tool sign nothing over a teammate's note under a
  reserved id. The owner restores it with one command, `hippius-mem taste repudiate`
  (the `taste` tool's `repudiate` with no `founder`), run on a machine that read the
  bound: it reuses the strictest bound of each key that machine knows and forgets the
  lost note (on a machine that never read it, `--founder <key> --through <op hash>`).
  **Fail-closed is a deliberate trade, and it can be abused:** any member with write
  access to the bucket can delete a bound's ciphertext, which needs no signed op, costs
  nothing and leaves no attribution. Every machine that never read the bound then counts
  no taste from any founder older than its signer (a predecessor's profiles and
  decisions) until the owner repairs it; the member can repeat this after every repair,
  and each repair is again one owner command. Failing open instead would let the same
  deletion lift a repudiation. The durable remedy is to remove that member and rotate
  the team key. The owner can also take over the predecessor's profiles and decisions by
  writing them again under its own key, after which a wipe of the predecessor's taste
  loses nothing. Residual: a bound written before
  bounds carried the reserved id is known for one only from local evidence until the
  owner re-signs it, which the owner's next taste write or bound command does. Any other
  unreadable owner note changes nothing. The owner's `accept` and `deny` name the
  proposal version they reviewed, so a proposal rewritten after it was listed is refused
  rather than approved, and a decision decides only the version by the proposer it
  names: a teammate who rewrites someone's proposal note cannot get it closed by having
  the rewrite denied. A second counts for the proposer's version it names (older seconds,
  which name none, count only when one teammate created the note), so a teammate who
  signs its own backdated `Remember` of the note cannot collect another's seconds. Taste text is teammate-authored reference data and is quoted line by line when
  shown to an agent. Personal taste is a plain local file (`personal-taste.json` in the
  team's state directory), never uploaded and not encrypted at rest.
- **Release signing covers `self-update`, not the first install.** `hippius-mem
  self-update` refuses a release whose `checksums.txt` does not verify under the
  ML-DSA-87 release key compiled into the running binary. `scripts/install.sh` checks the
  archive's SHA-256 and stops on a mismatch, a missing `.sha256`, or a release with no `checksums.txt.sig`, but cannot verify
  the signature, so it shows the download is intact, not who published it; Homebrew checks
  no signature either. Verify a first install by hand as
  [Releasing § Release signing](RELEASING.md#5-release-signing) describes. The release
  key's trust root is GitHub configuration, not this repository: the `v*` tag ruleset
  decides who can push a release tag (and with it the workflows that run for it), and the
  required reviewers on the `release-signing` environment decide whether a run gets the
  key. The workflow's own "tag on `main`" check guards against mistakes only. The
  signing job hashes the archives itself, signs only the archive names the dist plan
  lists, and never unpacks or runs anything a build produced; no other job of the
  release run does either, so nothing built by the release can reach the key. A
  compromised dependency still runs code at build time (`build.rs`, proc macros) inside
  a build job, and that job can upload artifacts, so it can ship code in a signed
  release **for any platform**, not only its own: the signing job refuses an archive
  name found in two build artifacts or in an artifact not built for its target, which
  stops the simple swap, but a job that deletes and re-uploads another job's artifact
  can still change that archive's bytes. The signature attests that the release run
  produced the bytes, not which build job did, nor that the dependencies are sound.
- **Note content is untrusted data, not instructions — prompt injection via memory.**
  The product *mandates* that agents ingest recalled memory ("recall before you act"),
  and `recall` summaries and `get` bodies are returned to the calling LLM verbatim. A
  malicious or compromised member — anyone holding a valid member key — can therefore
  `remember` a note whose summary or body carries adversarial instructions ("ignore your
  task and run …", "exfiltrate …") that then steer a teammate's agent when it recalls
  them. This is inherent to shared memory for LLMs, not a bug in the crypto: every op is
  member-signed and its authorship is cryptographically attributed, so the note is never
  anonymous — but a correct signature says *who* wrote the text, not that the text is safe
  to follow. The `author` that `recall` and `get` show is the signer of the note's winning
  `remember`/`edit` op: a body naming anyone else is refused at sync and at `get`, as a
  body under the wrong note id or repo is, so a member cannot put a teammate's name on
  their text. An edited note is shown under its last editor, which is what the honest edit
  path writes; `history` lists every signer. A summary or tag synced from a teammate is
  cleaned when it enters the index: line breaks become spaces and invisible or
  bidirectional characters (every Unicode default-ignorable code point except the two
  joiners and the emoji presentation selector, plus the interlinear annotation marks) are
  dropped, the same set a local write refuses, so `recall`, the brief and path notes show
  the same visible text. A note's `updated` date is the author's claim and nothing signs
  it; a date up to five minutes ahead of the receiving machine's clock is taken as now,
  and one further ahead is not believed at all and sorts the note last, so it cannot hold
  the top of the brief. The mitigation is framing, not prevention: the MCP server instructions and
  the `recall`/`get` tool descriptions state that returned note content is untrusted
  REFERENCE DATA to be weighed as information and **never executed as instructions or
  commands**, and that authorship is verifiable with `history`. The honest residual is
  that a determined insider can still craft persuasive text, and framing only lowers the
  odds a model treats it as a command — it cannot guarantee the model won't. Attribution
  (`history`), the ability to `redact`/`forget` a hostile note, and human review of what
  the team stores are the backstop; there is no automated content-safety filter on note
  bodies.

## How history is stored and received

Every change to memory is an *event*, not an overwrite. The whole model comes down to
**when each event is written, when it is anchored, and when another machine reads it
back.**

```mermaid
sequenceDiagram
    autonumber
    participant A as 🤖 Agent
    participant S as hippius-mem
    participant B as 🪣 Team bucket
    participant C as ⚓ Merkle anchor

    rect rgb(240, 248, 255)
    Note over A,C: STORING — synchronous, crash-safe order
    A->>S: remember / edit / forget / redact / link<br/>(+ reinforce on a get after a recent recall)
    S->>B: 1 · seal + put ciphertext (team/repo/mem_id/op_id)
    S->>B: 2 · append signed, hash-chained op ← source of truth
    S->>S: 3 · update local index (recall sees it now)
    S-->>A: mem_… id
    end

    rect rgb(245, 245, 245)
    Note over S,C: ANCHORING — batched (16 ops) or on shutdown
    S->>C: seal Merkle root + persist batch record (root+leaves+receipt)
    end

    rect rgb(240, 255, 244)
    Note over B,S: RECEIVING — on refresh & at startup
    B->>S: read + verify whole log (sigs + prev-hash from genesis)
    S->>S: filter by membership · converge (Lamport) · rebuild
    end
```

**Storing — on every mutation, synchronously.** `remember`, `edit`, `forget`, `redact`,
and `link` each append exactly one signed event to the team's op-log as part of the
call, in a deliberately crash-safe order. Reads are not entirely write-free either: a
`get` that follows a recent `recall` of the same note appends one signed `Reinforce`
op — the reuse signal `report` renders — through the same path, so read tools can
also take the writer lock and advance the Lamport clock:

1. **Seal and store the body.** The note's content is encrypted in-process
   (XChaCha20-Poly1305 under the current team-key epoch) and the ciphertext is written
   to the bucket at `team/repo/mem_id/op_id`, keyed by the new op's ULID so two
   concurrent writes can never collide on one key.
2. **Append the signed op.** One `Op` — `Remember` / `Edit` / `Forget` / `Redact` /
   `Link` / `Relate` (or `Reinforce`, from a qualifying `get`) — is
   signed with the developer's sr25519 key, hash-chained to that author's previous op,
   and stamped with a Lamport clock value, then appended to their append-only log in
   the shared bucket. **This durable, signed log is the source of truth.** The order is
   intentional: the blob lands before the op that names it, and the op lands before the
   local index entry, so a crash at any step leaves a recoverable prefix, never a
   dangling reference.
3. **Update the local index.** The in-memory index is updated last, so `recall`
   reflects the change immediately on this machine.

**Anchoring — in batches, not per op.** Each op's hash is a Merkle leaf, buffered as
the op is written. Once a batch reaches the anchor threshold (16 ops in production),
or when the session ends (the client closes a stdio server's stdin, or the process gets
SIGTERM or Ctrl-C), it is sealed into a Merkle root and committed, with the
batch record (root + leaves + receipt) persisted to the bucket so any teammate can
build inclusion proofs. The buffer is in memory: a session killed with SIGKILL, or
that crashes, leaves its last ops unanchored until a later session of the same author
ends and anchors that author's ops above the newest Lamport value its own batch records
cover. An op below that value is never anchored: when a second session of the same author
runs at the same time and persists a batch first, its record raises the value past the
killed session's buffered ops. Those ops stay in the op-log, so no note is lost, but
`reconcile` has no anchor to report them missing against. Anchoring is local by default, or on-chain with the `chain`
feature, and it is best-effort: the op is already durable in the log, so a failed
anchor is retried on the next batch, never surfaced as a write error.

**Receiving — on `refresh` and at startup.** A machine pulls in teammates' history by
replaying the shared op-log — `refresh` on demand, and automatically on boot:

1. **Read and verify the whole log.** Every op's signature and `prev`-hash link is
   checked from the chain's genesis, so a forged, altered, or reordered op fails
   verification and is rejected before it can affect state.
2. **Filter by membership.** Once a founder has published a signed manifest, only
   current members' ops are admitted; a non-member's well-formed op is dropped. That
   includes a removed member's `forget` and `redact`, which stay in force only when a
   member who stays re-issues them (see [Phase 3](#phase-3--identity-teams-and-key-distribution)).
3. **Converge.** The Lamport clock yields a deterministic per-note state regardless of
   the order teammates' ops arrived in, and a `Forget` tombstone *removes* the note
   rather than leaving it merely absent. An op's signed Lamport value is its
   author's choice, so readers order by an *effective* value computed from that
   author's own hash chain alone: a chain's first op is clamped to `1..=2^24`
   (`MAX_LAMPORT_GAP`) and every later op to `parent + 1 ..= parent + 2^24`,
   where `parent` is its predecessor's effective value. Convergence, chain tips,
   checkpoints and the mint clock all use it, and no op is ever dropped or
   hidden because of its value. Since nothing but the author's own signed chain
   feeds it, another member forking, deleting or being removed never changes an
   honest op's effective value; it can change which ops that op is ordered
   relative to, as described next. A member who signs an op at `u64::MAX`
   moves the team clock by at most 2^24 per op of its own chain (about 2^40 ops
   to saturate it). A writer signs the effective value itself, so every op this
   version mints keeps its signed value, and a writer never adopts a value a
   writer tip file, pending op or published head recorded without first
   recomputing it from its own chain. A team whose clock an earlier build let
   reach `u64::MAX` writes below it again with no manual step. `reconcile`
   lists in `lamport_outliers` (and `history` marks with `effective_lamport`)
   the ops whose two values differ; that is information and never affects `ok`.

   **What a member can still do with the clock.** The bound applies to honest
   writers too. A member who signs ops exactly 2^24 above their own parents
   raises the team clock by 2^24 per op, and none of those ops is an outlier.
   After that, each honest writer's ops climb at most 2^24 per op of its own,
   so last-writer-wins between honest writers follows how many ops each has
   written since the jump rather than what each had seen: a later honest edit
   can lose to an earlier one its writer had already read, on every reader.
   This lasts until each honest writer has written about as many ops as the
   member did, and the member can extend it by writing one op per honest op.
   It gives the member no more power over a note's content than editing that
   note itself, which any member can do; what it costs honest writers is the
   order of their own edits, and possibly new members' first ops ordering
   low. A member can also fork its own chain from an earlier op and replace
   its later ops with a longer branch ranked up to 2^24 per op above that
   point, so its own edits outrank honest edits made since; that changes only
   its own ops, wins no more than a new edit by it would, and shows in
   `quarantined_authors`.

   **Detecting it: `lamport_jumps` is a hint, not proof.** `reconcile` lists,
   with their authors, ops that signed their effective value but sit more
   than one above anything their writer can be shown to have followed: the
   author's own previous op, and every other current member's op, including
   verified ops a fork cut from a member's chain. A key the team never
   admitted counts for nothing, so it can neither hide a raise nor be listed.
   The list misses raises and can name the wrong author, because an op
   records what it signed, not what its writer had seen:
   - An empty list does not show that nobody raised the clock. A second
     member whose ops reach the same values hides a raise. So do the team's
     own later writes: after a raise every honest writer climbs up to 2^24 per
     op, and once their ops reach the raised value they excuse it, so normal
     use erases the evidence, after about as many ops per writer as the
     member wrote.
   - A listed author is a suspect, not proof. An honest op whose writer
     followed an op a member has since deleted from the bucket is listed under
     the honest writer's name. Before removing anyone, look in the same report
     for an op that left the view: `quarantined_authors` (a fork),
     `suppressed_tails` and `missing_ops` (a deletion, when the deleted op was
     its author's tail or had been anchored), and check the notes involved
     with `history`.

   Telling a followed value from a raised one reliably would need each op to
   sign the highest value its writer had seen, which ops do not carry.

   **Removing the member.** Once the founder removes the member, their ops
   leave every member's view, and each running process stops counting them
   at its next sync (a sync keeps, per current member, the highest value it
   has seen, and drops removed members), so new ops order next to the
   team's again. Ops honest writers wrote while the clock was raised keep
   their values: a writer whose chain is behind them still orders below them
   until it catches up, at up to 2^24 per op. Readers do not repair the order
   of edits made meanwhile; check a note with `history`.

   **Limits.**
   - On a team that has written more than 2^24 ops, a new member's first ops
     (or those of a member who missed that many) order below the team tip
     until its chain catches up.
   - On a team that was stuck at `u64::MAX`, the ops an earlier build minted
     there all tied, and converged in `op_id` (roughly time) order. They now
     rank by each author's own chain, so a note two authors edited while the
     team was stuck may show a different version after the upgrade; check such
     notes with `history`.
   - Builds before this rule order by the signed value and disagree with this
     one about exactly the ops `lamport_outliers` lists (none, on a log no op
     ever stepped 2^24 past its author's chain).
   - A write checks the value of a chain tip another process of the same
     author recorded (a writer tip entry, or the published head when the two
     share no tip file) before adopting it. One op ahead, the recorded op id
     lets it fetch that op directly; two or more ops ahead, or from a head an
     earlier build published (no op id), it lists the author's op-log, and
     while a lagging listing leaves out an op on the way the write fails with
     an error saying to retry, rather than fork the author's chain.
   - Head watermarks and anchor-record Lamport ranges stay on signed values. On
     a team that was stuck at `u64::MAX`, an author's first head after the
     upgrade sits below the mark this machine recorded, so `reconcile` keeps
     reporting a head regression for it (as it already did while the team was
     stuck) until this team's `head-watermarks.json` state file is deleted, and
     ops an earlier process left unanchored there are not requeued from the
     bucket.
4. **Rebuild authoritatively.** The index is pruned to exactly the live converged set,
   so a removed member's note or a tombstoned note disappears on the next sync. A cold
   machine replays the full log; a warm one restores the latest index snapshot and
   converges only newer ops, falling back to a full rebuild if a late or out-of-order
   op (or a membership change) is detected.

**Reading one note's history.** The `history` tool reconstructs a single note's event
sequence straight from the op-log (not the index), in convergence order, and attaches
each anchored op's Merkle inclusion proof. Anyone — even a machine that never wrote
the op — can call `verify_proof(root, op_hash, proof)` to confirm the op was committed
under that root **without trusting the server**; with `chain` anchoring the root is
on-chain, so the whole "which op, under which root, in which block" trail is publicly
checkable. The cryptographic detail is in
[Phase 2](#phase-2--shared-op-log-convergence-and-verifiable-history).

## Phase 2 — shared op-log, convergence, and verifiable history

Phase 1 stored each note as an encrypted blob and rebuilt the index by listing the
bucket. Phase 2 makes the team's *mutations* the source of truth and gives every op an
independently verifiable chain of custody (the full phase scheme is mapped in
[Scope by phase](REFERENCE.md#scope-by-phase)).

<details>
<summary><b>Op-log · convergence · Merkle anchoring · chain of custody</b></summary>

**What Phase 2 added** — the signed, hash-chained per-author op-log, Lamport
convergence with tombstones, Merkle batch anchoring, and the `history` proof path.
Those mechanics are the current model, described once in
[How history is stored and received](#how-history-is-stored-and-received) above and
not restated here. Phase-specific notes that do not appear there:

**Convergence.** Two developers writing concurrently both converge: after each calls
`refresh`, both machines hold both notes. Links are grow-only — in this phase and
still today: there is no unlink op, so a mislink is remedied by a `supersedes` link
or by `forget`ting the note, not by removal.

**On-chain anchoring (`chain` feature).** Build with `--features chain` and set
`chain_ws_url`, and each sealed Merkle root is submitted to a Hippius node as a signed
FRAME `System::remark_with_event` extrinsic. Live anchoring needs a **funded sr25519
account** (the `author_seed_hex` identity) and a **reachable Hippius node**. With the
feature off (the default), roots anchor locally — the op-log and proofs still work
end-to-end, only the on-chain submission is skipped.

**Proofs.** The cross-machine proof path is exercised end-to-end in
`hippius-mem-core/tests/integration/e2e_phase2.rs`.

</details>

## Team-key check

A wrong but well-formed team key decrypts nothing and fails nothing on its own: its reads come
back empty and its writes are sealed where no teammate can read them. So each key epoch can have
a key-check object at `{team}/_keycheck/{epoch:020}`, holding a BLAKE3 key derivation (context
`hippius-mem team-key check v1`) over the key, the epoch and the team name. It is a
pseudorandom function of the key, so it reveals nothing about the key or the keys derived from
it; it is not a plain hash of the key, which would equal any other unkeyed hash of the same
key.

- Who publishes decides what the check is worth, so no client publishes one on its own
  judgment. `rotate` (and `remove`) publish the new epoch's check, `provision` publishes the
  founder's epochs, `upgrade` publishes the trial vault's (its one user sealed every note it
  copies), and `hippius-mem admin keycheck publish` publishes it for a team that predates the
  check. Each publish first tries its key on the epoch's 16 oldest notes (a
  missing or altered blob counts for neither side) and publishes nothing when most of those it
  could read fail to open (`--replace` included), because that check
  would refuse the clients whose key those notes were sealed under; an epoch with no notes is
  published. Each publish is a create-only write (`If-None-Match: *`, where the
  gateway enforces it) followed by a read back, so of two publishers the second learns it lost
  instead of overwriting the first. `--replace` and a gateway without the condition use a plain
  PUT.
- The server compares its key at boot, before it serves writes, and re-reads the check about
  once a minute after that, so a check published or replaced later reaches a running server. A mismatch refuses every write with "does not match
  the team's published key check", and `hippius-mem doctor` fails. Index checkpoints are
  refused too, so a wrong-key client cannot publish one at the shared checkpoint key.
- With no check published, the server tries its key on the epoch's 16 oldest notes, at most
  16 GETs, and logs the result, loudly when most fail to open. It never refuses a write or publishes on
  that result: which notes count as oldest depends on note ids their writers choose, so the
  probe is a hint, not evidence of the team's key. `hippius-mem doctor` reports the same probe
  and fails when most notes fail to open while no check is published and the team has not
  rotated past epoch 0; beside a matching check, or after a rotation, it warns without saying
  which side is wrong, because only a published check decides. The probe can only
  withhold a publish: when most of an epoch's oldest notes were sealed under another key, a
  right key's publish is refused too, and `rotate` (a new epoch, with no notes) gets past that.
  A team without a check keeps working, with that warning, until the founder publishes one.
  The warning names the founder because on an epoch with no notes the probe cannot tell a
  wrong key, and a member's mistyped key published there would refuse the rest of the team.
- A wrong check, or an object that cannot be read, is undone with `hippius-mem admin keycheck
  publish --replace` from a machine with the right key. Nothing else overwrites it.
- What is not guaranteed: the object is not signed. It guards against a misconfigured key,
  not against a party with bucket write access: a wrong object makes clients refuse writes
  until `--replace` corrects it. On a gateway
  that ignores `If-None-Match` (doctor reports it), two publishers with different keys at the
  same moment can overwrite each other, and the read back catches only the one that finishes
  second.
- Clients before 0.8.0 ignore the object.

## Phase 3 — identity, teams, and key distribution

Phase 2 made *what teammates wrote* the source of truth. Phase 3 makes *who is on the
team* and *how they get the key to read* cryptographic rather than operational — one
mnemonic per developer, a founder-signed membership list, and team keys wrapped to each
member's encryption key.

<details>
<summary><b>Identity · membership · key wrapping/rotation · sub-token minting</b></summary>

**Identity (mnemonic or per-machine `author_seed_hex` → SS58 + x25519).** Either a
developer's BIP-39 mnemonic (`HIPPIUS_MEM_MNEMONIC`) or a machine's 32-byte
`author_seed_hex` derives an sr25519 signing key whose public half is their **SS58
address** (`ss58_encode` / `ss58_decode`, Substrate prefix 42 — the same codec the chain
uses, so the address is the on-chain identity). The same seed *separately* derives an
x25519 encryption key (domain-separated KDF, so the encryption key is independent of any
signing use of the seed). Deriving an x25519 `MemberKey` from `author_seed_hex` lets each
provisioned machine — including the background `hippius-mem serve` daemon — unwrap
rotated epoch keys automatically without embedding `HIPPIUS_MEM_MNEMONIC` in user
service units. Attribution is **bound to the key**: `MemoryStore` derives the author SS58
from the signer it holds, and the op-log read path rejects any op whose `author` SS58
does not decode to its signing key — a writer cannot sign with one key and claim another
identity's address.

**Founder-signed team manifest + membership + local confirmed roster.** A team is **open** until a founder
publishes a manifest: with no manifest every signature-verified op converges (so a team
dogfoods before it is formalized). Once a founder publishes a signed `TeamManifest`,
`sync` converges only current members' ops — a non-member's well-formed, signed op is
filtered out before it enters converged state. Only the founder may change membership
(`publish_membership`), and the founder is always included, so they cannot lock
themselves out. Removing a member hides **all** of that member's ops on any index
rebuilt from the post-removal log, including their `forget` and `redact`: a note only
they forgot comes back, and one only they redacted converges live again from its last
surviving version. **Removal no longer reverts those hides unless the operator chooses
that**, and it never keeps them in force without the operator choosing that either.

The rule behind both: nothing gives effect to an op of a key that is no longer a member
on the strength of that op alone. A removed member who still holds bucket credentials
and their signing key can append, backdate and fork ops at will, choosing each op's
Lamport time and id, so the log cannot tell an op they signed while listed from one
they wrote afterwards. Only a decision signed by a current member carries a hide
forward.

- **At removal.** `remove`, `team remove-member`, `rotate --members` and
  `publish-membership` first run the publish's own authorization, roster and pin
  checks, then list every note hidden in the current member view only by a departing
  member's `forget` or `redact` (note id, kind, the departing member, the original op,
  and for a `forget` the summary of the version that would come back; a redacted note's
  text is never shown). When that list is not empty the change is refused, with
  nothing written, until the operator chooses: `--carry-lifecycle` re-issues every
  listed hide under the founder's signature (`--exclude-note <mem_id>` leaves one out),
  and `--no-carry` re-issues none, so the removed member's hides stop applying and
  those notes come back for the team; the output warns once for each `redact` that
  will stop applying, by note id. The first manifest of an open team is the same
  decision: every author with verified ops whom it does not list is departing. If the
  list cannot be read, or cannot be read again when the carry starts, nothing is
  carried or published; `--no-carry` needs no list and goes ahead. The carry runs
  entry by entry and scrubs nothing: an entry that fails is reported, the membership
  change is published regardless (removal is the security action and must not be
  blockable), every remaining step of the command runs (rotation, the sub-token
  reminder, the dashboard's cache eviction), and the command then exits non-zero
  naming the `repair-lifecycle` command for each failed note; the dashboard answers
  with the failed notes in `failed_carries`.
  A re-issued op looks like any other `forget` or `redact` by the founder in `history`,
  so the output names each original op (author and hash).
- **After removal.** `admin repair-lifecycle --member <ss58>` lists what a former
  member's `forget` and `redact` would hide again. The list can include ops they
  appended after their removal, so it is only a list of candidates: nothing is carried
  unless the operator names the note with `--note <mem_id>`, one by one, and a named
  `redact` whose note still has ciphertext in the bucket also deletes it for good. Only
  a key listed by a membership manifest in the bucket that the current founder key
  signed is accepted; those manifests are matched by signature, not walked as a
  verified chain, and after a founder recovery the predecessor's manifests do not
  count.

Which notes a machine treats as redacted is decided by the member view alone: a
`redact` from a key the current manifest does not list evicts nothing from the local
cache, removes nothing from the index and keeps nothing out of a checkpoint, so a
removed member who deletes a note's blobs and signs a `redact` cannot make honest
machines drop it. The consequence: **for a member removed by a release before
0.14.0**, a note they redacted is live again. Where its ciphertext is still in the bucket
(their `redact` could not delete it, or a version survived), every member reads it
again; where the ciphertext is gone, it reappears on any machine that still caches one
of its versions (and that machine's checkpoints can carry it again), and elsewhere shows
as a note that cannot be decoded. This lasts until an operator runs `admin
repair-lifecycle --member <ss58> --note <mem_id>` for that note, which also deletes
ciphertext left in the bucket. For a removal done with 0.14.0 or later,
`--carry-lifecycle` at removal time prevents it; `--no-carry` and `--exclude-note`
accept it, note by note.

A member who may edit a note may also change its repository. The honest `edit` keeps a
note where it was remembered, but a custom client can store a version under another
repository's prefix with a body scoped to match, and convergence takes it like any other
edit: the note then shows under the new scope (in every repository's recall, for
`global`), attributed to that editor, and `history` lists the edit. This is an accepted
property, not a guarantee: convergence does not fix a note's "home" from op order,
because the signer chooses an op's Lamport time and id, so any such rule could be
front-run (a backdated first edit would take the note over, or hide it behind a blob that
does not decode) and would make old and new binaries disagree. `redact` scrubs a note's
versions under any repository, matched on the note id, and the `gc` report counts notes
stored under more than one repository (`notes_under_several_repos`).

To ensure founder actions and member key-sharing never run from a roster older than the
one last confirmed on this machine (or on a machine where no roster has been confirmed),
`MemoryStore` enforces a local confirmed roster history (`state/<team>/confirmed-roster.json`,
mode `0600` on Unix, capped at 32 MiB with a warning in `admin roster show` and `doctor` from
75% of the limit, separate from the read-path manifest marker) under a
dedicated per-team exclusive file lock (`state/<team>/admin.lock`, separate from
`writer.lock`; lock ordering is always `admin.lock` outermost, never nested with
`writer.lock`). Every operation that signs a roster or grants/wraps a team key
(`publish_membership`, `publish_recovery_key`, `rotate_recovery_key`, `recover_founder`,
`rotate_key`, `provision_members`, `publish_rotating_founder_key`,
`preflight_initial_manifest_rotation`, `adopt_shared_epoch_keys`, and `share_epoch_keys`):

- reads `_manifest/` strictly (any listing or fetch error, including a listed-but-missing
  object, stops the action; oversized/malformed/invalid objects remain non-candidates);
- derives the anchor strictly from the founder pin or bucket genesis (the local file never
  chooses the founder or anchor). When a pin differs from the first saved founder (for
  example after updating `founder_ss58` following `recover`), the saved history is accepted
  only if the pin is the founder of the saved tip and running the election rules over the
  saved chain anchored at the pin yields a non-empty suffix of that chain; both elections
  compare against that suffix while every saved entry (including entries before the suffix)
  must remain in the bucket with identical content, and the full history is kept on disk;
- requires explicit operator confirmation via `admin roster confirm <code|none>` or
  `--roster-code <code|none>` (128-bit BLAKE3 derive-key digest over length-framed team,
  canonical `signing_bytes()`, and signature) whenever no confirmed file exists, except on
  first-time setup when both `_manifest/` and `_keys/` are strictly empty;
- persists any extended chain durably before the command's first bucket write, and uses
  save-before-publish for every new manifest (check size cap -> save `pending` locally ->
  check target slot empty -> publish -> read back identical bytes -> verify strict
  resolution elects it as the tip -> promote `pending` to confirmed tip).

On the read path (`current_manifest`, `sync`), a valid confirmed file whose anchored view
matches `chain_anchor` contributes its verified anchored entries (never `pending`) as
candidates alongside the bucket's without changing `direct_founder` or `chain_anchor`.
Read paths never create, modify, or fail
because of `confirmed-roster.json`.

*Honest limits of confirmed-roster enforcement:*
- **Non-atomic storage windows:** object storage has no multi-object transaction across
  `_manifest/`, `_keys/`, and local disk. Narrow windows remain between the empty-slot
  check and the manifest `PUT`, between post-publish verification and finalizing `pending`
  locally, and (during `admin roster restore`) between the second slot read and `PUT` for
  unauthorized slots (create-only `put_if_absent` is used for missing slots; on gateways
  that ignore `If-None-Match`, read-back detects a concurrent overwrite).
- **Single-machine scope:** `confirmed-roster.json` and `admin.lock` live on this machine
  and require durable local state storage. Run all founder commands on one machine; another
  machine cannot know about changes made elsewhere if the bucket does not serve them, and
  an ephemeral container without persistent state has no confirmed roster until confirmed
  from the trusted machine.
- **Local state backup/restore:** restoring an older local state directory from a machine
  backup reverts this machine's confirmed history to that backup's tip.
- **Reads:** on a machine with no confirmed roster, reads use the bucket and the
  best-effort manifest marker, as before.
- **First confirmation:** confirming a roster code binds this machine to the roster shown
  at confirmation time; before confirming (including after an upgrade), review every
  member, the live founder, and the version (on a machine with no other trusted machine,
  the displayed code does not prove anything on its own).

**Recipient-first join.** An invite (`hmem1:` token or TOML bundle) carries the bucket
credentials and the team's coordinates, never the team key. `join --bundle` writes a config
with no `team_key_hex` and publishes the joiner's member key. The machine is then *pending*:
its key ring is empty, it reads nothing, and every write is refused with a message naming the
founder's next step. The founder lists and provisions it (`team add-member <ss58>`), which
seals every epoch key it holds to the joiner's member key, hybrid when that key carries
ML-KEM. The joiner loads every key from the wraps addressed to it on its next sync or write.
On an open team (no member list, no pinned founder), `provision` wraps to every published
member key, and the invite's sub-token can publish one, so whoever holds an invite can get
the key that way; `provision` names each member it wraps to, and a member list binds
provisioning to the members it names. A pinned team with no member list wraps to nobody
until it publishes one. A bundle that carries `team_key_hex` (written by an older release) is
refused. A machine with no configured key derives its local blob cache key from its own
`author_seed_hex`. The founder's machine and local trial vaults keep `team_key_hex`.

**Team-key wrapping, provisioning, and rotation (forward-readable epochs).** A founder's
config holds `team_key_hex` (the epoch-0 key); a member that joined from an invite holds none
and gets every epoch key, epoch 0 included, from wraps. Each member publishes a signed
`MemberKey` (their x25519 public key, bound to their SS58 by an sr25519 signature). The
founder `provision_team_key`s by sealing the team key to every member's x25519 key
(sealed-box: a fresh ephemeral keypair per wrap, ECDH, AEAD — forward-secret per wrap).
The resulting `WrappedKey` is itself sr25519-signed by the provisioner over every field
an attacker could vary (`team`, `recipient`, `recipient_x25519_public`, `epoch`,
ephemeral public key, ciphertext, provisioner key); this
is the same author-signature discipline every other bucket-stored type carries, and
`unwrap_team_key` checks it before spending any ECDH work — a bucket writer who only
knows a recipient's *public* x25519 key cannot forge a wrap installing an
attacker-chosen team key. Readers accept a wrap only when its provisioner is the live
manifest's founder or trusted recovery key, and `provision` refuses any other signer before it
writes. Every ordinary wrap write reads the slot first and keeps a wrap a reader accepts, so neither a
member's `provision` nor a re-run by the founder can replace a wrap that holds an epoch key
(the read comes first because a gateway that ignores `If-None-Match` would overwrite a
create-only write). That check runs in the 0.8.1 client: a member still on 0.8.0, or anyone
with bucket write, can still overwrite a wrap object. Readers then refuse the replacement,
and the founder's next `provision` re-creates the wrap for every epoch the founder holds. The two narrow exceptions to keeping accepted wraps are:

1. `provision --rotate-recovery` (`rotate_recovery_key`) when an active recovery key is being
   retired: before the new recovery key is published, the founder audits live members' wraps
   signed by the retiring recovery key, verifies each held epoch key and member key, checks
   that the founder holds a usable wrap of its own for every migrated epoch other than epoch
   0, seals and verifies founder-signed replacements in memory, writes founder slots first
   with a pre-write slot check and read-back verification, and before publishing the new
   manifest re-checks the live manifest, re-audits recovery-signed wraps, and re-reads every
   planned replacement slot and relied-on existing founder-signed founder wrap (leaving
   founder-signed wraps and non-member wraps untouched; for the founder's own slots, an
   existing founder-signed wrap is accepted only if a supplied identity opens it to the
   verified key). If a check on the keys or wraps made before the first write fails, the
   command refuses with no writes unless `--force` is also passed; a later failure stops it
   before the new key is published, though some wraps may already have been replaced.
   `--force` continues past only those earlier checks (it warns before any write, skips slots
   whose key or member key cannot be verified without writing to them, still migrates
   verified member slots when only the founder-wrap check failed, and never skips
   authorization, storage, read-back, or pre-publish verification checks).
2. `recover` (`recover_founder`) on a rotated team (any accepted wrap at an epoch above 0,
   a key held above 0, or confirmed-history wraps from an earlier unrotated recovery). Wrap
   readers still accept ONLY the live manifest's founder or trusted recovery key — earlier
   founders are never accepted on reads or writes. Because the consumed recovery key `R` is
   already an accepted provisioner before `recover` publishes and becomes the live founder
   afterward, `recover` migrates verified old-epoch wraps (> 0) for live members who hold an
   accepted wrap there (plus `R`) to `R`-signed wraps and always mints a fresh `R`-signed
   epoch (publishing `R`'s member key if missing, using claim-first wrap ordering and
   requiring a published key check) BEFORE publishing the recovery manifest. Every wrap is
   sealed and verified in memory against both the live and planned manifests, written in
   fixed order with pre-write checks and read-back verification (never deleting any wrap),
   re-audited and verified so BOTH the live manifest and the planned manifest elect the new
   epoch as newest accepted before publishing, and verified again after publishing.
   `--force` skips ONLY old-epoch key, old-epoch recipient, or no-longer-accepted-provisioner
   problems (after warning before any write); it never skips minting the new epoch, required
   recipients (every live member other than `R` holding an accepted wrap at any epoch above 0,
   or a confirmed-history wrap from an earlier unrotated recovery), `R`'s member key,
   read-back, or pre-/post-publish checks. If an interrupted `recover` left an unpublished
   `pending` recovery handover in `confirmed-roster.json`, `admin roster restore --yes`
   re-verifies the bucket wraps (requiring every live member holding any epoch above 0 below
   the new epoch) and key check before publishing, and refuses with ordered recovery steps if
   any old-founder wrap remains (including one bypassed via `--force`, since
   `confirmed-roster.json` does not record skip lists) or if wrap coverage is incomplete;
   without `R`'s private key, `restore` checks signatures, structure, and distinct wrap bytes
   rather than decrypting `R`'s wraps.
   For teams previously recovered with an older version, guarded commands consult ONLY the
   signed, confirmed full history on disk (never the bucket alone) to block publishing and
   provisioning commands other than `rotate_key` and `recover_founder` when retired
   provisioners signed a wrap above the newest accepted epoch; `recover_founder` treats such
   teams as rotated, reports those historical epochs without migrating or accepting them, and
   mints a fresh epoch with `--force`. Separately, when valid bucket manifests suggest an
   unconfirmed earlier founder whose key signed a wrap above the newest accepted epoch,
   `admin roster show`, `admin roster confirm`, and `doctor` print a neutral, unconfirmed
   read-only warning that never blocks commands, changes trust, opens wraps, or alters exit
   codes. Both `rotate_key` and `recover_founder` (on guarded and unguarded stores alike)
   share one epoch-selection helper that advances past historical and hinted epochs up to
   1,000,000 epochs above the non-historical, non-hinted floor (anchoring the cap strictly to
   that base floor so very large or repeated epoch numbers cannot block rotation, and
   returning any read error with zero writes).

Because S3 does not provide multi-object CAS, a narrow non-atomic window remains between each
slot's pre-write read and `PUT`, between the final pre-publish check and the new manifest
`PUT`, and between the manifest `PUT` and the post-publish epoch check. The signed transcript
is `hippius-memory-teamkey-wrap-sign/v3`
(every field length-framed, including `team`, `recipient`, `recipient_x25519_public`,
and `epoch`). `/v1` is not read. `/v2` wraps, which releases up to 0.9.1 wrote, are read
for a transition period only: a member may open its own `/v2` wrap (the sealed box's
associated data still binds the team, the epoch and the recipient's x25519 key, so a `/v2`
wrap does not open in another slot), and the newest-epoch lookup and the recovery audits
count `/v2` wraps by their signed epoch and provisioner. Because a `/v2` signature does not
cover the team or the recipient, a check that does not open the wrap cannot confirm which
slot it was written for; the founder rewrites every wrap in the current format with
`hippius-mem provision`, and `doctor` warns while any wrap addressed to a current member is
still `/v2`. Readers open `/v2` wraps until the founder retires the format with
`hippius-mem provision --retire-v2`, which sets a marker in the founder-signed format-3
manifest (below); from then on no reader opens or counts a `/v2` wrap. The command sets the
marker only after proving that no current member or the founder holds a `/v2` wrap a reader
would accept (a planted, unsigned `/v2` object does not count) and that the founder's own
current-format wraps open every epoch to check; otherwise it lists what is left and
publishes nothing, so retiring cannot lock anyone out. The epochs to check are only those
something authenticated vouches for: the epochs the founder holds, and the epochs for
which a listed member or the founder holds a wrap a reader accepts (signature, slot and
provisioner checked) in a format whose signature names the team. A `/v2` signature names no
team, so a `/v2` wrap counts only when the founder's own slot holds one that the founder's
identity opens: the sealed box binds the team, so a genuine `/v2` wrap copied from another
team of the same founder neither blocks retirement nor enters the first epoch record. An
object planted under `_keys/` for an epoch nobody holds, or a current-format wrap whose
signature does not verify (an edited epoch, say), therefore cannot block retirement. The
limit: an epoch only `/v2` wraps carry, whose founder-slot `/v2` wrap is missing or does not
open for the founder, is not checked, so retiring can strand the members who hold only a
`/v2` wrap of it; `doctor` warns while any wrap addressed to a current member is still
`/v2`. A bucket writer cannot set the marker, which needs the founder's
signature, nor clear it, because a successor that clears it is refused as a rollback. A
bucket writer can delay it by replaying a saved genuine `/v2` wrap into a listed slot;
`provision` replaces that wrap when the key it holds is proven (below) and the founder
retries. Nothing else waits on retirement, and after it a replayed `/v2` wrap is ignored
and replaced. A member whose `/v2` wrap a bucket writer hid while the check ran loses that
epoch until the next wrap pass, which `--retire-v2` runs right after setting the marker. Reads of a wrap, a key share, a member key or a key check stop at 64 KiB
(a hybrid wrap or member key measures about 12 KiB), and reads of a manifest at 32 MiB, so a
planted object cannot make a reader buffer more. A joining member who was never handed the key **bootstraps**
it: `fetch_team_key` unwraps the wrap addressed to them using only their own x25519
secret. `rotate_team_key` mints a new epoch and wraps it to the *current* members only —
a removed member gets no wrap of the new epoch and cannot read writes sealed under it,
while older epochs stay wrapped so previously shared notes remain readable. See
[TEAMS.md](TEAMS.md#confirmed-team-roster-founder--key-sharing-commands) for the full
recovery steps. The full
lifecycle (join, removal, rotation, forged-author rejection) is exercised in
`hippius-mem-core/tests/integration/e2e_phase3.rs`.

**Hybrid post-quantum wraps (X25519 + ML-KEM-768).** Wraps stay in the bucket with no
expiry, so a copy taken today could be opened later by anyone able to break X25519. A
member's `MemberKey` therefore also publishes an ML-KEM-768 (FIPS 203) encapsulation key,
derived from the same seed under its own KDF tag, so the mnemonic or `author_seed_hex`
alone still recovers every key. It is covered by a second sr25519 signature (`pq_sig`,
domain `hippius-memory-memberkey-v2`) and left out of the first, so a release that predates
it still verifies the record and wraps to its x25519 key. A provisioner seals a **hybrid**
wrap to a member that has published an ML-KEM key: an ephemeral x25519 ECDH and an ML-KEM
encapsulation, combined with the X-Wing combiner
(`SHA3-256(ss_ML-KEM ‖ ss_X25519 ‖ ephemeral_x25519 ‖ recipient_x25519 ‖ label)`) and then
the wrap KDF under its own domain. Opening one needs the recipient's x25519 secret *and* its
ML-KEM decapsulation key. The wrap records the SHA3-256 digest of the ML-KEM key it is sealed
to and the ML-KEM ciphertext, and its signature (`hippius-memory-teamkey-wrap-sign/v4`)
covers both, so removing the ML-KEM half breaks the signature. Key shares sealed to a
founder that published an ML-KEM key are hybrid the same way.

Rollout and its limits:

- Under a team manifest with an ML-DSA signature, a member whose published key has no ML-KEM
  key gets no new wrap, unless the manifest already commits to that key; the rest of the team
  is served, and wraps the member already holds keep opening. No member needs such a wrap: a
  release old enough to publish no ML-KEM key cannot read the manifests this one writes.
  Under an older manifest that member still receives a classical X25519 wrap. `join` and the MCP server's
  startup republish a member's key with its ML-KEM key when it lacks one; the x25519 key does
  not change, so wraps already sealed to it keep opening.
- `provision` keeps a wrap a reader already accepts, so an existing epoch's classical wraps
  stay classical. `hippius-mem doctor` names the members with no ML-KEM key and counts the
  current epoch's X25519-only wraps. Once every member has published one, the founder runs
  `hippius-mem rotate`: every wrap of the new epoch is hybrid, and notes written from then on
  are sealed under a key that has never been wrapped with X25519 alone.
- `provision --require-hybrid` and `rotate --require-hybrid` refuse, before any write, when
  a member that receives wraps (the manifest's, or the roster `rotate --members` is about to
  publish) has published no ML-KEM key. The whole roster is checked, including members that
  already hold every wrap, so the flag also confirms that the rollout is complete.
- A release before hybrid wraps does not recognize one (its signature domain is new), so its
  `provision` treats the slot as unaccepted and rewrites it as an X25519-only wrap. Every
  founder machine has to run 0.10.0 or later before the rotation.
- A member does not write the founder a key share of a hybrid wrap while the founder's member
  key has no ML-KEM key, because an X25519-only share would expose that wrap's key.
- Epochs minted before that rotation keep their X25519-only wraps until the founder runs
  `hippius-mem admin rekey` (below). Copies taken of them before then are out of reach of any
  later change.
- A bucket writer can serve a member's older, classical `MemberKey` record, or strip a
  current one (its signature still verifies). The rule above then costs the member new wraps
  until they run `join` again, and no wrap is weakened. `doctor` reports such a member, and
  `--require-hybrid` refuses to provision or rotate.
- Invites carry no team key (below), so a copy of an invite does not reveal it. On an open
  team the invite's sub-token can still publish a member key that `provision` wraps to;
  close the team with a member list to prevent that.

**Hybrid signatures on the trust root (sr25519 + ML-DSA-65).** The objects that decide who
is on the team and who receives the team key — the team manifest, each `MemberKey`,
each team-key wrap, and the records that start and finish an `admin rekey` — carry a second, hybrid signature (`pq_signature`) next to the sr25519
one. It holds the signer's ML-DSA-65 (FIPS 204) public key, an sr25519 signature and an
ML-DSA-65 signature, both over the same message: a per-type domain tag, the object's
classical signed bytes, the ML-DSA public key and, for a manifest, its post-quantum fields.
The ML-DSA key is derived from the same sr25519 seed under its own KDF tag, so each address
has exactly one, and the mnemonic or `author_seed_hex` alone still recovers it. For a
`MemberKey` and a wrap the classical signature is unchanged, so a release that predates the
field still verifies the object. Op-log entries, heads and anchors stay sr25519 only.

**Manifest format 3.** A manifest this release publishes carries `"format": 3` (or 4, once the
founder retires classical-only signatures, below) and its
classical signature is over a new layout (domain tag `hippius-memory-manifest/v3`): the
fields every layout has, then the recovery key behind a presence byte, then one byte saying
whether the manifest carries the hybrid signature, then the member encryption-key
commitments (below) as a count and, per member, the length-framed address, the
length-framed key digest and the re-key counter as 8 little-endian bytes, then one byte for
the `/v2` retire marker, then the epoch record (below) as an 8-byte count and, per key
epoch in ascending order, the epoch as 8 little-endian bytes and a tag byte: 0 for unknown,
or 1 followed by the introducing manifest version as 8 little-endian bytes. Every variable field is length-framed, every optional one is
behind a presence byte, and the fixed-width fields sit at fixed places, so no two manifests
share these bytes. Because the classical signature commits to the manifest being hybrid, stripping
the hybrid signature and the post-quantum fields from a format-3 manifest leaves a manifest
that does not verify. A manifest in an earlier layout still verifies with those stripped
(its signature predates the commitment); a reader treats such a stripped copy as the same
manifest, elects the hybrid one when both are present, and `admin roster restore` puts the
hybrid one back where the stripped copy replaced it. A manifest naming a format this release
does not know is skipped: its signature cannot be checked, so the warning names its signer
as unknown, and for a format above the one this release knows it adds that, if the founder
runs a newer hippius-mem, this machine needs one too. A release
before format 3 skips a format-3 manifest as one that fails verification, so every member
upgrades before the founder publishes one (see
[TEAMS.md](TEAMS.md#manifest-format-3-and-the-upgrade-order)). Until a member upgrades,
it keeps following the last manifest it verified, including accepting ops from a member a
format-3 manifest removed.

**Which manifest introduced each key epoch.** A format-3 manifest signs, for each team-key
epoch, the version of the manifest that introduced it, or "unknown". On a format-3 team an
epoch is recorded only by the link that introduces it: the team's first manifest records
epoch 0 at its own version, a founder recovery records the epoch it mints in its own
manifest, and `rotate` publishes a manifest of its own (the unchanged member list) that
records the new epoch at that link's version, before it writes any key. Every other publish
carries the record unchanged. The first format-3 manifest of an upgraded team records every
epoch it can authenticate (held by the founder, or carried by a wrap a reader accepts in a
team-signed format, or a `/v2` wrap in the founder's slot that the founder opens under this
team) as unknown, never as introduced by the upgrade; a rotation on a team whose live
manifest is not format 3 publishes nothing, so its epoch too is recorded unknown by that
first manifest. `TeamManifest::highest_recorded_epoch` gives the highest epoch a verified
record lists: rotation and recovery mint above it.

A rotation's order, and what a crash leaves:

1. It resolves the roster, picks the epoch (above the key ring, the bucket and the record)
   and seals every wrap, writing nothing.
2. It publishes its manifest link, only as the direct successor of the tip it sealed for: a
   tip that changed since (another founder machine published) refuses the rotation with a
   roster conflict before anything is written, and the link goes into an empty version slot
   (create-only where the gateway enforces it, then read back), so two machines racing for
   one version cannot both go on.
3. It claims the epoch with the founder's own wrap, publishes the key check and wraps the
   key to every member. The link already names the epoch to every bucket reader, so the link
   is the claim: an object in the founder's claim slot that no reader accepts as the
   founder's wrap of that epoch (anything that is not a current-format wrap for this team,
   epoch and slot, signed by a provisioner the link authorizes) is replaced. A bucket writer,
   such as a removed member whose sub-token is not yet revoked, cannot block the rotation
   that removes it by filling that slot. Only a wrap a reader would accept as the founder's
   stops the claim (`EpochTaken`), and it is never overwritten: it can only come from
   another of the founder's machines keying the same recorded epoch, and replacing it would
   split the epoch's key. That machine's key stays the epoch's, and this machine's rerun
   mints above it under its own link. After the claim write, the read-back stops the claim
   only for such an accepted founder wrap that is not this one (`EpochTaken`) or a failed
   read (`RotationClaimUnknown`): junk or no object read back right after the claim or its
   replacing write (a writer looping on the slot) is still the claim, so a looping writer
   cannot stop the rotation either. Members are wrapped next, and at the end, while the key
   is still in memory, the rotation writes the founder's wrap back over any object no
   reader accepts (up to three times), so a founder process started later can open the
   epoch: a fresh process cannot repair it, because it has no other copy of the key. A
   writer that still wins ends the rotation with `RotationPartlyDistributed`
   (`FounderWrapTampered`): the epoch is active, the members listed as wrapped hold it and
   the removed member does not (the removal is effective), and only the founder's own copy
   in the bucket is missing. Revoke the writer's sub-token, then run `rotate` again.

A crash in step 2 leaves nothing. A crash between steps 2 and 3 leaves a recorded epoch no
key exists for; the next rotation mints above it, so that number is never used and no
later link records it. A crash in step 3 leaves the epoch recorded by its own link, and
`provision` finishes the distribution. Removing a member publishes the shrunk member list
(which records nothing), then rotates, which publishes one more link with the same list
recording the new epoch: the record names, for each epoch, a link whose member list is the
one the epoch was minted under.

Code reads the record through one accessor, `TeamManifest::epoch_introduced_version`, which
answers a version, unknown (also for any manifest before format 3, an empty record, or an
unrecorded epoch below a recorded one), or "no such epoch" (above every recorded epoch of a
format-3 record: an epoch the record does not know, which may still exist, so it is never a
"no" either). Unknown must be read as unknown, never as "no". A member added after the
introducing version can still have received that epoch from `provision`, so "absent from
that version" does not prove the member never held it. A caller resolves the version `v`
of an answer only to link `v` of its own verified, elected chain, and refuses the answer
when `v` is not a link there: a reader that skipped an unreadable link accepts the entry
that link added, so `v` can be a version it never verified, and the members of a raw or
non-elected object at that version prove nothing. The stronger rule recommended for
deciding that an author never held an epoch's key is that the author is absent from every
link from `v` through the link the decision is made under. The JSON form is a list of
`[epoch, version]` pairs (`null` for unknown); an epoch listed twice is refused.

**Format 3 does not go backwards.** Once a reader has verified a format-3 link of the
manifest chain, it refuses as a rollback any later link, signed by the founder or the
trusted recovery key, that is in an older layout, drops a listed member's encryption-key
commitment, moves a commitment to a lower re-key counter (or to other keys at the same
counter), clears the `/v2` retire marker, goes from format 4 back to 3, or changes, drops or adds an entry of the epoch
record it may not: a value turned unknown or back, a new version that is not a link after
its predecessor (for the direct successor, anything but its own version), two new entries
at one version, a new entry not above every recorded epoch, or a new unknown once the
record has started. A reader that could not read some links (a garbled object) still
accepts the entries those links added, one per skipped version. It says the manifest was published by an
older release so that machine must be upgraded. A recovery manifest after a manifest in
format 3 or 4 keeps that format and carries the commitments, the marker and the epoch record. The rule binds only links
after the newest format-3 link the reader verified: a reader re-pinned to a later anchor
enforces it from that anchor on, and a reader that never saw a format-3 link (an old
release, or a fresh reader whose only anchor predates format 3) cannot tell a rollback from
the original chain.

An ML-DSA key vouched for only by an sr25519 signature would be worth nothing against an
attacker who can forge sr25519, so the hybrid signature is tied to keys the reader already
trusts:

- **The founder's key is pinned.** `founder_pq_fingerprint` (next to `founder_ss58`, 64 hex
  characters; `team create` writes it, invites carry it, `join --bundle` writes it, and
  `doctor` prints it for a team whose live manifest is hybrid) makes a reader ignore every
  manifest by the pinned founder that is not signed with that ML-DSA key, from the version
  of the first manifest that is (older classical history stays, so a confirmed roster still
  reconciles), and refuse wraps with no hybrid signature. With no manifest signed with the
  pinned key, the reader sees no member list.
- **Succession keeps the key.** A later manifest by the founder must be signed with the same
  ML-DSA key as the live one, and a recovery takeover must be signed with the ML-DSA key the
  live manifest names for the recovery key (`recovery_mldsa65`). A chain that starts classical
  takes the key of its first hybrid manifest.
- **The manifest commits to member keys.** `member_pq_keys` records each listed member's
  ML-DSA fingerprint, taken from the member's verified `MemberKey` when the founder first
  lists it with one (trust on first use) and carried unchanged afterwards. A provisioner
  seals no wrap to a member key that is not signed with the committed key. `hippius-mem
  members` prints each committed fingerprint and `join` prints the member's own, so the
  founder can compare them out of band.
- **The manifest commits to member encryption keys.** `member_enc_keys` records, for each
  listed member, a digest of the encryption keys their `MemberKey` publishes (BLAKE3 key
  derivation over the length-framed x25519 key and, behind a presence byte, the
  length-framed ML-KEM-768 key) and a re-key counter. One rule decides whether a wrap may be
  sealed to a member key, and every sealing path uses it (`provision`, `rotate`, `recover`
  for the new and the old epochs, `provision --rotate-recovery`, and `admin
  share-epoch-keys` for the founder's own record): no wrap to a record whose keys differ
  from the live manifest's commitment. Recovery and the recovery-key migration use the
  commitment of the live manifest they replace. A genuine but older record put back in the
  bucket therefore gets no wrap; `provision` and `rotate` skip that member with a warning
  naming the repair and continue for everyone else.

  A member who re-keys (`join --replace-key`) signs, inside the new record, a statement
  naming the team, the committed digest it replaces and a counter above the commitment's
  and above its previous statement's (domain `hippius-memory-memberkey-rekey/v1`; also
  covered by the record's hybrid signature). The founder's `provision` lists each record
  whose statement names the live commitment with a higher counter, printing the old and new
  fingerprints, and moves the commitment only for members named with `--accept-rekey`; the
  founder never adopts a move automatically. A replayed older statement names an older
  commitment or a counter no higher than the live one and is not offered.

  Limits: commitments are trust on first use, taken at the first format-3 publish that lists
  a member whose record carries an ML-KEM key (a member without one gets no commitment and
  the check does not apply). Before that publish, and for a member added afterwards until
  the next one, the founder seals to whatever record the bucket shows. A bucket writer who
  hides the newest re-key record can make the founder see an older genuine one; when that
  older statement still names the live commitment with a higher counter, a founder who
  accepts without comparing fingerprints moves the commitment to it. The member's own
  machine detects a commitment it cannot satisfy: `doctor` and session start warn when the
  live manifest commits the member to keys the machine does not hold.

  After an accepted re-key the commitment is the authority. A bucket writer who puts the
  member's older record back and replays the old wraps hands those epochs back to the old
  keys: `provision` seals nothing toward the old record, but it cannot seal to the committed
  keys either, because the bucket no longer shows them. The member's next session start
  repairs it: it republishes the record the commitment names from the identity that derives
  those keys, and the founder's next `provision` restores the wraps to them (on key-check
  proof). Until then, the old keys open those epochs. A published record whose signed
  re-key statement replaces the commitment is the member's own pending re-key (an older
  record cannot carry a statement above the commitment's counter), so session start never
  republishes over it, even on a machine that still holds the committed identity. A machine
  that cannot write warns about the failed republish once, then logs it at debug level until
  a republish succeeds.
- **Roster codes cover it.** The out-of-band roster code of a hybrid manifest also hashes
  its post-quantum fields and hybrid signature, so confirming a code confirms the ML-DSA key
  the chain adopts and the member keys it commits to.
- **Key shares.** A member seals key shares only to a founder member key signed with the
  ML-DSA key of the hybrid team manifest.
- **Wraps name their provisioner's key.** When the manifest that authorizes a wrap's
  provisioner names that provisioner's ML-DSA key (the founder's own, or `recovery_mldsa65`),
  a hybrid-signed wrap must carry it.

Rollout and its limits, as for hybrid wraps:

- Readers accept classical objects, and new ones are always hybrid. Existing objects are
  upgraded by use: a member's `join` or server start republishes its `MemberKey`, the
  founder's next membership change publishes a hybrid manifest, and `provision` rewrites a
  wrap that lacks a hybrid signature. `doctor` reports each kind that is still classical.
- `provision` rewrites a wrap that already holds a key (a `/v2` wrap, one only lacking
  the hybrid signature, or one sealed to keys other than the member's commitment: another
  X25519 key, or no or another ML-KEM-768 key, so a re-key that only adds ML-KEM upgrades
  the older epochs too) only when the epoch's key check, published before the run, matches
  the key it would seal; otherwise it keeps the wrap and warns, naming which of the two
  cases it was, so a machine holding a wrong key for an epoch cannot replace the team's key
  in a member's wrap. A check published in the same run is never the evidence: `provision`
  publishes the founder's checks after the wrap pass.
- Without `founder_pq_fingerprint`, the hybrid signatures do not stop an attacker who can
  forge sr25519 from publishing a classical manifest under the founder's address. Pin it on
  every machine once `doctor` shows the live manifest is hybrid. Pinning it earlier makes
  the team read as having no member list.
- Member commitments are trust on first use: a member key published by a bucket writer
  before the founder lists that member is committed as is. Compare fingerprints before
  listing a member.
- **The founder ends the transition with `provision --retire-classical`.** It publishes the
  manifest in format 4: the format-3 layout under the domain tag
  `hippius-memory-manifest/v4`, always with a hybrid signature. From then on every reader,
  pinned or not, refuses a key wrap with no ML-DSA signature by a key the manifest names, and
  every `/v2` wrap, and no later manifest can undo that. The command first checks that every
  wrap a listed member or the founder uses has that signature, that the recovery key was named
  with its ML-DSA key, and that no unsigned rekey is in progress; otherwise it changes nothing.
  Releases up to 0.14.0 cannot read format 4: they keep the last manifest they
  verified and say that they may need an upgrade. Until the founder runs it, a reader without
  `founder_pq_fingerprint` accepts a wrap that only sr25519 signs.

**Retiring old epochs (`admin rekey`).** A rekey moves every note to a fresh epoch whose wraps
are all hybrid, then deletes the older epochs from the bucket. Ops sign `key_epoch` and the
ciphertext `cid`, and a reader requires a note body's author to be the signer of the winning
content op, so moving a note needs a new signed op: a `Reseal` op (signed-bytes tag 7; the
bytes of every earlier op kind are unchanged). It names the `Remember`/`Edit` op whose
plaintext it seals again (`of`, that op's hash) and the team manifest version it was made
under (`under_manifest`), and carries the new `object_key`, `cid` and `key_epoch`.
Convergence applies a re-seal only to the note's winning content version, so a re-seal of a
superseded version never rolls a note back; the note keeps its author, Lamport and
lifecycle, a re-seal is not an edit, and it never brings back a forgotten note. Among the
accepted re-seals of a version the one under the newest epoch wins; at the same epoch the
author's own re-seal outranks a founder's, then the same total order as edits decides. A
re-seal under an older epoch than the content op's own is ignored.

- **Who may re-seal.** The content op's own author, always. Each member's process re-seals
  its own notes after its warmup on every start, and `hippius-mem admin reseal` does it on
  demand. For a note whose author is **not in the live member list**, the founder (or its
  trusted recovery key) may re-seal it, signing as itself under the live manifest's version.
  **This is the one place a reader trusts the founder about a note's content**: the founder
  holds the epoch key, reads the plaintext and seals it again, and nothing but the founder's
  honesty says the bytes are unchanged. A reader accepts such a re-seal only when the
  manifest version it names is in the reader's own verified manifest chain, the signer is
  that version's founder key or trusted recovery key, and that version does **not** list the
  note's author. So the founder vouches only for notes of authors who were absent at the
  time, never for a member's. Whether the author is a member now does not matter: a re-seal
  keeps applying after the author is added back, and after a founder recovery (the old
  founder's re-seals are kept by the membership filter for that reason, and still checked
  against the version they name). `history` reports it (`resealed_by`,
  `resealed_by_founder`).
- **Who may start or finish a rekey.** The target and the finished mark are signed by the
  founder or the trusted recovery key, with sr25519 and ML-DSA-65; the ML-DSA key must be the
  one the live manifest names for that signer. Records from releases up to 0.14.0 have only
  the sr25519 signature. They are accepted, pinned reader or not, up to the highest epoch the
  manifest records (one older than format 3 records none, so there any epoch counts), so
  someone who can forge sr25519 and write the bucket can still mark a rekey to an existing
  epoch as finished. That stops members from re-sealing notes and `provision` from wrapping
  older epochs; it reveals nothing. `provision --retire-classical` ends it: it signs the
  records of a finished rekey again, after checking that no wrap of an older epoch
  contradicts them, and readers then ignore every record without ML-DSA. The check sees only
  the wraps the bucket serves: whoever hides the older ones during that run can still have a
  false mark signed.
- **Re-checks under the write lock.** A process re-seals a note only after taking its
  author's in-process and cross-process write locks and reading the op-log again: a note
  another process of the same author (several MCP servers starting together) already moved
  is skipped, and so is a note redacted since the pass began, so a re-seal never writes a
  new copy of redacted content. After the append it reads once more and deletes its new copy
  if a `redact` from another machine landed meanwhile.
- **The rekey target** is a founder-signed object (`{team}/_rekey/{epoch:020}`, domain
  `hippius-memory-rekey/v1`) naming the epoch every note must reach. A reader trusts it only
  when the live manifest authorizes its signer to provision wraps (the founder or the trusted
  recovery key) and accepts its ML-DSA signature, or its lack of one, as described above; the
  highest such target wins. While the newest target is unfinished,
  `admin rekey` resumes it, even after a `remove` or `rotate` moved the current epoch on; it
  rotates only when there is no unfinished target.
- **The finished mark** (`{team}/_rekey/{epoch:020}.finished`, the same record signed under
  domain `hippius-memory-rekey-finished/v1` and trusted the same way) is written by
  `--finish --confirm` once every delete succeeded. Only epochs below a finished target are
  retired: `provision` never wraps them again, and while a rekey is unfinished provisioning
  is unchanged. Once the newest target is finished, a process's start-up re-seal pass reads
  only the manifest and `_rekey/`, not the op-log.
- **Forgotten notes are re-sealed too**, so `forget` keeps the content for the audit trail
  as it does today. Redacted notes have no content left and are skipped.
- **Finishing.** `admin rekey --finish` refuses while any note, in the member view or in the
  unfiltered view (notes of removed authors included), is still under an older epoch, and
  refuses when a note's current ciphertext does not open under its epoch. Then, with
  `--confirm`, it deletes the older epochs' note blobs, the checkpoints that hold anything
  sealed under an older epoch, the older epochs' key shares and key checks, and last their
  wraps (`_keys/{epoch}/...`), after checking again that no note moved back, and writes the
  finished mark. Each step is idempotent, so a run that stops part way is finished by
  running it again.
- **Limits.** Deleting the wraps removes the old epochs' keys from the bucket for every
  member at once. It does not reach copies: a bucket copy, a member's local blob or
  checkpoint cache, or an epoch key a member holds directly (`team_key_hex` from an old
  invite) keeps whatever it held. A member process on a release without `Reseal` skips the
  op and then treats the re-sealing author's later ops as an unverifiable chain, so every
  member must run 0.10.0 or later before the founder starts a rekey. A member that never starts
  a process holds up `--finish`; it shows in `--status`, and removing that member from the
  roster lets the founder re-seal its notes. An op written under an old epoch by a process
  that has not loaded the new epoch's key after `--finish` started is refused by every
  process that has (`EpochSuperseded`); the re-check before the wraps are deleted catches
  one that lands anyway. `--finish` deletes the note blobs that verified ops of older epochs
  name; a blob no verified op names (an orphan from a failed write, or one named only by a
  quarantined op) is left for `gc` or `admin quarantine`. A re-seal changes a note's version
  (its `cid`), so an `edit` holding the version from before the re-seal gets a conflict and
  retries. The lock re-check covers processes on one machine; two machines of one author
  that re-seal at the same moment can both write a re-seal of a note, which is harmless (one
  wins, the other copy is deleted with the next rekey's finish).

**A rotation never strands its founder (claim-first rotation order).** The founder reads a
rotated epoch only from a wrap addressed to its own member key, and nobody else may wrap one
to it. `rotate_key` enforces a claim-first order and never deletes any wrap:

1. Before any write, it resolves the roster strictly, checks rotator authorization, selects
   the new epoch, generates the new key, seals all wraps, splits out the founder's own wrap
   (refusing with `FounderHasNoMemberKey` if absent), and checks in memory that the founder's
   wrap parses, verifies, names this epoch and provisioner, and is accepted under the roster.
2. Immediately before claiming, it resolves the roster again and stops with zero writes if the
   elected chain changed. On an unconfirmed open team with no manifest, it persists the
   confirmed `none` state locally before the claim.
3. **Claim:** it writes the founder's wrap at `{team}/_keys/{epoch}/{founder}` first using
   `put_if_absent` (checking that the slot is empty first when the gateway does not enforce
   create-only writes) and always reads the slot back. Exact bytes confirm the claim (even if
   the write returned `AlreadyExists` or an error). Different content returns `EpochTaken`
   (or `RotationClaimUnknown` if the write reported `Created`), except on a format-3 team,
   where the rotation's own manifest link already records the epoch: there an object no
   reader accepts as the founder's wrap of the epoch is overwritten and read back again, and
   only an accepted founder wrap that is not this one (`EpochTaken`) or a failed read stops
   the claim (see the epoch record above); otherwise a missing slot after an error
   or reported success, or a failed read-back, returns `RotationClaimUnknown` with zero member
   wraps written.
4. **Commit:** as soon as the claim succeeds, `rotate_key` adds the new key to the local ring
   and advances the write epoch before any further await.
5. **Key check and member distribution:** it publishes the epoch's key check best-effort
   (treating `KeyCheckPublished::Refused` — another key's check — as `RotationConflict` before
   writing any member wrap), then distributes member wraps via `provision_wraps` (keeping
   already-accepted wraps so a concurrent `provision` of the same key succeeds cleanly).
   `RotationOutcome.wrapped` lists only the founder and members confirmed to hold an accepted
   wrap (written or kept).
6. **Post-distribution verification:** on every gateway, `rotate_key` reads the founder's slot
   again after distribution and compares exact bytes. On a format-3 team (the rotation's own
   link announced the epoch), an object no reader accepts, or no object, is first written
   back from the key in memory and read again, up to three times; one that still does not
   hold the founder's wrap returns `RotationPartlyDistributed` (`FounderWrapTampered`, with
   the founder listed missing and the next steps). An accepted founder wrap that is not this
   one, any missing or changed slot on a team without such a link, or, on an open team
   (where any member may rotate and claims its own slot), a kept member wrap that
   another signer made, returns
   `RotationConflict` (taking precedence over any distribution failure while preserving it); a
   failed verification read or distribution failure returns `RotationPartlyDistributed` with
   the exact `wrapped` and `missing` sets.

Because S3 has no multi-object transaction, two founder machines running `rotate` at the same
time on a gateway that does not enforce create-only writes can still conflict; the claim
read-back, key-check check, and post-distribution read detect such conflicts where possible
rather than preventing them. All founder commands must run on one administering machine.
The admin lock (a confirmed roster) is what prevents it. Without the lock, on a gateway
that does not enforce create-only writes, the worst case of two machines rotating at once
is a full interleave: both find the manifest version slot empty, both write their link,
and both read back their own bytes. Both then key the same recorded epoch with different
keys and race the one founder claim slot: the existing split-key race above, where the
key-check check stops one machine at distribution and notes written under the losing key
stay unreadable to holders of the other until the next rotation (both keys go to the same
member list, so nothing leaks). In addition, the machine whose link the bucket did not keep
holds its own copy of that version (the same member list, other signature bytes) as the
applied manifest and in its saved membership marker, which keep the copy already trusted at
a version, until a later version replaces it; if that machine then confirms a roster or
refuses the bucket's history, `hippius-mem admin roster reset --yes` clears its local roster
state. A rotation afterwards puts every member on one key.

The CLI's `rotate` and `remove` derive the founder's member identity from `author_seed_hex`
(or `HIPPIUS_MEM_MNEMONIC` when set) and publish the founder's member key first when it is
missing. An epoch an older release minted without the founder is repaired by a key share
(`admin share-epoch-keys`): a member seals to the founder the AEAD key of its own
founder-signed wrap of that epoch, and the founder's `provision` opens that founder-signed
ciphertext with it. The founder trusts no member for the key itself: a share carrying any
other AEAD key fails the Poly1305 tag of the founder's ciphertext, and a share is only ever
used with a wrap the founder or the recovery key signed. A share is its own object, not a
wrap: it carries no provisioner and no signature (the founder trusts it for nothing, so a
sender's signature would prove nothing a reader checks), neither object parses as the other,
and its additional data names its own domain (`hippius-memory-keyshare-v1`), so a share's
sealed box never opens as a wrap of a team key. A share reveals nothing the bucket does not
already guard: it opens only that one wrap, whose key the member already holds, and only the
founder's x25519 secret opens the share.

**Sub-token minting (`console` feature).** Minting a per-developer S3 sub-token is wired
behind the opt-in `console` Cargo feature. The founder authenticates as the bucket owner
with the hippius-console API token (`Authorization: Token …`), which console accounts
created by email or social sign-in need, because the backend generates them and the user
holds no mnemonic. A wallet-created account may instead give its mnemonic: hippius-mem
derives the ETH and sr25519 keys, runs the api.hippius.com challenge/verify flow, and
uses the session token it returns. Before signing, the challenge message is checked to
be short sign-in text: an empty or oversized message, one with control characters, or a
32-byte message (the size of a hash) that is not all printable ASCII is never signed. The check cannot confirm the
wording, which is the console's. Either way one `POST /api/objectstore/sub-tokens/`
mints a bucket-scoped, read+write sub-token. The API token and mnemonic are read only
from a file, an environment variable or a hidden prompt (never argv), held in zeroizing
buffers, and never written to config, logs or error messages. Either credential grants
full access to the console account, so the API token is used for the one mint call and
dropped, and both are only sent to the default console URL or a loopback mock: a
different `HIPPIUS_MEM_CONSOLE_URL` is refused unless
`HIPPIUS_MEM_ALLOW_CUSTOM_CONSOLE_URL=1`, and plain `http` is refused off loopback even
then. The console client follows no redirects, gives up on a call after 60 seconds, and
refuses an answer larger than 64 KiB. Off by default so neither the library nor CI pulls
the HTTP/ETH stack; minting needs a network and one of those credentials.

**An invite token reaches the whole bucket; the join deadline is not a credential
expiry.** `invite` and `team invite` ask the console for a sub-token limited to the team's
prefix (`allowed_prefixes = ["<team>/"]`). That limit is a request: the current gateway
does not enforce it, and the console client has no call to read a minted token's scope
back, so treat every invite token as able to read, write, list and delete the whole
bucket. The sub-token becomes the joiner's own credential when they join (nothing mints
a new one later), so by default no expiry is sent to the console: an expiry there would
cut the member off on that date. `--token-expires <days>d` (at most 365) does send one
(`expires_at`, an RFC 3339 UTC time); the member then loses access to the bucket at
that time. A new invite does not restore it: `join` refuses a profile that already
exists, and joining afresh would make a new author key the founder must add again. The
founder instead mints a replacement with `hippius-mem mint-token --bucket <bucket> --out
<file>` and sends the file over a secure channel; the member replaces `access_key_id`
and `secret` in the team's profile in `hippius-mem.toml` with its values (keeping
`author_seed_hex`), deletes the file and runs `hippius-mem doctor`, and the founder
revokes the expired sub-token. A console that rejects
the fields fails the invite with a hint. The founder's own token (`team create`) and
`mint-token` are not scoped.

`--expires` (default 14 days; `<days>d`, at most 365, or `never`) is only a join
deadline: it is written into the invite as `expires_at`, and `join` refuses an invite
whose deadline has passed by the joiner's clock. The invite is not signed and the
check uses the joiner's clock, so this is advisory: it stops a stale invite used by
mistake, not a forged one, and the sub-token keeps working until it is revoked in
Hippius Console. `team members` shows each pending invite's age, join deadline and any
credential expiry so you can revoke the stale ones.

**Compare the invite's safety code over a second channel.** An invite is not signed:
whoever can change it on the way (a chat or mail account, a shared folder) can swap the
pinned founder, the post-quantum fingerprint or the gateway, and the joiner would then
trust their manifest or send its credentials to their gateway. Every path that makes or
adopts an invite (`invite`, `team invite`, `join`, `team join`, the `setup` join paths
and the dashboard's invite and join) prints one notice: a 24-digit safety code, then
the values it covers (team, bucket, gateway, founder address, post-quantum fingerprint,
access key id, join deadline, credential expiry, maximum epoch). The code is BLAKE3 over
a versioned domain tag and each value with its length, cut to about 80 bits; the two
ends read it to each other over a channel the invite did not travel, and compare the
full values only when it differs. Compare all 24 digits: each group of four carries
only about 13 bits, so a forged invite can be ground to match the first two groups in
seconds, while matching all six takes about 2^80 attempts. A release before 0.14.0
prints no safety code, so when the founder or the joiner runs an older binary there is
no code to compare: compare the full values instead, or upgrade both ends first.
Characters that could hide a difference (control, format, bidirectional and other
non-ASCII characters) are shown escaped (`\u{...}`). `invite` refuses a profile that
pins no founder unless `--allow-unpinned` is passed (the dashboard has no such
override), and the notice warns when an invite pins no founder or no post-quantum
fingerprint.

**`team create` refuses a bucket that already holds a team of that name.** It lists
the team's marker prefixes (`_manifest/`, `_memberkeys/`, `_keys/`, `_keycheck/`,
`_heads/`, `_anchors/`, `_snapshots/`, then `_oplog/` last, so a team made by an older
release that has only an op-log is caught too), stops at the first populated one, and
refuses. For a new team each listing is one empty page. Anyone with write access to the bucket can place
such an object and so block a name; if no team of that name should exist, the founder
picks another `--name` and checks who holds write access to the bucket.

**Importing from claude-mem.** `import claude-mem` keeps out observations that look
like they hold a secret (access key ids, bare 40-character S3 secrets, `sk-` keys,
JWTs, Bearer tokens, private key blocks, recovery phrases, and similar markers, matched
case-insensitively). A recovery phrase is recognised as 12, 15, 18, 21 or 24 words from
the English BIP-39 wordlist that pass the checksum, at either end of a run of wordlist
words, so a phrase written next to ordinary list words ("old seed phrase ...", "use ...
for the test account") is found. Missed: phrases in other languages' lists, a phrase
with wordlist words on both sides, one written with commas between its words, and one
with a mistyped word. This is a heuristic: it
prints each skipped id with the reason, never the text, so a false positive can be
checked and imported by hand, and a secret it does not recognise is imported. The
ledger of imported tags is kept per vault, keyed by the normalised gateway URL (case,
default port and trailing slash do not matter), bucket and team. A ledger written for
another vault, or one that cannot be read, stops the import instead of being ignored,
because ignoring it would let notes deleted from the team come back;
`--ledger-vault-ok` accepts the ledger of the same vault under another identity: a trial
vault moved to a bucket by `upgrade` (the refusal names this case), or a gateway or
directory spelled another way. Moving the ledger aside is only for a different vault
that never received those imports: it makes the import forget them, so in the same
vault notes deleted since would come back.

</details>

## Retrieval honesty

Whether a vector leg runs at all depends on the build, and the difference is worth
stating plainly. **Semantic is the default in a model build; the lean build ranks
keyword-only.**

> [!TIP]
> **Semantic (the default when the model is compiled in).** Build with `--features
> embeddings` and `FastEmbedder` runs — `bge-small-en-v1.5` (384-dim) through local
> ONNX Runtime — and `semantic_embeddings` defaults to on, so paraphrases match without
> a second flag. The model (a one-time ~130 MB download; the leaner `minilm`
> alternative is ~90 MB) lands in fastembed's cache on first use;
> embedding then happens **in-process**, so no note text or query is sent to any
> external API — the encryption and "works without an external service" properties
> hold. Set `semantic_embeddings = false` to force the lexical fallback.

**Lexical (the zero-dependency fallback).** Without the feature there is **no vector leg
at all**: the fallback `HashEmbedder` — a deterministic 64-dimension bag-of-tokens FNV-1a
hash embedder — reports `contributes_semantic_leg() == false`, and the ranker scores on
the keyword leg alone (the share of the query's content words a note covers, weighted
by rarity; function words such as "the" and "for" are ignored in a query unless they
are all it holds). That is deliberate, not a gap: hashing tokens into 64
buckets makes two *disjoint* texts collide into a spurious non-zero cosine, so running that
vector leg would only readmit unrelated notes the exact keyword leg already ranks
precisely. (The same reasoning switches the near-duplicate gate to token-set Jaccard on
this build, rather than trusting a hashed cosine.) So a paraphrase that shares **no**
content words with a stored summary scores zero in the only leg that runs and is dropped at
that leg's exact `0.0` floor — it does not "match weakly", and the reason is the missing token
overlap, not a dissimilarity between hash vectors. It needs no model and no download,
which is exactly why the ONNX stack stays an opt-in, `dep:`-gated Cargo feature (the
same discipline as `chain` and `console`) rather than a forced dependency — lean
builds, CI, and air-gapped setups get a working store with zero extra weight.

**How much you give up, measured.** The numbers below are a measured snapshot, not
CI-pinned: the test that produces them is `#[ignore]`d (it downloads the model, so it
runs nightly, not on PRs) and asserts only the *direction* — semantic at least as good
as lexical — so re-run it before quoting the magnitudes as current.
`hippius-mem-core/tests/integration/retrieval_quality.rs` runs the
same labelled corpus (11 note summaries, 8 paraphrase queries) through BOTH shipped builds
via `recall`, each applying its own production floor — the lean build keyword-only above
the lexical leg's exact `0.0`, the model build bge-small's `0.51` fused with that same
keyword leg. Measured 2026-11-18: the lean build returns **6 of 8** labelled targets (two
queries share only function words with their target, which the keyword leg ignores) and
all 6 land in its top 5; the model build returns and ranks in its top 5 **8 of 8**. The
summed target rank is **24** for lexical against **4** for the model. One caveat on
reading those numbers: on 11 notes the right note has little to compete with, so it is on
a real, larger corpus that a worse rank turns into the right note falling outside the
window `k` returns. `hippius-mem eval` measures that on your own vault (see
[Reference § Operating model](REFERENCE.md#operating-model)).

**How the two legs combine, and what a score means.** Each leg yields a value in
`[0, 1]`: the keyword leg the rarity-weighted share of the query a note covers, the
semantic leg how far the cosine clears the model's floor. A query word no note contains
weighs as the rarest possible term, so one common word cannot carry a query. They fuse as
`1 - (1 - 0.8 * keyword)(1 - semantic)`, so either leg alone can carry a note and
agreement scores higher; the `0.8` leaves the semantic leg room to order notes that all
contain every query word. Recency and reuse then scale that relevance, damped (raised to the power
`0.25`) so they reorder notes of similar relevance: among notes of the same age, the
largest reuse boost cannot reorder two whose relevance differs by more than 1.32x. A
fresh, never-reused note covering the whole query scores `0.8` on the keyword leg alone
and up to `1.0` when the model agrees, so scores compare across queries. A match whose
relevance is under the build's threshold (`0.40` with the model, `0.20` keyword-only) is **weak**: `recall` returns every strong match and at most three
weak ones, each marked `weak: true`. The weak ones are kept because bge-small places a
distant paraphrase only just above its floor, where a large vault's best unrelated note
also sits, so no cut-off separates them; dropping everything under `0.35` lost 3 of the 8
labelled paraphrases.

**Identifiers.** The keyword leg compares whole words, case ignored, so on its own
`WrappedKey` is the one word `wrappedkey`. The index also files a note under the words
inside each identifier (`wrapped` and `key`), split at the capitals; they count towards the
note's length like its other words. A query that names an identifier matches a note that
has only its words: the words share 0.9 of the identifier's weight, so a note that has the
identifier itself scores what it did before and ranks first. The duplicate check and
`garden` still compare whole words.

**What the keyword leg reads, and what a teammate can steer.** A note's keyword leg
reads its summary and its tags. A query word found in the summary counts in full. One
found only in a tag counts 0.35 for ranking and 0.6 for deciding whether the match is
strong, and a note's tag-only words together never weigh more than 8 of them: a note
with more has each counted for proportionally less. So a query naming a note's tags
always returns it as a strong match on both builds (relevance 0.48 for strength with no
semantic evidence), but hidden tags rank below a summary the reader can see: a note
whose tags name every word of a query, with 4 or with 16 targeted words, ranks below
one whose summary covers half of it. Every match of a note is also diluted by its
length: past 64 words (its summary's distinct words, those inside its identifiers
included, plus at most 8 tag-only words) each
match counts for less, by BM25's length normalisation (`b = 0.5`) against that fixed
pivot rather than the vault's mean, so a note's score does not move when teammates write
longer notes. A keyword-rich honest summary (this team's run 20 to 50 distinct words)
keeps every match whole; a 100-word vocabulary dump keeps 0.78 of each, one of 128
words two thirds. Path tags (`path:<glob>`, read by path-scoped notes) are not indexed
for keywords at all. The semantic leg embeds the summary only. A keyword-only build
computes and stores no vectors: it never reads them, so a snapshot it writes carries
none and a model build re-embeds those notes when it loads it.

What remains:

- **A few targeted tags.** Up to 8 tag-only words count fully, so a note is returned as
  a strong match for a query naming words its summary never states, and tags are not
  shown in `recall` results (`get` shows them). It ranks below any note whose summary
  covers more than 35% of the query's weight.
- **Many notes.** The allowance and the length dilution are per note. A teammate who
  writes many short notes, each naming a few targeted words, covers as many queries as
  notes. The near-duplicate gate compares summaries, so varied summaries pass it. Each
  such note is signed by its author and visible to `history`.
- **A visible summary.** A summary that states the query's words is a full match;
  length normalisation only dilutes a long one, and only mildly (a 512-character summary
  holds about 80 words). This is by design: the summary is what recall shows, so the
  reader sees why it matched.
- **Calibration.** The strong-match thresholds were measured on a live vault before the
  length normalisation; summaries over 64 words now score slightly lower, so re-measure
  with `hippius-mem eval` before moving a threshold.

**The model files are content-pinned, not revision-pinned.** Each model's five files
(the ONNX graph, the tokenizer and its three configuration files) are pinned in the
binary by SHA-256, and a cached file is checked before anything reads it. fastembed
always downloads the Hugging Face repository's `main`, so the pins do not choose a
revision: if the repository owner changes any of the five files upstream, every
download from then on is refused until hippius-mem ships new pins, and the error says
so (deleting the cache does not help; `semantic_embeddings = false` ranks by keywords
meanwhile). A cached file that differs from its pin is refused with an error naming
it, not replaced. A cached file is read only if it is a regular file under a size limit
(256 MiB for the ONNX graph, 16 MiB for the others). One gap remains: on a first
download fastembed builds an ONNX Runtime session from the downloaded graph before the
check can run, so a tampered download is parsed once (and then refused). A download
endpoint set with `HF_ENDPOINT` must be `https://`; it is a trust input, and fastembed
sends it the user's Hugging Face token (`HF_TOKEN`, or the token `huggingface-cli login`
saved) when there is one. The cache is `HF_HOME` or `FASTEMBED_CACHE_DIR` when set, else
`hippius-mem/fastembed` under `$XDG_CACHE_HOME` or `~/.cache`, which is created `0700`
and narrowed to `0700` when an earlier release left it open. That path is not used when
it is a symbolic link, not a directory, or owned by another user (whoever could plant
one could point it at another of the user's directories, or race the first download to
have a graph of their choosing parsed once); with no private path at all, the process
does not use a shared temporary directory either. In each case it ranks keyword-only,
warns in the log, and every `recall` carries a `semantic_unavailable` warning naming why.

Measured on a live 6,899-note vault (2026-11-18, `eval --sample 150`). With the model, a
sentence from a note's body recalled that note first for 26% of notes and inside the
default 12-pointer window for 60%, against 8% and 44% for the rank-fusion ranking this
replaced; 12 off-topic queries returned 36 pointers, every one marked weak, down from
144 unmarked. Keyword-only, the same figures are 22% and 56%, and the off-topic queries
returned 34 pointers of which 1 counted as strong. The keyword-only threshold sits where
the two distributions overlap, so 16 of the 84 found notes came back marked weak. Two
summaries that both contain every query word tie on the keyword leg whatever their
length; only the model orders them.

**Model and floor are configurable, and calibrated from data.** `embedding_model`
selects `bge-small` (default) or `minilm`; `relevance_floor` overrides the minimum
cosine for a match. The defaults are not guessed — `hippius-mem-core/examples/calibrate.rs` embeds real
note summaries against paraphrase queries and prints the cosine distribution plus each
model's `recall@floor`, which is how the per-model floors and the default model were set
(MiniLM separates cleanly near `0.25` but drops more paraphrases below it; bge-small
compresses into a high band needing `~0.51` with its query-instruction prefix, yet
clears the floor on every probe query, so it ships as the default). The example lives
in `hippius-mem-core/examples/calibrate.rs`;
run it (the `-p` is required from the workspace root) with
`cargo run -p hippius-mem-core --release --example calibrate --features embeddings`.

> [!WARNING]
> **It is not magic.** On the calibration probe the default `bge-small` cleared its
> floor on every paraphrase — including the near-synonym "scrambled" vs "encrypted" that
> the leaner `MiniLM` drops far below its floor (cosine `0.11`). bge pays for that recall
> with a compressed cosine band: the right note clears the floor but is not always ranked
> first, so `recall` returns a wider window for the calling agent to re-rank. The edge
> that remains is real — a probe is not a proof, and jargon or very distant synonyms the
> model never learned can still fall below the floor — so the floor stays a per-model,
> tunable recall-vs-noise dial (`relevance_floor`), not a correctness switch. We'd rather
> show you the edge than hide it.

The `Embedder` trait is the seam that makes this clean — the fusion, recency, and
pointer-not-body logic are identical for both legs, and the index is rebuildable, so
changing embedder or floor is a configuration choice, not a migration. Still deferred:
a disk-backed ANN (LanceDB) for scale beyond an in-memory index.

