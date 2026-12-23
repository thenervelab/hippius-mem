# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.15.0] - 2026-12-23

Recall can be filtered and finds identifiers by their words, large teams sync several times
faster, failed tool calls carry a code an agent can act on, and the founder can end the
transition to post-quantum signatures. It also fixes a batch of findings from an outside
evaluation of 0.14.0.

### Upgrading

From 0.14.0, machines can upgrade in any order. From an older release, read the 0.14.0
notes first. The full steps are in `docs/TEAMS.md`, "Upgrade the team to 0.15.0".

- Run `hippius-mem install --agent <client>` for each client you use, then reconnect it
  (`/mcp` in Claude Code). An open session keeps the old tools until then.
- Hermes: the plugin is a copy that the update does not change. Run
  `hippius-mem install --agent hermes` with the `--hermes-*` flags you used before, then
  restart Hermes.
- Run `hippius-mem doctor`. If it says your member key has no ML-KEM-768 key, run
  `hippius-mem join` and tell the founder. You get no new team key until then.
- Founder: upgrade every machine that holds the founder seed before you start a rekey.
- Do not run `provision --retire-classical` until every machine of every member runs 0.15.0
  or later. It cannot be undone, and older machines miss every membership change after it.
- If you installed with the release's own `hippius-mem-installer.sh`, the binary moves from
  `$CARGO_HOME/bin` to `~/.local/bin`. Run `~/.local/bin/hippius-mem install --agent <client>`,
  then remove the old copy.
- A script that replaces a personal taste profile with `set` must now pass `expected_version`.

### Added

- **`doctor` warns when the Hermes plugin is not the one this release ships.** Updating the
  binary does not update the plugin, and nothing said so.

- `recall` and `brief` accept a request `_meta` field, `hippius-mem/syncWaitMs`, for a
  client that needs an answer sooner than the server would stop waiting on a sync. The
  shared daemon and the stdio proxy honour it too. (#218)
- **`edit` can change a note's `note_type`**, for example to promote a `context`
  note to a `decision`.
- `recall` can filter by `note_type`, `tags`, `author` and update date (`updated_since`,
  `updated_until`), and each result now carries its `note_type`. The command line has
  `--type`, `--tag`, `--author`, `--since` and `--until` (#227).
- `get` accepts `ids` to fetch up to 20 notes in one call. An id that cannot be read does
  not fail the others, and ids left out for size or time are listed. `hippius-mem get` with
  several ids then exits with an error after printing what it read (#227).
- `taste` with action `list` returns `vault_read_only`, which is `true` when another process
  held the write role of a local vault the last time this session tried for it. A write
  tries again (#227).
- **Anchor records survive a second machine.** Two machines sharing one identity
  could overwrite each other's anchor record and lose its proof. The record is now
  written only if its slot is free, on gateways that enforce that condition.
- **Local state files are not silently overwritten.** Remembered op-log heads and
  taste knowledge written by a newer release, or corrupt, are kept as
  `<file>.unusable` before a new file is started. A file that exists but cannot be
  read is left alone.
- **`install` leaves another home's login service alone.** With `HOME` set
  elsewhere, `install` and `install --uninstall` stopped the service your own home
  had set up, because it has one fixed name.
- **Local service and dashboard.** At most 64 index reads and 64 other tool
  calls run at once per team; more are refused, not started. The dashboard refuses
  repeated `Host` and `Origin` headers. Hooks do not write through a state file
  that is a link, and find notes for a repository whose name starts with `-`.
- A failed MCP tool call now carries a code, such as `conflict` or `near_duplicate`, in
  `structuredContent`. The text is unchanged. The codes are listed in `docs/REFERENCE.md`
  (#232).
- The tool schemas list the allowed values of `rel`, `action`, `scope` and `remember`'s
  `note_type` as enums. The server still accepts them in any case, now for `note_type` and `rel` too (#232).
- `garden` lists pairs of notes that a `contradicts` link joins and that nobody has settled
  yet (#233).
- **`--json` for the read-only commands.** `doctor`, `report`, `gc`, `profile`, `eval`,
  `self-update --check`, `admin quarantine`, `admin roster show` and `admin rekey --status`
  print their result as JSON on stdout. Exit codes and the default output are unchanged.
  `doctor --json` prints its JSON on a failed run too.
  ([#235](https://github.com/thenervelab/hippius-mem/issues/235))
- `hippius-mem provision --retire-classical`: the founder ends the transition to post-quantum
  signatures. Readers then refuse key wraps and rekey records with no ML-DSA signature. It
  retires nothing while a member still depends on one. **Upgrade every member's machine
  first:** releases up to 0.14.0 cannot read the team manifest it publishes (format 4), and
  miss every membership change after it (#236).

### Changed

- **Upgrade docs.** `FOR-AGENTS.md` has one ordered procedure for an agent that is asked to
  upgrade, and says what to do for each error code. `docs/TEAMS.md` has the steps for
  members and the founder.
- The installer no longer asks someone who is joining a team for the team key: it says that
  only the founder's machines hold it.
- **Install docs.** `README.md`, `llms.txt` and `FOR-AGENTS.md` agree: download the
  installer into `~/.cache/hippius-mem` instead of piping it into `sh` or using
  `/tmp`, update with `self-update`, and all 18 clients are listed.
- **Command-line messages.** An error about an unknown argument no longer repeats
  one that may be a secret. `--help` lists `admin repair-lifecycle`, and works for
  commands the build leaves out. `doctor` on a local vault no longer prints blank
  S3 fields or warns about an untrusted bucket. `quickstart` no longer refuses to
  run over `HIPPIUS_MEM_STORAGE`, which nothing reads.
- **The release's own `hippius-mem-installer.sh` installs to `~/.local/bin`**, as
  `scripts/install.sh` does, so `self-update` works on it. It used
  `$CARGO_HOME/bin`. If you installed with it, run
  `~/.local/bin/hippius-mem install --agent <client>` (and `init` in repositories
  whose config names the old path), then remove the old copy: the login service
  and the clients start the binary by its full path. With
  `HIPPIUS_MEM_INSTALL_DIR` set, the binary now lands in that directory itself,
  not in its `bin/`.
- **`scripts/install.sh` stops when a release fails a check.** A checksum that does not match
  or cannot be fetched, or an unsigned release, now ends the install with an error instead
  of building `main` from source after a warning. When there is no prebuilt for the platform,
  it cannot run there, or a sha256 tool is missing, the installer still builds from source, but the latest release's tag
  instead of `main`. Outside a clone it now needs `curl` to find that release. `--from-source` builds `main` on purpose.
  ([#225](https://github.com/thenervelab/hippius-mem/issues/225))
- **Syncs list the op-log in parallel.** A sync that finds a teammate's write lists every op
  key, 1,000 per request. The requests now run up to eight at a time instead of one after
  another: re-syncing a team with 23,000 ops went from about 18 s to 3 to 5 s. Nothing in
  the bucket changes, and every op is still verified.
  ([#231](https://github.com/thenervelab/hippius-mem/issues/231))
- `garden` counts staleness from a note's last change or last reuse. It used to leave out
  every note that was ever reused, however long ago. A note whose last reuse is dated in
  the future still stays off the list, because its real last use is not known (#233).
- **Recall finds an identifier by its words, and the other way round.** `WrappedKey` was one
  word to the keyword search, so "wrapped key" missed a note that only names `WrappedKey`,
  and the other way round. The index now also files a note under the words inside each
  CamelCase identifier. The duplicate check and `garden` are unchanged, and nothing in the
  bucket changes: each machine rebuilds its index. A note whose summary has more than 64
  distinct words may rank slightly lower, because the words inside its identifiers now
  count towards its length. ([#234](https://github.com/thenervelab/hippius-mem/issues/234))

### Fixed

- `provision --retire-v2` publishes missing key checks even when it refuses. Without them,
  running it again on such a team could never succeed. It also no longer says that nothing
  was changed, because its wrap pass may have written wraps.
- Editing a note no longer drops its relations and reinforcement from this machine's
  index until the next sync: a note it supersedes stays demoted, and its own ranking
  boost is kept. (#212)
- Two commands changing the config file at the same time no longer lose each other's
  change. In particular, a failed `team create` takes back only the profile it added; it
  used to restore the whole file, which erased a team joined during its network check,
  including that team's author seed. `upgrade` keeps a team
  joined while the vault was being copied. (#213)
- **`redact` hides a note at once and clears its local copies first.** The note
  stayed in `recall` and `get` while its content was being deleted, and until the
  next sync when that failed. A read or a sync running at the same moment could
  also write the note back to the local cache after the redaction cleared it. A
  failed deletion is still reported and can be retried, and its signed record now
  gets an anchor proof like any other.
- **The local blob cache stays within its size limit in a long-running server.**
  It was only trimmed at startup.
- **A large sync no longer slows other requests.** Embedding runs off the threads
  that serve them, 512 notes at a time. A sync that fails or is cancelled halfway
  keeps the vectors it computed.
- **Several agents starting for the first time together all get the embedding
  model.** They downloaded it at once, and those that waited more than five
  seconds for another download failed with "Failed to retrieve model file". They
  now share one download, or its error, and `brief` gives up after 8 seconds
  instead of holding up the session start.
- Hermes plugin: `redact` takes `expected_version`, so a teammate's note can be
  scrubbed. A slow `refresh` no longer empties the prefetch, stalls the turn or
  piles up threads. The prefetch shows what a note was superseded, duplicated,
  contradicted or refined by. A hung server holds the session start for 30 seconds
  at most, down from 120, and a brief missed then goes out with a later prefetch. (#218)
- `install --agent hermes --hermes-profile` refuses a path, and
  `--hermes-all-profiles` checks every profile before it writes to any. (#218)
- **`self-update` says when a rollback leaves the daemon down,** stops waiting for
  a binary that hangs, and refuses one whose `--version` fails.
- **A personal taste `set` no longer replaces a profile it was not told to.** It
  ignored `create_only`, and overwrote an existing profile without its version. Like
  a team `set`, it now needs `expected_version` to replace or delete one, and a
  personal `append` or `remove` checks that version too when it is given. The
  dashboard's "Add personal profile" button refuses a topic you already have.
- **An `edit` that changes nothing no longer writes a new version.** It made the
  note look recently updated. It now returns `edited: false`, and an `edit` that
  names no field is refused.
- **`doctor --strict` fails when the member-key, legacy-wrap or post-quantum
  checks could not run.** A failed read made them say nothing, so the run passed.
  The same goes for a team manifest that is listed but cannot be fetched.
  `doctor` also says so when storage refuses it because this machine's clock is
  off.
- **`scripts/install.sh` hashes the archive itself.** On macOS, `sha256sum -c` accepts a badly
  formatted `.sha256` file without checking the archive.
  ([#225](https://github.com/thenervelab/hippius-mem/issues/225))
- **Source builds on Intel Macs no longer fail to link.** `scripts/install.sh` leaves the
  embeddings out there, with a warning that recall ranks by keywords only, unless
  `ORT_LIB_PATH` or `ORT_LIB_LOCATION` is set. ([#225](https://github.com/thenervelab/hippius-mem/issues/225))
- Through the shared daemon, a bare stdio session reported an edit conflict as "shared
  hippius-mem daemon answered HTTP 409". It now shows the tool's own message (#232).
- `docs/REFERENCE.md` now lists the flags it was missing, among them `recall --k`,
  `remember --tag` and `--force`, `invite --expires` and `init --uninstall`. A test compares
  the usage texts with it.
  ([#235](https://github.com/thenervelab/hippius-mem/issues/235))

### Security

- The records that start and finish an `admin rekey` now carry an ML-DSA signature too. A
  record without one is ignored when it names an epoch above the ones the team manifest
  (format 3 or later) records (#236).
- Under a team manifest with an ML-DSA signature, a member key with no ML-KEM-768 key gets no
  new wrap. Before, someone with write access to the bucket could strip that key from a
  member's record and get an X25519-only wrap sealed (#236).

## [0.14.0] - 2026-12-14

A minor release hardening every subsystem from the security review: team
manifests move to format 3 with per-epoch key commitments and safer rotation,
op-log reads and daemon connections are bounded, taste governance and audit
reconciliation are tightened against forged or stale state, embedding model
files are SHA-256 pinned, and setup, config, onboarding, hooks, and the
dashboard are hardened against untrusted repository files and race conditions.

### Upgrading

- **Team manifests are now published in format 3, which older releases cannot verify —
  upgrade members first, founder/recovery machines last.**
  A release before this one skips a format-3 manifest ("fails signature/identity
  verification") and keeps the last manifest it verified, so it misses every membership
  change from then on. In particular, **a member still on an older release keeps
  accepting the ops of a member the founder removed in format 3, until that member's
  machine is upgraded.** Upgrade in this order: every member's machines first; then every
  machine that holds the founder seed or the recovery seed, all of them before any of them
  publishes a manifest; the founder publishes last. A founder- or recovery-seed machine
  that was missed and publishes a manifest in the old layout after a format-3 one is
  refused by upgraded readers as a rollback ("published by an older release: upgrade that
  machine") and the format-3 manifest stays live; upgrade that machine and publish again.
  If that machine is left with an unfinished publish of its own, `admin roster restore`
  refuses; run `admin roster reset --yes`, then `admin roster confirm <code>` with the
  code of the live manifest from another founder machine, then publish.
  See [docs/TEAMS.md](docs/TEAMS.md#manifest-format-3-and-the-upgrade-order).
- **`taste accept` and `taste deny` now require the proposal's version.** Pass
  `--expected-version <hex>` on the CLI, `expected_version` on the MCP `taste` tool, or
  `version` on the dashboard `/taste/decide` API; omitting it now returns a bad-input
  error so an owner cannot accidentally approve a proposal rewritten after review.
- **A dashboard tab opened by an earlier release stops working after the upgrade:**
  re-run `hippius-mem dashboard`. API requests now need a key the page receives once,
  with the session, from the one-shot link (see Changed below), and a session ends 12
  hours after launch whatever the activity. A dashboard whose config file exists but
  cannot be loaded now refuses to start, naming the problem, instead of opening the
  setup wizard over it.
- **A `hippius-mem.toml` in the working directory no longer outranks your own config.**
  With a user-global config (or credentials in `HIPPIUS_MEM_*` variables), commands and
  hooks run inside a repository now ignore that repository's `hippius-mem.toml`, and say
  so on one line naming the file. To use such a file on purpose, set
  `HIPPIUS_MEM_CONFIG` to it. `serve` never reads a working-directory file. On a machine
  with no config of its own the file is still used, and a line names it.
- **CI that commits a non-secret `hippius-mem.toml` and passes secrets in the
  environment must now name the file.** With `HIPPIUS_MEM_ACCESS_KEY_ID`, `_SECRET`,
  `_TEAM_KEY_HEX`, `_AUTHOR_SEED_HEX` or `_MNEMONIC` set, the repository's file is no
  longer read, so the load fails on a missing `bucket` (the warning names the skipped
  file). Set `HIPPIUS_MEM_CONFIG=<path to the committed file>` in that job.
- **A config file must be a regular file you or root own.** One owned by another
  non-root user (a service account's file, say) is refused: copy it to a file you own
  (`chmod 600`), or have root take ownership. A container running as root with your
  config bind-mounted is refused the same way: run it as your uid or copy the config
  in. One you own that other users can read or write still loads, with a warning.
- **A config kept at a custom path is still invisible to hooks and bare commands**, which
  only see `HIPPIUS_MEM_CONFIG` from your shell: export it in your shell profile.
  `doctor` now warns when the installed daemon pins a config file that may not be the
  one your shell resolves.
- **Environment-only setups keep their manifest anti-rollback marker beside the
  user-global config path (when that directory exists), no longer in the working
  directory.** The marker an older
  release wrote in a working directory is not carried over, so the first run after
  upgrading has none, as on a fresh machine.
- **Config values that used to be accepted are now refused:** a blank `founder_ss58` or
  `founder_pq_fingerprint` written in the file (remove the line to leave the team
  unpinned; a blank environment variable is ignored), and two `[[teams]]` profiles with
  the same name, compared without case. A blank `HIPPIUS_MEM_CONFIG` is now unset
  everywhere, including for the daemon's bearer-token file.
- **Boolean environment switches take only known values.** `HIPPIUS_MEM_REQUIRE_SIGNED_ANCHORS`,
  `HIPPIUS_MEM_AUTO_INIT` and `HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT` turn on only for
  `1`/`true`/`yes`/`on`; any other non-off value is ignored with a warning instead of
  turning the switch on.
- **`doctor` changes.** It names the config file it loaded, masks `access_key_id`, warns
  about a non-default `s3_endpoint` and about token and state paths other users can
  reach, writes its probe under `<team>/_doctor/` (a leftover probe no longer blocks
  `upgrade`), reports a check that could not run as `WARN: could not run` instead of
  passing it silently, still runs the team checks when the Hermes check fails, and
  gains `--strict` to fail on security findings and skipped checks. Anyone with write
  access to the bucket can make `--strict` fail, since it reports what the bucket
  holds; a rolled-back head counts only when it is another author's and a second read
  still shows it. Its watermark update and op-log warnings now follow `reconcile`'s membership
  split: a removed member's or unlisted key's evidence is a `NOTE:` line (removed members
  keep head watermarks so re-add rollback is caught; unlisted keys never set or move a
  head watermark on a team with a readable manifest history).
- **A format-3 manifest no longer cuts off `/v2` key wraps on its own.** Readers keep
  opening `/v2` wraps (the format releases up to 0.9.1 wrote) until the founder runs
  `hippius-mem provision --retire-v2`. That command first rewrites what it can, then
  checks that no current member or the founder still holds a `/v2` wrap and that the
  founder's own current-format wraps open every epoch; when either fails it lists what is
  left and changes nothing. Only epochs something authenticated vouches for are checked
  (the founder's own keys, and wraps a reader accepts, `/v2` included), so an object
  planted in the bucket cannot block it. Retirement is recorded in the founder-signed
  manifest and cannot be undone by a later manifest; right after it the command runs
  another wrap pass, so a member whose `/v2` wrap was hidden during the check gets a
  current-format wrap at once.
- **`provision` rewrites an older-format wrap only on proof it holds the same key.** A
  `/v2` wrap, or one lacking only the hybrid signature, is rewritten only when the epoch's
  key check, published before this run, matches the key the founder holds; otherwise it is
  kept with a warning naming the epoch. `provision` publishes missing key checks after its
  wrap pass, so on a team without checks the first run publishes them and the next run
  rewrites.
- **A member's new encryption keys need the founder's acceptance.** The manifest commits
  to each member's encryption keys. No wrap is sealed to a member key that carries other
  keys, by `provision`, `rotate`, `recover`, `provision --rotate-recovery` or
  `admin share-epoch-keys`. A member who re-keys (`join --replace-key`) signs which
  commitment the new keys replace, with a counter that only goes up; `provision` lists each
  such re-key with the committed and the new key fingerprints, and moves the commitment
  only when the founder passes `--accept-rekey <ss58>` after comparing the fingerprints
  with the member; the wrap pass that follows rewrites the member's existing wraps to the
  accepted keys, each only on key-check proof (run `rotate` too if the old keys may be
  compromised). `doctor` shows the committed fingerprint in its report, and it and
  session start on the member's machine warn when the manifest commits the member to keys
  that machine does not hold. A member whose re-key counter would reach its maximum is
  refused with a clear error instead of re-keying. A release before this
  one cannot verify a member key carrying a re-key statement, so the founder must be on
  this release to provision a member who re-keyed.
- **The manifest records which version introduced each key epoch.** A format-3 manifest
  now signs, for each team-key epoch, the manifest version that introduced it, or
  "unknown" for epochs that existed before the team's first format-3 manifest. Team
  creation records epoch 0, `recover` records the epoch it mints, and `rotate` (also the
  rotation inside `remove`) now publishes a manifest of its own, with the same members,
  recording its new epoch, before it writes any key; so each rotation adds one manifest
  version. No other publish records an epoch. A later manifest that changes, drops or
  adds an entry it did not introduce is refused as a rollback, and two founder machines
  rotating at once end with one manifest chain: the second refuses with a roster conflict
  and writes no key. A rotation that stopped after its manifest and before any key write
  is finished by running `rotate` again, which mints the next epoch. Once its manifest
  is published, a rotation replaces any object in the founder's key slot for that epoch
  that is not a wrap the founder signed, so a bucket writer (such as the member being
  removed, before its sub-token is revoked) cannot block the rotation by filling that
  slot, or by writing it again and again; a founder-signed wrap there is kept and stops the
  rotation, whose rerun mints the next epoch. At its end the rotation also writes the
  founder's own copy of the new key back if something replaced it, so the founder's other
  sessions can open the epoch; if a writer keeps replacing it, `rotate` says the removal is
  effective and to revoke that writer's sub-token and rotate again.
- **`provision` upgrades a member's X25519-only wraps once the manifest commits to the
  member's ML-KEM key,** like any wrap sealed to keys the commitment no longer names, on
  key-check proof.
- **A member key put back from before an accepted re-key is repaired by the member.**
  Session start on the member's machine republishes the record the manifest commits to,
  and the founder's next `provision` restores the member's wraps to those keys. It never
  republishes over a pending re-key (one the member made on another machine), and a
  machine that cannot write warns about it once, not at every session start.
- **Removing a member now asks what happens to what they hid.** When a member being
  removed is the only one whose `forget` or `redact` hides some notes, `remove`,
  `team remove-member`, `rotate --members`, `publish-membership` and the dashboard's
  remove call list those notes and refuse, changing nothing, until you choose:
  `--carry-lifecycle` keeps them hidden under your signature (`--exclude-note <mem_id>`
  leaves one out) and `--no-carry` lets them come back. Scripts that remove members must
  pass one of the two. Until now a removal always let them come back. Publishing the
  first manifest of an open team (`publish-membership`, `team add-member --close-team`)
  treats every author it leaves out the same way. The dashboard's remove and add calls
  accept `carry_lifecycle` and `exclude_notes`. The dashboard's **Remove** button lists
  those notes first and lets you carry them (untick one to let it come back) or, after
  a confirmation, carry none, then shows each note it could not carry with its `repair-lifecycle` command and
  the sub-tokens that may be the member's. When it cannot read the list it offers a
  retry, and removing anyway sends no choice, so the removal reads the list itself and
  refuses (409) if any note would come back. Its "publish first manifest" box has no such
  control: an add there that needs the choice is refused with the list, and is done from
  the command line.
- **A member removed by an earlier release may have left notes they redacted readable:**
  by every member where the ciphertext is still in the bucket, and on machines that
  cached them otherwise. Run `hippius-mem admin repair-lifecycle --member
  <ss58>` to list what their `forget` and `redact` hid, and carry each note you have
  checked with `--note <mem_id>`.
- **Mixed versions show some notes differently until everyone upgrades.** A note whose
  body names an author other than the member who signed it is no longer shown by this
  release; an older binary still shows it. An older binary also keeps showing, from its
  cache, a note a since-removed member redacted, and can put it back into the checkpoints
  it uploads, until a member who stays carries the redaction. The op log itself converges
  the same on both.
- **`remember` and `edit` refuse more invisible characters** in a summary or tag,
  including the text presentation selector U+FE0E that pasted symbols often carry and the
  Hangul fillers U+3164 and U+FFA0. The error names the field and the code point
  (`U+XXXX`). An `edit` that keeps an older note's summary or tags unchanged is still
  accepted.
- **`import claude-mem` now reads only the current repository's project and asks
  before writing.** Without `--project` it imports the project of the repository it runs
  in, and refuses outside one; `--all-projects` restores the old every-project default.
  It prints a per-project count and asks for confirmation; scripts must pass `--yes`.
  Observations that look like they hold a key or credential are skipped and their ids
  printed with the reason (access keys, bare S3 secrets, `sk-` keys, JWTs, `Authorization`-header tokens,
  English BIP-39 recovery phrases, matched case-insensitively; a heuristic, so check each skipped id).
  When nothing matches, the projects present are listed. `--limit` now counts new observations after already-imported ones are skipped
  (it used to select the newest N before that, so incremental runs imported nothing), and
  a symbolic link given as the database is refused. The per-vault ledger of imported
  notes now refuses an import when it was written for another vault or cannot be read,
  instead of being ignored and overwritten (which let deleted notes come back);
  `--ledger-vault-ok` accepts the ledger of the same vault under another identity (a
  trial moved to a bucket by `upgrade`, or a respelled gateway), and the
  gateway URL is normalised (case, default port, trailing slash) for the ledger key.
- **`invite` and `team invite` refuse a profile that pins no founder** unless
  `--allow-unpinned` is passed (the dashboard's invite button has no such override), and
  request a sub-token limited to the team's prefix. The current gateway may not enforce
  that limit: treat an invite token as reaching the whole bucket. If your console rejects
  the field, the invite fails with a hint.
- **A recovery phrase is no longer sent to a custom `HIPPIUS_MEM_CONSOLE_URL`** without
  `HIPPIUS_MEM_ALLOW_CUSTOM_CONSOLE_URL=1`, as the API token already was, and plain
  `http` console URLs are refused off loopback.

- **`redact` over MCP needs the note's `version` unless you wrote every version of
  it.** An agent must pass `expected_version` with the `version` its `get` returned
  for any note another member wrote or edited (an edit of a teammate's note does not
  make it the agent's own); without it, or when the note changed since, the call is
  refused and says to `get` the note again. While any author's chain is quarantined the
  version is always required. This stops a blind or stale redaction, not a determined
  one: set `mcp_redact = false` to keep agents from redacting. The `hippius-mem redact`
  command is unchanged.
- **The daemon's token file must be private.** `serve`, the stdio proxy and the `call`,
  `path-notes`, `taste` and `brief` commands refuse a token file readable by group or
  others, owned by another user, that is not a regular file (a symlink), or that does
  not hold 32 lowercase hex characters. A token file written by `install` passes; one
  copied or created by hand may need `chmod 600`, or delete it and run `hippius-mem
  install` to mint a new one. Until then the daemon does not start, and its user
  service keeps retrying it.
- **The daemon refuses requests without a loopback `Host`, and requests from web
  pages.** A request with no `Host` header, or with an `Origin` that is not an
  `http(s)` loopback page, is answered `403`. The hippius-mem commands send a loopback
  `Host` and no `Origin`, and requests without an `Origin` are unaffected; an MCP
  client that sent a non-loopback `Origin` (none we know of does) would be refused.

### Added

- The dashboard's invite form takes the join deadline (default 14 days, or never) and,
  only when ticked, an expiry for the credential itself, and shows both, the key prefix
  the sub-token was requested for, and the safety code as six groups to compare.
- Invites carry a join deadline (`expires_at`, 14 days by default, `--expires
  <days>d|never`); `join` refuses an invite past it by the joiner's clock. It is advisory
  (the invite is unsigned) and is not sent to the console: the sub-token, which becomes
  the member's credential, does not expire. Older releases ignore the field.
- `--token-expires <days>d` on `invite` and `team invite` asks the console to expire the
  sub-token. The member then loses bucket access at that time; a new invite does not restore it
  (the founder mints a replacement with `mint-token` and the member replaces
  `access_key_id` and `secret` in the team's profile, as the help text describes).
- `invite`, `team invite`, `join`, `team join`, the `setup` join paths and the
  dashboard's invite and join print an invite safety code (24 digits, BLAKE3 over the
  trust values) followed by the values it covers (team, bucket, gateway, founder address,
  post-quantum fingerprint, access key id, join deadline, credential expiry, maximum
  epoch) to compare over a second channel (all 24 digits must match), warn when an invite pins no founder or no post-quantum fingerprint, and show
  invisible or bidirectional characters escaped. Earlier releases print no code, so a
  founder and joiner on different releases compare the full values instead. `--json`
  output gains `safety_code` (`team invite --out --json` also adds `join_by` and
  `credential_expires_at`).
- `team members` shows each pending invite's age, join deadline and credential expiry.
- `team remove-member` lists every sub-token that may belong to the removed member
  (`revocation_candidates` in `--json`).
- `team create` refuses a bucket that already holds objects of a team under the team's
  name (manifest, member keys, team keys, heads, anchors, snapshots or op-log). Anyone with write access to the bucket can cause this; pick
  another `--name` if no such team should exist.
- A failed `quickstart` removes what it wrote to the vault and state directories, and a
  rerun refused by an earlier vault's leftovers names the exact files to move (your
  personal taste is kept).
- `mcp_redact` in the config (default `true`): `false` takes the `redact` tool off the
  MCP surface of the stdio server, the daemon and the stdio proxy, which each refuse a
  call to it by name. The daemon reads it when it starts: restart it after a change.
- `hippius-mem provision --accept-rekey <ss58>` (repeatable) accepts a member's new
  encryption keys after comparing fingerprints; `hippius-mem provision --retire-v2` stops
  every reader from opening `/v2` key wraps once it is proven safe.
- `hippius-mem admin repair-lifecycle --member <ss58> [--note <mem_id>]...`: lists the
  notes a removed member's `forget` and `redact` would hide again (a dry run without
  `--note`) and re-issues only the notes you name.
- `--carry-lifecycle`, `--exclude-note <mem_id>` and `--no-carry` on `remove`,
  `team remove-member`, `rotate --members`, `publish-membership` and
  `team add-member --close-team`. A hide that cannot be carried is reported, the
  membership change is still published and the command's remaining steps still run
  (rotation, the sub-token reminder, label clearing; `--json` and the dashboard's answer
  list the notes in `failed_carries`), and then the command exits non-zero naming the
  `repair-lifecycle` command for each such note. When the list of hides cannot be read,
  nothing is carried or published; `--no-carry` needs no list.
- `hippius-mem gc` reports how many notes have versions stored under more than one
  repository.

### Changed

- **The dashboard's session is harder to borrow.** Every `/api/*` request needs, beside
  the session cookie, an API key the page receives once in the answer to the one-shot
  link; browsers send `127.0.0.1` cookies to every local port, so the cookie alone no
  longer opens the API. The browser is opened on a private page that forwards to the
  link, so its token is no longer on the opener's command line, and the terminal names
  that page in case the system opened it in another app; on Linux the page goes in a
  short-lived directory in your home directory instead of `/tmp`, which snap browsers
  cannot read. Ctrl-C removes it, and the next start removes one a killed dashboard left
  behind. After Ctrl-C it waits at most 10 seconds for requests still running, and a
  second Ctrl-C stops it at once. An unused link expires after 10 minutes, and a used one presented again by
  a browser without the session ends the session (logged as an error, and explained in
  the answer, since that browser may be yours). Sessions also end 12 hours after launch. The
  listener has the `serve` daemon's connection limits, so connections that never
  present the session cannot hold it.
- **Dashboard reliability.** A vault whose bucket is slow no longer holds up every other
  vault's requests, and a vault's first sync answers from what is indexed after 20
  seconds while it carries on. A trial-vault upgrade keeps other requests from binding
  the vault from before it mints the sub-token until the migration ends (they answer
  409). A taste save waits up to 2 seconds for the vault's writer lock instead of
  answering 409 at once: on macOS a lock released a moment earlier can still look held
  while another thread of the process is starting a program. Management and taste
  failures answer 500 (502 when the bucket failed, 409 on a conflict or a removal that
  needs a choice, 403 for an owner-only taste action) instead of 400, which is now kept
  for bad input. Status, agent wiring, `init`, config reloads and member label reads and
  writes run off the request threads. A vault's first sync keeps the vault registered as
  in use until it finishes, so an upgrade waits for it. Browsing
  and filtering a vault's notes no longer asks the server again; only a search does.
- **The dashboard's Taste tab** lists no team taste, rather than every member's, when
  the owner cannot be read (as the `taste` tool does), loads profiles a few at a time,
  and names proposers and authors by this machine's labels with the full address on
  hover. A taste write through the `serve` daemon is refused when the daemon is there
  but does not answer properly, instead of being written directly beside it. This
  includes a process that fails the daemon's token check, which may be an older `serve`
  of yours: any local process holding the daemon's port can therefore block dashboard
  taste writes (it never receives the token). The refusal says how to repair it: stop
  that process, or run the daemon on another port (`serve --port <n>`) and start the
  dashboard with `HIPPIUS_MEM_DAEMON_PORT=<n>`.
- **The dashboard checks member addresses** typed for add, label and remove: a typo or
  an address of another network is refused before anything runs. Secret-bearing
  requests are read into buffers wiped when they drop, and the invite token is answered
  from one; a malformed request is answered with where it failed, never its text.
- `team join` prints its result before wiring agents, so a wiring failure no longer hides
  that the join happened.
- `quickstart` no longer suggests deleting an existing config (it may hold the only copy
  of a team key), and refuses a vault directory or per-team state left by an earlier
  vault of the same name.
- `mint-token --out` checks the output file before minting, and `mint-token --out` and
  `join` remove a partly written file on failure.
- The console client follows no redirects, times out after 60 seconds, refuses answers
  over 64 KiB and checks a sign-in challenge before signing it.
- **Hooks run from any directory.** The hook commands in `.claude/settings.json` are now
  `"${CLAUDE_PROJECT_DIR:-.}"/.claude/hooks/<name>.sh`, so a host that starts a hook
  outside the repository still runs this repository's hook instead of none (or another
  directory's). Existing registrations are rewritten at the next session start; a
  command you edited is left alone. Only the command and matcher strings change, each
  on its own (one written with `\/` escapes is migrated too, and the same path used
  elsewhere in the file is left alone): the rest of the file keeps its bytes, key order
  and formatting, and anything that cannot be migrated in place is warned about once,
  not at every session start. **Each repository's
  committed `.claude/settings.json` therefore shows as modified once, after the first
  session start on the new release: commit it.** A registration an older release's
  `init` adds again is folded back into one at the next session start (that one case
  rewrites the file whole, as the older `init` already did); only an entry that
  repeats one of ours field for field under the same matcher is folded, so a
  registration you added under another matcher stays. The edit gate now also
  covers `NotebookEdit`, and a path outside the repository that links into it is gated
  as its target.
- **The mandates block carries a revision.** `CLAUDE.md` and `AGENTS.md` blocks gain a
  `<!-- hippius-mem:revision N sha256:<digest> -->` line, and an older binary no longer
  replaces a newer block. The digest covers the block's mandates text and catches
  accidental edits only: a block whose text does not match its line is treated as
  edited and replaced, and `init` says so on stderr (as it does when it leaves a block
  claiming a newer revision, or a committed block, alone). It is not a signature:
  whoever commits the file can write a matching line over any text, so a kept block
  is only as trustworthy as the file's committer, and `--allow-overwrite-tracked`
  restores this binary's block. Markers count only on a line of
  their own, outside a code fence that is closed; a fence left open does not hide the
  block. Installed 0.13.0 binaries predate the revision line and keep rewriting
  uncommitted blocks to their own text at every session start until each machine
  upgrades.
- **`init --uninstall` stays uninstalled.** It writes `.hippius-mem/no-auto-init`, which
  `auto_init` honours, and reads `.claude/settings.json` before removing anything. A
  `CLAUDE.md`/`AGENTS.md` is deleted only when `init` recorded creating it (in
  `.hippius-mem/created-by-init`) and nothing but the heading it wrote is left.
- **Hook state is bounded.** Session start deletes per-session hook files older than
  seven days, and compaction also clears the partial taste-check marker. The hooks key
  a session on its id, or on its transcript path when the host sends no id; a host that
  sends neither no longer shares one recall token across sessions (the edit gate does
  not apply there and says so), and the Stop hooks skip it rather than nudge at every
  stop.
- **One refresh per session start.** The repository refresh (blocks, hook upgrade,
  state pruning) runs once per session start from whichever of the session-start hooks
  arrives first, claimed under `.hippius-mem/cache/session-refresh` for the same
  session identity the hooks use (the session id, else the transcript path); editing
  or silencing one hook's script no longer switches it off. A host that sends neither
  gets the refresh from every session-start hook (a repeat is harmless).
- **Seed checkpoint.** It lists only `CLAUDE.md`, `AGENTS.md` and this repository's own
  personal `MEMORY.md`, a git worktree honours the main checkout's dismissal (found from
  git's worktree back-link, with no minimum git version), and the dismissal command
  quotes its path and always names this checkout's own cache.
- **Hermes.** `install --agent hermes` reads a `memory:` mapping at whatever indentation
  it uses, refuses a scalar `memory:` value, ignores a trailing comment, checks
  everything (including links) before writing, and writes nothing when it refuses. A
  Hermes profile directory (or `~/.hermes`) that is a symbolic link is now refused:
  replace it with a directory, or pass the real one with `--hermes-home`. The
  plugin forwards only the tools it offers, frames every recall it injects as untrusted
  data, and bounds a prefetch to 5 seconds.
- **Setup refuses links out of the repository.** `init`, the hooks and session start no
  longer read, copy or write through a symbolic link (to a directory or a file) that
  leaves the repository: `CLAUDE.md`, `AGENTS.md`, `.gitignore`, `.mcp.json`,
  `.claude/settings.json`, `.agents/hooks.json` and the hook scripts. A link that stays
  inside the repository still works. `auto_init` refuses any linked file. Uninstall
  removes our entry from every `mcpServers` object in `.mcp.json`, and edits only that
  entry's bytes.
- **JSONC edits follow the parser.** With a duplicated key, the editor now changes the
  last copy (the one that takes effect) and uninstall removes every copy.
- **Repository names match without regard to case when notes are read.** `recall`,
  `brief`, path notes and taste treat `Widget` and `widget` as one repository. Stored
  notes are not rewritten. `remember` warns (`repo_case_mismatch`) when the name it
  writes under differs only in case from one already in use. A taste write (`append`,
  `set`, `remove`, a proposal and its accept or deny) under another case of a
  repository's name updates the existing profile under its own spelling instead of
  creating a second one. A team that already has two profiles of one topic under
  spellings that differ only by case (written by an earlier release) sees only the
  newest, with a `taste_case_variants` warning in `taste` `get`, `list` and
  `consolidate` naming the others; the next write to that profile merges every rule of
  the others into it, under the newest one's spelling, and retires them. A member's
  direct taste write under another spelling is compared with the existing profile, so
  only the rules it adds wait for the owner.
- **A repository named `global` is not a session default.** `global` in `repo` always
  means team-wide, so when the repository a session starts in is named `global` (in any
  case), the stdio server, the stdio proxy and the CLI use no default repository:
  `recall`, `brief` and `remember` without `repo` are refused with the reason, and the
  handshake says so once. The CLI's `recall` and `remember` refuse with the reason and
  ask for `--repo`, and `taste import` in such a checkout needs `--repo` instead of
  importing the repository's rules as team-wide taste. An explicit `repo: "global"`
  still means team-wide.
- **Concurrent reads share one sync.** A read that arrives while another read's sync is
  running waits for that sync (within the same bound) instead of answering from the
  index as it was before it.
- **Edits keep the fields they did not name.** An `edit` that changes some fields is
  applied to the version it read, and retried once if the note changed meanwhile, so it
  no longer writes back an older value of a field another machine just changed.
  `forget`, `link` and `redact` sync teammates' latest ops first (best effort), and
  `link` refuses a target note this machine does not know.
- **`remember` and `edit` check a summary before embedding it,** so a refused summary
  no longer costs an embedding.
- **The daemon survives clients that go away and stops cleanly.** A tool call over MCP
  runs to the end when its client disconnects. On shutdown the daemon closes its MCP
  sessions and waits up to 10 seconds for the calls they started, and a restart on macOS
  waits up to 25 seconds for the old daemon, retrying the start once. The daemon raises
  its open-file limit toward the hard limit when it starts (a launchd agent starts at
  256) and sizes its connection limits from it. Connections that have not sent this
  user's token are few and short-lived (the oldest is closed for a newer one; each
  request's headers must arrive promptly; when descriptors run out, the older half is
  closed and accepting goes on), so they cannot keep agents out or exhaust the daemon's
  files; a connection that sent the token may wait 10 minutes between requests. Nothing
  times out a running tool call, a response being written or a streamed response until
  it ends. The stdio proxy now exits with status 1 when its session ended on a transport
  error.
- **The stdio proxy waits for a daemon that is still starting** (up to 20 seconds)
  instead of falling back to a standalone server at once, and stops on a signal even
  while it is waiting. The daemon client asks for the token proof and makes its call on
  one connection; when the daemon closes that connection before the call is sent (as it
  may during a flood of connections without the token), it retries once on a new one. A
  connection the daemon proves at the moment it chooses one to close is never closed.
- **`hippius-mem self-update` restarts the daemon only when it is this user's,** proven
  by its token, not when any daemon answers `/health`. A daemon that answers without
  proving the token (an older one, or one started with another token file) is left
  running and named, with the command to restart it. When the port is held by a daemon
  that does not prove the token, `serve` says it may still be shutting down.
- **The daemon's log stays private, and is bounded when the daemon starts.**
  `install` creates `serve.err.log` with mode 0600; a starting daemon whose stderr is
  that file makes it private and empties it once it is past 8 MiB (a long-running
  daemon's log still grows until its next start). Control characters, line and
  paragraph separators, bidirectional controls and backslashes in a logged value are
  written escaped (`\n`, `\u{202e}`, `\\`).
- `status` and the dashboard strip credentials from every shape of remote URL (a
  password containing `/`, `?` or `#`, one whose user and password read like
  `host:port`, a host without a dot) and drop its query string and fragment, without
  touching an `@` in the last path segment (`repo@v1.2`, `repo@v1`).
- On a filesystem without hard links, a new bearer-token file is published by renaming a
  complete private file into place, so a crash cannot leave a partial token the daemon
  refuses; any other failure to create it is reported instead of retried another way.
  A staged token file left by a mint that crashed is removed at the next mint, and the
  directory is synced once the new token file is in place.
- A guarded manifest publish is create-only where the gateway enforces it, so a manifest
  another machine published in the meantime is reported as a conflict instead of being
  overwritten.
- Reads of wraps, key shares, member keys and key checks stop at 64 KiB.
- `admin roster restore` replaces a confirmed manifest whose hybrid signature was stripped
  with the signed original; the confirmed-chain check reports such a copy as a missing
  manifest instead of a conflict.
- **Edit order on teams whose clock was stuck.** On a team where an earlier
  version's clock had reached its maximum, the edits made while it was stuck
  are now ordered by each author's own history instead of by time, so a note
  two people edited during that period may show a different version after the
  upgrade. Check such notes with `history`. New writes are ordered normally
  again, with nothing to run. On such a team `reconcile` keeps reporting a
  head regression for each author, as it did while the team was stuck, until
  the team's `head-watermarks.json` state file is deleted.
- **`reconcile` reports two new lists, neither of which affects `ok`.**
  `lamport_outliers` names ops whose signed position differs from the one
  readers use. `lamport_jumps` is a best-effort hint: it names, by author,
  members' ops that pushed the team's clock far ahead of anything else in the
  log. After such a jump, until every writer has caught up, a later edit can
  rank below an earlier one its writer had already seen. An empty list does
  not show that nobody did this: a second member, or the team's own later
  writes, hide it. A listed author is a suspect, not proof: an honest writer
  is listed when an op it followed was deleted, so check the report's other
  lists and the notes' `history` before removing anyone. Once a member is
  removed, every running process stops counting their ops at its next sync.
  Versions before this one order the ops `lamport_outliers` lists
  differently, so mixed versions can show different versions of the notes
  those ops touch.
- **A write can fail with "retry" while the bucket's listing lags.** When
  another process of the same identity wrote two or more ops since this one
  last looked (or one op, through a version before this one), a write checks
  those ops in the bucket's listing and, if the listing does not show them
  yet, fails with an error saying to retry rather than risk splitting the
  author's history. Retrying once the listing catches up succeeds.
- A synced note dated more than five minutes in the future sorts last in the brief,
  path notes and recall recency instead of first; one up to five minutes ahead counts
  as now.
- The encrypted blob cache and the state directories are owner-only (`0700`); existing
  ones owned by you are tightened on first use, and others are left alone with a
  warning. The cache is kept under 2 GiB per team, oldest entries first, checked at most
  once an hour.
- `sync` restores only a checkpoint that claims no more than the op log it has just
  verified, and tries a bounded number of candidates.
- `redact` deletes a note's ciphertext under every repository prefix, and evicts cached
  versions written by a member since removed.
- A synced summary or tag enters the index as one clean line, and a note whose body
  names an author other than its signer is not indexed.
- A member list given to `publish-membership` or `rotate --members` may leave the
  founder out, as before: the manifest always lists the founder.
- `hippius-mem taste check` includes untracked files only on macOS, Linux
  x86_64 and Linux aarch64; on any other platform the review packet names
  them without showing their content.

### Removed

- `hippius-mem-core`: the public `fold_taste_duplicates` function (and its
  re-export from the crate root). Nothing in either crate used it;
  `fold_taste_duplicate_records` does the same over the exact versions a
  caller resolved.

### Mixed versions

- A machine on an earlier release does not see membership changes published in manifest
  format 3 (so it keeps accepting a removed member's ops until upgraded), and cannot verify
  a member key re-keyed by this release. A founder- or recovery-seed machine on an earlier
  release that publishes after a format-3 manifest is refused as a rollback.
- A second now names the proposer whose version it seconds
  (`seconds: <id> <proposer>`). An older binary does not read that line as a
  second, so an older owner sees each second as a separate duplicate
  proposal; accepting one of them is idempotent.
- A decision now decides only the version by the proposer its `proposer:`
  line names. A note an older binary decided after a third member had
  rewritten it therefore shows that rewrite as pending again after the
  upgrade.

## [0.13.0] - 2026-12-09

A minor release. A project's hooks now follow the installed binary, so
`hippius-mem init` is run once per project and not again after each release,
and the session-start brief is answered by the running daemon, so it arrives
on teams whose memory is too large to open in the time the hook allows.

### Upgrading

- **Restart the daemon after installing** (`hippius-mem self-update` and the
  installer do). The session-start brief comes from the daemon's new `/brief`
  route; a daemon still running the old binary does not have it, and `brief`
  then opens the store itself as before.
- **Nothing to run in your projects.** A project provisioned by 0.12.0 or
  earlier replaces its hook scripts with shims by itself the next time a
  session starts there. Commit the change it
  makes to `.claude/hooks/` (and to `.claude/settings.json` when it adds the
  taste-check hook) once per project.
- **Hook scripts you edited are left alone** and keep running as they are, so
  they no longer follow the binary. `hippius-mem doctor --offline` names them;
  `hippius-mem init` replaces them with shims.
- **Teammates need this release before they pull the shims.** On an older
  binary a shim does nothing, so the recall gate and the other hooks are off
  for that teammate; the session-start shim tells their agent to have them
  upgrade.

### Changed

- **A project's hooks now follow the installed binary.** `hippius-mem init`
  writes a small shim per hook into `.claude/hooks/` instead of the full
  script. The shim runs the hook that ships inside the binary
  (`hippius-mem hook run <name>`), so installing a newer hippius-mem upgrades
  the hooks of every project at once, and `init` is needed once per project,
  not after every release. File names and `settings.json` registrations are
  unchanged, so Grok, Cursor and Antigravity wiring keeps working.
- **A session start brings its project up to the binary.** Before it runs, a
  session-start hook refreshes the project's mandates blocks (as a server boot
  does for its launch repository, which the shared HTTP daemon never has),
  replaces unedited full hook scripts from 0.12.0 or earlier with shims, and
  installs hooks the release added since the set the project was offered. A
  script or shim someone edited is never rewritten, and a hook someone removed
  stays removed.
- The canonical hook scripts moved from `.claude/hooks/` to
  `hippius-mem/assets/hooks/`.

- The installer's closing message says `hippius-mem init` is run once per
  project, and that a project provisioned before needs nothing.

### Added

- `hippius-mem hook run|supports|list`, the commands the shims call.
- `brief --port <n>` and `--token-file <path>`, to name the daemon to ask, as
  `path-notes` has.

### Fixed

- **The session-start brief was never injected on a large team.** The hook
  gives `hippius-mem brief` 8 seconds, and the command opened the store
  itself on every session start: a model load and a sync of the whole op-log,
  about 19 seconds on a 16,000-op team. `brief` now asks the running daemon
  (a new bearer-protected `GET /brief` route), which renders from the index it
  already holds. The daemon waits about 2 seconds for teammates' newest notes
  and 1.5 seconds for the owner-signed taste view, then answers with what it
  has while both finish in the background. With no daemon to ask, `brief`
  opens the store itself as before.

## [0.12.0] - 2026-12-08

A minor release. Coding taste is now governed by the team owner: teammates'
changes become proposals, each person has personal taste, and agents review
their changes against taste before finishing. Releases are signed, and
`hippius-mem self-update` installs them in place. Re-run `hippius-mem init` in
each repository after upgrading.

### Upgrading

- **Re-run `hippius-mem init` in every repository.** This release changes the
  edit hook (`hippius-mem-recall-preflight.sh`) and adds a Stop hook
  (`hippius-mem-taste-check.sh`). Starting the server does not update an
  installed hook script or add a new hook; only `init` does. Until then the
  repository keeps the 0.11.0 hook: taste arrives after the first edit instead
  of before it, subagents are not shown it, and nothing asks for a taste review
  at stop.
- **0.11.0 has no `self-update`.** Upgrade to this release by re-running
  `sh scripts/install.sh`. From 0.12.0 on, `hippius-mem self-update` works; it
  refuses 0.11.0 and earlier because they are unsigned.
- **Only the team owner (the founder key) now changes team taste.** A
  teammate's `taste append`, `remove` or `set` returns `proposed` and changes
  nothing until the owner accepts it (`hippius-mem taste proposals`, then
  `accept <id>` or `deny <id> --reason <text>`, or the Dashboard **Taste**
  tab). Rules teammates wrote into profiles with 0.11.0 stop being delivered
  by upgraded machines and wait in the owner's queue as `direct_write`
  proposals; the owner should review that queue after upgrading. A team with
  no signed member manifest and no pinned founder is unaffected.
- **Mixed versions.** A 0.11.0 client still writes straight into a profile;
  upgraded machines treat that write as a proposal. A 0.11.0 client also still
  reads profiles as last written, so it can show a rule the owner has not
  accepted. Upgrade every machine to get one view.
- **`taste set` on an existing profile now needs `expected_version`**
  (`--expected-version` on the command line, the `version` that `taste get`
  prints). A script that replaces a profile without it gets a conflict.


### Added

- Releases now carry `checksums.txt` and `checksums.txt.sig`: the SHA-256 of
  every archive, signed with ML-DSA-87 (NIST FIPS 204, post-quantum) by the
  project's release key. The `.sha256` next to each archive only shows a
  download is intact; the signature shows the project published it.
  `docs/RELEASING.md` explains how to verify a download by hand, and the
  `self-update` command refuses anything that does not verify.
- `hippius-mem self-update` installs the latest signed release in place of an
  installer install, and only when someone runs it.
  - It checks the ML-DSA-87 signature and the archive's SHA-256 before
    unpacking anything, and refuses unsigned releases (0.11.0 and earlier).
  - It keeps the old binary as `hippius-mem.previous`, restarts the `serve`
    daemon if it was running, and runs `doctor --offline`. A failed restart, or a doctor failure
    the old binary did not have, puts the old binary back.
  - `--check` shows whether an update exists, `--rollback` undoes the last
    one, and `--version` installs a given release.
  - Homebrew and source installs are told the command to run instead.
- An update notice: `status`, `doctor`, `brief` and the dashboard say when a
  newer release is out.
  - The `serve` daemon looks up the latest release at most once a day, with one
    anonymous request to GitHub. It fails quietly when offline.
  - The commands only read the cached result, so they never wait on the network.
  - Agents see the notice at the top of `brief` and are told to pass it on, not to
    update unasked.
  - `update_check = false` (or `HIPPIUS_MEM_UPDATE_CHECK=off`) turns it off.
- **Personal coding taste.** Each user has their own taste profiles per team
  profile, kept on their machine (`personal-taste.json` in the team's state
  directory, written atomically under a lock file) and never uploaded or
  shown to teammates. `taste` takes `scope: "personal"` (CLI `--personal`) to
  read and write them; those writes apply instantly for anyone and propose
  nothing. `list` and `get` return `personal_profiles` beside the team
  profiles (`scope: "team"` / `--team-only` leaves them out). A teammate's
  team `append` is proposed to the owner and also saved to their personal
  taste (`saved_personally: true`), so it applies to their own agents at once;
  their team `remove` also drops the personal copy. The edit hook's taste
  block and the session brief add a separately labelled personal block after
  team taste, only in the budget team taste left, without the rules team
  taste already holds. The Dashboard **Taste** tab gains a "Your personal
  taste" card. A personal `append` stores its `rationale` as `(why: …)` and
  replaces a stored reason in place, as team taste does.
- **Owner-governed coding taste.** Only the team owner (the founder key: the
  signed member manifest's founder, else the pinned founder) changes taste
  directly. A teammate's `taste append`, `remove` or `set` files a proposal
  for the owner, with an optional `rationale`, and the result says `proposed`,
  not saved. A teammate proposing the same rule adds a +1 to the pending
  proposal instead of a duplicate. New `taste` actions `proposals`, `accept`
  and `deny` (owner only; `deny` needs a `reason`), on the MCP tool, the CLI
  (`hippius-mem taste proposals|accept|deny`) and the Dashboard **Taste** tab.
- Proposals are `context` notes tagged `taste-proposal:<topic>`, and a
  second is the seconder's own proposal note naming the pending one in a
  `seconds:` line, so the wire format is unchanged: no new note type or op
  kind. Older clients see proposals as ordinary context notes. Reading a
  proposal (a `recall` then `get`, which appends a usage `Reinforce`) is not a
  second.
- A proposal leaves the owner's queue only when its proposer withdraws it or
  the owner decides it. Another member's forget, edit or tag change neither
  hides nor rewrites it (an edit shows as that member's own proposal), and the
  owner can decide a proposal a teammate forgot.
- Accepting a proposal to remove a profile's last rule deletes the profile;
  when a teammate edited or forgot the profile since, the accept is refused
  and no decision is recorded.
- The Dashboard's taste save answers with the tool's proposal result, not a
  profile, when a teammate saves.
- Taste counts only if the owner signed it. Every taste read (`list`, `get`,
  the edit hook, `brief`, the Dashboard) shows owner-signed profiles, so a
  teammate's edit or forget of an owner profile changes no taste. The edit is
  listed as unsanctioned and its rules wait as proposals. A rule an older
  client wrote straight into a profile also waits as a proposal and is not
  lost.
- A team with no owner (no signed member manifest and no pinned founder)
  stays open: every write applies at once, with a `taste_open_team` warning.
- **Why a taste rule exists.** `taste append` takes a one-line `rationale`
  (`--rationale` on the CLI), stored with the rule as
  `- <rule> (why: <reason>)`. The reason rides along on delivery, survives
  `set`, and goes away with its rule on `remove`. It never makes a rule a
  different rule: appending the same rule with a new reason updates the reason
  in place. When the owner accepts a proposal, the proposer's `rationale`
  becomes the rule's.
- **Informative taste summaries.** A profile whose summary nobody chose (the
  old `Coding taste for <topic>` default, or one generated before) gets a
  summary generated from its rules on every write, such as
  `12 rules: Prefer thiserror in libraries; Never unwrap; Use let-else (+9 more)`,
  so the session brief's Taste section says what the rules are. Such a
  profile carries the tag `taste-summary:auto`; passing `summary` explicitly
  removes it, and that summary is then never regenerated.
- **`taste consolidate <topic>`.** A read-only report, for anyone, of
  candidate problems in one profile: exact and near-duplicate rules,
  contradictory rules (`always X` against `never X`, `prefer A over B` against
  `prefer B over A`), empty sections, and its delivery size against the
  edit hook's 1200-token budget, as structured JSON. The agent proposes a
  cleaned body and applies it with `set` and `expected_version`, which stays
  owner-governed. Available on the MCP tool, the CLI and the Dashboard
  **Taste** tab. `taste list` now reports each profile's `estimated_tokens`
  and warns `taste_over_budget` for a profile that does not fit.
- **`hippius-mem taste import`** lifts style rules out of agent instruction
  files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.claude/rules`,
  `.claude/skills/*/SKILL.md`, `.cursor/rules`, `.cursorrules`, Copilot,
  Windsurf/Devin, Cline and Grok rules) into coding taste. It prints a plan
  (table or `--json`) with a guessed topic and confidence per rule and writes
  nothing; `--apply` (optionally with an edited `--plan-file`) sends the
  included rules through `taste append`, so the owner's land and a teammate's
  become proposals. At most `--limit` rules (default 50) per run; the source
  files are never changed, and the hippius-mem mandates block is skipped. A
  rule's own `(why: …)` becomes its rationale; the source file and line are
  shown in the `--apply` output and never stored.
- **`hippius-mem taste check`** prints a review packet: the taste for each
  language among the working tree's changes, and the changed hunks, within a
  token budget. It prints nothing and exits 0 when nothing changed, no taste
  applies or the daemon is down. `--files <list-file>` restricts it to the
  listed files, diffed from `--base` to the working tree (following renames;
  a `--base` that no longer exists falls back to `HEAD` with a note). The
  packet never calls the changes the agent's: run by hand it covers the whole
  working tree and asks for a review; scoped with `--files` it says the files
  may also hold earlier uncommitted changes and asks the agent to fix only its
  own and report the rest.
- **A Stop hook asks for a taste review.** `hippius-mem-taste-check.sh` hands
  the agent `taste check`'s packet once per session that edited files, scoped
  to the files that session edited (main agent and subagents) and diffed from
  the commit it started at: the user's other uncommitted files stay out of it,
  and work the session committed before stopping is still reviewed. The edit
  hook records each allowed in-repo edit and the session's starting commit
  for it (`.hippius-mem/cache/recall-tokens/<session>.edited` / `.base`). It
  fails open (including on a binary without `taste check` or `--files`).
  Re-run `hippius-mem init` to install it.
- **Taste survives a founder recovery.** Taste and proposal decisions signed by
  any founder in a machine's verified manifest chain keep counting, together
  with the current founder's, who can still edit or forget them. A machine
  re-pinned to the new founder cannot verify the old one, so the new owner
  runs `taste` action `adopt` with `founder` set to the old founder's address
  to carry its taste forward everywhere. `taste` action `repudiate` (owner
  only) stops counting anything a former founder signs from then on; both
  write a `taste-founder:<address>` note naming the last op of that key's chain
  that counts. `taste list` shows `former_founders`. On the command line:
  `hippius-mem taste repudiate [--founder <ss58>]` and
  `hippius-mem taste adopt --founder <ss58>`.
- A teammate's `redact` of an owner taste profile is now reported instead of
  the profile silently disappearing: `taste list` returns `redacted` (who
  redacted what) with a `taste_profile_redacted` warning, `/taste-for-file`
  returns `warnings`, and the Dashboard shows both. The owner's next write
  recreates the profile. The content cannot be restored from a local cache:
  sync deletes cached copies of redacted notes on purpose. Only a note the
  process knew was a taste profile (it read or wrote it before the redact) is
  reported, so an ordinary redacted note is never reported as lost taste, at
  the cost of no report after a restart for a profile the process never saw.
  `hippius-mem taste for-file` prints these warnings after the taste block, as
  quoted single lines in their own reference-data block.

### Changed

- The SessionStart seed checkpoint now points style rules at
  `hippius-mem taste import` instead of `remember`.
- `/taste-for-file` says `degraded: true` when the owner-signed view was not
  ready in time and the answer came from the index alone; `hippius-mem taste
  for-file` then exits 76 after printing it, and the edit hook shows it on the
  allowed edit without marking the language shown (at most three such
  answers), so the full taste still arrives. The cached view no longer waits
  for an in-flight write to read the lamport tip. Re-run `hippius-mem init` to
  get the new hook script.
- **Coding taste reaches the agent before the code does.** The edit hook used
  to attach taste to the allow of the first edit in a language, so that edit
  was already written without it. Now the taste rides the recall-gate refusal
  when the edit is refused for want of a recall, and otherwise the first edit
  meeting new taste is refused once with the taste attached and an instruction
  to re-issue it. That is at most one refusal per language per agent, and none
  when no taste applies or the daemon is down, slow or still warming. Re-run
  `hippius-mem init` to get the new hook scripts.
- **Subagents get taste and path notes too.** The hook's "already shown" lists
  are kept per agent, using the `agent_id` Claude Code sends with a subagent's
  tool calls, instead of per session, so a subagent is no longer denied the
  taste its parent was shown. The recall token stays per session.
- **Taste is shown again after a context compaction.** The SessionStart hook
  clears the main agent's lists on `source: "compact"`.
- **An over-budget taste profile keeps its newest rules.** Truncation used to
  cut from the end, where `append` adds rules, so the latest corrections were
  the first dropped. It now drops the oldest rules of each section first,
  keeps the headings of the sections it renders, and still quotes every line.
- **A taste body that could not be loaded is labelled as such.** When a body
  misses the 700 ms load deadline the block says "body unavailable" with the
  note id to `get`, instead of showing the profile's summary as if it were its
  rules. An empty profile is left out of the block.
- **The file-to-language table for coding taste is checked against the edit
  hook's copy.** `language_for_path` now reads two public tables,
  `taste::LANGUAGE_EXTENSIONS` and `taste::LANGUAGE_FILENAMES`, and a test
  fails when the preflight hook's `taste_lang_key` maps any extension, well-known
  file name (`Dockerfile`, `Makefile`, ...) or dotfile differently. Detection
  itself is unchanged.

### Fixed

- **A binary too old for coding taste is now reported instead of silently
  delivering nothing.** When the installed `hippius-mem` predates
  `taste for-file` (before 0.11.0), the edit hook's taste lookups all fail and
  agents got no taste with no sign why. The hook now probes the binary once per
  session (`taste for-file --help`, which needs no daemon) and adds a one-line
  notice to that edit's allow telling the user to upgrade hippius-mem. Re-run
  `hippius-mem init` to get the updated hook. (An unknown subcommand already
  exits non-zero; a test now pins that, since the probe relies on it.)
- **`taste` `set` no longer overwrites a profile blind.** Replacing an existing
  profile now requires `expected_version` (the `version` from `get`;
  `--expected-version` on `hippius-mem taste set`). Without it the call is
  refused as a conflict instead of silently dropping rules a teammate added
  since. Creating a new profile needs no version. The dashboard's Taste tab
  already sends the version it loaded; its direct-write path applies the same
  rule.
- **Taste profiles written as numbered lists or with `###` sub-headings.**
  `taste` `append`, `remove` and the duplicate merge now read a numbered item
  (`1. rule`, `2) rule`) as a rule, so a profile written with `set` in that
  style can have its rules removed and deduplicated. Headings of every level
  bound a section: `append` with a `section` matches a `##` or `###` heading by
  title and places the rule above that heading's first sub-heading, and
  `remove` drops a sub-heading (and a parent heading) left empty. Lines in
  fenced code blocks are still never treated as rules. `consolidate`,
  generated summaries and proposals read rules the same way.
- **A section named `C#` or `F#` is no longer duplicated on every append.** A
  heading's trailing `#` was always stripped, so `## C#` read as `C` and the
  next `append` with `section: "C#"` added another `## C#`. A closing `#` run
  is now dropped only after whitespace (the `CommonMark` rule), for profile
  bodies and for headings `taste import` reads.

## [0.11.0] - 2026-12-08

A minor release. Agents now share coding taste: style corrections become
per-language and per-topic profiles that every teammate's agent sees before it
edits a file of that kind. It also clears two `serde_json` advisories. Re-run
`hippius-mem init` in each repository to get the edit hook that injects taste.

### Added

- **Coding taste profiles.** Per-language (`rust`, `typescript`, `python`, ...)
  and per-topic (`general`, `comments`, `structure`, `naming`, `testing`,
  `errors`, `git`, or any slug) style rules that every agent on the team sees.
  They are team-wide by default; a repository can override them. Stored as
  `convention` notes tagged `taste:<topic>`, so older clients read them as
  ordinary conventions.
  - A new `taste` MCP tool with `list`, `get` (by `topic` or `file_path`),
    `append` (adds a rule, skipping one already there), `remove` (retracts one
    rule by its text) and `set` (replaces the body; `create_only` refuses
    when the profile exists). Writes take `expected_version`.
  - `hippius-mem taste ...` runs the same actions from a command line through
    the `serve` daemon.
  - The edit hook shows the matching language and cross-cutting profiles the
    first time an agent edits a file of that language in a session, quoting
    every line as reference data. Re-run `hippius-mem init` in a repository to
    get the new hook.
  - `brief` has a Taste section, and the dashboard has a **Taste** tab.
  - When two machines create the same profile before syncing, the next write
    merges the other copy's rules and marks it as a duplicate, so no rule is
    lost.
  - The mandates block in `CLAUDE.md` / `AGENTS.md` tells agents to save style
    corrections with `taste`.

### Changed

- `repo: "global"` is now recognised in any capitalisation (`Global`,
  `GLOBAL`) on every tool. A repository literally named `Global` can no longer
  be addressed by that name.
- `POST /call/{tool}` on the `serve` daemon answers `409` instead of `422`
  when a write is refused because its target changed (`expected_version`) or
  already exists (`create_only`). Other failures are still `422`.

### Security

- `serde_json` 1.0.154 -> 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650,
  and both crates now require at least 1.0.157; `cargo deny check` passes
  again.

## [0.10.0] - 2026-12-06

A minor release. Team keys and the trust root get post-quantum protection
(hybrid ML-KEM-768 wraps, hybrid ML-DSA-65 signatures, `admin rekey`), invites
no longer carry the team key, one `serve` daemon now hosts every team profile,
and `status`, `setup` and `team` make onboarding one command. Invites from
older releases are refused and key wraps are written in a new format: read
**Upgrading** before you roll it out.

### Added

- **Mint sub-tokens with the console API token.** `mint-token`, `invite`,
  `team invite`, `team create`, `setup` and the dashboard now sign in to
  api.hippius.com with the bucket owner's hippius-console API token
  (console -> Settings -> API Token) via `--api-token-file <path>` or
  `HIPPIUS_MEM_API_TOKEN`. Accounts created in the console (email or social
  sign-in) have no recovery phrase the user holds, so before this they could
  not mint at all. The recovery phrase (`--mnemonic-file`,
  `HIPPIUS_MEM_MNEMONIC`) still works for wallet-created accounts; the hidden
  prompt and the dashboard field accept either and tell them apart (one string
  vs 12/24 words). `mint-token` gains `--api-token-file` and `--mnemonic-file`
  and now prompts on a terminal instead of requiring the environment variable.
- **Hybrid post-quantum team-key wraps (X25519 + ML-KEM-768).** Each member
  now publishes an ML-KEM-768 key, derived from the same seed, next to its
  x25519 key. Wraps and key shares sealed to a member that has published one
  are hybrid (X-Wing combiner), so opening them needs both keys. Members on
  older releases keep receiving X25519-only wraps. `hippius-mem doctor` reports
  members with no ML-KEM key and the current epoch's X25519-only wraps, and
  `provision --require-hybrid` / `rotate --require-hybrid` refuse to seal an
  X25519-only wrap. See docs/SECURITY.md, "Hybrid post-quantum wraps".
- **`hippius-mem admin rekey`: retire X25519-only epochs.** The founder
  rotates to a fresh epoch whose wraps are all hybrid and publishes it as the
  team's rekey target. Notes move to it through a new `Reseal` op, which seals
  the same content again without counting as an edit: each member's process
  re-seals that member's own notes (live and forgotten) on start, or with
  `hippius-mem admin reseal`, and the founder re-seals the notes of authors no
  longer in the team, marked `resealed_by_founder` in `history`.
  `admin rekey --status` shows what is left by author. `admin rekey --finish`
  refuses while any note is under an older epoch, verifies the new copies, and
  with `--confirm` deletes the older epochs' note blobs, checkpoints, key
  shares, key checks and wraps. This removes the old epochs' keys from the
  bucket for every member; copies taken earlier are not affected. See
  docs/TEAMS.md, "Rekey: retire old epochs".
- **Hybrid post-quantum signatures on the trust root (sr25519 + ML-DSA-65).**
  Team manifests, member keys and team-key wraps carry an ML-DSA-65 signature
  next to the sr25519 one; op-log entries, heads and anchors are unchanged. A
  new `founder_pq_fingerprint` config key (`HIPPIUS_MEM_FOUNDER_PQ_FINGERPRINT`)
  pins the founder's ML-DSA key, so a forged sr25519 signature alone cannot
  change membership or hand out a team key. Manifests record each member's
  ML-DSA fingerprint and wraps are sealed only to a member key signed with it.
  `team create`, invites and `join --bundle` carry the pin; `members` and
  `join` print fingerprints; `doctor` reports classical objects and the
  fingerprint to pin. See docs/SECURITY.md, "Hybrid signatures on the trust
  root".
- **One daemon for every team.** `hippius-mem serve` hosts every configured
  team profile in one process with one ONNX load, keeping each team's vault
  separate. `GET /teams` lists them; `/call/{tool}` and `/path-notes` take
  `?team=<name>`, and `call` / `recall` / `get` / `remember` take `--team` (or
  resolve the team from the current directory). Bare `hippius-mem` (stdio)
  proxies through the daemon for its launch repository's team when the daemon
  proves it holds your token and serves that team: about 13 MB per session
  instead of a full ONNX load. It boots standalone otherwise, or when
  `HIPPIUS_MEM_NO_DAEMON=1` is set.
- **`hippius-mem status`, `setup` and `team`.** `status [--json]` reports
  config, teams, wired agents, the current repository and the next steps, with
  no secrets. `setup` is one entry point: `--web` hands secrets to a loopback
  browser page so a coding agent never sees them, plus `--solo`,
  `--invite <file|->`, `--agent` and `--all-detected`. `team list`, `create`,
  `join`, `invite`, `members`, `add-member`, `remove-member`, `label` and
  `route` group the team commands, all with `--json`; the older top-level
  commands still work. Invites default to a single-line `hmem1:` token, and
  `--out <file>` writes one to a `0600` file instead of stdout.
- **Dashboard Setup and Team tabs.** `hippius-mem dashboard` starts with no
  config file (`--setup`) and has Notes, Team and Setup tabs: join, found a
  team, start solo, upgrade solo to S3, wire coding agents, and manage members
  with human-readable labels.
- **Seven more coding agents.** `install --agent` adds `agy` (Antigravity
  CLI, alias `antigravity-cli`), `opencode`, `claude-desktop`, `cline`, `roo`
  (alias `roo-code`), `amp` and `kiro`, 18 in all; `doctor` inspects each.
  `hippius-mem init` adds the recall gate to Antigravity's
  `.agents/hooks.json`.

### Fixed

- **"One or more buckets not found" now says why.** When a recovery phrase
  signs in as an account that does not own the bucket (a Drive phrase, or
  another wallet's), the error names the account the phrase opened and points
  at the API token. A rejected API token gets its own hint.
- A recovery phrase saved one word per line or capitalized is normalized the
  way hippius-console normalizes it, so it derives the same account.
- A machine with only the Antigravity CLI installed is no longer detected as
  having Gemini CLI.

### Upgrading

- **Founders: run `hippius-mem provision` once after upgrading.** Key wraps
  now sign the team, the recipient and the recipient's encryption key, so
  this release writes them in a new format. Wraps written by 0.9.1 and
  earlier still open, so notes stay readable and a team that rotated its key
  keeps writing under the rotated key, but they are read for a transition
  period only. `provision` on the founder machine rewrites every wrap it holds
  the key for in the new format; `hippius-mem doctor` warns while any wrap
  addressed to a current member is still in the old format. A later release
  stops reading the old format.
- **Move the team to hybrid wraps.** Every member runs this release once
  (`hippius-mem join`, or any session that starts the MCP server) to publish
  their ML-KEM-768 key. When `hippius-mem doctor` no longer lists members
  without one, the founder runs `hippius-mem rotate`: every wrap of the new
  epoch is hybrid. Wraps of earlier epochs stay X25519-only. A member still
  on an older release cannot open a hybrid wrap, so upgrade every machine a
  member uses before that rotation. **Upgrade every founder machine too, and
  do not run `provision` from an older release afterwards:** an older release
  does not recognize a hybrid wrap and rewrites it as an X25519-only one.
- **Restart sessions and re-run `install` to use the shared daemon.** On an
  S3 config with more than one team profile, or an org-routed one, run
  `hippius-mem install --agent <client>` (or `--all-detected`) once: it now
  installs and starts the `serve` user service. Restart it the same way after
  you add or rename a team profile; until then sessions for that profile boot
  standalone.
- **`debug!` and `trace!` logs are compiled out** of every build, so
  `RUST_LOG=debug` shows no more than `info`.
- **Before `admin rekey`, every member runs this release.** A release without
  the `Reseal` op skips it and then stops trusting the re-sealing author's
  later ops.
- **Move the trust root to hybrid signatures.** After every machine runs this
  release, the founder publishes the member list once more (the next
  `team add-member`, or `hippius-mem publish-membership` with every current
  member) and runs `hippius-mem provision`. When `hippius-mem doctor` shows the
  live manifest as hybrid, add the `founder_pq_fingerprint` it prints to every
  machine's profile, after checking it with the founder. Not before: with the
  pin set, a team whose manifests are all classical reads as having no member
  list. After a founder recovery, replace the pin with the new founder's.

### Security

- Key wraps sign their team, recipient and recipient encryption key, so a
  wrap is bound to its slot without opening it. SS58 addresses with a
  non-canonical prefix encoding are refused.
- The console API token is only sent to `https://api.hippius.com` or a
  loopback mock. Any other `HIPPIUS_MEM_CONSOLE_URL` is refused for it unless
  `HIPPIUS_MEM_ALLOW_CUSTOM_CONSOLE_URL=1` is set, so a stray override cannot
  collect a full-access, non-expiring token.
- Every TLS connection, including the embedding-model download and chain RPC,
  now uses aws-lc-rs and offers the X25519MLKEM768 hybrid key exchange first.
  Before, those two could fall back to a provider without ML-KEM.
- The dashboard checks that `Origin` matches its own loopback host and port,
  sends a strict Content-Security-Policy, and zeroizes the secrets in its
  request bodies once they are dropped.

### Changed

- **Invites no longer carry the team key (recipient-first join).** `invite`,
  `team invite`, the dashboard and `setup --web` mint an `hmem1:` token or
  TOML bundle without `team_key_hex`. `join --bundle` publishes the joiner's
  member key and leaves the machine pending (it reads and writes nothing;
  writes say why) until the founder runs `hippius-mem team add-member <ss58>`,
  which wraps the team key to it (a team with no member list publishes one
  first); the joiner loads the key on its next refresh or write. `doctor`
  reports a pending machine. A config with no `team_key_hex` is valid for an
  S3 profile.
- **An invite from an older release is refused**: it carries the team key in
  plaintext. Upgrade the founder machine and send a new invite.
- On a terminal, a recovery phrase taken from `HIPPIUS_MEM_MNEMONIC` is
  confirmed before minting: the prompt names the account it signs in as, Enter
  keeps it, and pasting an API token uses that instead. Refusal hints name the
  credential's source; a 403 no longer tells you to re-copy a valid token, and a
  malformed `HIPPIUS_MEM_API_TOKEN` says how to fall back to the phrase.
- `team create` rejects an empty `--api-token-file` / `--mnemonic-file` as a
  usage error.
- `install` starts the shared `serve` daemon for any S3 config (any number of
  team profiles, catch-all or org-routed), not only a single catch-all profile.
  HTTP-capable clients are still pointed at its URL only on a single catch-all
  profile; the others stay on stdio and proxy through it. A local trial vault
  still gets no daemon.
- Release binaries are smaller: size-optimized, thin LTO and symbols stripped.

## [0.9.1] - 2026-12-01

A patch release focused on recall, sync, and op-log performance, plus three bug
fixes. The bucket format, CLI, and MCP schemas are unchanged.

### Performance

- **26x faster `recall` on 5,000 notes** (2.00 ms -> 76.5 us): added an
  incremental inverted posting index (`term -> notes`), precomputed per-note
  summary/tag/body token sets, pre-normalized embedding norms, and a
  bidirectional pointer graph with `O(1)` incoming-link lookup and top-K
  selection via `select_nth_unstable_by`.
- **~3-4x faster op-log, snapshot, and sync paths**:
  - `oplog_read_all` (-75.4%) and `op_object_count` (-71.9%): eliminated
    per-object allocations and duplicate sorts/scans; stream-parsed NDJSON lines
    directly and decoded base64 with a single-pass table lookup.
  - `snapshot_load` (-70.8%) and `resync_reader` (-65.9%): switched checkpoint
    blobs to a zero-copy compact codec, reused AEAD cipher instances and
    decoded key caches, and replaced `O(N)` linear scans with `HashMap`/`HashSet`
    lookups during sync and reconciliation.
  - `FsBlobStore::list`: replaced recursive `walkdir` allocation overhead with a
    lightweight iterative directory traversal.
  - Reduced redundant clones in `garden` reconciliation and `audit` Merkle batch
    hashing.

### Fixed

- **Mutual `Contradicts` pointer preservation**: editing or removing one side of
  a bidirectional `Contradicts` relationship no longer drops the reverse link
  owned by the other note.
- **`FsBlobStore::list` on non-directory paths**: treat `NotADirectory` the same
  as `NotFound` when listing under a prefix that collides with a regular file.
- **Deterministic index iteration order**: `all_records` and
  `all_records_without_embeddings` now sort by `note_id`, preventing spurious
  checkpoint cache mismatches across hash-map seeds.

## [0.9.0] - 2026-12-01

A minor release. Founder commands check the team roster against a history saved
on the founder's machine, `rotate` writes the founder's wrap first, and the
shared HTTP daemon requires `repo` on more tools. The bucket format does not
change. There are two new local state files, `confirmed-roster.json` and
`admin.lock`.

### Upgrade notes

- **Upgrade every machine and restart every hippius-mem session**, including a
  `serve` daemon. Make sure the path your client starts is the new binary.
- **Run all founder commands on one machine, one at a time**, with a state
  directory that is kept. Do not restore an older copy of that directory.
- **Teams with a published manifest: confirm the roster once on the founder's
  machine.** Run `hippius-mem admin roster show` and check every member, the
  founder and the version. If all of them are right, run
  `hippius-mem admin roster confirm <code>`. Until then, founder commands and
  `admin share-epoch-keys` refuse to run unless `--roster-code` is given. A
  manifest marker from an earlier release does not count.
- **Teams that never published a manifest or rotated their key have nothing to
  confirm**, and notes work as before. `admin roster show` checks only
  manifests and wrapped team keys, so "nothing to confirm" does not mean that
  the bucket has no notes. If your team did publish a manifest or rotate its
  key, do not run founder commands: check the team, bucket, endpoint and
  `founder_ss58` first.
- **Before you publish a first manifest**, check `founder_ss58` on every
  machine and list every author. Notes by an author who is not listed are
  filtered out, including old ones, until the author is listed. Nothing is
  deleted. See docs/TEAMS.md, "Publish the first manifest".
- **Revoke a member's S3 sub-token before you run `remove`.** After `recover`,
  update `founder_ss58` on every machine before running a founder command.
- **If your team used `recover` with 0.8.1 or earlier after rotating its key,
  and has not run `rotate` since**, do this one-time sequence: stop all
  sessions, upgrade the founder machine first, confirm the roster
  (`hippius-mem admin roster show` then `hippius-mem admin roster confirm <code>`),
  run `hippius-mem rotate`, then upgrade and restart the other machines. This
  cannot protect notes that were already saved, and some older notes may stay
  unreadable.
- **`join` refuses to replace a different published member key** unless you
  pass `--replace-key`. `join --bundle` and `upgrade` never replace one.
- **`rotate` and `remove` no longer require `HIPPIUS_MEM_MNEMONIC`.** They use
  `author_seed_hex`, and also the mnemonic when it is set. If your member key
  was published from a mnemonic, keep setting it: without it, `rotate` and
  `remove` refuse before they write anything.
- **On the shared HTTP daemon, `recall` and `brief` require `repo`**, as
  `remember` already did. Pass the repository's name or `"global"`. stdio is
  unchanged.
- **Update the hooks in each provisioned project.** If
  `hippius-mem doctor --offline` warns about the hooks, run `hippius-mem init`
  there and commit the changed files. `init` overwrites hook scripts you
  edited.

### Added

- `admin roster show | confirm | restore | reset`, and `--roster-code` on
  `publish-membership`, `provision`, `rotate`, `remove`, `recover` and
  `admin share-epoch-keys`. `doctor` reports the roster status.
- A per-team lock, so these commands do not run at the same time on one
  machine.
- `recover --force` skips old epochs whose wraps cannot be verified during
  founder recovery on a rotated team (warning before writing), while still
  minting a fresh epoch for future writes.
- `provision --rotate-recovery` replaces the recovery key, and `--force`
  continues after listing the wraps it cannot verify. A plain `provision` keeps
  an existing recovery key.
- `join --replace-key`.
- A per-machine key derived from `author_seed_hex`. A server can load rotated
  team keys that were wrapped to it without `HIPPIUS_MEM_MNEMONIC`.
- Client setup for Cursor, Windsurf, Antigravity, VS Code and Zed.
- `invite --team <profile>`. `invite` otherwise uses the profile of the current
  repository. Release builds include the `console` commands `invite` and
  `mint-token`.
- Hermes tools: `get`, `edit`, `forget`, `link`, `history`, `reconcile` and
  `brief`, with `repo` passed through.
- `--help` on every subcommand, and `--flag=value` for flags that take a value.

### Changed

- Founder commands save the signed manifest history and compare it with the
  bucket before they write to the bucket. They stop if a saved manifest is
  missing or different, or if a check cannot finish. Each new manifest is saved
  before it is published and checked afterwards. If a publish does not finish,
  the command gives the next steps. Commands that create a recovery key also
  show its seed once.
- `rotate` writes the founder's wrap and reads it back before it writes any
  other wrap, and it never deletes wraps. Accepted member wraps are kept, so
  `provision` can finish the same epoch. Unknown, unfinished and conflicting
  rotations each give their own next steps. Some conflicts between two machines
  are detected but not prevented.
- `provision --rotate-recovery` replaces and checks current members' wraps that
  the previous recovery key signed, before it publishes the new key. If a check
  before the first write fails, it lists the issues and writes nothing, unless
  `--force` is given.
- `rotate --members` can publish the first manifest when a founder is pinned.
- `recall` queries are limited to 8,192 characters. `brief` marks its notes as
  untrusted data.
- Invites and `join --bundle` always give the next steps for teams that have a
  member list or have rotated their key, also when the invite has no
  `max_epoch`.
- `mint-token` writes its credentials to stdout. A failed `quickstart` undoes
  its changes.

### Fixed

- `admin roster show` and `doctor` no longer describe a team that has notes but
  no manifest as a fresh bucket.
- The message for a successful `recover` whose result could not be shown now
  gives the new founder's public address, says to keep the founder's seed on
  the administering machine only, and names `provision --rotate-recovery`.
- Several messages no longer say that `HIPPIUS_MEM_MNEMONIC` is required when
  `author_seed_hex` is enough.
- Setup, update, uninstall, invite, recovery and release documentation is
  corrected. A local trial vault's config holds its key, and its notes are under
  `~/.local/share/hippius-mem` by default. Do not delete either unless you no
  longer need the notes.
- On a rotated team, `recover` now migrates verified old-epoch wraps to the new
  founder's key and mints a fresh epoch before publishing the recovery manifest
  (re-checking before and after publish), so a separate `rotate` is no longer
  needed after normal recovery. For teams already recovered with an older
  version without rotating, guarded commands other than `rotate` and `recover`
  stop before writing when local confirmed history shows wraps from an earlier
  provisioner above the newest accepted epoch (while `recover` can still mint a
  fresh epoch with `--force`), and `admin roster show`, `admin roster confirm`,
  and `doctor` also show a neutral, non-blocking unconfirmed warning when
  bucket manifests suggest an earlier founder with unrotated wraps. See
  docs/TEAMS.md, "Founder recovery order".
- An oversized, duplicate or unusable member-key or wrap object no longer stops
  a rotation. Other errors are still returned.
- After `recover`, a saved manifest marker is used only when the election rules
  accept it.
- `admin share-epoch-keys` skips an epoch, and fails, when the identity does
  not match the published member key.
- Hooks: Grok's payload and deny formats, an unset `HOME`, symlinked repository
  paths, and the seed reminder's marker file.
- The recall hook tells agents to ask the human when recall keeps failing, and
  says that only the human may set the bypass. Its inactive warning also uses
  the output field that Claude Code reads.

### Security

- More secrets are cleared from memory after use. Every HTTP route on the local
  daemon checks the `Host` header. Control characters that can hide or reorder
  text are removed from notes, tags and their previews.
- Tool descriptions say never to store secrets or personal data, and to ask the
  human before `redact`, or before `forget` on a note the agent did not create.
  Agent instructions say to run founder and admin commands only when the human
  asks for them, and never to set the hook bypass. Notes that Hermes adds to the
  prompt by itself are marked as untrusted data.

## [0.8.1] - 2026-11-27

A patch release of fixes to key rotation, provisioning and team administration.
It adds one bucket object, `{team}/_keyshares/{epoch:020}/{member}`, which only
the new `admin share-epoch-keys` writes; clients before 0.8.1 never read it.
Nothing else in the storage format changes.

### Upgrade notes

- **Upgrade every machine, the founder's first.** A 0.8.0 `provision` run by a
  member still replaces the founder's wraps. Until every machine runs 0.8.1, do
  not run `provision` anywhere but on the founder's machine.
- **`rotate` and `remove` require `HIPPIUS_MEM_MNEMONIC`** and refuse before
  writing anything without it. When the founder has not run `join`, they
  publish the founder's member key first and say so on stdout, so every new
  epoch is wrapped to the founder. They refuse, before writing, a mnemonic
  other than the one the founder's published member key was made with.
- **Run `provision` once on the founder's machine after upgrading**, with
  `HIPPIUS_MEM_MNEMONIC` set. It now wraps every epoch the founder holds, so a
  member who joined after a rotation receives the epochs in between, and it
  replaces any wrap no reader accepts (for example one a member's 0.8.0
  `provision` wrote) for the epochs the founder holds.
- **A founder locked out of an epoch by 0.8.0** (it ran `rotate` or `remove`
  before `join`) is named by `doctor` on the founder's machine. To repair it:
  `join` on the founder's machine, `admin share-epoch-keys` on a member's
  machine that holds the epoch, then `provision` on the founder's machine. An
  epoch whose every founder-signed wrap a member's 0.8.0 `provision` replaced
  cannot be repaired: no wrap the founder signed holds its key any more. See
  docs/TEAMS.md, "Repair an epoch the founder cannot read".
- **`provision` never replaces a wrap a reader accepts.** A wrap does not
  record the x25519 key it is sealed to, so a member (the founder included) who
  re-joins with another mnemonic cannot read the epochs already wrapped to the
  old one, and neither `provision` nor `admin share-epoch-keys` can repair that;
  only epochs minted afterwards reach the new key. Keep using the mnemonic each
  machine joined with.
- **Team commands follow the git remote.** On a config with `[[teams]]`
  profiles, run `join`, `provision`, `publish-membership`, `members`, `rotate`,
  `remove`, `recover` and the `admin` commands from a checkout of the team's
  repository, as `doctor` already asked. `invite` still uses the primary
  profile.
- Each `remember` and `edit` lists `{team}/_keys/` once before it seals the
  note, where 0.8.0 kept the answer for a minute; a failed listing fails the
  write. While an object sits under `_keys/` above the epoch being written
  (for example a wrap no founder signed), each write also loads the manifest
  and reads those wraps.
- `get` of a note sealed under an epoch this process holds no key for fails
  with "no team key for epoch N" instead of "not found", and `recall` and
  `refresh` carry a `keyless_notes` warning.
- A summary containing U+2028 or U+2029 is refused. Stored notes are not
  changed, and `import claude-mem` drops them from the titles it imports.

### Added

- `hippius-mem admin share-epoch-keys`: a member gives the founder what it
  needs to load an epoch key it holds no wrap of. The founder's next
  `provision` opens its own founder-signed wrap with it, so no member is
  trusted for the key itself.
- `recall`, `get`, `remember`, `call` and `path-notes` take `--token-file
  <path>`, like `serve`. Without the flag, `serve` and these clients read the
  token from the file `HIPPIUS_MEM_TOKEN_FILE` names, when it is set, so the
  edit hook's `path-notes` reaches a daemon whose token is elsewhere.
- `doctor` warns once per epoch whose notes this machine holds no key for, with
  the fix, and, while the team is still at epoch 0, for every member an earlier
  manifest listed and the live one does not.
- The `keyless_notes` warning code on `recall` and `refresh`.

### Fixed

- A member's `provision` replaced the founder's wraps with ones no reader
  accepts, which stranded every note sealed under a rotated epoch, left
  `doctor` passing, and sent new writes back to the founding epoch. Only the
  founder or the recovery key may provision now, and no provisioning write
  replaces a wrap a reader accepts, on a gateway that ignores create-only
  writes too.
- `rotate` and `remove` by a founder that never ran `join` minted an epoch the
  founder could never read, said so only on stderr, and `doctor` prescribed a
  fix that could not work. A rotation now refuses before writing when no wrap
  would reach the founder, and `doctor` names the repair above.
- `provision` wrapped only the current epoch.
- A session that wrote within the last minute sealed its next notes under the
  epoch a just-removed member holds, even after `refresh`.
- The stdio server stayed alive after SIGTERM or SIGINT until its client closed
  stdin. It now exits after anchoring the session's last ops.
- `remove` ended with a banner about "the rotation above" when it had not
  rotated, and `doctor` passed a team whose roster shrank while it stayed at
  epoch 0.
- `join --bundle` refused a rotated team's bundle when the config's top-level
  `max_epoch` was lower. It now appends the profile and raises the top-level
  `max_epoch` to the bundle's, the range startup tries when listing the wraps
  fails.
- The recall gate hook failed open for a session wired to the HTTP daemon by
  `url` when the binary was not on its PATH, and for a Grok session registered
  in `~/.grok/config.toml`.
- A note edited under an epoch the process holds no key for, or whose newest
  version fails its integrity check, was still served in its older version by
  `recall` and `get`. It is now left out and reported, like any note this
  process cannot read.
- `upgrade` published no team-key check.
- The comment above summary validation claimed more than the check did.

## [0.8.0] - 2026-11-24

A minor release: it adds a bucket object (`{team}/_keycheck/{epoch}`), a local
state file (`writer-tip-v3-<bucket>.json`), a CLI command and an MCP result
field.

### Upgrade notes

- **Restart every hippius-mem session after upgrading** (each agent session's
  MCP server, and a `serve` daemon). Until then 0.7.1 processes run beside this
  version. This version keeps 0.7.1's `writer-tip.json` current while it names
  this author's op on this bucket (never another seed's or another bucket's),
  so a 0.7.1 process under the same seed chains to its writes, and when it sees
  that a 0.7.1 process wrote, it checks its own published head too and logs "an
  older hippius-mem (0.7.1 or earlier) wrote on this machine". What stays as in
  0.7.1 while both run: a 0.7.1 write whose head publish failed can fork the
  chain, 0.7.1 processes under two seeds break each other's chains as before,
  and an edit's `expected_version` does not see a 0.7.1 process's concurrent
  edit.
- **Publish the team-key check once.** A server no longer publishes it at boot.
  On a team that predates it, run `hippius-mem admin keycheck publish` from a
  machine whose key is the team's (the founder's). Until then a wrong team key
  is only warned about, not refused. `rotate` and `provision` publish it from
  now on. 0.7.1 clients ignore the object.
- **What the storage gateway must support.** Publishing the key check is a
  create-only write (`If-None-Match: *` on PutObject, answered with 412 when the
  key exists), which makes two publishers with different keys unable to
  overwrite each other. `hippius-mem doctor` reports whether the gateway
  enforces it; Hippius gateway support is not confirmed. Without it, a check
  read back after it is written still catches every publisher that is not
  concurrent, and nothing else changes. Nothing else in this release needs new
  gateway support: completing an unconfirmed op and the same-machine
  `expected_version` check use plain PUTs, GETs and local files. Edits from
  two machines that read the same version still converge last-writer-wins.
- Tool results' `warnings` entries are `{ code, message }` objects.

### Added

- `hippius-mem admin keycheck publish [--replace]` publishes the team-key check
  for every epoch this machine holds a key for; `--replace` overwrites a wrong
  or unreadable one.
- `doctor` reports whether the storage gateway enforces create-only writes.
- `hippius-mem doctor` warns when a repository's installed hook scripts differ
  from the ones the binary installs, and names `hippius-mem init` as the fix.
  Upgrading the binary does not upgrade a repository's hooks, and nothing
  reported that before. The warning never fails `doctor`: an edited script
  differs too, and is the user's to keep.

### Security

- `url` 2.5.8 -> 2.5.9 (and `form_urlencoded` 1.2.2 -> 1.2.3, which it
  requires) for RUSTSEC-2026-0592; `cargo deny check` passes again.
- `cookie` 0.18.2 -> 0.18.3 for RUSTSEC-2026-0594 (lockfile only).

### Fixed

- Two author seeds writing one team from the same state directory no longer
  break each other's op chains. `writer-tip.json` held one tip with no author,
  so the second author chained its op to the first author's op, and a fresh
  reader dropped almost every note both wrote. This version keeps its own tip
  file, `writer-tip-v3-<bucket>.json`, with one entry per author key and one
  file per bucket, so one team name used against two buckets no longer breaks
  the second bucket's chain either. The file is named after the bucket, not
  the endpoint URL, so sessions that reach one bucket through different URLs
  (a trailing slash, a host alias, a proxy) share one tip per author. An
  author has one entry per endpoint, and a write uses another endpoint's
  newer entry only after a GET finds that entry's op in this bucket, so two
  gateways that each hold a bucket of the same name keep separate chains and
  never erase each other's pending op. It keeps
  `writer-tip.json` current for 0.7.1 processes still running on the machine;
  see the upgrade notes. A `writer-tip-v2-<location>.json` from a pre-release
  build of this version is not read and can be deleted.
- A session killed after its op reached the bucket, or while its op PUT was
  still in flight, no longer makes the next same-seed session's acknowledged
  write vanish. The writer records the signed op as pending before the append,
  and the next writer completes it (an idempotent PUT of the same bytes) and
  chains to it.
- An op append the gateway does not confirm no longer forks the chain when it
  landed anyway. Under the writer lock the op stays pending and the next write
  completes it, and the write fails with "may not be stored yet; do not
  re-issue it" (`MemError::WriteOutcomeUnknown`) instead of a plain storage
  error. The note's ciphertext is kept.
- A write that waits more than 30 s (was 10 s) for another process to release
  the writer lock now fails with an error naming the lock file, and appends
  nothing. It used to mint without the lock, which forked the author's chain
  against the other process's write and could drop either one.
- A wrong but well-formed team key is detected. Each key epoch can have a
  key-check object at `{team}/_keycheck/{epoch}` (new in the bucket; older
  clients ignore it). `rotate`, `provision` and the new `hippius-mem admin
  keycheck publish` publish it, as a create-only write that is read back; a
  server never publishes one at boot. The server compares its key at boot and
  re-reads the check about once a minute after that. A mismatch
  refuses writes and index checkpoints, before any ciphertext is uploaded, with
  an error naming the fix, and `doctor` fails. Its message names the check's
  object and says the check may be what was replaced (it is unsigned), so a
  member compares with a teammate's `doctor` before changing a key. With no check the server only
  warns, loudly when its key opens fewer than half of the epoch's oldest notes,
  and the warning and `doctor` ask the founder to publish the check: on an
  epoch with no notes a publish cannot tell a wrong key.
  A publish (`--replace` included) tries the key on those notes first and
  publishes nothing when it opens fewer than half of them, and `doctor` reports
  that probe and fails on it while no check is published and the team has not
  rotated past epoch 0 (beside a matching check, or after a rotation, it warns),
  so a machine with a wrong key can neither publish its check nor pass `doctor`
  on a team with notes and no check. `rotate` reports in its outcome, and warns, when it could not publish the new epoch's check, including when that epoch already has notes this machine's new key does not open. `admin keycheck publish --replace` replaces a wrong or unreadable
  check. See
  [Security](docs/SECURITY.md#team-key-check).
- `get` on a note whose stored ciphertext was altered, replaced or sealed under
  another key fails with "failed its integrity check" (`MemError::Integrity`),
  in a fresh process as in a warm one. A fresh process used to say "not found",
  and a warm one returned a generic storage error. `reconcile` gains
  `skipped_malformed_ops`, the count of `_oplog/` objects that do not decode as
  an op; they used to be skipped with a log line only.
- Write tools add a `warnings` array of `{ code, message }` entries to their
  result for what went degraded during that call (a write without the writer
  lock, a failed tip or head update after the op was durable, a team key that
  no published check confirms and that opens few of the team's notes), and
  `recall` and `refresh` add one when notes are left out of recall as
  undecodable. The key is absent otherwise. These used to reach stderr only.
  Each call reports only its own degradations, also on a `serve` daemon shared
  by several sessions.
- A gateway that accepts a connection and never answers fails an S3 request
  after 20 s per attempt, instead of holding it for the 5-minute attempt
  timeout while the session waits. With three attempts and the retry backoff
  one call fails in about 62 s; a write on a server that started moments before
  first waits up to 90 s for the warmup read, so it fails after about 2.5
  minutes (151 s was measured against a hung versitygw). A PUT's bound grows
  with its body, so a large index checkpoint on a slow link is not cut short.
- `edit` with a stale `expected_version` conflicts when the newer edit came from
  another process or machine. The check used the process's own index, so a
  second session that read v0 could overwrite an edit another session made from
  v0. On one machine the check now runs under the writer lock against an index
  that holds every op the machine's sessions committed, so of two concurrent
  edits from the same version the later one conflicts. The edit also syncs any
  author whose published head moved before it compares, which catches an edit
  committed on another machine before the call; one committed on another machine
  while the call runs still converges last-writer-wins. An edit that cannot see
  this machine's sessions settle after three syncs fails with
  `EditPreconditionBusy` and writes nothing.
- A malformed team key set through `HIPPIUS_MEM_TEAM_KEY_HEX` is reported under
  that name instead of `team_key_hex`, and the load error no longer tells a
  machine with an existing but invalid configuration to run `quickstart`.
- The size limits on `remember` and `edit` are documented in the tool schema and
  in `docs/REFERENCE.md`: summary 512 characters, body 131072 characters
  (Unicode scalar values, not bytes), 64 tags of 128 characters.
- `link` with `rel` `supersedes` (or another typed relation) takes effect in the
  next `recall` on the same machine; it used to wait for a refresh or restart.
- `gc --dry-run --grace-hours 0` previews instead of being refused; the refusal
  of a zero window suggested `--dry-run` but ran before `--dry-run` was read.
- Docs: the founder build line in `docs/TEAMS.md` adds `http-mcp`, so it no
  longer replaces the installed binary with one where `serve` and the
  `url`-wired clients stop working. The docs no longer name a `hippius-mem
  snapshot` command, which does not exist, and no longer offer
  `--from-source` for semantic recall on Intel macOS, where the embeddings
  build does not link without a locally built ONNX Runtime.
- `remember` without `force` refuses a note whose summary matches an existing
  note in the same scope also when that note has tags. The stored side of the
  lexical comparison counted the tags as words, so a tagged note sent again
  was written a second time.
- A storage error from the S3 gateway is one short line: the HTTP status,
  the S3 error code, the gateway's message cut to 200 characters, and the
  request id. It used to carry the SDK's whole error chain, which repeated
  the access key id and the signed request on a signature mismatch and the
  full response body however large (20 MiB was measured).
- `remember` works in a repository whose name holds a character outside
  `[A-Za-z0-9_-]`, such as `next.js`. The name stays as is in the note and in
  `recall`; only its object-key segment is escaped (`_repo-next_2Ejs`), so the
  key alphabet does not change and every existing key keeps its name. A 0.7.1
  client skips such a note, since it reads the escaped segment as the repo
  name.
- A write the gateway did not confirm, followed by `gc` reclaiming its blob
  before the next write on that machine, no longer leaves the note
  unreadable for the whole team. The next write used to complete the op,
  which then named a deleted blob; it now drops that op and logs that the
  unconfirmed write is lost, and the note keeps its previous version. Such
  a write is also dropped once it is an hour old, because `gc` on another
  machine could delete its blob between the check and the op's PUT, and
  `gc` now refuses `--grace-hours` below 2 for a real sweep (it refused only
  0), so the two hours cover that hour plus an hour of clock difference.
- A checkpoint no longer deletes itself when the bucket holds three or more
  checkpoint objects at higher keys that this machine cannot open (a team
  re-created under the same name, a foreign upload). The retention sweep
  counted those, so every honest checkpoint fell outside the three it keeps
  and was removed right after it was written, and every sync rebuilt in
  full. The sweep now deletes only checkpoints older than the one just
  written, and a process downloads a checkpoint that does not open only
  once.
- Committing an anchor batch reads the next sequence number from this
  author's own `_anchors/{author}/` prefix only: one LIST, and a GET of the
  newest record, whose signature must verify under the author's key. The
  batch takes the first free number above that record. It used to download
  every anchor record of every teammate, under the writer lock, on each
  batch (201 GETs with 200 teammate records), and took the number from any
  record body that claimed this author, so one record naming the last
  possible number made every sixteenth write spin forever. A key at the last
  number that this author did not sign is now stepped over, and a run of
  collisions gives up after 8 attempts.
- A member whose `author_seed_hex` is not its mnemonic's seed (the setup
  `join --bundle` and the installer create, one random seed per machine)
  now loads the key of an epoch the founder rotated to. Its member key, and
  so the founder's wrap, is stored under the author address, but the
  bootstrap looked the wrap up under the mnemonic's address, so after
  `rotate` or `remove` no such member received the new key and every
  machine kept sealing under the old one. `doctor` now fails when the team
  has rotated past epoch 0 and this machine has no wrap of the newest
  epoch it can open, and `join` logs the address the founder provisions to.
- `rotate` and `remove` no longer mint an epoch the team already has when
  this machine's `max_epoch` is stale (for example a founder who rotated,
  restarted, and did not raise it). The new epoch was one past the local
  key ring and `max_epoch` only, so a second rotation minted the same epoch
  with a new key and overwrote its wraps, and notes sealed under the first
  key could not be opened after a restart. The new epoch is now also past
  the newest epoch the founder provisioned in the bucket, and it steps over
  any epoch a wrap or a key check object already holds. A rotation's wraps
  are create-only writes where the gateway enforces them; one that loses a
  wrap slot to a concurrent rotation fails (`MemError::EpochTaken`) and
  deletes the wraps it had written, so no member receives the key it
  discards. A wrap write that reports a conflict or an error is read back
  first: a retried write that finds its own wrap counts as written, and a
  failed write whose wrap was stored is deleted with the others.
- The founder's `rotate`, `remove`, `provision`, `members` and recovery
  commands use the same manifest rollback protection as `sync`. They read
  the bucket's manifest directly, so when the newest manifest object was
  garbled or gone, a rotation wrapped the new key to a member that manifest
  had removed, and the next `remove` signed the removed member back in. A
  manifest this machine publishes, a `recover` included, now raises the
  watermark and the durable marker at once, and a manifest that differs
  from the applied one at the same version is refused.
- A writer tip file that names an op the bucket no longer holds (a team
  re-created under the same name, or a bucket restored from an older copy,
  with the machine's state directory kept) no longer orphans every later
  write. The writer chained new ops to the missing one and a fresh reader
  dropped them all, a restart included. When this machine's own tip entry
  is ahead of what the process already holds, the writer now checks with
  one GET that the bucket holds that op and ignores the entry when it does
  not.
- A session anchors the ops it buffered below the 16-op batch threshold when
  it ends: when the client closes a stdio server's stdin, or on SIGTERM or
  Ctrl-C (stdio and `serve`). The buffer lived only in memory, so a stdio
  session, one process per agent session, anchored nothing unless it wrote
  16 ops, and `reconcile` checked almost no batches. An ending session also
  anchors this author's earlier ops above its newest signed batch record,
  such as those of a session that crashed: one LIST of its anchor prefix
  and one GET, one LIST of the op log and a GET per such op, so the cost
  does not grow with the author's history. The exit flush is bounded at 4 s,
  under the Hermes plugin's 5 s grace, and what it leaves is anchored by the
  next session. A code comment and `docs/SECURITY.md` said this already
  happened.
- Docs: `docs/SECURITY.md` and `docs/AGENTS-SUPPORT.md` now state the full
  cost of one identity writing from two machines: after a fork the losing
  machine's later writes are dropped too until its process restarts, each
  still returning an id, and the team view can flip to the longer branch.
  Behaviour is unchanged.
- On the shared `serve` daemon, `remember` without `repo` is refused with
  "invalid repo", naming the two valid forms (a repository name, or
  `"global"`), as the CLI already refuses it. It used to write the note
  team-global, into the pool every repository's recall and brief read.
- `get` no longer waits for the `Reinforce` op it may append after a recent
  `recall` (the writer lock, up to 30 s when another process holds it, and
  the op and head PUTs); the server appends it in the background. A
  read-only session, such as a second session on a trial vault, appends
  none, and `edit` no longer appends a `Reinforce` ahead of its own `Edit`.
- The session brief no longer lists a note another live note supersedes or
  duplicates, frames its notes as reference data teammates wrote rather
  than instructions, and keeps every summary on one line, so a note synced
  from another machine with a newline in its summary cannot add a heading
  or line of its own. A note dated in the future still sorts first.
- `install` and `install --uninstall` edit Codex's and Grok's
  `config.toml` in place: comments, key order and inline tables outside the
  `[mcp_servers.hippius-mem]` table are kept, uninstall gives back the file
  as it was. A config that is a symlink (a dotfiles checkout) is refused
  with an error naming it, and neither the link nor its target is changed:
  writing through the link would put the entry, which can carry the bearer
  token, into a file the user may commit. Uninstall refuses a linked config
  only when it holds the entry, so `install --uninstall --all-detected`
  passes a linked config it never wrote to. An agent whose config is
  refused is skipped: `install` and `install --uninstall` still handle the
  other selected agents and the `~/.claude/CLAUDE.md` block, then exit
  non-zero naming each skipped agent and why. The file used to be
  re-serialized whole. This adds the `toml_edit` crate to the binary, already in the
  lockfile.
- `upgrade` refuses a destination bucket whose team prefix already holds
  objects this trial vault did not write (another vault upgraded there:
  every quickstart vault is named `trial` by default), before it copies or
  touches the config. It used to copy in, mixing two histories under two
  team keys, and flip the config before its own check failed. A re-run
  after a partial copy still works, and the copy no longer picks up a team
  whose name only starts with this one's (`trial2` for `trial`).
- Without a writer lock (no state directory resolves, or a store built
  without one), a sync running while an op append fails no longer makes
  the reclaimed op this author's head. The next acknowledged write chained
  to the deleted op, and a fresh reader dropped it.
- `install` checks that the daemon answering on the shared loopback port
  17432 is this user's before it wires clients to it: the daemon answers a
  fresh challenge on the new unauthenticated `GET /token-proof?nonce=` with
  a keyed hash of its bearer token, which never leaves the client, and a
  wrong answer fails the install naming the cause. On a host
  with several users it used to accept any daemon whose unauthenticated
  `/health` answered, and send this user's token and tool calls to it.
  `serve` on a taken port exits 0 only when the daemon there proves the same
  token, and fails otherwise (it used to exit 0 for any daemon answering
  `/health`, so the user's service stopped retrying the port). `call`,
  `remember`, `recall`, `get` and `path-notes` make the same check before
  they send the token, in place of their `/health` request. The MCP clients
  do not: while this user's daemon is not running, another local user who
  binds the port receives their token and tool calls. SECURITY.md states
  this limit; on a machine with other users, wire agents over stdio.
- Hermes plugin: a request to a hippius-mem child that never answers fails
  after 120 s instead of blocking the turn, a dead child's broken pipe is
  reported like any other tool failure instead of raising into the turn,
  `shutdown` returns (closing stdin, then SIGTERM, then SIGKILL) even when
  a background refresh is waiting on a stuck child, and a failed boot
  reports the child's last stderr lines.
- After a `rotate` or `remove`, a process that holds no key for the new
  epoch refuses to write a note (`EpochSuperseded`, naming both epochs and
  the fix) instead of sealing it under the older key, which a removed member
  still holds. This includes the `serve` daemon the installer wires, which
  runs without `HIPPIUS_MEM_MNEMONIC` and so cannot load rotated keys; its
  writes stay refused until the member runs a server with the mnemonic. The
  check costs one LIST of `{team}/_keys/` per minute on the write path.
- Startup loads the key of every epoch with a wrap addressed to this member
  (one listing of `{team}/_keys/`; a wrap the founder or the recovery key of
  the manifest in force did not sign is refused), so a rotation reaches a
  member's server (one with the mnemonic) without raising `max_epoch`.
  `max_epoch` is now a floor for the next rotation and the range tried when
  the listing fails. The manifest that authorizes a wrap is the one `sync`
  applies, with its rollback protection, not the bucket's newest readable
  one, so a garbled newest manifest cannot bring back a recovery key it
  retired. The
  "max_epoch is stale" warnings in `doctor`, `serve`, `brief`, `report` and
  `garden` are replaced by a warning that the process holds no key for the
  team's newest epoch. `rotate` and `remove` no longer ask members to edit
  `max_epoch`.
- An epoch counts as rotated (for the next rotation's epoch, for startup,
  and for the write check above) only when a wrap at it is signed by the
  founder or the recovery key the manifest names. An object planted under
  `{team}/_keys/` used to set the next rotation's epoch: one at the highest
  epoch made every later `rotate` and `remove` fail. An object at the next
  epoch (a wrap the founder did not sign, or a key check) no longer blocks
  them either: the rotation steps over that epoch.
- A membership publish (`publish-membership`, `remove`, `rotate --members`),
  naming a recovery key and `recover` take the first manifest version above
  the applied one that no object under `{team}/_manifest/` holds. A founder
  machine without the manifest marker that found the newest manifest garbled
  signed that version again from the previous roster and overwrote it, so
  readers that had applied it refused the new one and the others took a
  roster the garbled version had changed.
- Two `doctor` runs against one bucket at the same time (two teammates, or
  two teams sharing the bucket, including the `doctor` run that ends
  `upgrade`) no longer fail each other's encryption probe with "not found"
  or "ciphertext failed authentication". Every run wrote, read and deleted
  the same `_doctor/encryption-boundary-probe` object; each run now uses its
  own `_doctor/encryption-boundary-probe-<ulid>` key.
- `upgrade` no longer refuses a bucket because its own destination probe
  object (`{team}/_upgrade_probe`) is still there, which happens when the
  probe's cleanup delete fails (credentials without delete rights, a
  transient error, an earlier run stopped between write and delete). The
  check named that object as data from another vault.
- Ops a session left below the 16-op batch threshold when it ended without
  anchoring them (a crash, a SIGKILL) are anchored again by the next session
  under the same identity even when that session fills a batch before it
  ends. That batch's record moved the author's anchor watermark past them,
  and the requeue that runs when a session ends then skipped them for good.
  The first full batch of a session now queues them first.
- A process that skipped a note because it holds no key for the note's
  epoch (the `serve` daemon after a `rotate` or `remove`, or a removed
  member) no longer publishes index checkpoints. Its index lacked those
  notes, and it wrote its checkpoint, sealed under its older key, at the
  same key as the team's complete one, so every up-to-date teammate fell
  back to a full replay on each sync.
- `doctor` takes the team's current epoch from the newest wrap the founder
  or the recovery key signed, as the server does, for its rotation failure,
  its "removed member still holds the current epoch key" and unsigned-wrap
  warnings, and its wrong-key check. One object anyone with bucket write
  can put under `{team}/_keys/` made it fail naming an epoch the team never
  rotated to, hid those warnings for the real epoch, and could turn a
  wrong-key failure into a warning. Its rotation check now also fails when
  the wrap addressed to this machine is not one the founder provisioned or
  does not decode, which the server refuses; it used to pass both.
- A session's exit flush anchors only ops and reads only anchor records of
  its own team. A copy of the author's op from another team's log, put at a
  well-formed key in this team's log, was anchored here, so every reconcile
  reported a missing op. A copy of the author's anchor record from another
  team set the anchor watermark to that team's Lamport value, so ops of this
  team below it stayed unanchored.
- Three reads that walk keys until one holds a valid object now fetch up
  to 16 at a time instead of one round trip each: the search for this
  author's newest signed anchor record (each exit flush, and each batch
  under the writer lock, every 16th write by default), the search for the
  newest founder-provisioned epoch (startup, rotation, and the write path's
  once-a-minute recheck), and the read of ops no anchor record covers yet.
  Objects planted under `_anchors/` or `_keys/`, or an author whose records
  all predate signing, could push an exit flush past its 4 s bound on every
  session. The steady state still costs one GET. The read of uncovered ops
  also takes the ops this process already verified in a sync from memory.
- Hermes plugin: a request now fails after 120 s in total. Each line the
  child printed without answering restarted the wait, so a child that kept
  printing notifications could hold a turn for up to 64 minutes.
- Hermes plugin: when `hippius-mem` fails at startup, the error names its
  last stderr lines again. Shutdown closed the stderr pipe as soon as the
  child exited, which could drop lines still in the pipe, the boot error
  among them; it now waits up to 5 s for both pipes to drain.
- A SIGTERM or Ctrl-C while a stdio session or `serve` anchors its last ops
  at exit now ends that flush. With on-chain anchoring the flush has no time bound,
  and the session's signal handler swallowed every later signal, so a hung
  chain node kept the process alive until SIGKILL.

## [0.7.1] - 2026-11-19

### Fixed

- The edit-gate refuses edits under the Cursor CLI. `cursor-agent` loads a
  repository's `.claude/settings.json` hooks, but ignored the refusal
  `hippius-mem-recall-preflight.sh` printed and applied the edit, with nothing
  shown to the model. The hook now also prints the refusal as
  `hookSpecificOutput.permissionDecision`, which Cursor and Claude Code both
  honor. An installed repository gets the new hook on its next `hippius-mem
  init`.
- A recall that was rejected or returned an error no longer opens the
  edit-gate. `hippius-mem-recall-token.sh` wrote its token after any recall
  call; the Cursor CLI runs the hook for rejected and failed calls too, so a
  recall that never ran counted as one.

### Security

- A checkpoint can no longer change the text `recall` shows for a note, on a
  process running this version. A signed op attests a note's content hash, not its `summary`, `tags`, `updated` or
  `note_type`, so a current team member could rewrite those in a checkpoint
  record and every teammate's index took the rewrite. A process now indexes a
  checkpoint record only when it has itself decoded that revision's blob and
  read the same fields; any other record is decoded from its blob. The cost is
  one read of each live note on a process's first sync, which the local blob
  cache serves from disk on a machine that has synced before (one run each on
  a vault of 6,917 notes: 37 s against 11 s for a machine's first cold start,
  5 s against 7 s for the next). A machine with no blob cache directory reads
  every live note from the bucket in each new process. Teammates on 0.7.0 or
  older still index a forged record and copy it into the checkpoints they
  write, so the fix is complete once the whole team has upgraded. A
  checkpoint's embedding vectors are still unverified, and they affect
  ranking. See "A snapshot's `embedding` is not verified" in
  `docs/SECURITY.md`.

## [0.7.0] - 2026-11-18

### Added

- `hippius-mem eval [--sample N]` measures recall quality on your own vault,
  read-only: where recall ranks a note for a sentence taken from its body, and
  how many pointers off-topic queries return. Use it to compare two builds or
  two settings on the same vault.
- The `brief` tool takes a `repo` argument, scoped as for `recall`.
- Path notes: a note tagged `path:<file or directory>` (relative to the
  repository root, with `repo` set) is tied to that code. The edit hook shows
  it to an agent on its first edit of a file there, so the agent sees the note
  without having searched for it. `hippius-mem path-notes --repo-root <dir>
  --file <path>` prints them; it asks the shared HTTP daemon, so a session on
  the stdio server gets none. An installed repository gets the new hook on its
  next `hippius-mem init`.
- `hippius-mem garden [--json]` lists what in a vault needs attention: notes
  per scope, notes replaced and still live, likely duplicates, and stale notes
  nobody has reused. It writes nothing to the bucket.
- `hippius-mem verify-history <file>` checks the anchor proofs in a saved
  `history` result offline, with no config, key or network.
- `hippius-mem recall`, `get`, `remember` and `call <tool>`: the memory tools
  from a command line, as JSON, through the shared HTTP daemon. `call` reaches
  all eleven tools. They need the daemon and never build a store of their own.
  `remember` takes its scope from the `origin` remote of the current directory's
  repository and requires `--repo` where there is none.

### Changed

- A `get` after a `recall` no longer appends a `Reinforce` op when its author
  is already counted among the note's reinforcers and the note was reinforced
  in the last 24 hours (or is dated in the future). Such an op could not raise
  the reuse boost, which counts distinct authors, and each one is an op object
  every teammate's cold sync reads. The one-hour limit it complements lived in
  a single process's memory, so every new agent session repeated the op.
- `remember` without `repo` writes to the repository the server was launched
  in, as `recall` already reads from it. It used to write a team-wide note, so
  every repository's notes collected in the pool that every other repository's
  recall and brief read. Pass `repo: "global"` for a team-wide note. On the
  shared HTTP daemon, which is bound to no repository, an omitted `repo` still
  writes a team-wide note. The result now names the `repo` written to.
- `recall` ranks by how well a note matches before how recent or reused it is.
  The two legs now combine by magnitude, and recency and reuse only reorder
  notes of similar relevance. On a live vault of about 6,900 notes, a sentence
  from a note's body recalled that note first for 26% of notes and within the
  default 12 pointers for 60%; the ranking this replaces scored 8% and 44% on
  the same vault the same day, 24 notes earlier (`hippius-mem eval --sample
  150`).
- `recall` scores are comparable across queries: a fresh note covering the
  whole query scores `0.8` on keywords alone and up to `1.0` when the embedding
  model agrees. Scores from earlier versions were about `0.03` for
  every result and are not comparable with the new ones.
- `recall` returns every strong match and at most three weak ones, each marked
  `weak: true`, so a query nothing answers returns a few marked guesses, not a
  full page. `total_matched` counts only what a larger `k` would return. The
  dashboard's search is not capped.
- Function words in a query ("the", "for", "what") no longer count as keyword
  matches, unless the query holds nothing else. On the lexical build a query
  that shares only such words with a note does not recall it.
- `brief` (the tool, the `brief` command and the session-start hook) covers
  the current repository's notes plus team-wide ones, the repository's own
  first. It used to render every repository's notes. A client on the shared
  HTTP daemon, or a Hermes plugin whose process has no git remote, gets
  team-wide notes only unless it passes `repo`.
- `brief` keeps up to 30% of its budget for gotchas and 10% for the index of
  references, so more decisions than fit no longer leave the gotchas out.

### Fixed

- The edit hook's messages reach the agent. `hippius-mem-recall-preflight.sh`
  printed its context in a top-level `additionalContext` key, which Claude Code
  ignores for PreToolUse hooks; it now also prints it inside
  `hookSpecificOutput`. A repository gets the fixed hook on its next
  `hippius-mem init`.

## [0.6.0] - 2026-11-09

### Changed

- Builds now use Rust 1.99.1 (`rust-toolchain.toml`), and the minimum
  supported Rust version is 1.99. A source build needs Rust 1.99 or newer;
  prebuilt binaries and `install.sh` are unaffected.
- `mint-token` and `invite` (source builds with `--features console`) now
  verify api.hippius.com's certificate against the operating system's trust
  store instead of a bundled Mozilla root list (reqwest 0.13). A machine that
  intercepts TLS with a locally trusted CA now works. On Linux with no CA
  certificates installed, both commands exit with an error asking to install
  them or set `SSL_CERT_FILE`. Prebuilt binaries do not include `console`.
- The prebuilt binaries for Apple silicon and Linux now include ONNX Runtime
  1.31.0 instead of 1.24.2 (fastembed 7.6). Embedding models, the model
  cache, and stored vectors are kept: new vectors differ from old ones only by
  float rounding, so existing notes are not re-embedded. The Linux binaries
  still need glibc 2.38 or newer, and the x86_64 Linux binary needs a CPU
  with AVX2 (ort now warns about this at startup). Intel macs still get the
  lean (lexical-recall) build. The model download now also sends the
  `HF_TOKEN` environment variable to Hugging Face when it is set, as it
  already sent the token saved by `huggingface-cli login`. The Apple silicon
  binary now links the system CoreML framework, because the only ONNX Runtime
  build ort ships for that target includes the CoreML provider; hippius-mem
  still runs on the CPU.

### Security

- `import` now bundles SQLite 3.54.1 (rusqlite 0.41), fixing CVE-2026-119375:
  opening a crafted database and `-wal` pair could return uninitialized
  memory (RUSTSEC-2026-0459). This affects source builds with
  `--features import` only; prebuilt binaries do not include `import`.
- Updated rmcp to 3.9 (RUSTSEC-2026-0457; its OAuth client is not compiled
  into hippius-mem) and tokio to 1.54.1 with the `AsyncFd` I/O-safety fix
  (RUSTSEC-2026-0386), along with other dependencies to their latest
  compatible versions. The MCP server still negotiates protocol versions up
  to 2025-11-25 and does not accept the handshake-less 2026-07-28 protocol
  that rmcp 3 adds.
- RUSTSEC-2026-0387 (crypto-bigint timing side channels) remains in source
  builds with `--features console` (`mint-token`): no release of alloy-signer
  reaches the fixed crypto-bigint yet. Prebuilt binaries do not include
  `console`.

## [0.5.0] - 2026-10-23

### Added

- A redesigned `hippius-mem dashboard`: one screen with vaults and repos on
  the left, notes in the middle and the selected note on the right, over a
  dark glass theme with the Hippius logo. Above the list it shows live notes
  by type, the last 7 days of activity and the most reused notes. Search,
  type chips and tag filters compose; `/`, `j`/`k` and `g` work from the
  keyboard. The fonts (Geist, Geist Mono, Unbounded, all SIL OFL 1.1) and the
  logo are bundled in the binary and served from `/assets/`, so the page still
  loads nothing from the network.
- `MemoryStore::recall_all_repos` and `RecallScope` in `hippius-mem-core`:
  rank a query against every repository of a team, for tools that browse a
  whole vault. It does not mark hits as recalled, so it never reinforces.
  The agent-facing `recall` stays repo-scoped.
- `MemoryStore::refresh_now`: the cheap change check of `refresh_if_stale`
  without its 20-second window, for a person asking whether anything is new.
  The dashboard's sync pill uses it, so "Synced" now means it checked, and a
  failed check shows as failed.

- Wallet login (`POST /api/auth/verify/`, used to mint S3 sub-tokens) now
  sends `substrate_signature`: an sr25519 signature over the challenge message
  by the mnemonic's Substrate key, under the standard `substrate` context.
  The Hippius API will soon refuse logins from accounts that have never sent
  it (#128).

### Fixed

- Dashboard search with no repo selected now searches every repo of the
  vault. It used to search only team-wide notes. With a repo selected, search
  now returns only that repo's notes, matching the list.
- Opening a note found by a dashboard search no longer counts as a teammate
  reusing it. Reuse is an agent signal; a person browsing used to append a
  `Reinforce` op.
- The dashboard shows a note's links. They come from `Link` ops, which only
  the op-log history folds in, so the note detail always returned an empty
  list. Links now load with the audit trail (`/notes/{id}/history` carries
  `links`; the note detail no longer has the field).
- `recall` and `get` no longer stall for minutes behind a background sync
  (#125). Three causes, each fixed:
  - A `Relate` or `Reinforce` in the op-log tail forced a full index rebuild.
    A `get` after a `recall` writes a `Reinforce`, so this was most syncs. The
    incremental path now applies both.
  - A full rebuild ran the embedding model over every live note. It now reuses
    a vector this process computed when the note's summary is unchanged, and
    embeds the rest.
  - A corpus embed held the model lock from start to finish, so a query embed
    waited for all of it. A large embed now runs in batches of 256 and lets
    any waiting query or single-note embed go first before each batch, so a
    query waits for at most the batch in flight.
  - A sync pass discarded because this process wrote during it threw its
    vectors away, and the retry embedded the same text again (on a cold start,
    the whole corpus, up to four times). The retry now reuses them.
- A checkpoint's stored vectors are no longer reused by a different embedding
  model of the same width (`all-MiniLM-L6-v2` and `bge-small-en-v1.5` are both
  384). The checkpoint now records the model; a restore under another model
  discards the vectors and embeds again.

### Changed

- Checkpoints carry a new optional `vector_space` field. Older releases ignore
  it and keep reading new checkpoints. A checkpoint without it (written by an
  older release) has its vectors discarded: the first cold start after
  upgrading embeds the whole corpus once (minutes on a few-thousand-note team)
  and writes a stamped checkpoint that later cold starts on the same model
  reuse. While some machines still run an older release, each checkpoint they
  write can cost one more such cold start. A team whose members run different
  embedding models shares one checkpoint: a cold start that finds the other
  model's checkpoint newest embeds the whole corpus.

### Security

- Removing the full rebuild that ran on most syncs also removes a side effect:
  it used to clear a forged checkpoint record (a wrong summary, tags or
  vector written by a current team member) within a sync or two. Such a
  forgery now lasts until the note is edited or the index is rebuilt in full.
  A full rebuild embeds again every vector that came from a checkpoint,
  and a machine keeps a vector it computed itself over a checkpoint's. See "A snapshot's ... are not verified" in
  `docs/SECURITY.md`.

## [0.4.2] - 2026-09-28

Security update (rmcp 2.2.0) and a SessionStart brief that fits its time box
again. No format or protocol change; mixes freely with 0.4.x.

### Fixed

- The SessionStart brief (`hippius-mem brief`) syncs directly instead of probing
  first: a fresh process can never skip the sync, so the probe only repeated its
  op-log LIST. 7.6-11s to about 4s on a 4.6k-note team, which brings it back
  under the hook's 8s time box (past it, the hook injects nothing).

### Security

- `rmcp` 1.8.0 to 2.2.0, closing GHSA-9pj6-vhgr-3mwh (unauthenticated
  session-table leak in the Streamable HTTP server transport that
  `hippius-mem serve` uses; exposure here was limited to loopback behind the
  bearer token), GHSA-33f5-2c5q-wgwj (OAuth protected-resource metadata
  validation) and GHSA-9g45-5xwm-f3wc (custom headers leaking to cross-origin
  redirects). No protocol change for clients.

## [0.4.1] - 2026-09-28

Cheaper freshness checks: a recall that re-probes the shared log reads each
author's signed head instead of listing every op key. No format change; mixes
freely with 0.4.0.

### Changed

- The pre-read freshness probe reads the per-author signed heads (a few small
  objects) instead of listing every op key, and syncs only when a head moved.
  The full op-key count still runs when a head moved or cannot be read, and at
  least every 5 minutes as the backstop for a head that failed to publish.
  Measured on a 4.6k-note team: a quiet refresh 2.0-3.1s to 0.4-0.7s, and the
  first request after warmup no longer lists the op log at all. Tradeoff: a
  write whose head reads back unchanged (a failed head publish, a stale read of
  the overwritten head, or two machines racing under one identity) now appears
  within 5 minutes rather than on the next probe; a normal write still appears
  on the next probe.
  `hippius-mem profile` shows both probes and reports any op-log author that
  publishes no head.

## [0.4.0] - 2026-09-28

Faster recall: a new session's first sync drops from ~36s to ~5s and a
refresh re-sync from ~19s to ~3.5s on a 4.6k-note team, by running the cold
sync once, caching the index checkpoint, and writing it ~5x smaller. Upgrade a
team together (see Changed).

### Added

- `hippius-mem profile`: times each cold-start phase (store build, refresh probe,
  op-log read + verify, checkpoint load, cold sync and re-sync, recall) against the
  bound team's real bucket, splitting wall time from S3 time with LIST/GET counts
  and bytes. The gateway is wrapped read-only, so it never writes to the bucket.
- `InstrumentedBlobStore` (core): a `BlobStore` decorator counting calls, S3 time
  and bytes per operation, with an optional read-only mode.
- `sync_phases` criterion bench: per-phase CPU cost over a 5,000-note corpus plus
  a round-trip census, run nightly beside `store_benches`.
- `llms.txt`: a short agent index that points at FOR-AGENTS.md and the README.

### Changed

- Index checkpoints are written about 5x smaller (94 MiB to 19 MiB measured on a
  4.6k-note team): sealed records and embedding vectors are stored as base64
  instead of JSON number arrays. Checkpoints written by older releases still
  load. **Upgrade a team together:** a release before this one downloads each
  new-format checkpoint (up to three are retained) before skipping it as
  unreadable, then full-replays and writes a legacy-format checkpoint that this
  release must download again. Every result stays correct; a mixed-version team
  just moves large checkpoints back and forth until everyone upgrades.
- The newest index checkpoint is cached (in memory, and beside the blob cache for
  S3 profiles) and reused while the bucket still lists it, instead of being
  downloaded on every sync. A new session and every refresh re-sync skip the
  download (90 MiB for a 4.6k-note team); measured cold sync 16s to 4.4s,
  re-sync ~19s to ~4s.

### Fixed

- A sync whose op-log listing lagged behind this machine's own just-acknowledged
  write no longer drops that note from the local index (or rolls an edit back)
  until the next sync. Such a view is detected (this author's head is missing
  from it), installed monotonically with the unseen own notes kept, and never
  written as a checkpoint.
- An author's first sync in every new process no longer discards and re-runs its
  whole pass (op-log read, checkpoint download, rebuild): the install stamp is
  now taken after the read re-seeds the chain head. Halves cold-start sync time
  for anyone who has written a note (36s to 16s measured on a 4.6k-note team).
- Live-S3 CI job runs against versitygw (sha256-pinned release binary) instead
  of MinIO: MinIO archived the project, and neither `quay.io/minio/minio` nor
  dl.min.io serves it any more, which failed this required check on every PR.

## [0.3.0] - 2026-09-18

One shared MCP process per machine: Claude / Grok / Codex talk to
`hippius-mem serve` over loopback HTTP, so N sessions no longer each load
ONNX ([#108](https://github.com/thenervelab/hippius-mem/issues/108)).

### Added

- `hippius-mem serve`: loopback streamable-HTTP MCP daemon so N Grok/Claude/Codex
  sessions share one process and one ONNX load ([#108](https://github.com/thenervelab/hippius-mem/issues/108)).
  `install` (embeddings+http-mcp builds) writes a user LaunchAgent / systemd
  unit, points those clients at `http://127.0.0.1:17432/mcp` with a standing
  bearer token (Grok: `headers`; Codex: `http_headers` — Codex ignores
  Grok's key), and keeps Gemini/OpenClaw/Hermes on stdio. Bare `hippius-mem`
  is still the stdio server. `install` only rewrites those clients to HTTP
  after `/health` succeeds; otherwise it leaves stdio entries and prints a
  warning. The HTTP handshake tells agents to pass `repo` (omitted `repo` is
  team-global — the daemon has no client cwd). One process cannot route per
  repo, so `serve` refuses a config with more than one team profile or a sole
  org-routed profile; `install` also refuses a `storage = "local"` trial vault
  (a never-exiting service would own that vault's exclusive write role).
  `install --uninstall --agent grok` leaves the unit running if Claude or Codex
  still points at it. Flag parse and port bind happen before the ONNX load.
  HTTP sessions idle for up to 24 hours before eviction. Client configs that
  embed the bearer token are written `0600`.

### Fixed

- Hermes first-landing: `FOR-AGENTS.md` Goal 3 and the `AGENTS.md` / README
  opener now say "wire the client" (MCP for most agents, the memory-provider
  plugin for Hermes) instead of "register the MCP server".
- `scripts/install.sh` Done block tells Hermes to restart so the plugin loads.
- `hippius-mem doctor --offline` fails when Hermes is present but the plugin,
  sidecar, or `memory.provider` is missing, and names `install --agent hermes`.
  The check is on the `doctor` CLI only — not the encryption probe that
  `quickstart` / `upgrade` share — so `--solo` still finishes on a machine
  that already has `~/.hermes`.
- Hermes plugin `plugin.yaml` now lists `system_prompt_block`. `doctor --offline`
  treats a copied yaml that omits that hook as unwired (the 0.2.0 install).
  Re-run `hippius-mem install --agent hermes` (or `install.sh --update`).
- `cargo deny`: chacha20 0.10.2 — 0.10.1 was yanked (`rmcp` → `rand`).
- Source `scripts/install.sh` (`--from-source` / `--update`) now builds
  `embeddings,dashboard,http-mcp`, matching the shipped dist binary. Without
  `http-mcp`, `install --all-detected` would keep Claude/Grok/Codex on stdio.

## [0.2.0] - 2026-09-15

Hermes becomes a first-class client (native memory-provider plugin, not MCP),
and `install` stops silently rewriting every local agent config.

### Added

- Hermes memory-provider plugin (`install --agent hermes`): copies a stdlib
  Python plugin into `$HERMES_HOME/plugins/hippius-mem/`, pins the binary and
  `HIPPIUS_MEM_CONFIG` in a sidecar, and sets `memory.provider: hippius-mem`.
  Prefetch is `recall`; the session brief is the new `brief` MCP tool on one
  long-lived `hippius-mem` subprocess; the model sees `remember` / `recall` /
  `get`. Conversation turns are not auto-remembered.
- `brief` MCP tool: the same token-bounded digest the SessionStart CLI prints,
  so a long-lived server can inject conventions/gotchas without a second
  embedder load.
- `--hermes-home`, `--hermes-profile`, `--hermes-all-profiles` on `install`.
- `CHANGELOG.md`.

### Changed

- Bare `hippius-mem install` no longer autodetects. A TTY prompts; otherwise
  pass `--agent <name[,…]>` or `--all-detected`. `scripts/install.sh` already
  passed `--all-detected`.
- `hippius-mem init` no longer writes `~/.claude.json`. MCP registration is
  `install --agent claude`.
- `install --agent hermes` no longer registers an MCP server (the 11-tool
  schema does not fit Hermes's memory budget). A leftover `mcp_servers.hippius-mem`
  entry from 0.1.0 is stripped.
- Mandates and playbook wording: `recall` takes `text`; `remember` takes
  `note_type`.

### Fixed

- Hermes `is_available()` now finds the sidecar-pinned binary, not only PATH,
  so fleet/GUI launches without `hippius-mem` on PATH still activate.
- Installer tests no longer read process `HERMES_HOME` (would rewrite a real
  profile).
- `cargo deny`: rustls 0.23.45 for [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285).
- Live-MinIO CI pulls `quay.io/minio/minio` (Docker Hub `minio/minio` was removed).

## [0.1.0] - 2026-09-09

First public release: encrypted, signed, hash-chained team memory as an MCP
stdio server, with semantic recall (`bge-small-en-v1.5`), Claude Code / Grok
hooks, and cargo-dist prebuilts.

[Unreleased]: https://github.com/thenervelab/hippius-mem/compare/v0.15.0...HEAD
[0.15.0]: https://github.com/thenervelab/hippius-mem/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/thenervelab/hippius-mem/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/thenervelab/hippius-mem/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/thenervelab/hippius-mem/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/thenervelab/hippius-mem/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/thenervelab/hippius-mem/compare/v0.9.1...v0.10.0
[0.9.1]: https://github.com/thenervelab/hippius-mem/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/thenervelab/hippius-mem/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/thenervelab/hippius-mem/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/thenervelab/hippius-mem/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/thenervelab/hippius-mem/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/thenervelab/hippius-mem/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/thenervelab/hippius-mem/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/thenervelab/hippius-mem/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/thenervelab/hippius-mem/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/thenervelab/hippius-mem/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/thenervelab/hippius-mem/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/thenervelab/hippius-mem/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/thenervelab/hippius-mem/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/thenervelab/hippius-mem/releases/tag/v0.1.0
