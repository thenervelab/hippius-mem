//! Crate-wide error type for Hippius Memory core.

use std::collections::BTreeSet;

use crate::domain::{NoteId, Ss58};
use crate::identity::RosterCodeInput;

/// The single error type returned across the Hippius Memory core library.
///
/// # Stability
///
/// Every variant is a stable contract callers may match on. `#[non_exhaustive]`
/// reserves room to add categories without a breaking change as the crate grows.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MemError {
    /// A memory note was requested by id but does not exist in the store.
    #[error("note {id} not found")]
    NotFound {
        /// The note id that was looked up.
        id: String,
    },
    /// An object-storage (S3 gateway) operation failed.
    //
    // A `String`, not `#[from]` a concrete S3 error: `aws_sdk_s3`'s `SdkError`
    // is generic over the per-operation error type, so a single `#[from]`
    // cannot cover every operation. The S3-store task maps each `SdkError`
    // into this variant via `.to_string()` at the call site.
    #[error("storage error: {0}")]
    Storage(String),
    /// The object store has no create-only write, so nothing was written.
    ///
    /// Apart from [`Storage`](Self::Storage) so that a caller which also checks
    /// for the object can use a plain write there, and only there.
    #[error("storage error: create-only writes are not available: {0}")]
    CreateOnlyUnsupported(String),
    /// (De)serialization of a note to/from JSON failed.
    #[error("serialize error: {0}")]
    Serialize(#[from] serde_json::Error),
    /// A ciphertext failed authentication or could not be decrypted.
    //
    // Deliberately carries no inner detail: an AEAD failure must never leak
    // key, nonce, or plaintext material into an error message or log line.
    // The fixed `Display` string is the entire contract.
    #[error("crypto error: ciphertext failed authentication")]
    Crypto,
    /// A filesystem / IO operation failed.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Deriving a cryptographic identity from a mnemonic, or decoding an SS58
    /// address, failed.
    //
    // The payload is `&'static str`, not `String`, on purpose: a mnemonic and
    // its derived seed are secret, so no part of either may reach an error
    // string or log line. A `&'static str` cannot interpolate runtime data, so
    // the no-leak guarantee is enforced by the type, not by a convention every
    // future call site must remember.
    #[error("identity error: {0}")]
    Identity(&'static str),
    /// A value (object key, anchor payload, on-the-wire field) was malformed: it
    /// did not parse or did not meet a format/structure rule.
    //
    // Distinct from `Storage` (the backend worked; the bytes are wrong) and from
    // `Serialize` (a serde failure with a typed source). A caller should surface
    // this as bad input and never retry it.
    #[error("malformed: {0}")]
    Malformed(String),
    /// An operation was refused because a signature, membership, or founder
    /// authorization check failed.
    //
    // Distinct from `Crypto` (a ciphertext that would not decrypt): the bytes are
    // intact but the signer is not permitted. A caller should surface this, not
    // retry it.
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    /// The team key for a given epoch is not in this member's key-ring — they were
    /// never provisioned it (e.g. a member added after the epoch rotated).
    //
    // Distinct from `Crypto`: nothing failed to decrypt; the key is simply absent.
    // The epoch is carried so a caller can report or fetch exactly which key is
    // missing.
    #[error("key unavailable: no team key for epoch {epoch} in this member's ring")]
    KeyUnavailable {
        /// The epoch whose key is missing from the ring.
        epoch: u64,
    },
    /// This machine holds no team key at all yet: it joined from an invite
    /// (which carries no team key) and the founder has not wrapped one to it.
    //
    // Distinct from `KeyUnavailable`, which names one missing epoch of a ring
    // that holds others: here nothing can be written until the founder
    // provisions this member, and the message says how.
    #[error(
        "waiting for the founder to provision this machine: team `{team}` has not wrapped a \
         team key to {member} yet. Send the founder this address; they run \
         `hippius-mem team add-member {member}`; a team with a pinned founder and no member \
         list publishes one first (`hippius-mem publish-membership`), and an open team runs \
         `hippius-mem provision`. This machine loads the key on its next write or refresh; \
         until then nothing is written"
    )]
    AwaitingProvision {
        /// The team this machine is waiting on.
        team: String,
        /// This machine's member address (SS58), for the founder.
        member: String,
    },
    /// A write would seal under an epoch older than the newest one the team's
    /// founder provisioned, so it is refused.
    //
    // A rotation exists to keep new notes from a removed member, who still
    // holds the older keys. A process that never loaded the new key (no
    // mnemonic, or it started before the rotation) would otherwise keep
    // sealing under the old one with nothing reported.
    #[error(
        "team {team} rotated its key to epoch {newest}, and this process holds keys only up to \
         epoch {epoch}, so it refuses to seal a write under the older key; restart it so it loads \
         the new key (with HIPPIUS_MEM_MNEMONIC set if this machine's member key was published \
         with one), or run `hippius-mem doctor` — if this machine never joined and holds no wrap \
         for epoch {newest}, run `hippius-mem join` and ask the founder to `provision` \
         (`provision` never replaces an existing wrap)"
    )]
    EpochSuperseded {
        /// The team that rotated.
        team: String,
        /// The epoch the refused write would have sealed under.
        epoch: u64,
        /// The newest epoch the founder provisioned.
        newest: u64,
    },
    /// A semantic-embedding model could not be loaded or failed to embed text.
    //
    // Its own category, not `Storage` (the S3 gateway) or `Malformed` (bad
    // bytes): a model failure is a distinct fault a caller may treat differently
    // — a load failure is fatal at startup, an inference failure is per-call. The
    // payload is the model backend's own message (`fastembed`/`ort` surface an
    // `anyhow::Error`); it carries no secret material, so a `String` is safe here.
    // Only the opt-in `embeddings` feature ever constructs it, but the variant is
    // always present so the error surface does not change with the feature flag.
    #[error("embedding error: {0}")]
    Embedding(String),
    /// A chain-anchor readback found the block an on-chain
    /// [`AnchorRecord`](crate::AnchorRecord) names, but it is not
    /// on the finalized chain: either its height is above the current
    /// finalized head, or the canonical block at its height has a different
    /// hash (an orphaned/reorged-out block an archive node still retains).
    //
    // Distinct from `Storage` (the RPC/backend call itself failed): every call
    // in the finality check succeeded and disagreed. A bucket can anchor a
    // remark on a block later reorged out; trusting that remark without this
    // check would let the bucket forge an on-chain anchor the reconciler
    // exists to catch. A caller should surface this as an anchor-forgery
    // signal, not retry it — the named block will never become canonical at
    // its height.
    #[error("anchor block {block_hash} is not on the finalized chain")]
    AnchorNotFinalized {
        /// The anchor block hash that failed the finality check.
        block_hash: String,
    },
    /// An [`edit`](crate::MemoryStore::edit_with_precondition) carried a
    /// compare-and-swap precondition that did not hold: the note's current content
    /// differs from the version the caller expected, so the write was refused
    /// before any change was made.
    //
    // Optimistic-concurrency guard for agent read-modify-write: the caller passes
    // the content version it read (the ciphertext's hex BLAKE3, from `get`); a
    // mismatch means a concurrent write landed first. A caller should re-read and
    // retry, never blind-retry — the same precondition would fail again. The
    // hashes are rendered hex (not raw `Blake3Hash`) so the whole contract lives
    // in the `Display` string. Scope: the check runs under this machine's
    // writer lock against an index that holds every op this machine committed,
    // and the edit first syncs any author whose head moved, so an edit from this
    // machine, or from another machine before the call, conflicts; one committed
    // on another machine during the call still converges last-writer-wins.
    #[error(
        "edit precondition failed: note changed since it was read (expected {expected}, now {actual})"
    )]
    Conflict {
        /// The content version the caller expected (hex BLAKE3 of the ciphertext).
        expected: String,
        /// The note's actual current content version.
        actual: String,
    },
    /// A [`remember`](crate::MemoryStore::remember) was refused because the
    /// candidate summary is a near-duplicate of an existing live note — the
    /// write-time dedup gate protecting recall precision from accumulation.
    //
    // A soft refusal, not a hard fault: the caller has three good moves the
    // message names — edit the existing note, `link` it with a supersedes /
    // duplicates rel, or set `force` to write anyway. The message names the
    // MCP tool (`link`), not the core method (`relate`): at the LLM boundary
    // this string is the agent's instruction sheet, and no tool named `relate`
    // exists on the wire. `existing` is a typed
    // `NoteId` (not a `String` like `NotFound`) because it always comes from the
    // index as a real id the caller can act on directly, never from unparsed wire
    // input. `similarity` is in `[0, 1]`: cosine on a semantic build, token-set
    // Jaccard on a lexical build (which only catches near-identical summaries).
    #[error(
        "near-duplicate of note {existing} (similarity {similarity:.3}): edit that note, link it with rel=supersedes/duplicates, or retry with force to write anyway"
    )]
    NearDuplicate {
        /// The existing live note the candidate most resembles.
        existing: NoteId,
        /// Similarity in `[0, 1]` to `existing` — cosine on a semantic build,
        /// token-set Jaccard on a lexical build.
        similarity: f32,
    },
    /// The team's founder has no published member key, so a new epoch would
    /// be wrapped to every member but the founder (or to no one), or the
    /// founder cannot be sent a key share. On an open team (no manifest, no
    /// pin) it names the rotating author, which is the only signer a wrap of
    /// that rotation must reach.
    //
    // A rotation refuses this BEFORE it writes a wrap: the founder reads a
    // rotated epoch only from a wrap addressed to its own member key, so an
    // epoch minted without one is lost to the founder once the rotating
    // process exits, and only the founder (or the recovery key) can wrap it.
    #[error(
        "the founder {founder} of team {team} has no published member key, so no wrap of a new \
         epoch or key share can be addressed to it; run `hippius-mem join` on the founder's \
         machine (no mnemonic is needed; `rotate` and `remove` publish a missing key \
         themselves), then retry"
    )]
    FounderHasNoMemberKey {
        /// The team whose founder has no member key.
        team: String,
        /// The founder's address.
        founder: String,
    },
    /// A member's published member key does not carry the encryption keys
    /// the team manifest commits to for that member, so no team key or key
    /// share may be sealed to it (an older record put back into the bucket,
    /// or a re-key the founder has not accepted), or it carries no ML-KEM-768
    /// key under a hybrid manifest that commits to none for the member. `guidance` says who
    /// repairs it and how.
    #[error("team {team}: {guidance}")]
    MemberKeyNotCommitted {
        /// The team.
        team: String,
        /// The member's address.
        member: String,
        /// The repair, as `stale_member_key_guidance` or
        /// `classical_member_key_guidance` words it.
        guidance: String,
    },
    /// WS-C: a member's next re-key statement would carry the largest
    /// counter, after which no statement could ever replace it, so none is
    /// signed. Reachable only through the member's own earlier statements.
    #[error(
        "team {team}: member {member} cannot sign another re-key statement: its counter would \
         reach the maximum. Ask the founder to remove the member and add them back, which \
         starts a new commitment"
    )]
    RekeyCounterExhausted {
        /// The team.
        team: String,
        /// The member's address.
        member: String,
    },
    /// Hybrid (post-quantum) wraps are required, but these members the
    /// manifest authorizes have published no ML-KEM-768 key, so only an
    /// X25519-only wrap could be sealed to them. Refused before any write.
    #[error(
        "hybrid key wraps are required, but {count} member(s) of team {team} have published no \
         ML-KEM-768 key ({list}); each must upgrade and run `hippius-mem join`, or run without \
         --require-hybrid",
        count = members.len(),
        list = members.join(", ")
    )]
    ClassicalMemberKeys {
        /// The team.
        team: String,
        /// The members with no ML-KEM-768 key.
        members: Vec<String>,
    },
    /// The team has no rekey in progress: no rekey target signed by the
    /// founder (or recovery key) is published.
    #[error(
        "team {team} has no rekey in progress; the founder runs `hippius-mem admin rekey` first"
    )]
    NoRekeyTarget {
        /// The team.
        team: String,
    },
    /// `admin rekey --finish` refused because notes still sit under epochs
    /// older than the rekey target. Nothing was deleted.
    #[error(
        "the rekey of team {team} to epoch {target_epoch} is not finished: {pending} note(s) still \
         sit under older epochs (nothing was deleted); run `hippius-mem admin rekey --status`"
    )]
    RekeyIncomplete {
        /// The team.
        team: String,
        /// The epoch every note must be under.
        target_epoch: u64,
        /// How many notes still sit under an older epoch.
        pending: usize,
    },
    /// `admin rekey --finish` refused because a note's re-sealed content did
    /// not open under the new epoch. Nothing was deleted.
    #[error(
        "the rekey of team {team} cannot finish: {failed} note(s) under the new epoch did not \
         open on this machine (nothing was deleted): {detail}"
    )]
    RekeyUnverified {
        /// The team.
        team: String,
        /// How many notes failed.
        failed: usize,
        /// The first failures, for the operator.
        detail: String,
    },
    /// The member key published for this machine's author names another
    /// x25519 key than the one `HIPPIUS_MEM_MNEMONIC` derives, so a rotation
    /// would wrap the new epoch to a key this mnemonic cannot open, or would
    /// have to replace the published key and leave the older epochs wrapped to
    /// the old one. Refused before any write.
    #[error(
        "the member key published for {member} on team {team} was made with another mnemonic \
         or seed than this machine's author_seed_hex and HIPPIUS_MEM_MNEMONIC (when set); set \
         HIPPIUS_MEM_MNEMONIC to the mnemonic this machine joined with, or run \
         `hippius-mem join --replace-key` to re-key on purpose (epochs already wrapped to the old \
         key then stay unreadable to this machine without the old mnemonic or seed, and the \
         founder must run `hippius-mem rotate` for the new key to receive a new epoch)"
    )]
    MemberKeyMismatch {
        /// The team.
        team: String,
        /// The author whose published member key differs.
        member: String,
    },
    /// A wrap slot of the epoch a rotation picked was already taken by another
    /// object (such as a concurrent rotation), so this rotation did not claim
    /// the epoch and wrote no member wraps.
    #[error(
        "team {team} already has a key for epoch {epoch}; refusing to mint it again (another \
         rotation published it while this one ran)"
    )]
    EpochTaken {
        /// The team whose epoch is taken.
        team: String,
        /// The epoch that already has a key.
        epoch: u64,
    },
    /// Whether the founder's claim wrap for `epoch` landed could not be
    /// confirmed (the write or its read-back failed, or the read-back disagreed
    /// with a reported success). No member wraps were written and no wraps were
    /// deleted.
    #[error(
        "could not confirm whether team {team} claimed epoch {epoch}: {source}; no member wraps \
         were written. Run `hippius-mem provision`, then `hippius-mem doctor`; if epoch {epoch} \
         was not created, run `hippius-mem rotate` again"
    )]
    RotationClaimUnknown {
        /// The team whose rotation claim could not be confirmed.
        team: String,
        /// The epoch whose founder claim wrap could not be confirmed.
        epoch: u64,
        /// The underlying write or read-back failure.
        #[source]
        source: Box<MemError>,
    },
    /// The founder's claim wrap for `epoch` succeeded (so `epoch` is now active
    /// for the founder), but distributing member wraps or confirming the
    /// founder's slot afterward did not finish.
    #[error(
        "{}",
        format_rotation_partly_distributed(team, *epoch, *reason, wrapped, missing, source)
    )]
    RotationPartlyDistributed {
        /// The team whose rotation claimed the new epoch.
        team: String,
        /// The claimed epoch, now active for the founder.
        epoch: u64,
        /// Which post-claim step did not finish.
        reason: RotationIncompleteReason,
        /// Members confirmed to hold an accepted wrap of `epoch` (including the
        /// founder and any already-accepted member wraps kept during
        /// distribution).
        wrapped: BTreeSet<Ss58>,
        /// Every authorized member whose wrap of `epoch` was not confirmed.
        missing: BTreeSet<Ss58>,
        /// The underlying distribution or verification error.
        #[source]
        source: Box<MemError>,
    },
    /// After the founder claimed `epoch`, another change reached the same epoch
    /// (another key's published key check was found before member distribution,
    /// or the founder's wrap slot was missing or changed when read back after
    /// distribution). Members may hold different keys for `epoch`.
    #[error(
        "{}",
        format_rotation_conflict(
            team,
            *epoch,
            *reason,
            wrapped,
            missing,
            distribution_error.as_deref()
        )
    )]
    RotationConflict {
        /// The team whose rotation hit a conflict.
        team: String,
        /// The epoch where the conflict was detected.
        epoch: u64,
        /// Which check detected the conflict.
        reason: RotationConflictReason,
        /// Members confirmed to hold an accepted wrap before the conflict was
        /// detected (excludes the founder when the founder's own slot was
        /// missing or changed).
        wrapped: BTreeSet<Ss58>,
        /// Authorized members without a confirmed wrap from this rotation.
        missing: BTreeSet<Ss58>,
        /// The member-wrap distribution error when distribution also failed in
        /// the same rotation.
        distribution_error: Option<Box<MemError>>,
    },
    /// A pinned-founder team has no membership manifest signed by that founder,
    /// so a membership-shaped operation (e.g. key rotation) fails closed.
    //
    // Distinct from `Unauthorized` (the caller may well be the pinned founder)
    // and from `Storage` (the bucket answered; the trusted object is absent).
    // The pin makes "no manifest" indistinguishable from "the untrusted bucket
    // withheld or replaced the manifest", so the safe behaviour is refusal; the
    // fix the message names is publishing membership under the pin.
    #[error(
        "no trusted membership manifest for team {team}: the pinned founder has published none \
         (or the bucket withheld it); publish membership (e.g. `publish-membership` or \
         `rotate --members`) before rotating"
    )]
    ManifestUnavailable {
        /// The team whose pinned founder has no trusted manifest.
        team: String,
    },

    /// A fetched blob exceeded the in-memory read cap.
    ///
    /// A DISTINCT variant (not [`MemError::Storage`]) precisely so callers that can
    /// degrade gracefully on an oversized object match it: snapshot loading falls
    /// back to an older checkpoint or a full op-log replay rather than aborting,
    /// while a note fetch treats it as the fault it is. The cap bounds a
    /// hostile/compromised gateway, whose bytes are otherwise buffered before any
    /// integrity check runs.
    #[error("blob {key} exceeds the {cap}-byte read cap")]
    BlobTooLarge {
        /// The object key whose body exceeded the cap.
        key: String,
        /// The byte cap that was exceeded.
        cap: usize,
    },

    /// A note's stored ciphertext failed its integrity check: its hash is not the
    /// one its signed op attests, or it does not decrypt under this machine's key.
    //
    // Distinct from `NotFound` (the note exists in the op-log; re-creating it
    // would duplicate it) and from `Storage` (the gateway answered; the bytes are
    // wrong, so a retry returns the same bytes). `reason` is a fixed string, never
    // data from the note.
    #[error(
        "note {id} failed its integrity check: {reason}; the stored object was altered, \
         replaced, or sealed under another key, so it is not served; run `hippius-mem \
         reconcile`, and `hippius-mem doctor` to check the team key"
    )]
    Integrity {
        /// The note whose ciphertext failed the check.
        id: String,
        /// Which check failed.
        reason: IntegrityFailure,
    },

    /// Another process on this machine held the cross-process writer lock for the
    /// whole wait, so the write was refused before anything was appended.
    //
    // A refusal, not a degraded write: minting without the lock while a live
    // peer holds it forks this author's chain against the peer's write, and the
    // fork can drop either op. Nothing was written, so a retry is safe.
    #[error(
        "the writer lock {} stayed held for {waited:?}, so nothing was written; the holder is \
         another hippius-mem write on this machine, usually one waiting on a slow or \
         unresponsive storage gateway, or a stuck hippius-mem process; retry the write",
        path.display()
    )]
    WriterLockBusy {
        /// The lock file that stayed held.
        path: std::path::PathBuf,
        /// How long the write waited.
        waited: std::time::Duration,
    },

    /// This machine's team key for an epoch is not the team's: the team's
    /// published key check is another key's, so the write was refused.
    //
    // A wrong but well-formed key decrypts nothing and fails nothing on its own:
    // reads come back empty and writes are sealed where no teammate can read
    // them. The message names both places the key comes from.
    #[error(
        "this machine's team key for team {team} epoch {epoch} does not match the team's \
         published key check {object_key}, so writes are refused; set the correct key in \
         team_key_hex, or in HIPPIUS_MEM_TEAM_KEY_HEX if that is set, restart, and run \
         `hippius-mem doctor` to confirm. If this key is the right one and the check is wrong, \
         `hippius-mem admin keycheck publish --replace` replaces it"
    )]
    TeamKeyMismatch {
        /// The team whose key check failed.
        team: String,
        /// The epoch whose key does not match.
        epoch: u64,
        /// The key-check object the key was compared against.
        object_key: String,
    },

    /// The gateway did not confirm an op append, so whether the write landed is
    /// unknown. The op stays recorded as pending on this machine, and the next
    /// write under this identity here completes it, so the write lands then,
    /// unless `gc` reclaimed the note's blob in between: that write drops it.
    //
    // Not a plain failure: the PUT may have landed (the response was lost), and
    // reporting "failed" invited a retry that duplicated the note. Reclaiming
    // the op instead could not be made safe, because a PUT still in flight can
    // land after the reclaim and fork the chain.
    #[error(
        "the storage gateway did not confirm the write of note {note_id}, so it may not be \
         stored yet; do not re-issue it: the next write from this machine under this \
         identity completes it, and `get` then finds the note (unless `gc` reclaims the \
         note's blob first, which drops this write)"
    )]
    WriteOutcomeUnknown {
        /// The note the unconfirmed op acts on.
        note_id: String,
        /// Why the append was not confirmed.
        #[source]
        source: Box<MemError>,
    },

    /// An edit with `expected_version` could not confirm it had seen every write
    /// made on this machine: other processes here kept committing while it
    /// synced, so nothing was written.
    #[error(
        "other hippius-mem processes on this machine kept writing while this edit synced to \
         check its expected_version, so nothing was written; retry the edit"
    )]
    EditPreconditionBusy,

    /// The local writer-tip file could not be updated, so a write that would
    /// otherwise leave the next writer on this machine chaining to a stale tip was
    /// refused before its op was appended.
    #[error(
        "cannot update the writer tip file {}, so nothing was written; make sure the state \
         directory is writable (HIPPIUS_MEM_STATE_DIR overrides it)",
        path.display()
    )]
    WriterTip {
        /// The tip file that could not be written.
        path: std::path::PathBuf,
        /// The I/O failure.
        #[source]
        source: std::io::Error,
    },

    /// Rotating the team's recovery key was refused before any write because
    /// one or more recovery-signed wraps could not be safely replaced with
    /// founder-signed wraps.
    #[error(
        "cannot safely migrate recovery-signed wraps before rotating the recovery key for team \
         {team} (nothing was written; resolve the issues below or pass \
         `--rotate-recovery --force` to proceed anyway):\n{}",
        format_recovery_migration_issues(issues)
    )]
    RecoveryMigrationBlocked {
        /// The team whose recovery-key rotation was refused.
        team: String,
        /// Every blocking issue found during the pre-rotation audit.
        issues: Vec<RecoveryMigrationIssue>,
    },

    /// Rotating the team's recovery key was aborted before the new recovery key
    /// was published because the bucket state changed during migration or a
    /// written replacement wrap failed read-back verification.
    #[error(
        "aborted recovery-key rotation for team {team} before publishing the new recovery key: \
         {reason}"
    )]
    RecoveryRotationAborted {
        /// The team whose recovery-key rotation was aborted.
        team: String,
        /// Why the rotation was aborted.
        reason: RecoveryRotationAbort,
    },

    /// No local state directory resolved from the environment, so a founder or
    /// admin action that requires the confirmed roster file and admin lock
    /// refused before touching the bucket.
    #[error(
        "no local state directory resolved for team {team}; set HIPPIUS_MEM_STATE_DIR, \
         XDG_STATE_HOME, XDG_DATA_HOME, or HOME before running founder or admin roster commands"
    )]
    StateDirUnavailable {
        /// The team whose state directory could not be resolved.
        team: String,
    },

    /// Another admin command on this machine held the per-team admin lock for
    /// the entire wait budget, so nothing was written.
    #[error(
        "another admin command is already running for this team (lock {} stayed held for \
         {waited:?}); wait for it to finish and retry",
        path.display()
    )]
    AdminLockBusy {
        /// The lock file that stayed held.
        path: std::path::PathBuf,
        /// How long the command waited.
        waited: std::time::Duration,
    },

    /// The per-team admin lock could not be opened or acquired, so the command
    /// refused instead of running unserialized.
    #[error(
        "could not acquire the admin lock at {}: {source}; ensure the state directory is \
         writable (HIPPIUS_MEM_STATE_DIR overrides it)",
        path.display()
    )]
    AdminLockUnavailable {
        /// The lock file path.
        path: std::path::PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The local `confirmed-roster.json` file exists but could not be read,
    /// parsed, or verified. Founder and admin actions never treat a bad file as
    /// missing and never overwrite it automatically.
    #[error(
        "local confirmed roster file {} is invalid: {reason}; inspect the state directory or \
         run `hippius-mem admin roster reset --yes` only for a deliberate new start",
        path.display()
    )]
    ConfirmedRosterInvalid {
        /// The local confirmed roster file path.
        path: std::path::PathBuf,
        /// Why the file was rejected.
        #[source]
        reason: ConfirmedRosterFileError,
    },

    /// Serializing the confirmed roster chain would exceed the configured byte
    /// limit, so the action refused before any bucket write.
    #[error(
        "confirmed roster history for team {team} ({size} bytes) exceeds the {cap}-byte limit; \
         refusing before writing to the bucket"
    )]
    ConfirmedRosterTooLarge {
        /// The team name.
        team: String,
        /// The serialized size in bytes.
        size: usize,
        /// The maximum permitted size in bytes.
        cap: usize,
    },

    /// This machine has no confirmed roster matching the current bucket state,
    /// so the operator must inspect and confirm it before running founder or
    /// key-sharing commands.
    #[error("{}", format_confirmation_required(team, *has_manifest))]
    RosterConfirmationRequired {
        /// The team name.
        team: String,
        /// Whether the bucket currently elects a valid manifest (`false` means
        /// the confirmation code is the literal `none`).
        has_manifest: bool,
    },

    /// The operator-supplied roster code did not match the strictly resolved
    /// tip manifest (or `none` state), so nothing was written.
    #[error(
        "supplied roster code `{supplied}` does not match the current roster for team {team}; \
         run `hippius-mem admin roster show` to review the current roster and code"
    )]
    RosterCodeMismatch {
        /// The team name.
        team: String,
        /// The code the operator supplied.
        supplied: RosterCodeInput,
    },

    /// One or more manifests recorded in this machine's confirmed roster chain
    /// are missing (or not present with identical verified content) in the
    /// bucket.
    #[error(
        "confirmed roster manifest version(s) {missing_versions:?} for team {team} are missing \
         from the bucket; retry in case the bucket listing lags, then run `hippius-mem admin \
         roster restore --yes` to republish the already-signed manifests"
    )]
    MissingConfirmedManifests {
        /// The team name.
        team: String,
        /// Versions from the confirmed chain absent from the bucket.
        missing_versions: Vec<u64>,
    },

    /// The bucket holds an authorized manifest history that conflicts with this
    /// machine's confirmed roster chain.
    #[error(
        "confirmed roster conflict for team {team}: {detail}; run `hippius-mem admin roster \
         show` to inspect (run `hippius-mem admin roster reset --yes` only for a deliberate \
         new start)"
    )]
    RosterConflict {
        /// The team name.
        team: String,
        /// Neutral summary of the disagreement.
        detail: String,
    },

    /// The confirmed roster chain starts at a different anchor founder than
    /// this team's pin or bucket genesis.
    #[error(
        "confirmed roster anchor mismatch for team {team}: expected anchor {}, but the local \
         confirmed roster starts at {}; check `founder_ss58` or run `hippius-mem admin roster \
         reset --yes` only for a deliberate new start",
        expected_anchor.as_str(),
        saved_anchor.as_str()
    )]
    RosterAnchorMismatch {
        /// The team name.
        team: String,
        /// The anchor founder required by the pin or bucket genesis.
        expected_anchor: Ss58,
        /// The anchor founder at the start of the saved chain.
        saved_anchor: Ss58,
    },

    /// An unfinished manifest publish (`pending`) is recorded on this machine
    /// and is not elected as the tip in the bucket.
    #[error(
        "team {team} has an unfinished manifest publish at version {version} ({detail}); run \
         `hippius-mem admin roster restore --yes` to finish publishing it before running \
         further founder actions"
    )]
    RosterPublishPending {
        /// The team name.
        team: String,
        /// The pending manifest version.
        version: u64,
        /// Why it could not be finalized automatically.
        detail: String,
    },

    /// Publishing a new manifest did not finish after `pending` was saved
    /// locally: the manifest may or may not have been published to the bucket,
    /// and the `pending` record remains on disk until inspected and finished.
    #[error(
        "publishing manifest version {version} for team {team} did not finish (it may or may \
         not have been published to the bucket): {source}; the pending manifest remains recorded \
         locally — run `hippius-mem admin roster show`, then `hippius-mem admin roster restore \
         --yes` if needed"
    )]
    RosterPublishOutcomeUnknown {
        /// The team name.
        team: String,
        /// The pending manifest version.
        version: u64,
        /// The underlying storage, read-back, or verification failure.
        #[source]
        source: Box<MemError>,
    },

    /// The new manifest WAS published to the bucket and verified, but updating
    /// the local confirmed roster file to clear `pending` failed. Later steps
    /// (such as key rotation) were not run.
    #[error(
        "manifest version {version} for team {team} WAS published to the bucket, but confirming \
         it in the local file {} failed: {source}; later steps were not run. Fix local \
         state-directory write access, then run `hippius-mem admin roster show` and \
         `hippius-mem admin roster restore --yes` if needed",
        path.display()
    )]
    RosterPublishedButConfirmationFailed {
        /// The team name.
        team: String,
        /// The manifest version that was published.
        version: u64,
        /// The local confirmed roster file path.
        path: std::path::PathBuf,
        /// The local I/O error.
        #[source]
        source: std::io::Error,
    },

    /// `admin roster confirm` was run when this machine already has a confirmed
    /// roster state that cannot be confirmed again.
    #[error(
        "team {team} already has a confirmed roster on this machine; run `hippius-mem admin \
         roster show` to inspect it (use `hippius-mem admin roster reset --yes` only for a \
         deliberate new start)"
    )]
    ConfirmedRosterAlreadyExists {
        /// The team name.
        team: String,
    },

    /// `admin roster restore` could not complete safely.
    #[error("could not restore confirmed roster for team {team}: {detail}")]
    RosterRestoreRefused {
        /// The team name.
        team: String,
        /// Why the restore stopped.
        detail: String,
    },

    /// Founder recovery on a rotated team was refused before any write because
    /// one or more old-epoch wraps could not be safely migrated to wraps signed
    /// by the recovery identity.
    #[error(
        "cannot safely migrate existing epoch wraps before founder recovery for team {team} \
         (nothing was written; resolve the issues below or pass `recover --force` to skip \
         those old epochs and still mint a new epoch — notes sealed under skipped epochs may \
         stay unreadable):\n{}",
        format_recovery_migration_issues(issues)
    )]
    FounderRecoveryMigrationBlocked {
        /// The team whose founder recovery was refused.
        team: String,
        /// Every old-epoch blocking issue found during the pre-write audit.
        issues: Vec<RecoveryMigrationIssue>,
    },

    /// Founder recovery on a rotated team was refused before any write because
    /// one or more live members holding an accepted wrap at an epoch above 0
    /// (or a historical wrap from an earlier unrotated recovery) have no usable
    /// member key to receive the new epoch (`--force` never skips this).
    #[error(
        "cannot prepare the new epoch for founder recovery on team {team} because live member(s) \
         holding an existing epoch (such as epoch {epoch}) have no usable member key (`--force` \
         cannot skip this; nothing was written):\n{}",
        format_recovery_migration_issues(issues)
    )]
    FounderRecoveryRequiredRecipientsUnusable {
        /// The team whose founder recovery was refused.
        team: String,
        /// An existing epoch above 0 held by one of the unusable required
        /// recipients (the highest among `issues`).
        epoch: u64,
        /// Every required live member whose member key is missing, invalid, or
        /// low-order, each paired with an epoch at which that member holds a
        /// wrap.
        issues: Vec<RecoveryMigrationIssue>,
    },

    /// Founder recovery aborted before the new manifest was published because
    /// bucket state changed during preparation, a read-back or key-check check
    /// failed, or pre-publish verification did not pass.
    #[error(
        "aborted founder recovery for team {team} before publishing the new manifest: {reason}"
    )]
    FounderRecoveryAborted {
        /// The team whose founder recovery was aborted.
        team: String,
        /// Why founder recovery was aborted.
        reason: FounderRecoveryAbort,
    },

    /// Founder recovery WAS published to the bucket, but post-publish
    /// verification did not confirm that the newly published manifest still
    /// elects the new epoch as the newest accepted epoch.
    #[error(
        "founder recovery for team {team} (manifest version {version}) IS published, but \
         post-publish verification did not confirm epoch {expected_epoch} as the newest accepted \
         epoch ({detail}); nobody should restart or write notes until the new founder configures \
         `author_seed_hex` and `founder_ss58` and runs `hippius-mem rotate`"
    )]
    FounderRecoveryPostPublishEpochCheckFailed {
        /// The team whose recovery manifest was published.
        team: String,
        /// The manifest version that was published.
        version: u64,
        /// The newly minted epoch expected to be elected as newest accepted.
        expected_epoch: u64,
        /// Neutral description of what post-publish verification observed.
        detail: String,
    },

    /// The confirmed manifest history includes a founder handover, and an
    /// earlier provisioner no longer accepted by the live manifest signed a
    /// wrap above the newest currently accepted epoch.
    #[error(
        "team {team} has a wrap at epoch {historical_epoch} signed by an earlier, no longer \
         accepted provisioner from the confirmed roster history, above the newest accepted epoch \
         {newest_accepted_epoch}; nothing was written. Nobody should restart member sessions or \
         write new notes until `hippius-mem rotate` has finished as the current founder"
    )]
    PostRecoveryRotationRequired {
        /// The team affected.
        team: String,
        /// Highest historical-only wrap epoch found within the scan window.
        historical_epoch: u64,
        /// Newest epoch currently accepted under the live manifest (`0` if none
        /// above 0).
        newest_accepted_epoch: u64,
    },
}

/// Why a local `confirmed-roster.json` file was rejected
/// ([`MemError::ConfirmedRosterInvalid`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfirmedRosterFileError {
    /// Reading the file failed with an OS I/O error other than `NotFound`.
    Unreadable(String),
    /// The file exceeded the read size limit.
    Oversized {
        /// The byte cap that was exceeded.
        cap: usize,
    },
    /// The file's `version` field is not supported by this build.
    UnsupportedVersion {
        /// Version tag found in the file.
        found: u32,
        /// Version tag supported by this build.
        supported: u32,
    },
    /// The file did not parse strictly as the expected JSON schema.
    Malformed(String),
    /// The file records a different team than the store is configured for.
    WrongTeam {
        /// Team configured on the store.
        expected: String,
        /// Team recorded in the file.
        found: String,
    },
    /// One or more entries failed signature, team, identity-point, version
    /// ordering, or chain-election verification.
    InvalidChain(String),
}

impl std::fmt::Display for ConfirmedRosterFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(detail) => write!(f, "could not read file: {detail}"),
            Self::Oversized { cap } => write!(f, "file exceeds the {cap}-byte limit"),
            Self::UnsupportedVersion { found, supported } => write!(
                f,
                "unsupported format version {found} (this build supports version {supported})"
            ),
            Self::Malformed(detail) => write!(f, "malformed JSON: {detail}"),
            Self::WrongTeam { expected, found } => {
                write!(f, "file is for team {found:?}, expected {expected:?}")
            }
            Self::InvalidChain(detail) => write!(f, "saved chain failed verification: {detail}"),
        }
    }
}

impl std::error::Error for ConfirmedRosterFileError {}

fn format_confirmation_required(team: &str, has_manifest: bool) -> String {
    if has_manifest {
        format!(
            "no confirmed roster is recorded on this machine for team {team}; run `hippius-mem \
             admin roster show` to review every member and the roster code, then run `hippius-mem \
             admin roster confirm <code>` (or pass `--roster-code <code>`)"
        )
    } else {
        format!(
            "no confirmed roster is recorded on this machine for team {team} (no valid manifest \
             is published, and the bucket already holds manifest or key objects); run \
             `hippius-mem admin roster show`, then confirm with `hippius-mem admin roster confirm \
             none` (or pass `--roster-code none`)"
        )
    }
}

/// One blocking problem found while auditing recovery-signed wraps before
/// rotating a team's recovery key ([`MemError::RecoveryMigrationBlocked`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecoveryMigrationIssue {
    /// The epoch of the wrap slot that could not be safely migrated.
    pub epoch: u64,
    /// The live member address whose wrap slot is affected.
    pub recipient: Ss58,
    /// Why this slot could not be safely migrated.
    pub reason: RecoveryMigrationReason,
}

impl std::fmt::Display for RecoveryMigrationIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "epoch {}, member {}: {}",
            self.epoch,
            self.recipient.as_str(),
            self.reason
        )
    }
}

/// Why a recovery-signed wrap slot could not be safely migrated to a
/// founder-signed wrap ([`RecoveryMigrationIssue`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum RecoveryMigrationReason {
    /// This machine does not hold the team key for the epoch.
    MissingHeldKey,
    /// This machine's held key for the epoch differs from the key opened from
    /// the founder's own wrap.
    HeldKeyMismatchesFounderWrap,
    /// This machine's held key for the epoch differs from the team's published
    /// key check.
    HeldKeyMismatchesKeyCheck,
    /// No trusted source (founder wrap or usable published key check) confirms
    /// this machine's held key for the epoch.
    HeldKeyUnverified,
    /// The recipient has no verified published member key.
    MissingMemberKey,
    /// The recipient's published member key is a low-order X25519 point.
    LowOrderMemberKey,
    /// The founder's published member key does not match any of the supplied
    /// founder identities, so the replacement wrap could not be opened and
    /// checked.
    FounderIdentityMismatch,
    /// The founder has no accepted wrap of its own for this epoch (the slot is
    /// missing, oversized, malformed, or signed by an unaccepted provisioner).
    MissingFounderWrap,
    /// The founder's slot holds an accepted founder-signed wrap for this epoch,
    /// but none of the supplied founder identities could open it.
    FounderWrapUnopenable,
    /// This machine's held key for the epoch differs from the key opened from
    /// this author's own accepted wrap.
    HeldKeyMismatchesAuthorWrap,
    /// This machine's held key for the epoch differs from the key opened from
    /// the recovery identity's existing wrap.
    HeldKeyMismatchesRecoveryWrap,
    /// The recovery identity's slot already holds a wrap signed by the recovery
    /// key for this epoch, but the supplied recovery identity could not open it.
    RecoveryWrapUnopenable,
    /// The recipient's published member key does not carry the encryption
    /// keys the live manifest commits to for it.
    UncommittedMemberKey,
    /// The recipient's published member key has no ML-KEM-768 key, and the live
    /// hybrid manifest does not commit to it.
    ClassicalMemberKey,
    /// The wrap was signed by an earlier provisioner that the live manifest no
    /// longer accepts (for example after an earlier recovery that did not
    /// rotate the team key), so it cannot be migrated and notes sealed under
    /// this epoch may stay unreadable.
    NoLongerAcceptedProvisioner,
}

impl std::fmt::Display for RecoveryMigrationReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MissingHeldKey => "this machine does not hold the team key for this epoch",
            Self::HeldKeyMismatchesFounderWrap => {
                "this machine's held key does not match the key inside the founder's wrap"
            }
            Self::HeldKeyMismatchesKeyCheck => {
                "this machine's held key does not match the team's published key check; compare \
                 `hippius-mem doctor` on a trusted machine before changing anything"
            }
            Self::HeldKeyUnverified => {
                "no trusted source (accepted wrap or published key check) confirms this machine's \
                 held key"
            }
            Self::MissingMemberKey => "recipient has no verified published member key",
            Self::ClassicalMemberKey => {
                "recipient's published member key has no ML-KEM-768 (post-quantum) key; the \
                 member upgrades hippius-mem and runs `hippius-mem join`"
            }
            Self::LowOrderMemberKey => {
                "recipient's published member key is a low-order X25519 point"
            }
            Self::FounderIdentityMismatch => {
                "founder's published member key does not match any supplied founder identity"
            }
            Self::MissingFounderWrap => {
                "founder has no accepted wrap for this epoch; run `hippius-mem provision \
                 --no-recovery` first to write the founder's wrap, then run this command again"
            }
            Self::FounderWrapUnopenable => {
                "founder's slot holds an accepted founder-signed wrap that could not be opened \
                 with any supplied founder identity; configure the matching founder seed or \
                 HIPPIUS_MEM_MNEMONIC and retry"
            }
            Self::HeldKeyMismatchesAuthorWrap => {
                "this machine's held key does not match the key inside this author's accepted wrap"
            }
            Self::HeldKeyMismatchesRecoveryWrap => {
                "this machine's held key does not match the key inside the recovery identity's \
                 existing wrap"
            }
            Self::RecoveryWrapUnopenable => {
                "the recovery identity's slot holds an accepted wrap signed by the recovery key \
                 that could not be opened with the supplied recovery identity"
            }
            Self::UncommittedMemberKey => {
                "recipient's published member key is not the one the team manifest commits to \
                 (an older record, or a re-key not yet accepted with `hippius-mem provision \
                 --accept-rekey`)"
            }
            Self::NoLongerAcceptedProvisioner => {
                "wrap was signed by an earlier, no longer accepted provisioner and cannot be \
                 migrated (notes sealed under this epoch may stay unreadable)"
            }
        })
    }
}

/// Why a founder recovery aborted before publishing the new manifest
/// ([`MemError::FounderRecoveryAborted`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FounderRecoveryAbort {
    /// Reading back or re-verifying the recovery identity's published member
    /// key did not match the expected verified key.
    MemberKeyReadBackMismatch {
        /// The recovery identity's address.
        member: Ss58,
    },
    /// A wrap slot changed between the initial audit and the pre-write check.
    SlotChangedBeforeWrite {
        /// The epoch of the changed wrap slot.
        epoch: u64,
        /// The member address of the changed wrap slot.
        recipient: Ss58,
    },
    /// Reading back a newly written replacement wrap returned no object.
    ReadBackMissing {
        /// The epoch of the missing wrap slot.
        epoch: u64,
        /// The member address of the missing wrap slot.
        recipient: Ss58,
    },
    /// Reading back a newly written replacement wrap returned different bytes.
    ReadBackMismatch {
        /// The epoch of the mismatched wrap slot.
        epoch: u64,
        /// The member address of the mismatched wrap slot.
        recipient: Ss58,
    },
    /// Opening a read-back wrap addressed to the recovery identity failed or
    /// returned a different key.
    ReadBackRecoveryOpenFailed {
        /// The epoch of the recovery identity's wrap slot.
        epoch: u64,
        /// The recovery identity's address.
        recipient: Ss58,
    },
    /// Publishing or re-verifying the new epoch's key check found another
    /// key's check, an unusable object, or a mismatched read-back.
    NewEpochKeyCheckRefused {
        /// The new epoch whose key check was refused.
        epoch: u64,
    },
    /// Reading back the recovery identity's claim slot for the new epoch did
    /// not match the exact claimed bytes.
    NewEpochClaimChanged {
        /// The new epoch whose claim slot changed.
        epoch: u64,
    },
    /// A planned recipient's wrap slot for the new epoch did not hold the exact
    /// accepted wrap signed by the recovery key in this run.
    NewEpochRecipientNotConfirmed {
        /// The new epoch.
        epoch: u64,
        /// The recipient whose wrap could not be confirmed.
        recipient: Ss58,
    },
    /// The live manifest chain resolved before publishing differed from the
    /// chain resolved at the start of recovery, or the target manifest version
    /// slot was no longer empty.
    ManifestChanged {
        /// The version of the live manifest audited at the start of recovery.
        expected_version: u64,
        /// The version of the manifest resolved before publishing, if any.
        actual_version: Option<u64>,
    },
    /// The pre-publish audit found an accepted wrap that still needs migration
    /// (not allowed by `--force`) or a forced-skipped slot whose bytes changed.
    UnexpectedSlotBeforePublish {
        /// The epoch of the unexpected wrap slot.
        epoch: u64,
        /// The member address of the unexpected wrap slot.
        recipient: Ss58,
    },
    /// A slot this recovery relies on (a migrated wrap or a kept recovery-signed
    /// wrap) was missing, unaccepted, or failed open verification before
    /// publishing.
    ReliedSlotInvalidBeforePublish {
        /// The epoch of the invalid slot.
        epoch: u64,
        /// The member address of the invalid slot.
        recipient: Ss58,
    },
    /// Under the live manifest, the newly minted epoch was not elected as the
    /// newest accepted epoch before publishing.
    LiveManifestEpochMismatch {
        /// The newly minted epoch expected to be elected.
        expected_epoch: u64,
        /// The newest accepted epoch actually elected under the live manifest,
        /// if any.
        elected_epoch: Option<u64>,
    },
    /// Under the planned recovery manifest, the newly minted epoch was not
    /// elected as the newest accepted epoch before publishing.
    PlannedManifestEpochMismatch {
        /// The newly minted epoch expected to be elected.
        expected_epoch: u64,
        /// The newest accepted epoch actually elected under the planned
        /// manifest, if any.
        elected_epoch: Option<u64>,
    },
}

impl std::fmt::Display for FounderRecoveryAbort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberKeyReadBackMismatch { member } => write!(
                f,
                "published member key for recovery identity {} did not read back as expected",
                member.as_str()
            ),
            Self::SlotChangedBeforeWrite { epoch, recipient } => write!(
                f,
                "wrap slot for epoch {epoch}, member {} changed after the audit",
                recipient.as_str()
            ),
            Self::ReadBackMissing { epoch, recipient } => write!(
                f,
                "read-back of wrap for epoch {epoch}, member {} found no object",
                recipient.as_str()
            ),
            Self::ReadBackMismatch { epoch, recipient } => write!(
                f,
                "read-back of wrap for epoch {epoch}, member {} did not match written bytes",
                recipient.as_str()
            ),
            Self::ReadBackRecoveryOpenFailed { epoch, recipient } => write!(
                f,
                "read-back of recovery identity wrap for epoch {epoch}, member {} failed open \
                 verification",
                recipient.as_str()
            ),
            Self::NewEpochKeyCheckRefused { epoch } => write!(
                f,
                "key check for new epoch {epoch} was refused or did not match the new key"
            ),
            Self::NewEpochClaimChanged { epoch } => write!(
                f,
                "recovery identity claim slot for new epoch {epoch} changed before publishing"
            ),
            Self::NewEpochRecipientNotConfirmed { epoch, recipient } => write!(
                f,
                "wrap slot for new epoch {epoch}, member {} did not hold this run's wrap",
                recipient.as_str()
            ),
            Self::ManifestChanged {
                expected_version,
                actual_version,
            } => write!(
                f,
                "live manifest changed before publishing (audited version {expected_version}, \
                 now {actual_version:?})"
            ),
            Self::UnexpectedSlotBeforePublish { epoch, recipient } => write!(
                f,
                "pre-publish audit found an unexpected or modified wrap at epoch {epoch}, member {}",
                recipient.as_str()
            ),
            Self::ReliedSlotInvalidBeforePublish { epoch, recipient } => write!(
                f,
                "pre-publish check found that relied-on wrap for epoch {epoch}, member {} is \
                 missing or no longer valid",
                recipient.as_str()
            ),
            Self::LiveManifestEpochMismatch {
                expected_epoch,
                elected_epoch,
            } => write!(
                f,
                "live manifest did not elect new epoch {expected_epoch} as newest accepted \
                 (elected {elected_epoch:?})"
            ),
            Self::PlannedManifestEpochMismatch {
                expected_epoch,
                elected_epoch,
            } => write!(
                f,
                "planned manifest did not elect new epoch {expected_epoch} as newest accepted \
                 (elected {elected_epoch:?})"
            ),
        }
    }
}

/// Why a recovery-key rotation aborted before publishing the new recovery key
/// ([`MemError::RecoveryRotationAborted`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecoveryRotationAbort {
    /// A wrap slot changed between the initial audit and the pre-write check.
    SlotChangedBeforeWrite {
        /// The epoch of the changed wrap slot.
        epoch: u64,
        /// The member address of the changed wrap slot.
        recipient: Ss58,
    },
    /// Reading back a newly written replacement wrap returned no object.
    ReadBackMissing {
        /// The epoch of the missing wrap slot.
        epoch: u64,
        /// The member address of the missing wrap slot.
        recipient: Ss58,
    },
    /// Reading back a newly written replacement wrap returned different bytes.
    ReadBackMismatch {
        /// The epoch of the mismatched wrap slot.
        epoch: u64,
        /// The member address of the mismatched wrap slot.
        recipient: Ss58,
    },
    /// Opening a read-back replacement wrap for the founder failed or returned
    /// a different key.
    ReadBackFounderOpenFailed {
        /// The epoch of the founder's wrap slot.
        epoch: u64,
        /// The founder's address.
        recipient: Ss58,
    },
    /// The live manifest resolved before publishing differed from the audited
    /// manifest.
    ManifestChanged {
        /// The version of the manifest used for the audit.
        expected_version: u64,
        /// The version of the manifest resolved before publishing, if any.
        actual_version: Option<u64>,
    },
    /// The pre-publish audit found a recovery-signed slot not allowed by
    /// `--force` or a forced-skipped slot whose bytes changed.
    UnexpectedSlotBeforePublish {
        /// The epoch of the unexpected wrap slot.
        epoch: u64,
        /// The member address of the unexpected wrap slot.
        recipient: Ss58,
    },
    /// The pre-publish check found that a planned replacement slot is missing,
    /// oversized, malformed, unaccepted, or (for the founder's own slot) no
    /// longer opens to the verified epoch key.
    ReplacementInvalidBeforePublish {
        /// The epoch of the invalid replacement slot.
        epoch: u64,
        /// The member address of the invalid replacement slot.
        recipient: Ss58,
    },
    /// The pre-publish check found that an existing founder-signed founder wrap
    /// relied on during migration is missing, oversized, malformed, unaccepted,
    /// or no longer opens to the verified epoch key.
    FounderWrapInvalidBeforePublish {
        /// The epoch of the founder's wrap slot.
        epoch: u64,
        /// The founder's address.
        recipient: Ss58,
    },
}

impl std::fmt::Display for RecoveryRotationAbort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SlotChangedBeforeWrite { epoch, recipient } => write!(
                f,
                "wrap slot for epoch {epoch}, member {} changed after the audit",
                recipient.as_str()
            ),
            Self::ReadBackMissing { epoch, recipient } => write!(
                f,
                "read-back of replacement wrap for epoch {epoch}, member {} found no object",
                recipient.as_str()
            ),
            Self::ReadBackMismatch { epoch, recipient } => write!(
                f,
                "read-back of replacement wrap for epoch {epoch}, member {} did not match written \
                 bytes",
                recipient.as_str()
            ),
            Self::ReadBackFounderOpenFailed { epoch, recipient } => write!(
                f,
                "read-back of founder wrap for epoch {epoch}, member {} failed open verification",
                recipient.as_str()
            ),
            Self::ManifestChanged {
                expected_version,
                actual_version,
            } => write!(
                f,
                "live manifest changed before publishing (audited version {expected_version}, \
                 now {actual_version:?})"
            ),
            Self::UnexpectedSlotBeforePublish { epoch, recipient } => write!(
                f,
                "pre-publish audit found an unexpected or modified recovery-signed wrap at epoch \
                 {epoch}, member {}",
                recipient.as_str()
            ),
            Self::ReplacementInvalidBeforePublish { epoch, recipient } => write!(
                f,
                "pre-publish check found that the replacement wrap for epoch {epoch}, member {} \
                 is missing or no longer valid",
                recipient.as_str()
            ),
            Self::FounderWrapInvalidBeforePublish { epoch, recipient } => write!(
                f,
                "pre-publish check found that the founder's wrap for epoch {epoch}, member {} is \
                 missing or no longer opens to the verified key",
                recipient.as_str()
            ),
        }
    }
}

/// Format [`RecoveryMigrationIssue`] lines for [`MemError::RecoveryMigrationBlocked`].
fn format_recovery_migration_issues(issues: &[RecoveryMigrationIssue]) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    for (idx, issue) in issues.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let _ = write!(out, "  - {issue}");
    }
    out
}

/// Which post-claim step did not finish during key rotation
/// ([`MemError::RotationPartlyDistributed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RotationIncompleteReason {
    /// Distributing member wraps failed after the founder's claim succeeded;
    /// the post-distribution check confirmed the founder's wrap slot still
    /// holds the claimed bytes.
    DistributionFailed,
    /// Member wraps were distributed, but reading back the founder's wrap slot
    /// afterward failed, so it could not be checked.
    FounderVerificationFailed,
    /// Distributing member wraps failed and reading back the founder's wrap
    /// slot afterward also failed.
    DistributionAndVerificationFailed,
    /// WS-C: a bucket writer kept replacing the founder's own wrap of the
    /// epoch with an object no reader accepts, even after the rotation wrote
    /// it again from the key in memory. The members listed as wrapped hold the
    /// epoch (the removed member does not), but a founder process started
    /// later cannot open the epoch from the bucket.
    FounderWrapTampered,
}

impl std::fmt::Display for RotationIncompleteReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::DistributionFailed => "distributing member wraps did not finish",
            Self::FounderVerificationFailed => {
                "the founder's wrap slot could not be checked after distribution"
            }
            Self::DistributionAndVerificationFailed => {
                "distributing member wraps did not finish and the founder's wrap slot could not \
                 be checked afterward"
            }
            Self::FounderWrapTampered => {
                "a bucket writer kept replacing the founder's own wrap of this epoch with an \
                 object no reader accepts, even after this rotation wrote it again"
            }
        })
    }
}

/// Which check detected a rotation conflict ([`MemError::RotationConflict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RotationConflictReason {
    /// The published key check for the claimed epoch belongs to another key (or
    /// is unusable), detected before any member wrap was written.
    KeyCheckRefused,
    /// The founder's wrap slot was missing when checked after distribution.
    FounderWrapMissing,
    /// The founder's wrap slot held different content when checked after
    /// distribution.
    FounderWrapChanged,
    /// On an open team, a member's slot already held a wrap that another
    /// member signed, so it may hold a different key.
    OtherSignerWrap,
}

impl std::fmt::Display for RotationConflictReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::KeyCheckRefused => {
                "the published team-key check for this epoch belongs to a different key (or is \
                 unusable), detected before any member wrap was written"
            }
            Self::FounderWrapMissing => {
                "the founder's wrap slot was missing when checked after distribution"
            }
            Self::FounderWrapChanged => {
                "the founder's wrap slot held different content when checked after distribution"
            }
            Self::OtherSignerWrap => "a member's slot already held a wrap from another signer",
        })
    }
}

fn format_ss58_list(members: &BTreeSet<Ss58>) -> String {
    if members.is_empty() {
        return "none".to_owned();
    }
    let mut out = String::new();
    for (idx, member) in members.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(member.as_str());
    }
    out
}

fn format_rotation_partly_distributed(
    team: &str,
    epoch: u64,
    reason: RotationIncompleteReason,
    wrapped: &BTreeSet<Ss58>,
    missing: &BTreeSet<Ss58>,
    source: &MemError,
) -> String {
    let steps = if reason == RotationIncompleteReason::DistributionFailed {
        "run `hippius-mem provision` (do NOT run `rotate` or `remove`), then have members restart"
    } else if reason == RotationIncompleteReason::FounderWrapTampered {
        "the members listed as wrapped hold this epoch and the members not listed do not, so a \
         removal IS effective; this process holds the key, but a founder process started later \
         cannot open this epoch from the bucket and `provision` there cannot repair it. Revoke \
         the bucket sub-token of whoever writes it (a removed member's first), then run \
         `hippius-mem rotate` again (do NOT run `remove` again), and have members restart"
    } else {
        "first run `hippius-mem doctor` on this machine; if it reports a problem with this \
         epoch's key, run `hippius-mem rotate` and do NOT run `hippius-mem provision`; \
         otherwise run `hippius-mem provision`, then have members restart (do NOT run `remove`)"
    };
    format!(
        "team {team} rotated to epoch {epoch} and epoch {epoch} IS active for the founder, but \
         {reason}: {source}; members without a wrap cannot write until they get one — {steps}\n  \
         wrapped ({}): {}\n  missing ({}): {}",
        wrapped.len(),
        format_ss58_list(wrapped),
        missing.len(),
        format_ss58_list(missing),
    )
}

fn format_rotation_conflict(
    team: &str,
    epoch: u64,
    reason: RotationConflictReason,
    wrapped: &BTreeSet<Ss58>,
    missing: &BTreeSet<Ss58>,
    distribution_error: Option<&MemError>,
) -> String {
    let dist_note = distribution_error.map_or_else(String::new, |err| {
        format!("; member wrap distribution also failed: {err}")
    });
    format!(
        "rotation conflict for team {team} epoch {epoch}: another change reached this epoch \
         ({reason}), so members may hold different keys{dist_note}; first run `hippius-mem \
         doctor` on this machine, and then run `hippius-mem rotate` to move to a new epoch — do \
         NOT run `hippius-mem provision` for epoch {epoch} (and do NOT re-run `remove`)\n  \
         wrapped ({}): {}\n  missing ({}): {}",
        wrapped.len(),
        format_ss58_list(wrapped),
        missing.len(),
        format_ss58_list(missing),
    )
}

/// Which integrity check a note's stored ciphertext failed
/// ([`MemError::Integrity`]).
///
/// The two call for different fixes: a hash mismatch means the object was
/// altered or replaced (run `reconcile`), and an undecryptable one usually means
/// this machine holds the wrong team key (run `doctor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IntegrityFailure {
    /// The ciphertext's hash is not the one the note's signed op attests.
    HashMismatch,
    /// The ciphertext does not decrypt under this machine's key.
    Undecryptable,
}

impl std::fmt::Display for IntegrityFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::HashMismatch => "its ciphertext does not match the hash its signed op attests",
            Self::Undecryptable => "its ciphertext does not decrypt under this machine's key",
        })
    }
}

/// Convenience alias for fallible core operations.
pub type Result<T> = std::result::Result<T, MemError>;

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "tests call unwrap_err on Results known to be Err in this branch"
)]
mod tests {
    use super::*;
    use std::error::Error as StdError;

    #[test]
    fn an_integrity_failure_names_which_check_failed() {
        let err = MemError::Integrity {
            id: "mem_x".to_owned(),
            reason: IntegrityFailure::Undecryptable,
        };
        assert!(
            err.to_string()
                .contains("its ciphertext does not decrypt under this machine's key"),
            "{err}"
        );
        assert_eq!(
            IntegrityFailure::HashMismatch.to_string(),
            "its ciphertext does not match the hash its signed op attests"
        );
    }

    /// Drives the `?` operator through `From<serde_json::Error>` so the test
    /// exercises the real propagation path, not just a manual `.into()`.
    fn reparse(raw: &str) -> Result<crate::domain::Note> {
        let note = serde_json::from_str::<crate::domain::Note>(raw)?;
        Ok(note)
    }

    #[test]
    fn not_found_displays_id() {
        let err = MemError::NotFound { id: "mem_x".into() };
        assert!(err.to_string().contains("mem_x"), "got: {err}");
    }

    #[test]
    fn serialize_error_converts_via_from() {
        let err = reparse("not json").unwrap_err();
        assert!(matches!(err, MemError::Serialize(_)), "got: {err:?}");

        let source = StdError::source(&err);
        assert!(
            source
                .and_then(|cause| cause.downcast_ref::<serde_json::Error>())
                .is_some(),
            "expected serde_json::Error preserved in source chain, got: {source:?}",
        );
    }

    #[test]
    fn io_error_converts_via_from() {
        let err = MemError::from(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert!(matches!(err, MemError::Io(_)), "got: {err:?}");

        let source = StdError::source(&err);
        assert!(
            source
                .and_then(|cause| cause.downcast_ref::<std::io::Error>())
                .is_some(),
            "expected std::io::Error preserved in source chain, got: {source:?}",
        );
    }

    #[test]
    fn key_unavailable_names_the_epoch() {
        let err = MemError::KeyUnavailable { epoch: 7 };
        assert!(
            err.to_string().contains("epoch 7"),
            "the error must name the missing epoch: {err}"
        );
        // Distinct category from Crypto: a caller can branch on it.
        assert!(matches!(err, MemError::KeyUnavailable { epoch: 7 }));
    }

    #[test]
    fn embedding_error_is_its_own_category() {
        // A model failure must be a distinct, matchable variant (not folded into
        // Storage), and its Display must carry the backend's detail for diagnosis.
        let err = MemError::Embedding("model file not found".to_owned());
        assert!(matches!(err, MemError::Embedding(_)), "got: {err:?}");
        assert!(
            err.to_string().contains("model file not found"),
            "the embedding error must surface the backend detail: {err}"
        );
    }

    #[test]
    fn anchor_not_finalized_names_the_block_and_is_its_own_category() {
        // Must be distinct from `Storage` so a reconciler caller can branch on
        // "the chain disagreed" (forgery signal) vs. "the RPC call failed"
        // (retryable infra fault) — collapsing the two would hide the forgery
        // case behind a generic backend-error message.
        let err = MemError::AnchorNotFinalized {
            block_hash: "0xdead".to_owned(),
        };
        assert!(matches!(err, MemError::AnchorNotFinalized { .. }));
        assert!(
            err.to_string().contains("0xdead"),
            "the error must name the offending block hash: {err}"
        );
    }

    #[test]
    fn crypto_error_leaks_no_detail() {
        let rendered = MemError::Crypto.to_string();
        assert!(
            !rendered.contains("key"),
            "crypto error must not leak key material: {rendered}",
        );
        assert_eq!(rendered, "crypto error: ciphertext failed authentication");
    }

    #[test]
    fn recovery_migration_blocked_lists_every_epoch_address_and_reason() {
        let recipient = Ss58::new("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY").unwrap();
        let err = MemError::RecoveryMigrationBlocked {
            team: "team-alpha".to_owned(),
            issues: vec![
                RecoveryMigrationIssue {
                    epoch: 1,
                    recipient: recipient.clone(),
                    reason: RecoveryMigrationReason::MissingHeldKey,
                },
                RecoveryMigrationIssue {
                    epoch: 2,
                    recipient: recipient.clone(),
                    reason: RecoveryMigrationReason::LowOrderMemberKey,
                },
            ],
        };
        let rendered = err.to_string();
        assert!(rendered.contains("team-alpha"), "{rendered}");
        assert!(rendered.contains("epoch 1"), "{rendered}");
        assert!(rendered.contains("epoch 2"), "{rendered}");
        assert!(rendered.contains(recipient.as_str()), "{rendered}");
        assert!(
            rendered.contains("does not hold the team key"),
            "{rendered}"
        );
        assert!(rendered.contains("low-order X25519"), "{rendered}");

        let key_check = RecoveryMigrationReason::HeldKeyMismatchesKeyCheck.to_string();
        assert!(
            key_check.contains("hippius-mem doctor") && !key_check.contains("keycheck publish"),
            "{key_check}"
        );
        let missing_founder = RecoveryMigrationReason::MissingFounderWrap.to_string();
        assert!(
            missing_founder.contains("hippius-mem provision --no-recovery"),
            "{missing_founder}"
        );
        let unopenable_founder = RecoveryMigrationReason::FounderWrapUnopenable.to_string();
        assert!(
            unopenable_founder.contains("founder-signed wrap")
                && !unopenable_founder.contains("provision"),
            "{unopenable_founder}"
        );
    }

    #[test]
    fn rotation_outcome_errors_preserve_epoch_members_guidance_and_source() {
        let founder = Ss58::new("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY").unwrap();
        let member = Ss58::new("5DfhGyQdFobKM8NsWvEeAKk5EQQgYe9AydgJ7rMB6E1EqRzV").unwrap();

        let unknown = MemError::RotationClaimUnknown {
            team: "team-alpha".to_owned(),
            epoch: 3,
            source: Box::new(MemError::Storage("timeout".to_owned())),
        };
        let unknown_text = unknown.to_string();
        assert!(unknown_text.contains("epoch 3"), "{unknown_text}");
        assert!(unknown_text.contains("timeout"), "{unknown_text}");
        assert!(
            unknown_text.contains("hippius-mem provision")
                && unknown_text.contains("hippius-mem doctor")
                && unknown_text.contains("hippius-mem rotate"),
            "{unknown_text}"
        );
        assert!(StdError::source(&unknown).is_some());

        let partial = MemError::RotationPartlyDistributed {
            team: "team-alpha".to_owned(),
            epoch: 4,
            reason: RotationIncompleteReason::DistributionFailed,
            wrapped: BTreeSet::from([founder.clone()]),
            missing: BTreeSet::from([member.clone()]),
            source: Box::new(MemError::Storage("put failed".to_owned())),
        };
        let partial_text = partial.to_string();
        assert!(
            partial_text.contains("epoch 4 IS active for the founder")
                && partial_text.contains("cannot write")
                && partial_text.contains("hippius-mem provision")
                && partial_text.contains("do NOT run `rotate` or `remove`")
                && partial_text.contains(founder.as_str())
                && partial_text.contains(member.as_str()),
            "{partial_text}"
        );
        assert!(StdError::source(&partial).is_some());

        let conflict = MemError::RotationConflict {
            team: "team-alpha".to_owned(),
            epoch: 5,
            reason: RotationConflictReason::FounderWrapChanged,
            wrapped: BTreeSet::from([member.clone()]),
            missing: BTreeSet::from([founder.clone()]),
            distribution_error: Some(Box::new(MemError::Storage("member put failed".to_owned()))),
        };
        let conflict_text = conflict.to_string();
        assert!(
            conflict_text.contains("epoch 5")
                && conflict_text.contains("another change reached this epoch")
                && conflict_text.contains("different keys")
                && conflict_text.contains("hippius-mem doctor")
                && conflict_text.contains("hippius-mem rotate")
                && conflict_text.contains("do NOT run `hippius-mem provision`")
                && conflict_text.contains("member put failed")
                && conflict_text.contains(founder.as_str())
                && conflict_text.contains(member.as_str()),
            "{conflict_text}"
        );
    }

    #[test]
    fn founder_recovery_and_post_recovery_errors_render_clear_guidance() {
        let member = Ss58::new("5DfhGyQdFobKM8NsWvEeAKk5EQQgYe9AydgJ7rMB6E1EqRzV").unwrap();

        let blocked = MemError::FounderRecoveryMigrationBlocked {
            team: "team-alpha".to_owned(),
            issues: vec![RecoveryMigrationIssue {
                epoch: 2,
                recipient: member.clone(),
                reason: RecoveryMigrationReason::HeldKeyMismatchesAuthorWrap,
            }],
        };
        let blocked_text = blocked.to_string();
        assert!(
            blocked_text.contains("team-alpha")
                && blocked_text.contains("epoch 2")
                && blocked_text.contains(member.as_str())
                && blocked_text.contains("recover --force"),
            "{blocked_text}"
        );

        let required = MemError::FounderRecoveryRequiredRecipientsUnusable {
            team: "team-alpha".to_owned(),
            epoch: 3,
            issues: vec![RecoveryMigrationIssue {
                epoch: 3,
                recipient: member.clone(),
                reason: RecoveryMigrationReason::MissingMemberKey,
            }],
        };
        let required_text = required.to_string();
        assert!(
            required_text.contains("`--force` cannot skip this")
                && required_text.contains("epoch")
                && required_text.contains(member.as_str()),
            "{required_text}"
        );

        let post_pub = MemError::FounderRecoveryPostPublishEpochCheckFailed {
            team: "team-alpha".to_owned(),
            version: 4,
            expected_epoch: 5,
            detail: "elected None".to_owned(),
        };
        let post_pub_text = post_pub.to_string();
        assert!(
            post_pub_text.contains("IS published")
                && post_pub_text.contains("nobody should restart or write")
                && post_pub_text.contains("hippius-mem rotate"),
            "{post_pub_text}"
        );

        let historical = MemError::PostRecoveryRotationRequired {
            team: "team-alpha".to_owned(),
            historical_epoch: 3,
            newest_accepted_epoch: 0,
        };
        let historical_text = historical.to_string();
        assert!(
            historical_text.contains("epoch 3")
                && historical_text.contains("hippius-mem rotate")
                && historical_text.contains("nothing was written")
                && !historical_text.contains("fresh processes"),
            "{historical_text}"
        );

        let no_longer = RecoveryMigrationReason::NoLongerAcceptedProvisioner.to_string();
        assert!(no_longer.contains("may stay unreadable"), "{no_longer}");
        let live_mismatch = FounderRecoveryAbort::LiveManifestEpochMismatch {
            expected_epoch: 2,
            elected_epoch: Some(5),
        }
        .to_string();
        assert!(
            live_mismatch.contains("live manifest") && live_mismatch.contains("Some(5)"),
            "{live_mismatch}"
        );
    }
}
