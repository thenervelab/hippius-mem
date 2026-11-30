//! Crate-wide error type for Hippius Memory core.

use crate::domain::{NoteId, Ss58};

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
         machine with HIPPIUS_MEM_MNEMONIC set (`rotate` and `remove` do this themselves when \
         it is set), then retry"
    )]
    FounderHasNoMemberKey {
        /// The team whose founder has no member key.
        team: String,
        /// The founder's address.
        founder: String,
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
    /// A wrap slot of the epoch a rotation picked was taken while it wrote (a
    /// concurrent rotation), so finishing would split that epoch between two
    /// keys. The rotation deleted the wraps it had written.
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
                "no trusted source (founder wrap or published key check) confirms this machine's \
                 held key"
            }
            Self::MissingMemberKey => "recipient has no verified published member key",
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
        })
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
}
