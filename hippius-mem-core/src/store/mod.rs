//! Storage seams plus the [`MemoryStore`] that composes them.
//!
//! [`BlobStore`] is the object store; the hybrid index lives in [`crate::index`].
//! [`MemoryStore`] wires crypto + blob store + index + the signed op-log into the
//! memory operations the rest of the system drives: `remember`, `recall`, `get`,
//! `forget`, `link`, and `sync`. Every mutation appends a signed op to the shared
//! op-log; `sync` re-converges that log and rebuilds the local index from it, so
//! the op-log — not a blob listing — is the source of truth a machine replays.
//!
//! # Examples
//!
//! ```
//! use std::collections::{BTreeMap, BTreeSet};
//! use std::sync::Arc;
//!
//! use hippius_mem_core::{
//!     BlobStore, HashEmbedder, InMemoryIndex, MemoryBlobStore, MemoryStore, NetworkPrefix,
//!     NoopAnchor, NoteType, OpLogStore, RecallInput, RememberInput, RepoScope, SecretKey,
//!     Signer, Sr25519Signer,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let runtime = tokio::runtime::Builder::new_current_thread().build()?;
//! runtime.block_on(async {
//!     let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
//!     let index = Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default())));
//!     let oplog = OpLogStore::new(blob.clone());
//!     let signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
//!         &[7_u8; 32],
//!         NetworkPrefix::HIPPIUS,
//!     )?);
//!     let keys = BTreeMap::from([(0, SecretKey::from_bytes([9_u8; 32]))]);
//!     let store = MemoryStore::new(
//!         blob,
//!         index,
//!         oplog,
//!         Arc::new(NoopAnchor),
//!         signer,
//!         keys,
//!         0,
//!         "team-alpha".to_owned(),
//!         usize::MAX,
//!     );
//!
//!     let note_id = store
//!         .remember(RememberInput {
//!             note_type: NoteType::Decision,
//!             repo: RepoScope::Repo("hippius-mem".to_owned()),
//!             tags: BTreeSet::from(["storage".to_owned()]),
//!             summary: "Atomic rename protects local cache files from torn writes".to_owned(),
//!             body: "Write to a random O_EXCL temp file, fsync, then rename.".to_owned(),
//!             force: false,
//!         })
//!         .await?;
//!
//!     let hits = store.recall(RecallInput {
//!         text: "atomic rename cache files".to_owned(),
//!         repo: RepoScope::Repo("hippius-mem".to_owned()),
//!         k: 5,
//!         token_budget: None,
//!     })?;
//!     assert_eq!(hits.pointers.len(), 1);
//!     assert_eq!(hits.pointers[0].note_id, note_id);
//!
//!     let hydrated = store.get(note_id).await?;
//!     assert_eq!(
//!         hydrated.body,
//!         "Write to a random O_EXCL temp file, fsync, then rename."
//!     );
//!     Ok::<(), Box<dyn std::error::Error>>(())
//! })?;
//! # Ok(())
//! # }
//! ```

mod anchoring;
mod blob;
mod cache;
mod checkpoint_cache;
mod confirmed_roster;
mod copy;
mod crud;
mod decoded;
mod founder_recovery;
mod fs;
mod gc;
mod instrumented;
mod key_commitments;
mod keycheck;
mod lifecycle;
mod membership;
mod recovery_migration;
mod rekey;
// WS-C: the admin-rekey tags, for the I-DOMAIN test.
#[cfg(test)]
pub(crate) use rekey::{
    REKEY_DOMAIN, REKEY_FINISHED_DOMAIN, REKEY_FINISHED_HYBRID_SIG_DOMAIN, REKEY_HYBRID_SIG_DOMAIN,
};
mod snapshot;
mod sync;
mod taste_authority;
#[cfg(test)]
mod tests;

use anchoring::AnchorState;
#[cfg(test)]
pub(crate) use blob::FetchRecordingBlob;
pub use blob::{
    BlobStore, CreateOnly, CreateOutcome, ListPage, MemoryBlobStore, S3BlobStore, probe_create_only,
};
pub(crate) use blob::{MAX_NOTE_BLOB_BYTES, check_list_progress, get_in_order_capped};
pub use cache::CachingBlobStore;
use checkpoint_cache::CheckpointCache;
pub use confirmed_roster::{
    AdminSession, ConfirmedOutcome, ResolvedRoster, RestoreOutcome, RestoreSlotAction,
    RestoreSlotPlan, RosterInspection, RosterStatus,
};
pub use copy::copy_store;
use crud::ReinforceTracker;
pub use crud::{breaks_a_line, validate_summary};
use decoded::DecodedLedger;
pub use founder_recovery::{
    FounderRecovery, FounderRecoveryRotation, PostRecoveryWrapWarning, RecoverFounderOptions,
    UnconfirmedPostRecoveryHintStatus, UnconfirmedPostRecoveryWrapHint,
};
pub use fs::FsBlobStore;
pub use instrumented::{BlobStats, InstrumentedBlobStore, OpStats};
pub use key_commitments::{CommitmentMismatch, RetireBlocker, RetireOutcome, pending_rekey_notice};
use key_commitments::{ManifestChanges, warn_pending_rekeys};
pub use keycheck::{KeyCheckMatch, key_check_key, matches_published_key_check};
#[cfg(test)]
pub(crate) use keycheck::{MAX_KEY_CHECK_OBJECT_BYTES, WriteMode, write_key_check};
pub(crate) use keycheck::{PublishedCheck, read_key_check};
pub use lifecycle::{LifecycleCarry, LifecycleCarryOutcome};
use membership::KnownKeyCheck;
pub use rekey::{
    PendingAuthor, RekeyFinishPlan, RekeyFinished, RekeyState, RekeyStatus, RekeyTarget,
    ResealReport,
};
pub use snapshot::{IndexSnapshot, SealedRecord, load_latest_snapshot, save_snapshot};
use sync::{AutoRefreshState, VectorLedger};
pub use taste_authority::TASTE_STATE_FILENAME;
use taste_authority::TasteAuthorityCache;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::audit::{AnchorRef, AuditAnchor, MerkleProof, UnsignedAnchorPolicy};
use crate::crypto::SecretKey;
use crate::domain::{Blake3Hash, NoteId, NoteType, RepoScope, Ss58};
use crate::error::{IntegrityFailure, MemError, RecoveryMigrationIssue};
use crate::identity::{ConfirmedRosterConfig, ManifestMarker, MemberKey, TeamManifest};
use crate::index::MemoryIndex;
use crate::oplog::{
    AuthorTip, GENESIS_PREV, HeadPointer, HeadWatermarks, Op, OpContent, OpKind, OpLogStore,
    OtherEndpointTip, SharedTip, Signer, TipSnapshot, VerifyingKey, WriterLock, WriterLockGuard,
    publish_head, read_own_head,
};
use crate::ulid::Ulid;

/// What to remember: the caller-supplied half of a new note.
///
/// Identity, timestamps, author, and scope-team are filled in by
/// [`MemoryStore::remember`]; the caller provides the knowledge itself plus the
/// one write-control knob (`force`).
#[derive(Debug, Clone)]
pub struct RememberInput {
    /// The kind of knowledge being recorded.
    pub note_type: NoteType,
    /// Repository dimension within the store's team.
    pub repo: RepoScope,
    /// Free-form tags, indexed alongside the summary.
    pub tags: BTreeSet<String>,
    /// One-line summary surfaced by `recall`.
    pub summary: String,
    /// Full note text returned by `get`.
    pub body: String,
    /// Bypass the write-time dedup gate. When `false` (the default), a summary
    /// that is a near-duplicate of an existing live note is refused with
    /// [`MemError::NearDuplicate`]; when `true`, the write proceeds regardless.
    ///
    /// This is a control flag, not knowledge — modeled as a named field (not a
    /// positional `bool` argument) so every call site reads `force: false`
    /// explicitly. There is no linked `Option` to couple it to, so a two-variant
    /// enum would add ceremony without removing an illegal state.
    pub force: bool,
}

/// What to recall: a retrieval request scoped to one repository dimension.
#[derive(Debug, Clone)]
pub struct RecallInput {
    /// Natural-language query text.
    pub text: String,
    /// Repository dimension to retrieve for (team-global notes always match).
    pub repo: RepoScope,
    /// Maximum number of pointers to return.
    pub k: usize,
    /// Optional cap on the summed estimated token cost of returned summaries.
    pub token_budget: Option<usize>,
}

/// A serde-friendly label for an [`Op`]'s kind, dropping the [`OpKind::Link`]
/// target.
///
/// `history` surfaces *what kind* of mutation each op was as a stable string.
/// The serde representation is the default externally-tagged form, so each unit
/// variant encodes as a bare JSON string (`"Remember"` / `"Edit"` / `"Forget"`
/// / `"Link"`) — that representation is part of the wire contract (externally-tagged unit variants serialize as plain JSON strings). The link target is deliberately omitted: it is
/// recoverable from the converged link set, and keeping `kind` a single string
/// (never sometimes an object) keeps every history entry's wire shape uniform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpKindLabel {
    /// A new note was created ([`OpKind::Remember`]).
    Remember,
    /// An existing note's body was replaced ([`OpKind::Edit`]).
    Edit,
    /// A note was tombstoned ([`OpKind::Forget`]).
    Forget,
    /// A note's content was permanently scrubbed ([`OpKind::Redact`]).
    Redact,
    /// A directed link was asserted from this note ([`OpKind::Link`]).
    Link,
    /// A typed relation was asserted from this note ([`OpKind::Relate`]). Like
    /// `Link`, the target and relation are dropped here — recoverable from the
    /// converged relation set — so every history entry's `kind` stays one string.
    Relate,
    /// A usage signal: this note was reinforced ([`OpKind::Reinforce`]). Carries
    /// no payload — the author and note are the op's own fields.
    Reinforce,
    /// The note's current content was sealed again under a newer team-key
    /// epoch ([`OpKind::Reseal`]). Not an edit: the content is unchanged.
    Reseal,
}

impl OpKindLabel {
    /// The stable wire string for this label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Remember => "Remember",
            Self::Edit => "Edit",
            Self::Forget => "Forget",
            Self::Redact => "Redact",
            Self::Link => "Link",
            Self::Relate => "Relate",
            Self::Reinforce => "Reinforce",
            Self::Reseal => "Reseal",
        }
    }
}

impl From<&OpKind> for OpKindLabel {
    fn from(kind: &OpKind) -> Self {
        // Explicit per-variant mapping (no wildcard): a new `OpKind` variant
        // must fail to compile here rather than silently collapse into a label.
        match kind {
            OpKind::Remember => Self::Remember,
            OpKind::Edit => Self::Edit,
            OpKind::Forget => Self::Forget,
            OpKind::Redact => Self::Redact,
            OpKind::Link { .. } => Self::Link,
            OpKind::Relate { .. } => Self::Relate,
            OpKind::Reinforce => Self::Reinforce,
            OpKind::Reseal { .. } => Self::Reseal,
        }
    }
}

/// A Merkle inclusion proof binding one op to an anchored root.
///
/// [`verify_proof`](crate::audit::verify_proof)`(root, op_hash, &proof)`
/// proves `op_hash` is a leaf under `root`. What that *establishes* depends on
/// where `root` comes from, which `reference` records:
///
/// - [`AnchorRef::OnChain`] (the `chain` feature): trust-minimized. A verifier
///   fetches the root from the chain at `reference` and compares it to
///   [`AnchorProof::root`]; only then does the proof bind the op to a commitment
///   this server could not have forged. The whole chain of custody (which op,
///   under which root, in which block) is publicly checkable.
/// - [`AnchorRef::Local`] (the default [`NoopAnchor`]): proves only INTERNAL
///   consistency. Both `root` and `proof` come from the same bucket this server
///   controls, so a verifier learns the op is consistent with a root this server
///   asserts — NOT that the root is independently anchored. Do not read a Local
///   proof as "verifiable without trusting this server"; enable `chain` anchoring
///   and compare against the on-chain root for that.
///
/// [`NoopAnchor`]: crate::audit::NoopAnchor
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorProof {
    /// The Merkle root the op's batch was anchored under.
    pub root: Blake3Hash,
    /// Where `root` was anchored (on-chain block/extrinsic, or a local seq).
    pub reference: AnchorRef,
    /// The sibling path proving the op's hash is a leaf under `root`.
    pub proof: MerkleProof,
    /// The key the anchor record backing this proof claims as its author.
    ///
    /// An author anchors only its own ops, so on an honest log this equals the
    /// op's `author_key`. Any key can sign a record that also lists someone
    /// else's op hash; `history` prefers the op author's own signed record,
    /// then a current member's signed on-chain one, then an unsigned record
    /// naming the op's author (which anyone can write under the default
    /// policy), and this field says which key's record it got.
    pub anchored_by: VerifyingKey,
}

/// One op in a note's history: who did what, and — once anchored — the proof it
/// was committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    /// The op's unique id (a ULID), as its `Display` string.
    pub op_id: String,
    /// The author's human-facing SS58 address.
    ///
    /// Cryptographically bound: [`OpLogStore::read_all`] rejects any op whose
    /// `author` does not decode to its `author_key` (see [`Op::verify_identity`]),
    /// so this is a verified identity — the human-readable form of
    /// [`HistoryEntry::author_key`], not a self-asserted label.
    pub author: Ss58,
    /// The sr25519 public key the op's signature actually verifies against — the
    /// cryptographic "who". [`OpLogStore::read_all`] checks every op's signature
    /// against this key, and that `author` decodes to exactly it, so the two are
    /// two views of one verified identity.
    pub author_key: VerifyingKey,
    /// The Lamport value the op signed.
    pub lamport: u64,
    /// The value convergence orders the op by, when it differs from
    /// [`lamport`](Self::lamport): the op's author chain stepped more than
    /// [`MAX_LAMPORT_GAP`](crate::MAX_LAMPORT_GAP) at once, so readers bound it
    /// (see [`VerifiedOps`](crate::VerifiedOps)). `None` (and absent on the wire) for every op whose
    /// signed value is its order key, which is every op this version mints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_lamport: Option<u64>,
    /// What kind of mutation the op recorded.
    pub kind: OpKindLabel,
    /// The content hash of the note's ciphertext at this op.
    pub cid: Blake3Hash,
    /// The op's own hash — its Merkle leaf value, and the `leaf` argument to
    /// [`verify_proof`](crate::audit::verify_proof).
    pub op_hash: Blake3Hash,
    /// The inclusion proof, or `None` while the op is still pending anchoring.
    pub anchor: Option<AnchorProof>,
}

/// The full op history of a single note, with per-op anchor proofs.
///
/// Reconstructed from the shared op-log directly (not the local index), so it
/// reflects every op any teammate has written for `note_id`, in convergence
/// order. A note this machine has never seen yields an empty history rather
/// than an error: "no ops" is the truthful answer, and `history` — unlike
/// `get`/`forget` — does not require the note to be locally indexed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteHistory {
    /// The note this history describes.
    pub note_id: NoteId,
    /// Whether the note's latest lifecycle op is a `Forget` (per [`converge`](crate::converge)), or
    /// the note was redacted (redaction always implies tombstoned).
    pub tombstoned: bool,
    /// Whether the note's content was permanently scrubbed by a `Redact` op (per
    /// [`NoteState::redacted`](crate::oplog::NoteState)). The op trail in
    /// `entries` survives and stays provable, but the note's body is gone — this
    /// is the agent-visible signal that a `get` will not return content.
    pub redacted: bool,
    /// The notes this note links to: the converged union of its `Link` targets
    /// ([`NoteState::links`](crate::oplog::NoteState)), ascending by id.
    ///
    /// This is what makes the link graph readable: `link(a, b)` records a `Link`
    /// op that convergence folds into this set, and `history(a).links` surfaces
    /// it. A grow-only set monotonically — there is no unlink op.
    pub links: Vec<NoteId>,
    /// Who signed the [`OpKind::Reseal`] that moved the note's current content
    /// to a newer team-key epoch (`admin rekey`), or `None` when the content
    /// still sits where its `Remember`/`Edit` op put it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resealed_by: Option<Ss58>,
    /// Whether that re-seal was signed by the team founder (or recovery key)
    /// rather than by the content's author: done for an author no longer in
    /// the member list. Readers then trust the founder that the content is
    /// unchanged; see docs/SECURITY.md.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub resealed_by_founder: bool,
    /// Every op naming the note, in convergence order: ascending by effective
    /// Lamport value (see [`HistoryEntry::effective_lamport`]), then `op_id`.
    pub entries: Vec<HistoryEntry>,
}

/// The cached head of this author's op-log, advanced under [`MemoryStore::writer`].
///
/// Caching the tip avoids re-reading and re-verifying the whole op-log on every
/// write just to learn the next Lamport value and the predecessor hash to chain
/// to. The two fields move together: a new op takes `lamport_tip + 1` (clamped
/// to the range its chain allows, see [`crate::oplog::mint_lamport`]) and chains
/// to `my_last_hash`, then both advance to that op — but only *after* the op is
/// durably appended (see [`MemoryStore::mint_and_append`]), so a failed append
/// leaves the tip unchanged and the next attempt re-mints with the same `prev`,
/// never chaining a durable op to a phantom. [`MemoryStore::sync`] still
/// recomputes the pair from the durable log when a machine (re)joins a team.
pub(super) struct OpClock {
    /// Highest EFFECTIVE Lamport value (see [`VerifiedOps`]) this store has
    /// issued or observed. Effective, not signed: a signed value is the
    /// author's choice, and seeding from it would let one op at `u64::MAX`
    /// saturate this clock.
    ///
    /// Not monotonic: a sync sets it from [`seen_tops`](Self::seen_tops) and
    /// this author's head, so it drops when a removed member's ops were all
    /// that held it up. Nothing orders by it across that drop: a new op is
    /// bounded below by this author's head, and the readers that need a
    /// value that only grows use [`generation`](Self::generation).
    pub(super) lamport_tip: u64,
    /// Per author, the highest effective value this store has seen of that
    /// author's ops in a members view. A sync raises each entry, then drops
    /// the authors the manifest no longer lists, and sets
    /// [`lamport_tip`](Self::lamport_tip) from what is left. Kept per author
    /// so that a listing that leaves out a current member's ops (eventual
    /// consistency) does not lower the clock below them, while removing the
    /// member does. On a closed team it holds at most the manifest's members;
    /// on an open team every author is a member and nothing is dropped, so it
    /// holds one entry per author the op-log read returned.
    pub(super) seen_tops: HashMap<Ss58, u64>,
    /// How many times [`lamport_tip`](Self::lamport_tip) or this author's
    /// head has changed; only grows. Mirrored lock-free by
    /// [`MemoryStore::observe_lamport`].
    pub(super) generation: u64,
    /// The `(lamport_tip, my_last_hash)` pair [`generation`](Self::generation)
    /// last counted.
    pub(super) counted: (u64, Blake3Hash),
    /// Effective Lamport value of THIS author's most recent op (equal to the
    /// value it signed for every op this version mints) — which is not
    /// [`lamport_tip`](Self::lamport_tip): that one also absorbs teammates' ops,
    /// so it runs ahead whenever anyone else is further along.
    ///
    /// Kept because it is the only sound way to compare our cached chain head
    /// against a tip recorded by another process on this machine
    /// ([`SharedTip`]). Hashes cannot be ordered, and
    /// ordering by `lamport_tip` would compare our position against the team's.
    /// It moves in lockstep with [`my_last_hash`](Self::my_last_hash) — every
    /// site that assigns one must assign the other.
    pub(super) my_last_lamport: u64,
    /// [`Op::hash`] of this author's most recent op — the next op's `prev_op_hash`.
    pub(super) my_last_hash: Blake3Hash,
    /// Ops of this author whose failed append this process reclaimed without
    /// the cross-process lock. A sync whose unlocked op-log read ran before the
    /// reclaim's delete may still list one; it must not become the head, or
    /// every later op chains to a deleted op. Only grows on that rare path.
    pub(super) reclaimed: HashSet<Blake3Hash>,
}

impl OpClock {
    /// This author's chain head as this process holds it.
    fn own_tip(&self) -> SharedTip {
        SharedTip {
            lamport: self.my_last_lamport,
            tip_hash: self.my_last_hash,
        }
    }
}

/// The Lamport value this author's next op signs: one above everything `clock`
/// has seen, clamped to the range the op's effective value is bounded to by
/// its parent (this author's head), so the value signed is the value every
/// reader orders by.
///
/// # Errors
///
/// [`MemError::Storage`] past `u64::MAX`: no op can order after the tip there,
/// so this refuses rather than sign one every reader ties with it (unreachable
/// without about 2^40 ops).
fn next_own_lamport(clock: &OpClock) -> Result<u64, MemError> {
    let parent = (clock.my_last_hash != GENESIS_PREV).then_some(clock.my_last_lamport);
    crate::oplog::mint_lamport(clock.lamport_tip, parent).ok_or_else(|| {
        MemError::Storage(format!(
            "cannot mint an op above Lamport {} (this author's head is at {}): the clock \
             has reached u64::MAX, so no new op could order after the ops already in the log",
            clock.lamport_tip, clock.my_last_lamport
        ))
    })
}

/// Raise `clock` to `tip`, this author's newest durable op as recorded on this
/// machine, if that tip is ahead of ours.
///
/// # Why the comparison is on `my_last_lamport` and nothing else
///
/// Hashes carry no order, so the only way to tell a fresher tip from a staler
/// one is the Lamport the op was minted at. It must be OUR OWN last Lamport, not
/// `lamport_tip`: the latter also absorbs teammates' ops, so on any active team it
/// sits above our own position and would make this refuse every genuinely newer
/// tip — silently turning the cross-process lock back into the no-op it is
/// without this function.
///
/// # Strictly monotone, in both fields
///
/// An equal-or-lower tip is ignored. That is what makes a stale or replayed file
/// unable to walk this machine backwards onto an already-superseded op, which
/// would fork the chain in the other direction. `lamport_tip` is raised with
/// `max` rather than assigned, because a teammate's higher Lamport must survive
/// adopting our own older-but-newer-to-us tip.
///
/// `tip` must be THIS author's op: [`MemoryStore::machine_tip`] only ever reads
/// this author's own tip-file entry or head, which is what keeps one author from
/// chaining to another author's op on a shared state directory.
///
/// # Effective values only
///
/// `tip.lamport` must be the op's effective value: a writer tip entry, pending
/// op or published head records the SIGNED value, which
/// [`MemoryStore::bounded_own_tip`] replaces before the write path calls this.
/// A tip naming the op this clock already holds changes nothing, whatever
/// value it carries.
fn adopt_tip(clock: &mut OpClock, tip: SharedTip) {
    if tip.tip_hash == clock.my_last_hash || tip.lamport <= clock.my_last_lamport {
        return;
    }

    clock.my_last_lamport = tip.lamport;
    clock.my_last_hash = tip.tip_hash;
    clock.lamport_tip = clock.lamport_tip.max(tip.lamport);
}

/// The effective value of `tip`, an op of this author, walking its chain
/// through `known` back to the head `clock` holds (whose effective value the
/// clock carries) or to the genesis op; `None` when an op on the way is not in
/// `known`.
fn effective_along_own_chain(
    clock: &OpClock,
    tip: Blake3Hash,
    known: &HashMap<Blake3Hash, Op>,
) -> Option<u64> {
    let mut chain: Vec<&Op> = Vec::new();
    let mut at = tip;
    let parent = loop {
        if at == GENESIS_PREV {
            break None;
        }
        if at == clock.my_last_hash {
            break Some(clock.my_last_lamport);
        }
        let op = known.get(&at).filter(|_| chain.len() < known.len())?;
        chain.push(op);
        at = op.prev_op_hash;
    };
    if chain.is_empty() {
        return None;
    }
    chain.iter().rev().fold(parent, |parent, op| {
        Some(crate::oplog::effective_lamport(op.lamport, parent))
    })
}

/// What an author's writer tip entries name in this bucket, after completing
/// their pending ops ([`MemoryStore::resolve_entries`]).
#[derive(Debug, Default)]
struct ResolvedTip {
    /// The newest committed op they name, with no pending op; `None` when no
    /// entry was usable.
    tip: Option<AuthorTip>,
    /// Whether a usable entry had a pending op (completed, or ignored as
    /// invalid), so an op this process did not index may now be durable.
    had_pending: bool,
    /// The other endpoints whose entries named this bucket's ops. The next
    /// record drops them, because its entry carries their chain on.
    absorbed: Vec<String>,
    /// The pending ops this resolution completed, which a listing of the
    /// bucket may not show yet.
    completed: Vec<Op>,
}

/// The highest Lamport `entry` names, pending op included.
fn newest_lamport(entry: &AuthorTip) -> u64 {
    entry
        .pending
        .as_ref()
        .map_or(entry.committed.lamport, |op| op.lamport)
        .max(entry.committed.lamport)
}

/// The committed op id to record with a new pending op: the id of the tip
/// this write chained from, when the clock still names that tip.
pub(super) fn recorded_committed_op_id(
    tip: Option<&AuthorTip>,
    committed: SharedTip,
) -> Option<Ulid> {
    tip.filter(|tip| tip.committed == committed)
        .and_then(|tip| tip.committed_op_id)
}

/// `tip` as an entry with no pending op and no known op id, as an older
/// build's head pointer gives one.
#[cfg(test)]
pub(super) fn tip_without_op_id(tip: SharedTip) -> AuthorTip {
    AuthorTip {
        committed: tip,
        committed_op_id: None,
        pending: None,
    }
}

/// Something a write did in a degraded way, reported with that write's result
/// (the MCP server turns each into a `warnings` entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Degradation {
    /// Appended without the cross-process writer lock (none attached where one
    /// is required, or the lock file could not be opened or locked), so another
    /// process on this machine could fork it.
    Unserialized,
    /// Durable, but its outcome could not be recorded in the local writer-tip
    /// file; the next writer here completes it from its pending entry.
    TipNotRecorded,
    /// Durable, but its signed head pointer could not be published, so the
    /// author's head lags its op-log until a later write.
    HeadNotPublished,
    /// Sealed under a key that no published key check confirms and that opened
    /// fewer than half of the epoch's oldest notes it tried
    /// ([`KeyProbe::FailsToOpen`]): teammates may not be able to read it.
    TeamKeyUnverified,
}

/// A write's result and what it did in a degraded way, empty when nothing.
///
/// Not `#[must_use]`: a caller that reports nothing (an import, a test) may
/// drop the degradations, which are logged where they happen as well.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written<T> {
    /// What the write returns.
    pub value: T,
    /// What went degraded during this write, and only this write.
    pub degraded: Vec<Degradation>,
}

/// An op this store appended, with what went degraded while appending it.
pub(super) struct Appended {
    pub(super) op: Op,
    pub(super) degraded: Vec<Degradation>,
}

/// What this machine's key for an epoch looks like against the team's.
///
/// Only a published key check decides: see the `keycheck` module docs for who
/// publishes one and why nothing else may.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamKeyCheck {
    /// The team's published key check matches this machine's key.
    Matches,
    /// The team's published key check is another key's. Writes and index
    /// checkpoints are refused with [`MemError::TeamKeyMismatch`].
    Mismatch,
    /// No usable key check is published for the epoch, so writes go ahead.
    /// `probe` is what trying the key on the epoch's notes showed, when that
    /// was tried: a hint for the operator, never a verdict.
    Unpublished {
        /// The probe result, or `None` when it was not run.
        probe: Option<KeyProbe>,
    },
}

/// What trying this machine's key on an epoch's oldest notes showed
/// ([`MemoryStore::check_team_key`], [`MemoryStore::probe_team_key`], and the
/// check every key-check publish makes first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyProbe {
    /// More of the tried notes opened than failed.
    Opens,
    /// More of the tried notes failed than opened: the key is probably wrong.
    FailsToOpen,
    /// The epoch has no notes.
    NoNotes,
    /// Notes exist but none could be tried (blobs missing or failing their
    /// content hash), or as many opened as failed.
    Inconclusive,
}

/// How [`MemoryStore::publish_team_key_check`] treats a check the team already
/// published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishKeyCheck {
    /// Publish only where no check exists; never overwrite.
    IfAbsent,
    /// Overwrite another key's check, or an unusable object: the recovery path
    /// for a wrong check. Whoever runs it decides the team's key.
    Replace,
}

/// What [`MemoryStore::publish_team_key_check`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCheckPublished {
    /// This call wrote this machine's check and read it back. `create_only`
    /// says whether the write was create-only and enforced, so whether a
    /// concurrent publisher could have been overwritten: `None` for
    /// [`PublishKeyCheck::Replace`], which overwrites on purpose.
    Published {
        /// What the gateway's create-only write support measured, when the
        /// publish relied on it.
        create_only: Option<CreateOnly>,
    },
    /// The team's check was already this machine's key's.
    AlreadyPublished,
    /// The team's check is another key's, or unusable, so nothing was written
    /// (or a concurrent publisher's check won).
    Refused,
    /// This machine's key opened fewer than half of the epoch's oldest notes
    /// tried ([`KeyProbe::FailsToOpen`]), so nothing was written: publishing
    /// it would refuse every client holding the key those notes were sealed
    /// under. Returned for [`PublishKeyCheck::Replace`] too.
    KeyFailsOnNotes,
}

/// Age past which an op a previous write did not confirm is dropped instead of
/// completed. Half of [`MIN_GC_GRACE`], so `gc` on a machine whose clock is up
/// to the other half ahead still keeps the op's blob while it is completed.
const PENDING_OP_MAX_AGE: Duration = Duration::from_secs(MIN_GC_GRACE.as_secs() / 2);

// The argument above holds only while an op that may still be completed is at
// most half the grace window old; a longer age leaves gc less than half the
// window of clock difference to absorb.
const _: () = assert!(2 * PENDING_OP_MAX_AGE.as_secs() <= MIN_GC_GRACE.as_secs());

/// The shortest grace window `gc` accepts for a real sweep. A write whose op
/// PUT was not confirmed is completed by the next write on its machine only
/// while the op is younger than half of this, so the other half bounds the
/// clock difference between that machine and the one running `gc`.
pub const MIN_GC_GRACE: Duration = Duration::from_hours(2);

/// How long a verdict is used before the published check is read again.
/// Bounds how long a running server keeps writing after a check is published
/// or replaced (`--replace` can turn a match into a mismatch), or keeps
/// refusing after a wrong one is replaced, at one GET per epoch per minute at
/// most on the write path. Arbitrary within that reasoning.
const KEY_CHECK_RECHECK: Duration = Duration::from_mins(1);

/// Whether [`MemoryStore::publish_head_for_tip`] published the head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadPublished {
    Yes,
    No,
}

/// The note coordinates a minted op records: which note it acts on, where that
/// note's ciphertext landed, that blob's hash, and the epoch it was sealed under.
///
/// Grouped into one value (rather than four positional args to
/// [`MemoryStore::mint_and_append`]) so the op id, kind, and these coordinates
/// stay within the project's positional-parameter limit and read as one unit.
pub(super) struct OpTarget {
    /// The note this op acts on.
    pub(super) note_id: NoteId,
    /// The object-store key of the note's ciphertext blob at this op.
    pub(super) object_key: String,
    /// BLAKE3 digest of that ciphertext.
    pub(super) cid: Blake3Hash,
    /// The team-key epoch the ciphertext was sealed under.
    pub(super) key_epoch: u64,
}

/// The core memory store: crypto + blob store + index + signed op-log behind one
/// team identity.
///
/// One `MemoryStore` is bound to a single team (the shared namespace), its
/// epoch→key encryption ring, and the local developer's author identity. Every method takes
/// `&self`: the blob store, index, and op-log carry their own interior
/// mutability. The store stays cheap to share behind an `Arc` across tasks: the
/// only lock held across an `.await` is the writer lock (`writer`),
/// a `tokio::sync::Mutex` whose guard is `Send` precisely so it can span the
/// `oplog.append().await` it must serialize.
///
/// Invariant: `author` is the SS58 of `signer`'s identity. This is now structural
/// — [`MemoryStore::new`] derives `author` from `signer.author_ss58()` rather than
/// taking it as a separate (mismatchable) argument — so `sync` can recover this
/// author's chain head by matching `op.author == self.author`, and every op this
/// store mints passes [`Op::verify_identity`].
pub struct MemoryStore {
    blob: Arc<dyn BlobStore>,
    index: Arc<dyn MemoryIndex>,
    // The shared, append-only signed op-log over the same blob backend. Each
    // mutation appends one signed op here; `sync` replays it.
    oplog: OpLogStore,
    // This store's signing identity. Behind `Arc<dyn Signer>` so an HSM/remote
    // signer can be swapped in without touching the store.
    signer: Arc<dyn Signer>,
    // The team encryption key-ring, one `SecretKey` per key epoch. A note sealed
    // before a team-key rotation stays readable because its op records the epoch
    // it was sealed under (`Op::key_epoch`) and that epoch's key is still in the
    // ring. `Mutex<BTreeMap>` (not the heavier `RwLock`) because `add_epoch_key`
    // mutates the ring through `&self` and the critical section is tiny — copy one
    // key out, drop the guard — so a reader-writer split buys nothing; `BTreeMap`
    // for the deterministic iteration the rest of the crate relies on. The guard
    // is NEVER held across an `.await`: `key_for_epoch` copies the matched key out
    // and drops the guard before any seal/open or blob call (never holding a synchronous lock guard across `.await`).
    keys: Mutex<BTreeMap<u64, SecretKey>>,
    // The epoch new writes seal under, selected from `keys` on every `remember`.
    // An `AtomicU64` (not behind the `keys` lock) so the common read is lock-free;
    // `Relaxed` suffices because it carries no happens-before relationship beyond
    // what the `keys` mutex already establishes — it only names which key to use.
    current_epoch: AtomicU64,
    // The shared namespace every note in this store belongs to.
    team: String,
    // This developer's on-chain identity, stamped as the author of every note
    // this store writes. Sourced from `signer.author_ss58()` in `new`, so it is
    // structurally consistent with `signer`'s key — not a separate input that
    // could disagree with it.
    author: Ss58,
    // Serializes this machine's writes: mint -> append -> advance happens under
    // this guard so two concurrent writers cannot read the same chain tip and
    // fork the author's chain. A `tokio::sync::Mutex` (not `std::sync`) because
    // the guard is deliberately held ACROSS `oplog.append().await` — the clock
    // advances only after that append is durable, so a failed append leaves the
    // tip untouched and a retry re-mints with the same `prev` (the `tokio::sync::MutexGuard` is `Send`, so this stays sound and clippy's
    // `await_holding_lock`, which fires only on `std`/`parking_lot` guards, does
    // not flag it).
    //
    // On a FAILED append, `mint_and_append` and `commit_edit` also hold this
    // guard across `OpLogStore::reclaim_failed_append` — via the shared
    // `append_under_serialization` helper both call, which is where the reclaim
    // itself lives — see that method's doc for why: `read_and_filter` takes
    // this SAME guard and adopts this author's latest visible op as the cached
    // head, so releasing the guard before the reclaim lets a concurrent `sync`
    // adopt the about-to-be-deleted orphan. Neither write path, nor
    // `append_under_serialization` itself, may ever run inside a
    // `select!`/`timeout` that can drop its future — a cancelled call would
    // skip the reclaim arm and silently reintroduce the fork this
    // guard-ordering exists to prevent. One production caller can: the
    // binary's exit flush waits, under its time bound or until a signal, for
    // the `reinforce_use` appends the MCP server started in the background,
    // and drops one still running when the wait ends (see
    // `append_under_serialization`'s docs for the accepted cost). The other
    // `tokio::time::timeout` wrappers that exist (tests in
    // `store/tests/anchoring.rs` over `flush_anchors`, `store/tests/sync.rs`,
    // `store/blob.rs`, and `server.rs` over `logic_forget`)
    // never reach `mint_and_append`/`commit_edit`: `flush_anchors` is the
    // anchor-commit path, not the op-log write path, and `logic_forget`
    // blocks at `await_warm` before the store. Add no other caller.
    writer: tokio::sync::Mutex<OpClock>,
    // A lock-free mirror of `writer`'s `generation`, which grows whenever the
    // clock's tip or this author's head moves, so a reader that only needs to
    // know whether the op-log moved (the taste view's cache key) does not queue
    // behind a write holding `writer` across its op PUT. Not the tip itself: a
    // sync can lower the tip (see `OpClock::lamport_tip`), and a mirror of it
    // would then stop moving. See `MemoryStore::observe_lamport`.
    lamport_seen: AtomicU64,
    // Where a batch's Merkle root is committed. A separate durability layer from
    // the op-log: anchoring is best-effort, so a failure never fails a write.
    anchor: Arc<dyn AuditAnchor>,
    // How many op leaves accumulate before their batch is anchored. One root per
    // `anchor_threshold` ops is what keeps on-chain anchoring cheap.
    anchor_threshold: usize,
    // The anchor scheduler's pending leaves + seq counter. A sibling `Mutex` to
    // `clock` (never both held at once — distinct critical sections, no lock
    // ordering hazard); its guard, like `clock`'s, never spans an `.await`.
    anchor_state: Mutex<AnchorState>,
    // Set once this process has queued this author's ops that no own anchor
    // record covers (`requeue_uncovered_own_ops`): at most once per process, also
    // when it fails. A `OnceCell` rather than a flag, so a second caller waits
    // for the first to finish queueing instead of committing a batch whose
    // record would raise the watermark past ops not yet queued.
    requeued_uncovered: tokio::sync::OnceCell<()>,
    // The team founder's identity, pinned out of band (operator config) so the
    // untrusted bucket cannot elect a founder. `Some` makes `load_manifest` honour
    // ONLY this founder's manifests, so a malicious gateway overwriting the genesis
    // manifest can no longer seize the team. `None` keeps trust-on-genesis
    // (backward compatible): the lowest-version manifest fixes the founder, the
    // documented takeover gap closed only by pinning. Set via
    // [`MemoryStore::with_pinned_founder`] rather than `new`, so the many existing
    // constructions keep the prior behaviour untouched.
    founder: Option<Ss58>,
    // The highest-version team manifest this store has APPLIED, cached so a later
    // reload cannot silently downgrade membership. The untrusted bucket can delete
    // the newest manifest object; `load_manifest` would then elect an older version
    // (or none), re-admitting removed members. `read_and_filter` runs every loaded
    // manifest through `monotonic_manifest`, which keeps the higher version, so a
    // running member never rolls back. In-memory only, so the guard holds WITHIN a
    // process; a cross-restart rollback (cold cache) is the documented residual that
    // durable/on-chain manifest versioning would close. Its guard never spans `.await`.
    applied_manifest: Mutex<Option<TeamManifest>>,
    // The owner-signed coding-taste view (`taste_authority`), cached under a
    // digest of the index records it depends on, plus decoded owner versions
    // by content hash, and what this machine learned about owner notes (kept in
    // the taste state file when one is set). Boxed to keep the store small;
    // its guard never spans `.await`.
    taste_cache: Mutex<Box<TasteAuthorityCache>>,
    // Manifest keys the lenient scan judged junk, so each is fetched once per
    // verdict lifetime (see `ManifestVerdicts`); cleared before every founder
    // or admin action.
    manifest_verdicts: crate::identity::ManifestVerdicts,
    // Delegate re-seal grants of every manifest version this process has seen
    // in its verified chain (see `ResealPolicy`). Grow-only: a version once
    // verified keeps its grant, so a later re-add or recovery does not undo a
    // re-seal made under it. Its guard never spans `.await`.
    reseal_grants: Mutex<crate::oplog::ResealPolicy>,
    // Staleness bookkeeping for `refresh_if_stale`, which the read tools call so a
    // long-lived session picks up teammates' new notes without a manual `refresh`.
    // In-memory and per-process, exactly like the clock: it caches when the shared
    // op-log was last probed and its size then, so reads stay fresh-enough at the
    // cost of at most one cheap key-listing per window. Its guard never spans
    // `.await` (the probe/sync run after it is dropped).
    auto_refresh: Mutex<AutoRefreshState>,
    // Single-flights `sync`'s rebuild (read_and_filter -> purge_redacted_from_cache
    // -> replay_full/sync_incremental): held for the WHOLE body of `sync`, so no
    // two rebuilds on this process ever interleave. Closes the same-process
    // concurrent-sync residual documented on `retain`'s doc (index/mod.rs) and on
    // `sync`'s own doc — a fresher sync's `retain` dropping a removal watermark a
    // staler, still-in-flight sync's `apply_record` still needs, letting a
    // redacted note's summary transiently resurface. A `tokio::sync::Mutex` (not
    // `std::sync`) because the guard is held ACROSS `.await`s for the entire
    // rebuild, same rationale as `writer`. Strictly OUTERMOST relative to
    // `writer`: `sync` acquires this gate first and only then, deep inside
    // `read_and_filter`, briefly takes `writer` (released before the next
    // `.await`) — so a sync holding this gate never waits on `writer`, and
    // `writer`'s own holders (`mint_and_append`/`commit_edit`) never take this
    // gate while they hold `writer`, so a write never queues behind a slow sync
    // with `writer` held. (An edit with a precondition calls `sync` from
    // `lock_for_edit`, after releasing both writer locks, so it can wait for a
    // sync; it holds nothing a sync needs while it does.) See `sync`'s doc for
    // the full ordering argument.
    sync_gate: tokio::sync::Mutex<()>,
    // How many times `sync` ran, for tests that bound a retry loop's syncs.
    #[cfg(test)]
    syncs: std::sync::atomic::AtomicUsize,
    // The newest index checkpoint this store has loaded, reused while the bucket
    // still lists it (see `checkpoint_cache`). Memory-only unless
    // `with_checkpoint_cache_file` is set.
    checkpoints: CheckpointCache,
    // Weak pointer to the exact in-memory `Arc<IndexSnapshot>` whose records
    // already passed full AEAD open + op-log cross-check + ledger attestation
    // cleanly on a prior sync. A warm resync holding the identical `Arc` skips
    // re-decrypting and re-parsing unchanged records already in `self.index`;
    // any new `Arc` (new checkpoint or `checkpoints.forget()`) verifies fresh.
    verified_snapshot: Mutex<Option<std::sync::Weak<IndexSnapshot>>>,
    // Durable, LOCAL persistence of the highest applied `TeamManifest`, closing the
    // cross-restart rollback the in-memory `applied_manifest` watermark cannot: a
    // cold start seeds the watermark from here, so a bucket rolled back to an older
    // manifest is refused across restarts, not just within a process. `None` keeps
    // the prior in-memory-only behaviour. The marker is re-verified before it is
    // trusted (see `load_verified_marker`), so a tampered local file is ignored.
    manifest_marker: Option<Arc<dyn ManifestMarker>>,
    // Local confirmed-roster history and per-team exclusive admin lock. When
    // `Some`, every operation that signs a roster, grants/wraps a team key, or
    // shares epoch keys resolves the roster strictly against this local history
    // under `admin.lock` and saves pending manifests before publishing. `None`
    // (the default from `new`) keeps the unguarded library behavior for
    // embedders and existing unit tests; production `TeamProfile::build_store`
    // always sets `Some` (using `ConfirmedRosterConfig::unavailable` when no
    // state directory resolves).
    confirmed_roster: Option<ConfirmedRosterConfig>,
    // Local reinforcement bookkeeping (Feature 4): which notes a recent recall
    // surfaced, and which this machine has recently reinforced. A `std::sync::Mutex`
    // like the siblings above; its guard is taken, the emit decision is made, and it
    // is DROPPED before the `Reinforce` op is appended, so it never spans an `.await`
    // (the append is best-effort and must not serialize behind this lock).
    reinforce: Mutex<ReinforceTracker>,
    // Which indexed vectors came from a checkpoint, and vectors a discarded
    // sync pass left for its retry (see `VectorLedger`). A `std::sync::Mutex`
    // like the siblings above; never held across the model or an `.await`.
    // Shared with the blocking embed tasks, which record what they computed even
    // when the sync that started them is gone.
    vectors: Arc<Mutex<VectorLedger>>,
    // What this process read out of note blobs itself: the check on a
    // checkpoint record's `summary`, `tags`, `updated` and `note_type` (see
    // `DecodedLedger`).
    decoded: DecodedLedger,
    // Durable, LOCAL memory of the highest signed head this machine has verified
    // per author — the one input to the tail-truncation check the untrusted bucket
    // cannot reach. Without it, a bucket that drops or rolls back an author's head
    // object leaves nothing to contradict (see `HeadWatermarks`). `None` keeps the
    // prior behaviour: `reconcile` still runs every bucket-side check and simply
    // never reports a head regression. Set via `with_head_watermarks`.
    head_watermarks: Option<Arc<HeadWatermarks>>,
    // What an UNSIGNED (legacy, pre-signing) anchor record is worth as EVIDENCE
    // on this store's read paths: `Accept` (the default, the legacy-compatible default posture) reads it; `Reject` drops it like tamper, closing the planted-
    // fresh-unsigned-record residual once this team's history is re-anchored
    // (see `UnsignedAnchorPolicy`). Applied where records back an audit or a
    // proof — `reconcile` and `history` — but deliberately NOT to
    // `reseed_next_seq`, where a record occupies its seq slot whether or not it
    // is trusted (see that method). Set via `with_unsigned_anchor_policy`.
    unsigned_anchor_policy: UnsignedAnchorPolicy,
    // Cross-PROCESS serialization of this machine's writes, and the shared chain
    // tip that makes it useful. `writer` above orders writes within one process;
    // this orders them across the several server processes a user-global MCP
    // registration routinely produces under one author key. `None` keeps the
    // prior behaviour exactly: unserialized, and a same-machine self-fork
    // possible. Set via `with_writer_lock`.
    writer_lock: Option<Arc<WriterLock>>,
    // Whether THIS backend structurally needs `writer_lock` — a shared,
    // concurrent-capable deployment (a team S3 bucket) where a second
    // same-identity process is routine, as opposed to a solo single-process
    // deployment (the local trial vault, every test, every embedder that has
    // not opted in) where there is no concurrent writer to serialize against.
    // `false` by default (see `new`), so an absent `writer_lock` stays silent
    // for every caller that never opts in — this flag is what lets
    // `lock_across_processes` tell "legitimately lock-free" apart from
    // "should have one and doesn't" and WARN only for the latter. Set via
    // `with_writer_lock_required`.
    writer_lock_required: bool,
    // When set, `provision_members` and `rotate_key` refuse to seal an
    // X25519-only wrap: a live member with no ML-KEM-768 key fails the call
    // before any write. See `set_require_hybrid_wraps`.
    require_hybrid_wraps: std::sync::atomic::AtomicBool,
    /// The identity a store with no configured team key opens the wraps
    /// addressed to it with, the first time a read or write finds the ring
    /// empty (see [`load_wrapped_keys_if_empty`](Self::load_wrapped_keys_if_empty)).
    keyless_identity: Mutex<Option<Arc<crate::identity::Identity>>>,
    /// The pinned founder's ML-DSA-65 key digest (`founder_pq_fingerprint`),
    /// which every manifest scan screens against (see
    /// [`with_pinned_founder_pq`](Self::with_pinned_founder_pq)).
    founder_pq_pin: Option<[u8; 32]>,
    // Dedup gate for the missing-writer-lock WARN: `lock_across_processes` sits
    // on the hot path of every write and anchor flush, so without this a store
    // stuck in the `writer_lock_required` misconfiguration would emit that WARN
    // on every single call — high-frequency log noise on a busy shared team
    // store. `swap(true, Relaxed)` in `lock_across_processes` warns only on the
    // transition from `false`, so each store instance warns AT MOST once no
    // matter how many times the branch is taken. `AtomicBool` (not behind a
    // `Mutex`) because this is a log-dedup flag, not a synchronization
    // invariant — a benign race that lets two concurrent first-callers both
    // observe `false` and both warn is an acceptable one-time double log, not a
    // correctness bug, so `Relaxed` ordering is enough. Per-INSTANCE (not a
    // process-global `Once`) so a different `MemoryStore` in the same process —
    // e.g. a second team — still gets its own first warning rather than being
    // silenced by an unrelated store's.
    missing_lock_warned: std::sync::atomic::AtomicBool,
    // What this process found when it compared its key for each epoch against
    // the team's published key check (see `keycheck`), and when. Re-read after
    // `KEY_CHECK_RECHECK`.
    key_checks: Mutex<BTreeMap<u64, KnownKeyCheck>>,
    // How long a verdict is used: `KEY_CHECK_RECHECK` outside tests.
    key_check_recheck: Duration,
    // Age past which an unconfirmed op is dropped, not completed:
    // `PENDING_OP_MAX_AGE` outside tests.
    pending_op_max_age: Duration,
    // Whether the blob store enforces create-only writes, measured once per
    // process by the first publish of a key check (`probe_create_only`).
    create_only: Mutex<Option<CreateOnly>>,
    // The writer tip file's revision (see the `writer_lock` module docs) that
    // this process's index is known to include: read before the last sync
    // started, or moved forward by this process's own writes when it was
    // current. `None` until a sync, or while no tip file exists.
    synced_tip_revision: Mutex<Option<Ulid>>,
    // Notes the last decode of each left out of the index because their
    // ciphertext failed its integrity check or did not decrypt, with the reason.
    // Kept so `get` reports an integrity failure for them instead of "not found";
    // an entry is removed when the note is indexed or is no longer live
    // (`settle_unreadable`).
    undecodable: Mutex<BTreeMap<NoteId, IntegrityFailure>>,
    // Notes a decode left out of the index because this process holds no key
    // for their epoch (a rotation it did not load, or an epoch from before it
    // joined). While any is here the index is incomplete, so no checkpoint is
    // written from it. An entry is removed when the note is indexed or is no
    // longer live (`settle_unreadable`), never on a failed read. Each note
    // maps to the epoch it is sealed under, so `get` and the tool warnings can
    // name it.
    keyless: Mutex<BTreeMap<NoteId, u64>>,
}

impl fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `dyn BlobStore`/`dyn MemoryIndex`/`dyn Signer` are not `Debug`, and the
        // key must never be printed; surface only the non-secret identity fields.
        f.debug_struct("MemoryStore")
            .field("team", &self.team)
            .field("author", &self.author)
            .finish_non_exhaustive()
    }
}

/// Whether [`MemoryStore::ensure_member_key`] or
/// [`MemoryStore::publish_rotating_founder_key`] had to publish this author's
/// member key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Joined {
    /// A matching verified member key was already published.
    Already,
    /// A member key naming the same x25519 key was published without this
    /// identity's ML-KEM-768 key (by an older release); this call republished
    /// it with it. Wraps already sealed to the x25519 key still open.
    Upgraded,
    /// This call published it.
    Now,
}

/// What [`MemoryStore::share_epoch_keys`] did for the epochs the founder holds
/// no accepted wrap of, each list ascending.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyShares {
    /// Epochs whose key share this call wrote.
    pub shared: Vec<u64>,
    /// Epochs this member could not share: its wrap of each is not one the
    /// founder or the recovery key signed, does not open with the given
    /// identity, or the given identity does not match this author's currently
    /// published member key. A warning names the reason for each.
    pub skipped: Vec<u64>,
}

/// What a [`MemoryStore::rotate_key`] accomplished: the epoch the team now
/// writes under and every member confirmed to hold an accepted wrap of its key
/// (the founder plus every member written or kept during distribution).
///
/// Carries only public coordinates (epoch number, SS58 addresses — never key
/// material), so a CLI can print it verbatim. `wrapped` is the confirmed
/// post-rotation wrap set: an address absent here was not confirmed to hold a
/// wrap of the new epoch.
#[derive(Debug)]
#[must_use = "the caller must tell the team to restart with their mnemonics, or their servers refuse writes and miss the new epoch's notes"]
pub struct RotationOutcome {
    /// The freshly minted epoch new writes now seal under.
    pub new_epoch: u64,
    /// The addresses confirmed to hold an accepted wrap of the new epoch's key
    /// (including the founder and any accepted member wraps already present).
    pub wrapped: BTreeSet<Ss58>,
    /// What publishing the new epoch's key check did, or why that publish
    /// failed. A [`KeyCheckPublished::Refused`] result is instead surfaced as
    /// [`MemError::RotationConflict`] before any member wrap is written; an
    /// error or [`KeyCheckPublished::KeyFailsOnNotes`] leaves the rotation
    /// durable and means the operator still needs `admin keycheck publish`.
    pub key_check: Result<KeyCheckPublished, MemError>,
}

/// Pre-write notice passed to [`MemoryStore::rotate_recovery_key_with_notice`]
/// when `force` is enabled and at least one blocking issue was bypassed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryForceNotice<'a> {
    /// Recovery-signed wrap slots that could not be safely migrated and will
    /// be skipped without writing to them.
    pub skipped_slots: &'a [RecoveryMigrationIssue],
    /// Epochs (other than epoch 0) where verified member wraps will still be
    /// migrated even though the founder holds no usable wrap of its own.
    pub founder_wrap_warnings: &'a [RecoveryMigrationIssue],
}

impl RecoveryForceNotice<'_> {
    /// Whether there are no skipped slots and no founder-wrap warnings.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.skipped_slots.is_empty() && self.founder_wrap_warnings.is_empty()
    }
}

/// Outcome of [`MemoryStore::rotate_recovery_key`] (and
/// [`MemoryStore::rotate_recovery_key_with_notice`]).
#[derive(Debug, Clone)]
pub struct RecoveryKeyRotation {
    /// The newly published manifest naming the replacement recovery key.
    pub manifest: TeamManifest,
    /// The trusted recovery key that was live before this call (`None` when
    /// naming the team's first trusted recovery key).
    pub previous_recovery_key: Option<VerifyingKey>,
    /// `(epoch, recipient)` slots migrated from the previous recovery key to
    /// founder-signed wraps by this call.
    pub migrated: BTreeSet<(u64, Ss58)>,
    /// Recovery-signed wrap slots that could not be safely migrated and were
    /// skipped because `force` was enabled.
    pub skipped: Vec<RecoveryMigrationIssue>,
    /// Founder-wrap issues bypassed because `force` was enabled without
    /// skipping the affected epochs' verified member slots.
    pub founder_wrap_warnings: Vec<RecoveryMigrationIssue>,
}

/// Outcome of a [`MemoryStore::sweep_orphan_blobs`] pass — plain counts a CLI can
/// print verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[must_use = "the sweep result reports what was reclaimed; surface it or the run is invisible"]
pub struct OrphanSweepReport {
    /// Note-ciphertext blobs examined (the team keyspace minus the `_`-prefixed
    /// internal namespaces, which the note-key parse rejects).
    pub note_blobs_scanned: usize,
    /// Orphans found: note blobs no durable op names AND older than the grace
    /// window.
    pub orphans_found: usize,
    /// Orphans actually deleted — `0` under `dry_run`, and possibly `< orphans_found`
    /// if a best-effort delete failed (those retry on a later sweep).
    pub orphans_reclaimed: usize,
    /// Unreferenced blobs KEPT because they are younger than the grace window (an
    /// in-flight write's op may not have appended yet, or the op-log listing lags
    /// its writes).
    pub within_grace_kept: usize,
    /// Notes with ciphertext versions under more than one repository prefix.
    /// The honest edit path keeps a note under one; a member's client may
    /// move it, which convergence accepts as a change of scope (see
    /// `docs/SECURITY.md`), so this only reports it. Counted over every
    /// listed note blob, referenced or not.
    pub notes_under_several_repos: usize,
}

impl MemoryStore {
    /// Build a store over `blob`, `index`, and `oplog`, signing ops with `signer`,
    /// sealing notes under the `keys` key-ring for team `team`. The author identity
    /// stamped on every note is derived from `signer` (not passed separately), so it
    /// is bound to the signing key by construction.
    ///
    /// `keys` is the initial epoch→key ring and `current_epoch` is the epoch new
    /// writes seal under; a single-epoch store passes `{0: key}` with
    /// `current_epoch = 0`. More epochs are added later via
    /// [`MemoryStore::add_epoch_key`] (e.g. from [`MemoryStore::bootstrap_epoch_keys`])
    /// and the active epoch advanced with [`MemoryStore::set_current_epoch`].
    ///
    /// The clock starts empty (Lamport tip 0, predecessor [`GENESIS_PREV`]); the
    /// first [`MemoryStore::sync`] or write seeds it from the op-log. `anchor`
    /// receives each batch's Merkle root once `anchor_threshold` ops have accumulated.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "MemoryStore composes nine independent collaborators (blob, index, op-log, anchor, signer, key-ring, current epoch, team, threshold); a builder would add indirection without removing any required input"
    )]
    pub fn new(
        blob: Arc<dyn BlobStore>,
        index: Arc<dyn MemoryIndex>,
        oplog: OpLogStore,
        anchor: Arc<dyn AuditAnchor>,
        signer: Arc<dyn Signer>,
        keys: BTreeMap<u64, SecretKey>,
        current_epoch: u64,
        team: String,
        anchor_threshold: usize,
    ) -> Self {
        // The author is the signer's own SS58: deriving it here (rather than
        // accepting a separate argument) makes the type invariant structural —
        // there is no way to construct a store whose `author` disagrees with its
        // signing key.
        let author = signer.author_ss58();
        Self {
            blob,
            index,
            oplog,
            signer,
            keys: Mutex::new(keys),
            current_epoch: AtomicU64::new(current_epoch),
            team,
            author,
            writer: tokio::sync::Mutex::new(OpClock {
                lamport_tip: 0,
                seen_tops: HashMap::new(),
                generation: 0,
                counted: (0, GENESIS_PREV),
                my_last_lamport: 0,
                my_last_hash: GENESIS_PREV,
                reclaimed: HashSet::new(),
            }),
            lamport_seen: AtomicU64::new(0),
            anchor,
            anchor_threshold,
            anchor_state: Mutex::new(AnchorState::default()),
            requeued_uncovered: tokio::sync::OnceCell::new(),
            // Defaults to unpinned (trust-on-genesis); `with_pinned_founder` opts in.
            founder: None,
            // No manifest applied yet; the first `read_and_filter` seeds the watermark.
            applied_manifest: Mutex::new(None),
            reseal_grants: Mutex::new(crate::oplog::ResealPolicy::authors_only()),
            // Never probed; the first read syncs unconditionally (Default: 0, None).
            auto_refresh: Mutex::new(AutoRefreshState::default()),
            // Unlocked: no rebuild in flight yet.
            sync_gate: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            syncs: std::sync::atomic::AtomicUsize::new(0),
            checkpoints: CheckpointCache::new(None),
            verified_snapshot: Mutex::new(None),
            // No durable manifest marker by default; `with_manifest_marker` opts in.
            manifest_marker: None,
            // Unguarded library default; production builds always set via `with_confirmed_roster`.
            confirmed_roster: None,
            // Empty reinforcement bookkeeping: nothing recalled or reinforced yet.
            reinforce: Mutex::new(ReinforceTracker::default()),
            // Nothing restored from a checkpoint and nothing carried yet.
            vectors: Arc::default(),
            // No blob decoded yet, so no checkpoint record is taken on its word.
            decoded: DecodedLedger::default(),
            // No local head marks by default; `with_head_watermarks` opts in.
            head_watermarks: None,
            // Accept unsigned (legacy) anchor records by default — the legacy-compatible default posture; `with_unsigned_anchor_policy` opts into strict.
            unsigned_anchor_policy: UnsignedAnchorPolicy::Accept,
            // No cross-process serialization by default; `with_writer_lock` opts
            // in. Defaulting to None keeps every existing test and embedder on
            // the behaviour they were built against.
            writer_lock: None,
            // Not required by default: a caller who never opts in is presumed
            // solo (see the field doc). `with_writer_lock_required` opts in.
            writer_lock_required: false,
            require_hybrid_wraps: std::sync::atomic::AtomicBool::new(false),
            keyless_identity: Mutex::new(None),
            founder_pq_pin: None,
            // Not warned yet: the first `lock_across_processes` call that finds
            // the lock missing (if `writer_lock_required`) flips this and warns;
            // see the field doc for why this is per-instance, not global.
            missing_lock_warned: std::sync::atomic::AtomicBool::new(false),
            // No epoch checked yet; the first write or `check_team_key` fills it.
            key_checks: Mutex::new(BTreeMap::new()),
            key_check_recheck: KEY_CHECK_RECHECK,
            pending_op_max_age: PENDING_OP_MAX_AGE,
            create_only: Mutex::new(None),
            synced_tip_revision: Mutex::new(None),
            undecodable: Mutex::new(BTreeMap::new()),
            keyless: Mutex::new(BTreeMap::new()),
            // No taste view built yet; the first `taste_authority` call fills it.
            taste_cache: Mutex::new(Box::default()),
            // No manifest key judged junk yet.
            manifest_verdicts: crate::identity::ManifestVerdicts::default(),
        }
    }

    /// For a store built with an empty key ring (a member that joined from an
    /// invite): the identity whose x25519 and ML-KEM keys open the wraps
    /// addressed to this store's author. While the ring stays empty, each
    /// [`sync`](Self::sync) and write first lists those wraps and loads what
    /// they hold, so a member the founder provisions after this process
    /// started needs no restart, and a transient fault at startup is retried.
    #[must_use]
    pub fn with_keyless_identity(self, identity: crate::identity::Identity) -> Self {
        *self
            .keyless_identity
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(identity));
        self
    }

    /// When the key ring is empty and a keyless identity is set (see
    /// [`with_keyless_identity`](Self::with_keyless_identity)): list the wraps
    /// addressed to this author, load every key they hold, and seal new writes
    /// under the newest. Does nothing once the ring holds a key. Finding no
    /// wrap leaves the store pending; that is not an error.
    ///
    /// # Errors
    ///
    /// Whatever listing the wraps or resolving the manifest reports, so a
    /// storage fault is not mistaken for "not provisioned yet".
    pub async fn load_wrapped_keys_if_empty(&self) -> Result<(), MemError> {
        if !self.awaiting_provision() {
            return Ok(());
        }
        let Some(identity) = self
            .keyless_identity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return Ok(());
        };
        let epochs = self.wrapped_epochs().await?;
        if epochs.is_empty() {
            return Ok(());
        }
        let added = self.bootstrap_epoch_keys(&identity, &epochs).await?;
        if let Some(top) = self.highest_epoch()
            && top > self.current_epoch()
        {
            self.set_current_epoch(top);
        }
        tracing::info!(
            team = %self.team,
            added,
            "loaded the team keys wrapped to this member"
        );
        Ok(())
    }

    /// Pin the founder's ML-DSA-65 key by its digest (the decoded
    /// `founder_pq_fingerprint`). Only meaningful with a pinned founder: the
    /// founder's manifests that are not signed with this key are then ignored,
    /// so the chain anchors on its first hybrid manifest and a forged sr25519
    /// signature alone cannot change the team's membership.
    #[must_use]
    pub fn with_pinned_founder_pq(mut self, digest: Option<[u8; 32]>) -> Self {
        self.founder_pq_pin = digest;
        self
    }

    /// The pinned founder ML-DSA key digest, if any.
    #[must_use]
    pub fn founder_pq_pin(&self) -> Option<&[u8; 32]> {
        self.founder_pq_pin.as_ref()
    }

    /// Every valid manifest candidate in the bucket, screened by the pinned
    /// founder ML-DSA key (see [`with_pinned_founder_pq`](Self::with_pinned_founder_pq)).
    pub(crate) async fn scan_manifests(&self) -> Result<Vec<TeamManifest>, MemError> {
        let mut valid = crate::identity::load_valid_manifests(
            self.blob.as_ref(),
            &self.team,
            Some(&self.manifest_verdicts),
        )
        .await?;
        crate::identity::screen_founder_pq_pin(
            &mut valid,
            self.founder.as_ref(),
            self.founder_pq_pin.as_ref(),
        );
        Ok(valid)
    }

    /// The strict scan founder commands use, screened like
    /// [`scan_manifests`](Self::scan_manifests).
    pub(crate) async fn scan_manifests_strict(
        &self,
    ) -> Result<crate::identity::StrictManifestScan, MemError> {
        // A founder or admin action may write a manifest over a key the
        // lenient scan judged junk (a roster restore): forget the verdicts.
        self.manifest_verdicts.clear();
        let mut scan =
            crate::identity::load_valid_manifests_strict(self.blob.as_ref(), &self.team).await?;
        crate::identity::screen_founder_pq_pin(
            &mut scan.valid,
            self.founder.as_ref(),
            self.founder_pq_pin.as_ref(),
        );
        Ok(scan)
    }

    /// Pin the team founder, anchoring membership trust to an identity the
    /// untrusted bucket cannot rewrite.
    ///
    /// `Some(founder)` makes [`MemoryStore::sync`] / membership honour only that
    /// founder's manifests, defeating a genesis-manifest overwrite that would
    /// otherwise let a malicious gateway seize the team. `None` (the default set
    /// by [`MemoryStore::new`]) keeps trust-on-genesis. Consuming-builder shape so
    /// it composes onto `new` without expanding that constructor's argument list.
    #[must_use]
    pub fn with_pinned_founder(mut self, founder: Option<Ss58>) -> Self {
        self.founder = founder;
        self
    }

    /// Attach a durable [`ManifestMarker`], closing the cross-restart
    /// membership-rollback residual that the in-memory watermark alone leaves
    /// open.
    ///
    /// With a marker, [`sync`](Self::sync) seeds its monotonic watermark from the
    /// (re-verified) persisted manifest on the first read after a boot, and
    /// re-persists whenever membership advances — so a cold process refuses a
    /// bucket rolled back to an older manifest, not just a warm one. `None` (the
    /// default from [`new`](Self::new)) keeps the in-memory-only behaviour.
    /// Consuming-builder shape, composing onto `new` like
    /// [`with_pinned_founder`](Self::with_pinned_founder). Most effective with a
    /// pinned founder: without one, trust falls back to genesis and the marker
    /// inherits that weaker anchor.
    #[must_use]
    pub fn with_manifest_marker(mut self, marker: Option<Arc<dyn ManifestMarker>>) -> Self {
        self.manifest_marker = marker;
        self
    }

    /// Enable strict local confirmed-roster enforcement and per-team admin
    /// locking for every founder, key-wrapping, and key-sharing operation on
    /// this store.
    ///
    /// When set, operations that sign a roster (`publish_membership`,
    /// `publish_recovery_key`, `rotate_recovery_key`,
    /// `rotate_recovery_key_with_notice`, `recover_founder`), grant or wrap
    /// team keys (`rotate_key`, `provision_members`,
    /// `publish_rotating_founder_key`, `preflight_initial_manifest_rotation`,
    /// `adopt_shared_epoch_keys`), or share epoch keys with the founder
    /// (`share_epoch_keys`) acquire `admin.lock`, resolve the bucket strictly
    /// against `confirmed-roster.json`, and save new manifests as `pending`
    /// before publishing. Read paths (`sync`, `current_manifest`) include
    /// verified confirmed entries (never `pending`) as candidates without
    /// changing the anchor or writing the file.
    ///
    /// When NOT set (the default from [`new`](Self::new), used by library
    /// callers and existing unit tests), those operations keep their previous
    /// unguarded behavior. Production CLI wiring (`TeamProfile::build_store`)
    /// always calls this method, passing
    /// [`ConfirmedRosterConfig::unavailable`] when no state directory resolves
    /// so founder actions always fail closed rather than silently disabling the
    /// guard.
    #[must_use]
    pub fn with_confirmed_roster(mut self, config: ConfirmedRosterConfig) -> Self {
        self.confirmed_roster = Some(config);
        self
    }

    /// Persist the newest index checkpoint to `file`, so a NEW process reuses it
    /// instead of downloading it while the bucket still lists the same one.
    ///
    /// `None` (the default from [`new`](Self::new)) keeps the cache in memory:
    /// re-syncs in one process still skip the download, a new process does not.
    /// The file holds the checkpoint's sealed bytes as the bucket served them
    /// (already encrypted under the team key), one file per team, overwritten
    /// in place. See `checkpoint_cache` for why a stale copy cannot change a
    /// sync's result.
    #[must_use]
    pub fn with_checkpoint_cache_file(mut self, file: Option<PathBuf>) -> Self {
        self.checkpoints = CheckpointCache::new(file);
        self
    }

    /// Attach this machine's local [`HeadWatermarks`], so a head the bucket drops
    /// or rolls back is reported instead of silently accepted.
    ///
    /// With marks attached, [`reconcile`](Self::reconcile) populates
    /// [`ReconcileReport::head_regressions`](crate::audit::ReconcileReport::head_regressions)
    /// and every successful head publish records this machine's own tip
    /// (`publish_head_for_tip`). `None` (the default
    /// from [`new`](Self::new)) leaves that vector permanently empty — every other
    /// check is unaffected. Consuming-builder shape, composing onto `new` like
    /// [`with_pinned_founder`](Self::with_pinned_founder).
    ///
    /// The marks only ever cover authors THIS machine has already verified a head
    /// for, so attaching them protects a returning machine and does nothing for a
    /// first sync. That limit is a property of the state, not of the wiring.
    #[must_use]
    pub fn with_head_watermarks(mut self, watermarks: Option<Arc<HeadWatermarks>>) -> Self {
        self.head_watermarks = watermarks;
        self
    }

    /// Choose what this store's audit/proof reads do with an UNSIGNED (legacy,
    /// pre-signing) anchor record — the strict enforcement mode for signed anchor records.
    ///
    /// [`UnsignedAnchorPolicy::Reject`] makes [`reconcile`](Self::reconcile)
    /// and [`history`](Self::history) treat an unsigned record like a tampered
    /// one (skip-and-warn), closing the planted-fresh-unsigned-record residual
    /// documented on that type — enable it only once
    /// [`ReconcileReport::unsigned_anchor_records`](crate::audit::ReconcileReport::unsigned_anchor_records)
    /// reads 0, or genuine pre-signing proof material stops being read.
    /// [`UnsignedAnchorPolicy::Accept`] (the default from [`new`](Self::new))
    /// keeps the legacy-compatible default behaviour, which is why every existing caller
    /// is unaffected until it opts in. Consuming-builder shape, composing onto
    /// `new` like [`with_head_watermarks`](Self::with_head_watermarks).
    #[must_use]
    pub fn with_unsigned_anchor_policy(mut self, policy: UnsignedAnchorPolicy) -> Self {
        self.unsigned_anchor_policy = policy;
        self
    }

    /// Attach this machine's cross-process [`WriterLock`], so two server
    /// processes sharing one author key cannot mint from the same chain tip.
    ///
    /// Without it, the in-process writer lock orders writes within THIS process only,
    /// and this product's user-global MCP registration means a second agent
    /// session is a second process under the same key. Both mint against the same
    /// `prev_op_hash`, `quarantine_broken_chains` keeps the taller branch, and the
    /// other branch's ops are lost from convergence permanently.
    ///
    /// `None` (the default from [`new`](Self::new)) keeps exactly that prior
    /// behaviour, which is why every existing caller is unaffected until it opts
    /// in. Consuming-builder shape, composing onto `new` like
    /// [`with_head_watermarks`](Self::with_head_watermarks).
    ///
    /// This covers processes on ONE machine. Two machines under one identity share
    /// no filesystem and stay exposed; the answer there is the console sub-key
    /// onboarding, which gives each machine its own author key.
    #[must_use]
    pub fn with_writer_lock(mut self, writer_lock: Option<Arc<WriterLock>>) -> Self {
        self.writer_lock = writer_lock;
        self
    }

    /// Declare whether this store's backend structurally NEEDS cross-process
    /// write serialization — a shared, concurrent-capable deployment (a team S3
    /// bucket) where a second same-identity process is the routine consequence
    /// of this product's user-global MCP registration, not a misconfiguration.
    ///
    /// This is independent of [`with_writer_lock`](Self::with_writer_lock): that
    /// one attaches the lock when it IS available; this one records whether the
    /// deployment needs it AT ALL. The combination lets
    /// `lock_across_processes` tell apart the two
    /// reasons a write can proceed unserialized — "this is a solo deployment and
    /// there is nothing to serialize against" versus "this deployment needs
    /// serialization and does not have it" — and WARN loudly only for the
    /// second. Without this flag both cases look identical (`writer_lock` is
    /// `None`), so the omission this closes could not be diagnosed at all.
    ///
    /// `false` (the default from [`new`](Self::new)) is correct for a solo,
    /// single-WRITER deployment — the local trial vault (guarded instead by
    /// its own advisory locks: exactly one `serve` wins the vault's write
    /// role and every later concurrent session boots read-only, never
    /// appending an op — see `TeamProfile::try_lock_vault_writer` in the
    /// `hippius-mem` crate), and every existing test or embedder that has
    /// never opted in. Passing `true` there would make the local trial vault
    /// warn about a lock it will never need, so it must stay opt-in, never
    /// inferred.
    #[must_use]
    pub fn with_writer_lock_required(mut self, required: bool) -> Self {
        self.writer_lock_required = required;
        self
    }

    /// Refuse to seal X25519-only (not post-quantum) key wraps.
    ///
    /// Off by default: during the rollout a member on a release before hybrid
    /// wraps has published no ML-KEM-768 key, and a classical wrap is the only
    /// one it can open. With this set, [`provision_members`](Self::provision_members)
    /// and [`rotate_key`](Self::rotate_key) fail with
    /// [`MemError::ClassicalMemberKeys`] before any write when a member the
    /// manifest authorizes has no ML-KEM key. `&self` so a command sets it on
    /// the store it already built, like [`set_current_epoch`](Self::set_current_epoch).
    pub fn set_require_hybrid_wraps(&self, required: bool) {
        self.require_hybrid_wraps
            .store(required, std::sync::atomic::Ordering::Relaxed);
    }

    /// Fail with [`MemError::ClassicalMemberKeys`] when hybrid wraps are
    /// required and a member that would receive a wrap has no ML-KEM key.
    ///
    /// Who receives a wrap follows `seal_wraps`: the members `roster` lists
    /// (the founder included), or, with no roster, every verified member on an
    /// unpinned open team and nobody on a pinned team. The whole roster is
    /// checked, not only the slots a run would write: `--require-hybrid`
    /// promises that no listed member is left on an X25519-only key.
    pub(crate) fn require_hybrid_member_keys(
        &self,
        member_keys: &[MemberKey],
        roster: Option<&BTreeSet<Ss58>>,
        founder: Option<&Ss58>,
    ) -> Result<(), MemError> {
        if !self
            .require_hybrid_wraps
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Ok(());
        }
        let classical: Vec<String> = member_keys
            .iter()
            .filter(|key| match roster {
                Some(roster) => roster.contains(&key.ss58) || founder == Some(&key.ss58),
                None => self.founder.is_none(),
            })
            .filter(|key| key.mlkem768_public().is_none())
            .map(|key| key.ss58.as_str().to_owned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if classical.is_empty() {
            return Ok(());
        }
        Err(MemError::ClassicalMemberKeys {
            team: self.team.clone(),
            members: classical,
        })
    }

    /// Add `key` to the key-ring under `epoch`, replacing any existing key there.
    ///
    /// `&self` (the ring is interior-mutable) so a long-lived `Arc<MemoryStore>`
    /// can learn a new epoch's key — e.g. after a team-key rotation, or while
    /// [`MemoryStore::bootstrap_epoch_keys`] fetches the epochs this member can
    /// unwrap. Adding a key does NOT make it the active write epoch; call
    /// [`MemoryStore::set_current_epoch`] for that. The two are separate because
    /// bootstrapping older epochs (to read history) must not change which epoch new
    /// writes seal under.
    pub fn add_epoch_key(&self, epoch: u64, key: SecretKey) {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(epoch, key);
    }

    /// Set the epoch new writes seal under. Pair with a prior
    /// [`MemoryStore::add_epoch_key`] so the active epoch's key is in the ring.
    pub fn set_current_epoch(&self, epoch: u64) {
        self.current_epoch.store(epoch, Ordering::Relaxed);
    }

    /// The epoch new writes currently seal under.
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch.load(Ordering::Relaxed)
    }

    /// The highest epoch present in this store's key-ring, or `None` when the
    /// ring is empty.
    ///
    /// This is the newest epoch this member can both read AND safely seal new
    /// writes under; callers that advance the write epoch after an epoch-key
    /// bootstrap (e.g. the CLI's post-rotation catch-up) key off it.
    #[must_use]
    pub fn highest_epoch(&self) -> Option<u64> {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_key_value()
            .map(|(epoch, _)| *epoch)
    }

    /// Whether this store holds no team key at all: a member that joined from
    /// an invite and that the founder has not provisioned yet. Reads find
    /// nothing and writes are refused with [`MemError::AwaitingProvision`].
    #[must_use]
    pub fn awaiting_provision(&self) -> bool {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// The key a new write seals under at `epoch`: as
    /// [`key_for_epoch`](Self::key_for_epoch), but an empty ring reports
    /// [`MemError::AwaitingProvision`] so the caller learns what to do.
    pub(super) fn seal_key_for_epoch(&self, epoch: u64) -> Result<SecretKey, MemError> {
        if self.awaiting_provision() {
            return Err(MemError::AwaitingProvision {
                team: self.team.clone(),
                member: self.author.as_str().to_owned(),
            });
        }
        self.key_for_epoch(epoch)
    }

    /// Copy the key for `epoch` out of the ring, or report a clear, actionable
    /// error if this member was never provisioned that epoch.
    ///
    /// Returns an *owned* [`SecretKey`] (the 32 bytes copied out under the lock)
    /// rather than a borrow, so the caller can `seal`/`open` or `.await` blob I/O
    /// with the ring lock already released — the guard is never held across an
    /// await. `SecretKey` is deliberately not `Clone`, so
    /// the copy goes through its crate-private byte accessor and lands back in a
    /// fresh zeroizing `SecretKey`.
    ///
    /// # Errors
    ///
    /// [`MemError::KeyUnavailable`] naming the missing epoch when no key for
    /// `epoch` is in the ring (the caller is not provisioned to read notes from
    /// that epoch).
    pub(super) fn key_for_epoch(&self, epoch: u64) -> Result<SecretKey, MemError> {
        let guard = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.get(&epoch) {
            Some(key) => {
                // Zero the transient stack copy of the key bytes once they are
                // wrapped in the returned zeroizing `SecretKey`, matching the
                // discipline `derive_aead_key` follows for its residual copy: a
                // plain move would leave 32 live key bytes on the stack frame the
                // optimizer is free not to clear.
                let mut raw = *key.expose_bytes();
                let copied = SecretKey::from_bytes(raw);
                raw.zeroize();
                Ok(copied)
            }
            None => Err(MemError::KeyUnavailable { epoch }),
        }
    }

    /// Take this machine's cross-process write lock, if one is wired.
    ///
    /// `Ok(None)` covers both "no lock configured" (the crate default, and every
    /// embedder that has not opted in) and "configured but the lock file cannot be
    /// opened or locked"; the second is warned inside [`WriterLock::acquire`].
    /// Callers treat both the same way: proceed unserialized, which is the
    /// behaviour of every release before the lock existed. Neither case means a
    /// live peer is writing.
    ///
    /// # Errors
    ///
    /// [`MemError::WriterLockBusy`] when a peer held the lock for the whole wait.
    /// That case fails rather than degrades: a peer IS writing, and minting beside
    /// it forks this author's chain against the peer's op.
    ///
    /// # The one case this function itself warns about
    ///
    /// "No lock configured" is silent by design when
    /// [`writer_lock_required`](Self::writer_lock_required) is `false` — a solo
    /// deployment genuinely has nothing to serialize against, and warning there
    /// would be noise on the local trial vault and every test in this crate.
    /// But when the store was built with
    /// [`with_writer_lock_required(true)`](Self::with_writer_lock_required) —
    /// meaning its backend is a shared, concurrent-capable deployment where a
    /// second same-identity process is routine — reaching this branch means the
    /// write or anchor reservation now proceeding is exactly the unserialized
    /// case that can self-fork this author's chain or destroy a sibling
    /// process's anchor record. That is a diagnosable deployment gap (a state
    /// directory that does not resolve, most commonly), and it had NO signal at
    /// all before this WARN existed, unlike the "configured but unavailable"
    /// case `WriterLock::acquire` already covers. This still returns `None` —
    /// exactly as before this flag existed — because a missing local lock file
    /// must never fail a user's write; it only stops the omission from being
    /// silent.
    ///
    /// This branch is on the hot path of every write and anchor flush, so it
    /// warns at most ONCE per store instance (see `missing_lock_warned`): the
    /// first call that finds the gap diagnoses it, and every subsequent call on
    /// the same store — while the misconfiguration persists — stays quiet
    /// rather than repeating the same WARN at write frequency.
    pub(super) async fn lock_across_processes(
        &self,
    ) -> Result<Option<WriterLockGuard<'_>>, MemError> {
        let Some(lock) = self.writer_lock.as_ref() else {
            if self.writer_lock_required
                && !self
                    .missing_lock_warned
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                tracing::warn!(
                    team = %self.team,
                    "this store requires cross-process write serialization (a shared, \
                     concurrent-capable backend such as a team S3 bucket) but no WriterLock is \
                     attached: a second same-identity process on this machine can mint against \
                     the same prev_op_hash and self-fork this author's chain, or race an anchor \
                     seq reservation and destroy the other process's Merkle inclusion proof; the \
                     write proceeds unserialized. Wire a WriterLock (for the CLI, make sure a \
                     state directory resolves: HIPPIUS_MEM_STATE_DIR, XDG_STATE_HOME, \
                     XDG_DATA_HOME, or HOME)"
                );
            }
            return Ok(None);
        };

        lock.acquire().await
    }

    /// This author's newest durable op as known on this machine, read under the
    /// cross-process lock so no other writer here can move it meanwhile.
    ///
    /// - This endpoint's entry for this author, and every other endpoint's
    ///   entry that is newer and names an op of this bucket
    ///   ([`resolve_entries`](Self::resolve_entries)): the newest committed tip
    ///   among them, after completing their pending ops (one PUT of the
    ///   recorded signed op each; see the `writer_lock` module docs).
    /// - No such entry (no file yet, an unusable one, or only entries other
    ///   endpoints recorded for another bucket): this author's published
    ///   head, one GET. The head lags the durable tail only when a writer died
    ///   between its append and its head publish; with no entry there is nothing
    ///   better to read locally.
    /// - The legacy file shows an older build wrote on this machine since this
    ///   build last did: whichever of the entry and the published head is newer,
    ///   because a 0.7.1 write under this seed is in the head but not the entry.
    ///
    /// The result's `tip` is `None` when nothing names any op of this author.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] when a GET or a pending op's PUT fails. The write
    /// then fails with nothing appended, and a pending op stays recorded for
    /// the next attempt.
    async fn machine_tip(
        &self,
        snapshot: &TipSnapshot,
        clock: &OpClock,
    ) -> Result<ResolvedTip, MemError> {
        let known = clock.own_tip();
        let author = self.author_key();
        let own = match snapshot.authors.get(&author) {
            Some(entry) if self.own_entry_is_stale(&author, entry, known).await? => {
                tracing::warn!(
                    team = %self.team,
                    lamport = entry.committed.lamport,
                    "this machine's writer tip names an op of this author the bucket does not \
                     hold (a team re-created under the same name, or a bucket restored from \
                     an older copy); ignoring it and chaining to what the bucket holds"
                );
                None
            }
            own => own,
        };
        let floor = own.map_or(0, newest_lamport);
        let own_hash = own.map(|entry| entry.committed.tip_hash);
        let newer_elsewhere = snapshot
            .via_other_endpoint
            .get(&author)
            .into_iter()
            .flatten()
            .filter(|other| {
                newest_lamport(&other.tip) > floor
                    || (floor == u64::MAX && Some(other.tip.committed.tip_hash) != own_hash)
            });
        let mut resolved = self
            .resolve_entries(&author, Some(clock), own, newer_elsewhere)
            .await?;

        if resolved.tip.is_none() {
            resolved.tip = self.own_head_tip(&author).await?;
        } else if snapshot.legacy_written_by_older_build {
            tracing::warn!(
                team = %self.team,
                "an older hippius-mem (0.7.1 or earlier) wrote on this machine since this \
                 version last did; restart every hippius-mem session so they all run this \
                 version. This write checks this author's published head as well"
            );
            if let Some(head) = self.own_head_tip(&author).await?
                && let Some(tip) = resolved.tip.as_ref()
                && head.committed.tip_hash != tip.committed.tip_hash
            {
                let head_eff = self
                    .bounded_own_tip(clock, &head, &resolved.completed)
                    .await
                    .map_or(head.committed.lamport, |t| t.lamport);
                let tip_eff = self
                    .bounded_own_tip(clock, tip, &resolved.completed)
                    .await
                    .map_or(tip.committed.lamport, |t| t.lamport);
                if head_eff > tip_eff {
                    resolved.tip = Some(head);
                }
            }
        }

        Ok(resolved)
    }

    /// The newest committed tip that `own` (this endpoint's entry for `author`)
    /// and the `others` that name ops of this bucket give, after completing
    /// their pending ops.
    ///
    /// An entry from another endpoint is used only when this bucket holds its
    /// pending op, or its committed op when the entry knows that op's id
    /// ([`OpLogStore::holds_op`], one GET each). An entry that passes names this
    /// bucket's chain and is reported in `absorbed`; one that fails is from
    /// another bucket of the same name (or its pending op never landed and its
    /// committed op id is unknown) and is left alone. No I/O for `own`, which
    /// [`machine_tip`](Self::machine_tip) has already checked.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] when a GET or a pending op's PUT fails.
    async fn resolve_entries<'s>(
        &self,
        author: &VerifyingKey,
        clock: Option<&OpClock>,
        own: Option<&'s AuthorTip>,
        others: impl Iterator<Item = &'s OtherEndpointTip>,
    ) -> Result<ResolvedTip, MemError> {
        let mut usable: Vec<&AuthorTip> = own.into_iter().collect();
        let mut absorbed = Vec::new();
        for other in others {
            if self.bucket_holds_entry(author, &other.tip).await? {
                usable.push(&other.tip);
                absorbed.push(other.endpoint.clone());
            } else {
                tracing::info!(
                    team = %self.team,
                    "a writer tip entry recorded through another endpoint names no op this \
                     bucket holds, so that endpoint reaches another bucket of the same name (or \
                     its op never landed); ignoring it for this write"
                );
            }
        }

        let mut resolved = ResolvedTip {
            absorbed,
            ..ResolvedTip::default()
        };
        let multiple = usable.len() > 1;
        let mut best_eff: Option<u64> = None;
        for entry in usable {
            let tip = match &entry.pending {
                Some(op) => {
                    resolved.had_pending = true;
                    let tip = self.complete_pending_op(author, entry, op).await?;
                    if tip.committed.tip_hash == op.hash() {
                        resolved.completed.push(op.clone());
                    }
                    tip
                }
                None => entry.clone(),
            };
            let eff = if multiple
                && let Some(clock) = clock
                && *author == self.author_key()
            {
                self.bounded_own_tip(clock, &tip, &resolved.completed)
                    .await
                    .map_or(tip.committed.lamport, |t| t.lamport)
            } else {
                tip.committed.lamport
            };
            let newer = best_eff.is_none_or(|best| eff > best);
            if newer {
                best_eff = Some(eff);
                resolved.tip = Some(tip);
            }
        }

        Ok(resolved)
    }

    /// Whether this endpoint's own tip `entry` names a committed op of `author`
    /// the bucket does not hold, so chaining to it would orphan every later op.
    ///
    /// Checked (one GET, [`Self::bucket_holds_entry`]) only when the entry's
    /// committed tip is ahead of `known`, the tip this process already holds
    /// from its own writes or its sync: a tip this process wrote or read needs
    /// no second look, so a steady writer pays nothing. An entry at Lamport 0
    /// (no committed op yet) and one that does not record its op's id cannot be
    /// checked and are trusted, as before.
    async fn own_entry_is_stale(
        &self,
        author: &VerifyingKey,
        entry: &AuthorTip,
        known: SharedTip,
    ) -> Result<bool, MemError> {
        let checkable = entry.committed.lamport > known.lamport && entry.committed_op_id.is_some();
        if !checkable {
            return Ok(false);
        }
        Ok(!self.bucket_holds_entry(author, entry).await?)
    }

    /// Whether this bucket holds an op `entry` names: its pending op, or its
    /// committed op when the entry knows that op's id.
    async fn bucket_holds_entry(
        &self,
        author: &VerifyingKey,
        entry: &AuthorTip,
    ) -> Result<bool, MemError> {
        if let Some(op) = &entry.pending {
            let tip = SharedTip {
                lamport: op.lamport,
                tip_hash: op.hash(),
            };
            if self
                .oplog
                .holds_op(&self.team, author, tip, op.op_id)
                .await?
            {
                return Ok(true);
            }
        }

        match entry.committed_op_id {
            Some(op_id) if entry.committed.lamport > 0 => {
                self.oplog
                    .holds_op(&self.team, author, entry.committed, op_id)
                    .await
            }
            Some(_) | None => Ok(false),
        }
    }

    /// `tip`, a tip of this author that a writer tip entry, a completed pending
    /// op or the published head names, with its value replaced by the op's
    /// effective value when it would move `clock` to another op.
    ///
    /// Those records carry the value the op SIGNED, which an older build could
    /// sign far past its own chain (its clock pushed by another member's op,
    /// or stuck at `u64::MAX`). Adopted as is, that value would raise this
    /// clock beyond anything the chain allows: at `u64::MAX` every later mint
    /// fails, and part of the way each mint steps the team clock by the whole
    /// gap. A sync keeps the tip at or above this author's head, so nothing
    /// would lower it again for the life of the process.
    ///
    /// The effective value is computed as every reader computes it, from this
    /// author's own verified ops, walking from the tip back to an op whose
    /// effective value is known: the head `clock` holds (its value came from a
    /// sync, this process's own mint, or an earlier call of this), or the
    /// genesis op. The ops come from, in order, the pending ops this write
    /// completed, the tip op fetched by its key (one GET, when the record names
    /// its id: a tip entry, or a head a current build published), and only when
    /// the walk is still short, this author's whole op-log: one LIST of the
    /// team's op-log keys and a GET of each of this author's ops the verified
    /// cache does not hold, which on a process that never synced is all of
    /// them. So the usual case, another process of this author having written
    /// once since this one did, costs one GET; the listing runs only for a tip
    /// two or more ops ahead, or one recorded with no op id (an older build's
    /// head), and fails the write while a lagging listing leaves out an op on
    /// the way.
    ///
    /// A tip naming the op `clock` holds, or not above it, is returned as is:
    /// [`adopt_tip`] ignores it.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] when a GET or the listing fails, or when the walk
    /// reaches neither: the tip's value cannot be verified, so it is not
    /// adopted, and the write fails rather than fork the chain by minting on
    /// the older head. A retry after the bucket lists the chain succeeds.
    async fn bounded_own_tip(
        &self,
        clock: &OpClock,
        tip: &AuthorTip,
        completed: &[Op],
    ) -> Result<SharedTip, MemError> {
        let named = tip.committed;
        if named.tip_hash == clock.my_last_hash || named.lamport <= clock.my_last_lamport {
            return Ok(named);
        }
        let author = self.author_key();
        let mut known: HashMap<Blake3Hash, Op> =
            completed.iter().map(|op| (op.hash(), op.clone())).collect();
        if let Some(op_id) = tip.committed_op_id
            && !known.contains_key(&named.tip_hash)
            && let Some(op) = self
                .oplog
                .fetch_own_op(&self.team, &author, named, op_id)
                .await?
        {
            known.insert(op.hash(), op);
        }
        let mut walked = effective_along_own_chain(clock, named.tip_hash, &known);
        if walked.is_none() {
            for op in self.oplog.read_own_after(&self.team, &author, None).await? {
                known.insert(op.hash(), op);
            }
            walked = effective_along_own_chain(clock, named.tip_hash, &known);
        }
        let effective = walked.ok_or_else(|| {
            MemError::Storage(format!(
                "this author's writer tip names an op (signed Lamport {}) whose chain the \
                 bucket does not show back to this process's head or this author's first op, \
                 so its position cannot be verified; not writing, so as not to fork the chain. \
                 Retry once the bucket lists it",
                named.lamport
            ))
        })?;
        Ok(SharedTip {
            lamport: effective,
            tip_hash: named.tip_hash,
        })
    }

    /// This author's published head as a tip with no pending op, or `None`
    /// when there is none. Carries the head's unsigned op id hint, which
    /// [`bounded_own_tip`](Self::bounded_own_tip) checks by fetching the op.
    async fn own_head_tip(&self, author: &VerifyingKey) -> Result<Option<AuthorTip>, MemError> {
        let head = read_own_head(&self.blob, &self.team, author).await?;
        Ok(head.map(|head| AuthorTip {
            committed: SharedTip {
                lamport: head.lamport,
                tip_hash: head.tip_hash,
            },
            committed_op_id: head.tip_op_id,
            pending: None,
        }))
    }

    /// Make the pending `op` of `entry` durable and return it as the committed
    /// tip, or return `entry`'s committed tip when `op` is not a valid op of
    /// this author that extends it.
    ///
    /// The PUT writes the bytes the original append wrote, to the same immutable
    /// key, so it is idempotent against that append whether it landed before,
    /// never, or lands later. A recorded op that fails verification was not
    /// written by an honest writer here (a corrupted or edited file); it is
    /// warned and ignored, and the outcome of whatever that writer did is not
    /// known, as with no file at all.
    ///
    /// A pending Remember or Edit whose op the bucket does not hold is dropped
    /// too when its blob is gone, or when the op was minted longer than
    /// [`PENDING_OP_MAX_AGE`] ago. Its blob was unreferenced while the op was
    /// pending, so `gc` past its grace window may have reclaimed it, and an op
    /// naming a missing blob makes the note unreadable for every reader. The
    /// age bound closes the gap between this check and the PUT: `gc` refuses a
    /// grace window shorter than [`MIN_GC_GRACE`], so a blob younger than
    /// [`PENDING_OP_MAX_AGE`] is not reclaimed unless the two machines' clocks
    /// differ by more than the difference. This costs two GETs, only on this
    /// rare path. What it cannot close: the original op PUT still in flight and
    /// landing after this check. That PUT was answered with an error long
    /// enough ago for `gc` to run, so it is not waited for.
    async fn complete_pending_op(
        &self,
        author: &VerifyingKey,
        entry: &AuthorTip,
        op: &Op,
    ) -> Result<AuthorTip, MemError> {
        let committed = entry.committed;
        // Decided by the chain link, not by comparing Lamport values: an op
        // extends the committed tip exactly when it names it as `prev_op_hash`.
        // An older build could sign an op at the same value as its parent (a
        // clock stuck at `u64::MAX`), and such an op still extends the chain.
        let extends_committed = op.author_key == *author
            && op.prev_op_hash == committed.tip_hash
            && op.verify_identity()
            && op.verify_sig();
        if !extends_committed {
            tracing::warn!(
                lamport = op.lamport,
                "ignoring a pending op in the writer tip file that is not a valid op of this \
                 author extending its committed tip"
            );
            return Ok(AuthorTip {
                pending: None,
                ..entry.clone()
            });
        }

        if self.pending_op_must_be_dropped(author, op).await? {
            tracing::warn!(
                lamport = op.lamport,
                note = %op.note_id,
                "dropping an op a previous write on this machine did not confirm: its note \
                 blob is no longer in the bucket (reclaimed by gc), or it is old enough that \
                 gc may reclaim it, so that write is lost"
            );
            return Ok(AuthorTip {
                pending: None,
                ..entry.clone()
            });
        }

        self.oplog.append(&self.team, op).await?;
        tracing::warn!(
            lamport = op.lamport,
            "completed an op a previous write on this machine did not confirm (its process \
             stopped, or the gateway did not answer); chaining to it"
        );
        // Another author's op (two seeds sharing one state directory) stays out
        // of this author's batch: this author's records cover only its own ops,
        // and the other author's own requeue anchors it.
        if op.author_key == self.author_key() {
            self.queue_anchor_leaf(op.hash(), op.lamport);
        }

        Ok(AuthorTip {
            committed: SharedTip {
                lamport: op.lamport,
                tip_hash: op.hash(),
            },
            committed_op_id: Some(op.op_id),
            pending: None,
        })
    }

    /// Whether pending `op` names a note blob the bucket no longer holds, or
    /// one `gc` may reclaim before the op lands, while the bucket does not hold
    /// `op` itself (see [`Self::complete_pending_op`]).
    async fn pending_op_must_be_dropped(
        &self,
        author: &VerifyingKey,
        op: &Op,
    ) -> Result<bool, MemError> {
        match op.kind {
            OpKind::Remember | OpKind::Edit | OpKind::Reseal { .. } => {}
            OpKind::Forget
            | OpKind::Redact
            | OpKind::Link { .. }
            | OpKind::Relate { .. }
            | OpKind::Reinforce => return Ok(false),
        }
        let tip = SharedTip {
            lamport: op.lamport,
            tip_hash: op.hash(),
        };
        if self
            .oplog
            .holds_op(&self.team, author, tip, op.op_id)
            .await?
        {
            return Ok(false);
        }
        let minted = UNIX_EPOCH + Duration::from_millis(op.op_id.timestamp_ms());
        let age = SystemTime::now()
            .duration_since(minted)
            .unwrap_or(Duration::ZERO);
        if age >= self.pending_op_max_age {
            return Ok(true);
        }
        // Past the local cache: a copy cached on this machine says nothing about
        // whether the bucket still holds the blob.
        self.blob.evict_cache(&op.object_key).await;
        let fetched = self
            .blob
            .get_capped(&op.object_key, MAX_NOTE_BLOB_BYTES)
            .await;
        // Not left cached either: its note may have been redacted meanwhile.
        self.blob.evict_cache(&op.object_key).await;
        match fetched {
            Ok(_) => Ok(false),
            Err(MemError::NotFound { .. } | MemError::BlobTooLarge { .. }) => Ok(true),
            Err(err) => Err(err),
        }
    }

    /// Publish this author's signed [`HeadPointer`] naming `tip_hash` at `lamport`
    /// — the object that pins "this is my latest op", which the hash chain cannot.
    ///
    /// # Call this only under the writer guard
    ///
    /// Every call site holds [`MemoryStore::writer`] across this await, and that is
    /// REQUIRED, not incidental. The head key is the one MUTABLE key in the store,
    /// so two sequential writes whose head PUTs raced outside the lock could land
    /// out of order — the older tip overwriting the newer — moving the published
    /// head BACKWARD. `reconcile` reads a head naming a tip the visible log does
    /// not contain as suppression evidence, so a backward head would manufacture a
    /// false suppression report against an honest author. Serializing the PUTs
    /// under the same guard that serializes the appends is what keeps the published
    /// head monotonic. This is the kind of ordering constraint a later refactor
    /// ("this PUT does not need the lock") silently breaks.
    ///
    /// # WITHIN ONE MACHINE — do not read the above as a global guarantee
    ///
    /// [`MemoryStore::writer`] is a per-INSTANCE lock (see its field doc, and
    /// "Identity reuse" on [`mint_and_append`](Self::mint_and_append)), and
    /// [`publish_head`] is an unconditional PUT with no precondition or
    /// compare-and-swap. Two PROCESSES under one identity — which this product's
    /// user-global MCP registration produces routinely, since every agent session
    /// boots its own server from the same config — would therefore land their head
    /// PUTs in any order at all.
    ///
    /// Every call site holds the cross-process [`WriterLock`] across this await
    /// too, so on ONE machine those PUTs are now ordered as well. That is why this
    /// function is called under both guards and not merely under `writer`: the
    /// head key is the store's one mutable key, and ordering its writes within a
    /// process while leaving them unordered across processes on the same machine
    /// would pin nothing.
    ///
    /// Two MACHINES under one identity remain unordered, and the served head does
    /// still move backward there. That is not a defect in this function; nothing
    /// local can order two machines' PUTs without a compare-and-swap the object
    /// store does not offer. Nor is it ordered when no state directory resolves or
    /// the lock file cannot be taken at all, which is warned where it happens. A
    /// peer holding the lock past its timeout fails the write before this runs.
    ///
    /// It matters here because the consequence is now reportable:
    /// [`HeadRegression`](crate::oplog::HeadRegression) fires on exactly that,
    /// naming this machine's own honest identity. Anyone reasoning "the guard makes
    /// the published head monotonic, so a backward head must be the bucket" would
    /// re-derive a false accusation, which is why the qualification lives here at
    /// the source rather than only on the surfaces that report it.
    ///
    /// # Best-effort, and which direction its failure points
    ///
    /// A failed publish is warned and swallowed: the op is already durable, and
    /// failing the caller's write because a redundant pointer did not land would be
    /// strictly worse. The resulting state is a head that LAGS behind the visible
    /// ops, which is the SAFE direction — `reconcile` only reports a head naming a
    /// tip that is NOT visible, so a lagging head is silent by construction and
    /// never becomes evidence. Only a head AHEAD of the visible log is reported.
    ///
    /// # The local mark advances ONLY after the publish succeeds
    ///
    /// This ordering is load-bearing and is the single false-positive trap in the
    /// high-water-mark design. The publish is best-effort (above), so if it failed
    /// and this machine recorded the head anyway, its remembered mark would exceed
    /// the head the bucket actually holds — and the very next `reconcile` would
    /// report a [`HeadRegression`](crate::oplog::HeadRegression) against this
    /// machine's OWN honest author over a
    /// dropped PUT. Recording only on success keeps the mark at or below the served
    /// head for our own identity by construction, not by timing. Do not hoist the
    /// record above the publish, and do not move it into the error arm's "we tried"
    /// bookkeeping.
    ///
    /// # Cost
    ///
    /// One extra PUT per write, under the writer lock, on a gateway whose per-
    /// request latency is hundreds of milliseconds — so it lengthens the window in
    /// which other writers on this machine are serialized. That is the accepted
    /// price of the guarantee; there is no way to pin the tail without writing
    /// something that names it. The local mark write that follows it is a tiny
    /// synchronous file rewrite, negligible beside that PUT.
    async fn publish_head_for_tip(
        &self,
        lamport: u64,
        tip_hash: Blake3Hash,
        op_id: Ulid,
    ) -> HeadPublished {
        // The op id lets this author's other processes fetch the tip op by its
        // key when the head is all they have (see `bounded_own_tip`).
        let head = HeadPointer::create_signed(self.signer.as_ref(), &self.team, lamport, tip_hash)
            .with_tip_op_id(op_id);

        if let Err(err) = publish_head(&self.blob, &self.team, &head).await {
            tracing::warn!(
                lamport,
                tip_hash = %tip_hash.to_hex(),
                error = %err,
                "could not publish the signed head pointer for this write; the op is durable, but \
                 until a later write republishes it this author's head lags the visible op-log, so \
                 a bucket dropping the tail op would not be reported as a suppressed tail"
            );
            // Return WITHOUT recording: see the ordering argument above. A mark
            // ahead of the bucket accuses our own identity on the next audit.
            return HeadPublished::No;
        }

        // The head is now durably published, so remembering it can only ever be at
        // or below what the bucket serves.
        if let Some(watermarks) = &self.head_watermarks {
            watermarks.record_published_head(&head);
        }
        HeadPublished::Yes
    }

    /// Core of the cross-process write-serialization sequence: refresh this
    /// machine's shared chain tip, mint and sign the op, append it durably,
    /// advance the local clock, record the shared tip, and publish the signed
    /// head. Shared by [`MemoryStore::mint_and_append`] and
    /// [`MemoryStore::commit_edit`], which used to duplicate this sequence,
    /// kept in lockstep only by comments — a third write path dropping one
    /// step (most dangerously the tip refresh, or the append-failure reclaim
    /// below) would reintroduce the same-machine self-fork [`WriterLock`]
    /// exists to close (commit 2a31476). There is now exactly one place this
    /// sequence is written; `op_id` is supplied by the caller, not minted
    /// here, so `remember`/`edit` can key the note blob under the SAME ULID
    /// the op carries.
    ///
    /// # The caller owns the guard, not this function
    ///
    /// This function does not call `self.writer.lock()` itself — it takes the
    /// ALREADY-HELD guard as `clock` and, on success, hands it back alongside
    /// the appended [`Op`]. That is because `commit_edit` must run its own
    /// precondition check under the SAME guard before ever reaching this
    /// sequence (see its doc), so the guard has to already be held when this
    /// function is called; and because `commit_edit` extends the critical
    /// section past this function's return to upsert its index entry (see its
    /// doc for why), so the guard has to still be alive when this function
    /// returns. `mint_and_append` has no further use for it and drops it
    /// immediately. Returning it rather than dropping it here is what lets
    /// both callers keep the exact guard span each one needs without this
    /// function guessing which applies.
    ///
    /// On a FAILED append the guard is dropped INSIDE this function instead:
    /// there is no guard to hand back on the `Err` path. Without the
    /// cross-process lock it drops only AFTER the best-effort op reclaim below
    /// has run, which is the ordering that matters (see the comment on that
    /// arm), and a caller with its own failure-arm cleanup (`commit_edit`
    /// reclaims its orphaned blob) runs it after this function returns, already
    /// outside the guard. With the lock nothing is reclaimed: the op stays
    /// pending, and the caller keeps its blob.
    ///
    /// The guard is held across the whole sequence — build-sign,
    /// `oplog.append().await`, advance, the signed head publish on success,
    /// and — on failure — the op reclaim — so they are atomic per PROCESS: two
    /// concurrent writers in this process cannot read the same tip and fork
    /// this author's chain, the clock advances only once the op is durable,
    /// and the published head cannot move backward. Per process is not per
    /// machine; the [`WriterLock`] taken inside this function is what extends
    /// both properties to every process on this machine, and
    /// [`mint_and_append`](Self::mint_and_append)'s "Identity reuse" is precise
    /// about what that does and does not reach. A guard intentionally spans an
    /// `.await` in one more place in this file — `read_and_filter`, for a
    /// related but distinct reason (see its own comment) — every instance is
    /// deliberate and independently justified where it lives. A
    /// `tokio::sync::Mutex` makes all of them sound (its guard is `Send`, per
    /// the `concurrency/mutex_guard_no_await` exemplar).
    ///
    /// # Never call this from inside a `select!`/`timeout`
    ///
    /// Without the cross-process lock, a dropped future between the append
    /// landing durably and the reclaim below completing skips the reclaim and
    /// reintroduces the self-fork it exists to prevent. (With the lock, a
    /// dropped future is the same as a killed process: the pending record lets
    /// the next writer complete the op.) One production caller can drop it:
    /// the MCP server's exit flush waits for the [`reinforce_use`]
    /// appends it started in the background, under its exit time bound or
    /// until a signal, and drops one still running when that wait ends (a
    /// runtime shutdown drops such a task the same way). That costs at most
    /// the self-fork above for a session with no cross-process lock, in a
    /// flush that already ran out of time. See the `writer` field's doc
    /// comment for the test-only `tokio::time::timeout` wrappers, neither of
    /// which reaches this function.
    ///
    /// [`reinforce_use`]: Self::reinforce_use
    ///
    /// # Errors
    ///
    /// [`MemError::WriterTip`] before anything is appended (the caller already
    /// took the cross-process lock, so a busy lock fails there, not here);
    /// [`MemError::Storage`] when completing a pending op or reading the head
    /// fails, also before anything is appended; [`MemError::WriteOutcomeUnknown`]
    /// when the append under the cross-process lock was not confirmed;
    /// otherwise whatever [`OpLogStore::append`] reports
    /// ([`MemError::Serialize`] / [`MemError::Storage`]). On error the clock is
    /// left untouched.
    /// Move `clock` to this author's newest tip `snapshot` (the cross-process
    /// lock's tip file) and the bucket name, its value bounded by the chain
    /// ([`bounded_own_tip`](Self::bounded_own_tip)), and return what the
    /// resolution found. No I/O and nothing found without a snapshot.
    async fn refresh_clock(
        &self,
        clock: &mut OpClock,
        snapshot: Option<&TipSnapshot>,
    ) -> Result<ResolvedTip, MemError> {
        let Some(snapshot) = snapshot else {
            return Ok(ResolvedTip::default());
        };
        let resolved = self.machine_tip(snapshot, clock).await?;
        if let Some(tip) = &resolved.tip {
            let bounded = self
                .bounded_own_tip(clock, tip, &resolved.completed)
                .await?;
            adopt_tip(clock, bounded);
            self.observe_lamport(clock);
        }
        Ok(resolved)
    }

    pub(super) async fn append_under_serialization<'writer>(
        &self,
        mut clock: tokio::sync::MutexGuard<'writer, OpClock>,
        cross: Option<WriterLockGuard<'_>>,
        op_id: Ulid,
        kind: OpKind,
        target: OpTarget,
    ) -> Result<(Appended, tokio::sync::MutexGuard<'writer, OpClock>), MemError> {
        let mut degraded = Vec::new();
        if cross.is_none() && (self.writer_lock.is_some() || self.writer_lock_required) {
            degraded.push(Degradation::Unserialized);
        }
        if self.key_opened_few_notes(target.key_epoch) {
            degraded.push(Degradation::TeamKeyUnverified);
        }
        // The caller took the CROSS-PROCESS lock inside the in-process one
        // (`None` means unserialized, exactly as before). Refresh the chain tip
        // from it before computing anything: the refresh must precede the
        // `lamport`/`prev_op_hash` reads below or this mint uses the stale tip
        // that forks the chain; the lock alone fixes nothing without it.
        let snapshot = cross.as_ref().map(WriterLockGuard::snapshot);
        // Boxed: the resolution's GETs and listing would otherwise sit inline
        // in every write's future.
        let resolved = Box::pin(self.refresh_clock(&mut clock, snapshot.as_ref())).await?;
        // The index stays current through this write only if the only op it
        // adds is this one: completing a pending op of this author above makes
        // it durable without indexing it.
        let index_current_through = snapshot
            .as_ref()
            .filter(|_| !resolved.had_pending)
            .map(|snapshot| snapshot.revision);

        let lamport = next_own_lamport(&clock)?;
        let op = Op::create_signed(
            self.signer.as_ref(),
            OpContent {
                op_id,
                lamport,
                key_epoch: target.key_epoch,
                kind,
                note_id: target.note_id,
                object_key: target.object_key,
                cid: target.cid,
                prev_op_hash: clock.my_last_hash,
            },
        );

        // Record the signed op as PENDING before appending it, so the next writer
        // under this author on this machine completes it whatever happens to this
        // process or this PUT (`machine_tip`). Without this the next writer
        // chained to the older tip, forked against an op that landed anyway, and
        // the fork's tie-break dropped the next writer's acknowledged op. If this
        // local write fails, nothing has been appended yet, so the write fails
        // rather than risk that fork.
        let author = self.author_key();
        let committed = SharedTip {
            lamport: clock.my_last_lamport,
            tip_hash: clock.my_last_hash,
        };
        // The op id is known when the clock's tip is the one the tip file
        // named; it lets a session through another endpoint check this entry.
        let committed_op_id = recorded_committed_op_id(resolved.tip.as_ref(), committed);
        if let Some(guard) = &cross {
            guard
                .record(
                    author,
                    AuthorTip {
                        committed,
                        committed_op_id,
                        pending: Some(op.clone()),
                    },
                    &resolved.absorbed,
                )
                .await?;
        }

        // Append BEFORE advancing: if this fails, the early return leaves
        // `lamport_tip`/`my_last_hash` still pointing at the previous durable op,
        // so this process never chains a durable op to one that may not exist.
        //
        // A failed append may still have landed (the PUT committed and the
        // response was lost, or a timed-out attempt completes later). With the
        // cross-process lock held, the op is recorded as pending, so it is KEPT:
        // the next writer here completes it and chains to it, which no late PUT
        // can fork, and the caller hears the outcome is unknown and keeps the
        // blob the op names. Reclaiming it instead loses to a PUT that lands
        // after the delete, and the next write then forks against it.
        //
        // Without the lock there is no pending record, so the best this can do
        // is the old reclaim: delete the op object, and record its hash in
        // `clock.reclaimed`, both while holding the guard. A concurrent
        // `read_and_filter` (the `sync`/`refresh_if_stale` path) reads the op-log
        // WITHOUT the guard, so its read can still list the op after the delete;
        // it installs its view under the guard, and the recorded hash keeps it
        // from adopting the deleted op as `my_last_hash`, which would orphan every
        // later write of this author. See `OpLogStore::reclaim_failed_append`.
        // The caller then reclaims the blob second (reference before referent),
        // which shrinks, and does not close, the window in which a durable op
        // names a deleted body.
        if let Err(err) = self.oplog.append(&self.team, &op).await {
            if cross.is_some() {
                return Err(MemError::WriteOutcomeUnknown {
                    note_id: op.note_id.to_string(),
                    source: Box::new(err),
                });
            }
            self.oplog.reclaim_failed_append(&self.team, &op).await;
            clock.reclaimed.insert(op.hash());
            return Err(err);
        }

        // `max`, not assignment: the clamp above can sign below `lamport_tip`
        // (a head more than `MAX_LAMPORT_GAP` behind the team), and the clock
        // must not forget what it saw.
        clock.lamport_tip = clock.lamport_tip.max(lamport);
        clock.my_last_lamport = lamport;
        clock.my_last_hash = op.hash();
        self.observe_lamport(&mut clock);

        // Record the op as committed as soon as it is DURABLE, and before the head
        // publish below, because the next process must chain to the op rather
        // than to whatever the best-effort head PUT managed to record. A failure
        // here is warned and leaves the pending entry above in place, and the next
        // writer completes the op through it (an idempotent PUT), so the chain
        // stays intact.
        if let Some(guard) = &cross {
            let committed = AuthorTip {
                committed: SharedTip {
                    lamport,
                    tip_hash: clock.my_last_hash,
                },
                committed_op_id: Some(op.op_id),
                pending: None,
            };
            match guard.record(author, committed, &[]).await {
                Ok(revision) => {
                    if let Some(before) = index_current_through {
                        self.note_own_tip_record(before, revision);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "could not record the durable op in the writer tip file; the next \
                         writer on this machine completes it from its pending entry instead"
                    );
                    degraded.push(Degradation::TipNotRecorded);
                }
            }
        }

        // Publish the signed head naming the new tip, STILL UNDER THE GUARD — see
        // `publish_head_for_tip`'s doc for why that ordering keeps the published
        // head monotonic on this machine, and why a failure here is deliberately
        // swallowed.
        if self
            .publish_head_for_tip(lamport, clock.my_last_hash, op.op_id)
            .await
            == HeadPublished::No
        {
            degraded.push(Degradation::HeadNotPublished);
        }

        Ok((Appended { op, degraded }, clock))
    }

    /// Move `synced_tip_revision` from `before` to `after` when the index was
    /// current at `before` and this process's own write, which it indexes, is
    /// the only op recorded in between. The caller does not call this when the
    /// write also completed a pending op, which is durable but not indexed.
    fn note_own_tip_record(&self, before: Option<Ulid>, after: Ulid) {
        let mut synced = self
            .synced_tip_revision
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *synced == before {
            *synced = Some(after);
        }
    }

    /// Mint a signed op (`op_id`/`kind`/`target`), durably append it, and only
    /// then advance the convergence clock, via
    /// [`append_under_serialization`](Self::append_under_serialization) — see
    /// that function's doc for the sequence itself and why its guard-handling
    /// is shaped the way it is. This function's own job is to take the guard,
    /// pass it in, and drop it once the shared sequence returns; unlike
    /// `commit_edit`, it needs nothing further from it.
    ///
    /// `op_id` is supplied by the caller, not minted here, so `remember`/`edit`
    /// can key the note blob under the SAME ULID the op carries — that is what
    /// makes each write's object key globally unique and collision-free.
    ///
    /// The anchor network call is deliberately NOT under this guard: callers
    /// invoke [`MemoryStore::schedule_anchor`] after this returns, so the writer
    /// lock never blocks on the chain.
    ///
    /// # Identity reuse
    ///
    /// This guard serializes appends WITHIN one process only. Two writers sharing
    /// one signer seed — two machines, or two servers, or a one-shot such as
    /// `import` alongside the running server — each mint off their own `OpClock`,
    /// so concurrent writes before a sync produce two ops with the same
    /// `prev_op_hash` — a self-fork. The read path's `quarantine_broken_chains`
    /// keeps the tallest genesis-rooted branch and orphans the other, so the fork
    /// costs the shorter branch's ops rather than every op after it. Those ops are
    /// dropped from convergence for good and must be re-issued; `reconcile` and
    /// `doctor` name the author in `quarantined_authors`.
    ///
    /// ## This is NOT merely avoidable, and saying "run one identity per process"
    /// is not advice a user can follow
    ///
    /// That is what this section used to say, and it is wrong about this product's
    /// own deployment. MCP registration is USER-GLOBAL (`hippius-mem install`
    /// writes one server entry; see `docs/REFERENCE.md`), so every concurrent agent
    /// session boots its own server from the same config under the same author key.
    /// Concurrent same-identity writers are therefore the ordinary consequence of
    /// running two sessions, not a misconfiguration someone opted into.
    ///
    /// What is actually enforced, and where. This changed: on every backend, the
    /// [`WriterLock`] wired by `with_writer_lock` now serializes writers ACROSS
    /// processes on one machine and refreshes the chain tip from the tip file
    /// before each mint, so the same-machine self-fork above is closed. Both halves
    /// are required and the second is the one that does the work — the lock alone
    /// leaves each process minting off its own stale `OpClock`, verified by
    /// mutation, so do not "simplify" the refresh away.
    ///
    /// - Two or more processes on ONE machine, any backend: CLOSED, whenever a
    ///   state directory resolves and the lock file can be locked. This is
    ///   the routine case — the user-global MCP registration above produces it — and
    ///   it now covers the one-shots too, including `import`, because the lock lives
    ///   in the write path rather than at process boot. `storage = "local"` keeps
    ///   its separate `try_lock_vault_writer`, which grants exactly one `serve` the
    ///   vault's write role (later sessions boot read-only) to protect the vault's
    ///   FILES; the two are complementary.
    /// - Two MACHINES under one identity: OPEN, and not closable here. Nothing local
    ///   sees the other machine, and an object store offering no compare-and-swap
    ///   cannot arbitrate. The console sub-key onboarding is the answer: it gives
    ///   each machine a distinct author key, so there is no shared chain to fork.
    /// - No resolvable state directory, or a lock file that cannot be opened or
    ///   locked: OPEN, and warned at the point it happens. Both degrade to the
    ///   pre-lock behaviour rather than failing the write.
    /// - A peer holding the lock past its timeout: the write fails with
    ///   [`MemError::WriterLockBusy`] before anything is appended, because minting
    ///   beside a live writer is exactly the fork this lock exists to prevent.
    ///
    /// So the honest position is: routine, now serialized per machine, and still not
    /// free across machines. What an operator can do about the residue is (a) treat
    /// a `quarantined_authors` entry as a possible lost write and re-issue it,
    /// (b) prefer sub-key onboarding when one person writes from two machines, and
    /// (c) once the lost write is re-issued, remove the fork's losing-branch op
    /// object in-product with `hippius-mem admin quarantine` (see
    /// [`remove_quarantined_op`](Self::remove_quarantined_op)), so the quarantine
    /// entry does not linger forever. The ORDER matters — (a) before (c): the
    /// removal cannot tell an un-synced machine's honest branch from a planted
    /// fork, and deletion is permanent, which is why its plan output warns
    /// about exactly this before `--yes`.
    ///
    /// A lower SERVED head pointer is narrowed by the same lock, because the head
    /// PUT happens under it too — so two processes on one machine no longer race
    /// their head PUTs. Two machines still can; see
    /// [`publish_head_for_tip`](Self::publish_head_for_tip) and
    /// [`HeadRegression`](crate::oplog::HeadRegression). That evidence self-clears;
    /// the self-fork described here does not, so the two must not be conflated.
    ///
    /// A failed append under the cross-process lock is kept, not reclaimed: the
    /// op is recorded as pending, the next writer here completes it, and the
    /// caller hears [`MemError::WriteOutcomeUnknown`]. So no process can adopt an
    /// op that is later deleted. Without that lock the op is still reclaimed,
    /// and there `sync`'s `read_and_filter` in ANOTHER process can adopt the
    /// durable-but-"failed" op before the delete lands and chain to it, orphaning
    /// its subsequent tail. That case is the degraded, warned one.
    ///
    /// # Errors
    ///
    /// [`MemError::TeamKeyMismatch`] before anything is written, and every error
    /// [`append_under_serialization`](Self::append_under_serialization) lists.
    /// On error the clock is left untouched.
    pub(super) async fn mint_and_append(
        &self,
        op_id: Ulid,
        kind: OpKind,
        target: OpTarget,
    ) -> Result<Appended, MemError> {
        // Before the writer lock, so the one GET this can cost on a process's first
        // write does not hold up other writers.
        self.require_team_key(target.key_epoch).await?;
        let clock = self.writer.lock().await;
        // Inside the in-process lock, as everywhere: one lock order, so no
        // deadlock.
        let cross = self.lock_across_processes().await?;

        let (appended, clock) = self
            .append_under_serialization(clock, cross, op_id, kind, target)
            .await?;
        drop(clock);

        Ok(appended)
    }

    /// How many notes the index currently leaves out because their ciphertext
    /// failed its integrity check or did not decrypt under this machine's key.
    /// Reads a counter only: no I/O.
    #[must_use]
    pub fn undecodable_notes(&self) -> usize {
        self.undecodable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// How many notes the index currently leaves out because this process
    /// holds no key for the epoch they are sealed under, by epoch. Empty when
    /// every synced note decoded or failed for another reason. Reads a map
    /// this process keeps: no I/O.
    #[must_use]
    pub fn keyless_notes(&self) -> BTreeMap<u64, usize> {
        let keyless = self.keyless.lock().unwrap_or_else(PoisonError::into_inner);
        let mut by_epoch = BTreeMap::new();
        for epoch in keyless.values() {
            *by_epoch.entry(*epoch).or_insert(0) += 1;
        }
        by_epoch
    }

    /// A store that drops every unconfirmed op older than `max_age` instead of
    /// completing it, so a test of the age bound does not wait
    /// [`PENDING_OP_MAX_AGE`].
    #[cfg(test)]
    pub(crate) fn with_pending_op_max_age(mut self, max_age: Duration) -> Self {
        self.pending_op_max_age = max_age;
        self
    }

    /// A store that re-reads its key verdict on every write, so a test of the
    /// re-read does not wait [`KEY_CHECK_RECHECK`].
    #[cfg(test)]
    pub(crate) fn with_key_check_recheck(mut self, recheck: Duration) -> Self {
        self.key_check_recheck = recheck;
        self
    }

    /// The fingerprint of this store's author ML-DSA-65 key (the value a
    /// team manifest commits to for this member, and `founder_pq_fingerprint`
    /// pins for a founder), or `None` for a signer without one.
    #[must_use]
    pub fn author_pq_fingerprint(&self) -> Option<String> {
        self.signer
            .pq_signing_key()
            .map(|key| crate::pq_fingerprint(&key.public()))
    }

    /// This store's author: the SS58 address its signer signs as, which is
    /// also the member address wraps are addressed to.
    #[must_use]
    pub fn author(&self) -> &Ss58 {
        &self.author
    }

    /// This store's team namespace — the shared-memory partition every note it
    /// reads or writes is scoped to. A read accessor for local tooling (the
    /// dashboard shows which team's memory it is serving); the field itself
    /// stays private so the team is fixed at construction, never reassigned.
    #[must_use]
    pub fn team(&self) -> &str {
        &self.team
    }

    /// Whether recall runs the semantic (dense-vector) leg, not keyword-only.
    ///
    /// True only when the backing index is driven by a real dense model (an
    /// `embeddings` build); a lexical `HashEmbedder` build reports false. The
    /// dashboard surfaces this so it badges retrieval honestly rather than
    /// implying paraphrase matching a lean build does not do (see README
    /// "Retrieval honesty").
    #[must_use]
    pub fn is_semantic(&self) -> bool {
        self.index.is_semantic()
    }

    /// Why recall ranks by keywords although the configuration asked for the
    /// model ([`Embedder::degraded`](crate::Embedder::degraded)), or `None`.
    #[must_use]
    pub fn semantic_unavailable(&self) -> Option<String> {
        self.index.degraded()
    }
}
