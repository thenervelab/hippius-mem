//! The append-only op-log store: write ops as immutable blobs, read them back
//! with integrity checks.
//!
//! The threat model treats the shared team bucket as untrusted: a peer (or
//! the storage provider) may add, edit, or drop objects under the op-log prefix.
//! So [`OpLogStore::read_all`] re-derives trust from the ops themselves on every
//! read — it verifies each op's signature and walks each author's hash chain —
//! rather than trusting that what was written is what comes back.
//!
//! # What the per-author hash chain does and does not detect
//!
//! The signature + per-author `prev_op_hash` chain is tamper-*evidence within an
//! author's own chain*. It DETECTS:
//! - in-place tampering (an edited field breaks the signature);
//! - mid-chain deletion (a removed op leaves the next op's `prev_op_hash`
//!   dangling — a chain break);
//! - reordering within an author's chain (the `prev` links no longer form a line).
//!
//! It does NOT detect:
//! - **tail-truncation** — dropping the most recent ops of an author leaves a
//!   shorter but still-valid chain; nothing *in the chain* pins "this is the
//!   latest";
//! - **whole-author suppression** — hiding every object of one author makes that
//!   author's writes simply absent, with no gap to notice;
//! - **split-view / equivocation** — serving different readers different subsets
//!   so they converge to different states.
//!
//! Those are *availability/suppression* attacks, not integrity attacks, and the
//! chain alone cannot catch them. Two mitigations sit outside the chain. On-chain
//! anchoring (a root committed publicly pins what existed at a point in time)
//! plus the reconciliation tool that cross-checks each machine's view against the
//! anchored roots — built in [`crate::audit::reconcile()`] — detects suppression of
//! *anchored* ops; with the `chain` feature the roots are read back from the
//! chain, so even a bucket that forges a self-consistent anchor record is caught
//! (see that module). And [`crate::oplog::HeadPointer`] supplies what the chain
//! itself cannot: each author publishes a signed object naming their current tip,
//! so a truncated tail contradicts a signature the bucket cannot forge. The same
//! signed claim covers **whole-author suppression** as well — the check requires no
//! surviving op of that author, so a head whose author has NO visible op is
//! reported too. Neither is CLOSED, and their residuals differ. Tail-truncation
//! keeps three: a head the bucket also drops or rolls back, an OLDER
//! still-validly-signed head (whose named tip is still visible), and a head
//! publish that merely FAILED, which likewise leaves a still-visible previous tip
//! named — a head that only lags the log is healthy by design. Whole-author
//! suppression keeps only the first of those: hide every op of an author and no
//! tip of theirs is visible, so ANY verifiable head fires; it is silent only when
//! no verifiable head for that author exists at all. See
//! [`crate::audit::SuppressedTail`] for what covers which.
//! **Split-view / equivocation is covered nowhere.**

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};

use crate::identity::ss58_encode;
use crate::oplog::SharedTip;
use crate::oplog::listing::{ListingHints, list_ops};
use crate::oplog::op::HIPPIUS_SS58_PREFIX;
use crate::ulid::Ulid;
use crate::{Blake3Hash, BlobStore, MemError, Op, Ss58, VerifiedOps, VerifyingKey};

/// One author whose chain broke on a verified read, and how many of their ops
/// that read therefore dropped.
///
/// A verified read keeps only each author's longest genesis-rooted hash chain
/// (see `quarantine_broken_chains`); everything else — a fork sibling, or an op
/// orphaned by a missing ancestor — is quarantined. That used to be a
/// `tracing::warn!` and nothing more, so nothing an operator could query said an
/// author's tail had gone quiet. This is that evidence.
///
/// # What it proves, and what it does not
///
/// It proves only that THIS read saw an author's ops fail to form one chain, and
/// how many ops that cost. It does NOT identify a cause. All of these produce the
/// identical record:
///
/// - an attacker (or the bucket) injecting a signed-but-forked op to suppress the
///   losing branch — the case this field exists to surface;
/// - a mid-chain op object the bucket dropped for good;
/// - a mid-chain op object still in the bucket that this read did not see — its
///   GET failed, or the LISTING omitted it while a later op of the same author
///   was listed (eventual-consistency lag, which this codebase anticipates
///   elsewhere: see `MemoryStore::sync`'s `head_visible` guard). Both are
///   transient: the object is picked up on the next sync and the record then
///   disappears on its own;
/// - a cancelled-but-durable append an honest writer re-minted over — an
///   `append` whose PUT landed but whose response failed, so the writer's guard
///   dropped with its tip unchanged and the next write re-minted against the
///   same `prev_op_hash` (see `MemoryStore::mint_and_append`'s "Identity reuse"
///   notes). Every write path (`mint_and_append`, and `commit_edit`'s own
///   append-failure arm) best-effort deletes the orphaned op object right after
///   the failed append returns (`OpLogStore::reclaim_failed_append`), so this
///   cause now usually self-clears instead of persisting forever — but the
///   reclaim is itself best-effort, so a delete that fails leaves the orphan
///   (and this record) exactly as durable as before;
/// - TWO HONEST WRITERS UNDER ONE IDENTITY ON DIFFERENT MACHINES, each minting off
///   its own in-process `OpClock` against the same `prev_op_hash` before either had
///   synced the other's op. This is not an exotic misconfiguration: MCP
///   registration is user-global, so every concurrent agent session boots a server
///   from the same config and therefore the same author key. Two such processes on
///   ONE machine no longer produce this — `WriterLock` orders them and refreshes
///   the chain tip before each mint, on every backend — but two MACHINES still do,
///   and so does one machine where no state directory resolves or the lock timed
///   out. It costs the losing branch's ops, which are dropped from convergence for
///   good — those writes are simply gone and must be re-issued. See
///   `MemoryStore::mint_and_append`'s "Identity reuse" for the full argument and
///   for the narrower case where a failed-append reclaim makes it worse.
///
/// So a non-empty report is a reason to look, not proof of an attack, and it does
/// not reliably self-clear: the eventual-consistency lag above always does, the
/// cancelled-but-durable append usually does too (its reclaim can itself fail),
/// and the other three — an attacker's fork, a genuinely dropped object, an honest
/// same-identity race — do not. The record cannot say which of the five it is. Attribution IS cryptographic:
/// `author` is the op's
/// SS58, which the read path already required to decode to the signing key the
/// signature verified against, so the named author really did sign the ops
/// involved — but signing them says nothing about who caused the fork.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedAuthor {
    /// The SS58 of the author whose chain broke — cryptographically bound to the
    /// signing key by the read path's identity check, never merely claimed.
    pub author: Ss58,
    /// How many of that author's ops this read dropped: the ops present, verified
    /// individually, and then excluded because they were not on the surviving
    /// chain. Never zero — an author with an intact chain gets no entry.
    pub dropped_ops: usize,
}

/// Why one specific dropped op failed to make its author's surviving chain —
/// the distinction every removal decision in [`OpLogStore::remove_quarantined_op`]
/// keys on.
///
/// [`QuarantinedAuthor`] counts drops; this classifies them. The two classes have
/// OPPOSITE safe remediations, which is why the classification is per op, not per
/// author (one author can exhibit both at once — see [`QuarantineClass::Mixed`]):
///
/// - a fork loser lost `longest_rooted_chain`'s deterministic selection, so no
///   machine reading this listing converges it — deleting it is what lets the
///   author's chain read whole, but see the variant for why "excluded from
///   convergence" is NOT the same as "carries nothing legitimate";
/// - a gap orphan is an honest signed write whose PREDECESSOR is what is missing;
///   deleting it destroys real data and the gap it dangles from remains — the
///   remediation, if any, is restoring the missing predecessor object, never a
///   delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropClass {
    /// The op is genesis-rooted through ops present in the listing but lost the
    /// longest-rooted-chain selection: a fork's losing branch — an equivocation,
    /// a cancelled-but-durable append the writer re-minted over, a planted
    /// signed sibling, or ANOTHER MACHINE's honest writes under the same
    /// identity that lost the race. That last cause is ROUTINE, not exotic:
    /// MCP registration is user-global, so one person's two machines share one
    /// author key, and the un-synced machine's branch loses the selection
    /// exactly like a planted fork — no read of this bucket can tell the two
    /// apart. So "removable" here means the RAILS permit deleting it, NOT that
    /// deletion is harmless by construction: the losing branch may be a
    /// teammate's genuine writes that were never re-issued, and deletion is
    /// PERMANENT — the op object now, and eventually the note ciphertext it
    /// names, once gc finds that blob unreferenced. Confirm every machine
    /// writing under this identity has synced (or the lost writes were
    /// re-issued) before deleting.
    ForkLoser,
    /// The op's predecessor (or a further ancestor) is absent from the listing,
    /// so no path links it to genesis: a dropped tail behind a missing mid-chain
    /// object. NOT safe to delete — it is an honest signed write, and deleting
    /// it cannot heal the gap it dangles from.
    GapOrphan,
}

impl std::fmt::Display for DropClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ForkLoser => f.write_str("fork-loser"),
            Self::GapOrphan => f.write_str("gap-orphan"),
        }
    }
}

/// One op a verified read dropped from an author's chain, carrying everything an
/// operator needs to name — and safely judge — exactly one bucket object.
///
/// Every field except `object_key` comes from the op's SIGNED plaintext metadata
/// (ops never carry note content), so printing them leaks nothing; `object_key`
/// is the LISTED key these bytes were actually served under, not one recomputed
/// from the op's fields — an adversarial bucket write need not store an op under
/// its canonical key, and a delete must target the object that exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedOp {
    /// The bucket object key serving this op — the exact key a removal deletes.
    pub object_key: String,
    /// The op's Lamport time (its sequence coordinate, with `op_id`).
    pub lamport: u64,
    /// The op's per-author ULID (the other half of its sequence coordinate).
    pub op_id: crate::ulid::Ulid,
    /// The op's chain hash ([`Op::hash`]).
    pub op_hash: Blake3Hash,
    /// The predecessor hash this op names — for a fork loser, the visible op it
    /// forked from; for a gap orphan, the hash nothing in the listing carries.
    pub prev_op_hash: Blake3Hash,
    /// Fork loser (removable) or gap orphan (refused). See [`DropClass`].
    pub class: DropClass,
    /// Whether another LISTED op of this author names this op as its
    /// predecessor. Deleting a dropped op that still has listed successors
    /// would strand them as gap orphans — which removal then refuses forever —
    /// so [`OpLogStore::remove_quarantined_op`] requires a losing branch to be
    /// deleted leaf-first, and this flag is how it (and the operator) can tell.
    /// A KEPT child is impossible here: the surviving chain is a rooted path,
    /// so a kept op's predecessor is always kept too.
    pub has_listed_children: bool,
}

/// The tip of an author's SURVIVING chain — what stays if the quarantine is
/// remediated — so an operator inspecting a break sees both sides, not only the
/// drops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurvivingTip {
    /// The bucket object key the tip op was served under.
    pub object_key: String,
    /// The tip op's Lamport time.
    pub lamport: u64,
    /// The tip op's per-author ULID.
    pub op_id: crate::ulid::Ulid,
    /// The tip op's chain hash — the `prev_op_hash` the author's next honest
    /// write should name.
    pub op_hash: Blake3Hash,
}

/// The shape of one author's chain break, summarizing their [`DroppedOp`]s'
/// classes. Per-op judgment always uses [`DropClass`]; this exists so an
/// operator's first glance at a report answers "is this remediable in-product".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineClass {
    /// Every drop is a fork loser: a losing branch beside the surviving chain.
    /// Fully remediable by deleting the branch's objects (leaf-first).
    Fork,
    /// Every drop is a gap orphan: a dangling tail behind a missing object.
    /// NOT remediable by deletion — restore the missing object, or wait if the
    /// listing is merely lagging (a transient omission clears on its own).
    Gap,
    /// Both at once (e.g. a fork sibling AND a separate missing mid-chain
    /// object). The fork losers are individually removable; the gap orphans are
    /// not.
    Mixed,
}

impl std::fmt::Display for QuarantineClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fork => f.write_str("fork"),
            Self::Gap => f.write_str("gap"),
            Self::Mixed => f.write_str("mixed"),
        }
    }
}

/// [`QuarantinedAuthor`], enriched to remediation grade: WHICH ops a verified
/// read dropped for one author, WHY each was dropped, and what survives.
///
/// Additive beside [`QuarantinedAuthor`] (whose count-only shape `reconcile`
/// serializes and other call sites depend on); produced only by
/// [`OpLogStore::inspect_quarantine`]. The same proof caveat applies: this
/// reports what ONE read observed, not a cause — but unlike the count, the
/// per-op [`DropClass`] narrows which remediations are SAFE, which is all a
/// removal decision needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedAuthorDetail {
    /// The author whose chain broke — cryptographically bound to the signing
    /// key by the read path's identity check, never merely claimed.
    pub author: Ss58,
    /// Fork / gap / mixed, summarizing `dropped`'s classes. See
    /// [`QuarantineClass`].
    pub classification: QuarantineClass,
    /// How many of the author's ops survive on their longest genesis-rooted
    /// chain (zero when the chain ROOT itself is missing).
    pub surviving_ops: usize,
    /// The surviving chain's tip, or `None` when nothing of this author's chain
    /// is genesis-rooted.
    pub surviving_tip: Option<SurvivingTip>,
    /// Every dropped op, in `(lamport, op_id, hash)` order. Never empty — an
    /// author with an intact chain gets no entry at all.
    pub dropped: Vec<DroppedOp>,
}

/// The outcome of [`OpLogStore::remove_quarantined_op`]: what was deleted, and
/// what the mandatory post-delete re-read then observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineRemoval {
    /// The author whose losing-branch object was removed.
    pub author: Ss58,
    /// The op that was deleted, exactly as both pre-delete reads classified it.
    pub removed: DroppedOp,
    /// Whether the post-delete re-read found this author's chain whole (no
    /// quarantine entry left). `false` means more losing-branch objects remain —
    /// inspect again and remove the next leaf.
    pub author_chain_whole: bool,
    /// How many of this author's ops the post-delete re-read still drops.
    pub remaining_dropped_ops: usize,
}

/// One strict read's full view of the op-log: the raw listing plus the
/// verified `(listed key, op)` pairs derived from it.
///
/// The raw listing is retained BESIDE the pairs because the removal path's
/// pre-delete freshness rail must compare against the listing a verdict was
/// computed FROM: a separate listing taken after the verdict would leave the
/// verdict-to-relisting gap uncovered, exactly the window the rail exists to
/// close.
struct StrictOplogView {
    /// Every key the backend `list` returned, verbatim (pre-verification,
    /// pre-dedup).
    listed_keys: Vec<String>,
    /// `(listed key, verified op, precomputed op hash)` triples after the
    /// individual validity checks and the by-hash dedup.
    pairs: Vec<(String, Op, Blake3Hash)>,
}

/// One strict read's removable verdict on a candidate object: who authored
/// it, the drop record, and the author-scoped slice of the listing the
/// verdict was computed from — the pre-delete freshness rail's comparison
/// baseline.
struct RemovableDrop {
    /// The author whose losing-branch object the verdict names.
    author: Ss58,
    /// The candidate, exactly as this read classified it.
    dropped: DroppedOp,
    /// `_{author_key hex}` — the suffix an honest append embeds in every op
    /// object key of this author (see [`object_key`]).
    author_key_suffix: String,
    /// The keys of THIS read's raw listing that carry `author_key_suffix`.
    author_listed_keys: BTreeSet<String>,
}

/// Max op objects fetched from the bucket at once during a verified read.
///
/// A cold read of a large op-log is dominated by S3 round-trip latency, so a
/// serial GET-per-object made startup scale linearly with the log size. This
/// bounds the in-flight GETs — an explicit cap (never an unbounded fan-out) so
/// a huge log cannot open thousands of simultaneous
/// connections — while still overlapping the latency the serial loop paid one at
/// a time. Fetch order does not matter: verification re-derives a total order.
///
/// Sized against the Hippius gateway, whose per-GET latency is high (hundreds of
/// ms), so this read is latency-bound: measured cold, a ~590-op log took ~35s at
/// 16 in-flight and ~20s at 64, the gateway saturating before the client. 64 keeps
/// the cap well under any connection ceiling while nearly halving the read.
/// Op objects carry only signed metadata — never note content — so widening the
/// fan-out crosses no privacy boundary.
const OPLOG_FETCH_CONCURRENCY: usize = 64;

/// Maximum UTF-8 byte length accepted for [`Op::object_key`] during op-log
/// verification, preventing synthetic multi-MiB strings from pinning heap memory.
const MAX_OP_OBJECT_KEY_BYTES: usize = 1024;

/// Most bytes one op-log object may hold; a larger object is junk.
///
/// The largest honest op is a few KiB of JSON: fixed-size fields (ids, keys,
/// hashes, a 64-byte signature) under 1 KiB, plus an `object_key` of at most
/// [`MAX_OP_OBJECT_KEY_BYTES`] that JSON escaping can grow to six bytes per
/// byte, about 6 KiB. 64 KiB is ten times that. The cap is what keeps a read of
/// [`OPLOG_FETCH_CONCURRENCY`] planted objects from buffering more than a few
/// MiB, where the blob store's snapshot-sized ceiling allowed tens of GiB.
pub(crate) const MAX_OP_OBJECT_BYTES: usize = 64 * 1024;

/// Maximum number of canonical verified ops retained in [`OpLogStore::verified_cache`]
/// across all teams sharing an [`OpLogStore`].
const MAX_VERIFIED_CACHE_ENTRIES: usize = 65_536;

/// Maximum number of junk verdicts retained in [`OpLogStore::junk_verdicts`]
/// across all teams sharing an [`OpLogStore`]. Junk past this many keys is
/// fetched on every read, as all junk was before verdicts existed.
pub(crate) const MAX_JUNK_VERDICTS: usize = 65_536;

/// How long a junk verdict spares its key a fetch. After this the key is
/// fetched and judged again, so bytes replaced in place under a junk key are
/// read within this long.
pub(crate) const JUNK_VERDICT_TTL: Duration = Duration::from_mins(10);

/// Why a listed op-log key was judged junk, for the counts a read reports.
#[derive(Clone, Copy)]
struct JunkVerdict {
    /// When the verdict was recorded; it expires [`JUNK_VERDICT_TTL`] later.
    at: Instant,
    /// The object did not decode as an op (or exceeded the op cap), which a
    /// read counts as malformed; otherwise it decoded but failed verification.
    malformed: bool,
}

/// The `prev_op_hash` of every author's first op.
///
/// An all-zero digest is BLAKE3-unreachable for real input (see
/// [`Blake3Hash::zero`]), so it unambiguously marks a chain root: the first op
/// an author ever appends has no predecessor to link to.
pub const GENESIS_PREV: Blake3Hash = Blake3Hash::zero();

/// Append-only store for the signed, hash-chained op-log.
///
/// Holds a shared [`BlobStore`] handle; it is cheap to clone the `Arc` and share
/// the store across async tasks and teams. `verified_cache` scopes listing-based
/// eviction to the queried `team`'s `_oplog/` prefix, caches only canonical
/// op-log object keys, and caps total retained entries at
/// `MAX_VERIFIED_CACHE_ENTRIES` (`65_536`), so sharing one instance across
/// multiple teams neither thrashes other teams' cached entries nor grows without
/// bound.
#[derive(Clone)]
pub struct OpLogStore {
    blob: Arc<dyn BlobStore>,
    /// Op-log object keys this process has already fetched and individually
    /// verified (signature + author-identity + team-prefix, the checks
    /// `retain_individually_valid` runs), mapped to the exact [`Op`] and
    /// precomputed [`Op::hash`] each key verified as. A `read_verified` cache
    /// HIT reuses both `(Op, Blake3Hash)` and skips signature/identity crypto
    /// as well as repeated `signing_bytes()` + BLAKE3 hashing across dedup,
    /// chain selection, and global ordering; a MISS fetches and verifies
    /// exactly as before, hashes once, then inserts.
    ///
    /// # Soundness: why a cache hit can never admit swapped bytes
    ///
    /// Op-log object keys are **not content-addressed** — `object_key` builds
    /// a key from `{lamport}_{op_id}_{author_key}`, not from a hash of the op's
    /// bytes — and this module's own header already concedes that the bucket is
    /// untrusted and a peer with raw write access can overwrite any key. So a
    /// cache that remembered "key K verified" and then trusted FRESH bytes
    /// fetched for K on a later read, without re-running the crypto, would be
    /// unsound: that is exactly the swap-at-a-key attack re-verifying on every
    /// read exists to catch.
    ///
    /// This cache does not do that, because a hit never re-fetches K at all.
    /// The only bytes ever associated with a cached key are the ones THIS
    /// PROCESS itself fetched and verified the first time it saw K; whatever
    /// the bucket serves for K afterward — honest or hostile — is simply never
    /// read again while the entry stands. Content is therefore
    /// LOCAL-AUTHORITATIVE per key: once cached, K's bytes are fixed for the
    /// life of that entry, sourced only from this process's own prior
    /// verification, never re-derived from the untrusted bucket. A bucket that
    /// swaps a cached key's bytes therefore cannot get the new bytes accepted —
    /// they are never looked at — it can only fail to have the swap noticed,
    /// which is the pre-existing "peer with raw bucket write access" gap the
    /// module header already concedes, not a new one this cache opens.
    ///
    /// A key is inserted only AFTER both checks in `retain_individually_valid`
    /// pass — never before, and never for an op that failed either. Chain-link
    /// validity is deliberately NOT part of the cache gate: every read re-runs
    /// the full chain walk (`quarantine_broken_chains`) over cached ops
    /// together with newly-verified ones, from scratch, every time. So a cache
    /// hit only ever skips signature/identity crypto that cannot change for
    /// bytes this process already committed to — it never skips a chain-break
    /// check a fresh verify would have caught, because that check still runs.
    ///
    /// Evicted for any key absent from the current `list()`: an op object the
    /// bucket no longer lists (deleted, reclaimed, or transiently missing under
    /// eventual consistency) drops out of `cached_ops` for that read exactly as
    /// it always dropped out of a fresh fetch, and is forgotten so it cannot
    /// linger in local memory forever after a real deletion. If the same key is
    /// listed again later, it is unseen once more and goes through full fetch +
    /// verification from scratch.
    ///
    /// # The one deliberate exception: the removal path re-fetches
    ///
    /// The quarantine-removal path ([`OpLogStore::remove_quarantined_op`], via
    /// `removable_drop`) EVICTS the candidate object key from this cache
    /// before EACH of its two verification reads, so each read re-GETs and
    /// re-verifies the candidate's bytes from the bucket. For every serving
    /// read, "once cached, K's bytes are fixed" is the soundness property
    /// argued above; for a DELETE decision it would be the opposite of what is
    /// needed — the removal's hash-agreement rail exists to notice a bucket
    /// swapping K's bytes between the two reads, and a cache hit would hand
    /// the second read the first read's remembered `Op`, making the comparison
    /// structurally unable to fail. Eviction is scoped to the single candidate
    /// key; every other key (and every wide read path) keeps the cache
    /// semantics above untouched.
    verified_cache: Arc<Mutex<HashMap<String, (Op, Blake3Hash)>>>,
    /// Canonical op-log keys whose object this process fetched in full, under
    /// [`MAX_OP_OBJECT_BYTES`], and found to be junk: bytes that do not decode
    /// as an op, more bytes than an op can be, or an op that fails an
    /// individual check (`retain_individually_valid`). A serving read skips a
    /// key with a live verdict instead of fetching it again, and counts it
    /// exactly as the fetch would have (malformed, and reached for the outage
    /// guard), so planted junk costs one GET per key per
    /// [`JUNK_VERDICT_TTL`] instead of one per read.
    ///
    /// A verdict can never make a valid op unreadable for long, because a
    /// key's bytes change only by a PUT: an honest writer PUTs a key once, at a
    /// fresh random op id no one can plant junk under in advance, and
    /// [`OpLogStore::append`] drops this process's verdict for the key it
    /// writes. Bytes replaced in place by another writer (only a member
    /// re-PUTting a key it planted junk under, or restoring an op someone
    /// overwrote) are read once the verdict expires, and a key that leaves the
    /// listing loses its verdict on that read. A verdict is local and never
    /// trusted input: losing it costs only a fetch. Bounded by
    /// [`MAX_JUNK_VERDICTS`], and evicted per team like `verified_cache`.
    junk_verdicts: Arc<Mutex<HashMap<String, JunkVerdict>>>,
    /// Where to cut the next listing into ranges (see [`list_ops`]). The
    /// quarantine inspection and removal list sequentially instead.
    listing: Arc<ListingHints>,
    /// Test-only instrumentation: counts individual signature/identity checks
    /// this store instance has actually performed across every read so far —
    /// i.e. exactly the ops NOT served from `verified_cache`. Per-instance
    /// (not a global counter) so tests running concurrently in the same
    /// process never pollute each other's count. Exists solely so
    /// `verification_runs_only_for_newly_seen_ops` can assert that verification
    /// cost scales with newly-listed keys, not with the total log size.
    #[cfg(test)]
    verify_calls: Arc<AtomicUsize>,
}

/// One verified read of a team's op-log, with what it left out.
#[derive(Debug)]
pub(crate) struct AuditedRead {
    /// The verified ops, as [`OpLogStore::read_all`] returns them.
    pub(crate) ops: VerifiedOps,
    /// The authors whose chain this read quarantined.
    pub(crate) quarantined: Vec<QuarantinedAuthor>,
    /// Objects under the op-log prefix that are not an op: a key no append
    /// writes, more bytes than an op can be, or bytes that do not deserialize.
    pub(crate) malformed: usize,
    /// The ops chain selection dropped although their author's chain reaches
    /// them from genesis (fork losers), each with its author and its
    /// effective Lamport value along that chain. Verified ops a teammate may
    /// have seen and followed before the fork lost, which
    /// [`lamport_jumps`](crate::oplog::lamport_jumps) counts as followable. A
    /// gap orphan, whose chain does not reach genesis, has no effective value
    /// and is not here.
    pub(crate) fork_losers: Vec<(Ss58, VerifyingKey, u64)>,
}

impl std::fmt::Debug for OpLogStore {
    // `dyn BlobStore` is not `Debug`; name the type without trying to render the
    // backend so `OpLogStore` can still satisfy `missing_debug_implementations`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpLogStore").finish_non_exhaustive()
    }
}

impl OpLogStore {
    /// Build a store over the shared blob backend `blob`.
    #[must_use]
    pub fn new(blob: Arc<dyn BlobStore>) -> Self {
        Self {
            blob,
            verified_cache: Arc::new(Mutex::new(HashMap::new())),
            junk_verdicts: Arc::new(Mutex::new(HashMap::new())),
            listing: Arc::new(ListingHints::default()),
            #[cfg(test)]
            verify_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// `team`'s op-log keys above `after`, listed in parallel ranges.
    async fn list_ops(&self, team: &str, after: Option<&str>) -> Result<Vec<String>, MemError> {
        list_ops(&self.blob, &self.listing, team, &oplog_prefix(team), after).await
    }

    /// Test-only: move every junk verdict `by` into the past.
    #[cfg(test)]
    pub(crate) fn age_junk_verdicts_for_test(&self, by: Duration) {
        let mut verdicts = self
            .junk_verdicts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for verdict in verdicts.values_mut() {
            if let Some(at) = verdict.at.checked_sub(by) {
                verdict.at = at;
            }
        }
    }

    /// Test-only: how many ops this store instance has individually verified
    /// (signature + identity) across every read so far — the ops NOT served
    /// from `verified_cache`. See that field's doc for what this counts and
    /// why it is scoped per-instance.
    #[cfg(test)]
    pub(crate) fn verification_count_for_test(&self) -> usize {
        self.verify_calls.load(Ordering::Relaxed)
    }

    /// Append `op` to `team`'s op-log.
    ///
    /// "Append" means writing a new immutable object: the key embeds `op`'s
    /// Lamport time, id, and author key, so two distinct ops never collide and an
    /// honest `append` never overwrites another author's op. The op-log is
    /// therefore grow-only — rewriting history would require forging a signature,
    /// which [`OpLogStore::read_all`] rejects.
    ///
    /// # Errors
    ///
    /// Returns [`MemError::Serialize`] if `op` cannot be encoded, or
    /// [`MemError::Storage`] if the backend write fails.
    pub async fn append(&self, team: &str, op: &Op) -> Result<(), MemError> {
        let key = object_key(team, op);
        let bytes = serde_json::to_vec(op)?;
        self.blob.put(&key, bytes).await?;
        self.junk_verdicts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
        Ok(())
    }

    /// Whether `team`'s op-log in this bucket holds `author`'s op with id
    /// `op_id` that `tip` names.
    ///
    /// One GET of the op's key, compared by [`Op::hash`], so another op at that
    /// key (none in an honest bucket) does not count. Any local cached copy is
    /// evicted first: the op cache is keyed by team, not by bucket, so a copy
    /// cached from another bucket of the same name would otherwise answer.
    /// Exact when the gateway's GET is read-after-write consistent. Used to
    /// tell whether a writer tip recorded through another endpoint is this
    /// bucket's.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] when the GET fails for any reason but a missing key.
    pub(crate) async fn holds_op(
        &self,
        team: &str,
        author: &VerifyingKey,
        tip: SharedTip,
        op_id: Ulid,
    ) -> Result<bool, MemError> {
        let key = op_key(team, tip.lamport, op_id, author);
        self.blob.evict_cache(&key).await;
        match self.blob.get_capped(&key, MAX_OP_OBJECT_BYTES).await {
            Ok(bytes) => {
                Ok(serde_json::from_slice::<Op>(&bytes).is_ok_and(|op| op.hash() == tip.tip_hash))
            }
            Err(MemError::NotFound { .. } | MemError::BlobTooLarge { .. }) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// `author`'s op with id `op_id` that `tip` names, fetched from its key and
    /// verified (signature, identity, author, hash), or `None` when the bucket
    /// does not hold it there.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] when the GET fails for any reason but a missing key.
    pub(crate) async fn fetch_own_op(
        &self,
        team: &str,
        author: &VerifyingKey,
        tip: SharedTip,
        op_id: Ulid,
    ) -> Result<Option<Op>, MemError> {
        let key = op_key(team, tip.lamport, op_id, author);
        match self.blob.get_capped(&key, MAX_OP_OBJECT_BYTES).await {
            Ok(bytes) => Ok(serde_json::from_slice::<Op>(&bytes).ok().filter(|op| {
                op.author_key == *author
                    && op.hash() == tip.tip_hash
                    && op.verify_identity()
                    && op.verify_sig()
            })),
            Err(MemError::NotFound { .. } | MemError::BlobTooLarge { .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Best-effort delete of the op object a FAILED `append` may nonetheless have
    /// left durable.
    ///
    /// Used only by a writer that holds no cross-process lock. A writer that holds
    /// one records the op as pending instead and the next writer completes it,
    /// because a PUT still in flight can land after this delete (see the
    /// `writer_lock` module docs).
    ///
    /// `append` is a single `blob.put`, so a gateway that commits the object and
    /// then loses the response returns `Err` to the caller while the object is
    /// durable. Every `MemoryStore` write path that holds the shared writer guard
    /// across an append (`mint_and_append`, and `commit_edit`'s own append call)
    /// leaves the clock unchanged on that `Err`, so the next write re-mints
    /// against the same `prev_op_hash` — if the "failed" append actually landed,
    /// two durable ops now share that predecessor: a self-fork of an honest
    /// chain, on one machine, with no attacker. This call issues the delete that
    /// removes that orphan — issuing it is not instantaneous with the `put`
    /// landing, so a concurrent reader CAN observe the object in the gap between
    /// the two; "removes the orphan" is not "removes it before anyone can see
    /// it" (see the precondition below for the race this leaves open if the
    /// reader in question is this same process's own sync). It deletes exactly
    /// `object_key(team, op)` — the identical key `append` writes, computed by
    /// the same private helper, so the two can never name different objects.
    ///
    /// # Precondition: caller holds the writer guard, one writer per identity
    ///
    /// This delete is safe only while the CALLER still holds `MemoryStore`'s
    /// writer guard and records the op as reclaimed under it. `read_and_filter`
    /// (the `sync`/`refresh_if_stale` path) reads the op-log WITHOUT that guard,
    /// then takes it to adopt this author's latest VISIBLE op in the read as the
    /// new cached chain head — and a durable-but-"failed" op is a valid, signed,
    /// genesis-reachable, newest op of its author, exactly what gets adopted.
    /// The guard alone does not stop that, because the read may have listed the
    /// op before the delete: the store skips ops it recorded as reclaimed when
    /// it adopts. Without that record (or with the guard released before this
    /// call) a concurrent `read_and_filter` adopts the deleted orphan as the
    /// head; this delete then removes an op the process's own cache now
    /// points at, so every later write of this author chains onto a hash nothing
    /// durable holds — `longest_rooted_chain` can never root them at genesis, so
    /// EVERY later op of that author is quarantined, not just the one orphan.
    /// This does not heal itself: once the quarantined ops are absent from the
    /// verified read, the affected process's `head_visible` check goes FALSE
    /// (not true — nothing re-adopts anything), so `read_and_filter` takes its
    /// eventual-consistency-lag branch and RETAINS the already-dangling cached
    /// head rather than replacing it with anything better, on every read, until
    /// the process restarts. That is strictly worse than the bounded one-op
    /// fork this method exists to prevent, so both
    /// current call sites hold the guard across this call precisely to close
    /// that window — do not add a third call site that does not. For the same
    /// reason, never wrap a call to this method in a `select!`/`timeout` that
    /// can drop its future: a cancelled call skips the delete entirely and
    /// silently reintroduces the permanent fork this method exists to remove.
    ///
    /// The guard only serializes writers WITHIN one process. Under two processes
    /// sharing one signer seed (an already-unsupported configuration — see
    /// `MemoryStore::mint_and_append`'s "Identity reuse" notes), no local guard
    /// can stop the OTHER process from adopting and extending the orphan between
    /// this process's failed `put` and this delete; this call then removes an op
    /// the other process's later op now depends on, converting what would have
    /// been a bounded one-op fork into the same unbounded loss described above,
    /// on that other process. No code change here closes that: it is why "one
    /// identity per process" is load-bearing, not merely tidy.
    ///
    /// A third residual, OPEN and not attempted here: the guard ordering above
    /// closes only the delete-IN-FLIGHT window — while this call's own `delete`
    /// is still executing, serialized behind the guard. It does NOT close a
    /// delete-VISIBILITY-LAG window on the other side of it. This crate targets
    /// an eventually-consistent backend deliberately (`read_and_filter`'s
    /// `head_visible` guard exists precisely because a LIST can lag a PUT — see
    /// that function's own comment); the same lag can run in the opposite
    /// direction — a LIST or GET that still serves an object after its DELETE
    /// has already returned `Ok` to this caller. If a later `read_and_filter`
    /// runs after this call has fully returned (guard already dropped, delete
    /// already reported success) but the backend has not yet propagated that
    /// delete, it can still list and fetch the orphan, verify it (a delete that
    /// has not yet propagated does not retroactively invalidate a still-served
    /// copy), and adopt it as head — reproducing the unbounded, non-self-healing
    /// loss described above by a second route, once the delete's effect
    /// eventually does propagate and the object actually disappears. This
    /// predates the guard-ordering fix and applies identically to both write
    /// paths (`mint_and_append` and `commit_edit`); no local synchronization can
    /// close it, since by the time it happens this call has already completed
    /// and there is no guard left to hold.
    ///
    /// Never returns an error: a cleanup failure is logged with `tracing::warn!`
    /// and nothing else, so it can never mask the original append error the
    /// caller is about to return. `delete` is idempotent, so calling this for an
    /// op whose append never reached the bucket (e.g. a `Serialize` failure before
    /// any `put`) is benign — the delete simply finds nothing to remove.
    ///
    /// This is best-effort, not a guarantee: the delete can fail (or be lost the
    /// same way the append was) and leave the orphan durable, in which case
    /// `quarantine_broken_chains` will report it on every later read exactly as
    /// it did before this method existed.
    pub(crate) async fn reclaim_failed_append(&self, team: &str, op: &Op) {
        let key = object_key(team, op);
        if let Err(err) = self.blob.delete(&key).await {
            tracing::warn!(
                object_key = %key,
                error = %err,
                "could not reclaim an op object after its append failed; if the append \
                 actually landed, the orphan will fork this author's chain and be reported \
                 by quarantine_broken_chains on every later read"
            );
        }
    }

    /// Read and verify every op in `team`'s op-log, returned in global logical
    /// order: ascending `(lamport, op_id)`.
    ///
    /// Verification (the bucket is untrusted) — every check is *resilient*: a bad
    /// object is dropped with a `tracing::warn!`, never an abort, so one forged,
    /// transplanted, or forked object cannot blind the whole team:
    /// 0. objects that do not deserialize as an [`Op`] are skipped, and exact
    ///    byte-duplicate ops are deduped by [`Op::hash`] before the chain walk;
    /// 1. each op whose signature does not verify against its own `author_key`, or
    ///    whose `author` SS58 does not decode to that `author_key` (cryptographic
    ///    attribution — a writer cannot sign as one key but claim another's SS58),
    ///    is dropped individually;
    /// 2. each op whose `object_key` is not under `{team}/` is dropped (a
    ///    transplanted op from another team's log, defense-in-depth beside the
    ///    AEAD-AAD binding);
    /// 3. grouped by `author_key`, each author's ops must form an unbroken hash
    ///    chain from [`GENESIS_PREV`] (each op's `prev_op_hash` equals its
    ///    predecessor's [`Op::hash`]). When an author's chain forks or loses a
    ///    mid-chain op, `longest_rooted_chain` keeps that author's longest
    ///    genesis-rooted branch and quarantines the rest — a stray fork sibling
    ///    orphans only itself, not the correctly-linked ops after it — and every
    ///    other author survives untouched.
    ///
    /// Dropping a bad op is suppression of that op, an availability gap the module
    /// header already concedes to on-chain anchoring + reconciliation; it is
    /// strictly safer than the old whole-team abort, which a single bucket write
    /// could trigger.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] / [`MemError::NotFound`] from the backend `list`/`get`,
    /// plus one [`MemError::Storage`] the reader synthesizes itself: the
    /// systemic-outage guard, which fires when FAILED GETS plus the ops those
    /// failures orphan account for at least half the listed objects. It keys on
    /// failed GETs specifically, NOT on every way a fetch can go wrong — a backend
    /// that answers with success and a junk body loses the whole log without
    /// tripping it (see the guard's own comment in `read_verified` for the full
    /// list of what it does not detect). The verification steps above never error —
    /// they drop bad ops — so a quarantined fork or a forged op degrades the read
    /// quietly, by design.
    pub async fn read_all(&self, team: &str) -> Result<VerifiedOps, MemError> {
        Ok(self.read_verified(team).await?.ops)
    }

    /// `author`'s ops with a Lamport value above `after` (all of them when
    /// `None`), in Lamport order.
    ///
    /// One LIST of the team's op-log keys, then the ops at the keys that name
    /// this author and a Lamport value above `after`: from the verified cache
    /// a [`read_all`](Self::read_all) in this process filled, and one
    /// concurrent GET (at most [`OPLOG_FETCH_CONCURRENCY`] in flight) for each
    /// key it has not seen. No other author's op is fetched. Each op must carry
    /// a valid signature by `author`, name an object under `{team}/`, and sit
    /// at the key its own fields name; one that does not, or does not decode,
    /// is skipped. The team check is the one `read_all` applies: a copy of this
    /// author's op from another team's log has a valid signature and can sit
    /// at a well-formed key here. Chain links are not checked, unlike
    /// `read_all`: the caller anchors the ops, and an op this author signed is
    /// this author's whatever chain it is on. Leaves the cache as it is.
    ///
    /// # Errors
    ///
    /// Whatever the listing or a GET reports, except a key that vanished
    /// between the two.
    pub(crate) async fn read_own_after(
        &self,
        team: &str,
        author: &VerifyingKey,
        after: Option<u64>,
    ) -> Result<Vec<Op>, MemError> {
        let prefix = oplog_prefix(team);
        let suffix = format!("_{}", author.to_hex());
        // '`' sorts right after the '_' that follows the Lamport digits, so this
        // skips every key at `after` or below.
        let start = after.map(|after| format!("{prefix}{after:020}`"));
        let keys: Vec<String> = self
            .list_ops(team, start.as_deref())
            .await?
            .into_iter()
            .filter(|key| {
                is_canonical_op_key(&prefix, key)
                    && key
                        .strip_prefix(&prefix)
                        .filter(|rest| rest.ends_with(&suffix))
                        .and_then(|rest| rest.get(..20))
                        .and_then(|lamport| lamport.parse::<u64>().ok())
                        .is_some_and(|lamport| after.is_none_or(|after| lamport > after))
            })
            .collect();

        let (cached, to_fetch) = partition_cached(&self.verified_cache, &keys);
        let team_prefix = format!("{team}/");
        let is_valid_own = |key: &str, op: &Op| {
            op.author_key == *author
                && op.object_key.len() <= MAX_OP_OBJECT_KEY_BYTES
                && op.object_key.starts_with(&team_prefix)
                && op_key(team, op.lamport, op.op_id, author) == key
        };
        let mut ops: Vec<Op> = cached
            .into_iter()
            .filter(|(key, op, _)| is_valid_own(key, op))
            .map(|(_, op, _)| op)
            .collect();
        for (key, fetched) in fetch_ops(&self.blob, to_fetch).await {
            match fetched {
                Fetched::Op(op)
                    if op.verify_sig() && op.verify_identity() && is_valid_own(&key, &op) =>
                {
                    ops.push(*op);
                }
                Fetched::Op(_) | Fetched::Junk(_) => self.blob.evict_cache(&key).await,
                Fetched::Failed(MemError::NotFound { .. }) => {}
                Fetched::Failed(err) => return Err(err),
            }
        }
        ops.sort_by_cached_key(|op| (op.lamport, op.op_id, *op.hash().as_bytes()));
        Ok(ops)
    }

    /// [`read_all`](Self::read_all), plus the authors this read quarantined.
    ///
    /// Same read, same verification, same errors — the only difference is that the
    /// chain-quarantine evidence is returned instead of surviving only as a
    /// `tracing::warn!`. The audit path ([`crate::audit::reconcile()`]) uses this so
    /// a broken author chain reaches an operator as report data; every other
    /// caller wants the ops alone and uses `read_all`.
    ///
    /// The returned vector is per-author and non-empty only for authors that
    /// actually lost ops. It reports what this read observed, NOT why — see
    /// [`QuarantinedAuthor`] for the causes that are indistinguishable here.
    ///
    /// # Errors
    ///
    /// Exactly what [`read_all`](Self::read_all) returns.
    pub async fn read_all_reporting_quarantine(
        &self,
        team: &str,
    ) -> Result<(VerifiedOps, Vec<QuarantinedAuthor>), MemError> {
        let read = self.read_verified(team).await?;
        Ok((read.ops, read.quarantined))
    }

    /// [`read_all_reporting_quarantine`](Self::read_all_reporting_quarantine),
    /// plus how many objects under the op-log prefix this read skipped because
    /// they do not deserialize as an [`Op`], for `reconcile`.
    ///
    /// The count belongs to this read: a concurrent read cannot change it.
    ///
    /// # Errors
    ///
    /// Exactly what [`read_all`](Self::read_all) returns.
    pub(crate) async fn read_for_audit(&self, team: &str) -> Result<AuditedRead, MemError> {
        self.read_verified(team).await
    }

    /// Classify `team`'s current quarantine to remediation grade: per author,
    /// WHICH ops a verified read drops, WHY each is dropped (fork loser vs gap
    /// orphan — see [`DropClass`]), and what survives. Empty when every
    /// author's chain is whole.
    ///
    /// Chain selection is the read path's own `longest_rooted_chain`, so what
    /// this reports as surviving is exactly what [`read_all`](Self::read_all)
    /// keeps; the classification only adds WHY each losing op lost. The report
    /// is deterministic: authors in key-byte order, drops in the codebase's
    /// `(lamport, op_id, hash)` total order.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] from the backend `list`, and — unlike the serving
    /// read path, which tolerates isolated fetch faults for availability — for
    /// ANY failed GET of a listed object: an op absent because OUR fetch failed
    /// is indistinguishable from a genuinely missing predecessor, so
    /// classifying against a fetch-degraded view could misname an honest op as
    /// a removable fork loser. Admin inspection has no availability pressure;
    /// "retry later" is always acceptable, a wrong classification is not.
    pub async fn inspect_quarantine(
        &self,
        team: &str,
    ) -> Result<Vec<QuarantinedAuthorDetail>, MemError> {
        let view = self.read_listed_pairs_strict(team).await?;
        Ok(quarantine_details(&view.pairs))
    }

    /// Strict counterpart to [`read_all_reporting_quarantine`](Self::read_all_reporting_quarantine)
    /// for destructive maintenance such as orphan-blob GC: any failed GET of a
    /// listed op-log object fails the read instead of silently dropping ops
    /// (an object over the blob read cap is junk and is skipped, as it is in
    /// the serving read).
    pub(crate) async fn read_all_strict_reporting_quarantine(
        &self,
        team: &str,
    ) -> Result<(VerifiedOps, Vec<QuarantinedAuthor>), MemError> {
        let view = self.read_listed_pairs_strict(team).await?;
        let mut ops: Vec<(Op, Blake3Hash)> = view
            .pairs
            .into_iter()
            .map(|(_, op, hash)| (op, hash))
            .collect();
        let (quarantined, _) = quarantine_broken_chains(&mut ops);
        Ok((VerifiedOps::from_chains(ops), quarantined))
    }

    /// List and individually verify EVERY op object under `team`'s prefix,
    /// returning the raw listing together with its `(listed key, verified op)`
    /// pairs — the strict full-view read that
    /// [`inspect_quarantine`](Self::inspect_quarantine) and
    /// [`read_all_strict_reporting_quarantine`](Self::read_all_strict_reporting_quarantine)
    /// are built on.
    ///
    /// Same pipeline as the serving read up to the chain walk (cache
    /// partition, bounded-concurrency fetch, signature + identity + team
    /// checks, cache fold-in, hash dedup), with two deliberate differences:
    /// keys stay attached to their ops (a removal must name the LISTED object,
    /// which an adversarial write need not store under its canonical key), and
    /// any failed GET is a hard error rather than a skip (see
    /// `inspect_quarantine`'s error contract for why), except an object over
    /// the blob read cap, which no op can be and which is skipped as junk. The raw listing rides
    /// along in the returned [`StrictOplogView`] for the removal path's
    /// pre-delete freshness rail; see that struct's doc.
    async fn read_listed_pairs_strict(&self, team: &str) -> Result<StrictOplogView, MemError> {
        let prefix = oplog_prefix(team);
        let keys = self.blob.list(&prefix).await?;
        let canonical = canonical_op_keys(&prefix, &keys);

        let (cached_pairs, to_fetch) = partition_cached(&self.verified_cache, &canonical);
        let fetched = fetch_ops(&self.blob, to_fetch).await;

        let mut new_pairs: Vec<(String, Op)> = Vec::with_capacity(fetched.len());
        let mut bad_keys: Vec<String> = Vec::new();
        for (key, fetched) in fetched {
            match fetched {
                Fetched::Op(op) => new_pairs.push((key, *op)),
                // Junk (bytes that are not an op, or more bytes than any op
                // can be) cannot participate in any chain (no valid
                // signature, no hash another op could name as predecessor), so
                // skipping it — exactly as the serving read does — cannot
                // flip a fork/gap classification the way a missing GET could.
                // Failing here would let anyone with write access to the
                // prefix stop every strict read (and with it orphan-blob GC)
                // with one PUT.
                Fetched::Junk(reason) => {
                    tracing::warn!(
                        object_key = %key,
                        reason = %reason,
                        "skipping object under the op-log prefix that is not an op"
                    );
                    bad_keys.push(key);
                }
                // Every other failure stays fatal, `NotFound` included: a key
                // that vanished between LIST and GET may be a real op the
                // backend briefly failed to serve, and GC must not delete a
                // blob that op still references. Retrying is always safe.
                Fetched::Failed(err) => {
                    return Err(MemError::Storage(format!(
                        "strict op-log read needs a complete view of the listed op-log, but \
                     the GET for {key} failed: {err}; an op we could not fetch is \
                     indistinguishable from a genuinely missing predecessor or reference, so \
                     proceeding is unsafe — retry when the backend answers"
                    )));
                }
            }
        }

        #[cfg(test)]
        self.verify_calls
            .fetch_add(new_pairs.len(), Ordering::Relaxed);
        bad_keys.extend(retain_individually_valid(&mut new_pairs, team));
        for key in bad_keys {
            self.blob.evict_cache(&key).await;
        }
        let new_hashed: Vec<(String, Op, Blake3Hash)> = new_pairs
            .into_iter()
            .map(|(key, op)| {
                let hash = op.hash();
                (key, op, hash)
            })
            .collect();
        // Fold the freshly verified pairs into the shared cache exactly like
        // the serving read: the crypto paid here is the same crypto, so a
        // later `read_verified` reuses it (and vice versa). A key that holds a
        // valid op now loses any junk verdict an earlier read recorded for it.
        update_cache(&self.verified_cache, team, &new_hashed, &keys);
        {
            let mut verdicts = self
                .junk_verdicts
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (key, _, _) in &new_hashed {
                verdicts.remove(key);
            }
        }

        let mut pairs = cached_pairs;
        pairs.extend(new_hashed);
        // Deterministic processing order regardless of backend listing order
        // or fetch completion order.
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        // Byte-identical duplicates collapse by hash (keeping the
        // lexicographically first key), mirroring the serving read's
        // `dedup_by_hash` so the chain analysis sees the same op set it does.
        // A duplicate surviving under a second key simply resurfaces on the
        // next inspection once the first copy is deleted.
        let mut seen = HashSet::with_capacity(pairs.len());
        pairs.retain(|(_, _, hash)| seen.insert(*hash));

        Ok(StrictOplogView {
            listed_keys: keys,
            pairs,
        })
    }

    /// Delete exactly one fork-losing op object from `team`'s op-log — the
    /// safety-railed remediation for a PERSISTENT quarantine. See
    /// [`crate::MemoryStore::remove_quarantined_op`] for the operator-facing
    /// contract; the rails live here so no future caller can bypass them.
    ///
    /// Rail order, each fail-closed:
    ///
    /// 1. `object_key` must sit under `team`'s `_oplog/` prefix — this method
    ///    can never delete a note blob or any other namespace, whatever a
    ///    caller passes.
    /// 2. TWO fresh strict reads must BOTH classify the named object as a
    ///    DROPPED fork-loser LEAF. Each read re-lists from the backend AND
    ///    re-fetches the candidate's bytes: `removable_drop` evicts the
    ///    candidate key from the verified-op cache before each read, so its
    ///    content is re-GET and re-verified rather than replayed from an
    ///    earlier read's memory. One read is not enough: a transient listing
    ///    omission fabricates (or hides) a quarantine for exactly one read,
    ///    and a delete decided on that read would destroy an op whose chain
    ///    re-converges on its own.
    /// 3. The two reads must agree on the op's HASH at that key: op-log keys
    ///    are not content-addressed, so a bucket swapping bytes between the
    ///    reads voids both verdicts. This comparison is live ONLY because of
    ///    rail 2's per-read cache eviction — a cache hit would hand the second
    ///    read the first read's remembered `Op`, and the rail could never
    ///    fire.
    /// 4. Immediately before the delete, a fresh keys-only LIST of the
    ///    author's op objects must EQUAL the listing the second verdict was
    ///    computed from. A successor of the candidate appearing after that
    ///    verdict's LIST would otherwise be stranded by the delete as a gap
    ///    orphan this command then refuses forever. (A successor visible to
    ///    either verification read already trips rail 2's leaf requirement;
    ///    this covers the tail window those reads cannot see.)
    /// 5. Only after the delete, a further read reports whether the author's
    ///    chain is now whole — the operator never has to guess.
    ///
    /// Within each read, `Self::removable_drop` refuses
    /// gap-classified drops (honest writes whose predecessor is missing) and
    /// non-leaf fork losers (deleting them would strand their successors as
    /// exactly such gap drops).
    ///
    /// # The residual window, stated honestly
    ///
    /// This method is lock-free by design, like the orphan sweep: rails 3 and
    /// 4 SHRINK the race windows — to between rail 4's LIST and the delete
    /// for a new successor, and to between the second read's GET and the
    /// delete for a byte swap — they do not close them, and an
    /// eventually-consistent backend can serve rail 4 a LIST that lags a
    /// write that already landed. No local check can close a window the
    /// backend offers no transaction for. What the rails guarantee is that
    /// everything verifiable at decision time was verified FRESH, and that an
    /// honest concurrent append refuses the delete rather than being stranded
    /// by it whenever the listing surfaces it in time.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] naming the violated rail, or any backend/read
    /// failure (including the strict read's any-failed-GET error).
    pub async fn remove_quarantined_op(
        &self,
        team: &str,
        object_key: &str,
    ) -> Result<QuarantineRemoval, MemError> {
        let prefix = oplog_prefix(team);
        if !object_key.starts_with(&prefix) {
            return Err(MemError::Storage(format!(
                "quarantine removal refused: {object_key} is not under this team's op-log \
                 prefix {prefix} — this command deletes op-log objects only, never note \
                 blobs or any other namespace"
            )));
        }

        let first = self.removable_drop(team, object_key).await?;
        let second = self.removable_drop(team, object_key).await?;
        if first.dropped.op_hash != second.dropped.op_hash {
            return Err(MemError::Storage(format!(
                "quarantine removal refused: the op served at {object_key} changed between \
                 the two verification reads (hash {} then {}) — op-log keys are not \
                 content-addressed, so a swap voids both verdicts; re-inspect and retry",
                first.dropped.op_hash.to_hex(),
                second.dropped.op_hash.to_hex()
            )));
        }

        // Rail 4, the pre-delete freshness check. Scoped to the author's keys
        // (the suffix an honest append embeds — see `object_key`) rather than
        // the whole listing, so an unrelated author's concurrent append never
        // spuriously refuses a valid removal — only THIS author's op set can
        // hold a successor of the candidate, because chains are per author.
        // The baseline is the listing the second verdict was computed FROM
        // (`StrictOplogView` retains it for exactly this), not a separate
        // post-verdict listing, which would leave the verdict-to-baseline gap
        // uncovered. An adversary with raw bucket write access could plant a
        // child under a key WITHOUT the author suffix and slip past this
        // scope — but that capability already deletes any object directly,
        // rails and all; this rail's job is the honest race, a same-identity
        // writer's genuine append landing between inspection and delete, and
        // honest appends always carry the suffix by construction.
        let fresh_author_keys =
            keys_with_suffix(&self.blob.list(&prefix).await?, &second.author_key_suffix);
        if fresh_author_keys != second.author_listed_keys {
            return Err(MemError::Storage(format!(
                "quarantine removal refused: this author's op-log listing moved since \
                 inspection (an op object appeared or vanished between the second \
                 verification read and the delete) — a new op may name {object_key} as its \
                 predecessor, and deleting it now could strand that successor as a \
                 gap orphan; re-run the removal"
            )));
        }

        self.blob.delete(object_key).await?;

        // The post-delete re-read: never assume the delete healed the chain —
        // observe it. More losing-branch objects (or an unrelated concurrent
        // break) legitimately leave the author quarantined.
        let after = self.inspect_quarantine(team).await?;
        let author_entry = after.iter().find(|detail| detail.author == second.author);
        Ok(QuarantineRemoval {
            author: second.author,
            removed: first.dropped,
            author_chain_whole: author_entry.is_none(),
            remaining_dropped_ops: author_entry.map_or(0, |detail| detail.dropped.len()),
        })
    }

    /// One strict read's verdict on `object_key`: `Ok` with the drop record —
    /// plus the author-scoped listing the verdict was computed from (rail 4's
    /// comparison baseline) — exactly when a fresh strict read classifies it
    /// as a dropped fork-loser LEAF; a refusing `Err` for every other state.
    /// Called twice by
    /// [`remove_quarantined_op`](Self::remove_quarantined_op) — the double-read
    /// rail is two independent invocations of this, not one read consulted
    /// twice.
    ///
    /// "Independent" covers the candidate's CONTENT, not only the listing:
    /// the candidate key is evicted from `verified_cache` before the read, so
    /// its bytes are re-GET from the bucket and re-verified rather than
    /// replayed from what an earlier read (this method's first invocation, or
    /// the CLI's plan inspection) already cached. Without that eviction the
    /// hash-agreement rail upstream is dead code: the second verdict would
    /// describe the one `Op` the first GET cached, and the two hashes could
    /// never differ. Eviction is scoped to the single candidate key so every
    /// wide read path keeps its cache economics; the candidate is one object,
    /// so the price of independence is one extra GET per verification read.
    async fn removable_drop(
        &self,
        team: &str,
        object_key: &str,
    ) -> Result<RemovableDrop, MemError> {
        // Scoped eviction: this verdict must be computed from bytes THIS read
        // fetched, never from a previous read's memory of the key. See the
        // method doc (and `verified_cache`'s "one deliberate exception") for
        // why the removal path inverts the cache's usual fixed-once-verified
        // property here.
        self.verified_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(object_key);
        // Also evict any local disk-cached copy (CachingBlobStore) so each
        // verification read re-fetches fresh bytes from the bucket.
        self.blob.evict_cache(object_key).await;

        let view = self.read_listed_pairs_strict(team).await?;
        for detail in quarantine_details(&view.pairs) {
            let Some(dropped) = detail
                .dropped
                .iter()
                .find(|dropped| dropped.object_key == object_key)
            else {
                continue;
            };
            match dropped.class {
                DropClass::GapOrphan => {
                    return Err(MemError::Storage(format!(
                        "quarantine removal refused: {object_key} is gap-classified — an \
                         honest signed write by {} whose predecessor object ({}) is absent \
                         from the listing. Deleting it would destroy real data and cannot \
                         heal the gap; only fork-losing branch objects are removable. If \
                         the missing predecessor reappears (an eventually-consistent \
                         listing), this quarantine clears on its own",
                        detail.author.as_str(),
                        dropped.prev_op_hash.to_hex()
                    )));
                }
                DropClass::ForkLoser => {
                    if dropped.has_listed_children {
                        return Err(MemError::Storage(format!(
                            "quarantine removal refused: {object_key} still has listed \
                             successor(s) naming it as predecessor; deleting it now would \
                             strand them as gap-classified drops this command then refuses. \
                             Remove the losing branch leaf-first — run the quarantine \
                             inspection to see which dropped ops have no listed children"
                        )));
                    }
                    // The pair is present by construction — `detail` was
                    // derived from `view.pairs` — so a miss here is a
                    // regression; refuse (fail-closed) rather than panic.
                    let Some((_, op, _)) = view.pairs.iter().find(|(key, _, _)| key == object_key)
                    else {
                        return Err(MemError::Storage(format!(
                            "quarantine removal refused: internal inconsistency — \
                             {object_key} was classified as a drop but its verified pair \
                             is missing from the same read; re-run the removal"
                        )));
                    };
                    let author_key_suffix = format!("_{}", op.author_key.to_hex());
                    let author_listed_keys =
                        keys_with_suffix(&view.listed_keys, &author_key_suffix);
                    return Ok(RemovableDrop {
                        author: detail.author,
                        dropped: dropped.clone(),
                        author_key_suffix,
                        author_listed_keys,
                    });
                }
            }
        }
        Err(MemError::Storage(format!(
            "quarantine removal refused: {object_key} is not among the dropped ops of a \
             fresh verified read — it may be on the surviving chain, absent from the \
             listing, an unknown key, or a transient quarantine that has already cleared. \
             Both fresh reads must independently report the object as a dropped fork \
             loser before anything is deleted"
        )))
    }

    /// The number of op objects under `team`'s op-log prefix — a cheap staleness
    /// probe.
    ///
    /// This is a keys-only `list`: it fetches, decrypts, and verifies NOTHING, so
    /// it is far cheaper than [`read_all`](Self::read_all) (which `get`s and
    /// crypto-verifies every op). Ops are append-only, so the count rises whenever
    /// a teammate writes — a change since the last sync means there is new work to
    /// replay, letting a caller skip a full sync when the count is unchanged. It is
    /// a heuristic, not a proof of equality: a bucket that overwrites an op in
    /// place (adversarial key reuse) keeps the count fixed, so this bounds the
    /// *common* teammate-append case, not a Byzantine one.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] if the backend listing fails.
    pub async fn op_object_count(&self, team: &str) -> Result<usize, MemError> {
        Ok(self.list_ops(team, None).await?.len())
    }

    /// Read, verify, and globally order `team`'s op-log. Shared by the public
    /// readers so they cannot diverge on what "verified" means.
    ///
    /// Resilience over the untrusted bucket: an object under the prefix whose GET
    /// fails or that does not deserialize as an [`Op`] is skipped with a
    /// `tracing::warn!` rather than failing the whole read (one bad object must
    /// not blind the team) — but when a fetch fault costs at least HALF the
    /// listed objects while the listing itself succeeded, the read errors
    /// instead: that shape is a systemic fault (credentials, gateway), and an
    /// `Ok` short of that many ops would let `sync` prune a warm index against a
    /// view of the log we never actually saw (see the guard at the end of the
    /// body for what "costs" counts, and for why the count includes ops orphaned
    /// by a failed GET rather than only the failed GETs themselves). Exact
    /// byte-duplicate ops are deduped by [`Op::hash`] *before* chain verification
    /// so a replayed copy is not mistaken for a chain fork. A break that survives
    /// the dedup is genuine tamper-evidence; the affected author's broken branch
    /// is quarantined with a warn (see `quarantine_broken_chains`), never a
    /// whole-read error.
    ///
    /// # The verified-key cache
    ///
    /// Every listed key is looked up in [`OpLogStore::verified_cache`] first. A
    /// HIT reuses the `Op` this process already fetched and individually verified
    /// for that key — no network GET, no signature/identity crypto — because a
    /// typical sync adds a handful of new ops to a log that may hold thousands,
    /// and re-deriving trust for the unchanged majority on every read is pure
    /// waste. A MISS goes through the full fetch-then-verify path below, exactly
    /// as every key did before this cache existed, and is inserted on success.
    /// See `verified_cache`'s own doc for why a hit can never let the untrusted
    /// bucket sneak in different bytes for an already-verified key, and why the
    /// chain walk still runs on cached ops too, from scratch, every read.
    async fn read_verified(&self, team: &str) -> Result<AuditedRead, MemError> {
        let prefix = oplog_prefix(team);
        let keys = self.list_ops(team, None).await?;
        // A key no honest append writes is junk whatever it holds: skipping it
        // before the GET means it costs nothing, on this read or any later one.
        let canonical = canonical_op_keys(&prefix, &keys);

        // Canonical keys this process already fetched and judged junk are not
        // fetched again while the verdict lives (see `junk_verdicts`); they are
        // counted below exactly as their fetch would have counted them.
        let (judged, unjudged) = skip_judged_junk(&self.junk_verdicts, team, &canonical, &keys);

        // Split into cache hits (reused verbatim: zero network I/O, zero
        // crypto) and keys this process has never verified, without cloning
        // hit keys that this read discards.
        let (cached_ops, to_fetch) = partition_cached_ops(&self.verified_cache, &unjudged);
        let cache_hits = cached_ops.len();

        // Fetch every NOT-YET-CACHED op object; see `fetch_ops`'s doc for why
        // this is bounded-concurrent and why fetch order cannot affect the
        // result.
        let fetched = fetch_ops(&self.blob, to_fetch).await;

        let mut new_pairs: Vec<(String, Op)> = Vec::with_capacity(fetched.len());
        // The KEYS whose GET failed, not just how many: `object_key` ends every op
        // object's key with `_{author_key hex}`, so a failed key still names the
        // author whose chain lost an object even though its bytes never arrived.
        // That is what lets the systemic-outage guard below tell an op orphaned by
        // OUR fetch fault from an op quarantined because the bucket tampered.
        let mut failed_keys: Vec<String> = Vec::new();
        let mut bad_keys: Vec<String> = Vec::new();
        let mut undecodable: Vec<String> = Vec::new();
        // Do not credit `judged.reached` (skipped junk verdicts) toward `fetched_ok`:
        // junk keys perform no GETs and contribute zero ops, so counting them in
        // `reached` would mask a 100% GET outage on uncached real ops whenever
        // `failed_gets < judged.reached`.
        let mut fetched_ok = 0_usize;
        let mut malformed = keys.len().saturating_sub(canonical.len()) + judged.malformed;
        for (key, fetched) in fetched {
            match fetched {
                Fetched::Op(op) => {
                    fetched_ok += 1;
                    new_pairs.push((key, *op));
                }
                // A junk object under the op-log prefix (foreign write, truncated
                // upload, more bytes than any op) is a per-object data fault: skip
                // it, don't abort the read for the whole team. A genuine bad op
                // still fails the crypto checks. An oversized object is junk, NOT a
                // failed GET: anyone who can write under the prefix can plant one,
                // and counting it against the outage guard below would let them
                // fail every teammate's read with enough of them.
                Fetched::Junk(reason) => {
                    fetched_ok += 1;
                    malformed += 1;
                    tracing::warn!(
                        object_key = %key,
                        reason = %reason,
                        "skipping object under the op-log prefix that is not an op"
                    );
                    undecodable.push(key);
                }
                // A per-object GET failure is skipped like a decode fault, not a
                // whole-read abort: under an eventually-consistent bucket a listed
                // key can transiently fail its GET (or vanish between list and
                // get), and one unfetchable object must not blind the whole team —
                // the same rule `load_manifest` applies. A dropped mid-chain op
                // surfaces downstream as a chain break, which
                // `quarantine_broken_chains` already bounds per author; the object
                // is retried naturally on the next sync. Bounded by the
                // systemic-outage guard below.
                Fetched::Failed(err) => {
                    tracing::warn!(
                        object_key = %key,
                        error = %err,
                        "skipping op-log object whose GET failed; it will be retried on the next sync"
                    );
                    failed_keys.push(key);
                }
            }
        }

        // Resilience over the untrusted bucket: an op that fails an INDIVIDUAL
        // check — invalid signature, author SS58 that does not decode to its key,
        // or a foreign-team `object_key` — is indistinguishable from junk the
        // bucket injected, so it is dropped with a warn, exactly like an
        // undeserializable object above. A whole-read abort here would let one
        // forged or transplanted object deny every member their verified log.
        // Only NEWLY-FETCHED pairs pay this crypto — a cache hit already paid it
        // on an earlier read and is never re-checked (see `verified_cache`'s doc).
        #[cfg(test)]
        self.verify_calls
            .fetch_add(new_pairs.len(), Ordering::Relaxed);
        bad_keys.extend(retain_individually_valid(&mut new_pairs, team));
        for key in undecodable.iter().chain(&bad_keys) {
            self.blob.evict_cache(key).await;
        }
        record_junk_verdicts(&self.junk_verdicts, &undecodable, &bad_keys);
        let new_hashed: Vec<(String, Op, Blake3Hash)> = new_pairs
            .into_iter()
            .map(|(key, op)| {
                let hash = op.hash();
                (key, op, hash)
            })
            .collect();

        // Every surviving pair just passed signature + identity: fold canonical
        // keys (with precomputed hashes) into the cache, and drop any cached key
        // under `team`'s prefix no longer listed. See `update_cache`'s own doc.
        update_cache(&self.verified_cache, team, &new_hashed, &keys);

        let mut ops: Vec<(Op, Blake3Hash)> = cached_ops;
        ops.extend(new_hashed.into_iter().map(|(_, op, hash)| (op, hash)));

        // Dedup BEFORE chain verification: a byte-identical copy of a valid op
        // shares its `prev_op_hash`, so two copies look like a fork to the chain
        // walk. Collapsing them by `Op::hash` makes a benign replay a no-op while
        // leaving a real reorder/deletion/edit to be caught below. Runs on the
        // FULL merged set (cache hits together with fresh fetches): cheap BLAKE3
        // hashing, not the sr25519/SS58 crypto the cache exists to skip, so there
        // is no cost reason to scope it down — and scoping it down would miss a
        // duplicate that spans a cache hit and a fresh fetch.
        dedup_by_hash(&mut ops);

        // A broken or forked author chain costs that author only the ops NOT on
        // their longest genesis-rooted branch — those are dropped with a warn,
        // their surviving branch is kept, and every other author's ops are
        // untouched — so one member equivocating, or the bucket dropping one
        // mid-chain object, cannot blind the whole team. (This once dropped the
        // author's ops WHOLESALE; the longest-chain rewrite bounded it to the
        // losing branch. See `quarantine_broken_chains`.) Suppression of the
        // dropped ops is a conceded availability gap (see the module header) that
        // anchoring + reconciliation cover; blinding the team was not, and is what
        // this closes.
        //
        // Counted per author on both sides so the guard below can measure how many
        // of these drops are collateral of a failed GET (see `fetch_collateral`).
        // Taking the "before" snapshot HERE, not before the dedup/validity passes,
        // is what keeps a deduped replay or an individually-invalid op — neither of
        // which a fetch fault can cause — out of that count by construction.
        //
        // The returned `quarantined` and the `before`/`after` counts the guard
        // uses are the same raw quantity computed two ways, and that duplication
        // is DELIBERATE. The guard needs the drops FILTERED to authors that also
        // lost an object to a failed GET (`fetch_collateral`); the report needs
        // them unfiltered. Deriving both from one value would put that filter
        // beside an unfiltered field of the same name, and broadening the guard's
        // numerator to "all post-quarantine loss" is precisely the edit that would
        // turn every legitimate quarantine — the threat model working as designed —
        // into a hard read failure. Keeping the guard's arithmetic on its own
        // `ops_per_author` snapshots leaves it byte-for-byte what it was.
        let before_quarantine = (!failed_keys.is_empty()).then(|| ops_per_author(&ops));
        let (quarantined, dropped) = quarantine_broken_chains(&mut ops);
        let collateral = match before_quarantine {
            Some(ref before) => fetch_collateral(before, &ops_per_author(&ops), &failed_keys),
            None => 0,
        };

        // Systemic-outage guard: the per-object skip above is for ISOLATED faults.
        // When a fetch fault costs a MAJORITY of the listed objects while LIST
        // succeeded (an expired/GET-scoped sub-token, a gateway auth outage),
        // returning `Ok` with the surviving minority would be catastrophic
        // downstream — `sync`'s retain would prune every unfetched note from a warm
        // index, the dedup gate would stop seeing them, and `reconcile` would report
        // them missing (a false tamper alarm).
        //
        // The worst of those consequences is not the index: `sweep_orphan_blobs`
        // (`crate::MemoryStore`) builds its "still referenced" set from THIS read
        // and has no empty-set guard of its own — it relies entirely on this guard
        // erroring. A cascaded read that came back `Ok(empty)` for both of the
        // sweep's two reads would leave every note blob past the grace window
        // unreferenced and DELETE it from the bucket: permanent destruction of the
        // team's memory, not a warm-index blip that the next sync heals. Weakening
        // this guard is a data-loss risk, not only an availability one.
        //
        // Isolated bucket faults are a small
        // fraction, so a cost that is at least HALF is the systemic signal: it
        // errors, and callers keep serving their current index and retry later; a
        // strict minority is treated as per-object damage and skipped above. `>=`
        // (not `>`) errors the exact 50/50 split too — one op back out of two
        // objects still prunes the other note from a warm index, the same
        // catastrophe as the majority case. The `lost > 0` clause preserves
        // `Ok(empty)` for a genuinely empty listing (every count zero): the guard
        // keys on fetch loss, not emptiness. It still fires on the all-fail case
        // (`fetched_ok == 0`).
        //
        // What it COSTS is the corrected quantity, and the whole point of the
        // guard: not the failed GETs alone, but the ops that failed to reach the
        // verified set BECAUSE of them. `longest_rooted_chain` keeps only what is
        // reachable from `GENESIS_PREV` WITHIN the fetched set, so one unfetchable
        // op orphans every later op in that author's chain — one failed GET of
        // three is 100% op loss when it lands on a chain root, which counting
        // failed GETs alone (the pre-2026-08 guard) scored as a tolerable 33%.
        //
        // What it can NOT detect, stated honestly — five gaps, and this list is the
        // whole of them:
        //
        // 1. It keys on FAILED GETs, so a fetch fault that does not fail a GET is
        //    invisible: a gateway answering 200 with a junk body for every object
        //    increments `fetched_ok`, leaves `failed_keys` empty, and reads back as
        //    `Ok(empty)` however much it cost. Unchanged from the guard this
        //    replaced, and NOT established as unfixable — a closing path exists and
        //    was weighed. `object_key`'s trailing author hex is on every listed key
        //    whether its GET or its decode failed, so the same author-attributed
        //    majority threshold could in principle count decode failures too,
        //    leaving minority tolerance untouched (only junk that is half the
        //    listing would trip it). It is not taken here because it would let an
        //    APPEND-ONLY adversary — anyone who can write under the prefix, which is
        //    every member, a far weaker capability than the gateway control the
        //    failed-GET path needs — deny every reader by injecting junk objects
        //    until they reach half the listing, i.e. exactly the "one bad object
        //    must not blind the team" property this module rests on. Extending
        //    the guard is a further production change needing its own design.
        //    Until then, a caller that cannot survive an empty read (see
        //    `sweep_orphan_blobs` above) needs its own floor.
        // 2. Attribution is per author and reads the failed object's KEY, which the
        //    untrusted bucket controls. A bucket can dodge attribution by renaming a
        //    key (the read then degrades quietly — the old behaviour, no new
        //    exposure) or force it by failing a listed key it names after an author
        //    — cheaply, since any GET error counts (a 5xx), not just a mis-named
        //    key. Neither direction is new power: omitting the object already
        //    degrades the read, and failing every GET already errors it. A body
        //    over the op cap is NOT such an error: a member can plant one without
        //    controlling the gateway, so it is junk (see the fetch loop above).
        // 3. An author who BOTH forks their chain and loses an object to a failed
        //    GET in one read is counted as collateral; at author granularity the two
        //    causes are indistinguishable, and counting it errors the read, which is
        //    the safe direction (the caller keeps its warm index).
        // 4. Loss below the half threshold is still tolerated, so a cascade confined
        //    to one author of a many-author bucket degrades quietly.
        // 5. Objects the bucket never LISTED are invisible entirely — whole-author
        //    suppression and tail truncation remain the module header's conceded gap.
        //
        // `reached` credits `cache_hits` alongside this round's successful fetches:
        // a cache hit was never attempted this round, so it cannot have been THIS
        // round's fetch fault, and it is exactly as "reached the log" as a fresh
        // successful GET would have been. If a cache hit's author ALSO lost an
        // object to a failed GET this round, `collateral` (computed from the
        // FULL merged before/after author counts, cache hits included) already
        // subtracts it — so a cache hit that this round's fault genuinely orphans
        // is not double-counted as healthy. With no cache yet warmed
        // (`cache_hits == 0`) this is byte-for-byte the pre-cache guard.
        let failed_gets = failed_keys.len();
        let lost = failed_gets + collateral;
        let reached = (cache_hits + fetched_ok).saturating_sub(collateral);
        if lost > 0 && lost >= reached {
            return Err(MemError::Storage(format!(
                "a fetch fault cost {lost} of {} listed op-log objects (at least half): \
                 {failed_gets} GET(s) failed and {collateral} further op(s) were orphaned by \
                 them while the listing succeeded — systemic storage fault (expired \
                 sub-token? gateway outage?), not per-object damage. Other ops may be absent \
                 for unrelated reasons (junk bytes, a forged op, a quarantined fork); this \
                 count is only what the fetch fault cost",
                canonical.len()
            )));
        }

        // Global logical order (`VerifiedOps::from_chains`): effective Lamport
        // time first (a function of each author's own chain, so the order cannot
        // be pushed around by another writer), then op_id, then author_key,
        // then the content hash. author_key breaks the cross-author `(lamport,
        // op_id)` tie (`op_id` is a per-author ULID, not globally unique — see
        // `object_key` and `op_outranks`); the trailing content hash breaks the
        // ONE remaining tie a single author can still force — a Byzantine reuse of
        // its OWN `(lamport, op_id)` on two differently-signed ops — so the key is
        // TOTAL rather than leaning on sort stability + the backend's listing
        // order (which `buffer_unordered` above already scrambles). This mirrors
        // `op_outranks`' `hash().as_bytes()` final tiebreak, so `VerifiedOps`
        // iteration order and the per-note convergence order agree on every
        // machine regardless of fetch order.
        //
        // Why the hash tiebreak is unconditionally total, not just likely: `Op::hash`
        // (`op.rs`) hashes `signing_bytes()` PLUS the signature, and sr25519
        // randomizes the signature per call, so a Byzantine author replaying its own
        // `(lamport, op_id)` on new content already gets a distinct hash from the
        // signing step alone — no ordering elsewhere in this function is what makes
        // that true. The one case that DOES tie on all four components is a
        // byte-identical duplicate (same content, same signature), and `dedup_by_hash`
        // above already collapses that, harmlessly, since the two copies carry no
        // distinguishing information either way. A structural fork (two ops sharing a
        // `prev_op_hash`) is resolved earlier still, by `longest_rooted_chain`'s own
        // `(lamport, op_id, hash)` tiebreak inside `quarantine_broken_chains`: a
        // genuinely conflicting sibling pair never both survive to reach this sort.
        // Every element already carries its precomputed `Blake3Hash` from
        // `verified_cache` or the one-time hash after `retain_individually_valid`,
        // so computing effective values and sorting pays zero `signing_bytes()`
        // or BLAKE3 work.
        //
        // The single trust boundary: every op above cleared signature, author-SS58
        // binding, team-prefix, and per-author chain verification, so this is where
        // the raw ops become a `VerifiedOps` witness.
        let ops = VerifiedOps::from_chains(ops);
        let fork_losers = fork_losers(&ops, &dropped);
        Ok(AuditedRead {
            ops,
            quarantined,
            malformed,
            fork_losers,
        })
    }
}

/// What [`skip_judged_junk`] spared a read: how many keys it skipped (each
/// reached the log, as its fetch would have) and how many of those were
/// malformed.
struct JudgedJunk {
    reached: usize,
    malformed: usize,
}

/// Split `canonical` into the keys with a live junk verdict, counted, and the
/// rest, in listing order. Drops every verdict for a key under `team`'s
/// op-log prefix that `listed` no longer holds, and every expired verdict.
fn skip_judged_junk(
    verdicts: &Mutex<HashMap<String, JunkVerdict>>,
    team: &str,
    canonical: &[String],
    listed: &[String],
) -> (JudgedJunk, Vec<String>) {
    let prefix = oplog_prefix(team);
    let listed: HashSet<&str> = listed.iter().map(String::as_str).collect();
    let now = Instant::now();
    let mut verdicts = verdicts.lock().unwrap_or_else(PoisonError::into_inner);
    verdicts.retain(|key, verdict| {
        now.duration_since(verdict.at) < JUNK_VERDICT_TTL
            && (!key.starts_with(&prefix) || listed.contains(key.as_str()))
    });
    let mut judged = JudgedJunk {
        reached: 0,
        malformed: 0,
    };
    let mut unjudged = Vec::with_capacity(canonical.len());
    for key in canonical {
        match verdicts.get(key.as_str()) {
            Some(verdict) => {
                judged.reached += 1;
                judged.malformed += usize::from(verdict.malformed);
            }
            None => unjudged.push(key.clone()),
        }
    }
    (judged, unjudged)
}

/// Record a junk verdict for each key a read fetched in full and judged junk:
/// `undecodable` did not decode as an op (or exceeded the op cap), `invalid`
/// decoded but failed an individual check. Bounded by [`MAX_JUNK_VERDICTS`].
fn record_junk_verdicts(
    verdicts: &Mutex<HashMap<String, JunkVerdict>>,
    undecodable: &[String],
    invalid: &[String],
) {
    let at = Instant::now();
    let mut verdicts = verdicts.lock().unwrap_or_else(PoisonError::into_inner);
    let judged = undecodable
        .iter()
        .map(|key| (key, true))
        .chain(invalid.iter().map(|key| (key, false)));
    for (key, malformed) in judged {
        if verdicts.len() >= MAX_JUNK_VERDICTS && !verdicts.contains_key(key.as_str()) {
            break;
        }
        verdicts.insert(key.clone(), JunkVerdict { at, malformed });
    }
}

/// Key-free sibling of [`partition_cached`] for `read_verified`, avoiding
/// cloning `keys.len()` key strings that would be immediately discarded.
fn partition_cached_ops(
    cache: &Mutex<HashMap<String, (Op, Blake3Hash)>>,
    keys: &[String],
) -> (Vec<(Op, Blake3Hash)>, Vec<String>) {
    let cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
    let mut cached_ops = Vec::with_capacity(keys.len());
    let mut to_fetch = Vec::new();
    for key in keys {
        match cache.get(key.as_str()) {
            Some((op, hash)) => cached_ops.push((op.clone(), *hash)),
            None => to_fetch.push(key.clone()),
        }
    }
    (cached_ops, to_fetch)
}

/// Split `keys` into `(key, op, hash)` triples already in `cache` (cloned out)
/// and keys that are not, in listing order preserved per bucket. Hits keep
/// their key because `inspect_quarantine` must name the LISTED object serving
/// each op; `read_verified` simply discards the key half.
///
/// The mutex is held only for this synchronous loop — no `.await` runs while
/// it is locked, so this can never contribute to `await_holding_lock`.
fn partition_cached(
    cache: &Mutex<HashMap<String, (Op, Blake3Hash)>>,
    keys: &[String],
) -> (Vec<(String, Op, Blake3Hash)>, Vec<String>) {
    let cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
    let mut cached_pairs = Vec::new();
    let mut to_fetch = Vec::new();
    for key in keys {
        match cache.get(key.as_str()) {
            Some((op, hash)) => cached_pairs.push((key.clone(), op.clone(), *hash)),
            None => to_fetch.push(key.clone()),
        }
    }
    (cached_pairs, to_fetch)
}

/// What one op-object fetch produced.
enum Fetched {
    /// The object decoded as an op (not yet verified). Boxed so a junk or
    /// failed entry does not carry an op's worth of space.
    Op(Box<Op>),
    /// The object is not an op: bytes that do not decode, or more bytes than
    /// [`MAX_OP_OBJECT_BYTES`]. The reason is for the log.
    Junk(String),
    /// The GET failed.
    Failed(MemError),
}

/// Fetch and decode every key in `to_fetch` concurrently (bounded by
/// [`OPLOG_FETCH_CONCURRENCY`]) rather than one blocking GET at a time.
///
/// Each GET is capped at [`MAX_OP_OBJECT_BYTES`] and decoded inside its own
/// future, so a body is dropped as soon as it is parsed and at most
/// [`OPLOG_FETCH_CONCURRENCY`] capped bodies are resident at once, however
/// many keys the listing holds.
///
/// Safe because verification is fetch-order-independent: the checks that run
/// on the collected result (dedup, per-op validity, per-author chain
/// quarantine) operate on the whole set and end in a total-order sort, so the
/// order objects arrive in cannot change the resulting `VerifiedOps`. Clones
/// `blob` into each future rather than borrowing it, so nothing here needs a
/// `'static` bound even though nothing is spawned — the caller's runtime
/// drives every future inline.
async fn fetch_ops(blob: &Arc<dyn BlobStore>, to_fetch: Vec<String>) -> Vec<(String, Fetched)> {
    futures_util::stream::iter(to_fetch.into_iter().map(|key| {
        let blob = Arc::clone(blob);
        async move {
            let fetched = match blob.get_capped(&key, MAX_OP_OBJECT_BYTES).await {
                Ok(bytes) => match serde_json::from_slice::<Op>(&bytes) {
                    Ok(op) => Fetched::Op(Box::new(op)),
                    Err(err) => Fetched::Junk(format!("does not deserialize as an op: {err}")),
                },
                Err(MemError::BlobTooLarge { cap, .. }) => {
                    Fetched::Junk(format!("larger than the {cap}-byte op cap"))
                }
                Err(err) => Fetched::Failed(err),
            };
            (key, fetched)
        }
    }))
    .buffer_unordered(OPLOG_FETCH_CONCURRENCY)
    .collect()
    .await
}

/// The keys of `listed` that are canonical op-log keys under `prefix` (see
/// [`is_canonical_op_key`]), in listing order.
fn canonical_op_keys(prefix: &str, listed: &[String]) -> Vec<String> {
    listed
        .iter()
        .filter(|key| is_canonical_op_key(prefix, key))
        .cloned()
        .collect()
}

/// Whether `key` has exactly the shape [`op_key`] writes under `prefix`:
/// `{20 decimal digits that fit a u64}_{canonical ULID}_{64 lowercase hex}`.
///
/// Every honest append writes this shape, so any other key under the prefix is
/// junk whatever it holds, and is skipped before it costs a GET. An op stored
/// under a different key of this shape (a copy, or one at a key its fields do
/// not name) is still fetched and verified; it is a duplicate at worst.
fn is_canonical_op_key(prefix: &str, key: &str) -> bool {
    let Some(rest) = key.strip_prefix(prefix) else {
        return false;
    };
    let (Some(lamport), Some("_"), Some(op_id), Some("_"), Some(author)) = (
        rest.get(..20),
        rest.get(20..21),
        rest.get(21..47),
        rest.get(47..48),
        rest.get(48..),
    ) else {
        return false;
    };
    lamport.bytes().all(|byte| byte.is_ascii_digit())
        && lamport.parse::<u64>().is_ok()
        && Ulid::parse_canonical(op_id).is_ok()
        && author.len() == 64
        && author
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Fold every newly-verified `(key, op, hash)` triple that sits at its
/// canonical [`object_key`] into `cache` (bounded by
/// [`MAX_VERIFIED_CACHE_ENTRIES`]), and drop any cached key under `team`'s
/// `_oplog/` prefix absent from `listed`.
///
/// Eviction is scoped to `team`'s prefix so sharing one [`OpLogStore`] across
/// multiple teams never thrashes other teams' cached entries, while still
/// evicting deleted or reclaimed op objects of `team` in the same read.
/// Non-canonical duplicate keys (copies of a valid op uploaded under arbitrary
/// off-keys) are never inserted, preventing cache-bloat attacks. See
/// [`OpLogStore`]'s `verified_cache` field for the full soundness argument.
fn update_cache(
    cache: &Mutex<HashMap<String, (Op, Blake3Hash)>>,
    team: &str,
    new_pairs: &[(String, Op, Blake3Hash)],
    listed: &[String],
) {
    let prefix = oplog_prefix(team);
    let listed: HashSet<&str> = listed.iter().map(String::as_str).collect();
    let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
    cache.retain(|key, _| !key.starts_with(&prefix) || listed.contains(key.as_str()));
    for (key, op, hash) in new_pairs {
        if *key != object_key(team, op) {
            continue;
        }
        if cache.contains_key(key.as_str()) || cache.len() < MAX_VERIFIED_CACHE_ENTRIES {
            cache.insert(key.clone(), (op.clone(), *hash));
        }
    }
}

/// Drop exact-duplicate ops, keeping the first occurrence of each [`Op::hash`].
///
/// `Op::hash` covers every signed field plus the signature, so equal hashes mean
/// byte-identical ops; deduping them is sound and idempotent.
fn dedup_by_hash(ops: &mut Vec<(Op, Blake3Hash)>) {
    let mut seen = HashSet::with_capacity(ops.len());
    ops.retain(|(_, hash)| seen.insert(*hash));
}

/// Drop every op that fails an INDIVIDUAL integrity check, keeping the rest.
///
/// Four per-op checks, each a junk or malformed record the untrusted bucket
/// could have injected and so a drop-with-warn rather than a whole-read abort:
/// - `object_key` must be at most [`MAX_OP_OBJECT_KEY_BYTES`] bytes (preventing
///   synthetic multi-MiB strings from pinning heap memory);
/// - the signature must verify against the op's own `author_key`;
/// - the `author` SS58 must decode to exactly that `author_key` (attribution: a
///   writer cannot sign with one key but claim another's address);
/// - the `object_key` must live under `{team}/` — defense-in-depth beside the
///   AEAD-AAD binding in [`crate::crypto::seal`], refusing an op transplanted
///   from a different team's log even when its signature and chain check out.
///
/// These are per-op, not per-author: dropping one forged object attributed to an
/// author's key must NOT drop that author's honest ops, or the bucket could
/// suppress any author by injecting one bad op under their key.
///
/// Takes `(object_key, Op)` pairs, not bare ops, and is called ONLY on
/// newly-fetched pairs — never on a `verified_cache` hit, which already paid
/// this exact check on an earlier read. The key travels alongside the op so a
/// survivor can be inserted into the cache under the SAME key it was fetched
/// from (see the call site in `read_verified`).
fn retain_individually_valid(pairs: &mut Vec<(String, Op)>, team: &str) -> Vec<String> {
    let team_prefix = format!("{team}/");
    // Memoize curve-point decompression and SS58 identity decoding per author
    // across the batch: a cold read typically verifies thousands of ops from a
    // handful of teammates.
    let mut parsed_keys: HashMap<VerifyingKey, Option<schnorrkel::PublicKey>> = HashMap::new();
    // The one address each key is bound to: `Op::verify_identity` accepts an
    // `author` exactly when it is this key's SS58 under the Hippius prefix, and
    // SS58 is a canonical encoding, so a string compare is the same check. One
    // encode per key, where a list of every `author` string seen per key grew
    // with each distinct string a forger put under that key.
    let mut bound_addresses: HashMap<VerifyingKey, Ss58> = HashMap::new();
    let mut rejected: Vec<String> = Vec::new();

    pairs.retain(|(key, op)| {
        if op.object_key.len() > MAX_OP_OBJECT_KEY_BYTES {
            tracing::warn!(
                op_id = %op.op_id,
                object_key_len = op.object_key.len(),
                max_bytes = MAX_OP_OBJECT_KEY_BYTES,
                "dropping op whose object_key exceeds maximum length"
            );
            rejected.push(key.clone());
            return false;
        }
        if !op.object_key.starts_with(&team_prefix) {
            tracing::warn!(
                op_id = %op.op_id,
                object_key = %op.object_key,
                "dropping op bound to a foreign team"
            );
            rejected.push(key.clone());
            return false;
        }
        let bound = bound_addresses
            .entry(op.author_key)
            .or_insert_with(|| ss58_encode(&op.author_key, HIPPIUS_SS58_PREFIX));
        if bound.as_str() != op.author.as_str() {
            tracing::warn!(
                op_id = %op.op_id,
                "dropping op whose author SS58 does not decode to its signing key"
            );
            rejected.push(key.clone());
            return false;
        }
        let public = parsed_keys
            .entry(op.author_key)
            .or_insert_with(|| crate::oplog::op::parse_public_key(&op.author_key));
        let sig_ok = public
            .as_ref()
            .is_some_and(|pk| crate::oplog::op::verify_parsed(pk, &op.signing_bytes(), &op.sig));
        if !sig_ok {
            tracing::warn!(op_id = %op.op_id, "dropping op with an invalid signature");
            rejected.push(key.clone());
            return false;
        }
        true
    });
    rejected
}

/// Quarantine every op NOT on an author's longest genesis-rooted hash chain,
/// keeping that surviving chain and every other author's ops.
///
/// Ops are grouped by `author_key` (each author's `prev_op_hash` links form a
/// tree of their own, rooted at [`GENESIS_PREV`]); `longest_rooted_chain_hashed`
/// selects the branch to keep and the rest — a fork sibling (two ops sharing a
/// `prev_op_hash`: an equivocation, or a cancelled-but-durable append the writer
/// re-minted over — `OpLogStore::reclaim_failed_append` now best-effort deletes
/// that orphan shortly after the failed append returns, but a concurrent read
/// can still observe the orphan before the delete lands, so this can still land
/// here even when the reclaim goes on to succeed, not only when it fails) or an
/// op orphaned by a missing mid-chain object — is dropped with a warn.
///
/// Keeping the tallest branch rather than cutting at the first break is what
/// bounds a fork's blast radius: a stray sibling with no successors orphans only
/// itself, so the correctly-linked ops that continue the surviving branch still
/// converge — where a first-break cut dropped every op after the fork *forever*,
/// silently suppressing all of that author's later writes team-wide. Selection is
/// a deterministic function of the op set (heights, then the total order
/// `(lamport, op_id, hash)`), so every machine keeps the identical set regardless
/// of fetch order. Suppression of the dropped ops is the same availability gap the
/// module header concedes to anchoring + reconciliation.
///
/// Returns one [`QuarantinedAuthor`] per author that actually lost ops, so a
/// broken chain is evidence a caller can surface rather than only a log line. The
/// order is the grouping `BTreeMap`'s (by `author_key` bytes), so two machines
/// seeing the same ops produce the same vector.
fn quarantine_broken_chains(
    ops: &mut Vec<(Op, Blake3Hash)>,
) -> (Vec<QuarantinedAuthor>, Vec<(Op, Blake3Hash)>) {
    // Group by author into index lists; a BTreeMap keeps the "which author broke"
    // warning order reproducible.
    let mut by_author: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();
    for (i, (op, _)) in ops.iter().enumerate() {
        by_author
            .entry(*op.author_key.as_bytes())
            .or_default()
            .push(i);
    }

    // Lazily allocated only if some author actually loses ops.
    let mut keep_mask: Option<Vec<bool>> = None;
    let mut quarantined: Vec<QuarantinedAuthor> = Vec::new();

    for (_author, idxs) in by_author {
        let chain: Vec<(&Op, Blake3Hash)> = idxs.iter().map(|&i| (&ops[i].0, ops[i].1)).collect();
        let kept = longest_rooted_chain_indices(&chain);

        if kept.len() < chain.len() {
            let dropped_ops = chain.len() - kept.len();
            tracing::warn!(
                author = %chain[0].0.author.as_str(),
                kept = kept.len(),
                dropped = dropped_ops,
                "op-log chain broke for an author (fork or missing mid-chain op); keeping the longest genesis-rooted chain and quarantining the rest so the team still converges"
            );
            quarantined.push(QuarantinedAuthor {
                author: chain[0].0.author.clone(),
                dropped_ops,
            });
            let mask = keep_mask.get_or_insert_with(|| vec![true; ops.len()]);
            for &global_idx in &idxs {
                mask[global_idx] = false;
            }
            for local_idx in kept {
                mask[idxs[local_idx]] = true;
            }
        }
    }

    let mut dropped = Vec::new();
    if let Some(mask) = keep_mask {
        let (kept, lost): (Vec<_>, Vec<_>) = std::mem::take(ops)
            .into_iter()
            .zip(mask)
            .partition(|(_, keep)| *keep);
        *ops = kept.into_iter().map(|(pair, _)| pair).collect();
        dropped = lost.into_iter().map(|(pair, _)| pair).collect();
    }

    (quarantined, dropped)
}

/// The ops of `dropped` (what [`quarantine_broken_chains`] cut) that their
/// author's chain reaches from genesis through `kept` and `dropped` ops, with
/// their effective Lamport values along that chain: the fork losers of
/// [`AuditedRead::fork_losers`]. Linear: each dropped op is reached once,
/// from its parent.
fn fork_losers(kept: &VerifiedOps, dropped: &[(Op, Blake3Hash)]) -> Vec<(Ss58, VerifyingKey, u64)> {
    if dropped.is_empty() {
        return Vec::new();
    }
    let authors: HashSet<VerifyingKey> = dropped.iter().map(|(op, _)| op.author_key).collect();
    let mut children: HashMap<Blake3Hash, Vec<usize>> = HashMap::new();
    for (index, (op, _)) in dropped.iter().enumerate() {
        children.entry(op.prev_op_hash).or_default().push(index);
    }
    // Ops whose effective value is known and whose children are still to be
    // reached: (hash, its author and value; `None` for the genesis marker).
    let mut frontier: Vec<(Blake3Hash, Option<(VerifyingKey, u64)>)> = vec![(GENESIS_PREV, None)];
    frontier.extend(
        kept.iter_effective()
            .filter(|(op, _)| authors.contains(&op.author_key))
            .map(|(op, eff)| (op.hash(), Some((op.author_key, eff)))),
    );
    let mut losers = Vec::new();
    while let Some((hash, parent)) = frontier.pop() {
        for &index in children.get(&hash).into_iter().flatten() {
            let Some((op, op_hash)) = dropped.get(index) else {
                continue;
            };
            if parent.is_some_and(|(author, _)| author != op.author_key) {
                continue;
            }
            let eff = crate::oplog::effective_lamport(op.lamport, parent.map(|(_, eff)| eff));
            losers.push((op.author.clone(), op.author_key, eff));
            frontier.push((*op_hash, Some((op.author_key, eff))));
        }
    }
    losers
}

/// How many ops each author contributes to `ops`.
///
/// A `HashMap` rather than the `BTreeMap` `quarantine_broken_chains` uses: the only
/// consumer is [`fetch_collateral`], which sums the per-author differences, and a
/// sum does not depend on iteration order — so nothing here can make two machines
/// disagree.
fn ops_per_author(ops: &[(Op, Blake3Hash)]) -> HashMap<VerifyingKey, usize> {
    let mut counts: HashMap<VerifyingKey, usize> = HashMap::new();
    for (op, _) in ops {
        *counts.entry(op.author_key).or_default() += 1;
    }

    counts
}

/// How many of the ops `quarantine_broken_chains` dropped are collateral of a FAILED
/// GET rather than of tampering — the quantity the systemic-outage guard needs and
/// the one thing that keeps it from firing on a legitimate quarantine.
///
/// `before` and `after` are [`ops_per_author`] taken around the quarantine, so their
/// per-author difference is exactly what that pass dropped. A drop counts only when
/// the same author ALSO lost an op object to a failed GET in this read: an
/// unfetchable op orphans every later op in its own author's chain (chains are per
/// author, so that is the exact blast radius), while a fork, a forged op, or an
/// object the bucket never listed orphans ops with no failed GET behind them at all.
///
/// Attribution comes from the failed object's KEY: [`object_key`] ends every op
/// object's key with `_{author_key hex}`, so a failed GET names its author without
/// our ever seeing the bytes — which is the only information a failed fetch leaves.
/// The bucket controls those key names, so this is sound for a transient or systemic
/// fault on our side, NOT a defence against a bucket choosing key names to steer the
/// guard (see the guard's own comment for why neither direction of that gains it
/// anything). An author with no failed object contributes nothing here, so with zero
/// failed GETs this is arithmetically zero and the guard cannot fire.
fn fetch_collateral(
    before: &HashMap<VerifyingKey, usize>,
    after: &HashMap<VerifyingKey, usize>,
    failed_keys: &[String],
) -> usize {
    if failed_keys.is_empty() {
        return 0;
    }

    before
        .iter()
        .filter_map(|(author, &had)| {
            let dropped = had.saturating_sub(after.get(author).copied().unwrap_or(0));
            if dropped == 0 {
                return None;
            }
            // Only authors that actually lost ops pay this scan, which is why it can
            // afford to be a linear walk of the failed keys.
            let suffix = format!("_{}", author.to_hex());
            failed_keys
                .iter()
                .any(|key| key.ends_with(&suffix))
                .then_some(dropped)
        })
        .sum()
}

/// Group `pairs` by author and classify each author's chain break — the one
/// derivation behind [`OpLogStore::inspect_quarantine`] and the removal path's
/// per-read verdicts, shared so the two can never disagree about what a
/// strict read reports.
///
/// Grouping is a `BTreeMap` over the author-key bytes (mirroring
/// `quarantine_broken_chains`), so the report order is reproducible across
/// machines regardless of listing or fetch order.
fn quarantine_details(pairs: &[(String, Op, Blake3Hash)]) -> Vec<QuarantinedAuthorDetail> {
    let mut by_author: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();
    for (i, (_, op, _)) in pairs.iter().enumerate() {
        by_author
            .entry(*op.author_key.as_bytes())
            .or_default()
            .push(i);
    }

    by_author
        .into_values()
        .filter_map(|idxs| quarantine_detail_for_author(pairs, &idxs))
        .collect()
}

/// The subset of `keys` carrying `suffix`, as a set.
///
/// Both sides of the removal path's pre-delete freshness rail — the baseline
/// captured with the second verdict and the fresh pre-delete listing — derive
/// their author scoping through THIS one function, so the equality comparison
/// can never diverge on derivation.
fn keys_with_suffix(keys: &[String], suffix: &str) -> BTreeSet<String> {
    keys.iter()
        .filter(|key| key.ends_with(suffix))
        .cloned()
        .collect()
}

/// Build one author's remediation-grade quarantine record, or `None` when
/// their chain is whole. `idxs` indexes this author's ops within `pairs`.
///
/// Selection is delegated to [`longest_rooted_chain_hashed`] — the read path's
/// own rule — so "surviving" here is exactly what `read_all` keeps; this only
/// adds the classification the read path never needed. The fork/gap divide is
/// genesis-REACHABILITY over this author's LISTED ops: a dropped op whose whole
/// ancestor path is present lost only the branch selection (a fork loser,
/// [`DropClass::ForkLoser`]), while a dropped op with any ancestor absent from
/// the listing dangles from a gap ([`DropClass::GapOrphan`]). The reachability
/// walk terminates because the linkage is acyclic (`prev_op_hash` is a
/// preimage-resistant [`Op::hash`], so no op can name a descendant — the same
/// argument `longest_rooted_chain_hashed` rests on).
fn quarantine_detail_for_author(
    pairs: &[(String, Op, Blake3Hash)],
    idxs: &[usize],
) -> Option<QuarantinedAuthorDetail> {
    let chain: Vec<(&Op, Blake3Hash)> = idxs.iter().map(|&i| (&pairs[i].1, pairs[i].2)).collect();
    let kept = longest_rooted_chain_hashed(&chain);
    if kept.len() == chain.len() {
        return None;
    }

    let mut children: HashMap<Blake3Hash, Vec<usize>> = HashMap::new();
    for (local, (op, _)) in chain.iter().enumerate() {
        children.entry(op.prev_op_hash).or_default().push(local);
    }

    // Genesis-reachability: every op whose full ancestor path is listed.
    let mut rooted: HashSet<Blake3Hash> = HashSet::with_capacity(chain.len());
    let mut stack: Vec<usize> = children.get(&GENESIS_PREV).cloned().unwrap_or_default();
    while let Some(local) = stack.pop() {
        let hash = chain[local].1;
        if rooted.insert(hash)
            && let Some(kids) = children.get(&hash)
        {
            stack.extend(kids.iter().copied());
        }
    }

    // The surviving path's tip: the kept op no other kept op names as its
    // predecessor. `kept` is a rooted path (built parent-to-child from
    // genesis), so exactly one such op exists whenever `kept` is non-empty.
    let kept_prevs: HashSet<Blake3Hash> = chain
        .iter()
        .filter(|&&(_, hash)| kept.contains(&hash))
        .map(|&(op, _)| op.prev_op_hash)
        .collect();
    let surviving_tip = (0..chain.len())
        .find(|&local| {
            let hash = chain[local].1;
            kept.contains(&hash) && !kept_prevs.contains(&hash)
        })
        .map(|local| SurvivingTip {
            object_key: pairs[idxs[local]].0.clone(),
            lamport: chain[local].0.lamport,
            op_id: chain[local].0.op_id,
            op_hash: chain[local].1,
        });

    let mut dropped: Vec<DroppedOp> = (0..chain.len())
        .filter(|&local| !kept.contains(&chain[local].1))
        .map(|local| {
            let (op, hash) = chain[local];
            DroppedOp {
                object_key: pairs[idxs[local]].0.clone(),
                lamport: op.lamport,
                op_id: op.op_id,
                op_hash: hash,
                prev_op_hash: op.prev_op_hash,
                class: if rooted.contains(&hash) {
                    DropClass::ForkLoser
                } else {
                    DropClass::GapOrphan
                },
                has_listed_children: children.contains_key(&hash),
            }
        })
        .collect();
    // Present the drops in the codebase's `(lamport, op_id, hash)` total order.
    dropped.sort_by_key(|dropped_op| {
        (
            dropped_op.lamport,
            dropped_op.op_id,
            *dropped_op.op_hash.as_bytes(),
        )
    });

    let fork_losers = dropped
        .iter()
        .filter(|dropped_op| dropped_op.class == DropClass::ForkLoser)
        .count();
    let classification = if fork_losers == dropped.len() {
        QuarantineClass::Fork
    } else if fork_losers == 0 {
        QuarantineClass::Gap
    } else {
        QuarantineClass::Mixed
    };

    // `chain[0].0.author` is sound for the whole group for the same reason
    // `quarantine_broken_chains` relies on it: grouping is by `author_key`, and
    // `retain_individually_valid` already dropped any op whose SS58 does not
    // decode to that key.
    Some(QuarantinedAuthorDetail {
        author: chain[0].0.author.clone(),
        classification,
        surviving_ops: kept.len(),
        surviving_tip,
        dropped,
    })
}

/// The object-key prefix under which `team`'s ops live.
fn oplog_prefix(team: &str) -> String {
    format!("{team}/_oplog/")
}

/// The object key for `op` in `team`'s op-log.
///
/// `{team}/_oplog/{lamport:020}_{op_id}_{author_key:hex}`: the Lamport value is
/// zero-padded to 20 digits — the width of `u64::MAX` (18446744073709551615) — so
/// every key has a fixed-width numeric field and the backend's lexicographic key
/// order matches ascending Lamport order. `op_id` (a ULID, itself time-sortable)
/// disambiguates ops that share a Lamport tick.
///
/// The trailing `author_key` is what keeps honest writers from colliding: `op_id`
/// is a per-author ULID, so two *different* authors can legitimately mint ops that
/// share a `(lamport, op_id)` (the convergence layer already treats `op_id` as not
/// globally unique). Without the author segment those ops derive the same key, and
/// the second honest `append` overwrites — and silently destroys — the first,
/// breaking the overwritten author's hash chain and quarantining their history.
/// Binding the author into the key gives every author a disjoint key space, so an
/// honest `append` can never clobber another author's op. (A peer with raw bucket
/// write access can still overwrite any key; that suppression is the conceded
/// untrusted-bucket gap the module header covers, and the read path's per-op
/// verification + chain quarantine is what contains it.)
fn object_key(team: &str, op: &Op) -> String {
    op_key(team, op.lamport, op.op_id, &op.author_key)
}

/// The key of `author`'s op `op_id` at `lamport` in `team`'s op-log.
fn op_key(team: &str, lamport: u64, op_id: Ulid, author: &VerifyingKey) -> String {
    format!("{team}/_oplog/{lamport:020}_{op_id}_{}", author.to_hex())
}

/// The `Op::hash`es of `chain`'s longest genesis-rooted, hash-linked path — the
/// ops to KEEP. `chain` is one author's ops; every op it does NOT return is a
/// broken-tail op (a fork sibling, or an op orphaned by a missing ancestor) the
/// caller quarantines.
///
/// The author's ops link by `prev_op_hash` into a tree rooted at [`GENESIS_PREV`]
/// (acyclic — see the body). An honest author only ever extends one tip, so their
/// tree is a single path and this returns every op. A break introduces a branch:
/// selection follows the branch with the tallest subtree, so a stray sibling with
/// no descendants (a cancelled-but-durable append `reclaim_failed_append` did
/// not remove in time — its delete failed, or simply lost the race with this
/// read — or an equivocation) orphans only itself while the correctly-linked
/// continuation is kept — unlike a first-break cut, which drops every op after
/// the break. On a height tie the LOWER total
/// order `(lamport, op_id, hash)` wins; the trailing hash is unique per op, so the
/// choice is total and identical on every machine regardless of fetch order.
///
/// Ordering-independent: this walks `prev_op_hash` linkage, not the input order,
/// so — unlike the prior sort-prefix walk — it needs no `(lamport, op_id)`
/// pre-sort and stays correct even if an author's Lamport is not strictly
/// increasing (a Byzantine writer; readers bound what that can do to ordering
/// with effective Lamport values, see [`VerifiedOps`]).
/// Inline single-child storage for `longest_rooted_chain_indices`: an honest
/// linear chain has exactly 1 child per node, so this avoids allocating a
/// `Vec<usize>` per op.
enum SmallChildren {
    One(usize),
    Many(Vec<usize>),
}

impl SmallChildren {
    fn push(&mut self, idx: usize) {
        match self {
            Self::One(first) => {
                *self = Self::Many(vec![*first, idx]);
            }
            Self::Many(list) => list.push(idx),
        }
    }

    fn as_slice(&self) -> &[usize] {
        match self {
            Self::One(idx) => std::slice::from_ref(idx),
            Self::Many(list) => list.as_slice(),
        }
    }
}

/// Local indices into `chain` forming the author's longest genesis-rooted,
/// hash-linked path.
fn longest_rooted_chain_indices(chain: &[(&Op, Blake3Hash)]) -> Vec<usize> {
    let mut children: HashMap<Blake3Hash, SmallChildren> = HashMap::with_capacity(chain.len());
    let mut has_fork = false;
    for (i, (op, _)) in chain.iter().enumerate() {
        children
            .entry(op.prev_op_hash)
            .and_modify(|existing| {
                existing.push(i);
                has_fork = true;
            })
            .or_insert(SmallChildren::One(i));
    }

    // Fast path for the common case: no forks anywhere in this author's chain,
    // so there is at most one genesis-rooted linear path and no height DP is
    // needed.
    if !has_fork {
        let mut kept = Vec::with_capacity(chain.len());
        let mut cursor = GENESIS_PREV;
        while let Some(SmallChildren::One(next)) = children.get(&cursor) {
            kept.push(*next);
            cursor = chain[*next].1;
        }
        return kept;
    }

    // Subtree height per node (ops on the tallest downward path from it, inclusive),
    // computed bottom-up with an EXPLICIT stack post-order walk: an honest chain is
    // a single deep path, so recursion could overflow the stack on a large log.
    let mut height = vec![0_usize; chain.len()];
    let mut stack: Vec<(usize, bool)> = children
        .get(&GENESIS_PREV)
        .map_or(&[][..], SmallChildren::as_slice)
        .iter()
        .map(|&i| (i, false))
        .collect();

    while let Some((i, expanded)) = stack.pop() {
        let hash = chain[i].1;
        if expanded {
            let tallest_child = children
                .get(&hash)
                .map_or(&[][..], SmallChildren::as_slice)
                .iter()
                .map(|&c| height[c])
                .max()
                .unwrap_or(0);
            height[i] = 1 + tallest_child;
        } else {
            stack.push((i, true));
            if let Some(kids) = children.get(&hash) {
                stack.extend(kids.as_slice().iter().map(|&c| (c, false)));
            }
        }
    }

    let mut keep = Vec::with_capacity(chain.len());
    let mut cursor = GENESIS_PREV;

    while let Some(kids) = children.get(&cursor) {
        let best = kids.as_slice().iter().copied().reduce(|a, b| {
            let rank = |i: usize| {
                (
                    height[i],
                    std::cmp::Reverse((
                        chain[i].0.lamport,
                        chain[i].0.op_id,
                        *chain[i].1.as_bytes(),
                    )),
                )
            };
            if rank(a) >= rank(b) { a } else { b }
        });
        let Some(best) = best else { break };

        keep.push(best);
        cursor = chain[best].1;
    }

    keep
}

fn longest_rooted_chain_hashed(chain: &[(&Op, Blake3Hash)]) -> HashSet<Blake3Hash> {
    longest_rooted_chain_indices(chain)
        .into_iter()
        .map(|i| chain[i].1)
        .collect()
}

#[cfg(test)]
fn longest_rooted_chain(chain: &[&Op]) -> HashSet<Blake3Hash> {
    let hashed: Vec<(&Op, Blake3Hash)> = chain.iter().map(|&op| (op, op.hash())).collect();
    longest_rooted_chain_hashed(&hashed)
}

#[cfg(test)]
mod tests {
    use super::{GENESIS_PREV, OpLogStore, longest_rooted_chain, object_key};
    use crate::NetworkPrefix;
    use crate::store::FetchRecordingBlob;
    use crate::ulid::Ulid;
    use crate::{
        Blake3Hash, BlobStore, MemoryBlobStore, NoteId, Op, OpContent, OpKind, Signer,
        Sr25519Signer, content_hash,
    };
    use proptest::prelude::*;
    use proptest::test_runner::TestCaseError;
    use std::sync::Arc;

    /// Fallible-fixture result: the crate denies `panic_in_result_fn`, so tests
    /// report failures by returning `Err` rather than via `assert!`.
    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Adapt a fallible fixture call into proptest's error type (proptest
    /// closures cannot use `?` on arbitrary errors directly).
    fn tce(e: impl std::fmt::Display) -> TestCaseError {
        TestCaseError::fail(e.to_string())
    }

    fn ensure(cond: bool, msg: &str) -> TestResult {
        if cond { Ok(()) } else { Err(msg.into()) }
    }

    fn ensure_eq<T: PartialEq + std::fmt::Debug>(left: &T, right: &T, msg: &str) -> TestResult {
        if left == right {
            Ok(())
        } else {
            Err(format!("{msg}: {left:?} != {right:?}").into())
        }
    }

    fn signer(seed: u8) -> Result<Sr25519Signer, Box<dyn std::error::Error>> {
        // Derive the author SS58 from the key, so every minted op's `author`
        // decodes back to its `author_key` and passes the identity binding.
        Ok(Sr25519Signer::from_seed_with_prefix(
            &[seed; 32],
            NetworkPrefix::HIPPIUS,
        )?)
    }

    /// Build the next properly-chained signed op for `signer`, advancing `prev`
    /// to this op's hash so the caller can keep extending the chain. `seq` makes
    /// each op's id and ciphertext distinct.
    fn chain(signer: &Sr25519Signer, prev: &mut Blake3Hash, lamport: u64, seq: u128) -> Op {
        let content = OpContent {
            op_id: Ulid::from(seq),
            lamport,
            key_epoch: 0,
            kind: OpKind::Remember,
            note_id: NoteId::from(Ulid::from(seq)),
            object_key: format!("team/global/notes/{seq}"),
            cid: content_hash(format!("ciphertext-{seq}").as_bytes()),
            prev_op_hash: *prev,
        };
        let op = Op::create_signed(signer, content);
        *prev = op.hash();
        op
    }

    #[tokio::test]
    async fn append_then_read_all_returns_ordered_ops() -> TestResult {
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let s = signer(1)?;
        let mut prev = GENESIS_PREV;
        let ops: Vec<Op> = (0..3)
            .map(|i| chain(&s, &mut prev, i, u128::from(i) + 1))
            .collect();

        // Append out of order; read_all must still return ascending lamport.
        for op in ops.iter().rev() {
            store.append("team", op).await?;
        }

        let read = store.read_all("team").await?;
        ensure_eq(&read.len(), &3, "all three ops come back")?;
        let lamports: Vec<u64> = read.iter().map(|op| op.lamport).collect();
        ensure_eq(&lamports, &vec![0, 1, 2], "ops returned in lamport order")
    }

    #[tokio::test]
    async fn verification_runs_only_for_newly_seen_ops() -> TestResult {
        // The crux of this task: `read_all` must not re-run sr25519 signature +
        // SS58 identity verification for an op it has already individually
        // verified on an earlier read of the SAME store. Three ops in, one
        // read: three verifications. Append a fourth and read again: the count
        // must rise by exactly one, not by four — the first three are served
        // from `verified_cache` untouched.
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let s = signer(50)?;
        let mut prev = GENESIS_PREV;
        for i in 0..3 {
            let op = chain(&s, &mut prev, i, u128::from(i) + 200);
            store.append("team", &op).await?;
        }

        ensure_eq(
            &store.verification_count_for_test(),
            &0,
            "nothing has been read yet, so nothing has been verified",
        )?;

        let first = store.read_all("team").await?;
        ensure_eq(&first.len(), &3, "the first read returns all three ops")?;
        ensure_eq(
            &store.verification_count_for_test(),
            &3,
            "the first read individually verifies exactly the three ops it fetched",
        )?;

        let fourth = chain(&s, &mut prev, 3, 203);
        store.append("team", &fourth).await?;

        let second = store.read_all("team").await?;
        ensure_eq(&second.len(), &4, "the second read returns all four ops")?;
        ensure_eq(
            &store.verification_count_for_test(),
            &4,
            "the second read verifies only the newly-appended op, reusing the \
             cached first three rather than re-running their crypto",
        )
    }

    #[tokio::test]
    async fn a_cached_key_is_never_re_trusted_after_the_bucket_swaps_its_bytes() -> TestResult {
        // The soundness argument the verified-op cache rests on, exercised
        // directly. Op-log object keys are NOT content-addressed (`object_key`
        // is built from lamport/op_id/author_key, not a hash of the op's
        // bytes — see that function's doc), and the module header already
        // concedes that a bucket with raw write access can overwrite any key.
        // So a bucket CAN physically replace an already-cached key's bytes
        // with a second, validly-signed op (the same equivocation-via-key-reuse
        // gap the module header already concedes) — the cache must never let
        // that swap be accepted without the fresh verification it does not
        // perform: once a key is cached, this store never asks the bucket
        // about it again.
        let blob = Arc::new(MemoryBlobStore::new());
        let store = OpLogStore::new(blob.clone());
        let s = signer(51)?;
        let mut prev = GENESIS_PREV;
        let original = chain(&s, &mut prev, 0, 300);
        store.append("team", &original).await?;

        let first = store.read_all("team").await?;
        ensure_eq(&first.len(), &1, "the original op reads back")?;
        ensure(
            first.iter().any(|op| op.hash() == original.hash()),
            "the surviving op is the original",
        )?;

        // Overwrite the IDENTICAL storage key with a second, VALIDLY-signed op
        // (same signer, same op_id/lamport, so it lands at the identical
        // object key) whose content differs, so its hash differs too.
        let key = object_key("team", &original);
        let swapped = Op::create_signed(
            &s,
            OpContent {
                op_id: original.op_id,
                lamport: original.lamport,
                key_epoch: 0,
                kind: OpKind::Remember,
                note_id: original.note_id,
                object_key: "team/global/notes/swapped".to_string(),
                cid: content_hash(b"swapped-ciphertext"),
                prev_op_hash: original.prev_op_hash,
            },
        );
        ensure_eq(
            &object_key("team", &swapped),
            &key,
            "the replacement targets the identical object key",
        )?;
        ensure(
            swapped.verify_sig() && swapped.verify_identity(),
            "the replacement is itself validly signed -- this is a swap, not junk",
        )?;
        ensure(
            swapped.hash() != original.hash(),
            "the replacement is genuinely different content, not a re-derivation",
        )?;
        blob.put(&key, serde_json::to_vec(&swapped)?).await?;

        let second = store.read_all("team").await?;
        ensure_eq(
            &second.len(),
            &1,
            "the read is unaffected by the swap: the cached key is never re-fetched",
        )?;
        ensure(
            second.iter().any(|op| op.hash() == original.hash()),
            "the surviving op is still the ORIGINAL verified content, not the swap",
        )?;
        ensure(
            second.iter().all(|op| op.hash() != swapped.hash()),
            "the swapped-in bytes are never even looked at, let alone accepted",
        )
    }

    #[tokio::test]
    async fn reclaim_failed_append_deletes_the_exact_object_append_wrote() -> TestResult {
        // Pins the mechanism directly: `append` writes exactly one object, and
        // `reclaim_failed_append` for the SAME `(team, op)` must delete that
        // object — proving it targets `object_key(team, op)`, the identical key
        // `append` used, and nothing else.
        let blob = Arc::new(MemoryBlobStore::new());
        let store = OpLogStore::new(blob.clone());
        let s = signer(1)?;
        let mut prev = GENESIS_PREV;
        let op = chain(&s, &mut prev, 0, 1);
        store.append("team", &op).await?;

        let key = object_key("team", &op);
        ensure(
            blob.list("team/_oplog/").await?.contains(&key),
            "precondition: the appended op object is durable before the reclaim",
        )?;

        store.reclaim_failed_append("team", &op).await;
        ensure(
            !blob.list("team/_oplog/").await?.contains(&key),
            "reclaim_failed_append deletes the exact object append wrote",
        )
    }

    /// A [`BlobStore`] whose `delete` always fails — drives
    /// `reclaim_failed_append`'s warn-and-swallow branch, which a redundant
    /// delete of an already-absent key never reaches (`MemoryBlobStore::delete`
    /// on a missing key still returns `Ok`, per the trait's documented
    /// idempotent contract — the `Serialize`-failure path in `mint_and_append`
    /// relies on exactly that when it calls this for an op whose `put` never
    /// ran).
    struct DeleteFailingBlob {
        inner: MemoryBlobStore,
    }

    #[async_trait::async_trait]
    impl BlobStore for DeleteFailingBlob {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), crate::MemError> {
            self.inner.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, crate::MemError> {
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, crate::MemError> {
            self.inner.list(prefix).await
        }

        async fn delete(&self, _key: &str) -> Result<(), crate::MemError> {
            Err(crate::MemError::Storage(
                "delete failed (injected)".to_owned(),
            ))
        }
    }

    /// Scoped deliberately narrow: this proves `reclaim_failed_append` reaches
    /// the warn-and-swallow branch — it neither panics nor propagates an error
    /// — when the underlying `delete` fails, a code path the call it replaced
    /// (a redundant reclaim of an already-deleted key, which never errors)
    /// never reached. It does NOT independently prove the delete was ever
    /// attempted: `DeleteFailingBlob::delete` never touches `inner`, so the
    /// "still listed" check below would hold even for a no-op stub — a
    /// tracing-capture harness could pin the `warn!` call itself, but that is
    /// out of proportion for what this test needs to establish.
    #[tokio::test]
    async fn reclaim_failed_append_does_not_panic_or_propagate_on_a_delete_failure() -> TestResult {
        let blob = Arc::new(DeleteFailingBlob {
            inner: MemoryBlobStore::new(),
        });
        let store = OpLogStore::new(blob.clone());
        let s = signer(3)?;
        let mut prev = GENESIS_PREV;
        let op = chain(&s, &mut prev, 0, 3);
        store.append("team", &op).await?;

        // Reaching the assertion below without panicking IS the proof.
        let key = object_key("team", &op);
        store.reclaim_failed_append("team", &op).await;
        ensure(
            blob.list("team/_oplog/").await?.contains(&key),
            "incidental, not independent proof: the fake's delete never touches \
             its backing store, so this holds regardless of what \
             reclaim_failed_append does with the error",
        )
    }

    #[tokio::test]
    async fn empty_oplog_reads_empty() -> TestResult {
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let read = store.read_all("team").await?;
        ensure(read.is_empty(), "an unwritten op-log reads back empty")
    }

    /// A [`BlobStore`] whose `get` fails for one configured key — models an
    /// eventually-consistent bucket where a listed object transiently 404s (or
    /// vanishes between `list` and `get`).
    struct GetFailBlob {
        inner: Arc<MemoryBlobStore>,
        fail_key: String,
    }

    #[async_trait::async_trait]
    impl BlobStore for GetFailBlob {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), crate::MemError> {
            self.inner.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, crate::MemError> {
            if key == self.fail_key {
                return Err(crate::MemError::Storage(
                    "simulated transient GET failure".to_owned(),
                ));
            }
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, crate::MemError> {
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), crate::MemError> {
            self.inner.delete(key).await
        }
    }

    #[tokio::test]
    async fn a_failed_get_skips_the_object_instead_of_aborting_the_read() -> TestResult {
        // One unfetchable object must not blind the whole team: the read
        // succeeds, the other authors' chains survive intact, and the failing
        // author's chain is truncated at the break — the same per-object rule
        // the decode-fault path and `load_manifest` already follow.
        let inner = Arc::new(MemoryBlobStore::new());
        let seed_store = OpLogStore::new(inner.clone());

        // Author A: a 2-op chain, untouched by the fault.
        let a = signer(4)?;
        let mut prev_a = GENESIS_PREV;
        for i in 0..2 {
            let op = chain(&a, &mut prev_a, i, u128::from(i) + 1);
            seed_store.append("team", &op).await?;
        }
        // Author B: a 2-op chain whose SECOND (tail) object will fail its GET, so
        // B's surviving prefix is still genesis-rooted and op 1 of 2 survives.
        let b = signer(5)?;
        let mut prev_b = GENESIS_PREV;
        let b_first = chain(&b, &mut prev_b, 0, 10);
        seed_store.append("team", &b_first).await?;
        let b_second = chain(&b, &mut prev_b, 1, 11);
        seed_store.append("team", &b_second).await?;

        let failing = OpLogStore::new(Arc::new(GetFailBlob {
            inner,
            fail_key: object_key("team", &b_second),
        }));
        let read = failing.read_all("team").await?;
        ensure_eq(
            &read.len(),
            &3,
            "the read survives one failed GET: A's 2 ops + B's rooted prefix",
        )?;
        ensure(
            !read.iter().any(|op| op.hash() == b_second.hash()),
            "the unfetchable op itself is absent until the next sync retries it",
        )
    }

    /// A [`BlobStore`] whose every `get` fails — models a systemic outage
    /// (expired sub-token, gateway auth fault) where LIST still succeeds.
    struct AllGetsFailBlob {
        inner: Arc<MemoryBlobStore>,
    }

    #[async_trait::async_trait]
    impl BlobStore for AllGetsFailBlob {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), crate::MemError> {
            self.inner.put(key, bytes).await
        }

        async fn get(&self, _key: &str) -> Result<Vec<u8>, crate::MemError> {
            Err(crate::MemError::Storage(
                "simulated systemic GET outage".to_owned(),
            ))
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, crate::MemError> {
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), crate::MemError> {
            self.inner.delete(key).await
        }
    }

    #[tokio::test]
    async fn a_total_get_outage_errors_instead_of_reading_empty() -> TestResult {
        // The per-object skip is bounded: when LIST succeeds but EVERY GET fails,
        // `Ok(empty)` would let a caller's sync prune a warm index to nothing and
        // make reconcile report every anchored op missing. A total outage is a
        // systemic fault and must error, like the pre-skip behavior.
        let inner = Arc::new(MemoryBlobStore::new());
        let seed_store = OpLogStore::new(inner.clone());
        let s = signer(6)?;
        let mut prev = GENESIS_PREV;
        for i in 0..2 {
            let op = chain(&s, &mut prev, i, u128::from(i) + 20);
            seed_store.append("team", &op).await?;
        }

        let outage = OpLogStore::new(Arc::new(AllGetsFailBlob { inner }));
        ensure(
            outage.read_all("team").await.is_err(),
            "a total GET outage must error, never read back as an empty log",
        )?;

        // An genuinely EMPTY log (nothing listed, nothing to fetch) still reads
        // Ok(empty) — the guard keys on failed fetches, not on emptiness.
        let empty = OpLogStore::new(Arc::new(AllGetsFailBlob {
            inner: Arc::new(MemoryBlobStore::new()),
        }));
        ensure(
            empty.read_all("team").await?.is_empty(),
            "an empty log is still an empty read, not an error",
        )
    }

    /// A [`BlobStore`] that fails every `get` EXCEPT `keep_key` — models a
    /// MAJORITY (not total) GET outage where LIST still succeeds.
    struct AllButOneGetFailBlob {
        inner: Arc<MemoryBlobStore>,
        keep_key: String,
    }

    #[async_trait::async_trait]
    impl BlobStore for AllButOneGetFailBlob {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), crate::MemError> {
            self.inner.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, crate::MemError> {
            if key == self.keep_key {
                self.inner.get(key).await
            } else {
                Err(crate::MemError::Storage(
                    "simulated majority GET outage".to_owned(),
                ))
            }
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, crate::MemError> {
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), crate::MemError> {
            self.inner.delete(key).await
        }
    }

    #[tokio::test]
    async fn a_majority_get_outage_errors_not_just_a_total_one() -> TestResult {
        // The guard must fire on a MAJORITY failure, not only a 100% one: a 2-of-3
        // GET outage that read back a single op would still let `sync`'s retain
        // prune the other two notes from a warm index. Only a MINORITY failure is
        // skipped as isolated per-object damage.
        let inner = Arc::new(MemoryBlobStore::new());
        let seed_store = OpLogStore::new(inner.clone());
        let s = signer(7)?;
        let mut prev = GENESIS_PREV;
        let mut keep_key = String::new();
        for i in 0..3 {
            let op = chain(&s, &mut prev, i, u128::from(i) + 30);
            seed_store.append("team", &op).await?;
            if i == 0 {
                keep_key = object_key("team", &op);
            }
        }

        // Keep only the first object's GET; fail the other two (a 2/3 majority).
        let outage = OpLogStore::new(Arc::new(AllButOneGetFailBlob { inner, keep_key }));
        ensure(
            outage.read_all("team").await.is_err(),
            "a majority (2 of 3) GET outage must error, not read back a pruned log",
        )
    }

    #[tokio::test]
    async fn an_exactly_half_get_outage_also_errors() -> TestResult {
        // The guard uses `>=`, not `>`: an exact 50/50 split (1 of 2 GETs failing)
        // still returns only half the log, which `sync`'s retain would prune the
        // other note against — the same catastrophe as a majority, so it errors.
        let inner = Arc::new(MemoryBlobStore::new());
        let seed_store = OpLogStore::new(inner.clone());
        let s = signer(8)?;
        let mut prev = GENESIS_PREV;
        let mut keep_key = String::new();
        for i in 0..2 {
            let op = chain(&s, &mut prev, i, u128::from(i) + 40);
            seed_store.append("team", &op).await?;
            if i == 0 {
                keep_key = object_key("team", &op);
            }
        }

        let outage = OpLogStore::new(Arc::new(AllButOneGetFailBlob { inner, keep_key }));
        ensure(
            outage.read_all("team").await.is_err(),
            "an exactly-half (1 of 2) GET outage must error, not read back a pruned log",
        )
    }

    #[tokio::test]
    async fn a_chain_root_fetch_failure_errors_because_its_descendants_are_collateral() -> TestResult
    {
        // The guard measures ops LOST to the fetch fault, not failed GETs. One
        // author, a 3-op chain, one failed GET on the ROOT object:
        // `longest_rooted_chain` keeps only what is reachable from `GENESIS_PREV`
        // WITHIN the fetched set, so the two successfully fetched descendants are
        // orphaned as well — 3 of 3 ops gone from ONE failed GET.
        //
        // Counting failed GETs alone (the pre-2026-08 guard, `failed_gets >=
        // fetched_ok`) scored this as 1 >= 2, i.e. a tolerable 33% minority, and
        // returned Ok(EMPTY): `sync`'s retain then pruned a warm index to nothing
        // and reported `Ok(0)` to the caller. For a single-author machine — one
        // developer's own memory — that was the guard's entire failure mode.
        let inner = Arc::new(MemoryBlobStore::new());
        let seed_store = OpLogStore::new(inner.clone());
        let s = signer(14)?;
        let mut prev = GENESIS_PREV;
        let root = chain(&s, &mut prev, 0, 50);
        seed_store.append("team", &root).await?;
        for i in 1..3 {
            let op = chain(&s, &mut prev, i, u128::from(i) + 50);
            seed_store.append("team", &op).await?;
        }

        let failing = OpLogStore::new(Arc::new(GetFailBlob {
            inner,
            fail_key: object_key("team", &root),
        }));
        ensure(
            failing.read_all("team").await.is_err(),
            "a failed GET that orphans the rest of the author's chain must error, \
             not read back as an empty log",
        )
    }

    #[tokio::test]
    async fn a_chain_break_with_no_failed_get_degrades_quietly_even_when_every_op_is_lost()
    -> TestResult {
        // The security constraint the guard must not break. Quarantine dropping
        // ops IS the threat model working: a hostile bucket that drops an object
        // it never lists, or forges one, is exactly what the chain walk exists to
        // catch, and catching it must stay a quiet degrade — never an error, or
        // every hostile-bucket detection becomes a hard failure. Both cases below
        // lose 100% of the log with ZERO failed GETs, the same op loss as
        // `a_chain_root_fetch_failure_errors_because_its_descendants_are_collateral`
        // above; only the CAUSE differs, and only the cause may decide.
        //
        // With no failed GET the guard is arithmetically incapable of firing:
        // `fetch_collateral` short-circuits to 0 on an empty failed-key list, so
        // `lost` is 0 and the `lost > 0` clause holds it shut.

        // (a) The bucket never listed the chain ROOT (suppression, or a mid-chain
        // object dropped at the root). Every remaining op is unreachable from
        // genesis, so all of them are quarantined.
        let dropped_root = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let s = signer(15)?;
        let mut prev = GENESIS_PREV;
        let _never_stored = chain(&s, &mut prev, 0, 60);
        for i in 1..3 {
            let op = chain(&s, &mut prev, i, u128::from(i) + 60);
            dropped_root.append("team", &op).await?;
        }
        ensure(
            dropped_root.read_all("team").await?.is_empty(),
            "a suppressed chain root must quarantine the orphans quietly, not error",
        )?;

        // (b) The bucket FORGED the chain root (a signed field edited after
        // signing). `retain_individually_valid` drops it, which orphans the two
        // honest ops behind it — again total loss, again no failed GET.
        let blob = Arc::new(MemoryBlobStore::new());
        let forged_root = OpLogStore::new(blob.clone());
        let f = signer(16)?;
        let mut prev = GENESIS_PREV;
        let mut root = chain(&f, &mut prev, 0, 70);
        for i in 1..3 {
            let op = chain(&f, &mut prev, i, u128::from(i) + 70);
            forged_root.append("team", &op).await?;
        }
        // Tamper AFTER the descendants chained off the honest hash, so the bucket
        // serves a root whose signature no longer covers its bytes.
        root.lamport = 99;
        blob.put(&object_key("team", &root), serde_json::to_vec(&root)?)
            .await?;

        ensure(
            forged_root.read_all("team").await?.is_empty(),
            "a forged chain root must quarantine the orphans quietly, not error",
        )
    }

    #[tokio::test]
    async fn a_cascade_costing_half_the_listed_objects_errors_even_with_a_healthy_author()
    -> TestResult {
        // The orphaned ops must not be counted on BOTH sides of the threshold.
        // Author A (3 objects) loses its root to a failed GET, so its other two
        // ops are orphaned; author B (2 objects) is untouched. The fault costs 3
        // of the 5 listed objects (the failed GET plus the two ops it orphaned)
        // and 2 reach the log — at least half, so it errors, even though a
        // majority of the GETs succeeded and one author came back whole.
        //
        // Measuring `reached` as the raw `fetched_ok` (4) instead of the objects
        // that actually reached the log (2) would score this 3 >= 4 and return
        // Ok, quietly relaxing the documented "at least half" rule.
        let inner = Arc::new(MemoryBlobStore::new());
        let seed_store = OpLogStore::new(inner.clone());

        let a = signer(19)?;
        let mut prev_a = GENESIS_PREV;
        let a_root = chain(&a, &mut prev_a, 0, 100);
        seed_store.append("team", &a_root).await?;
        for i in 1..3 {
            let op = chain(&a, &mut prev_a, i, u128::from(i) + 100);
            seed_store.append("team", &op).await?;
        }

        let b = signer(20)?;
        let mut prev_b = GENESIS_PREV;
        for i in 0..2 {
            let op = chain(&b, &mut prev_b, i, u128::from(i) + 110);
            seed_store.append("team", &op).await?;
        }

        let failing = OpLogStore::new(Arc::new(GetFailBlob {
            inner,
            fail_key: object_key("team", &a_root),
        }));
        ensure(
            failing.read_all("team").await.is_err(),
            "3 of 5 listed objects lost to one fetch fault is at least half — it must error \
             even though the other author's chain survived",
        )
    }

    #[tokio::test]
    async fn another_authors_quarantine_is_not_counted_as_fetch_collateral() -> TestResult {
        // The two causes must not be collapsed. Author A loses its TAIL object to
        // a failed GET — a real fetch fault, but one that orphans nothing, so its
        // collateral is zero. Author B is quarantined wholesale by a hostile
        // bucket that withheld B's chain root. Attribution is per author (the
        // failed key names ITS author via `object_key`'s trailing hex), so B's
        // three quarantined ops are NOT charged to A's failed GET: 1 lost of 5
        // listed, a strict minority, and the read stays Ok.
        //
        // Charging every quarantine drop to any failed GET instead would score
        // this 4 lost against 1 reached and error — turning a hostile bucket's
        // detected tampering into a hard read failure the moment any unrelated
        // GET flakes.
        let inner = Arc::new(MemoryBlobStore::new());
        let seed_store = OpLogStore::new(inner.clone());

        let a = signer(17)?;
        let mut prev_a = GENESIS_PREV;
        let a_root = chain(&a, &mut prev_a, 0, 80);
        seed_store.append("team", &a_root).await?;
        let a_tail = chain(&a, &mut prev_a, 1, 81);
        seed_store.append("team", &a_tail).await?;

        let b = signer(18)?;
        let mut prev_b = GENESIS_PREV;
        let _b_withheld_root = chain(&b, &mut prev_b, 0, 90);
        for i in 1..4 {
            let op = chain(&b, &mut prev_b, i, u128::from(i) + 90);
            seed_store.append("team", &op).await?;
        }

        let failing = OpLogStore::new(Arc::new(GetFailBlob {
            inner,
            fail_key: object_key("team", &a_tail),
        }));
        let read = failing.read_all("team").await?;
        ensure_eq(
            &read.len(),
            &1,
            "A's rooted prefix survives; B's orphans are quarantined without erroring the read",
        )?;
        ensure(
            read.iter().any(|op| op.op_id == a_root.op_id),
            "the surviving op is A's genesis-rooted prefix",
        )
    }

    #[tokio::test]
    async fn op_object_count_counts_objects_under_the_prefix() -> TestResult {
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        ensure_eq(
            &store.op_object_count("team").await?,
            &0,
            "empty log counts zero",
        )?;

        let s = signer(3)?;
        let mut prev = GENESIS_PREV;
        for i in 0..3 {
            let op = chain(&s, &mut prev, i, u128::from(i) + 1);
            store.append("team", &op).await?;
        }
        // Keys-only: it does not fetch or verify, so it reflects the raw object
        // count — the cheap staleness signal `refresh_if_stale` gates on.
        ensure_eq(
            &store.op_object_count("team").await?,
            &3,
            "three appended ops are counted",
        )
    }

    #[tokio::test]
    async fn forged_signature_is_dropped() -> TestResult {
        let blob = Arc::new(MemoryBlobStore::new());
        let store = OpLogStore::new(blob.clone());
        let s = signer(2)?;
        let mut prev = GENESIS_PREV;
        let mut op = chain(&s, &mut prev, 0, 1);

        // Tamper with a signed field *after* signing: the bytes on the wire no
        // longer match the signature, exactly the forged/edited-op case.
        op.lamport = 99;
        // Write the tampered op directly so the key still falls under the prefix.
        let bytes = serde_json::to_vec(&op)?;
        blob.put(
            "team/_oplog/00000000000000000099_00000000000000000000000000000001",
            bytes,
        )
        .await?;

        // Fail-soft: the tampered op is dropped with a warn, not an abort, so
        // its presence cannot blind the team. It was the only op, so the read is
        // empty rather than an error.
        let read = store.read_all("team").await?;
        ensure(read.is_empty(), "the tampered op is dropped, not surfaced")
    }

    #[tokio::test]
    async fn op_with_mismatched_author_is_dropped() -> TestResult {
        // Cryptographic attribution: an op may carry a VALID signature yet claim a
        // different writer's SS58. Sign as A (so `verify_sig` passes), then swap the
        // `author` label to B's address and re-sign — the signature is sound but the
        // human identity no longer decodes to the signing key. `read_all` must reject
        // it: you cannot sign as one key but claim another's identity.
        let blob = Arc::new(MemoryBlobStore::new());
        let store = OpLogStore::new(blob.clone());
        let a = signer(1)?;
        let b = signer(2)?;

        let mut prev = GENESIS_PREV;
        let mut op = chain(&a, &mut prev, 0, 1);
        op.author = b.author_ss58();
        op.sig = a.sign(&op.signing_bytes());
        ensure(
            op.verify_sig(),
            "the re-signed op must still carry a valid signature",
        )?;
        ensure(
            !op.verify_identity(),
            "the swapped author must not decode to the signing key",
        )?;

        blob.put(
            "team/_oplog/00000000000000000000_00000000000000000000000000000001",
            serde_json::to_vec(&op)?,
        )
        .await?;

        // Fail-soft: the mis-attributed op is dropped, not surfaced.
        let read = store.read_all("team").await?;
        ensure(
            read.is_empty(),
            "an op whose author SS58 does not decode to its signing key is dropped",
        )
    }

    #[tokio::test]
    async fn op_with_bound_author_passes() -> TestResult {
        // The complement: a normally minted op derives its author from the signer,
        // so its SS58 decodes to its key, `verify_identity` holds, and it reads back.
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let s = signer(3)?;
        let mut prev = GENESIS_PREV;
        let op = chain(&s, &mut prev, 0, 1);
        ensure(
            op.verify_identity(),
            "a minted op's author is bound to its key",
        )?;

        store.append("team", &op).await?;
        let read = store.read_all("team").await?;
        ensure_eq(&read.len(), &1, "a bound-author op reads back")
    }

    #[tokio::test]
    async fn broken_chain_keeps_valid_prefix_without_blinding_the_team() -> TestResult {
        // One author forks their chain while another writes
        // honestly. Only the broken TAIL is dropped — the forking author keeps the
        // valid genesis-rooted prefix, the honest author keeps everything, and the
        // whole team still gets its verified log. Prefix-keeping bounds the blast
        // radius of a transient mid-chain gap under eventual consistency (a synced
        // peer and a lagging one no longer diverge on the author's whole history).
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let bad = signer(3)?;
        let good = signer(8)?;

        // `bad`: two ops both linking to genesis — a fork at the root. The lower
        // `(lamport, op_id)` op is the valid prefix; the second is the broken tail.
        let mut bad_prev = GENESIS_PREV;
        let bad_first = chain(&bad, &mut bad_prev, 0, 1);
        let mut bad_wrong = GENESIS_PREV;
        let bad_second = chain(&bad, &mut bad_wrong, 3, 2);

        // `good`: a clean two-op chain.
        let mut good_prev = GENESIS_PREV;
        let good_first = chain(&good, &mut good_prev, 1, 10);
        let good_second = chain(&good, &mut good_prev, 4, 11);

        for op in [&bad_first, &bad_second, &good_first, &good_second] {
            store.append("team", op).await?;
        }

        let read = store.read_all("team").await?;
        ensure_eq(
            &read.len(),
            &3,
            "the honest author's two ops plus the broken author's valid prefix survive",
        )?;
        ensure(
            read.iter().any(|op| op.op_id == bad_first.op_id),
            "the forking author's valid prefix (its first, genesis-rooted op) is kept",
        )?;
        ensure(
            read.iter().all(|op| op.op_id != bad_second.op_id),
            "only the broken tail — the second fork op — is dropped",
        )
    }

    #[tokio::test]
    async fn mid_chain_gap_keeps_the_prefix_not_the_whole_author() -> TestResult {
        // M2: a machine transiently misses ONE mid-chain object (eventual-consistency
        // lag on `list`/`get`). The author's ops BEFORE the gap must still converge —
        // dropping the whole author would make a lagging machine diverge from a synced
        // peer across that author's entire history until the gap heals.
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let s = signer(5)?;

        let mut prev = GENESIS_PREV;
        let op1 = chain(&s, &mut prev, 0, 1);
        // op2 advances `prev` (so op3 links to it) but is intentionally never stored:
        // it is the mid-chain object the lagging machine has not yet listed.
        let _op2 = chain(&s, &mut prev, 1, 2);
        let op3 = chain(&s, &mut prev, 2, 3);

        store.append("team", &op1).await?;
        store.append("team", &op3).await?;

        let read = store.read_all("team").await?;
        ensure_eq(
            &read.len(),
            &1,
            "the pre-gap prefix (op1) survives a missing mid-chain object",
        )?;
        ensure(
            read.iter().any(|op| op.op_id == op1.op_id)
                && read.iter().all(|op| op.op_id != op3.op_id),
            "op1 is kept and op3 (past the gap) is dropped",
        )
    }

    proptest! {
        /// `longest_rooted_chain` keeps exactly the pre-gap prefix: the whole chain
        /// when intact, or `ops[0..k]` when op `k` is missing (everything from the
        /// gap on is orphaned — its `prev` names a now-absent op). Removing op `0`
        /// (the chain ROOT) is the degenerate case of this same rule, not a special
        /// case needing its own logic: `ops[0..0]` is EMPTY, so root-loss keeps
        /// NOTHING rather than a one-op prefix — with the root gone, no remaining
        /// op's `prev` chain bottoms out at [`GENESIS_PREV`] anymore, so none of
        /// them are reachable from genesis either.
        #[test]
        fn longest_rooted_chain_keeps_the_pre_gap_prefix(
            len in 2_usize..8,
            remove in proptest::option::of(0_usize..8),
        ) {
            let s = signer(7).map_err(tce)?;
            let mut prev = GENESIS_PREV;
            let mut ops: Vec<Op> = Vec::new();
            for i in 0..len {
                ops.push(chain(&s, &mut prev, i as u64, (i + 1) as u128));
            }
            // Removing op `k` (0..len) orphans `ops[k..]` (their linkage crosses the
            // hole), so the kept set is the genesis-rooted prefix `ops[0..k]` — empty
            // when `k == 0`, since that removes the root itself.
            // Removing the last op (or none) leaves a shorter intact chain — keep all.
            let expected_len = match remove {
                Some(k) if k < len => {
                    ops.remove(k);
                    k
                }
                _ => len,
            };
            let refs: Vec<&Op> = ops.iter().collect();
            let kept = longest_rooted_chain(&refs);
            prop_assert_eq!(kept.len(), expected_len);
            for op in refs.iter().take(expected_len) {
                prop_assert!(kept.contains(&op.hash()));
            }
        }

        /// Convergence guardrail: the kept set is a pure function of the op SET, not
        /// its order. `read_verified` fetches with `buffer_unordered`, so a machine
        /// that lists/receives an author's ops in a different order must still keep
        /// the identical chain — otherwise two peers holding the same ops diverge.
        ///
        /// The generator deliberately forks: a straight prefix of `prefix_len` ops
        /// (possibly zero, i.e. the fork sits at genesis) splits at `fork_point`
        /// into two sibling branches, `branch_a_len` and `branch_b_len` ops long,
        /// each drawn from `1..3` so both always contribute at least one op.
        /// `fork_point` therefore always has >= 2 children in
        /// `longest_rooted_chain`'s child map on every generated case, forcing its
        /// fork-tiebreak `reduce` to actually run (`Iterator::reduce` only skips
        /// calling its closure when the iterator yields a single item, so >= 2
        /// children guarantees at least one call). The PRIOR generator built a
        /// straight line only — `chain` reassigns the same `prev` on every call, so
        /// `(0..len).map(...)` cannot produce a second child for any op — and this
        /// was confirmed empirically, not just reasoned: with the straight-line
        /// generator, replacing the tiebreak `reduce`'s entire body with a `panic!`
        /// still left this test (and the sibling pre-gap-prefix proptest, which
        /// also never forks) passing every case, because the tiebreak was simply
        /// never reached. The same `panic!` fails THIS generator deterministically
        /// on the first case, by the >= 2-children construction above.
        ///
        /// A `panic!` in the closure body only proves the closure is REACHED, not
        /// that this property is sensitive to what it returns — a tiebreak that
        /// ran but picked arbitrarily could still slip past a reachability-only
        /// check. Confirmed separately with an outcome-sensitive mutation:
        /// replacing the closure with `|a, _b| a` (first-child-wins, ignoring
        /// `rank` — an order-dependent choice, the exact convergence bug this
        /// property exists to catch) fails THIS generator deterministically, and
        /// passes the OLD straight-line generator across 4096 cases (the mutated
        /// closure never runs there, so nothing exercises it). See the task
        /// report for both runs' output.
        #[test]
        fn longest_rooted_chain_is_fetch_order_independent(
            prefix_len in 0_usize..3,
            branch_a_len in 1_usize..3,
            branch_b_len in 1_usize..3,
            // A uniform random permutation of 0..MAX_OPS, MAX_OPS = 6 being the
            // largest op count this generator can produce (prefix_len max 2 +
            // branch_a_len max 2 + branch_b_len max 2). Restricting a uniform
            // permutation of a superset to the indices below some `len <= MAX_OPS`,
            // keeping their relative order, is itself a uniform permutation of
            // `0..len` — so this covers every fetch order the generated case can
            // have, not just rotations of it.
            perm in Just((0_usize..6).collect::<Vec<usize>>()).prop_shuffle(),
        ) {
            let s = signer(9).map_err(tce)?;
            let mut prev = GENESIS_PREV;
            let mut ops: Vec<Op> = Vec::new();
            let mut seq: u128 = 1;
            for i in 0..prefix_len {
                ops.push(chain(&s, &mut prev, i as u64, seq));
                seq += 1;
            }
            // Fork: both branches chain from the SAME `prev` (the prefix's tail, or
            // genesis when `prefix_len == 0`), so their first ops are siblings under
            // one parent hash — the shape the tiebreak `reduce` exists to resolve.
            let fork_point = prev;
            let mut a_prev = fork_point;
            for i in 0..branch_a_len {
                ops.push(chain(&s, &mut a_prev, (prefix_len + i) as u64, seq));
                seq += 1;
            }
            let mut b_prev = fork_point;
            for i in 0..branch_b_len {
                ops.push(chain(&s, &mut b_prev, (prefix_len + i) as u64, seq));
                seq += 1;
            }

            let refs: Vec<&Op> = ops.iter().collect();
            let base = longest_rooted_chain(&refs);
            let len = refs.len();
            let shuffled: Vec<&Op> = perm
                .iter()
                .copied()
                .filter(|&i| i < len)
                .map(|i| refs[i])
                .collect();
            prop_assert_eq!(base, longest_rooted_chain(&shuffled));
        }
    }

    #[tokio::test]
    async fn fork_orphans_only_the_stray_op_not_the_linked_successors() -> TestResult {
        // Regression for the fork blast-radius bug: a cancelled-but-durable append
        // (or an equivocation) forks an author's chain. The prior cut-at-first-break
        // quarantine dropped the stray op AND every correctly-linked op after it —
        // permanently suppressing all of that author's later writes team-wide. The
        // linkage-aware quarantine keeps the branch that has successors and orphans
        // only the stray leaf.
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let writer = signer(30)?;

        let mut prev = GENESIS_PREV;
        let root = chain(&writer, &mut prev, 0, 1);
        let shared = chain(&writer, &mut prev, 1, 2);
        // `prev` == hash(shared). Fork here: the live op and a stray sibling both
        // chain to hash(shared). The stray gets the LOWER seq/op_id, so a naive
        // `(lamport, op_id)` sort-prefix cut would keep the stray and drop the live
        // op plus everything after it.
        let fork_point = prev;
        let mut live_prev = fork_point;
        let live_first = chain(&writer, &mut live_prev, 2, 30);
        let live_second = chain(&writer, &mut live_prev, 3, 31);
        let live_third = chain(&writer, &mut live_prev, 4, 32);
        let mut stray_prev = fork_point;
        let stray = chain(&writer, &mut stray_prev, 2, 20);

        for op in [
            &root,
            &shared,
            &live_first,
            &live_second,
            &live_third,
            &stray,
        ] {
            store.append("team", op).await?;
        }

        let read = store.read_all("team").await?;
        ensure_eq(
            &read.len(),
            &5,
            "the shared prefix plus the whole live branch survive",
        )?;
        ensure(
            read.iter().all(|op| op.op_id != stray.op_id),
            "the stray fork leaf is quarantined",
        )?;
        ensure(
            read.iter().any(|op| op.op_id == live_second.op_id)
                && read.iter().any(|op| op.op_id == live_third.op_id),
            "the correctly-linked successors after the fork are KEPT, not dropped with the stray",
        )
    }

    #[tokio::test]
    async fn duplicate_op_object_is_deduped_not_an_error() -> TestResult {
        let blob = Arc::new(MemoryBlobStore::new());
        let store = OpLogStore::new(blob.clone());
        let s = signer(11)?;
        let mut prev = GENESIS_PREV;
        let op = chain(&s, &mut prev, 0, 1);

        // Append normally, then write a byte-identical copy under a SECOND key in
        // the prefix — a replayed/duplicated upload over the untrusted bucket.
        store.append("team", &op).await?;
        let bytes = serde_json::to_vec(&op)?;
        blob.put("team/_oplog/00000000000000000000_duplicate", bytes)
            .await?;

        // The copy shares the genesis `prev`, which would look like a fork; dedup
        // by `Op::hash` collapses it, so the read succeeds with exactly one op.
        let read = store.read_all("team").await?;
        ensure_eq(&read.len(), &1, "the duplicate op is deduped to one")
    }

    #[tokio::test]
    async fn undeserializable_object_under_prefix_is_skipped() -> TestResult {
        let blob = Arc::new(MemoryBlobStore::new());
        let store = OpLogStore::new(blob.clone());
        let s = signer(12)?;
        let mut prev = GENESIS_PREV;
        let op = chain(&s, &mut prev, 0, 1);
        store.append("team", &op).await?;

        // Junk bytes under the op-log prefix: not a valid `Op` JSON.
        blob.put("team/_oplog/not-an-op", b"{ not json".to_vec())
            .await?;

        // The junk is skipped (logged), and the valid op still comes back — one
        // bad object must not blind the whole team's verified log.
        let read = store.read_all("team").await?;
        ensure_eq(
            &read.len(),
            &1,
            "the junk object is skipped, the valid op remains",
        )
    }

    /// A torn write leaves a VALID JSON PREFIX, not garbage from the first byte.
    ///
    /// The `undeserializable_object_under_prefix_is_skipped` test above covers the
    /// easy shape (`b"{ not json"`), which fails `serde_json` at the very first
    /// key. A write interrupted partway — a torn upload, a truncated range read —
    /// instead leaves a well-formed JSON prefix that fails in the MIDDLE of the
    /// value (an EOF-while-parsing error, not a syntax error at byte zero); this
    /// pins that distinct shape reaches the same skip path.
    ///
    /// This is NOT coverage of the systemic-outage guard: a truncated object still
    /// GETs successfully, so it counts toward `fetched_ok` and never touches
    /// `failed_keys`. The guard is arithmetically blind to decode failures by
    /// design — extending it would let any team member (write access to the
    /// op-log prefix is an ordinary `append` privilege) hand the whole team a
    /// permanent read denial just by writing junk objects. A truncated object is
    /// skipped for exactly the same reason, and by the same code path, as any
    /// other undecodable object: this test does not claim otherwise.
    #[tokio::test]
    async fn a_truncated_op_object_is_skipped_not_fatal() -> TestResult {
        let blob = Arc::new(MemoryBlobStore::new());
        let store = OpLogStore::new(blob.clone());

        // Two single-op, genesis-rooted chains from different authors, so the
        // truncated author's chain has no later ops that would be quarantined as
        // a side effect of losing this one — the read length change comes only
        // from the decode fault, not from a chain-break cascade.
        let a = signer(40)?;
        let mut a_prev = GENESIS_PREV;
        let good = chain(&a, &mut a_prev, 0, 1);
        store.append("team", &good).await?;

        let b = signer(41)?;
        let mut b_prev = GENESIS_PREV;
        let torn = chain(&b, &mut b_prev, 0, 2);
        store.append("team", &torn).await?;

        // Truncate the SECOND author's object to 60% of its bytes, in place —
        // simulating a torn upload or a short range read.
        let torn_key = object_key("team", &torn);
        let full = blob.get(&torn_key).await?;
        let cut = full.len() * 6 / 10;
        ensure(
            serde_json::from_slice::<Op>(&full[..cut]).is_err(),
            "the 60%-truncated prefix must not itself decode as a valid Op",
        )?;
        blob.put(&torn_key, full[..cut].to_vec()).await?;

        let read = store.read_all("team").await?;
        ensure_eq(
            &read.len(),
            &1,
            "the truncated object is skipped while the intact op still reads",
        )?;
        ensure(
            read.iter().any(|op| op.hash() == good.hash()),
            "the surviving op is the untouched one, not a corrupted read of the torn one",
        )
    }

    #[tokio::test]
    async fn op_bound_to_foreign_team_is_dropped() -> TestResult {
        let blob = Arc::new(MemoryBlobStore::new());
        let store = OpLogStore::new(blob.clone());
        let s = signer(13)?;
        // A properly signed, genesis-rooted op whose `object_key` names a DIFFERENT
        // team — a transplanted op (valid signature + chain, foreign namespace).
        let content = OpContent {
            op_id: Ulid::from(1u128),
            lamport: 0,
            key_epoch: 0,
            kind: OpKind::Remember,
            note_id: NoteId::from(Ulid::from(1u128)),
            object_key: "otherteam/global/notes/1".to_string(),
            cid: content_hash(b"ciphertext"),
            prev_op_hash: GENESIS_PREV,
        };
        let op = Op::create_signed(&s, content);
        store.append("team", &op).await?;

        // Fail-soft: the transplanted op is dropped, not surfaced.
        let read = store.read_all("team").await?;
        ensure(
            read.is_empty(),
            "an op whose object_key is under another team is dropped",
        )
    }

    #[tokio::test]
    async fn same_lamport_and_op_id_across_authors_do_not_collide() -> TestResult {
        // H1 regression: `op_id` is a per-author ULID, so two different authors can
        // legitimately mint ops that share a (lamport, op_id). The op-log key must
        // bind the author, or the second honest `append` overwrites the first
        // author's object — destroying it and quarantining that author's chain.
        // Both ops are genesis-rooted single-op chains, so both must read back.
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let a = signer(20)?;
        let b = signer(21)?;

        // Identical lamport AND op_id seq across the two distinct authors.
        let mut a_prev = GENESIS_PREV;
        let mut b_prev = GENESIS_PREV;
        let a_op = chain(&a, &mut a_prev, 0, 1);
        let b_op = chain(&b, &mut b_prev, 0, 1);
        ensure_eq(&a_op.op_id, &b_op.op_id, "the two authors share an op_id")?;
        ensure_eq(
            &a_op.lamport,
            &b_op.lamport,
            "the two authors share a lamport",
        )?;
        // The disjoint key spaces are exactly what prevents the overwrite.
        ensure(
            object_key("team", &a_op) != object_key("team", &b_op),
            "the author segment must make the two op-log keys distinct",
        )?;

        store.append("team", &a_op).await?;
        store.append("team", &b_op).await?;

        let read = store.read_all("team").await?;
        ensure_eq(
            &read.len(),
            &2,
            "both authors' colliding-(lamport, op_id) ops survive — neither key overwrote the other",
        )
    }

    #[tokio::test]
    async fn multi_author_interleaved_chains_verify() -> TestResult {
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let alice = signer(4)?;
        let bob = signer(5)?;

        let mut a_prev = GENESIS_PREV;
        let mut b_prev = GENESIS_PREV;
        // Interleave lamports across the two independent chains: 0,2,4 vs 1,3,5.
        let a_ops: Vec<Op> = (0..3)
            .map(|i| chain(&alice, &mut a_prev, i * 2, 100 + u128::from(i)))
            .collect();
        let b_ops: Vec<Op> = (0..3)
            .map(|i| chain(&bob, &mut b_prev, i * 2 + 1, 200 + u128::from(i)))
            .collect();

        for op in a_ops.iter().chain(b_ops.iter()) {
            store.append("team", op).await?;
        }

        let read = store.read_all("team").await?;
        ensure_eq(&read.len(), &6, "both authors' ops come back")?;
        let lamports: Vec<u64> = read.iter().map(|op| op.lamport).collect();
        ensure_eq(
            &lamports,
            &vec![0, 1, 2, 3, 4, 5],
            "interleaved ops globally ordered",
        )
    }

    // ---- Quarantine inspection (the remediation-grade view) ----

    #[tokio::test]
    async fn inspect_quarantine_reports_clean_on_a_whole_chain() -> TestResult {
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let s = signer(60)?;
        let mut prev = GENESIS_PREV;
        for i in 0..3 {
            let op = chain(&s, &mut prev, i, u128::from(i) + 600);
            store.append("team", &op).await?;
        }

        let details = store.inspect_quarantine("team").await?;
        ensure(
            details.is_empty(),
            "an intact chain must produce no quarantine detail",
        )
    }

    #[tokio::test]
    async fn inspect_quarantine_classifies_a_fork_and_names_the_losing_object() -> TestResult {
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let s = signer(61)?;
        let mut prev = GENESIS_PREV;
        let op1 = chain(&s, &mut prev, 0, 610);
        let op2 = chain(&s, &mut prev, 1, 611);
        let op3 = chain(&s, &mut prev, 2, 612);
        // The losing sibling forks off op1, beside op2: its branch is height 1
        // against the surviving branch's height 2, so selection is not a tie
        // and the sibling deterministically loses.
        let mut fork_prev = op1.hash();
        let sibling = chain(&s, &mut fork_prev, 9, 619);
        for op in [&op1, &op2, &op3, &sibling] {
            store.append("team", op).await?;
        }

        let details = store.inspect_quarantine("team").await?;
        ensure_eq(&details.len(), &1, "exactly one author is quarantined")?;
        let detail = &details[0];
        ensure(
            detail.author == op1.author,
            "the quarantined author is the forked chain's signer",
        )?;
        ensure_eq(
            &detail.classification,
            &super::QuarantineClass::Fork,
            "a lone losing sibling classifies as a fork",
        )?;
        ensure_eq(&detail.surviving_ops, &3, "the whole main branch survives")?;
        let tip = detail
            .surviving_tip
            .as_ref()
            .ok_or("a fork keeps a surviving tip")?;
        ensure_eq(
            &tip.op_hash,
            &op3.hash(),
            "the surviving tip is the main branch's last op",
        )?;
        ensure_eq(
            &tip.object_key,
            &object_key("team", &op3),
            "the tip names its bucket object",
        )?;
        ensure_eq(&detail.dropped.len(), &1, "only the sibling is dropped")?;
        let dropped = &detail.dropped[0];
        ensure_eq(
            &dropped.object_key,
            &object_key("team", &sibling),
            "the drop names the exact bucket object an operator would delete",
        )?;
        ensure_eq(&dropped.lamport, &9, "the drop carries the op's lamport")?;
        ensure_eq(&dropped.op_id, &sibling.op_id, "the drop carries the op id")?;
        ensure_eq(
            &dropped.op_hash,
            &sibling.hash(),
            "the drop carries the op hash",
        )?;
        ensure_eq(
            &dropped.prev_op_hash,
            &op1.hash(),
            "the drop names the predecessor it forked from",
        )?;
        ensure_eq(
            &dropped.class,
            &super::DropClass::ForkLoser,
            "a rooted losing sibling is a fork loser",
        )?;
        ensure(
            !dropped.has_listed_children,
            "a lone sibling is a leaf: nothing listed names it as predecessor",
        )
    }

    #[tokio::test]
    async fn inspect_quarantine_classifies_an_unrooted_tail_as_a_gap() -> TestResult {
        let blob = Arc::new(MemoryBlobStore::new());
        let store = OpLogStore::new(blob.clone());
        let s = signer(62)?;
        let mut prev = GENESIS_PREV;
        let op1 = chain(&s, &mut prev, 0, 620);
        let op2 = chain(&s, &mut prev, 1, 621);
        let op3 = chain(&s, &mut prev, 2, 622);
        for op in [&op1, &op2, &op3] {
            store.append("team", op).await?;
        }
        // A PERSISTENT gap: the mid-chain object is genuinely gone from the
        // bucket, not merely hidden from one listing.
        blob.delete(&object_key("team", &op2)).await?;

        let details = store.inspect_quarantine("team").await?;
        ensure_eq(&details.len(), &1, "exactly one author is quarantined")?;
        let detail = &details[0];
        ensure_eq(
            &detail.classification,
            &super::QuarantineClass::Gap,
            "a dangling tail behind a missing object classifies as a gap",
        )?;
        ensure_eq(
            &detail.surviving_ops,
            &1,
            "only the pre-gap prefix survives",
        )?;
        let tip = detail
            .surviving_tip
            .as_ref()
            .ok_or("the pre-gap prefix keeps a tip")?;
        ensure_eq(
            &tip.op_hash,
            &op1.hash(),
            "the surviving tip is the pre-gap op",
        )?;
        ensure_eq(
            &detail.dropped.len(),
            &1,
            "only the orphaned tail is dropped",
        )?;
        let dropped = &detail.dropped[0];
        ensure_eq(
            &dropped.object_key,
            &object_key("team", &op3),
            "the drop names the dangling tail's object",
        )?;
        ensure_eq(
            &dropped.prev_op_hash,
            &op2.hash(),
            "the drop names the predecessor hash nothing listed carries",
        )?;
        ensure_eq(
            &dropped.class,
            &super::DropClass::GapOrphan,
            "an unrooted tail op is a gap orphan, never a removable fork loser",
        )
    }

    #[tokio::test]
    async fn inspect_quarantine_flags_listed_children_and_a_mixed_break() -> TestResult {
        // One author exhibiting BOTH shapes at once: a two-op losing branch
        // (s1 <- s2) forked off op1, AND a gap (op4's object deleted) that
        // orphans op5. The kept branch is op1 <- op2 <- op3: at op1's fork the
        // two branches tie on height 2, and the lower (lamport, op_id, hash)
        // total order picks op2's branch deterministically.
        let blob = Arc::new(MemoryBlobStore::new());
        let store = OpLogStore::new(blob.clone());
        let s = signer(63)?;
        let mut prev = GENESIS_PREV;
        let op1 = chain(&s, &mut prev, 0, 630);
        let op2 = chain(&s, &mut prev, 1, 631);
        let op3 = chain(&s, &mut prev, 2, 632);
        let op4 = chain(&s, &mut prev, 3, 633);
        let op5 = chain(&s, &mut prev, 4, 634);
        let mut fork_prev = op1.hash();
        let s1 = chain(&s, &mut fork_prev, 8, 638);
        let s2 = chain(&s, &mut fork_prev, 9, 639);
        for op in [&op1, &op2, &op3, &op4, &op5, &s1, &s2] {
            store.append("team", op).await?;
        }
        blob.delete(&object_key("team", &op4)).await?;

        let details = store.inspect_quarantine("team").await?;
        ensure_eq(&details.len(), &1, "one author carries both break shapes")?;
        let detail = &details[0];
        ensure_eq(
            &detail.classification,
            &super::QuarantineClass::Mixed,
            "fork losers plus a gap orphan classify as mixed",
        )?;
        ensure_eq(&detail.surviving_ops, &3, "op1..op3 survive")?;
        ensure_eq(&detail.dropped.len(), &3, "op5, s1, and s2 are dropped")?;

        let find = |key: &str| {
            detail
                .dropped
                .iter()
                .find(|d| d.object_key == key)
                .ok_or_else(|| format!("expected a drop for {key}"))
        };
        let d_op5 = find(&object_key("team", &op5))?;
        ensure_eq(
            &d_op5.class,
            &super::DropClass::GapOrphan,
            "the post-gap tail is a gap orphan",
        )?;
        let d_s1 = find(&object_key("team", &s1))?;
        ensure_eq(
            &d_s1.class,
            &super::DropClass::ForkLoser,
            "the rooted losing-branch root is a fork loser",
        )?;
        ensure(
            d_s1.has_listed_children,
            "s2 names s1 as predecessor, so s1 is flagged as a non-leaf",
        )?;
        let d_s2 = find(&object_key("team", &s2))?;
        ensure_eq(
            &d_s2.class,
            &super::DropClass::ForkLoser,
            "the losing branch's leaf is a fork loser too",
        )?;
        ensure(
            !d_s2.has_listed_children,
            "s2 is the branch leaf: nothing listed names it",
        )
    }

    #[tokio::test]
    async fn inspect_quarantine_errors_when_a_listed_get_fails() -> TestResult {
        // Inspection must never classify against a fetch-degraded view: an op
        // absent because OUR GET failed is indistinguishable from a genuinely
        // missing predecessor, and misclassifying could name an honest op as
        // removable. Unlike the serving read path (which tolerates isolated
        // faults for availability), an admin inspection has no availability
        // pressure — it errors on ANY failed GET.
        let inner = Arc::new(MemoryBlobStore::new());
        let seed_store = OpLogStore::new(inner.clone());
        let s = signer(64)?;
        let mut prev = GENESIS_PREV;
        let op1 = chain(&s, &mut prev, 0, 640);
        let op2 = chain(&s, &mut prev, 1, 641);
        let op3 = chain(&s, &mut prev, 2, 642);
        for op in [&op1, &op2, &op3] {
            seed_store.append("team", op).await?;
        }

        // A COLD store over the failing wrapper, so the GET genuinely runs.
        let failing = OpLogStore::new(Arc::new(GetFailBlob {
            inner,
            fail_key: object_key("team", &op2),
        }));
        let inspected = failing.inspect_quarantine("team").await;
        ensure(
            inspected.is_err(),
            "a failed GET must error the inspection, not degrade it into a gap report",
        )
    }

    #[tokio::test]
    async fn shared_oplog_store_preserves_other_teams_cache_and_skips_off_key_duplicates()
    -> TestResult {
        let blob = Arc::new(MemoryBlobStore::new());
        let store = OpLogStore::new(blob.clone());
        let s_a = signer(71)?;
        let s_b = signer(72)?;

        let mut prev_a = GENESIS_PREV;
        for i in 0..3 {
            let op = Op::create_signed(
                &s_a,
                OpContent {
                    op_id: Ulid::from(u128::from(i) + 700),
                    lamport: i,
                    key_epoch: 0,
                    kind: OpKind::Remember,
                    note_id: NoteId::from(Ulid::from(u128::from(i) + 700)),
                    object_key: format!("team-a/global/notes/{i}"),
                    cid: content_hash(b"body-a"),
                    prev_op_hash: prev_a,
                },
            );
            prev_a = op.hash();
            store.append("team-a", &op).await?;
        }

        let mut prev_b = GENESIS_PREV;
        let op_b = Op::create_signed(
            &s_b,
            OpContent {
                op_id: Ulid::from(800_u128),
                lamport: 0,
                key_epoch: 0,
                kind: OpKind::Remember,
                note_id: NoteId::from(Ulid::from(800_u128)),
                object_key: "team-b/global/notes/0".to_string(),
                cid: content_hash(b"body-b"),
                prev_op_hash: prev_b,
            },
        );
        prev_b = op_b.hash();
        let _ = prev_b;
        store.append("team-b", &op_b).await?;
        // Also plant a duplicate of `op_b` under a non-canonical key: it must
        // not be inserted into `verified_cache`.
        blob.put("team-b/_oplog/off-key-dup", serde_json::to_vec(&op_b)?)
            .await?;

        let read_a1 = store.read_all("team-a").await?;
        ensure_eq(&read_a1.len(), &3, "team-a reads 3 ops")?;
        ensure_eq(
            &store.verification_count_for_test(),
            &3,
            "first read of team-a verifies all 3 ops",
        )?;

        let read_b = store.read_all("team-b").await?;
        ensure_eq(
            &read_b.len(),
            &1,
            "team-b deduplicates the off-key copy to 1 op",
        )?;
        ensure_eq(
            &store.verification_count_for_test(),
            &4,
            "team-b verifies only the canonical key; the off-key copy is never fetched (3 + 1)",
        )?;

        let cache_len = store
            .verified_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        ensure_eq(
            &cache_len,
            &4,
            "verified_cache holds 3 canonical team-a ops + 1 canonical team-b op (off-key skipped)",
        )?;

        // Re-reading team-a must hit all 3 cached entries (zero new verifications).
        let read_a2 = store.read_all("team-a").await?;
        ensure_eq(&read_a2.len(), &3, "team-a still reads 3 ops")?;
        ensure_eq(
            &store.verification_count_for_test(),
            &4,
            "reading team-b must not evict team-a's cached entries",
        )
    }

    #[tokio::test]
    async fn op_with_oversized_object_key_is_rejected_individually() -> TestResult {
        let store = OpLogStore::new(Arc::new(MemoryBlobStore::new()));
        let s_good = signer(73)?;
        let s_bad = signer(74)?;

        let mut prev_good = GENESIS_PREV;
        let good = chain(&s_good, &mut prev_good, 0, 900);
        store.append("team", &good).await?;

        let oversized_key = format!("team/global/{}", "x".repeat(1025));
        ensure(
            oversized_key.len() > super::MAX_OP_OBJECT_KEY_BYTES,
            "fixture exceeds 1024 bytes",
        )?;
        let bad = Op::create_signed(
            &s_bad,
            OpContent {
                op_id: Ulid::from(901_u128),
                lamport: 0,
                key_epoch: 0,
                kind: OpKind::Remember,
                note_id: NoteId::from(Ulid::from(901_u128)),
                object_key: oversized_key,
                cid: content_hash(b"oversized-key"),
                prev_op_hash: GENESIS_PREV,
            },
        );
        store.append("team", &bad).await?;

        let ops = store.read_all("team").await?;
        ensure_eq(&ops.len(), &1, "oversized object_key op is dropped")?;
        ensure_eq(
            &ops[0].op_id,
            &good.op_id,
            "honest op survives alongside dropped oversized-key op",
        )
    }

    #[tokio::test]
    async fn warm_cache_outage_guard_counts_orphaned_cached_ops_against_reached() -> TestResult {
        use std::sync::atomic::AtomicBool;

        // A blob wrapper that fails GET on a single designated key once armed.
        struct FailKeyBlob {
            inner: MemoryBlobStore,
            fail_key: String,
            armed: AtomicBool,
        }

        #[async_trait::async_trait]
        impl BlobStore for FailKeyBlob {
            async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), crate::MemError> {
                self.inner.put(key, bytes).await
            }
            async fn get(&self, key: &str) -> Result<Vec<u8>, crate::MemError> {
                if self.armed.load(std::sync::atomic::Ordering::Relaxed) && key == self.fail_key {
                    return Err(crate::MemError::Storage("injected GET failure".to_owned()));
                }
                self.inner.get(key).await
            }
            async fn list(&self, prefix: &str) -> Result<Vec<String>, crate::MemError> {
                self.inner.list(prefix).await
            }
            async fn delete(&self, key: &str) -> Result<(), crate::MemError> {
                self.inner.delete(key).await
            }
        }

        let s = signer(11)?;
        let mut prev = GENESIS_PREV;
        let mut ops = Vec::new();
        for i in 0_u64..6 {
            ops.push(chain(&s, &mut prev, i, u128::from(i + 1)));
        }
        let root_key = object_key("team", &ops[0]);
        let blob = Arc::new(FailKeyBlob {
            inner: MemoryBlobStore::default(),
            fail_key: root_key.clone(),
            armed: AtomicBool::new(false),
        });
        let store = OpLogStore::new(blob.clone());
        for op in &ops {
            store.append("team", op).await?;
        }
        // Warm the verified cache for all 6 ops.
        ensure_eq(&store.read_all("team").await?.len(), &6, "initial read")?;

        // Evict the genesis op from the cache and fail its GET: 5 ops are cache
        // hits, 0 fetched_ok, 1 failed GET, and 5 collateral orphans.
        // `lost = 1 + 5 = 6`, `reached = (5 + 0).saturating_sub(5) = 0`.
        // Before the precedence fix, `reached` evaluated to `5 + 0.saturating_sub(5) = 5`
        // (and with 100 ops + 1 root failure, `lost = 81 < reached = 100` bypassed the guard).
        store
            .verified_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&root_key);
        blob.armed.store(true, std::sync::atomic::Ordering::Relaxed);

        let result = store.read_all("team").await;
        ensure(
            matches!(result, Err(crate::MemError::Storage(_))),
            "systemic-outage guard must fire when a failed GET orphans a majority of cached ops",
        )
    }

    /// A canonical-shaped op-log key for `signer` that holds no op of theirs.
    fn planted_key(signer: &Sr25519Signer, lamport: u64, seq: u128) -> String {
        let mut prev = GENESIS_PREV;
        object_key("team", &chain(signer, &mut prev, lamport, seq))
    }

    #[tokio::test]
    async fn op_objects_are_fetched_under_the_op_size_cap() -> TestResult {
        let blob = Arc::new(FetchRecordingBlob::default());
        let store = OpLogStore::new(blob.clone());
        let s = signer(80)?;
        let mut prev = GENESIS_PREV;
        for i in 1..=3 {
            store
                .append("team", &chain(&s, &mut prev, i, u128::from(i) + 8000))
                .await?;
        }

        ensure_eq(&store.read_all("team").await?.len(), &3, "every op reads")?;
        let author = s.verifying_key();
        let _ = store.read_own_after("team", &author, None).await?;
        let _ = store.inspect_quarantine("team").await?;

        ensure(
            blob.plain_gets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty(),
            "no op-log reader may fetch an op object with the snapshot-sized `get`",
        )?;
        let capped = blob
            .capped_gets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        ensure(!capped.is_empty(), "the reads fetched op objects")?;
        ensure(
            capped
                .iter()
                .all(|(_, cap)| *cap == super::MAX_OP_OBJECT_BYTES),
            "every op object is fetched under the op cap",
        )
    }

    #[tokio::test]
    async fn an_honest_op_of_the_largest_shape_fits_well_under_the_op_cap() -> TestResult {
        // The largest field an honest op carries is `object_key`, which the read
        // path bounds at `MAX_OP_OBJECT_KEY_BYTES`; a control character is the
        // worst JSON expansion (six bytes per input byte).
        let s = signer(81)?;
        let op = Op::create_signed(
            &s,
            OpContent {
                op_id: Ulid::from(u128::MAX),
                lamport: u64::MAX,
                key_epoch: u64::MAX,
                kind: OpKind::Relate {
                    to: NoteId::from(Ulid::from(u128::MAX)),
                    rel: crate::LinkRel::Supersedes,
                },
                note_id: NoteId::from(Ulid::from(u128::MAX)),
                object_key: "\u{1}".repeat(super::MAX_OP_OBJECT_KEY_BYTES),
                cid: content_hash(b"largest"),
                prev_op_hash: GENESIS_PREV,
            },
        );
        let size = serde_json::to_vec(&op)?.len();
        ensure(
            size.saturating_mul(4) <= super::MAX_OP_OBJECT_BYTES,
            &format!("a {size}-byte honest op must leave at least 4x headroom under the cap"),
        )
    }

    #[tokio::test]
    async fn an_oversized_op_object_is_junk_and_cannot_trip_the_outage_guard() -> TestResult {
        // A member plants objects over the op cap under canonical-looking keys.
        // They are junk exactly like undecodable bytes: counting them as failed
        // GETs would let anyone with write access to the prefix make the
        // systemic-outage guard fail every teammate's read.
        let blob = Arc::new(FetchRecordingBlob::default());
        let store = OpLogStore::new(blob.clone());
        let honest = signer(82)?;
        let attacker = signer(83)?;
        let mut prev = GENESIS_PREV;
        store
            .append("team", &chain(&honest, &mut prev, 1, 8200))
            .await?;
        for seq in 0..3_u128 {
            let key = planted_key(&attacker, 2, 8300 + seq);
            blob.put(&key, b"{}".to_vec()).await?;
            blob.oversized
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(key);
        }

        let read = store.read_for_audit("team").await?;
        ensure_eq(&read.ops.len(), &1, "the honest op survives")?;
        ensure_eq(
            &read.malformed,
            &3,
            "each oversized object is counted as junk",
        )
    }

    #[tokio::test]
    async fn a_non_canonical_op_log_key_is_never_fetched() -> TestResult {
        let blob = Arc::new(FetchRecordingBlob::default());
        let store = OpLogStore::new(blob.clone());
        let s = signer(84)?;
        let mut prev = GENESIS_PREV;
        let op = chain(&s, &mut prev, 1, 8400);
        store.append("team", &op).await?;
        let junk_keys = [
            "team/_oplog/junk".to_owned(),
            format!("{}x", object_key("team", &op)),
            object_key("team", &op).replacen("_oplog/0", "_oplog/+", 1),
            object_key("team", &op)
                .to_uppercase()
                .replacen("TEAM/_OPLOG", "team/_oplog", 1),
            format!(
                "team/_oplog/nested/{}",
                &object_key("team", &op)["team/_oplog/".len()..]
            ),
        ];
        for key in &junk_keys {
            blob.put(key, serde_json::to_vec(&op)?).await?;
        }

        ensure_eq(
            &store.read_all("team").await?.len(),
            &1,
            "the op reads once",
        )?;
        let _ = store
            .read_own_after("team", &s.verifying_key(), None)
            .await?;
        let _ = store.inspect_quarantine("team").await?;
        let fetched = blob.fetched();
        for key in &junk_keys {
            ensure(
                !fetched.contains(key),
                &format!("a non-canonical key must be filtered before any GET: {key}"),
            )?;
        }
        Ok(())
    }

    proptest! {
        /// The key scheme's load-bearing invariant: lexicographic key order — the
        /// order the blob store lists keys in — must equal logical
        /// `(lamport, op_id)` order, so a read sees ops in Lamport order. The
        /// `{lamport:020}` fixed width is what makes the numeric field sort as a
        /// string; this asserts it across the full `u64` / ULID range.
        #[test]
        fn object_key_lexical_order_matches_logical_order(
            la in any::<u64>(),
            sa in any::<u128>(),
            lb in any::<u64>(),
            sb in any::<u128>(),
        ) {
            let s = signer(7).map_err(tce)?;
            let (mut pa, mut pb) = (GENESIS_PREV, GENESIS_PREV);
            let oa = chain(&s, &mut pa, la, sa);
            let ob = chain(&s, &mut pb, lb, sb);
            prop_assert_eq!(
                object_key("team", &oa).cmp(&object_key("team", &ob)),
                (la, oa.op_id).cmp(&(lb, ob.op_id)),
            );
        }
    }

    /// How many capped GETs `blob` has served for `key`.
    fn capped_gets_of(blob: &FetchRecordingBlob, key: &str) -> usize {
        blob.capped_gets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(got, _)| got == key)
            .count()
    }

    #[tokio::test]
    async fn canonical_junk_is_fetched_once_and_still_counted_on_every_read() -> TestResult {
        let blob = Arc::new(FetchRecordingBlob::default());
        let store = OpLogStore::new(blob.clone());
        let honest = signer(85)?;
        let attacker = signer(86)?;
        let mut prev = GENESIS_PREV;
        store
            .append("team", &chain(&honest, &mut prev, 1, 8500))
            .await?;
        let undecodable = planted_key(&attacker, 2, 8600);
        blob.put(&undecodable, b"junk".to_vec()).await?;
        // A decodable op whose signature does not verify.
        let mut scratch = GENESIS_PREV;
        let mut forged = chain(&attacker, &mut scratch, 3, 8601);
        forged.lamport = 4;
        let unverifiable = object_key("team", &forged);
        blob.put(&unverifiable, serde_json::to_vec(&forged)?)
            .await?;

        for round in 0..3 {
            let read = store.read_for_audit("team").await?;
            ensure_eq(&read.ops.len(), &1, "the honest op is served")?;
            ensure_eq(
                &read.malformed,
                &1,
                &format!("round {round}: the undecodable object is counted every read"),
            )?;
        }
        ensure_eq(
            &capped_gets_of(&blob, &undecodable),
            &1,
            "an undecodable canonical object is fetched once",
        )?;
        ensure_eq(
            &capped_gets_of(&blob, &unverifiable),
            &1,
            "an op that fails verification is fetched once",
        )
    }

    #[tokio::test]
    async fn a_junk_verdict_never_hides_a_valid_op() -> TestResult {
        let blob = Arc::new(FetchRecordingBlob::default());
        let writer = OpLogStore::new(blob.clone());
        let reader = OpLogStore::new(blob.clone());
        let s = signer(87)?;
        let mut prev = GENESIS_PREV;
        let first = chain(&s, &mut prev, 1, 8700);
        let second = chain(&s, &mut prev, 2, 8701);
        let third = chain(&s, &mut prev, 3, 8702);
        writer.append("team", &first).await?;

        // The writer's own append replaces a verdict it holds for that key.
        let own = object_key("team", &second);
        blob.put(&own, b"junk".to_vec()).await?;
        ensure_eq(&writer.read_all("team").await?.len(), &1, "junk is junk")?;
        writer.append("team", &second).await?;
        ensure_eq(
            &writer.read_all("team").await?.len(),
            &2,
            "the writer serves the op it wrote over junk at once",
        )?;

        // A key that leaves the listing loses its verdict.
        let relisted = object_key("team", &third);
        blob.put(&relisted, b"junk".to_vec()).await?;
        ensure_eq(&reader.read_all("team").await?.len(), &2, "junk is junk")?;
        blob.delete(&relisted).await?;
        ensure_eq(&reader.read_all("team").await?.len(), &2, "the key is gone")?;
        blob.put(&relisted, serde_json::to_vec(&third)?).await?;
        ensure_eq(
            &reader.read_all("team").await?.len(),
            &3,
            "a key relisted after it vanished is fetched again",
        )?;

        // Another process overwrites a junk key in place: the verdict expires.
        let other = OpLogStore::new(blob.clone());
        blob.put(&relisted, b"junk".to_vec()).await?;
        ensure_eq(&other.read_all("team").await?.len(), &2, "junk is junk")?;
        blob.put(&relisted, serde_json::to_vec(&third)?).await?;
        other.age_junk_verdicts_for_test(super::JUNK_VERDICT_TTL);
        ensure_eq(
            &other.read_all("team").await?.len(),
            &3,
            "an expired verdict is fetched again",
        )
    }
}
