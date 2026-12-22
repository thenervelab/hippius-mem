//! Op-log replay (`sync`, `sync_incremental`), index checkpoint restore/save,
//! and bounded-staleness auto-refresh probes (`refresh_if_stale`, `refresh_now`).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use futures_util::StreamExt;

use crate::crypto::{content_hash, open};
use crate::domain::{Blake3Hash, Note, NoteId, Ss58};
use crate::error::{IntegrityFailure, MemError};
use crate::identity::TeamManifest;
use crate::index::IndexRecord;
use crate::objkey::parse_object_key;
use crate::oplog::{
    ConvergedState, GENESIS_PREV, NotePointer, OpKind, ResealPolicy, VerifiedHeads, VerifiedOps,
    converge, converge_with, lamport_tip, read_heads,
};

use super::checkpoint_cache::Persist;
use super::crud::{
    bound_claimed_date, bound_index_fields, note_matches_object, within_index_bounds,
};
use super::snapshot::{
    FetchedSnapshot, IndexSnapshot, SealedRecord, fetch_newest_snapshot, open_record,
    prune_old_snapshots, seal_record, seal_snapshot, snapshot_prefix, usable_snapshot_keys,
};
use super::{MemoryStore, OpClock};

/// How long a [`MemoryStore::refresh_if_stale`] check stays valid before the next
/// read re-probes the shared op-log. A read within this window trusts the index
/// as fresh-enough, so a burst of recalls costs at most one probe.
const AUTO_REFRESH_WINDOW: Duration = Duration::from_secs(20);

/// How long [`MemoryStore::refresh_if_stale`] may go on the cheap heads probe alone
/// before it also re-counts the op-log.
///
/// Publishing a head is best-effort: a writer whose head PUT failed leaves a new
/// op the heads cannot show. The full count (one LIST of every op key, seconds on
/// a large team) catches it, so this bounds how long such a write can stay
/// unnoticed without paying that LIST on every probe.
///
/// This is the worst-case delay before a teammate's write appears whenever its
/// head reads back unchanged although new ops exist: a head PUT that failed (it
/// is best-effort and only warns), a gateway serving the overwritten head stale,
/// two machines under one identity racing the head PUT back to an older tip, or
/// a writer that publishes no head at all (every released version publishes
/// one; `hippius-mem profile` reports any op-log author without a head). In the
/// normal case a write moves its author's head and is picked up on the next
/// probe, as with the old count.
const FULL_COUNT_INTERVAL: Duration = Duration::from_mins(5);

/// Max note blobs decoded from the bucket at once during an index rebuild.
///
/// A cold rebuild decodes one blob per live note; doing so serially made startup
/// scale linearly with the note count against remote S3 latency. This bounds the
/// in-flight blob GETs (bounded fan-out to avoid opening unbounded concurrent requests) so
/// a large team memory cannot open thousands of simultaneous connections, while
/// still overlapping the round-trips the serial loop paid one at a time.
///
/// Matched to the op-log store's `OPLOG_FETCH_CONCURRENCY`: the same high-latency
/// gateway bounds both, and the checkpoint fast path already spares most syncs
/// this decode entirely (only a cold rebuild or the tail hits it). The blobs are
/// ciphertext, decrypted in-process, so the fan-out never widens what the gateway
/// sees in cleartext.
const NOTE_DECODE_CONCURRENCY: usize = 64;

/// Lamport growth past a checkpoint's baseline that triggers writing a fresh one
/// in [`MemoryStore::sync`].
///
/// Once a checkpoint exists, syncs take the incremental fast path and never
/// advance it, so the tail a future cold restore must decode grows by one per
/// write forever. Rewriting the checkpoint when the tail passes this many ops
/// bounds that cold-restore decode to `< SNAPSHOT_REFRESH_LAMPORT_GAP` blobs,
/// while keeping the checkpoint write itself infrequent (not once per sync).
const SNAPSHOT_REFRESH_LAMPORT_GAP: u64 = 64;

/// How many times [`MemoryStore::sync`] re-reads the log after a concurrent
/// local write invalidated an authoritative install. After this it applies
/// monotonically (the `is_stale_rollback` gate) rather than spinning.
const AUTHORITATIVE_INSTALL_ATTEMPTS: u32 = 3;

/// Bookkeeping for [`MemoryStore::refresh_if_stale`]: when the op-log was last
/// probed and how many op objects it held at the last sync.
///
/// `last_check` is a monotonic [`Instant`], not a wall-clock millis: the window
/// is a *duration since the last probe*, and only `Instant` is immune to a system
/// clock stepping backwards (which would otherwise read as "still fresh" and stall
/// auto-refresh for the session). Both fields are `None` until the first probe, so
/// a session's first read always syncs — exactly when freshness matters most.
///
/// Two proxies for "a teammate has written since we synced". The signed heads
/// (one small object per author, rewritten on every write) are the cheap one and
/// are read on every probe. The op-object count (see
/// [`OpLogStore::op_object_count`](crate::OpLogStore::op_object_count)) LISTs every op key, so it runs only every
/// [`FULL_COUNT_INTERVAL`], or when the heads cannot be read, as the backstop for
/// a head that failed to publish.
#[derive(Default)]
pub(super) struct AutoRefreshState {
    /// The monotonic instant of the last probe, or `None` (never probed).
    last_check: Option<Instant>,
    /// Op-object count observed at the last sync, or `None` before the first.
    synced_op_count: Option<usize>,
    /// When the op-object count was last taken, or `None` (never).
    last_full_count: Option<Instant>,
    /// The heads observed at the last sync, or `None` (never read, or unreadable).
    synced_heads: Option<HeadsMark>,
    /// When an unreadable-heads warning was last logged (see
    /// `MemoryStore::note_heads_unreadable`).
    last_heads_warning: Option<Instant>,
}

/// Every author's signed head as `(author key, lamport, tip)`, sorted, so two
/// reads compare equal exactly when no author's published tip moved.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HeadsMark(Vec<(String, u64, Blake3Hash)>);

impl HeadsMark {
    fn of(heads: &VerifiedHeads) -> Self {
        let mut tips: Vec<(String, u64, Blake3Hash)> = heads
            .iter()
            .map(|head| (head.author_key.to_hex(), head.lamport, head.tip_hash))
            .collect();
        // One head per author key (`read_heads` keys objects by it), so the key
        // alone orders the set totally.
        tips.sort_by(|left, right| left.0.cmp(&right.0));
        Self(tips)
    }
}

/// The recorded state a probe compares against, copied out of the lock.
struct ProbeBaseline {
    count: Option<usize>,
    last_full_count: Option<Instant>,
    heads: Option<HeadsMark>,
}

impl ProbeBaseline {
    fn of(state: &AutoRefreshState) -> Self {
        Self {
            count: state.synced_op_count,
            last_full_count: state.last_full_count,
            heads: state.synced_heads.clone(),
        }
    }
}

/// What one freshness probe observed. `count` is `Some` only when the op keys
/// were actually counted.
struct Probe {
    changed: bool,
    heads: Option<HeadsMark>,
    count: Option<usize>,
}

/// What this process knows about embedding vectors beyond the index itself.
///
/// A checkpoint is sealed with the team key but not signed, so any member can
/// write one, and nothing ties a persisted vector to its summary. A vector
/// taken from a checkpoint is therefore good enough to rank with, but not to
/// copy forward as if this process had computed it: a full rebuild and the
/// `snapshot` command embed those notes again, which is what clears a wrong
/// vector out of the index and out of the next checkpoint.
///
/// Not durable: a restart starts empty and restores from a checkpoint, so every
/// vector is then checkpoint-derived again.
#[derive(Default)]
pub(super) struct VectorLedger {
    /// Notes whose indexed vector may have come from a checkpoint.
    ///
    /// Kept on the safe side: an id can stay here after its vector was replaced
    /// by one embedded locally (a local write, or a rebuild that did not install
    /// authoritatively), which costs one needless embed at the next full
    /// rebuild. It is never dropped while the checkpoint vector is still there.
    restored: BTreeSet<NoteId>,
    /// Vectors a sync pass computed or trusted but did not install, because this
    /// process wrote during it, the embedder failed, or the pass was cancelled.
    /// Keyed by note, with the summary they belong to. The retry uses them
    /// instead of embedding the same text again.
    ///
    /// Emptied once a pass installs, and pruned to the live notes before each
    /// one, so it does not keep the summary of a redacted note.
    pub(super) carried: BTreeMap<NoteId, (String, Vec<f32>)>,
    /// The Lamport tip of an unstamped checkpoint this process tried and failed
    /// to replace (a refused write), so it does not seal the whole index again
    /// on every sync while that checkpoint stays the newest.
    replace_refused: Option<u64>,
}

/// Which path [`MemoryStore::sync_incremental`] actually took, so [`MemoryStore::sync`]
/// knows whether the restored checkpoint was usable or had to be discarded.
///
/// A modelled outcome rather than a bare `usize` + `bool`: the two cases drive
/// different checkpoint bookkeeping, and a discarded (stale/poisoned) checkpoint
/// MUST be rewritten or it forces a full rebuild on every subsequent sync.
pub(super) enum IncrementalOutcome {
    /// The snapshot was valid: its attested records were restored, and the
    /// rest of the live set (its claims, what it omitted, the tail) decoded.
    /// Carries the live count.
    Incremental(usize),
    /// The snapshot was stale or poisoned, so a full rebuild replaced it. Carries
    /// the live count; `sync` overwrites the checkpoint so the bad one stops
    /// forcing a rebuild every time.
    FellBackToFull(usize),
    /// This author's write stamp moved during the unlocked decode; `sync` retries
    /// from a fresh `read_and_filter` rather than installing a stale view.
    StampChanged,
}

/// This author's own chain head, captured before an unlocked op-log read so
/// [`MemoryStore::sync`] can tell a concurrent local write from a still-valid
/// view.
///
/// Compared on `(hash, lamport)` of THIS author's last op — never
/// [`OpClock::lamport_tip`], which also absorbs teammates and would spuriously
/// retry (or, worse, treat a teammate's write as "our" stamp and skip a retry
/// we needed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OwnWriteStamp {
    pub(super) hash: Blake3Hash,
    pub(super) lamport: u64,
}

impl OwnWriteStamp {
    fn of(clock: &OpClock) -> Self {
        Self {
            hash: clock.my_last_hash,
            lamport: clock.my_last_lamport,
        }
    }
}

/// What [`MemoryStore::read_filtered`] hands a sync pass: the member-filtered
/// view, `retain`'s baseline, and the stamp an authoritative install must still
/// see at install time.
struct FilteredRead {
    members_view: VerifiedOps,
    retain_baseline: u64,
    install_stamp: OwnWriteStamp,
    own_view: OwnView,
    /// The member view's redactions, with every version the verified log
    /// names for them (see [`RedactedVersions`]).
    redacted_versions: RedactedVersions,
}

/// The notes a `Redact` in the member view redacts, and every object key a
/// verified op names for them, read before the membership filter.
///
/// Only the member view decides which notes are redacted: a `Redact` signed
/// by a key the current manifest does not list counts for nothing, here as in
/// convergence, because a removed member can still append, backdate and fork
/// ops in the bucket. The versions are wider: a version written by a member
/// since removed is filtered out of the member view, but its bytes may sit in
/// this machine's cache all the same, and the redaction must evict them.
#[derive(Debug, Default)]
struct RedactedVersions {
    /// The redacted notes.
    notes: BTreeSet<NoteId>,
    /// `(note, object key)` for every version a verified op names for them.
    versions: Vec<(NoteId, String)>,
}

/// Whether the view contains every op this process has written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OwnView {
    /// The view holds this author's cached chain head. `my_view_tip` is the
    /// effective value of this author's newest op in it, or `None` when this
    /// author's own chain is quarantined (see `read_filtered`).
    Complete {
        /// This author's newest effective value in the view.
        my_view_tip: Option<u64>,
    },
    /// This author's cached chain head is missing from the view: an
    /// eventually-consistent LIST lagged behind a write this process already
    /// acknowledged. The newest own op the view does contain is at
    /// `my_view_tip`; everything this author indexed above it is newer than the
    /// view and must survive the install.
    Lagging {
        /// This author's newest effective value in the view.
        my_view_tip: u64,
    },
}

/// Which install a sync pass attempts; see [`IndexApply`].
#[derive(Clone, Copy, Debug)]
pub(super) enum InstallMode {
    /// Replace the index from the view, unless this author wrote meanwhile.
    Authoritative,
    /// The fallback after every authoritative attempt saw a write land.
    Monotonic,
}

/// How a sync pass over a view this author sees as `own_view` installs it in
/// `mode`.
///
/// The monotonic fallback over a complete view keeps this author's notes
/// above its view tip, as [`IndexApply::Lagging`] does: that fallback runs
/// because this author kept writing during the passes, and a write that lands
/// after the read can mint at or below `retain`'s baseline (its value is
/// clamped to its parent plus `MAX_LAMPORT_GAP` right after a member raised the
/// clock, the baseline was taken before a sync that lowered the clock, or a
/// teammate's op that landed during the read raised the members-view tip), so
/// `retain`'s `lamport > baseline` test alone would prune it. This author's
/// effective values strictly increase along its chain, so an own note indexed
/// above the view tip comes from an op the view does not hold, and an own
/// note whose op is in the view is at or below it and is pruned as before.
/// With this author's chain quarantined (`my_view_tip: None`) a missing op is
/// permanent rather than lag, so that pass stays plainly monotonic.
pub(super) fn index_apply(
    own_view: OwnView,
    mode: InstallMode,
    install_stamp: OwnWriteStamp,
) -> IndexApply {
    match (own_view, mode) {
        (OwnView::Lagging { my_view_tip }, _)
        | (
            OwnView::Complete {
                my_view_tip: Some(my_view_tip),
            },
            InstallMode::Monotonic,
        ) => IndexApply::Lagging { my_view_tip },
        (OwnView::Complete { .. }, InstallMode::Authoritative) => {
            IndexApply::Authoritative(install_stamp)
        }
        (OwnView::Complete { my_view_tip: None }, InstallMode::Monotonic) => IndexApply::Monotonic,
    }
}

/// How a rebuilt live set is installed into the index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IndexApply {
    /// Skip the stale-rollback gate if this stamp still matches at install time.
    Authoritative(OwnWriteStamp),
    /// Always lamport-monotonic ([`MemoryIndex::upsert_batch`](crate::MemoryIndex::upsert_batch)), so a concurrent
    /// `commit_edit` cannot be rolled back. Used by tests (`replay_full`) and
    /// by the exhausted-retry fallback only while this author's own chain is
    /// quarantined; otherwise that fallback uses [`IndexApply::Lagging`] (see
    /// [`index_apply`]).
    Monotonic,
    /// The view is missing this author's own acknowledged writes
    /// ([`OwnView::Lagging`]), or may be: the exhausted-retry fallback over a
    /// complete view, which runs because this author kept writing while the
    /// passes ran (see [`index_apply`]). Neither other mode is safe then: `retain` would
    /// prune a hidden `remember` (its lamport sits under the baseline, which
    /// `pre_fetch_tip` already raised past it), and an authoritative install
    /// would roll a hidden `edit` back. So `retain` also keeps this author's
    /// indexed notes above `my_view_tip`, and the install is monotonic. The
    /// next sync whose LIST has caught up converges normally.
    ///
    /// Deliberately conservative for that one sync: an own-authored note above
    /// `my_view_tip` also survives a removal the view does show (say a
    /// teammate's `forget` of it), and a legitimate index downgrade waits. Both
    /// converge on the next complete sync; losing an acknowledged write would not.
    /// No checkpoint is written from such a pass. Never used when this
    /// author's own chain is quarantined, where a missing head is permanent
    /// rather than lag (see `read_filtered`).
    Lagging {
        /// This author's newest effective value in the view.
        my_view_tip: u64,
    },
}

impl MemoryStore {
    /// For a pending member (empty key ring, keyless identity set): load the
    /// keys the founder has since wrapped to it and, when that filled the
    /// ring, sync. A newly written wrap is not an op, so the op-count probe
    /// the refresh paths use would otherwise skip the sync that makes the
    /// team's notes readable. Returns whether it synced.
    async fn sync_if_keys_just_loaded(&self) -> Result<bool, MemError> {
        if !self.awaiting_provision() {
            return Ok(false);
        }
        self.load_wrapped_keys_if_empty().await?;
        if self.awaiting_provision() {
            return Ok(false);
        }
        self.sync().await?;
        Ok(true)
    }

    /// Replay the shared op-log into the local index, restoring the latest index
    /// snapshot when one exists and tailing only the newer ops. Returns the number
    /// of live (non-tombstoned) notes indexed.
    ///
    /// The signed, hash-chained op-log — not a raw bucket listing — is the source
    /// of truth, so a machine joining a team replays it to discover everything
    /// teammates have written, including tombstones (a forgotten note is *removed*
    /// from the index, not merely absent).
    ///
    /// `sync` is **authoritative**: it prunes the index down to exactly the
    /// currently-live converged set via [`crate::index::MemoryIndex::retain`], so
    /// it works on a long-lived (warm) index, not only a cold rebuild. A note no
    /// longer live — a removed member's note, or one whose content op no longer
    /// survives convergence — is dropped on the next `sync`. `sync` is
    /// single-flighted on this process via `sync_gate`, held for
    /// this whole method: no two rebuilds interleave, which is what closes the
    /// same-process concurrent-sync watermark-drop residual — see
    /// [`crate::index::MemoryIndex::retain`]'s doc for the mechanism this
    /// closes. (Two DIFFERENT processes racing `sync` are unaffected by this
    /// in-process gate — each has its own index and its own `removed` watermark
    /// map, so there is no shared state for a cross-process interleaving to
    /// corrupt in the first place.)
    ///
    /// # Incremental restore
    ///
    /// When [`load_latest_snapshot`](super::load_latest_snapshot) finds a checkpoint, `sync` restores its
    /// pre-decoded records and converges only the ops newer than the snapshot's
    /// baseline Lamport, decoding blobs for the notes the tail touched and for
    /// the records this process cannot yet vouch for, which on its first sync is
    /// all of them (the incremental restore path; see `DecodedLedger`); with no
    /// snapshot it falls back to a full replay.
    /// Either way the op-log is read and verified in full first — a hash chain can
    /// only be checked from its genesis root — so the snapshot saves note-blob
    /// decodes, not op-log reads. The restore is sound only while the snapshot
    /// still reflects every op at or below its baseline; a late/out-of-order op or
    /// a membership change is detected and forces a full rebuild (see the
    /// incremental restore path's correctness argument).
    ///
    /// # Resilience
    ///
    /// A *data* fault on one note — its blob fails to fetch, decrypt, or parse —
    /// is logged via `tracing::warn!` and skipped, so one corrupt or foreign blob
    /// never blinds the machine to the rest of the team's memory. A `read_all`
    /// failure (no verified log to replay from) and an `index.upsert`/`remove`
    /// fault both propagate: failing fast is correct when the systemic machinery
    /// is broken.
    ///
    /// # Errors
    ///
    /// Whatever [`OpLogStore::read_all`](crate::OpLogStore::read_all), [`load_manifest`](crate::load_manifest), or
    /// [`load_latest_snapshot`](super::load_latest_snapshot) report (storage, deserialization, or a
    /// signature/chain violation), or whatever the index reports on upsert/remove.
    /// Per-note data faults are logged + skipped, not returned.
    pub async fn sync(&self) -> Result<usize, MemError> {
        #[cfg(test)]
        self.syncs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // A member with no configured key loads the wraps addressed to it
        // first, so a sync after the founder provisions it reads the team.
        self.load_wrapped_keys_if_empty().await?;
        // Single-flight the whole rebuild: held from before `read_and_filter`
        // through `replay_full`/`sync_incremental` (and the checkpoint write that
        // follows), so a second concurrent `sync` on this process queues here
        // instead of interleaving its own `retain`/`upsert` with this one's — the
        // exact interleaving that let a fresher sync's `retain` drop a removal
        // watermark a staler sync's `apply_record` still needed. Acquired FIRST,
        // before `self.writer` is ever touched (deep inside `read_and_filter`),
        // and never taken by a writer that holds `self.writer` (an edit with a
        // precondition calls this only after releasing both writer locks), so
        // lock order is strictly `sync_gate` -> `writer`, one direction only, and
        // a slow sync never blocks a write that holds the writer lock. See
        // `sync_gate`'s field doc for the full ordering argument.
        let _gate = self.sync_gate.lock().await;
        // Read before the op-log, so every op recorded under this revision was
        // appended before the read below lists it.
        let tip_revision = self.writer_lock.as_ref().and_then(|lock| lock.revision());
        let indexed = self.sync_under_gate().await?;
        *self
            .synced_tip_revision
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = tip_revision;
        Ok(indexed)
    }

    /// [`sync`](Self::sync)'s rebuild, run with `sync_gate` held.
    async fn sync_under_gate(&self) -> Result<usize, MemError> {
        for attempt in 0..AUTHORITATIVE_INSTALL_ATTEMPTS {
            if let Some(indexed) = self.sync_pass(InstallMode::Authoritative).await? {
                return Ok(indexed);
            }
            tracing::debug!(
                attempt,
                "sync writer stamp changed during rebuild; retrying"
            );
        }
        tracing::warn!(
            attempts = AUTHORITATIVE_INSTALL_ATTEMPTS,
            "sync exhausted authoritative install retries; applying monotonically"
        );
        match self.sync_pass(InstallMode::Monotonic).await? {
            Some(indexed) => Ok(indexed),
            None => Err(MemError::Storage(
                "monotonic index install skipped unexpectedly".to_owned(),
            )),
        }
    }

    /// One read + rebuild + optional checkpoint write. Returns `None` when an
    /// authoritative install saw the writer stamp move (caller retries).
    async fn sync_pass(&self, mode: InstallMode) -> Result<Option<usize>, MemError> {
        let t_read = std::time::Instant::now();
        let FilteredRead {
            members_view,
            retain_baseline: baseline_lamport,
            install_stamp,
            own_view,
            redacted_versions,
        } = self.read_filtered().await?;
        let apply = index_apply(own_view, mode, install_stamp);
        let read_ms = t_read.elapsed().as_millis();
        // Capture the convergence tip before `members_view` is consumed below: it is
        // the checkpoint baseline written after the rebuild and the yardstick for
        // deciding whether the existing checkpoint's tail has grown stale.
        let last_lamport = lamport_tip(&members_view);
        // `baseline_lamport` (threaded through `replay_full`/`sync_incremental`
        // below as `retain`'s guard baseline) is `read_and_filter`'s SECOND return
        // value, NOT `last_lamport` above and NOT a fresh re-read of
        // `self.writer.lock().await.lamport_tip` here — a removed member's note
        // can sit at a lamport ABOVE the member-filtered `last_lamport`, so that
        // one is unsafe as a baseline (see `sync_prunes_removed_member_note_
        // without_rebuild`); and re-reading the writer clock's `lamport_tip` AFTER
        // `read_and_filter` returns is ALSO unsafe, because `read_and_filter`'s own
        // manifest-load tail runs several `.await`s (`load_manifest`,
        // `load_verified_marker`, the marker `store`) after releasing the writer
        // lock — a `remember` landing in THAT window would advance the clock to
        // its own lamport before this line could re-read it, so the "baseline"
        // would already include it and `retain` would prune it anyway (`lamport <=
        // baseline` reads true), even though `members_view` above never saw it.
        // `read_and_filter` captures this value atomically, under the SAME
        // writer-lock guard as the clock re-seed, before any of that tail runs —
        // see its own doc for the full reasoning.
        let redacted = self.purge_redacted_from_cache(&redacted_versions).await;
        let snapshot = self
            .load_checkpoint_with(Persist::MemoryAndDisk, &redacted, last_lamport)
            .await?;
        let t_rebuild = std::time::Instant::now();
        // The tip of an unstamped checkpoint this pass is replacing, if any.
        let mut replacing = None;
        let outcome = match snapshot {
            Some(snapshot) => {
                let restored_baseline = snapshot.last_lamport;
                let replace_unstamped = self.replaces_unstamped(&snapshot, last_lamport);
                let already_verified = self.is_verified_snapshot(&snapshot);
                match self
                    .sync_incremental_inner(
                        &snapshot,
                        already_verified,
                        members_view,
                        baseline_lamport,
                        apply,
                    )
                    .await?
                {
                    (IncrementalOutcome::Incremental(indexed), clean) => {
                        if clean {
                            self.mark_verified_snapshot(&snapshot);
                        }
                        replacing = replace_unstamped.then_some(restored_baseline);
                        let baseline = (!replace_unstamped).then_some(restored_baseline);
                        Some((indexed, baseline, "incremental"))
                    }
                    (IncrementalOutcome::FellBackToFull(indexed), _) => {
                        Some((indexed, None, "incremental->full"))
                    }
                    (IncrementalOutcome::StampChanged, _) => None,
                }
            }
            None => self
                .rebuild_full(members_view, baseline_lamport, apply)
                .await?
                .map(|indexed| (indexed, None, "full")),
        };
        let Some((indexed, baseline, path)) = outcome else {
            return Ok(None);
        };
        tracing::debug!(
            path,
            read_ms,
            rebuild_ms = t_rebuild.elapsed().as_millis(),
            indexed,
            "sync phase timing"
        );
        // A lagging view is known to be incomplete, so it must not become the
        // checkpoint other machines restore from; the next complete sync writes one.
        // Nor does a pass that kept own notes the view lacks (the monotonic
        // fallback): one of them can sit at or below the checkpoint's tip.
        if !matches!(apply, IndexApply::Lagging { .. }) {
            let written = self.maybe_persist_checkpoint(baseline, last_lamport).await;
            if !written && replacing.is_some() {
                self.vectors().replace_refused = replacing;
            }
        }
        Ok(Some(indexed))
    }

    /// Load the newest index checkpoint this store can open: the one [`sync`]
    /// restores from, through the same checkpoint cache. Sealed under the CURRENT
    /// epoch's key, so a store missing that key (not yet provisioned past a
    /// rotation) gets `None` and full-replays, exactly as `sync` does. Public so a
    /// measurement (`hippius-mem profile`) times the path `sync` takes rather than
    /// a hand-rolled copy that could pick a different key or skip the cache.
    ///
    /// Unlike `sync`, this caller does not know which notes are redacted, so it
    /// never writes the checkpoint to disk: a load that misses the cache keeps
    /// the download in memory only.
    ///
    /// [`sync`]: Self::sync
    ///
    /// # Errors
    ///
    /// Whatever [`load_latest_snapshot`](super::load_latest_snapshot) reports for a systemic backend fault.
    pub async fn load_checkpoint(&self) -> Result<Option<Arc<IndexSnapshot>>, MemError> {
        self.load_checkpoint_with(Persist::MemoryOnly, &BTreeSet::new(), u64::MAX)
            .await
    }

    /// [`load_checkpoint`](Self::load_checkpoint) for `sync`, which knows the
    /// `redacted` note ids: a checkpoint still carrying one of them is kept in
    /// memory only and any disk copy is deleted (see `checkpoint_cache`'s
    /// "Redaction"); any other download is written to disk when `persist` allows.
    ///
    /// Only checkpoints at or below `newest_allowed` are considered: `sync`
    /// passes the effective tip of the member view it just verified, since a
    /// checkpoint claiming more covers ops this machine has not seen (see
    /// [`usable_snapshot_keys`](super::snapshot::usable_snapshot_keys)). One
    /// keyed near `u64::MAX` (written by a build whose clock an op at
    /// `u64::MAX` had saturated, or planted) would otherwise stay "newest" for
    /// ever, fail the incremental safety valve on every sync and send each one
    /// to a full rebuild. A teammate's honest checkpoint above a lagging view
    /// is skipped for this sync only, which costs the fast path and nothing
    /// else.
    async fn load_checkpoint_with(
        &self,
        persist: Persist,
        redacted: &BTreeSet<NoteId>,
        newest_allowed: u64,
    ) -> Result<Option<Arc<IndexSnapshot>>, MemError> {
        let epoch = self.current_epoch();
        let Ok(key) = self.key_for_epoch(epoch) else {
            return Ok(None);
        };
        // Always LIST (a handful of keys) so a newer checkpoint is never missed;
        // only the multi-MiB GET is what the cache saves. Keyed by the NEWEST
        // listed key, the one the bucket path would try first.
        let keys = usable_snapshot_keys(
            &self.team,
            self.blob.list(&snapshot_prefix(&self.team)).await?,
            newest_allowed,
        );
        let keys = self.checkpoints.without_unopenable(keys, epoch);
        let cached = match keys.last() {
            Some(newest) => self.checkpoints.get(newest, epoch, &key, &self.team).await,
            None => None,
        };
        // The cache answers by key alone, and a stamped replacement of an
        // unstamped checkpoint is written under the SAME key when the tip has not
        // moved. So a cached unstamped copy may be stale: fetch the bucket's
        // rather than embed the corpus for vectors that are already there.
        if let Some(snapshot) = cached.filter(|snapshot| snapshot.vector_space.is_some()) {
            if holds_any(&snapshot, redacted) {
                self.checkpoints.drop_disk_copy().await;
            }
            return Ok(Some(snapshot));
        }

        let (fetched, unopenable) =
            fetch_newest_snapshot(self.blob.as_ref(), &key, &self.team, &keys).await?;
        self.checkpoints.mark_unopenable(unopenable, epoch);
        let Some(fetched) = fetched else {
            return Ok(None);
        };
        let persist = if holds_any(&fetched.snapshot, redacted) {
            Persist::MemoryOnly
        } else {
            persist
        };
        Ok(Some(self.keep_checkpoint(fetched, epoch, persist).await))
    }

    /// [`CheckpointCache::keep`](super::checkpoint_cache::CheckpointCache::keep),
    /// asking the live index for redactions: one can land after this pass read the
    /// op-log or captured the records it checkpoints.
    async fn keep_checkpoint(
        &self,
        fetched: FetchedSnapshot,
        epoch: u64,
        persist: Persist,
    ) -> Arc<IndexSnapshot> {
        self.checkpoints
            .keep(fetched, epoch, persist, |snapshot| {
                snapshot
                    .records
                    .iter()
                    .any(|record| self.index.is_redacted(record.note_id).unwrap_or(true))
            })
            .await
    }

    /// Persist a checkpoint so the NEXT cold sync takes the incremental fast path
    /// instead of re-reading and re-decoding the whole op-log. Best-effort: the
    /// index is already rebuilt and the op-log is the source of truth, so a
    /// checkpoint-write failure only costs the next sync its fast path.
    ///
    /// Returns `false` only when a write was attempted and failed.
    ///
    /// Writes nothing while the index lacks a note for want of its epoch key
    /// (`keyless`): checkpoint keys name only the Lamport tip, which such a
    /// process shares with the team, so its checkpoint would replace the team's
    /// complete one at the same key, sealed under a key the team may not use
    /// any more.
    pub(super) async fn maybe_persist_checkpoint(
        &self,
        baseline: Option<u64>,
        last_lamport: u64,
    ) -> bool {
        let checkpoint_stale = baseline
            .is_none_or(|base| last_lamport.saturating_sub(base) >= SNAPSHOT_REFRESH_LAMPORT_GAP);
        let incomplete = !self
            .keyless
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        if !checkpoint_stale || incomplete {
            return true;
        }
        match self.index.all_records() {
            Ok(records) => {
                // Persist ONLY records at or below the baseline the checkpoint
                // will claim. A `remember`/`edit` can land between
                // `read_and_filter` (which fixed `last_lamport`) and this read,
                // leaving the index with a note at `lamport > last_lamport`;
                // sealing it into a checkpoint stamped `last_lamport` poisons the
                // fast path — a later `sync_incremental` re-converges the base
                // (ops with `lamport <= baseline`), cannot find that note at its
                // recorded lamport, and full-rebuilds on EVERY sync. The filter
                // keeps the checkpoint exactly `converge(ops with lamport <=
                // last_lamport)`; the just-landed op is picked up as tail on the
                // next sync once it is visible in the log.
                let records: Vec<IndexRecord> = records
                    .into_iter()
                    .filter(|record| record.lamport <= last_lamport)
                    .collect();
                if let Err(err) = self.persist_snapshot(records, last_lamport).await {
                    tracing::warn!(
                        team = %self.team,
                        error = %err,
                        "failed to persist index checkpoint; the next sync will full-replay"
                    );
                    return false;
                }
                true
            }
            Err(err) => {
                tracing::warn!(
                    team = %self.team,
                    error = %err,
                    "could not read the index to checkpoint it; the next sync will full-replay"
                );
                false
            }
        }
    }

    /// Drop the local cache copy of every note the shared log now redacts and that
    /// this machine still has indexed — the point a teammate's `Redact` takes
    /// effect here.
    ///
    /// [`redact`](Self::redact) scrubs the ciphertext from the shared bucket and,
    /// on the issuing machine, evicts its own cache via `scrub_note_versions`' deletes. But
    /// a *teammate* that had synced the note keeps the sealed body in its local
    /// read-through cache; that body is decryptable by any team-key holder, so
    /// without this it would outlive the redaction on every machine except the
    /// issuer — defeating the point of `redact`. [`BlobStore::delete`](super::BlobStore::delete) evicts the
    /// local cache before (and independent of) the backend delete (see
    /// [`CachingBlobStore`](super::CachingBlobStore)), so this reclaims the cached bytes even for a
    /// read-only member whose remote delete is refused; the backend delete itself
    /// is idempotent and harmlessly re-reaps any straggler the issuer missed.
    ///
    /// Gated on the note still being indexed here so it fires at most once per
    /// machine: the issuer already unindexed it, and a later sync finds it gone
    /// from the index and skips it (no per-sync re-delete). A note this machine
    /// never indexed was never cached either, so skipping it loses nothing.
    ///
    /// Best-effort by contract: a delete failure only leaves a straggler the
    /// issuer's own scrub already targeted, and the note still converges redacted,
    /// so this never fails the sync.
    ///
    /// Which notes count is the member view's answer, but which versions is
    /// not: a version written by a member since removed is filtered out of
    /// the member view, yet its bytes may sit in this machine's cache all the
    /// same (see [`RedactedVersions`]).
    ///
    /// Returns the redacted note ids: the checkpoint cache needs them too, to keep
    /// a checkpoint that still carries one of those notes off local disk.
    async fn purge_redacted_from_cache(&self, redacted: &RedactedVersions) -> BTreeSet<NoteId> {
        if redacted.notes.is_empty() {
            return BTreeSet::new();
        }
        // Evict every version blob of every redacted note from the LOCAL cache —
        // unconditionally, NOT gated on the index. Gating on `index.locate` (the
        // prior approach) skipped a note that was forgotten — dropped from the
        // index without a cache eviction — before its `Redact` reached this
        // machine, leaving its team-key-decryptable body on disk forever, the exact
        // leak `redact` exists to close. `evict_cache` is local, best-effort, and
        // idempotent (a no-op on a cacheless backend or an uncached key, and the
        // caching backend skips a key it already evicted in this process, so a
        // copy another process re-caches afterwards waits for this process's
        // restart; see `CachingBlobStore`'s `evicted`), and
        // the issuer's own `redact` already scrubbed the bucket, so this needs no
        // backend delete and is cheap to run on every sync.
        for (note_id, object_key) in &redacted.versions {
            if crate::objkey::parse_object_key(object_key)
                .is_ok_and(|(scope, parsed_id, _)| scope.team == self.team && parsed_id == *note_id)
            {
                self.blob.evict_cache(object_key).await;
            }
        }
        redacted.notes.clone()
    }

    /// Seal `records` (each under its own epoch key) into a checkpoint envelope and
    /// store it, so a later [`sync`](Self::sync) can restore the index without
    /// re-decoding every note.
    ///
    /// Shared by [`sync`](Self::sync) — which passes the freshly-converged index — and
    /// [`snapshot`](Self::snapshot) — which passes a set it decoded directly from the
    /// op-log — so both emit a byte-identical envelope. Missing embeddings are
    /// filled here so a cold process reuses the vectors instead of re-embedding
    /// the corpus.
    ///
    /// # Errors
    ///
    /// [`MemError`] if an epoch key is missing from the ring, a record cannot be
    /// sealed, the embedder fails while filling missing vectors, or the envelope
    /// cannot be written.
    pub(super) async fn persist_snapshot(
        &self,
        mut records: Vec<IndexRecord>,
        last_lamport: u64,
    ) -> Result<(), MemError> {
        let epoch = self.current_epoch();
        // A pre-rotation process that does not hold the newest epoch's key
        // must not overwrite a post-rotation checkpoint at the shared key.
        self.require_newest_epoch(epoch).await?;
        // A client holding the wrong team key would seal this checkpoint under it
        // and publish it at the shared checkpoint key, where it shadows (and, by
        // retention, can evict) the team's usable ones. Without a published key
        // check this writes as before.
        self.require_team_key(epoch).await?;

        self.attach_embeddings(&mut records, &BTreeSet::new(), &BTreeSet::new())
            .await?;
        // A note redacted since `records` was captured must not reach the bucket.
        // A reader finds the note missing from the checkpoint and its `Redact` in
        // the ops after it. One redacted during the PUT below is the documented case
        // of a summary in an existing checkpoint (see `redact`).
        records.retain(|record| !self.index.is_redacted(record.note_id).unwrap_or(true));
        let mut sealed = Vec::with_capacity(records.len());
        for record in &records {
            // Re-seal each record under ITS OWN epoch key (C1): the envelope is
            // sealed under only the current epoch, so a pre-rotation note's plaintext
            // must not ride inside it in the clear.
            let epoch_key = self.key_for_epoch(record.key_epoch)?;
            sealed.push(seal_record(record, &epoch_key)?);
        }
        let snapshot = IndexSnapshot {
            team: self.team.clone(),
            last_lamport,
            vector_space: self.index.vector_space(),
            records: sealed,
        };
        // Seal the checkpoint envelope under the current epoch's key. A restorer
        // needs that key to open the envelope and use the fast path; one without it
        // falls back to a full replay (see [`sync`](Self::sync)). Each record body
        // inside is independently sealed under its own epoch key, so opening the
        // envelope grants no cross-epoch plaintext.
        let envelope_key = self.key_for_epoch(epoch)?;
        let (object_key, sealed) = seal_snapshot(&envelope_key, &snapshot)?;
        self.blob.put(&object_key, sealed.clone()).await?;
        prune_old_snapshots(self.blob.as_ref(), &self.team, &object_key).await;
        // Keep what we just wrote, so this process (and, via disk, the next one)
        // does not download its own checkpoint back.
        let fetched = FetchedSnapshot {
            object_key,
            sealed,
            snapshot,
        };
        self.keep_checkpoint(fetched, epoch, Persist::MemoryAndDisk)
            .await;
        Ok(())
    }

    /// Sync the index from the shared op-log ONLY when it is likely stale, so a
    /// long-lived session's reads see teammates' new notes without a manual
    /// `refresh`. Returns whether a sync actually ran.
    ///
    /// The read tools ([`recall`](Self::recall) / [`get`](Self::get)) answer from
    /// the local index, which a startup sync alone leaves stale as teammates keep
    /// writing. Calling `sync` before every read would be correct but costly — a
    /// sync `get`s and crypto-verifies every op and re-embeds changed notes. This
    /// gates that cost two ways:
    ///
    /// 1. **Window**: within `AUTO_REFRESH_WINDOW` of the last probe the index
    ///    is trusted as fresh-enough and this is a no-op, so a burst of recalls in
    ///    one task pays nothing after the first.
    /// 2. **Cheap probe**: otherwise it reads the signed head pointers (one per
    ///    author) and syncs only if one moved since the last sync. The op-key
    ///    count (`OpLogStore::op_object_count`, a LIST of every op object) is
    ///    added when the heads moved or cannot be compared, and at least every
    ///    `FULL_COUNT_INTERVAL` (see `probe_for_change`). Nothing new ⇒ one
    ///    small heads read and no replay.
    ///
    /// It is best-effort freshness, not a guarantee: the caller decides how to
    /// treat a failure (the server logs it and serves the current index — memory
    /// stays available), and the probe is a heuristic (see `op_object_count`), so
    /// `history`/`reconcile`, which read the op-log directly, remain the
    /// always-fresh path.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] if the op-log probe or the underlying [`sync`](Self::sync)
    /// fails.
    pub async fn refresh_if_stale(&self) -> Result<bool, MemError> {
        if self.sync_if_keys_just_loaded().await? {
            return Ok(true);
        }
        // Drop the guard BEFORE any `.await`: the probe and sync are async, and
        // this is a `std::sync::Mutex` (never holding a synchronous lock guard across `.await`). `refresh_now` re-reads the
        // baseline under its own lock; a probe that races in between is
        // harmless (see the comment before `record_probe` in `refresh_now`).
        {
            let state = self
                .auto_refresh
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // `Instant::elapsed` is monotonic and never negative, so a backward
            // wall-clock jump cannot make a stale check look fresh.
            if state
                .last_check
                .is_some_and(|at| at.elapsed() < AUTO_REFRESH_WINDOW)
            {
                return Ok(false);
            }
        }
        self.refresh_now().await
    }

    /// Like [`refresh_if_stale`](Self::refresh_if_stale), but always probes,
    /// ignoring `AUTO_REFRESH_WINDOW`. Returns whether it synced.
    ///
    /// For a person asking "is there anything new?" (the dashboard's sync
    /// check): the window exists to spare bursts of agent reads, and inside it
    /// `refresh_if_stale` would answer without looking. The probe is usually one
    /// heads read; the op-key LIST runs when the heads moved or are unreadable,
    /// and at least every `FULL_COUNT_INTERVAL` (see `probe_for_change`). A
    /// full sync runs only when something changed.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] if the op-log probe or the underlying [`sync`](Self::sync)
    /// fails.
    pub async fn refresh_now(&self) -> Result<bool, MemError> {
        if self.sync_if_keys_just_loaded().await? {
            return Ok(true);
        }
        let prior = {
            let state = self
                .auto_refresh
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            ProbeBaseline::of(&state)
        };
        let probe = self.probe_for_change(&prior).await?;
        if probe.changed {
            self.sync().await?;
        }

        // Record the baseline the probe saw before the sync, so the watermark is
        // never ahead of what the sync converged (see `sync_recording_watermark`'s
        // doc), and open the window. A concurrent probe may have synced too —
        // harmless, both converge to the same index; the writer lock serializes
        // the reseed.
        self.record_probe(&probe, Some(Instant::now()));
        Ok(probe.changed)
    }

    /// Decide whether the op-log changed since the last sync, as cheaply as the
    /// evidence allows.
    ///
    /// The heads are read first: one LIST of a key per author plus parallel GETs
    /// of small signed objects. When they are unchanged and the last full count
    /// is recent, that is the whole probe. Otherwise the op keys are counted too
    /// (a LIST of every op object, seconds on a large team). That happens exactly
    /// when a sync is likely anyway (the heads moved), when the heads cannot be
    /// read or compared, and at least every `FULL_COUNT_INTERVAL` as the
    /// backstop for a write whose best-effort head publish failed. Counting on
    /// every change also keeps the recorded count current, so the backstop does
    /// not re-trigger a sync the heads already caused.
    async fn probe_for_change(&self, prior: &ProbeBaseline) -> Result<Probe, MemError> {
        let heads = match read_heads(&self.blob, &self.team).await {
            Ok(heads) => Some(HeadsMark::of(&heads)),
            Err(err) => {
                self.note_heads_unreadable(&err);
                None
            }
        };
        let heads_moved = match (&heads, &prior.heads) {
            (Some(now), Some(then)) => Some(now != then),
            _ => None,
        };
        let count_fresh = prior
            .last_full_count
            .is_some_and(|at| at.elapsed() < FULL_COUNT_INTERVAL);
        if heads_moved == Some(false) && count_fresh {
            return Ok(Probe {
                changed: false,
                heads,
                count: None,
            });
        }

        let count = self.oplog.op_object_count(&self.team).await?;
        Ok(Probe {
            changed: heads_moved == Some(true) || prior.count != Some(count),
            heads,
            count: Some(count),
        })
    }

    /// Log that the heads could not be read, so this probe falls back to the op
    /// count. A warn at most once per [`FULL_COUNT_INTERVAL`], debug otherwise: a
    /// persistently unreadable head turns every probe back into the full LIST,
    /// which must be visible without logging on every read.
    fn note_heads_unreadable(&self, err: &MemError) {
        let mut state = self
            .auto_refresh
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let warn_due = state
            .last_heads_warning
            .is_none_or(|at| at.elapsed() >= FULL_COUNT_INTERVAL);
        if warn_due {
            state.last_heads_warning = Some(Instant::now());
            tracing::warn!(
                team = %self.team,
                error = %err,
                "could not read the head pointers; freshness probes fall back to listing every op key until they can"
            );
        } else {
            tracing::debug!(team = %self.team, error = %err, "head pointers still unreadable");
        }
    }

    /// Store what a probe observed. `last_check` is `Some` only for a read-path
    /// probe; warmup leaves the window closed (see `sync_recording_watermark`).
    fn record_probe(&self, probe: &Probe, last_check: Option<Instant>) {
        let mut state = self
            .auto_refresh
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last_check.is_some() {
            state.last_check = last_check;
        }
        // Unreadable heads are recorded as unknown, so the next probe counts.
        state.synced_heads.clone_from(&probe.heads);
        if let Some(count) = probe.count {
            state.synced_op_count = Some(count);
            state.last_full_count = Some(Instant::now());
        }
    }

    /// Sync the index from the op-log AND record the auto-refresh watermark
    /// (heads and op count) this sync converged to, so the next
    /// [`refresh_if_stale`](Self::refresh_if_stale) trusts it instead of redoing
    /// the work.
    ///
    /// Server warmup is the one caller today. A bare [`sync`](Self::sync) does
    /// the full read-verify-rebuild but never touches `AutoRefreshState`, so
    /// the FIRST post-boot read finds `synced_op_count` still `None`, reads
    /// that as "never synced", and pays a SECOND full sync purely to record
    /// what this call already converged — doubling cold-start latency, which
    /// matters because session-start recalls are hook-mandated.
    ///
    /// # Never ahead of what was actually converged
    ///
    /// The heads and the op-log object count are probed BEFORE the sync below runs — the
    /// same order [`refresh_if_stale`](Self::refresh_if_stale) itself uses,
    /// not a new race. A sync can take tens of seconds against a large log
    /// (S3 round-trips, hash-chain verification, embedding), and an op
    /// object landing in the bucket WHILE it runs is not guaranteed to be
    /// reflected in what THIS call's replay actually indexed — it may have
    /// arrived after the replay's own read, or after this method's caller
    /// observes `indexed` but before some other in-flight step settles.
    /// Probing the bucket count AFTER the sync completes would risk
    /// stamping a count that already includes such a late-landing op even
    /// though the index this call produced does not yet reflect it —
    /// wrongly telling every future `refresh_if_stale` "nothing changed"
    /// and hiding that op from every read until an unrelated LATER write
    /// nudges the count again. A pre-sync probe can only under-count what
    /// the sync converges, never over-count it, so the watermark it stamps
    /// is never ahead of the true convergence tip.
    ///
    /// # Only the watermark, not the freshness window
    ///
    /// Deliberately leaves `last_check` untouched (still `None` on a cold
    /// store), unlike `refresh_if_stale`'s own stamp. Setting it here would
    /// open `AUTO_REFRESH_WINDOW` immediately, and a read inside that
    /// window trusts the index unconditionally — skipping even the cheap
    /// heads probe, so a note landing between this call and the first read
    /// would go unnoticed until some unrelated write outside the window forced
    /// a later probe. Leaving `last_check` unset costs the first post-boot read
    /// one cheap probe (the heads, plus the op count only if the heads moved or
    /// could not be read) — that probe is what still notices, and resyncs in, a
    /// note that lands after this call returns.
    ///
    /// # Errors
    ///
    /// Whatever [`sync`](Self::sync) returns. The heads read and the op-count
    /// probe run first are best-effort: if either fails, the sync below still
    /// runs (unchanged from a bare `sync` call) and that half of the watermark
    /// is left unset, so the next `refresh_if_stale` takes the full count.
    pub async fn sync_recording_watermark(&self) -> Result<usize, MemError> {
        let heads = read_heads(&self.blob, &self.team)
            .await
            .ok()
            .map(|heads| HeadsMark::of(&heads));
        let count = self.oplog.op_object_count(&self.team).await.ok();

        let indexed = self.sync().await?;

        let probe = Probe {
            changed: true,
            heads,
            count,
        };
        self.record_probe(&probe, None);
        Ok(indexed)
    }

    /// Reset the auto-refresh window so the next [`refresh_if_stale`](Self::refresh_if_stale)
    /// re-probes immediately. Test-only: production relies on the wall clock, which
    /// a test cannot advance, so this exercises the cheap-probe path without waiting
    /// out [`AUTO_REFRESH_WINDOW`].
    #[cfg(test)]
    pub(super) fn reset_auto_refresh_window(&self) {
        self.auto_refresh
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_check = None;
    }

    /// Age the last op-count past [`FULL_COUNT_INTERVAL`] so the next probe takes
    /// the backstop count. Test-only, for the same reason as
    /// [`reset_auto_refresh_window`](Self::reset_auto_refresh_window).
    #[cfg(test)]
    pub(super) fn expire_full_count(&self) {
        self.auto_refresh
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_full_count = None;
    }

    /// Read + verify the full op-log, re-seed the convergence clock from it, and
    /// return the member-filtered op set that `sync` and [`MemoryStore::snapshot`]
    /// converge over, alongside the RAW (unfiltered) op-log Lamport tip this read
    /// observed.
    ///
    /// The mint clock re-seed reads the MEMBER-FILTERED view PLUS this author's
    /// own raw ops — never other non-members' raw ops. Our next op must strictly
    /// succeed everything we will CONVERGE with (the members view) and everything
    /// on our OWN durable chain (which the members view drops once we are removed
    /// from the manifest — without the own-ops leg, a removed author's fresh
    /// machine would mint at or below its own head and fork). Excluding other
    /// non-members closes lamport poisoning: `read_verified` does not check
    /// membership, so a hostile bucket writer can plant a validly-self-signed op
    /// at `lamport: u64::MAX` — but cannot sign as THIS author, so the own-ops
    /// leg is unforgeable (see the SECURITY notes at the re-seed site). The
    /// re-seed still heals any skew a failed append left in the cache. It is
    /// monotonic (`max`), so an OPEN team (no manifest, where the filtered view
    /// equals the raw log) is unaffected.
    ///
    /// Membership enforcement is that same filter. With a founder-signed manifest
    /// only members' ops converge; with NO manifest the team is OPEN and every
    /// verified op converges (backward-compatible). The filter is applied to the
    /// whole verified log here, so the incremental tail converges only this
    /// member-filtered view too — a non-member's op is dropped whether it lands in
    /// the snapshot base or in the tail.
    ///
    /// The returned `u64` is `retain`'s baseline: the op-log Lamport tip over
    /// the PRUNABLE authors (the members view, this author's own ops, and
    /// authors present in the index — see the SECURITY note at the tip's
    /// computation for why not the whole raw log) AS OF the instant the durable
    /// read below actually started — see "Two guard holds, two different
    /// instants" below for exactly where that is and why it is NOT simply read
    /// from the post-read clock state. This can exceed `lamport_tip` of the
    /// returned (member-filtered) [`VerifiedOps`]: a removed member's op is
    /// excluded from the filtered view entirely, but that member is still in
    /// the index until pruned, so their lamport still floors this baseline.
    /// [`retain`](crate::index::MemoryIndex::retain)'s
    /// baseline MUST be this pre-read value — a caller that instead re-reads
    /// `self.writer`'s `lamport_tip` AFTER this function returns would read a
    /// value that already includes any write that landed during this
    /// function's manifest-load tail (each step below is a genuine `.await`
    /// against the blob store), silently reopening the very race `retain`'s
    /// baseline exists to close: such a write is excluded from `members_view`
    /// (this read predates it) yet its lamport would no longer exceed that
    /// later-read baseline, so `retain` would prune it even though it landed
    /// after `remember` already reported success.
    ///
    /// # Two guard holds, two different instants
    ///
    /// The durable read (LIST, then a per-op `get` + sr25519 verify — real
    /// network I/O against a remote gateway) runs WITHOUT `self.writer` held.
    /// Holding it there used to serialize every concurrent `remember`/`edit`
    /// in this process behind this sync's own read latency — the exact
    /// efficiency problem this shape exists to fix. Two BRIEF guard holds
    /// bracket the unlocked read instead, one before it starts and one after
    /// it returns, and they capture two DIFFERENT values for two DIFFERENT
    /// purposes; conflating them reopens a race:
    ///
    /// - **Before the read** (`pre_fetch_tip`): a snapshot of `lamport_tip`
    ///   taken before the read starts. This — merged with the read's own
    ///   `lamport_tip(&ops)` — is `retain`'s baseline. It must be the PRE-read
    ///   value: a write that lands WHILE the read is in flight (now routine,
    ///   where before it was impossible in-process — a same-process write
    ///   could previously only block on the guard `read_and_filter` held for
    ///   the whole read) mints a lamport strictly after this snapshot was
    ///   taken. Its note is excluded from `ops`/`members_view` (the read began
    ///   before it landed) but its lamport therefore always lands STRICTLY
    ///   ABOVE this baseline, so `retain`'s `lamport > baseline` guard
    ///   protects it. Using the POST-read clock value instead — which by then
    ///   already reflects that same concurrent write, since the write's own
    ///   `mint_and_append` advanced it while the read was still in flight —
    ///   would let the write's lamport land AT the baseline instead of above
    ///   it, defeating that guard for exactly the note this task's own change
    ///   newly puts at risk.
    /// - **After the read** (the clock re-seed): `mint_and_append` advances the
    ///   cached clock only after a durable append under this same guard, so
    ///   the NEXT mint must seed from the freshest state available — which is
    ///   the LIVE post-read clock, including anything a concurrent write
    ///   landed while the read was in flight. Seeding the mint state from a
    ///   stale `pre_fetch_tip` here instead would be safe (never a fork: the
    ///   head below never regresses) but pointlessly stale; there is no
    ///   reason to prefer it for this half.
    ///
    /// `pub(crate)` so every crate-internal pass that reasons about "what the
    /// team did" reads the SAME view convergence does — currently
    /// [`crate::report::build_report`]'s activity tally, which previously read
    /// the unfiltered verified log and so counted a non-member's ops. There is
    /// deliberately no unfiltered sibling accessor: membership is not an
    /// optional lens over the op-log, and a caller that could opt out of it
    /// would eventually be a caller that forgot to opt in. Not exposed outside
    /// the crate either — an external caller gets a typed view, never the log.
    ///
    /// # Errors
    ///
    /// Whatever [`OpLogStore::read_all_reporting_quarantine`](crate::OpLogStore::read_all_reporting_quarantine),
    /// [`current_manifest`](Self::current_manifest), or the index reports.
    pub(crate) async fn read_and_filter(&self) -> Result<(VerifiedOps, u64), MemError> {
        let read = self.read_filtered().await?;
        Ok((read.members_view, read.retain_baseline))
    }

    /// [`read_and_filter`](Self::read_and_filter) plus the stamp `sync`'s
    /// authoritative install must still see at install time (see
    /// [`OwnWriteStamp`]).
    ///
    /// # Why the stamp is not simply the pre-read clock
    ///
    /// The install guard asks one question: did THIS process write anything the
    /// view below does not reflect? The re-seed moves this author's head
    /// legitimately — a fresh process holds `GENESIS_PREV` until its first read
    /// adopts the durable tip — and comparing the install against the PRE-read
    /// stamp counted that adoption as a concurrent write, so every author's first
    /// sync discarded a whole pass (op-log read, checkpoint download, rebuild)
    /// and ran it again. So the stamp is chosen at the post-read guard, by the
    /// same rule as `retain`'s baseline (anchored to when the read STARTED):
    ///
    /// - The clock still equals the pre-read stamp: nothing was written in this
    ///   process while the read was in flight, so the re-seeded head is derived
    ///   from the view alone, and the install is authoritative against it. Any
    ///   write after this guard moves the clock past the returned stamp and
    ///   still forces a retry.
    /// - The clock moved during the read: a write landed that the view may not
    ///   contain. The PRE-read stamp is returned, so the install sees it differ
    ///   and the pass retries, exactly as before.
    ///
    /// # Errors
    ///
    /// As [`read_and_filter`](Self::read_and_filter).
    async fn read_filtered(&self) -> Result<FilteredRead, MemError> {
        // `retain`'s baseline is anchored to THIS instant — before the durable
        // read below has even started — not to the clock state the re-seed
        // below observes after it returns. See "Two guard holds, two different
        // instants" on `read_and_filter`'s doc for why the two must not be
        // conflated. The pre-read stamp is taken in the same hold, for the same
        // reason (see this function's doc). Bare field reads under a fresh,
        // immediately-dropped guard: no `.await` inside, so this cannot itself
        // block a concurrent writer for longer than a plain field access.
        let (pre_fetch_tip, pre_fetch_stamp) = {
            let clock = self.writer.lock().await;
            (clock.lamport_tip, OwnWriteStamp::of(&clock))
        };

        // The durable read now runs WITHOUT the writer guard held — a real
        // network round trip (LIST, then a `get` + sr25519 verify per op)
        // against a remote gateway, no longer stalling every concurrent
        // `remember`/`edit` in this process behind it.
        let (ops, quarantined) = self.oplog.read_all_reporting_quarantine(&self.team).await?;
        // A missing head is transient LIST lag unless this author's own chain is
        // quarantined, where it is the permanent state (a fork never heals on
        // its own). Shielding "unseen" notes then would keep the quarantined
        // ones in this index forever while teammates never see them.
        let own_chain_quarantined = quarantined.iter().any(|entry| entry.author == self.author);

        // Capture the observed tip for `retain`'s baseline BEFORE `ops` is moved
        // into the member filter below — but NOT over the whole raw view. The
        // baseline serves two masters: it must DOMINATE the lamport of every index
        // entry that needs pruning (so a REMOVED member's entries — dropped from
        // the members view but still indexed with lamports possibly above the
        // members' tip — are reaped promptly), yet a fresh racing write's lamport
        // must land STRICTLY ABOVE it (the `entry.lamport > baseline` shield in
        // `retain`). A baseline over ALL raw ops satisfies the first but hands the
        // second to any bucket writer: `read_verified` checks no membership, so
        // one planted validly-self-signed op at `lamport: u64::MAX` would saturate
        // the baseline and disable the shield forever. So the tip is drawn only
        // from ops whose author could actually have entries to prune: this author
        // and authors PRESENT IN THE INDEX (which is where a removed member still
        // lives until pruned; a planted stranger was never indexed and contributes
        // nothing). Members' ops are folded in below via the members-view tip.
        // (On an OPEN team — no manifest — every verified op is in the members
        // view, so this protection is moot there by construction: open mode
        // already accepts arbitrary writers into convergence itself, a strictly
        // larger exposure that closing the team is the documented answer to.)
        //
        // Every value here is an op's EFFECTIVE Lamport value (see `VerifiedOps`),
        // which is what the index records and what the clock mints from, so an
        // indexed MEMBER who signs an op at `u64::MAX` moves this baseline by at
        // most `MAX_LAMPORT_GAP` per op of its own chain.
        let indexed_authors: HashSet<Ss58> = self.index.indexed_authors()?;
        let observed_prunable_tip = ops
            .iter_effective()
            .filter(|(op, _)| op.author == self.author || indexed_authors.contains(&op.author))
            .map(|(_, eff)| eff)
            .max()
            .unwrap_or(0);

        // THIS author's own chain data, also from the RAW view: my ops are my
        // causal chain whether or not the manifest currently lists me. A REMOVED
        // member's ops vanish from the members view, and a fresh-clock machine
        // re-seeding its head only from that view would find nothing, adopt
        // `(0, GENESIS_PREV)`, and fork a second genesis-rooted chain with its
        // next write — permanently quarantining part of its own history on every
        // reader. Safe against the non-member lamport poisoning the members-view
        // mint seed closes: these values come exclusively from ops SIGNED by this
        // author's own key, which no bucket writer can forge.
        // Effective values again: the clock's `my_last_lamport` is the effective
        // value of this author's head, which the next mint's range is bounded by.
        let my_raw: Vec<(u64, Blake3Hash)> = ops
            .iter_effective()
            .filter(|(op, _)| op.author == self.author)
            .map(|(op, eff)| (eff, op.hash()))
            .collect();

        // Resolve membership and split to the member-filtered view up front, because
        // the mint clock is now seeded from it. `read_verified` does NOT check
        // membership, so raw `ops` can hold a non-member's op — including one a
        // hostile bucket writer (the storage provider, an ex-member, any keypair)
        // planted as a validly-self-signed single-op chain at `lamport: u64::MAX`.
        // Seeding the mint clock from that raw tip would saturate every honest
        // writer's clock permanently (`mint_and_append` uses `saturating_add`),
        // degrade causal order to ULID order, and — because two of an author's heads
        // would then share `u64::MAX` with different tips — raise an UNCLEARABLE
        // false `HeadRegression` on every `reconcile`. The clock only needs to
        // succeed ops we will actually CONVERGE with, which is exactly this
        // member-filtered set. An OPEN team (no manifest) has no membership boundary,
        // so `filter_by_manifest` is identity there and this is a no-op.
        let manifest = self.current_manifest().await?;
        // The membership filter does not stop a MEMBER (or, on an open team,
        // anyone) from signing an op at `u64::MAX`; what keeps such an op from
        // saturating the clock seeded below is that the seed is the view's
        // EFFECTIVE tip, which each author's own chain bounds. The op itself is
        // kept and converges, ranked by its effective value.
        let redacted_versions = redacted_versions(&ops, manifest.as_ref());
        let members_view = filter_by_manifest(ops, manifest.as_ref(), &self.reseal_policy());
        // Only the member set is kept past the lock below (see `reseed_tip`).
        let members = manifest.map(|manifest| manifest.members);

        let (raw_lamport_tip, install_stamp, own_view) = {
            let mut clock = self.writer.lock().await;
            // Compared BEFORE the re-seed below touches the head: only a write
            // this process made while the read was in flight can have moved it.
            let untouched_during_read = OwnWriteStamp::of(&clock) == pre_fetch_stamp;
            // The head never regresses. A backend whose LIST lags its PUTs (the
            // target gateways are only eventually consistent) can return a view
            // MISSING this author's own just-appended durable op. Re-seeding the
            // head from that view would chain the next op to an older one — a
            // self-fork that quarantine then truncates — so the head advances
            // only when the read actually CONTAINS our cached head, proof it is
            // both durable and visible, and a lagging listing keeps the cache.
            // `GENESIS_PREV` (a fresh process that has not written) always counts
            // as visible, so a first sync still adopts the durable log head.
            //
            // The tip, below, is set from the members view, the per-author tops
            // this process has seen of current members, and this author's own
            // head — never from other non-members' raw ops, so a planted value
            // cannot poison it, while a REMOVED author (whose own ops the members
            // view drops) still mints strictly above their own durable chain.
            // Under the guard, so a reclaim that finished while the read was in
            // flight is seen here.
            let my_raw_hashes: Vec<Blake3Hash> = my_raw
                .iter()
                .map(|(_, hash)| *hash)
                .filter(|hash| !clock.reclaimed.contains(hash))
                .collect();
            let my_last_raw = my_raw
                .iter()
                .rev()
                .find(|(_, hash)| !clock.reclaimed.contains(hash))
                .copied();
            let my_raw_tip = my_last_raw.map_or(0, |(lamport, _)| lamport);
            // The head re-seed reads this author's OWN ops from the RAW view (see
            // `my_raw_hashes`/`my_last_raw` above): a removed member's head must
            // still be adopted or their next write forks from genesis. Only this
            // author's ops can equal `my_last_hash`, so the raw-vs-members choice
            // changes nothing for a current member and is load-bearing only for
            // the removed-author case.
            let head_visible =
                clock.my_last_hash == GENESIS_PREV || my_raw_hashes.contains(&clock.my_last_hash);
            if head_visible {
                // Re-seed the pair TOGETHER. `my_last_lamport` exists to order this
                // machine's cached head against a tip another process recorded
                // (`adopt_tip`), so leaving it behind here would let a sync
                // move the head forward while the comparison still reported the old
                // position — and the next write would then adopt a tip it has
                // already passed, forking the chain. The two fields are one value in
                // two parts; never assign one alone.
                clock.my_last_lamport = my_last_raw.map_or(0, |(lamport, _)| lamport);
                clock.my_last_hash = my_last_raw.map_or(GENESIS_PREV, |(_, hash)| hash);
            } else {
                tracing::warn!(
                    author = %self.author.as_str(),
                    "op-log read did not surface this author's cached chain head (eventual-consistency lag); keeping the cached head so the next write does not fork the chain"
                );
            }
            reseed_tip(&mut clock, &members_view, members.as_ref(), my_raw_tip);
            self.observe_lamport(&mut clock);
            // The same missing head also means the view omits writes this process
            // already acknowledged, so the install must not treat it as complete
            // (see `IndexApply::Lagging`).
            let own_view = match (head_visible, own_chain_quarantined) {
                (true, quarantined) => OwnView::Complete {
                    my_view_tip: (!quarantined).then_some(my_raw_tip),
                },
                (false, false) => OwnView::Lagging {
                    my_view_tip: my_raw_tip,
                },
                (false, true) => {
                    tracing::warn!(
                        author = %self.author.as_str(),
                        "this author's own op chain is quarantined, so its missing head is not listing lag; installing the view as complete"
                    );
                    OwnView::Complete { my_view_tip: None }
                }
            };
            // `retain`'s baseline is NOT `clock.lamport_tip` here — see the
            // function doc's "Two guard holds, two different instants". It is
            // `pre_fetch_tip` (captured before the read above even started) merged
            // with what THIS read observed over the PRUNABLE authors
            // (`observed_prunable_tip`: this author + index-present authors,
            // covering a removed member the member-filtered view drops) and the
            // members-view tip — never arbitrary non-member ops, whose planted
            // lamport would otherwise saturate the baseline and disable the
            // racing-write shield (see the SECURITY note at the tip's computation).
            let baseline = pre_fetch_tip
                .max(observed_prunable_tip)
                .max(lamport_tip(&members_view));
            let install_stamp = if untouched_during_read {
                OwnWriteStamp::of(&clock)
            } else {
                pre_fetch_stamp
            };
            (baseline, install_stamp, own_view)
        };

        Ok(FilteredRead {
            members_view,
            retain_baseline: raw_lamport_tip,
            install_stamp,
            own_view,
            redacted_versions,
        })
    }

    /// Rebuild the index from scratch over `members_view`: converge, prune to the
    /// live set, then decode + upsert every live note. The cold-start path (no
    /// snapshot) and the safety-valve fallback when a snapshot cannot be trusted.
    ///
    /// `baseline_lamport` is `retain`'s guard baseline — the RAW (unfiltered)
    /// op-log tip the caller's `read_and_filter` observed, NOT
    /// `lamport_tip(&members_view)`. `members_view` is already member-filtered,
    /// so a removed member's note can sit at a lamport ABOVE its tip (their ops
    /// are excluded entirely, not merely reordered); seeding the baseline from
    /// the filtered view here would let `retain` mistake that legitimately
    /// unconverged note for a fresh concurrent write this view merely predates.
    /// The caller (`sync`) passes the raw tip; see its own comment for where
    /// that comes from. A note a concurrent remember/edit lands AFTER the RAW
    /// view was read (lamport above this baseline) survives even though this
    /// view's own convergence cannot speak to it either way — see
    /// [`crate::index::MemoryIndex::retain`]'s doc.
    #[cfg(test)]
    pub(super) async fn replay_full(
        &self,
        members_view: VerifiedOps,
        baseline_lamport: u64,
    ) -> Result<usize, MemError> {
        // Tests call this with a captured (possibly stale) view; monotonic apply
        // keeps `is_stale_rollback` so a concurrent `commit_edit` cannot roll back.
        match self
            .rebuild_full(members_view, baseline_lamport, IndexApply::Monotonic)
            .await?
        {
            Some(indexed) => Ok(indexed),
            None => Err(MemError::Storage(
                "monotonic full rebuild skipped unexpectedly".to_owned(),
            )),
        }
    }

    pub(super) async fn rebuild_full(
        &self,
        members_view: VerifiedOps,
        baseline_lamport: u64,
        apply: IndexApply,
    ) -> Result<Option<usize>, MemError> {
        let converged = converge_with(&members_view, &self.reseal_policy());

        // The live set: a note is live iff it is not tombstoned AND has a content
        // pointer to hydrate. Computed once and used both to prune and to decode.
        let items: Vec<(NoteId, NotePointer)> = converged
            .iter()
            .filter(|(_, state)| !state.tombstoned)
            .filter_map(|(note_id, state)| {
                state
                    .pointer
                    .as_ref()
                    .map(|pointer| (*note_id, pointer.clone()))
            })
            .collect();

        let live_ids: BTreeSet<NoteId> = items.iter().map(|(note_id, _)| *note_id).collect();

        // Decode every live note's blob concurrently, then index them in ONE batch.
        // The per-note serial decode+embed was the cold-boot bottleneck; order is
        // irrelevant (the index is keyed by id). Embeddings are filled off the
        // writer lock so ONNX never runs under it (ASYNCBLOCK).
        let mut records = self.decode_records(items).await;
        // Stamp each note's OUTGOING typed relations from the converged state:
        // `decode_pointer` builds a record from the note body, which carries no
        // relations (they live on separate `Relate` ops), so recall's demotion
        // input is filled here from the same converged set the pointers came from.
        stamp_ranking_signals(&mut records, &converged);
        self.apply_live_set(
            &live_ids,
            baseline_lamport,
            records,
            &BTreeSet::new(),
            &BTreeSet::new(),
            apply,
        )
        .await
    }

    fn is_verified_snapshot(&self, snapshot: &Arc<IndexSnapshot>) -> bool {
        self.verified_snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|weak| {
                weak.upgrade()
                    .is_some_and(|prev| Arc::ptr_eq(&prev, snapshot))
            })
    }

    fn mark_verified_snapshot(&self, snapshot: &Arc<IndexSnapshot>) {
        *self
            .verified_snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(snapshot));
    }

    /// Retain + install `records` as the live set. Embeddings are attached first
    /// (CPU-heavy, off the writer lock). Then the writer lock is held for the
    /// stamp check, `retain`, and `replace_batch`/`upsert_batch` so a concurrent
    /// `commit_edit` cannot sneak between the check and the index write.
    ///
    /// Returns `None` when [`IndexApply::Authoritative`] sees a moved stamp.
    async fn apply_live_set(
        &self,
        live_ids: &BTreeSet<NoteId>,
        baseline_lamport: u64,
        mut records: Vec<IndexRecord>,
        from_checkpoint: &BTreeSet<NoteId>,
        reuse_indexed: &BTreeSet<NoteId>,
        apply: IndexApply,
    ) -> Result<Option<usize>, MemError> {
        // Here because both the incremental path and the full rebuild pass
        // through: an entry stays true after its note dies, so when this runs
        // does not matter, only that every path prunes.
        self.decoded.retain(live_ids);
        self.vectors()
            .carried
            .retain(|note_id, _| live_ids.contains(note_id));
        let unreadable = self.settle_unreadable(live_ids, &records);
        let readable: BTreeSet<NoteId> = live_ids.difference(&unreadable).copied().collect();
        let filled = self
            .attach_embeddings(&mut records, from_checkpoint, reuse_indexed)
            .await?;
        let indexed = records.len();
        let clock = self.writer.lock().await;
        let stale = match apply {
            IndexApply::Authoritative(stamp) => {
                clock.my_last_hash != stamp.hash || clock.my_last_lamport != stamp.lamport
            }
            IndexApply::Monotonic | IndexApply::Lagging { .. } => false,
        };
        if stale {
            self.carry_vectors(records, &filled);
            return Ok(None);
        }
        match apply {
            IndexApply::Authoritative(_) => {
                self.index.retain(&readable, baseline_lamport)?;
                self.index.replace_batch(records)?;
                // `replace_batch` has no rollback gate, so every filled vector
                // is now the indexed one. The gated installs below may keep an
                // older entry instead, so they leave the ledger as it is.
                let mut ledger = self.vectors();
                ledger.restored.retain(|note_id| !filled.contains(note_id));
            }
            IndexApply::Monotonic => {
                self.index.retain(&readable, baseline_lamport)?;
                self.index.upsert_batch(records)?;
            }
            IndexApply::Lagging { my_view_tip } => {
                let keep = self.with_own_unseen(&readable, my_view_tip)?;
                self.index.retain(&keep, baseline_lamport)?;
                self.index.upsert_batch(records)?;
            }
        }
        self.vectors().carried.clear();
        Ok(Some(indexed))
    }

    /// Bring `keyless` and `undecodable` in line with a sync's outcome, and
    /// return the live notes this process cannot index: those whose current
    /// version failed to decode for a missing key or an integrity failure.
    ///
    /// An entry for a note that is no longer live (forgotten, redacted, its
    /// author removed) is dropped, and so is one for a note `records` indexes
    /// now (decoded, or restored from a checkpoint). The returned notes are
    /// pruned from the index too: an older version of a note edited under an
    /// epoch this process lacks would otherwise stay indexed, since the note is
    /// still live, and be served in place of the edit.
    fn settle_unreadable(
        &self,
        live_ids: &BTreeSet<NoteId>,
        records: &[IndexRecord],
    ) -> BTreeSet<NoteId> {
        let indexed: BTreeSet<NoteId> = records.iter().map(|record| record.note_id).collect();
        let current = |note_id: &NoteId| live_ids.contains(note_id) && !indexed.contains(note_id);

        let mut keyless = self.keyless.lock().unwrap_or_else(PoisonError::into_inner);
        keyless.retain(|note_id, _| current(note_id));
        let mut unreadable: BTreeSet<NoteId> = keyless.keys().copied().collect();
        drop(keyless);

        let mut undecodable = self
            .undecodable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        undecodable.retain(|note_id, _| current(note_id));
        unreadable.extend(undecodable.keys().copied());
        unreadable
    }

    /// `live_ids` plus every note this author has indexed above `my_view_tip`:
    /// the acknowledged writes a lagging view omits. Read under the writer lock
    /// the caller holds, so no write of this process can land in between. A
    /// redacted id among them is still dropped — `retain` treats redaction as
    /// absorbing whatever `keep` says.
    fn with_own_unseen(
        &self,
        live_ids: &BTreeSet<NoteId>,
        my_view_tip: u64,
    ) -> Result<BTreeSet<NoteId>, MemError> {
        let mut keep = live_ids.clone();
        keep.extend(self.index.own_note_ids_above(&self.author, my_view_tip)?);
        Ok(keep)
    }

    /// Restore `snapshot` into the index and apply only the member ops newer than
    /// its baseline, so a process that has synced before decodes blobs solely for
    /// the notes the tail touched. Its first sync also decodes every record the
    /// snapshot states, once (see `DecodedLedger`).
    ///
    /// # Correctness
    ///
    /// The snapshot is `converge(member ops with lamport <= L)` for
    /// `L = snapshot.last_lamport`; the tail is the member ops with `lamport > L`.
    /// Because `L` is the Lamport *tip* of the snapshot's ops, every tail op has a
    /// strictly greater Lamport than every snapshot op. A note's converged index
    /// state — its winning content pointer and whether it is tombstoned — is
    /// latest-wins by `(lamport, op_id, author_key)`, so for any note the tail
    /// touches the tail ops dominate and `converge(tail)` alone yields the same
    /// winner a full `converge` would; a note the tail never touches keeps its
    /// snapshot record. Links are a union, but the index does not store links, so
    /// they never affect reconstruction. Relations and reinforcers are not
    /// latest-wins per note either; they are re-stamped onto every record from the
    /// full converged view, so a tail Relate/Reinforce needs no blob decode and no
    /// rebuild. Restore ∪ tail therefore equals a full
    /// replay — *provided* the snapshot still reflects every op with `lamport <= L`.
    ///
    /// # Safety valve
    ///
    /// That proviso fails if a late/out-of-order op (a partitioned machine
    /// uploading an op with an OLD Lamport) or a membership change has altered the
    /// `lamport <= L` op set since the snapshot was taken: the snapshot is then no
    /// longer `converge(base)`, and `read_since`-style tailing would silently drop
    /// or misresolve those ops. We detect it by re-converging the current base —
    /// free, since `converge` is in-memory and the blob decode is the real cost —
    /// and comparing it to the snapshot; on any mismatch we fall back to a full
    /// rebuild, the one correct response. A tailed op can never itself carry
    /// `lamport <= L` (it is in the base by definition), so the check lives on the
    /// base, which is exactly where a late op lands.
    ///
    /// `baseline_lamport` is `retain`'s guard baseline — the RAW (unfiltered)
    /// op-log tip this sync's `read_and_filter` observed, passed down from
    /// `sync` (see its own comment for why: `lamport_tip(&members_view)` here
    /// would be the member-FILTERED tip, which a membership removal can pull
    /// below a still-indexed former member's note, wrongly reading as "newer
    /// than this view" instead of "excluded from convergence"). Distinct from
    /// `baseline` below, which is the RESTORED CHECKPOINT's tip, not this
    /// sync's own view.
    #[cfg(test)]
    pub(super) async fn sync_incremental(
        &self,
        snapshot: &IndexSnapshot,
        members_view: VerifiedOps,
        baseline_lamport: u64,
        apply: IndexApply,
    ) -> Result<IncrementalOutcome, MemError> {
        Ok(self
            .sync_incremental_inner(snapshot, false, members_view, baseline_lamport, apply)
            .await?
            .0)
    }

    async fn sync_incremental_inner(
        &self,
        snapshot: &IndexSnapshot,
        already_verified: bool,
        members_view: VerifiedOps,
        baseline_lamport: u64,
        apply: IndexApply,
    ) -> Result<(IncrementalOutcome, bool), MemError> {
        let baseline = snapshot.last_lamport;
        let policy = self.reseal_policy();
        let full_converged = converge_with(&members_view, &policy);
        let has_tail = members_view.effective().iter().any(|&eff| eff > baseline);

        let (split, base_pointers) = if has_tail {
            let (base, tail): (VerifiedOps, VerifiedOps) =
                members_view.partition(|_, eff| eff <= baseline);
            let ptrs = live_pointers(&converge_with(&base, &policy));
            (SplitView::Partitioned(base, tail), ptrs)
        } else {
            let ptrs = live_pointers(&full_converged);
            (SplitView::Whole(members_view), ptrs)
        };

        let snapshot_still_valid = snapshot.records.iter().all(|record| {
            base_pointers.get(&record.note_id).is_some_and(|pointer| {
                pointer.lamport == record.lamport && pointer.object_key == record.object_key
            })
        });
        if !snapshot_still_valid {
            tracing::warn!(
                team = %self.team,
                baseline,
                "a snapshotted note changed or vanished in the converged base (late op or membership change); falling back to a full rebuild"
            );
            self.checkpoints.forget();
            let members_view: VerifiedOps = match split {
                SplitView::Partitioned(base, tail) => base.concat(tail),
                SplitView::Whole(whole) => whole,
            };
            return Ok((
                self.fallback_full(members_view, baseline_lamport, apply)
                    .await?,
                false,
            ));
        }

        let (mut tail_live, tail_dead) = match split {
            SplitView::Partitioned(_base, tail) => classify_tail(&tail, &full_converged),
            SplitView::Whole(_) => (BTreeMap::new(), BTreeSet::new()),
        };

        let mut final_live: BTreeSet<NoteId> = base_pointers.keys().copied().collect();
        for note_id in &tail_dead {
            final_live.remove(note_id);
        }
        for note_id in tail_live.keys() {
            final_live.insert(*note_id);
        }
        drop_redacted(&full_converged, &mut final_live, &mut tail_live);

        let CheckpointRecords {
            attested: mut records,
            claims,
            reuse_indexed,
        } = self.collect_live_snapshot_records(
            snapshot,
            already_verified,
            &base_pointers,
            &final_live,
            &tail_live,
        );
        let restored_ids: BTreeSet<NoteId> = records.iter().map(|record| record.note_id).collect();
        let omitted: Vec<(NoteId, NotePointer)> = base_pointers
            .iter()
            .filter(|(note_id, _)| {
                final_live.contains(note_id)
                    && !restored_ids.contains(note_id)
                    && !tail_live.contains_key(note_id)
            })
            .map(|(note_id, pointer)| (*note_id, pointer.clone()))
            .collect();
        let clean_snapshot = omitted.is_empty() && self.snapshot_vectors_usable(snapshot);
        if !omitted.is_empty() {
            let mut decoded = self.decode_records(omitted).await;
            keep_claimed_vectors(&mut decoded, claims);
            records.extend(decoded);
        }
        let from_checkpoint: BTreeSet<NoteId> = records
            .iter()
            .filter(|record| !lacks_embedding(record))
            .map(|record| record.note_id)
            .collect();
        if !tail_live.is_empty() {
            records.extend(self.decode_records(tail_live.into_iter().collect()).await);
        }

        stamp_ranking_signals(&mut records, &full_converged);

        match self
            .apply_live_set(
                &final_live,
                baseline_lamport,
                records,
                &from_checkpoint,
                &reuse_indexed,
                apply,
            )
            .await?
        {
            Some(indexed) => Ok((IncrementalOutcome::Incremental(indexed), clean_snapshot)),
            None => Ok((IncrementalOutcome::StampChanged, false)),
        }
    }

    async fn fallback_full(
        &self,
        members_view: VerifiedOps,
        baseline_lamport: u64,
        apply: IndexApply,
    ) -> Result<IncrementalOutcome, MemError> {
        match self
            .rebuild_full(members_view, baseline_lamport, apply)
            .await?
        {
            Some(indexed) => Ok(IncrementalOutcome::FellBackToFull(indexed)),
            None => Ok(IncrementalOutcome::StampChanged),
        }
    }

    /// Collect the snapshot records that are still live (`final_live`) and were not
    /// superseded by a tail edit (`tail_live`), opening each under its OWN epoch
    /// key. Returns them split into the records to index as they are and the
    /// claims to decode first (see [`CheckpointRecords`]); does no blob I/O and is
    /// infallible (per-record faults are skipped, never returned).
    ///
    /// A member holds the CURRENT epoch (the envelope seal key) but a pre-rotation
    /// record may be sealed under an OLDER epoch they lack. A missing key — or a
    /// body that fails to open — is skipped-with-warn, mirroring `decode_pointer`'s
    /// gate and the full-replay path, so both reach byte-identical index state and
    /// no cross-epoch summary is surfaced.
    ///
    /// # Cross-checking the sealed body
    ///
    /// The incremental safety valve authenticates only the record's CLEAR envelope.
    /// The sealed body carries its own copies of every envelope field plus `author`,
    /// `cid`, `scope`, `note_type`, `updated`, `tags` and `summary` — and it is the
    /// BODY that `open_record` returns and the caller indexes. Each body is therefore
    /// checked against the converged base pointer (`base_pointers`, built from
    /// verified signed ops) via [`snapshot_body_disagreement`] before it is accepted.
    ///
    /// Every skip here — absent epoch key, body that will not open, a summary or
    /// tags past the index bounds, or a body the op-log contradicts — leaves the
    /// note out of the returned set, and the caller
    /// then decodes it from the blob the op-log names (see `sync_incremental`'s
    /// `restored_ids`), so nothing this function refuses is lost.
    ///
    /// # The fields no op attests
    ///
    /// `summary`, `tags`, `updated` and `note_type` exist only inside the note
    /// blob, so [`snapshot_body_disagreement`] cannot check them. A record that
    /// passes it is returned as `attested` only when this process has decoded
    /// the same revision's blob and read the same four fields
    /// ([`DecodedLedger::attests`](super::decoded::DecodedLedger::attests)). Otherwise the caller decodes the blob, and
    /// nothing of the record is kept but its vector, if it has one, as a `claim`.
    /// So the restored state equals a full replay's in every field but the
    /// embedding, which nothing ties to its summary (see [`VectorLedger`]).
    fn collect_live_snapshot_records(
        &self,
        snapshot: &IndexSnapshot,
        already_verified: bool,
        base_pointers: &BTreeMap<NoteId, NotePointer>,
        final_live: &BTreeSet<NoteId>,
        tail_live: &BTreeMap<NoteId, NotePointer>,
    ) -> CheckpointRecords {
        let vectors_usable = self.snapshot_vectors_usable(snapshot);
        let mut records = CheckpointRecords::default();
        for record in &snapshot.records {
            if !final_live.contains(&record.note_id) || tail_live.contains_key(&record.note_id) {
                continue;
            }
            let Ok(epoch_key) = self.key_for_epoch(record.key_epoch) else {
                tracing::warn!(
                    team = %self.team,
                    note_id = %record.note_id,
                    key_epoch = record.key_epoch,
                    "skipping snapshot record whose epoch key is absent from this member's ring"
                );
                continue;
            };
            let pointer = base_pointers.get(&record.note_id);
            // Warm fast path: when this exact in-memory `Arc<IndexSnapshot>`
            // already verified cleanly on an earlier sync AND the live index
            // already holds this revision's attested record, reuse it directly
            // without re-decrypting and re-parsing the sealed JSON record.
            if already_verified
                && let Some(ptr) = pointer
                && let Ok(Some(existing)) = self.index.get_record(record.note_id)
                && existing.lamport == ptr.lamport
                && existing.object_key == ptr.object_key
                && existing.cid == ptr.cid
                && existing.key_epoch == ptr.key_epoch
                && existing.author == ptr.author
                && self.decoded.attests(&existing)
            {
                records.reuse_indexed.insert(record.note_id);
                records.attested.push(existing);
                continue;
            }
            let mut index_record = match open_record(record, &epoch_key) {
                Ok(index_record) => index_record,
                Err(err) => {
                    tracing::warn!(
                        team = %self.team,
                        note_id = %record.note_id,
                        error = %err,
                        "skipping snapshot record whose sealed body failed to open"
                    );
                    continue;
                }
            };

            if !within_index_bounds(&index_record.summary, &index_record.tags) {
                tracing::warn!(
                    team = %self.team,
                    note_id = %record.note_id,
                    "skipping a snapshot record whose summary or tags pass the index bounds; it is decoded from its blob instead"
                );
                continue;
            }
            if !vectors_usable {
                index_record.embedding = None;
            }

            if let Some(field) = snapshot_body_disagreement(&index_record, record, pointer) {
                tracing::warn!(
                    team = %self.team,
                    note_id = %record.note_id,
                    field,
                    "skipping a snapshot record whose sealed body contradicts the signed op-log; it is decoded from its blob instead"
                );
                continue;
            }

            if self.decoded.attests(&index_record) {
                records.attested.push(index_record);
            } else if let Some(vector) = index_record.embedding {
                let claim = (index_record.summary, vector);
                records.claims.insert(index_record.note_id, claim);
            }
        }
        records
    }

    /// The ledger of where this process's vectors came from.
    fn vectors(&self) -> std::sync::MutexGuard<'_, VectorLedger> {
        self.vectors.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Give every record an embedding, running the model only where this
    /// process has no vector of its own for the same note and summary.
    ///
    /// Records decoded from blobs (a full rebuild, the tail of an incremental
    /// sync, the admin `snapshot` path) arrive with `embedding: None`; those
    /// named in `from_checkpoint` arrive with a checkpoint's vector. In order of
    /// preference a record gets:
    ///
    /// 1. a vector carried over from a sync pass that did not install,
    /// 2. the indexed vector, when this process computed it (see
    ///    [`VectorLedger`]) and the summary is byte-identical,
    /// 3. the checkpoint's vector it arrived with,
    /// 4. a fresh one from the model (see [`Self::embed_missing`]).
    ///
    /// For one embedding model a vector is a pure function of the summary, so 1
    /// and 2 are exact. Without them a full rebuild re-embeds the whole live
    /// corpus: minutes of CPU that used to sit in front of every query embed.
    /// Preferring them over 3 keeps a warm process on vectors it computed.
    ///
    /// Returns the ids filled by 1, 2 or 4: the ones whose vector this process
    /// stands behind. An empty vector (the trait default) is left as `None`.
    pub(super) async fn attach_embeddings(
        &self,
        records: &mut [IndexRecord],
        from_checkpoint: &BTreeSet<NoteId>,
        reuse_indexed: &BTreeSet<NoteId>,
    ) -> Result<BTreeSet<NoteId>, MemError> {
        let mut filled = BTreeSet::new();
        let needs_work = !from_checkpoint.is_empty()
            || records
                .iter()
                .any(|record| lacks_embedding(record) && !reuse_indexed.contains(&record.note_id));
        if !needs_work {
            return Ok(filled);
        }

        // Copied, not taken: this pass can still fail or be cancelled before it
        // installs.
        let (restored, mut carried) = {
            let ledger = self.vectors();
            (ledger.restored.clone(), ledger.carried.clone())
        };
        let mut own = self.own_vectors(&restored)?;
        let mut kept_from_checkpoint = Vec::new();
        for record in records.iter_mut() {
            if reuse_indexed.contains(&record.note_id) {
                continue;
            }
            let hinted = from_checkpoint.contains(&record.note_id) && !lacks_embedding(record);
            if !hinted && !lacks_embedding(record) {
                continue;
            }
            let trusted =
                take_vector(&mut carried, record).or_else(|| take_vector(&mut own, record));
            if let Some(vector) = trusted {
                record.embedding = Some(vector);
                filled.insert(record.note_id);
            } else if hinted {
                kept_from_checkpoint.push(record.note_id);
            }
        }

        self.embed_missing(records, reuse_indexed, &mut filled)
            .await?;
        self.vectors().restored.extend(kept_from_checkpoint);
        Ok(filled)
    }

    /// The indexed vectors this process computed itself, with their summaries.
    ///
    /// No width check: `InMemoryIndex` stores only vectors of its embedder's
    /// width, and `upsert_batch`/`replace_batch` re-check the width on install.
    fn own_vectors(
        &self,
        restored: &BTreeSet<NoteId>,
    ) -> Result<BTreeMap<NoteId, (String, Vec<f32>)>, MemError> {
        self.index.own_vectors_excluding(restored)
    }

    /// Embed every record still without a vector (excluding warm-reused records
    /// whose vector already lives in `self.index`).
    ///
    /// The model runs on the blocking pool, [`EMBED_CHUNK`](crate::index::EMBED_CHUNK) texts at a time, so
    /// it never holds up an async worker, and a cancelled sync (or a runtime
    /// shutting down, which waits for blocking tasks) stops after one chunk.
    /// The task itself puts its chunk in the ledger, so neither an error nor a
    /// cancel loses a chunk that was started, and a retry embeds only the rest.
    async fn embed_missing(
        &self,
        records: &mut [IndexRecord],
        reuse_indexed: &BTreeSet<NoteId>,
        filled: &mut BTreeSet<NoteId>,
    ) -> Result<(), MemError> {
        let mut to_fill: Vec<&mut IndexRecord> = records
            .iter_mut()
            .filter(|record| lacks_embedding(record) && !reuse_indexed.contains(&record.note_id))
            .collect();
        for chunk in to_fill.chunks_mut(crate::index::EMBED_CHUNK) {
            let summaries: Vec<String> =
                chunk.iter().map(|record| record.summary.clone()).collect();
            let note_ids: Vec<NoteId> = chunk.iter().map(|record| record.note_id).collect();
            let index = Arc::clone(&self.index);
            let ledger = Arc::clone(&self.vectors);
            let vectors = tokio::task::spawn_blocking(move || {
                let vectors = index.embed_summaries(&summaries)?;
                let done = note_ids
                    .into_iter()
                    .zip(summaries.into_iter().zip(vectors.iter().cloned()))
                    .filter(|(_, (_, vector))| !vector.is_empty());
                ledger
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .carried
                    .extend(done);
                Ok::<_, MemError>(vectors)
            })
            .await
            .map_err(|err| MemError::Embedding(format!("embedding task failed: {err}")))??;
            for (record, vector) in chunk.iter_mut().zip(vectors) {
                if !vector.is_empty() {
                    record.embedding = Some(vector);
                    filled.insert(record.note_id);
                }
            }
        }
        Ok(())
    }

    /// Keep the vectors of a pass that will not install, for the retry.
    ///
    /// The pass is discarded because this process wrote during it, and nothing
    /// reached the index, so without this the retry embeds the same text again:
    /// on a cold start that is the whole corpus, up to once per retry.
    fn carry_vectors(&self, records: Vec<IndexRecord>, filled: &BTreeSet<NoteId>) {
        let carried = records
            .into_iter()
            .filter(|record| filled.contains(&record.note_id))
            .filter_map(|record| {
                let vector = record.embedding?;
                Some((record.note_id, (record.summary, vector)))
            })
            .collect();
        self.vectors().carried = carried;
    }

    /// Whether to replace `snapshot`, an unstamped checkpoint, right after this
    /// sync rather than at the next refresh.
    ///
    /// A checkpoint from before vector spaces were recorded gives its vectors to
    /// no one (see [`Self::snapshot_vectors_usable`]), so every cold process
    /// would re-embed the corpus until the next refresh. One stamped with
    /// ANOTHER space is left alone: rewriting it would have two members
    /// overwrite each other's checkpoint on every sync.
    ///
    /// Only when the replacement can supersede it, or this would write on every
    /// sync: it must carry a stamp (an index with no vector space writes another
    /// unstamped one); its key, this view's tip `last_lamport`, must not sort
    /// below the unstamped checkpoint's, which would then stay the newest and be
    /// restored again; and the write must not already have been refused.
    fn replaces_unstamped(&self, snapshot: &IndexSnapshot, last_lamport: u64) -> bool {
        snapshot.vector_space.is_none()
            && self.index.is_semantic()
            && self.index.vector_space().is_some()
            && last_lamport >= snapshot.last_lamport
            && self.vectors().replace_refused != Some(snapshot.last_lamport)
    }

    /// Whether `snapshot`'s persisted embeddings were produced in this index's
    /// vector space, so a restore may index them as they are.
    ///
    /// A matching width is not enough: two models of one width (`MiniLM` and BGE
    /// are both 384) give unrelated vectors, and ranking one model's stored
    /// vectors against the other's query vector is silently wrong. An unstamped
    /// checkpoint could hold either, so it counts as unusable; its records are
    /// then embedded like freshly decoded ones, reusing this process's own
    /// vectors where the summary is unchanged (see [`Self::attach_embeddings`]).
    fn snapshot_vectors_usable(&self, snapshot: &IndexSnapshot) -> bool {
        snapshot.vector_space.is_some() && snapshot.vector_space == self.index.vector_space()
    }

    /// Decode the blobs behind `items` concurrently (bounded), returning the
    /// records that decoded cleanly.
    ///
    /// A note whose blob is a data fault (unreadable / undecryptable / sealed
    /// under an epoch this member lacks) is logged and dropped — the same per-note
    /// resilience the former serial per-note decode gave, so one bad blob never
    /// fails the whole sync. Gathering the records (rather than upserting each in a
    /// loop) is what lets the caller embed them in bulk and install them in one
    /// [`MemoryIndex::upsert_batch`](crate::MemoryIndex::upsert_batch). Fetch order is irrelevant: the caller has
    /// already `retain`ed the live set and the index is a map keyed by note id, so
    /// concurrent completion cannot change the result.
    ///
    /// The concurrency bound caps in-flight blob GETs so a large
    /// live set cannot open thousands of simultaneous connections; the futures are
    /// driven inline by the caller's runtime (nothing is spawned), so the core
    /// crate needs no runtime of its own.
    async fn decode_records(&self, items: Vec<(NoteId, NotePointer)>) -> Vec<IndexRecord> {
        let decoded: Vec<Option<IndexRecord>> = futures_util::stream::iter(items)
            .map(|(note_id, pointer)| async move {
                let decoded = self.decode_pointer(note_id, &pointer).await;
                self.record_decode_outcome(note_id, &decoded);
                match decoded {
                    Ok(record) => Some(record),
                    Err(err) => {
                        tracing::warn!(
                            note_id = %note_id,
                            object_key = %pointer.object_key,
                            error = %err,
                            "skipping note whose blob could not be decoded during sync"
                        );
                        None
                    }
                }
            })
            .buffer_unordered(NOTE_DECODE_CONCURRENCY)
            .collect()
            .await;
        decoded.into_iter().flatten().collect()
    }

    /// Remember whether `note_id` decoded, for `get` and [`MemoryStore::undecodable_notes`]. Only
    /// integrity and decryption failures are kept: a missing epoch key or a
    /// failed GET is not a fault of the stored note. A missing epoch key is kept
    /// apart, in `keyless`, which stops checkpoint writes.
    fn record_decode_outcome(&self, note_id: NoteId, decoded: &Result<IndexRecord, MemError>) {
        {
            let mut keyless = self.keyless.lock().unwrap_or_else(PoisonError::into_inner);
            match decoded {
                Err(MemError::KeyUnavailable { epoch }) => {
                    keyless.insert(note_id, *epoch);
                }
                // A failed read says nothing about the key, and the note is
                // still not indexed, so a keyless note stays keyless.
                Err(MemError::Storage(_) | MemError::BlobTooLarge { .. }) => {}
                Ok(_) | Err(_) => {
                    keyless.remove(&note_id);
                }
            }
        }
        let mut undecodable = self
            .undecodable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match decoded {
            Ok(_) => {
                undecodable.remove(&note_id);
            }
            Err(MemError::Integrity { reason, .. }) => {
                undecodable.insert(note_id, *reason);
            }
            Err(MemError::Crypto) => {
                undecodable.insert(note_id, IntegrityFailure::Undecryptable);
            }
            Err(_) => {}
        }
    }

    /// Capture the current converged state into an encrypted [`IndexSnapshot`] and
    /// persist it, returning the baseline Lamport the snapshot covers.
    ///
    /// Built from the op-log converged state — the same set [`MemoryStore::sync`]
    /// indexes — not from the live index, so the snapshot is correct even on a
    /// store whose index was never synced. Each live note's blob is decoded into an
    /// [`IndexRecord`] so a later restore can re-`upsert` it with its vector.
    ///
    /// # Errors
    ///
    /// Whatever [`OpLogStore::read_all`](crate::OpLogStore::read_all) / [`load_manifest`](crate::load_manifest) report, or whatever
    /// [`save_snapshot`](super::save_snapshot) reports (serialize / crypto / storage). A note whose blob
    /// cannot be decoded is logged + skipped exactly as in `sync`, so it is simply
    /// absent from the snapshot and will be decoded on a later tail if still live.
    /// [`MemError::KeyUnavailable`] when this process holds no key for a live
    /// note's epoch: that snapshot would lack the note and replace the team's
    /// checkpoint (see `maybe_persist_checkpoint`).
    pub async fn snapshot(&self) -> Result<u64, MemError> {
        // `snapshot` builds a checkpoint from the member-filtered view alone; it
        // never calls `retain`, so it has no use for `read_and_filter`'s raw-tip
        // second return value.
        let (members_view, _raw_lamport_tip) = self.read_and_filter().await?;
        let last_lamport = lamport_tip(&members_view);
        let converged = converge_with(&members_view, &self.reseal_policy());

        let items: Vec<(NoteId, NotePointer)> = converged
            .iter()
            .filter(|(_, state)| !state.tombstoned)
            .filter_map(|(note_id, state)| {
                state
                    .pointer
                    .as_ref()
                    .map(|pointer| (*note_id, pointer.clone()))
            })
            .collect();
        let outcomes: Vec<(NoteId, String, Result<IndexRecord, MemError>)> =
            futures_util::stream::iter(items)
                .map(|(note_id, pointer)| async move {
                    let object_key = pointer.object_key.clone();
                    let decoded = self.decode_pointer(note_id, &pointer).await;
                    (note_id, object_key, decoded)
                })
                .buffer_unordered(NOTE_DECODE_CONCURRENCY)
                .collect()
                .await;

        let mut records = Vec::with_capacity(outcomes.len());
        for (note_id, object_key, decoded) in outcomes {
            match decoded {
                Ok(mut record) => {
                    if let Some(state) = converged.get(&note_id) {
                        record.relations = state.relations.iter().copied().collect();
                        record.reinforcers.clone_from(&state.reinforcers);
                        record.last_reinforced = state.last_reinforced;
                    }
                    records.push(record);
                }
                Err(err @ MemError::KeyUnavailable { .. }) => return Err(err),
                Err(err) => tracing::warn!(
                    note_id = %note_id,
                    object_key = %object_key,
                    error = %err,
                    "skipping note whose blob could not be decoded while building a snapshot"
                ),
            }
        }
        records.sort_by_key(|record| record.note_id);

        // `persist_snapshot` re-seals each record under its own epoch key before it
        // enters the envelope (C1), so a pre-rotation note's plaintext never rides
        // inside the current-epoch envelope.
        self.persist_snapshot(records, last_lamport).await?;
        Ok(last_lamport)
    }

    /// Fetch, verify, and decrypt the blob behind a converged `pointer` into the
    /// [`IndexRecord`] to index for `note_id`.
    ///
    /// Every error returned is a *data* fault the caller treats as "skip this
    /// note": fetch failure, AEAD/UTF-8/JSON failure, or a missing epoch key (this
    /// member was never provisioned the epoch the note was sealed under — they
    /// simply cannot index those notes). It deliberately does NOT upsert, so
    /// [`MemoryStore::sync`] can tell a bad blob from a systemic index fault, and
    /// so a missing-epoch note is skipped-with-warn there rather than failing the
    /// whole sync (the complement of [`MemoryStore::get`], which errors on a
    /// missing epoch). `cid` is recomputed from the fetched ciphertext (the same
    /// value the op recorded), so a later [`MemoryStore::get`] integrity-checks
    /// against exactly what is stored. `lamport`/`key_epoch` come from the
    /// convergence pointer.
    pub(super) async fn decode_pointer(
        &self,
        note_id: NoteId,
        pointer: &NotePointer,
    ) -> Result<IndexRecord, MemError> {
        // Select the pointer's epoch key first: a member lacking this epoch cannot
        // decode the note, and returning the error here routes it into the
        // skip-with-warn path of `decode_records` / `snapshot`.
        let key = self.key_for_epoch(pointer.key_epoch)?;
        let ciphertext = self.fetch_note_blob(note_id, &pointer.object_key).await?;
        // Integrity gate against the SIGNED op's content hash, mirroring `get`
        // (line ~1655). `pointer.cid` rides on the note's winning `Remember`/`Edit`
        // op, so the op signature attests it; recomputing the hash of the fetched
        // bytes and comparing binds the blob to the signed op. Without this, the
        // sync/decode path would launder whatever bytes sit in the bucket into the
        // index as if op-attested: a party holding the epoch key but no valid
        // signing authority (a removed member with lingering bucket write, per the
        // monotonic-manifest threat model, or a MITM gateway that also holds the
        // key) could overwrite a historical blob in place under the same object key
        // and epoch — AEAD alone would still authenticate it. Store `pointer.cid`,
        // not the recomputed value, so `get`'s later gate checks against the signed
        // digest rather than one derived from the same untrusted bytes. A mismatch
        // routes into `decode_records`' skip-with-warn path.
        let cid = pointer.cid;
        if content_hash(&ciphertext) != cid {
            self.blob.evict_cache(&pointer.object_key).await;
            return Err(MemError::Integrity {
                id: note_id.to_string(),
                reason: IntegrityFailure::HashMismatch,
            });
        }
        // The object key is the AEAD associated data, so a blob relocated under a
        // foreign key fails authentication here and is skipped, never indexed under
        // the wrong identity.
        //
        // Only the hash mismatch above evicts the cached copy. Past it the bytes
        // are exactly the ones the signed op names, so a fresh GET returns the
        // same bytes and any failure below (an AEAD failure, which is also what
        // a wrong or stale epoch key produces, or a body that does not decode
        // or bind) would recur; evicting would only re-download it every time.
        let plaintext = open(&key, &ciphertext, pointer.object_key.as_bytes())?;
        let Ok(json) = std::str::from_utf8(&plaintext) else {
            return Err(MemError::Crypto);
        };
        let note = Note::from_json(json)?;
        // Same bind `get` applies: a custom member writer can seal
        // `scope.repo = Global` (or a foreign id/team) under a different
        // object-key repo. Without this, `in_scope` would show that note in
        // every repo's recall. Honest `remember`/`edit` cannot produce this.
        if !note_matches_object(&note, note_id, &self.team, &pointer.object_key) {
            return Err(MemError::Crypto);
        }
        // `pointer.author` is the signer of the content op the pointer names
        // (a re-seal keeps it). `remember` and `edit` both write the signer
        // into the body, so an honest note always agrees; a member sealing
        // another member's name into a body they sign must not get that name
        // shown by recall and `get`. Refused like the bind above, never
        // rewritten, so the record cannot enter the index at all.
        if note.author != pointer.author {
            return Err(MemError::Crypto);
        }

        // Bound a decoded (possibly untrusted-remote) note's tags/summary before
        // they enter this machine's in-memory index — the sync/convergence
        // ingestion boundary the local write-path caps do not cover — and strip
        // the characters a local write refuses from them, so every reader of
        // the index (recall, the brief, path notes) gets clean single-line text.
        let (summary, tags) = bound_index_fields(&note.summary, note.tags);
        let record = IndexRecord {
            note_id,
            object_key: pointer.object_key.clone(),
            cid,
            scope: note.scope,
            note_type: note.note_type,
            author: note.author,
            // The body's own claim, which nothing signs: a date in the future
            // would sort the note first in the brief and path notes and give
            // it full recency in recall for as long as it stays ahead (see
            // `bound_claimed_date`).
            updated: bound_claimed_date(note.updated),
            lamport: pointer.lamport,
            key_epoch: pointer.key_epoch,
            tags,
            summary,
            // Filled by the caller from the converged note state after decode
            // (`stamp_ranking_signals`); the note body carries neither typed
            // relations nor reinforcement — both ride on separate ops.
            relations: Vec::new(),
            reinforcers: BTreeSet::new(),
            last_reinforced: None,
            // Filled before the install, off the async workers (`embed_missing`).
            embedding: None,
        };
        // The fields above came out of bytes that match the op-attested hash, so
        // a later checkpoint record that states the same ones can be believed
        // (see `DecodedLedger`). Recorded after the clamp: an honest checkpoint's
        // records come from this function or from the local write path, which
        // refuses anything past the same bounds, so they need no clamping, and
        // an out-of-bounds claim never matches.
        self.decoded.record(&record);
        Ok(record)
    }
}

/// Set `clock`'s tip after a read: the highest effective value of a current
/// member's op this process has seen, the members view's tip, and this
/// author's own head (`my_raw_tip`, from the raw view, and the head `clock`
/// holds, which may be ahead of a lagging listing).
///
/// Not the maximum with the old tip. A member's ops raised it (by up to the
/// gap per op, see [`crate::oplog::MAX_LAMPORT_GAP`]); once the founder removes
/// that member, a tip that only grew would keep every op this process mints
/// stepping by the gap until it reached the raised value, for as long as the
/// process runs. So the old values are kept per author in `seen_tops`, and
/// the authors the manifest's `members` no longer lists are dropped: an author a listing
/// leaves out for one read keeps its place, a removed one does not. On an
/// open team (no manifest) nothing is dropped.
///
/// Lowering the tip is safe for every reader: the next op is bounded below
/// by this author's head (`mint_lamport`), so it still extends its chain, and
/// the taste view keys on the clock's generation, which only grows, not on
/// the tip. `retain`'s baseline does NOT drop with it on the sync that lowers
/// it: the baseline was taken before the read, and the removed member's
/// indexed notes still count in it until that sync prunes them. So an own
/// write landing after the read mints below the baseline; the exhausted-retry
/// fallback keeps it anyway (see [`index_apply`]), and an authoritative pass
/// retries on it.
pub(super) fn reseed_tip(
    clock: &mut OpClock,
    members_view: &VerifiedOps,
    members: Option<&BTreeSet<Ss58>>,
    my_raw_tip: u64,
) {
    for (op, eff) in members_view.iter_effective() {
        let top = clock.seen_tops.entry(op.author.clone()).or_insert(0);
        *top = (*top).max(eff);
    }
    if let Some(members) = members {
        clock.seen_tops.retain(|author, _| members.contains(author));
    }
    clock.lamport_tip = clock
        .seen_tops
        .values()
        .copied()
        .max()
        .unwrap_or(0)
        .max(lamport_tip(members_view))
        .max(my_raw_tip)
        .max(clock.my_last_lamport);
}

/// The [`RedactedVersions`] of the verified `ops` under `manifest`: a
/// `Redact` counts only when the manifest lists its signer (every one on an
/// open team), exactly as in the member view.
fn redacted_versions(ops: &VerifiedOps, manifest: Option<&TeamManifest>) -> RedactedVersions {
    let notes: BTreeSet<NoteId> = ops
        .iter()
        .filter(|op| {
            op.kind == OpKind::Redact
                && manifest.is_none_or(|manifest| manifest.members.contains(&op.author))
        })
        .map(|op| op.note_id)
        .collect();
    if notes.is_empty() {
        return RedactedVersions::default();
    }
    let versions = ops
        .iter()
        .filter(|op| notes.contains(&op.note_id))
        .map(|op| (op.note_id, op.object_key.clone()))
        .collect();
    RedactedVersions { notes, versions }
}

/// Keep only the ops whose author is a current team member, per `manifest`.
///
/// The shared membership filter behind [`MemoryStore::read_and_filter`] (what
/// `sync` converges into the index, so what `recall`/`get` show) and
/// [`MemoryStore::history`] (deriving its agent-visible `tombstoned`/
/// `redacted`/`links`, kept separate from the always-complete `entries` audit
/// trail) — factored out so the two call sites cannot drift into subtly
/// divergent filters. `None` (no manifest) means the team is OPEN
/// (backward-compatible): every verified op converges, unfiltered.
pub(super) fn filter_by_manifest(
    ops: VerifiedOps,
    manifest: Option<&TeamManifest>,
    policy: &ResealPolicy,
) -> VerifiedOps {
    match manifest {
        // Filtering a verified set to current members keeps it verified, so the
        // result is still a `VerifiedOps` the convergence callers can consume.
        // A `Reseal` signed by a founder or recovery key of a verified manifest
        // version is kept even when that key's owner is no longer a member (a
        // founder replaced by a recovery): convergence decides, by the version
        // the re-seal names, whether it applies (see `ResealPolicy`).
        Some(manifest) => ops.filter(|op| {
            manifest.members.contains(&op.author)
                || (matches!(op.kind, OpKind::Reseal { .. })
                    && policy.is_delegate_key(&op.author_key))
        }),
        None => ops,
    }
}

/// Name the first field of a snapshot record's sealed `body` that contradicts what
/// the op-log signed about the note, or `None` when the body agrees on every field
/// the op-log can speak to.
///
/// # Why this exists
///
/// The snapshot's confidential fields travel as a sealed body while only
/// `note_id`/`lamport`/`object_key`/`key_epoch` travel in the clear (see
/// [`SealedRecord`]). The incremental safety valve compares the CLEAR envelope; the
/// SEALED body is what actually gets indexed, and it carries its own copies of those
/// four fields plus `author`, `cid`, `scope`, `note_type`, `updated`, `tags` and
/// `summary`. Nothing previously required the two to agree, nor the body to agree
/// with the op-log — so the snapshot was a signature-bypass channel: the op-log
/// demands a signed op from an author for every statement it carries, while the
/// record body demanded a signature from nobody.
///
/// # Threat model
///
/// The party this guards against is a holder of the CURRENT epoch key — that is, a
/// **team member**, not the bucket. The bucket holds no epoch key and cannot seal a
/// record at all; a snapshot it tampers with fails AEAD authentication in
/// [`load_latest_snapshot`](super::load_latest_snapshot) and is skipped. So this is not a hostile-bucket defence.
/// What it closes is one member attributing a note to a DIFFERENT member — or
/// re-pointing, re-scoping or re-dating it — without that member ever signing
/// anything.
///
/// # What it does NOT check
///
/// `summary`, `tags`, `updated` and `note_type` are **not** verified here, because
/// the op-log makes no signed statement about them. A signed op carries only
/// `op_id`, `lamport`, `key_epoch`, `kind`, `note_id`, `object_key`, `cid` and
/// `prev_op_hash`; those four fields exist solely inside the note blob, bound to the
/// op-log by nothing but the blob's `cid`. A current-epoch key holder who leaves
/// every op-attested field true and rewrites only the summary (or tags, or
/// `updated`, or `note_type`) still passes this check. The caller closes that with
/// a second check: it indexes a record that passes only when this process has
/// decoded the same revision's blob and read the same four fields
/// (`DecodedLedger`), and decodes the blob otherwise.
///
/// `scope` IS checked, because it is recoverable from the op-attested `object_key`
/// (`{team}/{repo_segment}/{note_id}/ver_{ulid}`).
fn snapshot_body_disagreement(
    body: &IndexRecord,
    envelope: &SealedRecord,
    pointer: Option<&NotePointer>,
) -> Option<&'static str> {
    // No live pointer in the converged base means the op-log names no content for
    // this note, so there is nothing to check the body against.
    //
    // NOTE this arm is fail-OPEN — `None` reads as "no disagreement", so the record
    // would be accepted — unlike the fail-SAFE `Err` arm at the end of this function.
    // The asymmetry is tolerable only because the arm is unreachable, NOT because
    // accepting an unbacked record would be acceptable: the caller reaches this check
    // only for a record whose note is in `final_live` and absent from `tail_live`, and
    // `final_live` is built from `base_pointers`' own keys, so the lookup always hits.
    // Should a refactor make it reachable, flip it to `Some(..)`: such a note is by
    // definition absent from `base_pointers`, so the caller cannot re-decode it either
    // and dropping it is then the only safe answer.
    let pointer = pointer?;

    // The body's own note id is what the index keys on, so a body claiming a
    // different note than its envelope could overwrite an unrelated note's entry.
    if body.note_id != envelope.note_id {
        return Some("note_id");
    }

    if body.object_key != pointer.object_key {
        return Some("object_key");
    }

    if body.cid != pointer.cid {
        return Some("cid");
    }

    if body.lamport != pointer.lamport {
        return Some("lamport");
    }

    if body.key_epoch != pointer.key_epoch {
        return Some("key_epoch");
    }

    // `pointer.author` is the identity that SIGNED the winning Remember/Edit op.
    // `remember` and `edit` both stamp the note body's author from the same signer,
    // so the two agree for every note this crate writes; requiring it here is what
    // stops the snapshot from asserting an attribution no signature backs.
    if body.author != pointer.author {
        return Some("author");
    }

    match parse_object_key(&pointer.object_key) {
        Ok((scope, _, _)) if scope == body.scope => None,
        Ok(_) => Some("scope"),
        // An op-attested key this crate cannot parse is not a key it minted, so the
        // scope the body claims cannot be corroborated either way.
        Err(_) => Some("object_key"),
    }
}

/// Whether `snapshot` still carries a record for any of `note_ids`.
fn holds_any(snapshot: &IndexSnapshot, note_ids: &BTreeSet<NoteId>) -> bool {
    !note_ids.is_empty()
        && snapshot
            .records
            .iter()
            .any(|record| note_ids.contains(&record.note_id))
}

/// Copy each note's converged ranking signals — its OUTGOING typed relations and
/// its reinforcement (distinct reinforcers + last-reinforced time) — onto its
/// freshly-built index record.
///
/// A record built by [`MemoryStore::decode_pointer`] reflects only the note body,
/// which carries none of these: relations ride on `Relate` ops and reinforcement
/// on `Reinforce` ops, both separate from the content op. So the sync/snapshot
/// paths stamp them here from the SAME converged state the live pointers were
/// drawn from, which is what feeds recall's demotion and boost. A record whose
/// note is absent from `converged` (should not happen — records come from the live
/// set) keeps its empty defaults.
fn stamp_ranking_signals(records: &mut [IndexRecord], converged: &ConvergedState) {
    for record in records {
        if let Some(state) = converged.get(&record.note_id) {
            record.relations = state.relations.iter().copied().collect();
            record.reinforcers.clone_from(&state.reinforcers);
            record.last_reinforced = state.last_reinforced;
        }
    }
}

/// Whether `sync_incremental_inner` needed to split the member view into base
/// and tail or reused the whole view as base (when no tail ops exist).
enum SplitView {
    Whole(VerifiedOps),
    Partitioned(VerifiedOps, VerifiedOps),
}

/// Partition the converged tail into newly live pointers and tombstoned ids,
/// adding the notes a tail `Reseal` moved (see [`restamp_tail_reseals`]).
fn classify_tail(
    tail: &VerifiedOps,
    full: &ConvergedState,
) -> (BTreeMap<NoteId, NotePointer>, BTreeSet<NoteId>) {
    let mut live = BTreeMap::new();
    let mut dead = BTreeSet::new();
    for (note_id, state) in &converge(tail) {
        if state.tombstoned {
            dead.insert(*note_id);
        } else if let Some(pointer) = state.pointer.as_ref() {
            live.insert(*note_id, pointer.clone());
        }
    }
    restamp_tail_reseals(tail, full, &mut live);
    (live, dead)
}

/// Add to `tail_live` every note a tail `Reseal` moved, at its pointer in the
/// FULL converged view.
///
/// A `Reseal` names a content op by hash, and that op is usually in the base
/// (the note was written long before the re-seal), so `converge(tail)` alone
/// cannot apply it and reports no pointer for the note. The full converged view
/// is the authority: a note it shows live gets that pointer, which names the
/// re-sealed blob, so the note is decoded again from it. A note it shows
/// tombstoned or redacted is left alone; the live-set computation drops it.
fn restamp_tail_reseals(
    tail: &VerifiedOps,
    full: &ConvergedState,
    tail_live: &mut BTreeMap<NoteId, NotePointer>,
) {
    for op in tail.iter() {
        if !matches!(op.kind, OpKind::Reseal { .. }) {
            continue;
        }
        let Some(state) = full.get(&op.note_id) else {
            continue;
        };
        if state.tombstoned {
            continue;
        }
        if let Some(pointer) = state.pointer.as_ref() {
            tail_live.insert(op.note_id, pointer.clone());
        }
    }
}

/// Extract the live (non-tombstoned, pointer-bearing) notes from a converged
/// state.
fn live_pointers(converged: &ConvergedState) -> BTreeMap<NoteId, NotePointer> {
    converged
        .iter()
        .filter_map(|(note_id, state)| {
            if state.tombstoned {
                return None;
            }
            state
                .pointer
                .as_ref()
                .map(|pointer| (*note_id, pointer.clone()))
        })
        .collect()
}

/// Remove every note the full converged history marks `redacted` from an
/// incremental sync's live sets.
///
/// A note REDACTED anywhere in the full member view must never re-enter the index,
/// even when the incremental TAIL still shows a live pointer for it. Redact is
/// absorbing under a full converge, but [`MemoryStore::sync_incremental`]'s
/// base/tail split can place the Redact in the checkpoint base and a later Edit in
/// the tail (a partitioned/EC-lagged machine that never observed the Redact):
/// `converge(&tail)` alone then reports the note live, so the shortcut would
/// resurrect it — diverging from `replay_full` and surfacing in recall a note that
/// was redacted for secrets/PII. `converged` (over the WHOLE member view) is the
/// authority. Tombstoned-but-not-redacted notes are deliberately NOT dropped: a
/// tombstone-then-resurrect is a by-design convergence outcome; only the absorbing
/// `redacted` flag diverges between the incremental and full paths.
pub(super) fn drop_redacted(
    converged: &ConvergedState,
    final_live: &mut BTreeSet<NoteId>,
    tail_live: &mut BTreeMap<NoteId, NotePointer>,
) {
    for (note_id, state) in converged {
        if state.redacted {
            final_live.remove(note_id);
            tail_live.remove(note_id);
        }
    }
}

/// The live records of a checkpoint that the signed op-log does not
/// contradict, split by whether this process can vouch for the fields no op
/// attests (see `collect_live_snapshot_records`).
#[derive(Default)]
struct CheckpointRecords {
    /// Records this process decoded from their blobs itself and found equal:
    /// indexed as they are.
    attested: Vec<IndexRecord>,
    /// What is kept of the records taken on the checkpoint's word so far: the
    /// vector of each that carries one, with the summary it was stated for. The
    /// notes themselves are decoded from their blobs.
    claims: BTreeMap<NoteId, (String, Vec<f32>)>,
    /// Subset of `attested` reused directly from `self.index` on a warm resync
    /// whose vector already lives in `self.index` and needs no copy/re-embed.
    reuse_indexed: BTreeSet<NoteId>,
}

/// Give each freshly decoded record the vector its checkpoint claim carried,
/// when the claim's summary is the decoded one.
///
/// Without this, a process's first sync would embed every live note again:
/// minutes of CPU that the checkpoint's vectors exist to save. A vector is
/// only as trustworthy as the checkpoint (see [`VectorLedger`]); requiring the
/// same summary keeps a claim with rewritten text from also choosing the
/// vector of the true note.
fn keep_claimed_vectors(
    decoded: &mut [IndexRecord],
    mut claims: BTreeMap<NoteId, (String, Vec<f32>)>,
) {
    for record in decoded {
        record.embedding = take_vector(&mut claims, record);
    }
}

/// Whether `record` still needs an embedding: none, or the empty vector an index
/// without an embedder hands back.
fn lacks_embedding(record: &IndexRecord) -> bool {
    record.embedding.as_ref().is_none_or(Vec::is_empty)
}

/// Take the vector held for `record`'s note, if it was computed for the summary
/// the record has now. A vector for an older summary is dropped.
fn take_vector(
    held: &mut BTreeMap<NoteId, (String, Vec<f32>)>,
    record: &IndexRecord,
) -> Option<Vec<f32>> {
    held.remove(&record.note_id)
        .filter(|(summary, _)| *summary == record.summary)
        .map(|(_, vector)| vector)
}
