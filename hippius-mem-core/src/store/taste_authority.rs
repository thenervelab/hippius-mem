//! The founder-signed coding-taste view ([`TasteAuthority`]) and the reads
//! built on it: see [`crate::taste_governance`] for the model.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::crypto::{content_hash, open};
use crate::domain::{Blake3Hash, Note, NoteId, NoteType, RepoScope, Ss58};
use crate::error::{IntegrityFailure, MemError};
use crate::identity::TeamManifest;
use crate::index::IndexRecord;
use crate::objkey::parse_object_key;
use crate::oplog::{LinkRel, NotePointer, Op, OpKind, VerifiedOps};
use crate::taste::{TasteTopic, taste_topic_of};
use crate::taste_governance::{
    BoundBasis, BoundNote, FormerFounder, FounderBoundWritten, PendingProposal, ProposalBody,
    ProposalDecision, ProposalDecisions, ProposalSource, ProposalStatus, RedactedTaste,
    TasteAuthority, UnreadableBound, UnsanctionedTaste, decision_for, direct_write_proposals,
    founder_bound_note_id, founder_bound_of, founder_bound_tags, group_seconds,
    is_founder_bound_id, proposal_topic_of, taste_fingerprint,
};

use super::crud::note_matches_object;
use super::{MemoryStore, RememberInput, Written};

/// File name of the taste knowledge a store keeps between processes (see
/// [`MemoryStore::with_taste_state_file`]).
pub const TASTE_STATE_FILENAME: &str = "taste-state.json";

/// Format version of [`TASTE_STATE_FILENAME`]. A file of another version is
/// ignored (and rewritten), never half-read.
const TASTE_STATE_VERSION: u32 = 1;

/// How long an "open team" verdict (no manifest, no pinned founder) is reused
/// before the manifest is read again. Only open teams pay that read: a team
/// with an owner resolves it from the manifest the last sync applied.
const OPEN_TEAM_RECHECK: Duration = Duration::from_secs(60);

/// How long a view holding state the index does not reflect (a proposal a
/// teammate forgot) is reused while the lamport tip stands still. The tip
/// moves with almost every new op, but a proposer whose clock lags can sign
/// one below it, so this bounds how stale such a view can get.
const LOG_ONLY_RECHECK: Duration = Duration::from_secs(60);

/// Longest wait for another process writing the taste knowledge file. The
/// write is best-effort: past this, the knowledge stays in this process and
/// is written with the next change.
const STATE_LOCK_TIMEOUT: Duration = Duration::from_millis(500);

/// What a founder-signed version decoded to: its index-shaped metadata and,
/// for a proposal, its body. `None` for a version that is neither a taste
/// profile, a proposal nor a founder bound, so it is never opened again.
type DecodedVersion = Option<(IndexRecord, Option<String>)>;

/// The cached [`TasteAuthority`] and what building it needs from earlier
/// builds and manifest resolutions.
#[derive(Debug, Default)]
pub(super) struct TasteAuthorityCache {
    /// The view, the [`taste_fingerprint`] it was built for, the lamport tip
    /// it was built at and, when it holds state the index does not reflect (a
    /// proposal a teammate forgot), when it was built. The index alone cannot
    /// tell a profile that never existed from one redacted since, so a moved
    /// tip rebuilds the view too.
    view: Option<(Blake3Hash, u64, Option<Instant>, Arc<TasteAuthority>)>,
    /// When an op-log read in this process last found this team without an
    /// owner. Within [`OPEN_TEAM_RECHECK`] of it the open view is reused, and
    /// is the fallback while no owner is known (see
    /// [`MemoryStore::taste_fallback`]). Never persisted: a team can gain an
    /// owner while this machine is down.
    open_checked: Option<Instant>,
    /// Versions that are not the index's current version, by content hash. A
    /// version's bytes never change, so an entry never goes stale.
    decoded: HashMap<Blake3Hash, DecodedVersion>,
    /// The founder of every manifest version in a chain this process verified.
    /// Grow-only, like the re-seal grants: two different manifests cannot both
    /// be version N of one chain, so the first one verified is kept.
    founders: BTreeMap<u64, Ss58>,
    /// The topic of each founder-signed note last read as a taste profile
    /// (persisted). Lets a later redaction of a profile be reported with its
    /// topic.
    known_kind: HashMap<NoteId, TasteTopic>,
    /// Notes `known_kind` dropped since `state_file` was written (they
    /// resolved to something other than a profile), so the next save
    /// removes them from the file too rather than merging them back.
    dropped_kinds: HashSet<NoteId>,
    /// Every founder bound version this machine has read, by content hash
    /// (persisted). A redaction deletes the only copy of what a bound says;
    /// this is what lets a reader tell a redacted bound from a redacted
    /// ordinary note, and restore the bound exactly.
    known_bounds: HashMap<Blake3Hash, KnownBound>,
    /// Where [`Self::known_kind`] and [`Self::known_bounds`] are kept between
    /// processes, if anywhere.
    state_file: Option<PathBuf>,
    /// Whether `state_file` has been read into this cache.
    state_loaded: bool,
    /// Whether the persisted fields changed since `state_file` was written.
    state_dirty: bool,
    /// How many builds have finished (successfully or not). A caller that
    /// waited on [`Self::build`] while this moved may take that build's
    /// outcome.
    builds_done: u64,
    /// Held while a view is built, with the outcome of the last build:
    /// concurrent callers (the edit hook's detached reads among them) wait
    /// for one op-log read and share its outcome, success or failure, instead
    /// of each starting their own in turn.
    build: Arc<tokio::sync::Mutex<Option<BuildOutcome>>>,
}

/// The outcome of one view build, as the callers that waited on it see it,
/// with the clock move count this store had seen (see
/// `MemoryStore::lamport_seen`) and the [`taste_fingerprint`] of the index
/// when the build started: a caller that saw a higher count on arrival (its
/// own write, say), or another fingerprint (a refresh that brought ops signed
/// below the tip), never takes it.
type BuildOutcome = (u64, Blake3Hash, Result<Arc<TasteAuthority>, String>);

/// What a founder bound version said, kept so a redaction of it is known for
/// what it was.
#[derive(Clone, Debug, PartialEq, Eq)]
struct KnownBound {
    /// The bound note.
    note: NoteId,
    /// The key it bounds.
    target: Ss58,
    /// The last op of that key's chain it lets count.
    through: Option<Blake3Hash>,
}

/// The on-disk form of the persisted taste knowledge: profile topics by note
/// and founder bounds by content hash. Plain strings, parsed back entry by
/// entry, so one unreadable entry costs only itself. A `null` kind (written
/// by an earlier build of this format) is skipped.
#[derive(Serialize, Deserialize, Default)]
struct TasteStateFile {
    version: u32,
    #[serde(default)]
    kinds: BTreeMap<String, Option<String>>,
    #[serde(default)]
    bounds: Vec<TasteStateBound>,
}

/// One [`KnownBound`] on disk.
#[derive(Serialize, Deserialize, Clone)]
struct TasteStateBound {
    cid: String,
    note: String,
    target: String,
    #[serde(default)]
    through: Option<String>,
}

/// What the founders' own ops converge to (see `MemoryStore::founder_notes`).
#[derive(Default)]
struct FounderNotes {
    /// The founder-signed version of every live profile.
    profiles: Vec<IndexRecord>,
    /// Founder-signed decisions, by proposal note and proposer.
    decisions: ProposalDecisions,
    /// Founder-signed taste a teammate redacted.
    redacted: Vec<RedactedTaste>,
    /// Notes with a founder-signed version that is not a proposal (a profile,
    /// a bound, any other note, or one that cannot be read): never listed as
    /// a pending proposal, so a teammate who rewrites such a note into one
    /// cannot get the owner's decision signed over it.
    owned: BTreeSet<NoteId>,
}

/// What the founder bound notes say (see `MemoryStore::founder_bounds`).
#[derive(Default)]
struct Bounds {
    /// The op hashes each bounded key may contribute.
    allowed: HashMap<Ss58, HashSet<Blake3Hash>>,
    /// Founder bounds that cannot be read and that this machine knows were
    /// bounds.
    unreadable: Vec<UnreadableBound>,
    /// The keys that count for nothing only because of `unreadable`: not
    /// bounded in the sense of [`FormerFounder::bounded`].
    wiped: HashSet<Ss58>,
    /// Every bound read.
    notes: Vec<BoundNote>,
}

/// A founder-signed bound version that could not be read, known for one.
enum LostBound {
    /// This machine read (or wrote) it, so it knows what it said.
    Known(KnownBound, Vec<Ss58>),
    /// Known for a bound only from its marked id.
    Marked(NoteId, Vec<Ss58>),
}

/// How a founder-signed version read: one this module cares about, one it
/// does not, or one that could not be opened (and why).
enum VersionRead {
    /// A profile, proposal or founder bound (with the body for a proposal when
    /// asked for).
    Taste(Box<IndexRecord>, Option<String>),
    /// Any other note.
    Other,
    /// Could not be opened (a missing epoch key, a scrubbed blob, a failed
    /// fetch).
    Unreadable(MemError),
}

/// Whether `err`, from opening a note version, may go away on a retry (a
/// failed fetch) rather than describe the version for good (gone, tampered
/// with, sealed under a key this machine lacks).
fn transient(err: &MemError) -> bool {
    matches!(err, MemError::Storage(_) | MemError::Io(_))
}

impl MemoryStore {
    /// The team owner whose signature makes coding taste authoritative: the
    /// founder of the member manifest this store last applied, or else the
    /// pinned founder. `None` for an open team, or before the first sync of a
    /// team without a pinned founder. No I/O.
    ///
    /// Only the owner writes taste directly. Former founders' signed taste
    /// keeps counting (see [`crate::taste_governance`]), but they write
    /// proposals like any member.
    #[must_use]
    pub fn taste_owner(&self) -> Option<Ss58> {
        self.applied_manifest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|manifest| manifest.founder.clone())
            .or_else(|| self.founder.clone())
    }

    /// Count a move of `clock` (its tip or this author's head) since the last
    /// call, and mirror the count lock-free. Called, with `writer` held,
    /// wherever the clock moves.
    pub(super) fn observe_lamport(&self, clock: &mut super::OpClock) {
        let now = (clock.lamport_tip, clock.my_last_hash);
        if clock.counted != now {
            clock.counted = now;
            clock.generation = clock.generation.saturating_add(1);
        }
        self.lamport_seen
            .fetch_max(clock.generation, std::sync::atomic::Ordering::AcqRel);
    }

    /// How many times [`Self::observe_lamport`] has seen the clock move: a
    /// value that only grows, and grows whenever the clock's tip or this
    /// author's head moves. Never waits on `writer`, which a write holds
    /// across its op PUT.
    ///
    /// Not the Lamport tip itself, which a sync can lower when a removed
    /// member's ops were what raised it; keyed on the tip, a cache would then
    /// miss every op written until the tip climbed back. It can trail the
    /// clock only while a holder of `writer` is between moving the clock and
    /// mirroring it, so a cache keyed on it at worst rebuilds once more.
    fn lamport_seen(&self) -> u64 {
        self.lamport_seen.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Keep what this store learns about founder-signed notes (which were
    /// taste profiles, which were founder bounds and what they said) in
    /// `file`, so a new process starts with it. `None` (the default from
    /// [`new`](Self::new)) keeps it in memory only: a restarted process then
    /// knows a lost founder bound for one only from its marked id, and a
    /// lost profile not at all.
    ///
    /// The file holds note ids, taste topics, addresses and op hashes, no
    /// note content. It is read once, before the first taste view is built,
    /// and written whenever a build learns something new: under a lock file
    /// beside it, merged with what other processes wrote there since, in a
    /// directory only this user can open.
    #[must_use]
    pub fn with_taste_state_file(self, file: Option<PathBuf>) -> Self {
        {
            let mut cache = self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            cache.state_file = file;
            cache.state_loaded = false;
        }
        self
    }

    /// Record that this store just wrote `record`: when it signs as the taste
    /// owner and the version is a taste profile, a teammate's later redaction
    /// of it is reported with its topic even if no view was built in between,
    /// and when it is a founder bound, a redaction of it is known for one.
    /// Called after a write commits to the index. No I/O.
    pub(super) fn note_written_taste(&self, record: &IndexRecord) {
        if self.taste_owner().as_ref() != Some(&self.author) {
            return;
        }
        if let Some(topic) = taste_topic_of(record) {
            self.taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .learn_kind(record.note_id, Some(topic));
        } else if let Some(bound) = founder_bound_of(record)
            && let Ok(target) = Ss58::new(bound.founder.to_owned())
        {
            self.taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .learn_bound(
                    record.cid,
                    KnownBound {
                        note: record.note_id,
                        target,
                        through: bound.through,
                    },
                );
        }
    }

    /// Read the persisted taste knowledge into the cache, once per process.
    /// What this process learned already wins over the file. A missing or
    /// unreadable file is an empty one.
    async fn load_taste_knowledge(&self) {
        let file = {
            let mut cache = self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if cache.state_loaded {
                return;
            }
            if cache.state_file.is_none() {
                cache.state_loaded = true;
                return;
            }
            cache.state_file.clone()
        };
        let Some(file) = file else {
            return;
        };
        let read = tokio::task::spawn_blocking(move || std::fs::read(file)).await;
        let parsed = match read {
            Ok(Ok(bytes)) => match decode_taste_state(&bytes) {
                Ok(state) => Some(state),
                Err(reason) => {
                    tracing::warn!(reason, "taste knowledge unusable; starting without it");
                    None
                }
            },
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => None,
            Ok(Err(err)) => {
                tracing::warn!(%err, "taste knowledge unreadable; starting without it");
                None
            }
            Err(err) => {
                tracing::warn!(%err, "taste knowledge read did not finish; starting without it");
                None
            }
        };
        let mut cache = self
            .taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(state) = parsed {
            cache.absorb(state);
        }
        cache.state_loaded = true;
    }

    /// Write the persisted taste knowledge when it changed. Best-effort: a
    /// failed write is logged, and the knowledge stays in this process (and
    /// is written with the next change).
    ///
    /// Several processes share the file (the daemon, stdio sessions, the
    /// CLI), so the write holds a lock file beside it, re-reads it, and
    /// writes the union of its entries and this process's, which this process
    /// then also adopts. The snapshot is taken under that lock, so two saves
    /// in one process cannot land out of order either.
    async fn save_taste_knowledge(&self) {
        let file = {
            let cache = self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match cache.state_file.clone() {
                Some(file) if cache.state_dirty => file,
                _ => return,
            }
        };
        let mut lock_path = file.clone().into_os_string();
        lock_path.push(".lock");
        let lock_path = PathBuf::from(lock_path);
        let lock = crate::file_lock::acquire_exclusive(
            &lock_path,
            STATE_LOCK_TIMEOUT,
            crate::file_lock::LOCK_POLL_INTERVAL,
        )
        .await;
        let Ok(_lock) = lock else {
            tracing::warn!("taste knowledge not saved: its lock is busy or unusable");
            return;
        };
        let (snapshot, dropped) = {
            let mut cache = self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            cache.state_dirty = false;
            let dropped: Vec<NoteId> = cache.dropped_kinds.iter().copied().collect();
            (cache.state_snapshot(), dropped)
        };
        let dropped_ids: Vec<String> = dropped.iter().map(ToString::to_string).collect();
        let merged =
            tokio::task::spawn_blocking(move || merge_taste_state(&file, snapshot, &dropped_ids))
                .await;
        let failed = match merged {
            Ok(Ok(merged)) => {
                let mut cache = self
                    .taste_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for id in &dropped {
                    cache.dropped_kinds.remove(id);
                }
                cache.absorb(merged);
                return;
            }
            Ok(Err(err)) => err.to_string(),
            Err(err) => err.to_string(),
        };
        tracing::warn!(err = %failed, "taste knowledge not saved");
        self.taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .state_dirty = true;
    }

    /// The taste view for when [`Self::taste_authority`] fails: the
    /// index-only view under a known owner; the open view when no owner is
    /// known and an op-log read in this process found the team open within
    /// the last minute; otherwise no taste at all (an owner this machine has
    /// not determined is not an open team, and a team read open before a
    /// restart may have gained one since). No I/O beyond listing the index.
    #[must_use]
    pub fn taste_fallback(&self) -> TasteAuthority {
        let records = self.list_records().unwrap_or_default();
        let owner = self.taste_owner();
        if owner.is_none()
            && self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .open_checked
                .is_some_and(|at| at.elapsed() < OPEN_TEAM_RECHECK)
        {
            return TasteAuthority::open();
        }
        TasteAuthority::unavailable(&records, owner)
    }

    /// Remember the founder of every manifest in `chain`, a chain of custody
    /// this process verified, so its signed taste keeps counting after a
    /// founder recovery. Called wherever the re-seal grants are recorded.
    pub(super) fn record_taste_founders(&self, chain: &[TeamManifest]) {
        let mut cache = self
            .taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for manifest in chain {
            cache
                .founders
                .entry(manifest.version)
                .or_insert_with(|| manifest.founder.clone());
        }
    }

    /// The founders whose signed taste counts under `owner`, newest first:
    /// `owner` itself, then every other founder of a verified manifest
    /// version, by the newest version it founded. No I/O.
    fn taste_founders(&self, owner: &Ss58) -> Vec<(Ss58, u64)> {
        let mut newest: BTreeMap<Ss58, u64> = BTreeMap::new();
        {
            let cache = self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (version, founder) in &cache.founders {
                let slot = newest.entry(founder.clone()).or_insert(*version);
                *slot = (*slot).max(*version);
            }
        }
        newest.remove(owner);
        let mut founders: Vec<(Ss58, u64)> = newest.into_iter().collect();
        founders.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        founders.insert(0, (owner.clone(), u64::MAX));
        founders
    }

    /// The addresses [`taste_fingerprint`] is keyed on for `owner`.
    fn fingerprint_founders(&self, owner: Option<&Ss58>) -> Vec<Ss58> {
        owner.map_or_else(Vec::new, |owner| {
            self.taste_founders(owner)
                .into_iter()
                .map(|(founder, _)| founder)
                .collect()
        })
    }

    /// The founder-signed coding-taste view (see [`crate::taste_governance`]).
    ///
    /// Cached under a digest of the index records it depends on, so while the
    /// index does not change this costs no I/O. When it does, the view is
    /// rebuilt from the op-log: the founders' own ops (bounded by any
    /// founder bound) are converged alone, so a teammate's `Edit`, `Forget` or
    /// demoting relation of a founder profile never reaches it, and each
    /// version the index does not hold is opened once and remembered by
    /// content hash.
    ///
    /// One build runs at a time. A caller that arrives while one is running
    /// waits for it and takes its outcome, success or failure, rather than
    /// starting another, provided that build started at or after the clock
    /// move count the caller saw on arrival and over the same index digest:
    /// during an outage N callers cost one failing read, not N in a row, and a
    /// caller that wrote before it arrived (moving the clock), or whose refresh brought
    /// ops signed below the tip (changing the index), never takes a view built
    /// before that.
    ///
    /// # Errors
    ///
    /// Whatever reading the manifest or the op-log, or listing the index,
    /// reports, and a failed fetch of a founder-signed version that may be a
    /// founder bound (so a view built without it could count a repudiated
    /// key). A version that is gone for good (redacted, tampered with, sealed
    /// under a key this machine lacks) is not an error: see
    /// [`TasteAuthority::unreadable_bounds`]. A caller that waited on another
    /// caller's failed build gets [`MemError::Storage`] describing it.
    pub async fn taste_authority(&self) -> Result<Arc<TasteAuthority>, MemError> {
        let arrived_at = self.lamport_seen();
        let arrived_with = self.current_taste_fingerprint()?;
        if let Some(view) = self.cached_taste_authority()? {
            return Ok(view);
        }
        let (gate, seen) = {
            let cache = self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (Arc::clone(&cache.build), cache.builds_done)
        };
        let mut last = gate.lock().await;
        let done = self
            .taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .builds_done;
        if done != seen
            && let Some((started_at, started_with, outcome)) = last.as_ref()
            && *started_at >= arrived_at
            && *started_with == arrived_with
        {
            return outcome.clone().map_err(|err| {
                MemError::Storage(format!("the coding-taste view could not be built: {err}"))
            });
        }
        if let Some(view) = self.cached_taste_authority()? {
            return Ok(view);
        }
        let started_at = self.lamport_seen();
        let started_with = self.current_taste_fingerprint()?;
        let built = self.build_taste_view().await;
        *last = Some((
            started_at,
            started_with,
            built.as_ref().map(Arc::clone).map_err(ToString::to_string),
        ));
        self.taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .builds_done += 1;
        drop(last);
        self.save_taste_knowledge().await;
        built
    }

    /// Build the view from the op-log and cache it (see
    /// [`Self::taste_authority`], whose build lock the caller holds).
    async fn build_taste_view(&self) -> Result<Arc<TasteAuthority>, MemError> {
        self.load_taste_knowledge().await;
        let records = self.list_records()?;
        // Not `self.writer.lock()`: a write (a background reinforce, say)
        // holds it across its op PUT, and the edit hook's taste read must not
        // queue behind that.
        let lamport_tip = self.lamport_seen();

        let (members_view, _) = self.read_and_filter().await?;
        // `read_and_filter` applied the current manifest, so this is fresh.
        let Some(owner) = self.taste_owner() else {
            let view = Arc::new(TasteAuthority::open());
            let mut cache = self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            cache.open_checked = Some(Instant::now());
            cache.view = Some((
                taste_fingerprint(&records, &[]),
                lamport_tip,
                None,
                Arc::clone(&view),
            ));
            return Ok(view);
        };
        let founders = self.taste_founders(&owner);
        let view = Arc::new(
            self.build_taste_authority(&records, &members_view, owner, &founders)
                .await?,
        );
        let addresses: Vec<Ss58> = founders.into_iter().map(|(founder, _)| founder).collect();
        let by_cid: HashSet<(NoteId, Blake3Hash)> = records
            .iter()
            .map(|record| (record.note_id, record.cid))
            .collect();
        // A proposal a teammate forgot, or a bound that could not be read
        // (perhaps only for now), is state the index does not reflect.
        let log_only = !view.unreadable_bounds.is_empty()
            || view
                .proposals
                .iter()
                .any(|p| !by_cid.contains(&(p.note_id, p.cid)));
        // Keyed on the tip from BEFORE the op-log read: an op landing during
        // the build moves the clock past it, so the next call rebuilds rather
        // than keeping a view that may lack that op.
        let log_only_at = log_only.then(Instant::now);
        let mut cache = self
            .taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.open_checked = None;
        cache.view = Some((
            taste_fingerprint(&records, &addresses),
            lamport_tip,
            log_only_at,
            Arc::clone(&view),
        ));
        Ok(view)
    }

    /// The [`taste_fingerprint`] of the index as it stands now.
    fn current_taste_fingerprint(&self) -> Result<Blake3Hash, MemError> {
        let owner = self.taste_owner();
        let founders = self.fingerprint_founders(owner.as_ref());
        Ok(taste_fingerprint(&self.list_records()?, &founders))
    }

    /// The cached view, when it still answers for the index and lamport tip
    /// as they stand now. No I/O beyond listing the index.
    ///
    /// An open team's view depends on no record (every indexed profile
    /// counts), so it is reused while no owner is known and the manifest was
    /// read within [`OPEN_TEAM_RECHECK`], whatever was written since: an open
    /// team's taste reads and writes then need no op-log read at all.
    fn cached_taste_authority(&self) -> Result<Option<Arc<TasteAuthority>>, MemError> {
        let owner = self.taste_owner();
        {
            let cache = self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let open_fresh = cache
                .open_checked
                .is_some_and(|at| at.elapsed() < OPEN_TEAM_RECHECK);
            if let Some((_, _, _, view)) = &cache.view
                && view.is_open()
            {
                return Ok((owner.is_none() && open_fresh).then(|| Arc::clone(view)));
            }
        }
        let records = self.list_records()?;
        let lamport_tip = self.lamport_seen();
        let quick = self.fingerprint_founders(owner.as_ref());
        let fingerprint = taste_fingerprint(&records, &quick);
        let cache = self
            .taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(match &cache.view {
            Some((key, tip, log_only_at, view))
                if *key == fingerprint
                    && *tip == lamport_tip
                    && log_only_at.is_none_or(|at| at.elapsed() < LOG_ONLY_RECHECK) =>
            {
                Some(Arc::clone(view))
            }
            _ => None,
        })
    }

    /// Build the view of a team owned by `owner` from `members_view`, the
    /// member-filtered op-log. `founders` is [`Self::taste_founders`].
    async fn build_taste_authority(
        &self,
        records: &[IndexRecord],
        members_view: &VerifiedOps,
        owner: Ss58,
        founders: &[(Ss58, u64)],
    ) -> Result<TasteAuthority, MemError> {
        let by_id: HashMap<NoteId, &IndexRecord> = records
            .iter()
            .map(|record| (record.note_id, record))
            .collect();
        let Bounds {
            allowed: bounds,
            unreadable: unreadable_bounds,
            wiped,
            notes: bound_notes,
        } = self.founder_bounds(members_view, founders, &by_id).await?;
        let rank: HashMap<&Ss58, usize> = founders
            .iter()
            .enumerate()
            .map(|(idx, (founder, _))| (founder, idx))
            .collect();
        // A chain founder counts unless bounded; any other key only through
        // the chain an owner-signed bound adopts.
        let trusted = |op: &Op| match bounds.get(&op.author) {
            Some(allowed) => allowed.contains(&op.hash()),
            None => rank.contains_key(&op.author),
        };

        let mut redactors: BTreeMap<NoteId, BTreeSet<Ss58>> = BTreeMap::new();
        for op in members_view.iter() {
            if matches!(op.kind, OpKind::Redact) && !trusted(op) {
                redactors
                    .entry(op.note_id)
                    .or_default()
                    .insert(op.author.clone());
            }
        }

        let founder_ops = members_view.subset(|op| trusted(op));
        let FounderNotes {
            profiles,
            decisions,
            redacted,
            owned,
        } = self.founder_notes(&founder_ops, &redactors, &by_id).await;

        let (proposals, proposal_origins) = self
            .proposal_versions(members_view, &owner, &trusted, &decisions, &owned, &by_id)
            .await;
        let unsanctioned = unsanctioned_taste(records, &owner, &profiles);
        let former_founders = former_founders(founders, &bounds, &wiped);
        Ok(TasteAuthority {
            owner: Some(owner),
            former_founders,
            profiles,
            decisions,
            unsanctioned,
            proposals,
            proposal_origins,
            redacted,
            unreadable_bounds,
            bound_notes,
            degraded: false,
        })
    }

    /// Converge the founders' ops (`founder_ops`) into the profiles and
    /// decisions that count, and the founder versions `redactors` scrubbed.
    async fn founder_notes(
        &self,
        founder_ops: &VerifiedOps,
        redactors: &BTreeMap<NoteId, BTreeSet<Ss58>>,
        by_id: &HashMap<NoteId, &IndexRecord>,
    ) -> FounderNotes {
        let policy = self.reseal_policy();
        let converged = crate::oplog::converge_with(founder_ops, &policy);
        let mut notes = FounderNotes::default();
        let mut decided_by_supersede: Vec<(NoteId, NoteId)> = Vec::new();
        let mut decided_notes: Vec<DecidedNote> = Vec::new();
        let mut known: Vec<(NoteId, Option<TasteTopic>)> = Vec::new();
        for (id, state) in converged {
            if state.tombstoned || state.redacted {
                continue;
            }
            let Some(pointer) = state.pointer else {
                continue;
            };
            if let Some(by) = redactors.get(&id) {
                notes.owned.insert(id);
                notes.redacted.extend(self.redacted_taste(id, &pointer, by));
                continue;
            }
            let indexed = by_id
                .get(&id)
                .filter(|record| record.cid == pointer.cid)
                .copied();
            let (mut record, body) = match self.taste_version(id, &pointer, indexed, true).await {
                VersionRead::Taste(record, body) => (*record, body),
                VersionRead::Other => {
                    notes.owned.insert(id);
                    known.push((id, None));
                    continue;
                }
                VersionRead::Unreadable(_) => {
                    notes.owned.insert(id);
                    continue;
                }
            };
            record.author = pointer.author.clone();
            record.relations = state.relations.into_iter().collect();
            if let Some(current) = by_id.get(&id) {
                record.reinforcers.clone_from(&current.reinforcers);
                record.last_reinforced = current.last_reinforced;
            }
            if let Some(topic) = taste_topic_of(&record) {
                notes.owned.insert(id);
                known.push((id, Some(topic)));
                notes.profiles.push(record);
                continue;
            }
            known.push((id, None));
            let Some(topic) = proposal_topic_of(&record) else {
                notes.owned.insert(id);
                continue;
            };
            if let Some(decided) = parse_decided_note(id, pointer, topic, &record, body.as_deref())
            {
                decided_by_supersede.extend(decided.supersedes.iter().copied().map(|to| (id, to)));
                decided_notes.push(decided);
            }
        }
        // Every founder decision on those notes, not only the latest: each
        // decides the version by the proposer it names, so the owner can
        // decide two teammates' versions of one note. Re-seals are honored so
        // post-rotation decisions remain readable after old epochs retire.
        for decided in decided_notes {
            let historical = self
                .decisions_on(founder_ops, &policy, decided.id, &decided.pointer)
                .await;
            notes.decisions.extend(historical);
            notes.decisions.insert(decided.key, decided.decision);
        }
        // A decision signed onto a new note that supersedes a proposal a
        // teammate forgot (so it could not be edited) decides that proposal.
        move_superseding_decisions(&mut notes.decisions, decided_by_supersede);
        // A redacted profile whose slot a founder has since recreated is no
        // longer news.
        let profiles = &notes.profiles;
        notes.redacted.retain(|lost: &RedactedTaste| {
            !profiles.iter().any(|p| {
                lost.scope
                    .as_ref()
                    .is_some_and(|scope| crate::index::repo_scope_eq(&p.scope.repo, scope))
                    && taste_topic_of(p).as_ref() == Some(&lost.topic)
            })
        });
        {
            let mut cache = self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (id, kind) in known {
                cache.learn_kind(id, kind);
            }
        }
        notes
    }

    /// Every decision the founders signed on proposal note `id`, keyed by
    /// the proposer each names; of several for one proposer, the latest.
    /// Each version is opened from the op that wrote it; one that cannot be
    /// opened (re-sealed elsewhere since, say) is skipped.
    async fn decisions_on(
        &self,
        founder_ops: &VerifiedOps,
        policy: &crate::oplog::ResealPolicy,
        id: NoteId,
        converged_pointer: &NotePointer,
    ) -> Vec<((NoteId, Option<Ss58>), ProposalDecision)> {
        // Convergence order: by each op's effective Lamport value, which its
        // own author's chain bounds, not by the value it signed.
        let mut ops: Vec<(&Op, u64)> = founder_ops
            .iter_effective()
            .filter(|(op, _)| {
                op.note_id == id && matches!(op.kind, OpKind::Remember | OpKind::Edit)
            })
            .collect();
        ops.sort_by(|(a, a_eff), (b, b_eff)| {
            (*a_eff, a.op_id, &a.author).cmp(&(*b_eff, b.op_id, &b.author))
        });
        let reseals: Vec<(&Op, u64)> = founder_ops
            .iter_effective()
            .filter(|(op, _)| op.note_id == id && matches!(op.kind, OpKind::Reseal { .. }))
            .collect();
        let mut found: BTreeMap<(NoteId, Option<Ss58>), ProposalDecision> = BTreeMap::new();
        for (op, eff) in ops {
            let content_hash = op.hash();
            let pointer = if content_hash == converged_pointer.content_op {
                converged_pointer.clone()
            } else if let Some((reseal, _)) = reseals
                .iter()
                .filter(|(r, _)| {
                    matches!(&r.kind, OpKind::Reseal { of, .. } if *of == content_hash)
                        && policy.accepts(r, op)
                })
                .max_by_key(|(r, r_eff)| (r.key_epoch, *r_eff, r.op_id))
            {
                NotePointer {
                    object_key: reseal.object_key.clone(),
                    cid: reseal.cid,
                    lamport: eff,
                    author: op.author.clone(),
                    key_epoch: reseal.key_epoch,
                    content_op: content_hash,
                    resealed_by: Some(reseal.author.clone()),
                }
            } else {
                NotePointer {
                    object_key: op.object_key.clone(),
                    cid: op.cid,
                    lamport: eff,
                    author: op.author.clone(),
                    key_epoch: op.key_epoch,
                    content_op: content_hash,
                    resealed_by: None,
                }
            };
            let VersionRead::Taste(record, Some(body)) =
                self.taste_version(id, &pointer, None, true).await
            else {
                continue;
            };
            let (Some(topic), Some(body)) =
                (proposal_topic_of(&record), ProposalBody::parse(&body))
            else {
                continue;
            };
            if body.status == ProposalStatus::Pending {
                continue;
            }
            found.insert(
                (id, body.proposer.clone()),
                ProposalDecision {
                    id,
                    topic,
                    scope: record.scope.repo.clone(),
                    body,
                    decided: record.updated,
                },
            );
        }
        found.into_iter().collect()
    }

    /// The op hashes each bounded key may contribute, from the founder bound
    /// notes founders signed (see [`crate::taste_governance`]): a chain
    /// founder absent from the map is unbounded, any other key absent from it
    /// counts for nothing.
    ///
    /// Founders are visited newest first, so a founder's own bounds are read
    /// only from the ops a newer founder's bound left it, and a founder can
    /// bound only an older chain founder or a key outside the chain (an
    /// adoption). Several bounds of one key intersect: the strictest wins.
    ///
    /// A founder-signed version that cannot be read (a teammate redacted it,
    /// deleted or overwrote its ciphertext, or it no longer opens) fails
    /// closed when this machine knows it was a bound, and is reported in
    /// [`Bounds::unreadable`]; otherwise one `redact` (or one deleted object)
    /// would silently lift a repudiation:
    ///
    /// - when this machine read that exact version before (see
    ///   [`Self::with_taste_state_file`]), the key it named counts for nothing
    ///   unless a readable bound covers it;
    /// - otherwise, when its note id is marked ([`is_founder_bound_id`]),
    ///   which the signed op itself carries, every founder older than its
    ///   signer counts for nothing: what it limited is unknown.
    ///
    /// Any other unreadable version is not a bound as far as this machine can
    /// tell (most redacted notes are ordinary ones), so it changes nothing.
    /// A bound written before bounds were marked is known only from local
    /// evidence until the owner re-issues it ([`Self::reissue_legacy_bounds`]).
    ///
    /// # Errors
    ///
    /// The fetch error of a known or marked bound that could not be opened
    /// for a reason that may pass (a failed fetch): no view is built without
    /// it. Such an error on any other version skips it.
    async fn founder_bounds(
        &self,
        members_view: &VerifiedOps,
        founders: &[(Ss58, u64)],
        by_id: &HashMap<NoteId, &IndexRecord>,
    ) -> Result<Bounds, MemError> {
        let policy = self.reseal_policy();
        let redactors = member_redactors(members_view, founders);
        let mut out = Bounds::default();
        for (idx, (founder, _)) in founders.iter().enumerate() {
            let ops = founder_bound_ops(members_view, founder, &founders[..idx], &out.allowed);
            if ops.is_empty() {
                continue;
            }
            let mut lost: Vec<LostBound> = Vec::new();
            for (id, state) in crate::oplog::converge_with(&ops, &policy) {
                if state.tombstoned || state.redacted {
                    continue;
                }
                let Some(pointer) = state.pointer else {
                    continue;
                };
                if pointer.author != *founder {
                    continue;
                }
                // A bound is only ever created by its signer's `Remember`; an
                // `Edit` onto a reserved id someone else created (a decision
                // on a member's proposal) never makes one.
                let marked = is_founder_bound_id(id)
                    && ops.iter().any(|op| {
                        op.author == *founder
                            && op.note_id == id
                            && matches!(op.kind, OpKind::Remember)
                    });
                let indexed = by_id
                    .get(&id)
                    .filter(|record| record.cid == pointer.cid)
                    .copied();
                if indexed.is_some_and(|record| record.note_type != NoteType::Context) {
                    continue;
                }
                let record = match self.taste_version(id, &pointer, indexed, false).await {
                    VersionRead::Taste(record, _) => record,
                    VersionRead::Other => continue,
                    VersionRead::Unreadable(err) => {
                        let known = self.known_bound(&pointer.cid);
                        if known.is_none() && !marked {
                            continue;
                        }
                        if transient(&err) {
                            return Err(err);
                        }
                        let by = redactors.get(&id).cloned().unwrap_or_default();
                        lost.push(match known {
                            Some(known) => LostBound::Known(known, by),
                            None => LostBound::Marked(id, by),
                        });
                        continue;
                    }
                };
                let Some(bound) = founder_bound_of(&record) else {
                    continue;
                };
                let Ok(target) = Ss58::new(bound.founder.to_owned()) else {
                    continue;
                };
                // Never the signer itself or a newer founder.
                if founders
                    .iter()
                    .take(idx + 1)
                    .any(|(newer, _)| *newer == target)
                {
                    continue;
                }
                self.taste_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .learn_bound(
                        pointer.cid,
                        KnownBound {
                            note: id,
                            target: target.clone(),
                            through: bound.through,
                        },
                    );
                out.notes.push(BoundNote {
                    id,
                    signer: founder.clone(),
                    target: target.clone(),
                    through: bound.through,
                    marked,
                });
                let allowed = bound
                    .through
                    .map(|through| chain_prefix(members_view, &target, through))
                    .unwrap_or_default();
                out.allowed
                    .entry(target)
                    .and_modify(|current| current.retain(|hash| allowed.contains(hash)))
                    .or_insert(allowed);
            }
            // Applied before the older founders are visited, so their own
            // bounds are read only from what is left of them.
            fail_closed(&mut out, lost, founder, founders, idx, members_view);
        }
        Ok(out)
    }

    /// What this machine knows the founder bound version `cid` said, if it
    /// is one it read (or wrote).
    fn known_bound(&self, cid: &Blake3Hash) -> Option<KnownBound> {
        self.taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .known_bounds
            .get(cid)
            .cloned()
    }

    /// Every proposal version that may be pending: for each note and each
    /// author other than `owner` who wrote a version of it, converge only that
    /// author's ops and the founders' (`trusted`) that are not content ops.
    /// Nobody's `Reinforce` is converged: a second is a proposal note of its
    /// own (see [`crate::taste_governance::group_seconds`]), and a usage
    /// reinforcement is not one. A third member's `Forget`, `Edit` or tag
    /// change of the note is therefore not in that author's view: it can
    /// neither hide the proposal nor rewrite it. A founder's content op on a
    /// proposal note is a decision, which decides only the version by the
    /// proposer it names (`decisions`), so it is not converged either: it
    /// would hide every other teammate's version of the note. Versions
    /// `decisions` covers are skipped, and so are notes a founder signed as
    /// anything but a proposal (`founder_owned`): a decision is signed onto
    /// the proposal note, and must never land on a founder's own profile.
    ///
    /// A note whose every content version this process already knows is not
    /// a proposal (the index's current version, or a version decoded before)
    /// is not converged at all: most notes are never proposals, and their
    /// versions never change.
    ///
    /// Also returns, per proposal note listed whose every `Remember` one
    /// author signed, that author (see
    /// [`TasteAuthority::proposal_origins`]).
    async fn proposal_versions(
        &self,
        members_view: &VerifiedOps,
        owner: &Ss58,
        trusted: &impl Fn(&Op) -> bool,
        decisions: &ProposalDecisions,
        founder_owned: &BTreeSet<NoteId>,
        by_id: &HashMap<NoteId, &IndexRecord>,
    ) -> (Vec<IndexRecord>, BTreeMap<NoteId, Ss58>) {
        let policy = self.reseal_policy();
        let mut authors: BTreeMap<NoteId, BTreeSet<&Ss58>> = BTreeMap::new();
        let mut maybe_proposal: HashSet<NoteId> = HashSet::new();
        let mut creators: BTreeMap<NoteId, BTreeSet<&Ss58>> = BTreeMap::new();
        {
            let cache = self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for op in members_view.iter() {
                if !matches!(op.kind, OpKind::Remember | OpKind::Edit)
                    || founder_owned.contains(&op.note_id)
                {
                    continue;
                }
                if matches!(op.kind, OpKind::Remember) {
                    creators.entry(op.note_id).or_default().insert(&op.author);
                }
                if op.author == *owner || decision_for(decisions, op.note_id, &op.author).is_some()
                {
                    continue;
                }
                authors.entry(op.note_id).or_default().insert(&op.author);
                let known_other = by_id
                    .get(&op.note_id)
                    .filter(|record| record.cid == op.cid)
                    .map(|record| proposal_topic_of(record).is_none())
                    .or_else(|| cache.decoded.get(&op.cid).map(Option::is_none))
                    .unwrap_or(false);
                if !known_other {
                    maybe_proposal.insert(op.note_id);
                }
            }
        }
        authors.retain(|id, _| maybe_proposal.contains(id));
        let rounds = authors.values().map(BTreeSet::len).max().unwrap_or(0);
        let mut proposals = Vec::new();
        for round in 0..rounds {
            let pick: HashMap<NoteId, &Ss58> = authors
                .iter()
                .filter_map(|(id, set)| set.iter().nth(round).map(|author| (*id, *author)))
                .collect();
            let ops = members_view.subset(|op| {
                pick.get(&op.note_id).is_some_and(|author| {
                    op.author == **author
                        || (trusted(op) && !matches!(op.kind, OpKind::Remember | OpKind::Edit))
                })
            });
            for (id, state) in crate::oplog::converge_with(&ops, &policy) {
                if state.tombstoned || state.redacted {
                    continue;
                }
                let (Some(pointer), Some(author)) = (state.pointer, pick.get(&id)) else {
                    continue;
                };
                if pointer.author != **author {
                    continue;
                }
                let indexed = by_id
                    .get(&id)
                    .filter(|record| record.cid == pointer.cid)
                    .copied();
                if indexed.is_some_and(|record| proposal_topic_of(record).is_none()) {
                    continue;
                }
                let VersionRead::Taste(record, _) =
                    self.taste_version(id, &pointer, indexed, false).await
                else {
                    continue;
                };
                let mut record = *record;
                if proposal_topic_of(&record).is_none() {
                    continue;
                }
                record.author = (*author).clone();
                record.reinforcers = state.reinforcers;
                record.last_reinforced = state.last_reinforced;
                record.relations = Vec::new();
                proposals.push(record);
            }
        }
        let listed: HashSet<NoteId> = proposals.iter().map(|p| p.note_id).collect();
        let origins = creators
            .into_iter()
            .filter(|(id, _)| listed.contains(id))
            .filter_map(
                |(id, set)| match set.into_iter().collect::<Vec<_>>().as_slice() {
                    [only] => Some((id, (*only).clone())),
                    _ => None,
                },
            )
            .collect();
        (proposals, origins)
    }

    /// The report for founder version `pointer` of note `id`, which the
    /// teammates `by` redacted. `None` unless this process knows that version
    /// was a taste profile: the redaction deleted its ciphertext, so a note
    /// this process never read (after a restart, say) has an unknowable kind,
    /// and reporting every such note would warn on every taste call, for
    /// ever, about ordinary redacted notes.
    fn redacted_taste(
        &self,
        id: NoteId,
        pointer: &NotePointer,
        by: &BTreeSet<Ss58>,
    ) -> Option<RedactedTaste> {
        let cache = self
            .taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let from_version = cache.decoded.get(&pointer.cid).map(|decoded| {
            decoded
                .as_ref()
                .and_then(|(record, _)| taste_topic_of(record))
        });
        let topic = from_version.or_else(|| cache.known_kind.get(&id).cloned().map(Some))??;
        Some(RedactedTaste {
            id,
            scope: parse_object_key(&pointer.object_key)
                .ok()
                .map(|(scope, _, _)| scope.repo),
            topic,
            author: pointer.author.clone(),
            redacted_by: by.iter().cloned().collect(),
        })
    }

    /// The metadata (and, for a proposal when `with_body`, the body) of the
    /// version `pointer` names, from the index record when it is that
    /// version, else decoded once and cached.
    async fn taste_version(
        &self,
        id: NoteId,
        pointer: &NotePointer,
        indexed: Option<&IndexRecord>,
        with_body: bool,
    ) -> VersionRead {
        if let Some(record) = indexed {
            if taste_topic_of(record).is_some() || founder_bound_of(record).is_some() {
                return VersionRead::Taste(Box::new(record.clone()), None);
            }
            if proposal_topic_of(record).is_none() {
                return VersionRead::Other;
            }
            if !with_body {
                return VersionRead::Taste(Box::new(record.clone()), None);
            }
        }
        let cached = self
            .taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .decoded
            .get(&pointer.cid)
            .cloned();
        match cached {
            Some(Some((record, body))) if body.is_some() || !with_body => {
                return VersionRead::Taste(Box::new(record), body);
            }
            Some(None) => return VersionRead::Other,
            _ => {}
        }
        let record = match indexed {
            Some(record) => record.clone(),
            None => match self.decode_pointer(id, pointer).await {
                Ok(record) => record,
                Err(err) => {
                    tracing::debug!(note_id = %id, %err, "taste version unreadable; skipped");
                    return VersionRead::Unreadable(err);
                }
            },
        };
        let decoded: DecodedVersion = if taste_topic_of(&record).is_some()
            || founder_bound_of(&record).is_some()
        {
            Some((record, None))
        } else if proposal_topic_of(&record).is_some() {
            if with_body {
                match self.hydrate_record(&record).await {
                    Ok(note) => Some((record, Some(note.body))),
                    Err(err) => {
                        tracing::debug!(note_id = %id, %err, "taste proposal unreadable; skipped");
                        return VersionRead::Unreadable(err);
                    }
                }
            } else {
                Some((record, None))
            }
        } else {
            None
        };
        self.taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .decoded
            .insert(pointer.cid, decoded.clone());
        match decoded {
            Some((record, body)) => VersionRead::Taste(Box::new(record), body),
            None => VersionRead::Other,
        }
    }

    /// Open the exact note version `record` names (its `object_key`, `cid` and
    /// `key_epoch`), which need not be the index's current version: the
    /// owner-signed version of a profile a teammate edited since, say.
    ///
    /// # Errors
    ///
    /// [`MemError::KeyUnavailable`] without the epoch key,
    /// [`MemError::Integrity`] when the stored bytes do not match `cid`,
    /// [`MemError::Crypto`] when they do not open or bind to `record`'s note,
    /// [`MemError::Serialize`] for a malformed body, or the blob store's error.
    pub async fn hydrate_record(&self, record: &IndexRecord) -> Result<Note, MemError> {
        let key = self.key_for_epoch(record.key_epoch)?;
        let ciphertext = self
            .blob
            .get_capped(&record.object_key, super::MAX_NOTE_BLOB_BYTES)
            .await?;
        if content_hash(&ciphertext) != record.cid {
            self.blob.evict_cache(&record.object_key).await;
            return Err(MemError::Integrity {
                id: record.note_id.to_string(),
                reason: IntegrityFailure::HashMismatch,
            });
        }
        let plaintext = open(&key, &ciphertext, record.object_key.as_bytes())?;
        let Ok(json) = std::str::from_utf8(&plaintext) else {
            return Err(MemError::Crypto);
        };
        let note = Note::from_json(json)?;
        if !note_matches_object(&note, record.note_id, &self.team, &record.object_key)
            || note.author != record.author
        {
            return Err(MemError::Crypto);
        }
        Ok(note)
    }

    /// Bound coding taste signed by keys other than the owner to a prefix of
    /// their op chains: sign, as the owner, one founder bound note per key
    /// naming the last op of its chain that counts. From then on only that op
    /// and its ancestors count for the key. Each note gets a marked id
    /// ([`founder_bound_note_id`]), so every machine knows it for a bound
    /// even if its ciphertext is later lost.
    ///
    /// With `founder`, that key: for a former founder in this reader's
    /// verified chain this *repudiates* whatever it signs after that op; for
    /// any other key (a predecessor a reader pinned to the current founder
    /// cannot verify) it *adopts* what it signed up to it, on the owner's
    /// word. Without `founder`, every former founder whose taste is not
    /// limited by a readable bound.
    ///
    /// The op is, per key: `through` when given (it must be an op of
    /// `founder` in the member-filtered log); else, when this machine knows
    /// bounds of the key (readable ones, or lost ones it read before), the
    /// strictest of them (the one whose chain prefix the others contain), so
    /// signing the bound again changes nothing the key counts; else the key's
    /// newest op in the log now, which counts everything it signed so far.
    /// The bound notes of the key the new one is at least as strict as, and
    /// lost marked bounds whose every key it bounds, are then forgotten, so
    /// machines that cannot read them stop failing closed on them.
    ///
    /// Also re-issues the owner's legacy bounds first
    /// ([`Self::reissue_legacy_bounds`]). Returns each bound written
    /// ([`FounderBoundWritten::through`] `None`: nothing of the key counts).
    ///
    /// # Errors
    ///
    /// [`MemError::Unauthorized`] unless this store signs as the team owner,
    /// [`MemError::Malformed`] when `founder` is the owner itself, for a
    /// `through` without `founder` or not an op of it, when the known bounds
    /// of a key do not nest (so none is the strictest), or when a lost bound
    /// this machine never read covers a key and no `through` is given;
    /// otherwise whatever building the view, reading the op-log or writing
    /// reports.
    pub async fn bound_founder_taste(
        &self,
        founder: Option<&Ss58>,
        through: Option<Blake3Hash>,
    ) -> Result<Written<Vec<FounderBoundWritten>>, MemError> {
        let authority = self.taste_authority().await?;
        let owner = self.require_signing_owner(&authority)?;
        let targets: Vec<Ss58> = match founder {
            Some(founder) if *founder == owner => {
                return Err(MemError::Malformed(
                    "the owner's own taste needs no bound".to_owned(),
                ));
            }
            Some(founder) => vec![founder.clone()],
            None if through.is_some() => {
                return Err(MemError::Malformed(
                    "an op to bound through names one key's chain: pass the key too".to_owned(),
                ));
            }
            None => {
                let mut targets: Vec<Ss58> = authority
                    .former_founders
                    .iter()
                    .filter(|f| !f.bounded)
                    .map(|f| f.founder.clone())
                    .collect();
                for lost in &authority.unreadable_bounds {
                    for key in &lost.keys {
                        if *key != owner && !targets.contains(key) {
                            targets.push(key.clone());
                        }
                    }
                }
                targets
            }
        };
        let (members_view, _) = self.read_and_filter().await?;
        let mut plan: Vec<(Ss58, Option<Blake3Hash>, BoundBasis)> = Vec::new();
        for target in targets {
            let (head, basis) = bound_plan(&authority, &members_view, &target, through)?;
            plan.push((target, head, basis));
        }

        let planned_targets: BTreeSet<&Ss58> = plan.iter().map(|(target, _, _)| target).collect();
        let reissued = self
            .reissue_legacy_bounds_in(&authority, &owner, &planned_targets)
            .await?;
        let mut bounded = reissued.value;
        let mut degraded = reissued.degraded;
        let mut retire: BTreeSet<NoteId> = BTreeSet::new();
        for (target, head, basis) in plan {
            let written = self.write_founder_bound(&target, head).await?;
            merge_degraded(&mut degraded, written.degraded);
            retire.extend(replaced_bounds(&authority, &members_view, &target, head));
            bounded.push(FounderBoundWritten {
                founder: target,
                through: head,
                basis,
            });
        }
        let written_keys: BTreeSet<&Ss58> = bounded.iter().map(|b| &b.founder).collect();
        retire.extend(
            authority
                .unreadable_bounds
                .iter()
                .filter(|lost| {
                    !lost.known && lost.keys.iter().all(|key| written_keys.contains(key))
                })
                .map(|lost| lost.id),
        );
        for id in retire {
            match self.forget(id).await {
                Ok(forgotten) => merge_degraded(&mut degraded, forgotten.degraded),
                Err(err) => {
                    tracing::warn!(note_id = %id, %err, "replaced founder bound not forgotten");
                }
            }
        }
        Ok(Written {
            value: bounded,
            degraded,
        })
    }

    /// Re-issue, under a marked id, every readable founder bound the owner
    /// signed before bounds carried one (a legacy bound is known for a bound
    /// only on machines that read it, so deleting its ciphertext would lift
    /// it elsewhere). Idempotent: a legacy bound with a marked twin (same key
    /// and op) is skipped. Called by [`Self::bound_founder_taste`], and by
    /// the server after each owner taste write. Returns the bounds written,
    /// with [`BoundBasis::Reissued`].
    ///
    /// # Errors
    ///
    /// [`MemError::Unauthorized`] unless this store signs as the team owner;
    /// otherwise whatever building the view or writing reports.
    pub async fn reissue_legacy_bounds(
        &self,
    ) -> Result<Written<Vec<FounderBoundWritten>>, MemError> {
        let authority = self.taste_authority().await?;
        let owner = self.require_signing_owner(&authority)?;
        self.reissue_legacy_bounds_in(&authority, &owner, &BTreeSet::new())
            .await
    }

    /// [`Self::reissue_legacy_bounds`] against `authority`, for `owner`,
    /// skipping any target in `skip_targets` that the caller is already
    /// bounding in the same command.
    async fn reissue_legacy_bounds_in(
        &self,
        authority: &TasteAuthority,
        owner: &Ss58,
        skip_targets: &BTreeSet<&Ss58>,
    ) -> Result<Written<Vec<FounderBoundWritten>>, MemError> {
        let mut done: HashSet<(Ss58, Option<Blake3Hash>)> = authority
            .bound_notes
            .iter()
            .filter(|note| note.marked)
            .map(|note| (note.target.clone(), note.through))
            .collect();
        let mut value = Vec::new();
        let mut degraded = Vec::new();
        for note in &authority.bound_notes {
            if note.marked
                || note.signer != *owner
                || skip_targets.contains(&note.target)
                || !done.insert((note.target.clone(), note.through))
            {
                continue;
            }
            let written = self.write_founder_bound(&note.target, note.through).await?;
            merge_degraded(&mut degraded, written.degraded);
            value.push(FounderBoundWritten {
                founder: note.target.clone(),
                through: note.through,
                basis: BoundBasis::Reissued,
            });
        }
        Ok(Written { value, degraded })
    }

    /// The owner `authority` names, when this store signs as it.
    fn require_signing_owner(&self, authority: &TasteAuthority) -> Result<Ss58, MemError> {
        let Some(owner) = authority.owner.as_ref() else {
            return Err(MemError::Unauthorized(
                "this team has no owner, so there is no founder taste to bound".to_owned(),
            ));
        };
        if *owner != self.author {
            return Err(MemError::Unauthorized(format!(
                "only the team owner ({}) can repudiate or adopt founders' taste; this store \
                 signs as {}",
                owner.as_str(),
                self.author.as_str()
            )));
        }
        Ok(owner.clone())
    }

    /// Sign a founder bound note limiting `target` to its chain through
    /// `head` (nothing of it, for `None`), under a fresh marked id.
    async fn write_founder_bound(
        &self,
        target: &Ss58,
        head: Option<Blake3Hash>,
    ) -> Result<Written<NoteId>, MemError> {
        let through_text = head.map_or_else(|| "no op".to_owned(), |hash| hash.to_hex());
        let input = RememberInput {
            note_type: NoteType::Context,
            repo: RepoScope::Global,
            tags: founder_bound_tags(target, head.as_ref()),
            summary: format!(
                "Taste founder bound: taste signed by {} counts only through one op of its chain",
                target.as_str()
            ),
            body: format!(
                "The team owner limits the coding taste signed by {} to its op chain through \
                 {through_text}: what it signed up to that op counts, nothing it signed after it \
                 does. Forget this note to lift the bound.",
                target.as_str()
            ),
            force: true,
        };
        // Two bounds minted in one millisecond share all but 16 bits.
        let mut id = founder_bound_note_id();
        while self.index.locate(id)?.is_some() {
            id = founder_bound_note_id();
        }
        self.remember_with_id(input, None, id).await
    }

    /// Every taste change waiting for the owner under `authority`: pending
    /// proposal versions (no founder-signed decision), then the rules
    /// teammates wrote straight into profiles, oldest first within each. One
    /// entry per proposal version (note and proposer), change and rule.
    ///
    /// Empty for an open team. A proposal or profile whose body cannot be
    /// opened is skipped with a warning.
    ///
    /// # Errors
    ///
    /// Whatever listing the index reports.
    pub async fn pending_taste_proposals(
        &self,
        authority: &TasteAuthority,
    ) -> Result<Vec<PendingProposal>, MemError> {
        let Some(owner) = authority.owner.as_ref() else {
            return Ok(Vec::new());
        };
        let mut pending = Vec::new();
        let mut proposals: Vec<&IndexRecord> = authority
            .proposals
            .iter()
            .filter(|record| {
                decision_for(&authority.decisions, record.note_id, &record.author).is_none()
            })
            .collect();
        proposals.sort_by(|a, b| {
            (a.updated, a.note_id, &a.author).cmp(&(b.updated, b.note_id, &b.author))
        });
        // One entry per version: versions of one note by different teammates
        // are listed apart (each with its proposer and `version`), so a third
        // member who rewrites someone's proposal never displaces it.
        let mut seen: HashSet<ProposalVersionKey> = HashSet::new();
        for record in proposals {
            let Some(topic) = proposal_topic_of(record) else {
                continue;
            };
            let note = match self.hydrate_record(record).await {
                Ok(note) => note,
                Err(err) => {
                    tracing::warn!(note_id = %record.note_id, %err, "taste proposal unreadable; skipped");
                    continue;
                }
            };
            let Some(mut body) = ProposalBody::parse(&note.body) else {
                continue;
            };
            let key = crate::taste::rule_key(&body.rule).unwrap_or_default();
            if !seen.insert((record.note_id, record.author.clone(), body.change, key)) {
                continue;
            }
            // A proposer's own `status`/`reason` lines carry no weight.
            body.status = ProposalStatus::Pending;
            body.reason = None;
            pending.push(PendingProposal {
                id: record.note_id,
                source: ProposalSource::Proposal,
                topic,
                scope: record.scope.repo.clone(),
                body,
                proposer: record.author.clone(),
                seconders: Vec::new(),
                updated: record.updated,
            });
        }
        let mut pending = group_seconds(
            pending,
            &authority.decisions,
            Some(owner),
            &authority.proposal_origins,
        );

        let mut direct: Vec<&UnsanctionedTaste> = authority.unsanctioned.iter().collect();
        direct.sort_by_key(|u| (u.record.updated, u.record.note_id));
        for unsanctioned in direct {
            let member_body = match self.hydrate_record(&unsanctioned.record).await {
                Ok(note) => note.body,
                Err(err) => {
                    tracing::warn!(note_id = %unsanctioned.record.note_id, %err, "unsanctioned taste unreadable; skipped");
                    continue;
                }
            };
            let slot = crate::taste::taste_records_in_scope(
                &authority.profiles,
                &unsanctioned.record.scope.repo,
            )
            .into_iter()
            .find(|m| {
                m.topic == unsanctioned.topic
                    && crate::index::repo_scope_eq(
                        &m.record.scope.repo,
                        &unsanctioned.record.scope.repo,
                    )
            });
            let base = unsanctioned
                .shadows
                .and_then(|id| authority.profile(id))
                .or(slot.as_ref().map(|m| m.record));
            let Ok(base_body) = self.owner_body(base).await else {
                continue;
            };
            let current_body = match (base, slot.as_ref()) {
                (Some(base), Some(m)) if base.note_id == m.record.note_id => base_body.clone(),
                (_, slot) => match self.owner_body(slot.map(|m| m.record)).await {
                    Ok(body) => body,
                    Err(()) => continue,
                },
            };
            pending.extend(direct_write_proposals(
                authority,
                unsanctioned,
                &member_body,
                base_body.as_deref(),
                current_body.as_deref(),
            ));
        }
        Ok(pending)
    }

    /// The body of the owner version `record`, `Ok(None)` without one, and
    /// `Err(())` (already logged) when it cannot be opened.
    async fn owner_body(&self, record: Option<&IndexRecord>) -> Result<Option<String>, ()> {
        let Some(record) = record else {
            return Ok(None);
        };
        match self.hydrate_record(record).await {
            Ok(note) => Ok(Some(note.body)),
            Err(err) => {
                tracing::warn!(note_id = %record.note_id, %err, "owner taste unreadable; skipped");
                Err(())
            }
        }
    }
}

/// Per note, the keys other than `founders` that redacted it.
fn member_redactors(
    members_view: &VerifiedOps,
    founders: &[(Ss58, u64)],
) -> HashMap<NoteId, Vec<Ss58>> {
    let mut redactors: HashMap<NoteId, BTreeSet<Ss58>> = HashMap::new();
    for op in members_view.iter() {
        if matches!(op.kind, OpKind::Redact) && founders.iter().all(|(f, _)| *f != op.author) {
            redactors
                .entry(op.note_id)
                .or_default()
                .insert(op.author.clone());
        }
    }
    redactors
        .into_iter()
        .map(|(id, by)| (id, by.into_iter().collect()))
        .collect()
}

/// The ops of `author`'s chain that count under a founder bound through
/// `through`: that op and every ancestor it links back to in `ops`. Empty
/// when `through` is not in `ops` (an unseen or forked-away op), the stricter
/// reading. A chain prefix is fixed by its head hash, so no op the author
/// signs later, on a fork or not, enters it.
fn chain_prefix(ops: &VerifiedOps, author: &Ss58, through: Blake3Hash) -> HashSet<Blake3Hash> {
    let parents: HashMap<Blake3Hash, Blake3Hash> = ops
        .iter()
        .filter(|op| op.author == *author)
        .map(|op| (op.hash(), op.prev_op_hash))
        .collect();
    let mut prefix = HashSet::new();
    let mut cursor = through;
    while let Some(parent) = parents.get(&cursor) {
        if !prefix.insert(cursor) {
            break;
        }
        cursor = *parent;
    }
    prefix
}

/// Index taste records that are not the founder-signed version of their
/// note: a teammate's own profile, a bounded former founder's later
/// write, or (`shadows`) the winning version of a founder profile someone
/// else edited since. `owner`'s own records never are.
fn unsanctioned_taste(
    records: &[IndexRecord],
    owner: &Ss58,
    profiles: &[IndexRecord],
) -> Vec<UnsanctionedTaste> {
    records
        .iter()
        .filter(|record| record.author != *owner)
        .filter_map(|record| {
            let topic = taste_topic_of(record)?;
            let counted = profiles.iter().find(|p| p.note_id == record.note_id);
            if counted.is_some_and(|p| p.cid == record.cid) {
                return None;
            }
            Some(UnsanctionedTaste {
                record: record.clone(),
                topic,
                shadows: counted.map(|p| p.note_id),
            })
        })
        .collect()
}

/// Add each of `found` not already in `degraded`.
fn merge_degraded<T: PartialEq>(degraded: &mut Vec<T>, found: Vec<T>) {
    for item in found {
        if !degraded.contains(&item) {
            degraded.push(item);
        }
    }
}

/// The op a new bound of `target` names, and why (see
/// `MemoryStore::bound_founder_taste`).
///
/// # Errors
///
/// [`MemError::Malformed`] for a `through` that is not an op of `target`,
/// known bounds that do not nest, or a lost bound of `target` this machine
/// never read with no `through` given.
fn bound_plan(
    authority: &TasteAuthority,
    members_view: &VerifiedOps,
    target: &Ss58,
    through: Option<Blake3Hash>,
) -> Result<(Option<Blake3Hash>, BoundBasis), MemError> {
    if let Some(through) = through {
        if !members_view
            .iter()
            .any(|op| op.author == *target && op.hash() == through)
        {
            return Err(MemError::Malformed(format!(
                "op {} is not an op signed by {} in the op-log as this machine reads it",
                through.to_hex(),
                target.as_str()
            )));
        }
        return Ok((Some(through), BoundBasis::Explicit));
    }
    if let Some(BoundThrough(strictest)) = strictest_known_bound(authority, members_view, target)? {
        return Ok((strictest, BoundBasis::Restored));
    }
    if let Some(lost) = authority
        .unreadable_bounds
        .iter()
        .find(|lost| !lost.known && lost.keys.contains(target))
    {
        return Err(MemError::Malformed(format!(
            "the founder bound {} that limited {} can no longer be read and this machine never \
             read what it said: pass the last op of its chain that should count as `through`",
            lost.id,
            target.as_str()
        )));
    }
    // The chain head is the op with the highest EFFECTIVE value: it strictly
    // increases along an author's chain, where the signed value need not.
    let newest = members_view
        .iter_effective()
        .filter(|(op, _)| op.author == *target)
        .max_by_key(|(op, eff)| (*eff, *op.hash().as_bytes()))
        .map(|(op, _)| op.hash());
    Ok((newest, BoundBasis::Head))
}

/// The bound notes of `target` in `authority` (readable, or lost and read
/// before) that a new bound through `head` is at least as strict as.
fn replaced_bounds(
    authority: &TasteAuthority,
    members_view: &VerifiedOps,
    target: &Ss58,
    head: Option<Blake3Hash>,
) -> Vec<NoteId> {
    let prefix = |through: Option<Blake3Hash>| {
        through
            .map(|hash| chain_prefix(members_view, target, hash))
            .unwrap_or_default()
    };
    let new_prefix = prefix(head);
    let replaced = |old: Option<Blake3Hash>| new_prefix.is_subset(&prefix(old));
    authority
        .bound_notes
        .iter()
        .filter(|note| note.target == *target && replaced(note.through))
        .map(|note| note.id)
        .chain(
            authority
                .unreadable_bounds
                .iter()
                .filter(|lost| {
                    lost.known && lost.keys.as_slice() == [target.clone()] && replaced(lost.through)
                })
                .map(|lost| lost.id),
        )
        .collect()
}

/// The last op of a bounded key's chain that a bound lets count (`None`:
/// none does).
#[derive(Debug)]
pub(super) struct BoundThrough(Option<Blake3Hash>);

/// The strictest bound of `target` this machine knows in `authority`
/// (readable, or lost and read before): the one whose chain prefix every
/// other one's contains. `None` when it knows none.
///
/// # Errors
///
/// [`MemError::Malformed`] when no known bound's prefix lies in all the
/// others' (the key's chain forked between them).
pub(super) fn strictest_known_bound(
    authority: &TasteAuthority,
    members_view: &VerifiedOps,
    target: &Ss58,
) -> Result<Option<BoundThrough>, MemError> {
    let candidates: Vec<Option<Blake3Hash>> = authority
        .bound_notes
        .iter()
        .filter(|note| note.target == *target)
        .map(|note| note.through)
        .chain(
            authority
                .unreadable_bounds
                .iter()
                .filter(|lost| lost.known && lost.keys.contains(target))
                .map(|lost| lost.through),
        )
        .collect();
    if candidates.is_empty() {
        return Ok(None);
    }
    let prefixes: Vec<HashSet<Blake3Hash>> = candidates
        .iter()
        .map(|through| {
            through
                .map(|hash| chain_prefix(members_view, target, hash))
                .unwrap_or_default()
        })
        .collect();
    candidates
        .iter()
        .zip(&prefixes)
        .find(|(_, mine)| prefixes.iter().all(|other| mine.is_subset(other)))
        .map(|(through, _)| Some(BoundThrough(*through)))
        .ok_or_else(|| {
            MemError::Malformed(format!(
                "the bounds of {} this machine knows do not nest, so none is the strictest: pass \
                 the last op of its chain that should count as `through`",
                target.as_str()
            ))
        })
}

/// One listed version of a proposal: note, proposer, change and rule key.
type ProposalVersionKey = (
    NoteId,
    Ss58,
    crate::taste_governance::ProposalChange,
    String,
);

/// Move each decision signed on note `decision` onto the proposal it
/// supersedes (`proposal`), unless that proposal already has a decision for
/// the same proposer.
fn move_superseding_decisions(
    decisions: &mut ProposalDecisions,
    superseding: Vec<(NoteId, NoteId)>,
) {
    for (decision, proposal) in superseding {
        let moved: Vec<(NoteId, Option<Ss58>)> = decisions
            .keys()
            .filter(|(note, _)| *note == decision)
            .cloned()
            .collect();
        for key in moved {
            let target = (proposal, key.1.clone());
            if decisions.contains_key(&target) {
                continue;
            }
            if let Some(found) = decisions.remove(&key) {
                decisions.insert(
                    target,
                    ProposalDecision {
                        id: proposal,
                        ..found
                    },
                );
            }
        }
    }
}

struct DecidedNote {
    id: NoteId,
    pointer: NotePointer,
    key: (NoteId, Option<Ss58>),
    decision: ProposalDecision,
    supersedes: Vec<NoteId>,
}

fn parse_decided_note(
    id: NoteId,
    pointer: NotePointer,
    topic: TasteTopic,
    record: &IndexRecord,
    body: Option<&str>,
) -> Option<DecidedNote> {
    let parsed = body
        .and_then(ProposalBody::parse)
        .filter(|body| body.status != ProposalStatus::Pending)?;
    let supersedes = record
        .relations
        .iter()
        .filter(|link| link.rel == LinkRel::Supersedes)
        .map(|link| link.to)
        .collect();
    Some(DecidedNote {
        id,
        pointer,
        key: (id, parsed.proposer.clone()),
        decision: ProposalDecision {
            id,
            topic,
            scope: record.scope.repo.clone(),
            body: parsed,
            decided: record.updated,
        },
        supersedes,
    })
}

/// Ops visible when reading `founder`'s bound notes: `founder`'s own ops within
/// its existing bound, plus `Forget`/`Redact` ops from newer founders (within
/// their bounds) so the current owner can retire a former founder's bound note.
fn founder_bound_ops(
    members_view: &VerifiedOps,
    founder: &Ss58,
    newer_founders: &[(Ss58, u64)],
    allowed: &HashMap<Ss58, HashSet<Blake3Hash>>,
) -> VerifiedOps {
    let bound = allowed.get(founder);
    members_view.subset(|op| {
        if op.author == *founder {
            bound.is_none_or(|set| set.contains(&op.hash()))
        } else if matches!(op.kind, OpKind::Forget | OpKind::Redact) {
            newer_founders.iter().any(|(nf, _)| {
                *nf == op.author && allowed.get(nf).is_none_or(|set| set.contains(&op.hash()))
            })
        } else {
            false
        }
    })
}

/// Apply the founder bounds of `signer` (`founders[idx]`) that could not be
/// read (`lost`): each key a known one named counts for nothing (unless a
/// readable bound already covers it, as after the owner bounds the key again
/// following the loss), and a marked one this machine never read leaves
/// nothing of any founder older than `signer`. Each is reported in
/// [`Bounds::unreadable`]. No bound of `signer` limits `signer` itself or a
/// newer founder.
fn fail_closed(
    out: &mut Bounds,
    lost: Vec<LostBound>,
    signer: &Ss58,
    founders: &[(Ss58, u64)],
    idx: usize,
    members_view: &VerifiedOps,
) {
    let newer = founders.get(..=idx).unwrap_or_default();
    for entry in lost {
        match entry {
            LostBound::Known(known, redacted_by) => {
                let target = known.target;
                if newer.iter().any(|(key, _)| *key == target) {
                    continue;
                }
                let known_prefix = known
                    .through
                    .map(|head| chain_prefix(members_view, &target, head))
                    .unwrap_or_default();
                if out.allowed.get(&target).is_some_and(|allowed| {
                    !out.wiped.contains(&target) && allowed.is_subset(&known_prefix)
                }) {
                    continue;
                }
                out.allowed.insert(target.clone(), HashSet::new());
                out.wiped.insert(target.clone());
                out.unreadable.push(UnreadableBound {
                    id: known.note,
                    signer: signer.clone(),
                    redacted_by,
                    keys: vec![target],
                    through: known.through,
                    known: true,
                });
            }
            LostBound::Marked(id, redacted_by) => {
                let older: Vec<Ss58> = founders
                    .get(idx + 1..)
                    .unwrap_or_default()
                    .iter()
                    .map(|(key, _)| key.clone())
                    .collect();
                for key in &older {
                    out.allowed.insert(key.clone(), HashSet::new());
                    out.wiped.insert(key.clone());
                }
                out.unreadable.push(UnreadableBound {
                    id,
                    signer: signer.clone(),
                    redacted_by,
                    keys: older,
                    through: None,
                    known: false,
                });
            }
        }
    }
}

/// Decode the taste knowledge file, or say why this build cannot use it.
fn decode_taste_state(bytes: &[u8]) -> Result<TasteStateFile, String> {
    let state: TasteStateFile =
        serde_json::from_slice(bytes).map_err(|err| format!("it does not decode: {err}"))?;
    if state.version != TASTE_STATE_VERSION {
        return Err(format!(
            "it carries version {}, and this build reads version {TASTE_STATE_VERSION}",
            state.version
        ));
    }
    Ok(state)
}

/// Read the taste knowledge file `file` (missing: empty; corrupt or of another
/// version: set aside, then empty; unreadable for another reason: an error, so
/// that what it holds is not replaced), drop the kinds of the notes in `dropped`, add
/// `snapshot`'s entries (which win), and write the union back, creating its
/// directory private. Returns the union.
fn merge_taste_state(
    file: &Path,
    snapshot: TasteStateFile,
    dropped: &[String],
) -> std::io::Result<TasteStateFile> {
    let mut merged = match std::fs::read(file) {
        Ok(bytes) => decode_taste_state(&bytes).unwrap_or_else(|reason| {
            crate::atomic_file::set_aside(file, &reason);
            TasteStateFile::default()
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => TasteStateFile::default(),
        Err(err) => return Err(err),
    };
    merged.version = TASTE_STATE_VERSION;
    merged
        .kinds
        .retain(|id, kind| kind.is_some() && !dropped.contains(id));
    merged.kinds.extend(snapshot.kinds);
    let mut bounds: BTreeMap<String, TasteStateBound> = merged
        .bounds
        .into_iter()
        .map(|bound| (bound.cid.clone(), bound))
        .collect();
    bounds.extend(
        snapshot
            .bounds
            .into_iter()
            .map(|bound| (bound.cid.clone(), bound)),
    );
    merged.bounds = bounds.into_values().collect();
    let bytes = serde_json::to_vec(&merged).map_err(std::io::Error::other)?;
    if let Some(dir) = file.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        crate::atomic_file::ensure_private_dir(dir)?;
    }
    crate::atomic_file::write_durably(file, ".taste-state-", ".tmp", &bytes)?;
    Ok(merged)
}

impl TasteAuthorityCache {
    /// Record what founder-signed note `id` resolved to: a profile of
    /// `kind`, or (`None`) anything else, which is not kept.
    fn learn_kind(&mut self, id: NoteId, kind: Option<TasteTopic>) {
        match kind {
            Some(topic) => {
                self.dropped_kinds.remove(&id);
                if self.known_kind.get(&id) != Some(&topic) {
                    self.known_kind.insert(id, topic);
                    self.state_dirty = true;
                }
            }
            None => {
                if self.known_kind.remove(&id).is_some() {
                    self.dropped_kinds.insert(id);
                    self.state_dirty = true;
                }
            }
        }
    }

    /// Record that version `cid` is the founder bound `bound`.
    fn learn_bound(&mut self, cid: Blake3Hash, bound: KnownBound) {
        if self.known_bounds.get(&cid) != Some(&bound) {
            self.known_bounds.insert(cid, bound);
            self.state_dirty = true;
        }
    }

    /// Merge persisted knowledge into this cache; what is already here wins.
    fn absorb(&mut self, state: TasteStateFile) {
        for (id, topic) in state.kinds {
            let (Ok(id), Some(Ok(topic))) = (
                id.parse::<NoteId>(),
                topic.as_deref().map(TasteTopic::parse),
            ) else {
                continue;
            };
            if self.dropped_kinds.contains(&id) {
                continue;
            }
            self.known_kind.entry(id).or_insert(topic);
        }
        for entry in state.bounds {
            let (Ok(cid), Ok(note), Ok(target)) = (
                Blake3Hash::from_hex(&entry.cid),
                entry.note.parse::<NoteId>(),
                Ss58::new(entry.target),
            ) else {
                continue;
            };
            let through = match entry.through {
                Some(hex) => match Blake3Hash::from_hex(&hex) {
                    Ok(hash) => Some(hash),
                    Err(_) => continue,
                },
                None => None,
            };
            self.known_bounds.entry(cid).or_insert(KnownBound {
                note,
                target,
                through,
            });
        }
    }

    /// The persisted fields, in their on-disk form.
    fn state_snapshot(&self) -> TasteStateFile {
        TasteStateFile {
            version: TASTE_STATE_VERSION,
            kinds: self
                .known_kind
                .iter()
                .map(|(id, topic)| (id.to_string(), Some(topic.to_string())))
                .collect(),
            bounds: self
                .known_bounds
                .iter()
                .map(|(cid, bound)| TasteStateBound {
                    cid: cid.to_hex(),
                    note: bound.note.to_string(),
                    target: bound.target.as_str().to_owned(),
                    through: bound.through.map(|hash| hash.to_hex()),
                })
                .collect(),
        }
    }
}

/// The keys other than the owner whose signed taste counts: the former
/// founders of the verified chain (`founders` past the owner), then the keys
/// a founder bound adopted from outside it. A key that counts for nothing
/// only because its bound was redacted (`wiped`) is not reported bounded.
fn former_founders(
    founders: &[(Ss58, u64)],
    bounds: &HashMap<Ss58, HashSet<Blake3Hash>>,
    wiped: &HashSet<Ss58>,
) -> Vec<FormerFounder> {
    let mut former: Vec<FormerFounder> = founders
        .iter()
        .skip(1)
        .map(|(founder, version)| FormerFounder {
            founder: founder.clone(),
            version: Some(*version),
            bounded: bounds.contains_key(founder) && !wiped.contains(founder),
        })
        .collect();
    let mut adopted: Vec<&Ss58> = bounds
        .keys()
        .filter(|key| !wiped.contains(*key))
        .filter(|key| founders.iter().all(|(founder, _)| founder != *key))
        .collect();
    adopted.sort();
    former.extend(adopted.into_iter().map(|founder| FormerFounder {
        founder: founder.clone(),
        version: None,
        bounded: true,
    }));
    former
}

#[cfg(test)]
mod state_file_tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
    )]

    use super::{TasteStateFile, merge_taste_state};

    /// Knowledge a newer build wrote, or bytes that do not decode, are kept
    /// beside the file this build starts over.
    #[test]
    fn an_unusable_file_is_set_aside() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("taste.json");
        for old in [r#"{"version":2,"kinds":{}}"#, "{ not json"] {
            std::fs::write(&file, old)?;
            merge_taste_state(&file, TasteStateFile::default(), &[])?;
            assert_eq!(
                std::fs::read_to_string(dir.path().join("taste.json.unusable"))?,
                old
            );
            super::decode_taste_state(&std::fs::read(&file)?)?;
        }
        Ok(())
    }

    /// A file that exists and cannot be read may hold bounds nobody else
    /// remembers, so the save fails and it stays.
    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_read_fails_the_save() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        let file = dir.path().join("taste.json");
        std::fs::write(&file, "theirs")?;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000))?;
        if std::fs::read(&file).is_ok() {
            // Root reads it anyway.
            return Ok(());
        }
        assert!(merge_taste_state(&file, TasteStateFile::default(), &[]).is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(std::fs::read_to_string(&file)?, "theirs");
        Ok(())
    }
}
