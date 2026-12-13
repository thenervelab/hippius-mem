//! The founder-signed coding-taste view ([`TasteAuthority`]) and the reads
//! built on it: see [`crate::taste_governance`] for the model.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use crate::crypto::{content_hash, open};
use crate::domain::{Blake3Hash, Note, NoteId, NoteType, RepoScope, Ss58};
use crate::error::{IntegrityFailure, MemError};
use crate::identity::TeamManifest;
use crate::index::IndexRecord;
use crate::objkey::parse_object_key;
use crate::oplog::{LinkRel, NotePointer, Op, OpKind, VerifiedOps};
use crate::taste::{TasteTopic, taste_topic_of};
use crate::taste_governance::{
    FormerFounder, PendingProposal, ProposalBody, ProposalDecision, ProposalSource, ProposalStatus,
    RedactedTaste, TasteAuthority, UnsanctionedTaste, direct_write_proposals, founder_bound_of,
    founder_bound_tags, group_seconds, proposal_topic_of, taste_fingerprint,
};

use super::crud::note_matches_object;
use super::{MemoryStore, RememberInput, Written};

/// How long an "open team" verdict (no manifest, no pinned founder) is reused
/// before the manifest is read again. Only open teams pay that read: a team
/// with an owner resolves it from the manifest the last sync applied.
const OPEN_TEAM_RECHECK: Duration = Duration::from_secs(60);

/// How long a view holding state the index does not reflect (a proposal a
/// teammate forgot) is reused while the lamport tip stands still. The tip
/// moves with almost every new op, but a proposer whose clock lags can sign
/// one below it, so this bounds how stale such a view can get.
const LOG_ONLY_RECHECK: Duration = Duration::from_secs(60);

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
    /// When the manifest last said this team has no owner.
    open_checked: Option<Instant>,
    /// Versions that are not the index's current version, by content hash. A
    /// version's bytes never change, so an entry never goes stale.
    decoded: HashMap<Blake3Hash, DecodedVersion>,
    /// The founder of every manifest version in a chain this process verified.
    /// Grow-only, like the re-seal grants: two different manifests cannot both
    /// be version N of one chain, so the first one verified is kept.
    founders: BTreeMap<u64, Ss58>,
    /// What each founder-signed note last resolved to: `Some(topic)` for a
    /// profile, `None` for anything else. Lets a later redaction of a profile
    /// be reported with its topic, in this process.
    known_kind: HashMap<NoteId, Option<TasteTopic>>,
}

/// What the founders' own ops converge to (see `MemoryStore::founder_notes`).
#[derive(Default)]
struct FounderNotes {
    /// The founder-signed version of every live profile.
    profiles: Vec<IndexRecord>,
    /// Founder-signed decisions, by proposal note.
    decisions: BTreeMap<NoteId, ProposalDecision>,
    /// Founder-signed taste a teammate redacted.
    redacted: Vec<RedactedTaste>,
}

/// How a founder-signed version read: one this module cares about, one it
/// does not, or one that could not be opened.
enum VersionRead {
    /// A profile, proposal or founder bound (with the body for a proposal when
    /// asked for).
    Taste(Box<IndexRecord>, Option<String>),
    /// Any other note.
    Other,
    /// Could not be opened (a missing epoch key, a scrubbed blob).
    Unreadable,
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

    /// Record that this store just wrote `record`: when it signs as the taste
    /// owner and the version is a taste profile, a teammate's later redaction
    /// of it is reported with its topic even if no view was built in between.
    /// Called after a write commits to the index. No I/O.
    pub(super) fn note_written_taste(&self, record: &IndexRecord) {
        let Some(topic) = taste_topic_of(record) else {
            return;
        };
        if self.taste_owner().as_ref() != Some(&self.author) {
            return;
        }
        self.taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .known_kind
            .insert(record.note_id, Some(topic));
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
    /// # Errors
    ///
    /// Whatever reading the manifest or the op-log, or listing the index,
    /// reports. A version that cannot be opened is skipped, not an error.
    pub async fn taste_authority(&self) -> Result<Arc<TasteAuthority>, MemError> {
        let records = self.list_records()?;
        // Not `self.writer.lock()`: a write (a background reinforce, say)
        // holds it across its op PUT, and the edit hook's taste read must not
        // queue behind that.
        let lamport_tip = self.lamport_seen();
        let quick = self.fingerprint_founders(self.taste_owner().as_ref());
        let fingerprint = taste_fingerprint(&records, &quick);
        {
            let cache = self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let open_fresh = cache
                .open_checked
                .is_some_and(|at| at.elapsed() < OPEN_TEAM_RECHECK);
            if let Some((key, tip, log_only_at, view)) = &cache.view
                && *key == fingerprint
                && (!view.is_open() || open_fresh)
                && (view.is_open() || *tip == lamport_tip)
                && log_only_at.is_none_or(|at| at.elapsed() < LOG_ONLY_RECHECK)
            {
                return Ok(Arc::clone(view));
            }
        }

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
                .await,
        );
        let addresses: Vec<Ss58> = founders.into_iter().map(|(founder, _)| founder).collect();
        let by_cid: HashSet<(NoteId, Blake3Hash)> = records
            .iter()
            .map(|record| (record.note_id, record.cid))
            .collect();
        let log_only = view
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

    /// Build the view of a team owned by `owner` from `members_view`, the
    /// member-filtered op-log. `founders` is [`Self::taste_founders`].
    async fn build_taste_authority(
        &self,
        records: &[IndexRecord],
        members_view: &VerifiedOps,
        owner: Ss58,
        founders: &[(Ss58, u64)],
    ) -> TasteAuthority {
        let by_id: HashMap<NoteId, &IndexRecord> = records
            .iter()
            .map(|record| (record.note_id, record))
            .collect();
        let bounds = self.founder_bounds(members_view, founders, &by_id).await;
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
        } = self.founder_notes(&founder_ops, &redactors, &by_id).await;

        let proposals = self
            .proposal_versions(members_view, &owner, &trusted, &decisions, &by_id)
            .await;
        let unsanctioned = unsanctioned_taste(records, &owner, &profiles);
        let former_founders = former_founders(founders, &bounds);
        TasteAuthority {
            owner: Some(owner),
            former_founders,
            profiles,
            decisions,
            unsanctioned,
            proposals,
            redacted,
            degraded: false,
        }
    }

    /// Converge the founders' ops (`founder_ops`) into the profiles and
    /// decisions that count, and the founder versions `redactors` scrubbed.
    async fn founder_notes(
        &self,
        founder_ops: &VerifiedOps,
        redactors: &BTreeMap<NoteId, BTreeSet<Ss58>>,
        by_id: &HashMap<NoteId, &IndexRecord>,
    ) -> FounderNotes {
        let converged = crate::oplog::converge_with(founder_ops, &self.reseal_policy());
        let mut notes = FounderNotes::default();
        let mut decided_by_supersede: Vec<(NoteId, NoteId)> = Vec::new();
        let mut known: Vec<(NoteId, Option<TasteTopic>)> = Vec::new();
        for (id, state) in converged {
            if state.tombstoned || state.redacted {
                continue;
            }
            let Some(pointer) = state.pointer else {
                continue;
            };
            if let Some(by) = redactors.get(&id) {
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
                    known.push((id, None));
                    continue;
                }
                VersionRead::Unreadable => continue,
            };
            record.author = pointer.author.clone();
            record.relations = state.relations.into_iter().collect();
            if let Some(current) = by_id.get(&id) {
                record.reinforcers.clone_from(&current.reinforcers);
                record.last_reinforced = current.last_reinforced;
            }
            if let Some(topic) = taste_topic_of(&record) {
                known.push((id, Some(topic)));
                notes.profiles.push(record);
                continue;
            }
            known.push((id, None));
            if let Some(topic) = proposal_topic_of(&record)
                && let Some(body) = body.as_deref().and_then(ProposalBody::parse)
                && body.status != ProposalStatus::Pending
            {
                decided_by_supersede.extend(
                    record
                        .relations
                        .iter()
                        .filter(|link| link.rel == LinkRel::Supersedes)
                        .map(|link| (id, link.to)),
                );
                notes.decisions.insert(
                    id,
                    ProposalDecision {
                        id,
                        topic,
                        scope: record.scope.repo.clone(),
                        body,
                        decided: record.updated,
                    },
                );
            }
        }
        // A decision signed onto a new note that supersedes a proposal a
        // teammate forgot (so it could not be edited) decides that proposal.
        for (decision, proposal) in decided_by_supersede {
            if notes.decisions.contains_key(&proposal) {
                continue;
            }
            if let Some(found) = notes.decisions.remove(&decision) {
                notes.decisions.insert(
                    proposal,
                    ProposalDecision {
                        id: proposal,
                        ..found
                    },
                );
            }
        }
        // A redacted profile whose slot a founder has since recreated is no
        // longer news.
        let profiles = &notes.profiles;
        notes.redacted.retain(|lost: &RedactedTaste| {
            !profiles.iter().any(|p| {
                Some(&p.scope.repo) == lost.scope.as_ref()
                    && taste_topic_of(p).as_ref() == Some(&lost.topic)
            })
        });
        self.taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .known_kind
            .extend(known);
        notes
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
    async fn founder_bounds(
        &self,
        members_view: &VerifiedOps,
        founders: &[(Ss58, u64)],
        by_id: &HashMap<NoteId, &IndexRecord>,
    ) -> HashMap<Ss58, HashSet<Blake3Hash>> {
        let policy = self.reseal_policy();
        let mut bounds: HashMap<Ss58, HashSet<Blake3Hash>> = HashMap::new();
        for (idx, (founder, _)) in founders.iter().enumerate() {
            let bound = bounds.get(founder).cloned();
            let ops = members_view.subset(|op| {
                op.author == *founder
                    && bound
                        .as_ref()
                        .is_none_or(|allowed| allowed.contains(&op.hash()))
            });
            if ops.is_empty() {
                continue;
            }
            for (id, state) in crate::oplog::converge_with(&ops, &policy) {
                if state.tombstoned || state.redacted {
                    continue;
                }
                let Some(pointer) = state.pointer else {
                    continue;
                };
                let indexed = by_id
                    .get(&id)
                    .filter(|record| record.cid == pointer.cid)
                    .copied();
                if indexed.is_some_and(|record| record.note_type != NoteType::Context) {
                    continue;
                }
                let VersionRead::Taste(record, _) =
                    self.taste_version(id, &pointer, indexed, false).await
                else {
                    continue;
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
                let allowed = bound
                    .through
                    .map(|through| chain_prefix(members_view, &target, through))
                    .unwrap_or_default();
                bounds
                    .entry(target)
                    .and_modify(|current| current.retain(|hash| allowed.contains(hash)))
                    .or_insert(allowed);
            }
        }
        bounds
    }

    /// Every proposal version that may be pending: for each note and each
    /// author other than `owner` who wrote a version of it, converge only that
    /// author's ops and the founders' (`trusted`). Nobody's `Reinforce` is
    /// converged: a second is a proposal note of its own (see
    /// [`crate::taste_governance::group_seconds`]), and a usage reinforcement
    /// is not one. A third member's `Forget`, `Edit` or tag change of the
    /// note is therefore not in that author's view: it can neither hide the
    /// proposal nor rewrite it. Notes `decisions` already covers are skipped.
    async fn proposal_versions(
        &self,
        members_view: &VerifiedOps,
        owner: &Ss58,
        trusted: &impl Fn(&Op) -> bool,
        decisions: &BTreeMap<NoteId, ProposalDecision>,
        by_id: &HashMap<NoteId, &IndexRecord>,
    ) -> Vec<IndexRecord> {
        let policy = self.reseal_policy();
        let mut authors: BTreeMap<NoteId, BTreeSet<&Ss58>> = BTreeMap::new();
        for op in members_view.iter() {
            if matches!(op.kind, OpKind::Remember | OpKind::Edit)
                && op.author != *owner
                && !decisions.contains_key(&op.note_id)
            {
                authors.entry(op.note_id).or_default().insert(&op.author);
            }
        }
        let rounds = authors.values().map(BTreeSet::len).max().unwrap_or(0);
        let mut proposals = Vec::new();
        for round in 0..rounds {
            let pick: HashMap<NoteId, &Ss58> = authors
                .iter()
                .filter_map(|(id, set)| set.iter().nth(round).map(|author| (*id, *author)))
                .collect();
            let ops = members_view.subset(|op| {
                pick.get(&op.note_id)
                    .is_some_and(|author| op.author == **author || trusted(op))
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
        proposals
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
        let topic = from_version.or_else(|| cache.known_kind.get(&id).cloned())??;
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
                    return VersionRead::Unreadable;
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
                        return VersionRead::Unreadable;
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
        let ciphertext = self.blob.get(&record.object_key).await?;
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
        if !note_matches_object(&note, record.note_id, &self.team, &record.object_key) {
            return Err(MemError::Crypto);
        }
        Ok(note)
    }

    /// Bound coding taste signed by keys other than the owner to their op
    /// chains as this machine sees them now: sign, as the owner, one founder
    /// bound note per key naming the newest op of its chain. From then on only
    /// that op and its ancestors count for the key.
    ///
    /// With `founder`, that key: for a former founder in this reader's
    /// verified chain this *repudiates* whatever it signs later; for any other
    /// key (a predecessor a reader pinned to the current founder cannot
    /// verify) it *adopts* what it signed so far, on the owner's word. Without
    /// `founder`, every former founder whose taste is still unbounded.
    /// Returns each key bounded and the op its chain is bounded to (`None`:
    /// it has no op in the member-filtered log, so nothing counts).
    ///
    /// # Errors
    ///
    /// [`MemError::Unauthorized`] unless this store signs as the team owner,
    /// [`MemError::Malformed`] when `founder` is the owner itself; otherwise
    /// whatever building the view, reading the op-log or writing reports.
    pub async fn bound_founder_taste(
        &self,
        founder: Option<&Ss58>,
    ) -> Result<Written<Vec<(Ss58, Option<Blake3Hash>)>>, MemError> {
        let authority = self.taste_authority().await?;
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
        let targets: Vec<Ss58> = match founder {
            Some(founder) if founder == owner => {
                return Err(MemError::Malformed(
                    "the owner's own taste needs no bound".to_owned(),
                ));
            }
            Some(founder) => vec![founder.clone()],
            None => authority
                .former_founders
                .iter()
                .filter(|f| !f.bounded)
                .map(|f| f.founder.clone())
                .collect(),
        };
        let (members_view, _) = self.read_and_filter().await?;
        let mut bounded = Vec::new();
        let mut degraded = Vec::new();
        for target in targets {
            // The chain head is the op with the highest EFFECTIVE value: it
            // strictly increases along an author's chain, where the signed
            // value need not.
            let head = members_view
                .iter_effective()
                .filter(|(op, _)| op.author == target)
                .max_by_key(|(op, eff)| (*eff, *op.hash().as_bytes()))
                .map(|(op, _)| op.hash());
            let through = head.map_or_else(|| "no op".to_owned(), |hash| hash.to_hex());
            let input = RememberInput {
                note_type: NoteType::Context,
                repo: RepoScope::Global,
                tags: founder_bound_tags(&target, head.as_ref()),
                summary: format!(
                    "Taste founder bound: taste signed by {} counts only through its op chain \
                     as of this note",
                    target.as_str()
                ),
                body: format!(
                    "The team owner limits the coding taste signed by {} to its op chain \
                     through {through}: what it signed up to that op counts, nothing it signs \
                     later does. Forget this note to lift the bound.",
                    target.as_str()
                ),
                force: true,
            };
            let written = self.remember_impl(input, None).await?;
            for found in written.degraded {
                if !degraded.contains(&found) {
                    degraded.push(found);
                }
            }
            bounded.push((target, head));
        }
        Ok(Written {
            value: bounded,
            degraded,
        })
    }

    /// Every taste change waiting for the owner under `authority`: pending
    /// proposal versions (no founder-signed decision), then the rules
    /// teammates wrote straight into profiles, oldest first within each. One
    /// entry per proposal note, change and rule.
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
            .filter(|record| !authority.decisions.contains_key(&record.note_id))
            .collect();
        proposals.sort_by(|a, b| {
            (a.updated, a.note_id, &a.author).cmp(&(b.updated, b.note_id, &b.author))
        });
        let mut seen: HashSet<(NoteId, crate::taste_governance::ProposalChange, String)> =
            HashSet::new();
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
            if !seen.insert((record.note_id, body.change, key)) {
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
        let mut pending = group_seconds(pending, &authority.decisions, Some(owner));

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
                    && m.record.scope.repo == unsanctioned.record.scope.repo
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

/// The keys other than the owner whose signed taste counts: the former
/// founders of the verified chain (`founders` past the owner), then the keys
/// a founder bound adopted from outside it.
fn former_founders(
    founders: &[(Ss58, u64)],
    bounds: &HashMap<Ss58, HashSet<Blake3Hash>>,
) -> Vec<FormerFounder> {
    let mut former: Vec<FormerFounder> = founders
        .iter()
        .skip(1)
        .map(|(founder, version)| FormerFounder {
            founder: founder.clone(),
            version: Some(*version),
            bounded: bounds.contains_key(founder),
        })
        .collect();
    let mut adopted: Vec<&Ss58> = bounds
        .keys()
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
