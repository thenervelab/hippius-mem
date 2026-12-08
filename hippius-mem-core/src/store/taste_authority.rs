//! The owner-signed coding-taste view ([`TasteAuthority`]) and the reads
//! built on it: see [`crate::taste_governance`] for the model.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use crate::crypto::{content_hash, open};
use crate::domain::{Blake3Hash, Note, NoteId, Ss58};
use crate::error::{IntegrityFailure, MemError};
use crate::index::IndexRecord;
use crate::oplog::OpKind;
use crate::taste::taste_topic_of;
use crate::taste_governance::{
    PendingProposal, ProposalBody, ProposalDecision, ProposalSource, ProposalStatus,
    TasteAuthority, UnsanctionedTaste, direct_write_proposals, proposal_topic_of, seconders_of,
    taste_fingerprint,
};
use crate::ulid::Ulid;

use super::crud::note_matches_object;
use super::{Appended, MemoryStore, OpTarget, Written};

/// How long an "open team" verdict (no manifest, no pinned founder) is reused
/// before the manifest is read again. Only open teams pay that read: a team
/// with an owner resolves it from the manifest the last sync applied.
const OPEN_TEAM_RECHECK: Duration = Duration::from_secs(60);

/// What an owner-signed version decoded to: its index-shaped metadata and,
/// for a proposal decision, its body. `None` for a version that is neither a
/// taste profile nor a proposal, so it is never opened again.
type DecodedVersion = Option<(IndexRecord, Option<String>)>;

/// The cached [`TasteAuthority`] and the owner versions decoded to build it.
#[derive(Debug, Default)]
pub(super) struct TasteAuthorityCache {
    /// The view and the [`taste_fingerprint`] it was built for.
    view: Option<(Blake3Hash, Arc<TasteAuthority>)>,
    /// When the manifest last said this team has no owner.
    open_checked: Option<Instant>,
    /// Owner versions that are not the index's current version, by content
    /// hash. A version's bytes never change, so an entry never goes stale.
    decoded: HashMap<Blake3Hash, DecodedVersion>,
}

impl MemoryStore {
    /// The team owner whose signature makes coding taste authoritative: the
    /// founder of the member manifest this store last applied, or else the
    /// pinned founder. `None` for an open team, or before the first sync of a
    /// team without a pinned founder. No I/O.
    #[must_use]
    pub fn taste_owner(&self) -> Option<Ss58> {
        self.applied_manifest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|manifest| manifest.founder.clone())
            .or_else(|| self.founder.clone())
    }

    /// The owner-signed coding-taste view (see [`crate::taste_governance`]).
    ///
    /// Cached under a digest of the index records it depends on, so while the
    /// index does not change this costs no I/O. When it does, the view is
    /// rebuilt from the op-log: the owner's own ops are converged alone, so a
    /// teammate's `Edit`, `Forget` or demoting relation of an owner profile
    /// never reaches it, and each owner version the index does not hold is
    /// opened once and remembered by content hash.
    ///
    /// # Errors
    ///
    /// Whatever reading the manifest or the op-log, or listing the index,
    /// reports. A version that cannot be opened is skipped, not an error.
    pub async fn taste_authority(&self) -> Result<Arc<TasteAuthority>, MemError> {
        let records = self.list_records()?;
        let quick_owner = self.taste_owner();
        let fingerprint = taste_fingerprint(&records, quick_owner.as_ref());
        {
            let cache = self
                .taste_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let open_fresh = cache
                .open_checked
                .is_some_and(|at| at.elapsed() < OPEN_TEAM_RECHECK);
            if let Some((key, view)) = &cache.view
                && *key == fingerprint
                && (!view.is_open() || open_fresh)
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
            cache.view = Some((taste_fingerprint(&records, None), Arc::clone(&view)));
            return Ok(view);
        };

        let owner_ops = members_view.filter(|op| op.author == owner);
        let converged = crate::oplog::converge_with(&owner_ops, &self.reseal_policy());
        let by_id: HashMap<NoteId, &IndexRecord> = records
            .iter()
            .map(|record| (record.note_id, record))
            .collect();

        let mut profiles = Vec::new();
        let mut decisions = BTreeMap::new();
        for (id, state) in converged {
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
            let Some((mut record, decision_body)) = self.owner_version(id, &pointer, indexed).await
            else {
                continue;
            };
            record.author = owner.clone();
            record.relations = state.relations.into_iter().collect();
            if let Some(current) = by_id.get(&id) {
                record.reinforcers.clone_from(&current.reinforcers);
                record.last_reinforced = current.last_reinforced;
            }
            if taste_topic_of(&record).is_some() {
                profiles.push(record);
            } else if let Some(topic) = proposal_topic_of(&record)
                && let Some(body) = decision_body.as_deref().and_then(ProposalBody::parse)
                && body.status != ProposalStatus::Pending
            {
                decisions.insert(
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

        let unsanctioned = unsanctioned_taste(&records, &owner, &profiles);
        let view = Arc::new(TasteAuthority {
            owner: Some(owner.clone()),
            profiles,
            decisions,
            unsanctioned,
            degraded: false,
        });
        let mut cache = self
            .taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.open_checked = None;
        cache.view = Some((taste_fingerprint(&records, Some(&owner)), Arc::clone(&view)));
        Ok(view)
    }

    /// The metadata (and, for a proposal, the body) of the owner version
    /// `pointer` names, from the index record when it is that version, else
    /// decoded once and cached. `None` when it is neither a profile nor a
    /// proposal, or cannot be opened (a missing epoch key, a scrubbed blob).
    async fn owner_version(
        &self,
        id: NoteId,
        pointer: &crate::oplog::NotePointer,
        indexed: Option<&IndexRecord>,
    ) -> Option<(IndexRecord, Option<String>)> {
        if let Some(record) = indexed {
            if taste_topic_of(record).is_some() {
                return Some((record.clone(), None));
            }
            proposal_topic_of(record)?;
        }
        let cached = self
            .taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .decoded
            .get(&pointer.cid)
            .cloned();
        if let Some(hit) = cached {
            return hit;
        }
        let record = match indexed {
            Some(record) => record.clone(),
            None => match self.decode_pointer(id, pointer).await {
                Ok(record) => record,
                Err(err) => {
                    tracing::debug!(note_id = %id, %err, "owner taste version unreadable; skipped");
                    return None;
                }
            },
        };
        let decoded: DecodedVersion = if taste_topic_of(&record).is_some() {
            Some((record, None))
        } else if proposal_topic_of(&record).is_some() {
            match self.hydrate_record(&record).await {
                Ok(note) => Some((record, Some(note.body))),
                Err(err) => {
                    tracing::debug!(note_id = %id, %err, "owner proposal decision unreadable; skipped");
                    return None;
                }
            }
        } else {
            None
        };
        self.taste_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .decoded
            .insert(pointer.cid, decoded.clone());
        decoded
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

    /// Second note `id` now: append a signed [`OpKind::Reinforce`] for it from
    /// this author, with none of the recall-use gating `get` applies. A
    /// teammate seconding a taste proposal uses it; convergence counts
    /// distinct authors, so seconding twice counts once.
    ///
    /// # Errors
    ///
    /// [`MemError::NotFound`] if `id` is not indexed; otherwise whatever
    /// appending the op reports.
    pub async fn second(&self, id: NoteId) -> Result<Written<()>, MemError> {
        let located = self
            .index
            .locate(id)?
            .ok_or_else(|| MemError::NotFound { id: id.to_string() })?;
        let Appended { op, degraded } = self
            .mint_and_append(
                Ulid::new(),
                OpKind::Reinforce,
                OpTarget {
                    note_id: id,
                    object_key: located.object_key,
                    cid: located.cid,
                    key_epoch: located.key_epoch,
                },
            )
            .await?;
        self.schedule_anchor(op.hash(), op.lamport).await;
        Ok(Written {
            value: (),
            degraded,
        })
    }

    /// Every taste change waiting for the owner under `authority`: pending
    /// proposal notes (no owner-signed decision), then the rules teammates
    /// wrote straight into profiles, oldest first within each.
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
        let records = self.list_records()?;
        let mut pending = Vec::new();
        let mut proposals: Vec<&IndexRecord> = records
            .iter()
            .filter(|record| !authority.decisions.contains_key(&record.note_id))
            .filter(|record| proposal_topic_of(record).is_some())
            .collect();
        proposals.sort_by_key(|record| (record.updated, record.note_id));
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
                seconders: seconders_of(record, Some(owner)),
                updated: record.updated,
            });
        }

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

/// Index taste records not signed by `owner`: a teammate's own profile, or
/// (`shadows`) the winning version of an owner profile they edited.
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
            let shadows = profiles
                .iter()
                .any(|p| p.note_id == record.note_id)
                .then_some(record.note_id);
            Some(UnsanctionedTaste {
                record: record.clone(),
                topic,
                shadows,
            })
        })
        .collect()
}
