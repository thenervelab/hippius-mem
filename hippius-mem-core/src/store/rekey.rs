//! `admin rekey`: move every note off team-key epochs older than a target
//! epoch, then delete those epochs' wraps and ciphertext.
//!
//! # Why this exists
//!
//! Wraps stay in the bucket for as long as the team exists. Epochs sealed before
//! hybrid (X25519 + ML-KEM-768) wraps shipped are wrapped with X25519 only, so a
//! copy of the bucket taken today could be opened by a future quantum computer.
//! Rotating alone does not help: the old epochs' wraps and the notes sealed under
//! them stay. A rekey moves every note to a fresh epoch whose wraps are all
//! hybrid, and only then deletes the old epochs.
//!
//! # How notes move
//!
//! Ops sign `key_epoch` and the ciphertext's `cid`, and a reader requires a note
//! body's author to be the signer of the note's winning content op. So moving a
//! note to a new epoch needs a new signed op: [`OpKind::Reseal`], which carries
//! the new `object_key` / `cid` / `key_epoch` for the SAME plaintext and names
//! the content op it re-seals.
//!
//! - **Authors re-seal their own notes.** A member's process does it on start
//!   ([`MemoryStore::reseal_own_notes`]), and `hippius-mem admin reseal` runs it
//!   on demand.
//! - **The founder re-seals notes of authors no longer in the member list**
//!   ([`MemoryStore::reseal_departed_notes`]). The re-seal names the manifest
//!   version it was made under; readers accept it only when that version is in
//!   their verified manifest chain, the signer is that version's founder or
//!   trusted recovery key, and that version does not list the author (see
//!   [`ResealPolicy`]). `history` marks it `resealed_by_founder`.
//!
//! Tombstoned (forgotten) notes are re-sealed too, so their content survives the
//! old epochs exactly as it does today. Redacted notes have no content and are
//! skipped.
//!
//! Each re-seal re-checks, under this author's in-process and cross-process
//! write locks, that the note still needs moving and is not redacted, so
//! several processes of one author starting together do not re-seal the same
//! note twice, and a `redact` that lands during a pass is not undone.
//!
//! # The rekey target and the finished mark
//!
//! The founder publishes a signed [`RekeyTarget`] at `{team}/_rekey/{epoch:020}`
//! naming the epoch every note must reach, and, once
//! [`MemoryStore::finish_rekey`] has deleted the older epochs, a finished mark
//! at `{team}/_rekey/{epoch:020}.finished` (the same record signed under its own
//! domain). A reader trusts either only when it is signed by a key the live
//! manifest authorizes to provision wraps (the founder or the trusted recovery
//! key). Both also carry an ML-DSA signature, which must be by the key the
//! manifest names for that signer. A record without one, from an older release,
//! is trusted only up to the highest epoch the manifest records, and not at all
//! once the manifest retires classical-only signatures; the command that sets
//! that signs the records in force again
//! ([`MemoryStore::resign_rekey_records`]). The highest such target wins. Only a FINISHED target retires epochs
//! ([`MemoryStore::retired_epochs`]), and a process skips its re-seal pass
//! without reading the op-log once the newest target is finished.
//!
//! # Finishing
//!
//! [`MemoryStore::plan_rekey_finish`] refuses while any note (in the member view
//! or in the unfiltered view) still sits under an older epoch, and verifies that
//! every note's current ciphertext opens under its epoch. [`MemoryStore::finish_rekey`]
//! then deletes, in this order, the older epochs' note blobs, the checkpoints
//! that hold any record (or envelope) under an older epoch, key shares, key
//! checks, and last the wraps. Before deleting the wraps it checks again that no
//! note moved back under an older epoch. Every step is idempotent, so a run
//! that stops part way is finished by running it again. Only a run with no
//! failed delete writes the finished mark.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::crypto::{SecretKey, content_hash, open, seal};
use crate::domain::{Blake3Hash, Note, NoteId, Ss58};
use crate::error::MemError;
use crate::identity::{
    PqSignature, TeamManifest, key_shares_prefix, parse_key_share_key, parse_wrap_slot,
    wrapped_keys_prefix,
};
use crate::objkey::{object_key, parse_object_key};
use crate::oplog::{
    NotePointer, Op, OpKind, ResealPolicy, Signature, Signer, VerifiedOps, VerifyingKey,
    converge_with, verify,
};
use crate::ulid::Ulid;

use super::crud::note_matches_object;
use super::keycheck::{key_check_epochs, key_check_key};
use super::snapshot::{is_snapshot_object, open_snapshot, snapshot_prefix};
use super::{MemoryStore, OpTarget};

/// Domain tag of [`RekeyTarget::signing_bytes`]. Unique across every signed type
/// in the crate (see the signing-context note in `oplog::op`), so a rekey target
/// signature never verifies as an op, manifest, member key or wrap.
// WS-C: `pub(crate)` for the I-DOMAIN test in `identity::teamkey`.
pub(crate) const REKEY_DOMAIN: &[u8] = b"hippius-memory-rekey/v1";

/// Domain tag of a finished mark ([`RekeyTarget::create_finished`]): the same
/// record as a target, signed under its own domain so a target's signature never
/// verifies as a finished mark, nor the other way round.
pub(crate) const REKEY_FINISHED_DOMAIN: &[u8] = b"hippius-memory-rekey-finished/v1";

/// Domain tag and ML-DSA context of the hybrid signature of a target.
pub(crate) const REKEY_HYBRID_SIG_DOMAIN: &[u8] = b"hippius-memory-rekey-hybrid-sig/v1";

/// Domain tag and ML-DSA context of the hybrid signature of a finished mark.
pub(crate) const REKEY_FINISHED_HYBRID_SIG_DOMAIN: &[u8] =
    b"hippius-memory-rekey-finished-hybrid-sig/v1";

/// Suffix of a finished mark's object key, after the target's.
const FINISHED_SUFFIX: &str = ".finished";

fn rekey_prefix(team: &str) -> String {
    format!("{team}/_rekey/")
}

fn rekey_target_key(team: &str, epoch: u64) -> String {
    format!("{}{epoch:020}", rekey_prefix(team))
}

fn rekey_finished_key(team: &str, epoch: u64) -> String {
    format!("{}{FINISHED_SUFFIX}", rekey_target_key(team, epoch))
}

/// The epoch a `_rekey/` object key names, and whether it is a finished mark.
fn parse_rekey_key(prefix: &str, key: &str) -> Option<(u64, bool)> {
    let rest = key.strip_prefix(prefix)?;
    let (digits, finished) = match rest.strip_suffix(FINISHED_SUFFIX) {
        Some(digits) => (digits, true),
        None => (rest, false),
    };
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((digits.parse().ok()?, finished))
}

/// The epoch every note of a team must reach, signed by the founder (or the
/// trusted recovery key). The same record, signed under another domain
/// ([`RekeyTarget::create_finished`]), marks the rekey to that epoch finished.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RekeyTarget {
    /// The team this target is for.
    pub team: String,
    /// Every live note must be sealed under this epoch or a newer one.
    pub target_epoch: u64,
    /// The key that signed this target.
    pub signer_key: VerifyingKey,
    /// sr25519 signature over [`RekeyTarget::signing_bytes`] (or, for a
    /// finished mark, over the same fields under the finished domain).
    pub sig: Signature,
    /// The signer's hybrid sr25519 + ML-DSA-65 signature over the same bytes,
    /// or `None` for a record from a release that predates it. Those releases
    /// ignore this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PqSignature>,
}

impl RekeyTarget {
    fn bytes_under(&self, domain: &[u8]) -> Vec<u8> {
        let team = self.team.as_bytes();
        let mut buf = Vec::with_capacity(domain.len() + 8 + team.len() + 8 + 32);
        buf.extend_from_slice(domain);
        let len = u64::try_from(team.len()).unwrap_or(u64::MAX);
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(team);
        buf.extend_from_slice(&self.target_epoch.to_le_bytes());
        buf.extend_from_slice(self.signer_key.as_bytes());
        buf
    }

    /// The bytes that are signed: the domain tag, the length-framed team, the
    /// target epoch and the signer's key.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        self.bytes_under(REKEY_DOMAIN)
    }

    fn signed_under<S: Signer + ?Sized>(
        signer: &S,
        team: &str,
        target_epoch: u64,
        (domain, hybrid_domain): (&[u8], &[u8]),
    ) -> Self {
        let mut target = Self {
            team: team.to_owned(),
            target_epoch,
            signer_key: signer.verifying_key(),
            sig: Signature::new([0u8; 64]),
            pq_signature: None,
        };
        let msg = target.bytes_under(domain);
        target.sig = signer.sign(&msg);
        target.pq_signature = PqSignature::create(signer, hybrid_domain, &msg, &[]);
        target
    }

    fn verify_under(&self, domain: &[u8], hybrid_domain: &[u8]) -> bool {
        let msg = self.bytes_under(domain);
        verify(&self.signer_key, &msg, &self.sig)
            && self
                .pq_signature
                .as_ref()
                .is_none_or(|sig| sig.verify(&self.signer_key, hybrid_domain, &msg, &[]))
    }

    /// Sign a target of `target_epoch` for `team` with `signer`.
    #[must_use]
    pub fn create_signed<S: Signer + ?Sized>(signer: &S, team: &str, target_epoch: u64) -> Self {
        Self::signed_under(
            signer,
            team,
            target_epoch,
            (REKEY_DOMAIN, REKEY_HYBRID_SIG_DOMAIN),
        )
    }

    /// Sign the mark that the rekey of `team` to `target_epoch` finished: the
    /// older epochs are gone.
    #[must_use]
    pub fn create_finished<S: Signer + ?Sized>(signer: &S, team: &str, target_epoch: u64) -> Self {
        Self::signed_under(
            signer,
            team,
            target_epoch,
            (REKEY_FINISHED_DOMAIN, REKEY_FINISHED_HYBRID_SIG_DOMAIN),
        )
    }

    /// Whether the signature, and the hybrid one when present, verify under
    /// `signer_key` as a target.
    #[must_use]
    pub fn verify(&self) -> bool {
        self.verify_under(REKEY_DOMAIN, REKEY_HYBRID_SIG_DOMAIN)
    }

    /// Whether the signature, and the hybrid one when present, verify under
    /// `signer_key` as a finished mark.
    #[must_use]
    pub fn verify_finished(&self) -> bool {
        self.verify_under(REKEY_FINISHED_DOMAIN, REKEY_FINISHED_HYBRID_SIG_DOMAIN)
    }
}

/// The rekey in force, from the team's signed `_rekey/` records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RekeyState {
    /// The newest target epoch.
    pub target_epoch: u64,
    /// Whether that target carries a finished mark: its older epochs are gone
    /// and there is nothing left to re-seal.
    pub finished: bool,
    /// The newest target with a finished mark, if any: every epoch below it is
    /// retired. Equal to `target_epoch` when `finished`.
    pub finished_epoch: Option<u64>,
}

/// The records behind a [`RekeyState`].
struct RekeyRecords {
    target: RekeyTarget,
    finished: Option<RekeyTarget>,
}

/// Whether `manifest` trusts the signer of `record`. Checks no signature.
///
/// A record without an ML-DSA signature is all a forger of sr25519 signatures
/// can make, so it may not name an epoch above every one the manifest records: a
/// genuine target is an epoch the team already has.
fn record_trusted(record: &RekeyTarget, manifest: &TeamManifest) -> bool {
    manifest.authorizes_provisioner(&record.signer_key)
        && manifest.accepts_pq_signature(&record.signer_key, record.pq_signature.as_ref(), false)
        && (record.pq_signature.is_some()
            || manifest
                .highest_recorded_epoch()
                .is_none_or(|highest| record.target_epoch <= highest))
}

/// Notes of one author still under an epoch older than the rekey target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingAuthor {
    /// The author of the notes' content.
    pub author: Ss58,
    /// Whether the live manifest lists the author. A listed author's process
    /// re-seals these notes; the founder re-seals the others.
    pub member: bool,
    /// How many of the author's notes still sit under an older epoch.
    pub notes: usize,
    /// How many of those are tombstoned (forgotten).
    pub tombstoned: usize,
}

/// Progress of a rekey: what [`MemoryStore::rekey_status`] reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyStatus {
    /// The epoch every note must reach.
    pub target_epoch: u64,
    /// Whether the rekey to `target_epoch` is already finished.
    pub finished: bool,
    /// Notes with content (not redacted), live or tombstoned, across the member
    /// view and the unfiltered view.
    pub notes: usize,
    /// Authors whose notes still sit under an older epoch, ascending by author.
    pub pending: Vec<PendingAuthor>,
}

impl RekeyStatus {
    /// How many notes still sit under an older epoch.
    #[must_use]
    pub fn pending_notes(&self) -> usize {
        self.pending.iter().map(|author| author.notes).sum()
    }

    /// Whether every note is under the target epoch or a newer one.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.pending.is_empty()
    }
}

/// What a re-seal pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResealReport {
    /// The rekey target the pass worked toward, or `None` when no rekey is in
    /// progress, or the newest one is finished (the pass then did nothing).
    pub target_epoch: Option<u64>,
    /// Notes re-sealed under the current epoch.
    pub resealed: usize,
    /// Notes left alone because, by the time this process held the write
    /// locks, another process had already moved them, or they were redacted.
    pub skipped: usize,
    /// Notes that could not be re-sealed, with the reason.
    pub failed: Vec<(NoteId, String)>,
}

/// What [`MemoryStore::finish_rekey`] deletes, by kind. Every list holds object
/// keys that exist in the bucket at planning time, ascending.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RekeyFinishPlan {
    /// The rekey target.
    pub target_epoch: u64,
    /// Notes whose current ciphertext was fetched and opened under its epoch.
    pub verified_notes: usize,
    /// Note blobs that only ops of older epochs name.
    pub note_blobs: Vec<String>,
    /// Checkpoints that hold an envelope or a record under an older epoch.
    pub snapshots: Vec<String>,
    /// Key shares of older epochs.
    pub key_shares: Vec<String>,
    /// Key checks of older epochs.
    pub key_checks: Vec<String>,
    /// Wraps of older epochs: once deleted, no member can load those keys
    /// from the bucket.
    pub wraps: Vec<String>,
}

impl RekeyFinishPlan {
    /// How many objects the plan deletes.
    #[must_use]
    pub fn total(&self) -> usize {
        self.note_blobs.len()
            + self.snapshots.len()
            + self.key_shares.len()
            + self.key_checks.len()
            + self.wraps.len()
    }
}

/// What [`MemoryStore::finish_rekey`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RekeyFinished {
    /// What was planned.
    pub plan: RekeyFinishPlan,
    /// Objects deleted (a missing object counts as deleted).
    pub deleted: usize,
    /// Objects whose delete failed, with the error. Running `--finish` again
    /// retries them. The finished mark is written only when this is empty.
    pub failed: Vec<(String, String)>,
}

/// One note whose current content sits under an epoch older than the target.
#[derive(Clone, Debug)]
struct PendingNote {
    note_id: NoteId,
    pointer: NotePointer,
    tombstoned: bool,
}

/// The member view of `all`: ops of current members, plus re-seals signed by a
/// delegate key of a verified manifest version (the same rule as the sync
/// path's `filter_by_manifest`).
fn member_ops(
    all: &VerifiedOps,
    manifest: Option<&TeamManifest>,
    policy: &ResealPolicy,
) -> VerifiedOps {
    match manifest {
        Some(manifest) => all.subset(|op| {
            manifest.members.contains(&op.author)
                || (matches!(op.kind, OpKind::Reseal { .. })
                    && policy.is_delegate_key(&op.author_key))
        }),
        None => all.subset(|_| true),
    }
}

/// The two converged views a rekey must cover: the member view (what readers
/// read now) and the unfiltered view (what a re-added author's notes would
/// read). Redacted notes are left out.
fn rekey_views(
    all: &VerifiedOps,
    manifest: Option<&TeamManifest>,
    policy: &ResealPolicy,
) -> Vec<BTreeMap<NoteId, (NotePointer, bool)>> {
    let views = [
        converge_with(&member_ops(all, manifest, policy), policy),
        converge_with(all, policy),
    ];
    views
        .into_iter()
        .map(|view| {
            view.into_iter()
                .filter(|(_, state)| !state.redacted)
                .filter_map(|(note_id, state)| {
                    state
                        .pointer
                        .map(|pointer| (note_id, (pointer, state.tombstoned)))
                })
                .collect()
        })
        .collect()
}

/// Count the notes with content and collect those under an epoch below
/// `target`, once per `(note, content version)`.
fn pending_moves(
    all: &VerifiedOps,
    manifest: Option<&TeamManifest>,
    policy: &ResealPolicy,
    target: u64,
) -> (usize, Vec<PendingNote>) {
    let mut notes = BTreeSet::new();
    let mut pending: BTreeMap<(NoteId, [u8; 32]), PendingNote> = BTreeMap::new();
    for view in rekey_views(all, manifest, policy) {
        for (note_id, (pointer, tombstoned)) in view {
            notes.insert(note_id);
            if pointer.key_epoch < target {
                pending
                    .entry((note_id, *pointer.content_op.as_bytes()))
                    .or_insert(PendingNote {
                        note_id,
                        pointer,
                        tombstoned,
                    });
            }
        }
    }
    (notes.len(), pending.into_values().collect())
}

/// Where a note's content version can be read from: its effective location
/// first, then the content op's own blob, then other accepted re-seals of the
/// same version, newest epoch first (used only when nothing else opens).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Source {
    object_key: String,
    cid: Blake3Hash,
    key_epoch: u64,
}

fn content_sources(all: &VerifiedOps, pending: &PendingNote, policy: &ResealPolicy) -> Vec<Source> {
    let pointer = &pending.pointer;
    let mut sources = vec![Source {
        object_key: pointer.object_key.clone(),
        cid: pointer.cid,
        key_epoch: pointer.key_epoch,
    }];
    let note_ops: Vec<(&Op, u64)> = all
        .iter_effective()
        .filter(|(op, _)| op.note_id == pending.note_id)
        .collect();
    if let Some((content, _)) = note_ops.iter().find(|(op, _)| {
        matches!(op.kind, OpKind::Remember | OpKind::Edit) && op.hash() == pointer.content_op
    }) {
        sources.push(Source {
            object_key: content.object_key.clone(),
            cid: content.cid,
            key_epoch: content.key_epoch,
        });
        let mut reseals: Vec<(&Op, u64)> = note_ops
            .iter()
            .copied()
            .filter(|(op, _)| {
                matches!(&op.kind, OpKind::Reseal { of, .. } if *of == pointer.content_op)
                    && policy.accepts(op, content)
            })
            .collect();
        reseals.sort_by_key(|(op, eff)| std::cmp::Reverse((op.key_epoch, *eff, op.op_id)));
        sources.extend(reseals.into_iter().map(|(op, _)| Source {
            object_key: op.object_key.clone(),
            cid: op.cid,
            key_epoch: op.key_epoch,
        }));
    }
    let mut seen = BTreeSet::new();
    sources.retain(|source| seen.insert(source.object_key.clone()));
    sources
}

/// What one re-seal pass works with.
struct ResealPass<'a> {
    manifest: Option<&'a TeamManifest>,
    policy: &'a ResealPolicy,
    /// The manifest version the pass re-seals under (signed into each op).
    under_manifest: u64,
    target: u64,
    epoch: u64,
    seal_key: &'a SecretKey,
}

impl MemoryStore {
    /// The rekey target in force: the highest epoch named by a [`RekeyTarget`]
    /// that the live manifest's founder or trusted recovery key signed for this
    /// team, or `None` when there is none (or the team has no manifest). It may
    /// be finished; see [`rekey_state`](Self::rekey_state).
    ///
    /// # Errors
    ///
    /// As [`rekey_state`](Self::rekey_state).
    pub async fn rekey_target(&self) -> Result<Option<u64>, MemError> {
        Ok(self.rekey_state().await?.map(|state| state.target_epoch))
    }

    /// The rekey in force and whether it is finished, or `None` when no valid
    /// target exists (or the team has no manifest). Resolves the manifest, lists
    /// `_rekey/` and reads the records it needs; it never reads the op-log.
    ///
    /// # Errors
    ///
    /// Whatever resolving the manifest or listing `_rekey/` reports. An object
    /// that is missing, oversized, malformed or wrongly signed is skipped.
    pub async fn rekey_state(&self) -> Result<Option<RekeyState>, MemError> {
        Ok(self.rekey_records().await?.map(|records| RekeyState {
            target_epoch: records.target.target_epoch,
            finished: records
                .finished
                .as_ref()
                .is_some_and(|done| done.target_epoch >= records.target.target_epoch),
            finished_epoch: records.finished.map(|done| done.target_epoch),
        }))
    }

    /// The records behind [`rekey_state`](Self::rekey_state): the newest valid
    /// target and the newest valid finished mark.
    async fn rekey_records(&self) -> Result<Option<RekeyRecords>, MemError> {
        let Some(manifest) = self.current_manifest().await? else {
            return Ok(None);
        };
        let prefix = rekey_prefix(&self.team);
        let mut targets = BTreeMap::new();
        let mut finished = BTreeMap::new();
        for key in self.blob.list(&prefix).await? {
            match parse_rekey_key(&prefix, &key) {
                Some((epoch, true)) => {
                    finished.insert(epoch, key);
                }
                Some((epoch, false)) => {
                    targets.insert(epoch, key);
                }
                None => {}
            }
        }
        let Some(target) = self
            .newest_valid_record(&targets, &manifest, RekeyTarget::verify)
            .await?
        else {
            return Ok(None);
        };
        let finished = self
            .newest_valid_record(&finished, &manifest, RekeyTarget::verify_finished)
            .await?;
        Ok(Some(RekeyRecords { target, finished }))
    }

    /// The record with the highest epoch among `keys` (epoch to object key) that
    /// `verified` accepts, that sits at its own key, and that `manifest` trusts.
    async fn newest_valid_record(
        &self,
        keys: &BTreeMap<u64, String>,
        manifest: &TeamManifest,
        verified: fn(&RekeyTarget) -> bool,
    ) -> Result<Option<RekeyTarget>, MemError> {
        for (epoch, key) in keys.iter().rev() {
            let bytes = match self.blob.get(key).await {
                Ok(bytes) => bytes,
                Err(MemError::NotFound { .. } | MemError::BlobTooLarge { .. }) => continue,
                Err(err) => return Err(err),
            };
            let Ok(record) = serde_json::from_slice::<RekeyTarget>(&bytes) else {
                continue;
            };
            if record.team == self.team
                && record.target_epoch == *epoch
                && record_trusted(&record, manifest)
                && verified(&record)
            {
                return Ok(Some(record));
            }
        }
        Ok(None)
    }

    /// Sign the rekey records in force again with this founder's ML-DSA key,
    /// where they lack that signature. For `provision --retire-classical`, after
    /// it checked that no wrap contradicts the finished mark: a new signature
    /// must not turn a forged mark into a genuine one.
    ///
    /// # Errors
    ///
    /// Whatever reading or writing the records reports.
    pub(super) async fn resign_rekey_records(&self) -> Result<(), MemError> {
        let Some(records) = self.rekey_records().await? else {
            return Ok(());
        };
        if records.target.pq_signature.is_none() {
            self.put_rekey_target(records.target.target_epoch).await?;
        }
        if let Some(done) = records.finished
            && done.pq_signature.is_none()
        {
            self.put_finished_mark(done.target_epoch).await?;
        }
        Ok(())
    }

    /// The epoch of the finished mark in force, below which every epoch is
    /// retired, and whether that mark has an ML-DSA signature.
    pub(super) async fn retired_epochs_floor(&self) -> Result<Option<(u64, bool)>, MemError> {
        Ok(self
            .rekey_records()
            .await?
            .and_then(|records| records.finished)
            .map(|done| (done.target_epoch, done.pq_signature.is_some())))
    }

    async fn put_rekey_target(&self, epoch: u64) -> Result<(), MemError> {
        let target = RekeyTarget::create_signed(self.signer.as_ref(), &self.team, epoch);
        self.blob
            .put(
                &rekey_target_key(&self.team, epoch),
                serde_json::to_vec(&target)?,
            )
            .await
    }

    async fn put_finished_mark(&self, epoch: u64) -> Result<(), MemError> {
        let mark = RekeyTarget::create_finished(self.signer.as_ref(), &self.team, epoch);
        self.blob
            .put(
                &rekey_finished_key(&self.team, epoch),
                serde_json::to_vec(&mark)?,
            )
            .await
    }

    /// Founder action: publish a signed [`RekeyTarget`] naming `epoch`, the
    /// epoch every note must reach.
    ///
    /// # Errors
    ///
    /// [`MemError::Unauthorized`] when the team has no manifest or this signer
    /// is neither its founder nor its trusted recovery key;
    /// [`MemError::KeyUnavailable`] when this store holds no key for `epoch`;
    /// or whatever the write reports.
    pub async fn publish_rekey_target(&self, epoch: u64) -> Result<(), MemError> {
        self.require_rekey_authority().await?;
        self.key_for_epoch(epoch)?;
        self.put_rekey_target(epoch).await
    }

    async fn require_rekey_authority(&self) -> Result<TeamManifest, MemError> {
        let Some(manifest) = self.current_manifest().await? else {
            return Err(MemError::Unauthorized(format!(
                "team {} has no membership manifest, so it has no founder to run a rekey",
                self.team
            )));
        };
        if !manifest.authorizes_provisioner(&self.signer.verifying_key()) {
            return Err(MemError::Unauthorized(format!(
                "only the founder of team {} (or its recovery key) may run a rekey: {:?} is not \
                 founder {:?}",
                self.team,
                self.author.as_str(),
                manifest.founder.as_str(),
            )));
        }
        Ok(manifest)
    }

    /// Progress of the rekey in force: the notes still under an older epoch,
    /// grouped by author, and whether each author is in the member list.
    ///
    /// # Errors
    ///
    /// [`MemError::NoRekeyTarget`] when no rekey is in progress, or whatever
    /// reading the manifest or the op-log reports.
    pub async fn rekey_status(&self) -> Result<RekeyStatus, MemError> {
        let state = self.require_rekey_state().await?;
        let manifest = self.current_manifest().await?;
        let policy = self.reseal_policy();
        let all = self.oplog.read_all(&self.team).await?;
        let (notes, pending) = pending_moves(&all, manifest.as_ref(), &policy, state.target_epoch);
        let mut by_author: BTreeMap<Ss58, PendingAuthor> = BTreeMap::new();
        for note in pending {
            let author = note.pointer.author.clone();
            let member = manifest
                .as_ref()
                .is_none_or(|manifest| manifest.members.contains(&author));
            let entry = by_author
                .entry(author.clone())
                .or_insert_with(|| PendingAuthor {
                    author,
                    member,
                    notes: 0,
                    tombstoned: 0,
                });
            entry.notes += 1;
            if note.tombstoned {
                entry.tombstoned += 1;
            }
        }
        Ok(RekeyStatus {
            target_epoch: state.target_epoch,
            finished: state.finished,
            notes,
            pending: by_author.into_values().collect(),
        })
    }

    async fn require_rekey_state(&self) -> Result<RekeyState, MemError> {
        self.rekey_state()
            .await?
            .ok_or_else(|| MemError::NoRekeyTarget {
                team: self.team.clone(),
            })
    }

    /// Re-seal every note this author wrote that sits under an epoch older than
    /// the rekey target, live or tombstoned, under the current epoch. A no-op,
    /// without reading the op-log, when no rekey is in progress or the newest
    /// one is finished. Each note is its own write: one that fails is reported
    /// and the rest go on.
    ///
    /// # Errors
    ///
    /// [`MemError::KeyUnavailable`] when this process holds no key at or above
    /// the target (its key is not provisioned yet), whatever the write-epoch
    /// checks report, or whatever reading the manifest or the op-log reports.
    pub async fn reseal_own_notes(&self) -> Result<ResealReport, MemError> {
        let Some(state) = self.rekey_state().await? else {
            return Ok(ResealReport::default());
        };
        if state.finished {
            return Ok(ResealReport::default());
        }
        let manifest = self.current_manifest().await?;
        let author = self.author.clone();
        self.reseal_pending(state.target_epoch, manifest.as_ref(), |note| {
            note.pointer.author == author
        })
        .await
    }

    /// Founder action: re-seal every note under an epoch older than the rekey
    /// target whose content's author is not in the member list, signing the
    /// re-seal as the founder under the live manifest's version. Readers accept
    /// it only from that version's founder (or recovery key) and only for
    /// authors that version does not list, and `history` marks the note
    /// `resealed_by_founder`.
    ///
    /// # Errors
    ///
    /// [`MemError::Unauthorized`] when this signer is not the founder (or the
    /// recovery key), [`MemError::NoRekeyTarget`], and what
    /// [`reseal_own_notes`](Self::reseal_own_notes) reports.
    pub async fn reseal_departed_notes(&self) -> Result<ResealReport, MemError> {
        let manifest = self.require_rekey_authority().await?;
        let state = self.require_rekey_state().await?;
        if state.finished {
            return Ok(ResealReport::default());
        }
        let members = manifest.members.clone();
        self.reseal_pending(state.target_epoch, Some(&manifest), |note| {
            !members.contains(&note.pointer.author)
        })
        .await
    }

    async fn reseal_pending(
        &self,
        target: u64,
        manifest: Option<&TeamManifest>,
        select: impl Fn(&PendingNote) -> bool,
    ) -> Result<ResealReport, MemError> {
        let policy = self.reseal_policy();
        let all = self.oplog.read_all(&self.team).await?;
        let (_, pending) = pending_moves(&all, manifest, &policy, target);
        let selected: Vec<PendingNote> = pending.into_iter().filter(|note| select(note)).collect();
        self.reseal_selected(&all, &selected, manifest, &policy, target)
            .await
    }

    /// Re-seal `selected` (computed from `all`, possibly some time ago) under
    /// the current epoch.
    async fn reseal_selected(
        &self,
        all: &VerifiedOps,
        selected: &[PendingNote],
        manifest: Option<&TeamManifest>,
        policy: &ResealPolicy,
        target: u64,
    ) -> Result<ResealReport, MemError> {
        let mut report = ResealReport {
            target_epoch: Some(target),
            ..ResealReport::default()
        };
        if selected.is_empty() {
            return Ok(report);
        }

        self.load_wrapped_keys_if_empty().await?;
        let epoch = self.current_epoch();
        if epoch < target {
            return Err(MemError::KeyUnavailable { epoch: target });
        }
        let seal_key = self.seal_key_for_epoch(epoch)?;
        self.require_newest_epoch(epoch).await?;
        self.require_team_key(epoch).await?;
        let pass = ResealPass {
            manifest,
            policy,
            under_manifest: manifest.map_or(0, |manifest| manifest.version),
            target,
            epoch,
            seal_key: &seal_key,
        };

        for note in selected {
            match self.reseal_one(all, note, &pass).await {
                Ok(true) => report.resealed += 1,
                Ok(false) => report.skipped += 1,
                Err(err) => {
                    tracing::warn!(
                        note = %note.note_id,
                        error = %err,
                        "could not re-seal a note under the new team-key epoch"
                    );
                    report.failed.push((note.note_id, err.to_string()));
                }
            }
        }
        if report.resealed > 0
            && let Err(err) = self.sync().await
        {
            tracing::warn!(error = %err, "re-sealed notes; the index catches up on the next sync");
        }
        Ok(report)
    }

    /// Re-seal one note's content under `pass.epoch`: read the plaintext from
    /// the first source that opens and matches and seal the same bytes under a
    /// fresh object key. Then, under this author's in-process and cross-process
    /// write locks, check again that the note still needs moving and is not
    /// redacted, write the blob and append the `Reseal` op naming it. Returns
    /// `Ok(false)` when the re-check finds nothing to do.
    async fn reseal_one(
        &self,
        all: &VerifiedOps,
        note: &PendingNote,
        pass: &ResealPass<'_>,
    ) -> Result<bool, MemError> {
        let (plaintext, parsed) = self.read_content(all, note, pass.policy).await?;
        let op_id = Ulid::new();
        let key = object_key(&parsed.scope, note.note_id, op_id)?;
        let ciphertext = seal(pass.seal_key, &plaintext, key.as_bytes())?;
        let cid = content_hash(&ciphertext);

        let clock = self.writer.lock().await;
        let cross = self.lock_across_processes().await?;
        // Under both locks: another process of this author (several MCP
        // servers start together) may have moved the note since `all` was
        // read, and a `redact` may have scrubbed it. Either way nothing is
        // written.
        if !self.still_pending(note, pass).await? {
            return Ok(false);
        }
        self.blob.put(&key, ciphertext).await?;
        let appended = self
            .append_under_serialization(
                clock,
                cross,
                op_id,
                OpKind::Reseal {
                    of: note.pointer.content_op,
                    under_manifest: pass.under_manifest,
                },
                OpTarget {
                    note_id: note.note_id,
                    object_key: key.clone(),
                    cid,
                    key_epoch: pass.epoch,
                },
            )
            .await;
        let op = match appended {
            Ok((appended, clock)) => {
                drop(clock);
                appended.op
            }
            // The op is kept for the next writer to complete, and it names this
            // blob, so the blob must stay.
            Err(err @ MemError::WriteOutcomeUnknown { .. }) => return Err(err),
            Err(err) => {
                self.reclaim_orphan_blob(&key).await;
                return Err(err);
            }
        };
        self.schedule_anchor(op.hash(), op.lamport).await;

        // A `redact` from another machine can land between the re-check and the
        // write without this process seeing it. Look once more; if the note is
        // now redacted, delete the copy just written (the op stays, naming a
        // blob that is gone, as every redacted version's op does).
        let fresh = self.oplog.read_all(&self.team).await?;
        let note_ops = fresh.subset(|op| op.note_id == note.note_id);
        let redacted = converge_with(
            &member_ops(&note_ops, pass.manifest, pass.policy),
            pass.policy,
        )
        .get(&note.note_id)
        .is_some_and(|state| state.redacted);
        if redacted {
            self.reclaim_orphan_blob(&key).await;
        }
        Ok(true)
    }

    /// Whether `note`'s content version still sits under an epoch below the
    /// target and is not redacted, from a fresh read of the op-log. Called
    /// under the write locks.
    async fn still_pending(
        &self,
        note: &PendingNote,
        pass: &ResealPass<'_>,
    ) -> Result<bool, MemError> {
        if self.index.is_redacted(note.note_id)? {
            return Ok(false);
        }
        let fresh = self.oplog.read_all(&self.team).await?;
        let note_ops = fresh.subset(|op| op.note_id == note.note_id);
        let (_, pending) = pending_moves(&note_ops, pass.manifest, pass.policy, pass.target);
        Ok(pending
            .iter()
            .any(|still| still.pointer.content_op == note.pointer.content_op))
    }

    /// The plaintext of `note`'s content version, and the note it parses to.
    async fn read_content(
        &self,
        all: &VerifiedOps,
        note: &PendingNote,
        policy: &ResealPolicy,
    ) -> Result<(Vec<u8>, Note), MemError> {
        let mut last = MemError::NotFound {
            id: note.note_id.to_string(),
        };
        for source in content_sources(all, note, policy) {
            match self.open_source(note, &source).await {
                Ok(found) => {
                    if source.object_key != note.pointer.object_key {
                        tracing::info!(
                            note = %note.note_id,
                            object_key = %source.object_key,
                            "read a note's content from another copy of the same version to re-seal it"
                        );
                    }
                    return Ok(found);
                }
                Err(err) => last = err,
            }
        }
        Err(last)
    }

    async fn open_source(
        &self,
        note: &PendingNote,
        source: &Source,
    ) -> Result<(Vec<u8>, Note), MemError> {
        let key = self.key_for_epoch(source.key_epoch)?;
        let ciphertext = self
            .blob
            .get_capped(&source.object_key, super::MAX_NOTE_BLOB_BYTES)
            .await?;
        if content_hash(&ciphertext) != source.cid {
            self.blob.evict_cache(&source.object_key).await;
            return Err(MemError::Integrity {
                id: note.note_id.to_string(),
                reason: crate::error::IntegrityFailure::HashMismatch,
            });
        }
        let plaintext = open(&key, &ciphertext, source.object_key.as_bytes())?;
        let parsed = parse_note(&plaintext)?;
        if !note_matches_object(&parsed, note.note_id, &self.team, &source.object_key)
            || parsed.author != note.pointer.author
        {
            return Err(MemError::Crypto);
        }
        Ok((plaintext, parsed))
    }

    /// Plan `admin rekey --finish` without deleting anything: refuse unless
    /// every note is under the target epoch and opens under it, then list what
    /// would be deleted.
    ///
    /// # Errors
    ///
    /// [`MemError::Unauthorized`] (not the founder), [`MemError::NoRekeyTarget`],
    /// [`MemError::RekeyIncomplete`] (notes still under older epochs),
    /// [`MemError::RekeyUnverified`] (a note's current ciphertext did not open),
    /// or whatever a read reports.
    pub async fn plan_rekey_finish(&self) -> Result<RekeyFinishPlan, MemError> {
        let manifest = self.require_rekey_authority().await?;
        let target = self.require_rekey_state().await?.target_epoch;
        let policy = self.reseal_policy();
        let all = self.oplog.read_all(&self.team).await?;
        let (_, pending) = pending_moves(&all, Some(&manifest), &policy, target);
        if !pending.is_empty() {
            return Err(MemError::RekeyIncomplete {
                team: self.team.clone(),
                target_epoch: target,
                pending: pending.len(),
            });
        }

        // Every note's current ciphertext must open before anything goes.
        let mut live: BTreeMap<String, (NoteId, NotePointer)> = BTreeMap::new();
        for view in rekey_views(&all, Some(&manifest), &policy) {
            for (note_id, (pointer, _)) in view {
                live.insert(pointer.object_key.clone(), (note_id, pointer));
            }
        }
        let mut failures = Vec::new();
        for (note_id, pointer) in live.values() {
            let note = PendingNote {
                note_id: *note_id,
                pointer: pointer.clone(),
                tombstoned: false,
            };
            let source = Source {
                object_key: pointer.object_key.clone(),
                cid: pointer.cid,
                key_epoch: pointer.key_epoch,
            };
            if let Err(err) = self.open_source(&note, &source).await {
                failures.push(format!("{note_id}: {err}"));
            }
        }
        if !failures.is_empty() {
            return Err(MemError::RekeyUnverified {
                team: self.team.clone(),
                failed: failures.len(),
                detail: failures.into_iter().take(5).collect::<Vec<_>>().join("; "),
            });
        }

        let listed: BTreeSet<String> = self
            .blob
            .list(&format!("{}/", self.team))
            .await?
            .into_iter()
            .collect();

        let note_blobs: BTreeSet<String> = all
            .iter()
            .filter(|op| {
                matches!(
                    op.kind,
                    OpKind::Remember | OpKind::Edit | OpKind::Reseal { .. }
                ) && op.key_epoch < target
            })
            .map(|op| op.object_key.clone())
            .filter(|key| {
                !live.contains_key(key)
                    && listed.contains(key)
                    && parse_object_key(key).is_ok_and(|(scope, _, _)| scope.team == self.team)
            })
            .collect();

        let wraps_prefix = wrapped_keys_prefix(&self.team);
        let wraps = listed
            .iter()
            .filter(|key| key.starts_with(&wraps_prefix))
            .filter(|key| parse_wrap_slot(&self.team, key).is_some_and(|(epoch, _)| epoch < target))
            .cloned()
            .collect();
        let shares_prefix = key_shares_prefix(&self.team);
        let key_shares = listed
            .iter()
            .filter(|key| key.starts_with(&shares_prefix))
            .filter(|key| {
                parse_key_share_key(&self.team, key).is_some_and(|(epoch, _)| epoch < target)
            })
            .cloned()
            .collect();
        let key_checks = key_check_epochs(self.blob.as_ref(), &self.team)
            .await?
            .into_iter()
            .filter(|epoch| *epoch < target)
            .map(|epoch| key_check_key(&self.team, epoch))
            .collect();
        let snapshots = self.stale_snapshots(&listed, target).await?;

        Ok(RekeyFinishPlan {
            target_epoch: target,
            verified_notes: live.len(),
            note_blobs: note_blobs.into_iter().collect(),
            snapshots,
            key_shares,
            key_checks,
            wraps,
        })
    }

    /// The checkpoints that a key at or above `target` cannot open, or that hold
    /// a record sealed under an older epoch.
    async fn stale_snapshots(
        &self,
        listed: &BTreeSet<String>,
        target: u64,
    ) -> Result<Vec<String>, MemError> {
        let prefix = snapshot_prefix(&self.team);
        let keys: Vec<SecretKey> = self
            .held_epochs()
            .into_iter()
            .filter(|epoch| *epoch >= target)
            .filter_map(|epoch| self.key_for_epoch(epoch).ok())
            .collect();
        let mut stale = Vec::new();
        for object_key in listed.iter().filter(|key| is_snapshot_object(&prefix, key)) {
            let sealed = match self.blob.get(object_key).await {
                Ok(sealed) => sealed,
                Err(MemError::NotFound { .. }) => continue,
                Err(MemError::BlobTooLarge { .. }) => {
                    stale.push(object_key.clone());
                    continue;
                }
                Err(err) => return Err(err),
            };
            let current = keys.iter().find_map(|key| {
                open_snapshot(key, &self.team, object_key, &sealed).filter(|snapshot| {
                    snapshot
                        .records
                        .iter()
                        .all(|record| record.key_epoch >= target)
                })
            });
            if current.is_none() {
                stale.push(object_key.clone());
            }
        }
        Ok(stale)
    }

    /// Founder action: delete what [`plan_rekey_finish`](Self::plan_rekey_finish)
    /// lists, wraps last, then write the finished mark. Before the wraps it
    /// checks again that every note is still under the target, so a note
    /// written under an old epoch meanwhile stops the run before its key goes.
    ///
    /// # Errors
    ///
    /// What [`plan_rekey_finish`](Self::plan_rekey_finish) reports,
    /// [`MemError::RekeyIncomplete`] from the re-check (the wraps are kept), or
    /// whatever writing the finished mark reports. A failed delete does not
    /// stop the run; it is listed in [`RekeyFinished::failed`], and the
    /// finished mark is not written.
    pub async fn finish_rekey(&self) -> Result<RekeyFinished, MemError> {
        let plan = self.plan_rekey_finish().await?;
        let mut done = RekeyFinished {
            plan: plan.clone(),
            ..RekeyFinished::default()
        };
        for key in plan
            .note_blobs
            .iter()
            .chain(&plan.snapshots)
            .chain(&plan.key_shares)
            .chain(&plan.key_checks)
        {
            self.delete_for_rekey(key, &mut done).await;
        }

        let manifest = self.require_rekey_authority().await?;
        let policy = self.reseal_policy();
        let all = self.oplog.read_all(&self.team).await?;
        let (_, pending) = pending_moves(&all, Some(&manifest), &policy, plan.target_epoch);
        if !pending.is_empty() {
            return Err(MemError::RekeyIncomplete {
                team: self.team.clone(),
                target_epoch: plan.target_epoch,
                pending: pending.len(),
            });
        }
        for key in &plan.wraps {
            self.delete_for_rekey(key, &mut done).await;
        }
        if done.failed.is_empty() {
            // Only now are the older epochs gone: mark it, so `provision` stops
            // wrapping them and every process skips its re-seal pass.
            self.put_finished_mark(plan.target_epoch).await?;
            // This process held the old keys too; drop them, so nothing it
            // does from here on (a `provision`, a write) can use them again.
            self.keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|epoch, _| *epoch >= plan.target_epoch);
        }
        Ok(done)
    }

    /// The epochs a FINISHED rekey retired: those below the newest target with
    /// a finished mark that this process still holds. `provision` never wraps
    /// them again. Empty while no rekey has finished, so a rekey in progress
    /// changes nothing about provisioning.
    ///
    /// # Errors
    ///
    /// As [`rekey_state`](Self::rekey_state).
    pub(super) async fn retired_epochs(&self) -> Result<BTreeSet<u64>, MemError> {
        let Some(finished) = self
            .rekey_state()
            .await?
            .and_then(|state| state.finished_epoch)
        else {
            return Ok(BTreeSet::new());
        };
        Ok(self
            .held_epochs()
            .into_iter()
            .filter(|epoch| *epoch < finished)
            .collect())
    }

    async fn delete_for_rekey(&self, key: &str, done: &mut RekeyFinished) {
        match self.blob.delete(key).await {
            Ok(()) | Err(MemError::NotFound { .. }) => done.deleted += 1,
            Err(err) => done.failed.push((key.to_owned(), err.to_string())),
        }
    }
}

fn parse_note(plaintext: &[u8]) -> Result<Note, MemError> {
    let Ok(json) = std::str::from_utf8(plaintext) else {
        return Err(MemError::Crypto);
    };
    Ok(Note::from_json(json)?)
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use super::{RekeyTarget, parse_rekey_key, pending_moves, rekey_finished_key};
    use crate::oplog::{OpKind, Signer, Sr25519Signer};
    use crate::store::{BlobStore, MemoryBlobStore, MemoryStore};
    use crate::{
        HashEmbedder, InMemoryIndex, MemberKey, NetworkPrefix, NoopAnchor, NoteType, OpLogStore,
        RememberInput, RepoScope, SecretKey, derive_identity, publish_member_key,
        signer_from_mnemonic,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const TEAM: &str = "rekey-unit";
    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn rekey_target_signature_binds_team_and_epoch() -> TestResult {
        let signer = Sr25519Signer::from_seed_with_prefix(&[3u8; 32], NetworkPrefix::HIPPIUS)?;
        let target = RekeyTarget::create_signed(&signer, "team-a", 4);
        assert!(target.verify(), "a fresh target verifies");

        let mut other_epoch = target.clone();
        other_epoch.target_epoch = 5;
        assert!(!other_epoch.verify(), "the epoch is signed");

        let mut other_team = target.clone();
        other_team.team = "team-b".to_owned();
        assert!(!other_team.verify(), "the team is signed");

        let impostor = Sr25519Signer::from_seed_with_prefix(&[4u8; 32], NetworkPrefix::HIPPIUS)?;
        let mut other_key = target;
        other_key.signer_key = impostor.verifying_key();
        assert!(!other_key.verify(), "the signer key is signed");
        Ok(())
    }

    #[test]
    fn rekey_target_signature_is_not_an_op_signature() -> TestResult {
        let signer = Sr25519Signer::from_seed_with_prefix(&[3u8; 32], NetworkPrefix::HIPPIUS)?;
        let target = RekeyTarget::create_signed(&signer, "team-a", 4);
        assert!(
            target.signing_bytes().starts_with(super::REKEY_DOMAIN),
            "the signed bytes carry the rekey domain tag"
        );
        Ok(())
    }

    #[test]
    fn a_target_and_a_finished_mark_never_verify_as_each_other() -> TestResult {
        let signer = Sr25519Signer::from_seed_with_prefix(&[3u8; 32], NetworkPrefix::HIPPIUS)?;
        let target = RekeyTarget::create_signed(&signer, "team-a", 4);
        let finished = RekeyTarget::create_finished(&signer, "team-a", 4);
        assert!(target.verify() && !target.verify_finished());
        assert!(finished.verify_finished() && !finished.verify());
        Ok(())
    }

    #[test]
    fn rekey_object_keys_parse_back() {
        let prefix = "t/_rekey/";
        assert_eq!(
            parse_rekey_key(prefix, &format!("{prefix}{:020}", 7)),
            Some((7, false))
        );
        assert_eq!(
            parse_rekey_key(prefix, &rekey_finished_key("t", 7)),
            Some((7, true))
        );
        assert_eq!(parse_rekey_key(prefix, "t/_rekey/7"), None);
        assert_eq!(
            parse_rekey_key(prefix, &format!("{prefix}{:020}.other", 7)),
            None
        );
    }

    fn store(blob: &Arc<MemoryBlobStore>) -> Result<MemoryStore, Box<dyn std::error::Error>> {
        let index = Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default())));
        let shared: Arc<dyn BlobStore> = blob.clone();
        let signer: Arc<dyn Signer> =
            Arc::new(signer_from_mnemonic(MNEMONIC, NetworkPrefix::HIPPIUS)?);
        Ok(MemoryStore::new(
            shared.clone(),
            index,
            OpLogStore::new(shared),
            Arc::new(NoopAnchor),
            signer,
            BTreeMap::from([(0, SecretKey::from_bytes([11_u8; 32]))]),
            0,
            TEAM.to_owned(),
            16,
        ))
    }

    /// A founder store holding one note on epoch 0, rotated to epoch 1 and
    /// with epoch 1 published as the rekey target.
    async fn one_note_awaiting_a_rekey(
        blob: &Arc<MemoryBlobStore>,
    ) -> Result<(MemoryStore, crate::domain::NoteId), Box<dyn std::error::Error>> {
        let founder = store(blob)?;
        let identity = derive_identity(MNEMONIC, NetworkPrefix::HIPPIUS)?;
        founder
            .publish_membership(BTreeSet::from([identity.ss58.clone()]))
            .await?;
        let signer = signer_from_mnemonic(MNEMONIC, NetworkPrefix::HIPPIUS)?;
        publish_member_key(
            blob.as_ref(),
            TEAM,
            &MemberKey::create_signed(&signer, &identity),
        )
        .await?;
        founder.provision_members().await?;
        let note = founder
            .remember(RememberInput {
                force: true,
                note_type: NoteType::Gotcha,
                repo: RepoScope::Repo("unit".to_owned()),
                tags: BTreeSet::new(),
                summary: "a note to move to the new epoch".to_owned(),
                body: "the note's content".to_owned(),
            })
            .await?;
        assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);
        founder.publish_rekey_target(1).await?;
        Ok((founder, note))
    }

    /// A pass that read the op-log before another process of the same author
    /// re-sealed a note finds, under the write locks, that it has moved, and
    /// writes nothing.
    #[tokio::test]
    async fn a_note_another_process_resealed_is_skipped() -> TestResult {
        let blob = Arc::new(MemoryBlobStore::default());
        let (founder, note) = one_note_awaiting_a_rekey(&blob).await?;
        let manifest = founder.current_manifest().await?;
        let policy = founder.reseal_policy();
        let stale = founder.oplog.read_all(TEAM).await?;
        let (_, pending) = pending_moves(&stale, manifest.as_ref(), &policy, 1);

        assert_eq!(founder.reseal_own_notes().await?.resealed, 1);
        let report = founder
            .reseal_selected(&stale, &pending, manifest.as_ref(), &policy, 1)
            .await?;
        assert_eq!((report.resealed, report.skipped), (0, 1), "{report:?}");
        let reseals = founder
            .oplog
            .read_all(TEAM)
            .await?
            .iter()
            .filter(|op| op.note_id == note && matches!(op.kind, OpKind::Reseal { .. }))
            .count();
        assert_eq!(reseals, 1, "one re-seal, not two");
        Ok(())
    }

    /// A `redact` that lands after a re-seal pass read the op-log must not be
    /// undone: the re-check under the write locks skips the note, so no new
    /// copy of its content is written and no `Reseal` op is appended.
    #[tokio::test]
    async fn a_note_redacted_during_a_pass_is_not_resealed() -> TestResult {
        let blob = Arc::new(MemoryBlobStore::default());
        let (founder, note) = one_note_awaiting_a_rekey(&blob).await?;

        // The pass's view, read before the redact.
        let manifest = founder.current_manifest().await?;
        let policy = founder.reseal_policy();
        let all = founder.oplog.read_all(TEAM).await?;
        let (_, pending) = pending_moves(&all, manifest.as_ref(), &policy, 1);
        assert_eq!(pending.len(), 1);

        // The pass read the content before the redact scrubbed it (here: the
        // old copy is put back, as a lagging read of the bucket would serve
        // it), then the redact landed.
        let old_key = pending[0].pointer.object_key.clone();
        let old_copy = blob.get(&old_key).await?;
        founder.redact(note).await?;
        blob.put(&old_key, old_copy).await?;
        let report = founder
            .reseal_selected(&all, &pending, manifest.as_ref(), &policy, 1)
            .await?;
        assert_eq!(report.resealed, 0, "{report:?}");
        assert_eq!(report.skipped, 1, "{report:?}");

        let ops = founder.oplog.read_all(TEAM).await?;
        assert!(
            !ops.iter()
                .any(|op| op.note_id == note && matches!(op.kind, OpKind::Reseal { .. })),
            "no re-seal of a redacted note"
        );
        let prefix = format!("{TEAM}/unit/{note}/");
        assert_eq!(
            blob.list(&prefix).await?,
            vec![old_key],
            "no new copy of the redacted content was written"
        );
        Ok(())
    }
}
