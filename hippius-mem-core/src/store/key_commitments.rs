//! Founder-explicit changes to the team manifest that this release adds to
//! the format-3 signed bytes, and the member-side check of the encryption-key
//! commitment.
//!
//! - **Accepting a re-key** (`provision --accept-rekey <member>`): moves a
//!   member's encryption-key commitment to the record whose signed re-key
//!   statement replaces it. Never automatic.
//! - **Retiring `/v2` wraps** (`provision --retire-v2`): sets the manifest's
//!   signed retire marker, only after proving no reader still needs a `/v2`
//!   wrap. Until it is set, `/v2` wraps are read as before.
//! - **Retiring classical-only signatures** (`provision --retire-classical`):
//!   publishes the manifest in [`crate::MANIFEST_FORMAT_V4`], after proving
//!   every wrap a reader depends on carries the ML-DSA signature, and signing
//!   the admin-rekey records in force again.
//! - **The member's own check**: whether the live manifest commits this
//!   machine's member to keys this machine holds.

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::Ss58;
use crate::error::MemError;
use crate::identity::{
    AdminLockGuard, Identity, PendingRekey, Slot, TeamManifest, WrapFormat, WrappedKey,
    accepted_wrap_pq, decode_stored_wrap, parse_wrap_slot, provisioner_authorized_pq, read_slot,
    unwrap_team_key, wrapped_keys_prefix,
};

use super::MemoryStore;

/// What a founder publish changes beyond the member list (see
/// [`MemoryStore::publish_membership_with`]).
#[derive(Debug, Default)]
pub(super) struct ManifestChanges {
    /// Members whose pending re-key the founder accepted.
    pub(super) accept_rekeys: BTreeSet<Ss58>,
    /// Exact replacement commitments validated for `accept_rekeys`, verified
    /// again inside `publish_membership_on` to prevent a bucket key swap
    /// between the two reads.
    pub(super) expected_rekey_commitments: BTreeMap<Ss58, crate::identity::MemberEncCommitment>,
    /// When set, refuse to publish if the live manifest version drifted while
    /// preparing the update.
    pub(super) expected_tip_version: Option<u64>,
    /// Set the `/v2` retire marker.
    pub(super) retire_v2_wraps: bool,
    /// Retire classical-only signatures.
    pub(super) retire_classical_signatures: bool,
    /// The key epoch this publish introduces (a rotation's), recorded at the
    /// publish's own version.
    pub(super) introduced_epoch: Option<u64>,
}

/// Warn about each re-key the bucket shows and a publish did not adopt, with
/// both fingerprints and the command that accepts it.
pub(super) fn warn_pending_rekeys(team: &str, pending: &[PendingRekey]) {
    for rekey in pending {
        tracing::warn!(
            team,
            member = %rekey.member.as_str(),
            "{}",
            pending_rekey_notice(rekey)
        );
    }
}

/// The founder-facing description of a pending re-key.
#[must_use]
pub fn pending_rekey_notice(rekey: &PendingRekey) -> String {
    format!(
        "member {member} published new encryption keys that sign that they replace the ones the \
         team manifest commits to (committed {old}, published {new}); no team key is sealed to \
         the new keys until you accept them. Compare the published fingerprint with the one \
         `hippius-mem doctor` shows on the member's machine, then run `hippius-mem provision \
         --accept-rekey {member}`",
        member = rekey.member.as_str(),
        old = rekey.committed.fingerprint(),
        new = rekey.replacement.fingerprint(),
    )
}

/// Why `provision --retire-v2` or `--retire-classical` refused to set the
/// retire marker: one object a reader may still depend on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RetireBlocker {
    /// A listed member's slot of `epoch` holds an authentic `/v2` wrap.
    LegacyWrap {
        /// The epoch.
        epoch: u64,
        /// The member the wrap is addressed to.
        member: Ss58,
    },
    /// The founder's own slot of `epoch` holds no current-format wrap the
    /// founder's identities open to the key this machine holds for it.
    FounderEpoch {
        /// The epoch.
        epoch: u64,
    },
    /// A listed member's or the founder's wrap of `epoch` has no ML-DSA
    /// signature by the key this founder or the recovery key signs with.
    ClassicalWrap {
        /// The epoch.
        epoch: u64,
        /// The member the wrap is addressed to.
        member: Ss58,
    },
    /// The rekey to `epoch` is marked finished without an ML-DSA signature,
    /// while the bucket still holds a wrap of an older epoch: the mark is not
    /// true, so it may be forged, and must not be signed again.
    FalseFinishedMark {
        /// The epoch the mark names.
        epoch: u64,
    },
    /// A rekey to `epoch` is in progress and only sr25519 signs its target, so it
    /// may be forged. Retiring must neither sign it nor drop it silently.
    ClassicalRekeyTarget {
        /// The epoch the target names.
        epoch: u64,
    },
    /// The manifest names a recovery key without its ML-DSA key, so nothing that
    /// key signs would be accepted any more, and a lost founder key could not be
    /// recovered.
    ClassicalRecoveryKey,
}

impl std::fmt::Display for RetireBlocker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LegacyWrap { epoch, member } => write!(
                f,
                "epoch {epoch}: member {} still holds a `/v2` wrap (run `hippius-mem provision` \
                 to rewrite it; a wrap is rewritten only when the epoch's key is proven)",
                member.as_str()
            ),
            Self::FounderEpoch { epoch } => write!(
                f,
                "epoch {epoch}: the founder's own slot holds no current-format wrap that opens to \
                 the key this machine holds"
            ),
            Self::ClassicalWrap { epoch, member } => write!(
                f,
                "epoch {epoch}: the wrap of member {} has no ML-DSA signature this team's keys \
                 vouch for (run `hippius-mem provision` to rewrite it, or `hippius-mem provision \
                 --rotate-recovery` when the recovery key signed it)",
                member.as_str()
            ),
            Self::FalseFinishedMark { epoch } => write!(
                f,
                "the rekey to epoch {epoch} is marked finished with no ML-DSA signature, but \
                 wraps of older epochs are still there, so the mark may be forged (run \
                 `hippius-mem admin rekey`, then `hippius-mem admin rekey --finish --confirm`, \
                 to replace it)"
            ),
            Self::ClassicalRekeyTarget { epoch } => write!(
                f,
                "a rekey to epoch {epoch} is in progress and its record has no ML-DSA signature (if \
                 you started it, complete it with `hippius-mem admin rekey --finish --confirm`; if \
                 not, it may be forged: delete the objects for epoch {epoch} under the team's \
                 `_rekey/` prefix in the bucket)"
            ),
            Self::ClassicalRecoveryKey => write!(
                f,
                "the recovery key was named without its ML-DSA key, so it could no longer recover \
                 the team (run `hippius-mem provision --rotate-recovery` to name a new one)"
            ),
        }
    }
}

/// What [`AdminSession::retire_legacy_wraps`](super::AdminSession::retire_legacy_wraps)
/// or [`AdminSession::retire_classical_signatures`](super::AdminSession::retire_classical_signatures)
/// did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetireOutcome {
    /// The live manifest already has the marker; nothing was written.
    AlreadyRetired,
    /// A manifest with the retire marker was published.
    Retired,
    /// The proof failed; nothing was written. Every slot that blocked it.
    Blocked(Vec<RetireBlocker>),
}

/// The live manifest commits this machine's member to encryption keys none
/// of this machine's identities derive (see
/// [`MemoryStore::member_key_commitment_mismatch`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitmentMismatch {
    /// The member.
    pub member: Ss58,
    /// The fingerprint the manifest commits to.
    pub committed: String,
    /// The fingerprint of this machine's (first) identity.
    pub own: String,
}

impl std::fmt::Display for CommitmentMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the team manifest commits member {} to encryption keys {} that this machine does \
             not hold (this machine's keys: {}); no new team key is sealed to this machine. If \
             you re-keyed (`hippius-mem join --replace-key`), give the founder this machine's \
             fingerprint to compare before they run `hippius-mem provision --accept-rekey`; \
             if you did not, tell the founder: the manifest may commit to an older key record \
             of yours that someone put back in the bucket",
            self.member.as_str(),
            self.committed,
            self.own
        )
    }
}

impl MemoryStore {
    /// The epoch record (see [`TeamManifest::epoch_introduced_version`]) a
    /// founder or recovery publish at `next_version` after `current` signs:
    /// `current`'s record carried, plus `minted` (the epoch this publish
    /// introduces itself) at `next_version`. When the publish starts the
    /// record, the epochs that already exist are added as unknown: the keys
    /// this machine holds and the epochs a listed reader holds an authentic,
    /// team-bound wrap of.
    ///
    /// # Errors
    ///
    /// [`MemError::RosterConflict`] when `minted` is not above every epoch
    /// the record lists (it cannot be introduced by this link), or whatever
    /// listing or reading the bucket reports.
    pub(super) async fn epoch_record_for_publish(
        &self,
        current: Option<&TeamManifest>,
        minted: Option<u64>,
        next_version: u64,
    ) -> Result<BTreeMap<u64, Option<u64>>, MemError> {
        let starts_record =
            current.is_none_or(|live| !live.has_v3_layout() || live.epoch_versions.is_empty());
        let mut known = BTreeSet::new();
        if starts_record {
            known.extend(self.held_epochs());
            if let Some(live) = current {
                known.extend(self.authentically_wrapped_epochs(live).await?);
            }
            if let Some(minted) = minted {
                known.remove(&minted);
            }
        }
        crate::identity::next_epoch_record(current, &known, minted, next_version).ok_or_else(|| {
            MemError::RosterConflict {
                team: self.team.clone(),
                detail: format!(
                    "key epoch {} is not above every epoch the team manifest records, so manifest \
                     version {next_version} cannot introduce it (nothing was written)",
                    minted.unwrap_or_default()
                ),
            }
        })
    }

    /// The re-keys the bucket shows that the live manifest has not adopted
    /// (see [`crate::identity::member_enc_commitments`]). Writes nothing.
    ///
    /// # Errors
    ///
    /// Whatever loading the manifest or the member keys reports.
    pub async fn pending_member_rekeys(&self) -> Result<Vec<PendingRekey>, MemError> {
        let Some(live) = self.current_manifest().await? else {
            return Ok(Vec::new());
        };
        let plan = crate::identity::member_enc_commitments(
            self.blob.as_ref(),
            &self.team,
            Some(&live),
            &live.members,
            &live.member_pq_keys,
            &BTreeSet::new(),
        )
        .await?;
        Ok(plan.pending)
    }

    /// Publish the live member list again, moving the commitment of each
    /// member in `members` to its pending re-key. A named member with no
    /// pending re-key is refused before anything is written.
    ///
    /// # Errors
    ///
    /// [`MemError::Unauthorized`] naming a member with no pending re-key, or
    /// what [`MemoryStore::publish_membership`] reports.
    pub(super) async fn accept_member_rekeys_inner(
        &self,
        guard: Option<&AdminLockGuard>,
        members: &BTreeSet<Ss58>,
    ) -> Result<Vec<PendingRekey>, MemError> {
        let resolved = self.resolve_for_admin_op(guard).await?;
        let live = resolved
            .tip()
            .cloned()
            .ok_or_else(|| MemError::ManifestUnavailable {
                team: self.team.clone(),
            })?;
        let pending = self.pending_member_rekeys().await?;
        let accepted: Vec<PendingRekey> = pending
            .into_iter()
            .filter(|rekey| members.contains(&rekey.member))
            .collect();
        if let Some(missing) = members
            .iter()
            .find(|member| !accepted.iter().any(|rekey| &rekey.member == *member))
        {
            return Err(MemError::Unauthorized(format!(
                "member {} of team {} has no pending re-key to accept: its published member key \
                 does not sign that it replaces the keys the team manifest commits to",
                missing.as_str(),
                self.team
            )));
        }
        let expected_rekey_commitments: BTreeMap<Ss58, crate::identity::MemberEncCommitment> =
            accepted
                .iter()
                .map(|rekey| (rekey.member.clone(), rekey.replacement.clone()))
                .collect();
        let changes = ManifestChanges {
            accept_rekeys: members.clone(),
            expected_rekey_commitments,
            expected_tip_version: Some(live.version),
            ..ManifestChanges::default()
        };
        self.publish_membership_with(guard, live.members.clone(), &changes)
            .await?;
        Ok(accepted)
    }

    /// `provision --retire-v2`: set the signed `/v2` retire marker, only
    /// after proving no reader still depends on a `/v2` wrap:
    ///
    /// 1. no slot addressed to a member the live manifest lists holds an
    ///    authentic `/v2` wrap (decodes, signature valid, signed by a
    ///    provisioner the live manifest authorizes); and
    /// 2. for every epoch the bucket holds wraps of, or this machine holds a
    ///    key of (minus epochs a finished rekey retired), the founder's own
    ///    slot holds a current-format wrap a reader accepts that one of
    ///    `identities` opens, to the key this machine holds when it holds one.
    ///
    /// When the proof fails, nothing is written and every blocking slot is
    /// returned. Only the founder may run it.
    ///
    /// # Errors
    ///
    /// [`MemError::ManifestUnavailable`] with no manifest,
    /// [`MemError::Unauthorized`] for a signer other than the founder, or
    /// whatever reading the bucket or publishing reports.
    pub(super) async fn retire_legacy_wraps_inner(
        &self,
        guard: Option<&AdminLockGuard>,
        identities: &[Identity],
    ) -> Result<RetireOutcome, MemError> {
        let live = self.live_for_retirement(guard, "`/v2` key wraps").await?;
        if live.retires_legacy_wraps() {
            return Ok(RetireOutcome::AlreadyRetired);
        }
        let blockers = self.legacy_retire_blockers(&live, identities).await?;
        if !blockers.is_empty() {
            return Ok(RetireOutcome::Blocked(blockers));
        }
        let changes = ManifestChanges {
            retire_v2_wraps: true,
            expected_tip_version: Some(live.version),
            ..ManifestChanges::default()
        };
        self.publish_membership_with(guard, live.members.clone(), &changes)
            .await?;
        Ok(RetireOutcome::Retired)
    }

    /// The live manifest, for a retirement of `what` that only its founder may
    /// make.
    async fn live_for_retirement(
        &self,
        guard: Option<&AdminLockGuard>,
        what: &str,
    ) -> Result<TeamManifest, MemError> {
        let resolved = self.resolve_for_admin_op(guard).await?;
        let live = resolved
            .tip()
            .cloned()
            .ok_or_else(|| MemError::ManifestUnavailable {
                team: self.team.clone(),
            })?;
        if live.founder_key != self.signer.verifying_key() {
            return Err(MemError::Unauthorized(format!(
                "only the founder of team {} may retire {what}",
                self.team
            )));
        }
        Ok(live)
    }

    /// `provision --retire-classical`: stop every reader from accepting a key
    /// wrap or an admin-rekey record that only sr25519 signs. Includes
    /// [`retire_legacy_wraps_inner`]'s retirement and proof, because a `/v2`
    /// wrap has no ML-DSA signature either. Beyond that proof:
    ///
    /// 1. every wrap a listed member or the founder can use now, of an epoch no
    ///    finished rekey retired, carries an ML-DSA signature by the key this
    ///    founder signs with, or by the recovery key's named one; and
    /// 2. a finished mark with no ML-DSA signature is true: the bucket holds no
    ///    usable wrap of an older epoch;
    /// 3. a rekey in progress has a target with an ML-DSA signature; and
    /// 4. the recovery key, if any, is named with its ML-DSA key.
    ///
    /// Then it signs the records of a finished rekey again where they lack that
    /// signature, and publishes the marker. When the proof fails, nothing is
    /// written and everything in the way is returned.
    ///
    /// [`retire_legacy_wraps_inner`]: Self::retire_legacy_wraps_inner
    ///
    /// # Errors
    ///
    /// As [`retire_legacy_wraps_inner`], and [`MemError::Unauthorized`] when
    /// this signer has no ML-DSA key.
    pub(super) async fn retire_classical_signatures_inner(
        &self,
        guard: Option<&AdminLockGuard>,
        identities: &[Identity],
    ) -> Result<RetireOutcome, MemError> {
        let live = self
            .live_for_retirement(guard, "classical-only signatures")
            .await?;
        if live.retires_classical_signatures() {
            return Ok(RetireOutcome::AlreadyRetired);
        }
        let Some(own_key) = self.signer.pq_signing_key() else {
            return Err(MemError::Unauthorized(format!(
                "this founder of team {} signs without an ML-DSA key, so it cannot retire \
                 classical-only signatures",
                self.team
            )));
        };
        let mut blockers = if live.retires_legacy_wraps() {
            Vec::new()
        } else {
            self.legacy_retire_blockers(&live, identities).await?
        };
        // Read once: what is signed again below must be what was checked.
        let records = self.rekey_records().await?;
        let own_key = crate::pq_key_digest(&own_key.public());
        blockers.extend(
            self.classical_retire_blockers(&live, own_key, records.as_ref(), identities)
                .await?,
        );
        if !blockers.is_empty() {
            blockers.sort();
            return Ok(RetireOutcome::Blocked(blockers));
        }
        // Before the marker: a reader that sees the marker first would ignore
        // the old records.
        if let Some(done) = records.and_then(|records| records.finished) {
            self.put_rekey_target(done.target_epoch).await?;
            self.put_finished_mark(done.target_epoch).await?;
        }
        let changes = ManifestChanges {
            retire_v2_wraps: true,
            retire_classical_signatures: true,
            expected_tip_version: Some(live.version),
            ..ManifestChanges::default()
        };
        self.publish_membership_with(guard, live.members.clone(), &changes)
            .await?;
        Ok(RetireOutcome::Retired)
    }

    /// What keeps [`retire_classical_signatures_inner`]'s own proof from
    /// holding, beyond `/v2` wraps, which [`legacy_retire_blockers`] lists.
    /// `own_key` is the digest of this founder's ML-DSA key, which a live
    /// manifest from an older release does not name yet.
    ///
    /// [`retire_classical_signatures_inner`]: Self::retire_classical_signatures_inner
    /// [`legacy_retire_blockers`]: Self::legacy_retire_blockers
    async fn classical_retire_blockers(
        &self,
        live: &TeamManifest,
        own_key: [u8; 32],
        records: Option<&super::rekey::RekeyRecords>,
        identities: &[Identity],
    ) -> Result<Vec<RetireBlocker>, MemError> {
        let recovery_key = live.recovery_mldsa65.as_deref().map(crate::pq_key_digest);
        let signed = |signer: &crate::VerifyingKey, sig: Option<&crate::PqSignature>| {
            let expected = if *signer == live.founder_key {
                Some(own_key)
            } else {
                recovery_key
            };
            sig.is_some_and(|sig| Some(sig.key_digest()) == expected)
        };
        let record_signed =
            |record: &crate::RekeyTarget| signed(&record.signer_key, record.pq_signature.as_ref());
        let finished = records.and_then(|records| records.finished.as_ref());
        let mut blockers = Vec::new();
        if live.trusted_recovery_key().is_some() && recovery_key.is_none() {
            blockers.push(RetireBlocker::ClassicalRecoveryKey);
        }
        if let Some(records) = records
            && finished.is_none_or(|done| done.target_epoch < records.target.target_epoch)
            && !record_signed(&records.target)
        {
            blockers.push(RetireBlocker::ClassicalRekeyTarget {
                epoch: records.target.target_epoch,
            });
        }
        // The epochs a usable wrap still exists of, `/v2` ones included.
        let mut epochs = BTreeSet::new();
        if !live.retires_legacy_wraps() {
            let legacy =
                crate::identity::authentic_legacy_wraps(self.blob.as_ref(), &self.team, live)
                    .await?;
            // A `/v2` wrap signs no team, so one copied from another team of this
            // founder counts only when the founder opens it as this team's.
            for epoch in legacy
                .into_iter()
                .map(|(epoch, _)| epoch)
                .collect::<BTreeSet<_>>()
            {
                if self
                    .founder_opens_legacy_wrap(live, epoch, identities)
                    .await?
                {
                    epochs.insert(epoch);
                }
            }
        }
        // As a reader without a pin sees them: this machine's own pin must not
        // hide a wrap that another member still depends on.
        for (epoch, member, wrap) in self.usable_wraps(live, false).await? {
            epochs.insert(epoch);
            if !signed(&wrap.provisioner, wrap.pq_signature.as_ref())
                && finished.is_none_or(|done| epoch >= done.target_epoch)
            {
                blockers.push(RetireBlocker::ClassicalWrap { epoch, member });
            }
        }
        if let Some(done) = finished
            && !record_signed(done)
            && epochs
                .first()
                .is_some_and(|oldest| *oldest < done.target_epoch)
        {
            blockers.push(RetireBlocker::FalseFinishedMark {
                epoch: done.target_epoch,
            });
        }
        Ok(blockers)
    }

    /// Every slot that keeps [`retire_legacy_wraps_inner`]'s proof from
    /// holding, sorted.
    ///
    /// [`retire_legacy_wraps_inner`]: Self::retire_legacy_wraps_inner
    async fn legacy_retire_blockers(
        &self,
        live: &TeamManifest,
        identities: &[Identity],
    ) -> Result<Vec<RetireBlocker>, MemError> {
        let retired = self.retired_epochs().await?;
        let legacy: Vec<(u64, Ss58)> =
            crate::identity::authentic_legacy_wraps(self.blob.as_ref(), &self.team, live)
                .await?
                .into_iter()
                .filter(|(epoch, member)| {
                    !retired.contains(epoch)
                        && (live.members.contains(member) || *member == live.founder)
                })
                .collect();

        // Only epochs something authenticated as this team's vouches for: the
        // ones this founder holds, the ones a listed member or the founder
        // holds a team-bound wrap of, and the ones whose `/v2` wrap in the
        // founder's own slot the founder opens under this team. A bare listing
        // would let one object planted under an epoch nobody holds block
        // retirement for ever, and a `/v2` wrap signs no team, so one copied
        // from another team of the same founder proves nothing by itself.
        let mut epochs = self.authentically_wrapped_epochs(live).await?;
        epochs.extend(self.held_epochs());
        for (epoch, _) in &legacy {
            if !epochs.contains(epoch)
                && self
                    .founder_opens_legacy_wrap(live, *epoch, identities)
                    .await?
            {
                epochs.insert(*epoch);
            }
        }
        let mut blockers: Vec<RetireBlocker> = legacy
            .into_iter()
            .filter(|(epoch, _)| epochs.contains(epoch))
            .map(|(epoch, member)| RetireBlocker::LegacyWrap { epoch, member })
            .collect();
        for epoch in epochs.difference(&retired) {
            if !self
                .founder_opens_current_wrap(live, *epoch, identities)
                .await?
            {
                blockers.push(RetireBlocker::FounderEpoch { epoch: *epoch });
            }
        }
        blockers.sort();
        Ok(blockers)
    }

    /// The epochs for which a listed member or the founder holds a wrap a
    /// reader accepts under `live` (signature, slot binding and provisioner
    /// all checked) in a format whose signature binds the team. Junk, wraps
    /// from provisioners `live` does not authorize, and `/v2` wraps (they sign
    /// no team, so one replayed from another team of the same founder would
    /// pass) do not count.
    ///
    /// # Errors
    ///
    /// Whatever listing or reading the bucket reports.
    async fn authentically_wrapped_epochs(
        &self,
        live: &TeamManifest,
    ) -> Result<BTreeSet<u64>, MemError> {
        Ok(self
            .usable_wraps(live, self.founder_pq_pin.is_some())
            .await?
            .into_iter()
            .map(|(epoch, _, _)| epoch)
            .collect())
    }

    /// Every wrap [`authentically_wrapped_epochs`] counts, with its slot.
    /// `require_pq` leaves out the ones without an ML-DSA signature, as a reader
    /// that pins the founder's ML-DSA key does.
    ///
    /// [`authentically_wrapped_epochs`]: Self::authentically_wrapped_epochs
    async fn usable_wraps(
        &self,
        live: &TeamManifest,
        require_pq: bool,
    ) -> Result<Vec<(u64, Ss58, WrappedKey)>, MemError> {
        let mut wraps = Vec::new();
        for key in self.blob.list(&wrapped_keys_prefix(&self.team)).await? {
            let Some((epoch, recipient)) = parse_wrap_slot(&self.team, &key) else {
                continue;
            };
            if !(live.members.contains(&recipient) || recipient == live.founder) {
                continue;
            }
            let Slot::Bytes(stored) = read_slot(self.blob.as_ref(), &key).await? else {
                continue;
            };
            let Ok(wrap) = decode_stored_wrap(&stored, &self.team, &recipient) else {
                continue;
            };
            let accepted = wrap.format != WrapFormat::LegacyV2
                && wrap.matches_slot(&self.team, epoch, &recipient)
                && provisioner_authorized_pq(&wrap, Some(live), self.founder.as_ref(), require_pq)
                && wrap.verify();
            if accepted {
                wraps.push((epoch, recipient, wrap));
            }
        }
        Ok(wraps)
    }

    /// Whether the founder's own slot of `epoch` holds a `/v2` wrap one of
    /// `identities` opens under this team: the AEAD binds the team, so this
    /// is what makes a `/v2`-only epoch this team's.
    async fn founder_opens_legacy_wrap(
        &self,
        live: &TeamManifest,
        epoch: u64,
        identities: &[Identity],
    ) -> Result<bool, MemError> {
        let slot = crate::wrapped_key_key(&self.team, epoch, live.founder.as_str());
        let Slot::Bytes(stored) = read_slot(self.blob.as_ref(), &slot).await? else {
            return Ok(false);
        };
        let Ok(wrapped) = decode_stored_wrap(&stored, &self.team, &live.founder) else {
            return Ok(false);
        };
        Ok(wrapped.format == WrapFormat::LegacyV2
            && live.authorizes_provisioner(&wrapped.provisioner)
            && identities.iter().any(|identity| {
                unwrap_team_key(&self.team, &wrapped, &identity.recipient_secret(), epoch).is_ok()
            }))
    }

    /// Whether the founder's slot of `epoch` holds a current-format wrap a
    /// reader accepts under `live`, which one of `identities` opens, to the
    /// key this machine holds for `epoch` when it holds one.
    async fn founder_opens_current_wrap(
        &self,
        live: &TeamManifest,
        epoch: u64,
        identities: &[Identity],
    ) -> Result<bool, MemError> {
        let slot = crate::wrapped_key_key(&self.team, epoch, live.founder.as_str());
        let Slot::Bytes(stored) = read_slot(self.blob.as_ref(), &slot).await? else {
            return Ok(false);
        };
        if !accepted_wrap_pq(
            &stored,
            &self.team,
            epoch,
            &live.founder,
            Some(live),
            self.founder.as_ref(),
            self.founder_pq_pin.is_some(),
        ) {
            return Ok(false);
        }
        let Ok(wrapped) = serde_json::from_slice::<WrappedKey>(&stored) else {
            return Ok(false);
        };
        if wrapped.format == WrapFormat::LegacyV2 {
            return Ok(false);
        }
        let held = self.key_for_epoch(epoch).ok();
        Ok(identities.iter().any(|identity| {
            unwrap_team_key(&self.team, &wrapped, &identity.recipient_secret(), epoch)
                .is_ok_and(|opened| held.as_ref().is_none_or(|held| held.ct_eq(&opened)))
        }))
    }

    /// Member action at session start: when the live manifest commits this
    /// member to the encryption keys one of `identities` derives and the
    /// published member record carries other keys (an older record put back
    /// in its place), republish the record from that identity. The founder
    /// never seals to a record the commitment does not name, so until this
    /// runs the epochs it rewrote to the committed keys can be reverted to the
    /// old ones by replaying old wraps; once the record is back, the next
    /// `provision` restores those wraps to the committed keys (when the
    /// epoch's key check proves the key). Returns whether it wrote. Writes
    /// nothing with no manifest, no commitment for this member, a record that
    /// already carries the committed keys, a record whose signed re-key
    /// statement replaces the commitment (a pending re-key, possibly made on
    /// another of the member's machines, that only the founder decides), or
    /// no identity that derives them.
    ///
    /// # Errors
    ///
    /// Whatever loading the manifest or member keys, or publishing, reports.
    pub async fn restore_committed_member_key(
        &self,
        identities: &[Identity],
    ) -> Result<bool, MemError> {
        let Some(live) = self.current_manifest().await? else {
            return Ok(false);
        };
        let Some(committed) = live.member_enc_commitment(&self.author) else {
            return Ok(false);
        };
        let Some(identity) = identities.iter().find(|identity| {
            crate::identity::member_encryption_key_digest(
                &identity.x25519_public(),
                Some(&identity.mlkem768_public()),
            ) == committed.keys
        }) else {
            return Ok(false);
        };
        let published = crate::identity::load_member_keys(self.blob.as_ref(), &self.team)
            .await?
            .into_iter()
            .find(|key| key.ss58 == self.author);
        // A record carrying the committed keys needs nothing. One whose
        // signed statement replaces the commitment is the member's own
        // pending re-key (an older record cannot carry a statement above the
        // commitment's counter): restoring over it would erase that re-key
        // before the founder could accept it.
        if published.is_some_and(|key| {
            key.carries_committed_keys(committed) || key.replaces_commitment(&self.team, committed)
        }) {
            return Ok(false);
        }
        self.replace_member_key(identity).await?;
        tracing::warn!(
            team = %self.team,
            member = %self.author.as_str(),
            "this member's published key did not carry the encryption keys the team manifest \
             commits it to; republished it from this machine's identity so the founder's next \
             provision restores the wraps sealed to other keys"
        );
        Ok(true)
    }

    /// Whether the live manifest commits this store's member to encryption
    /// keys none of `identities` derive, for a warning on the member's own
    /// machine (`doctor`, session start): the founder cannot see a record a
    /// bucket writer hides or puts back, but the member can see that the
    /// commitment is not theirs. `None` when there is no manifest, no
    /// commitment for this member, or one of `identities` carries it.
    ///
    /// # Errors
    ///
    /// Whatever loading the manifest reports.
    pub async fn member_key_commitment_mismatch(
        &self,
        identities: &[Identity],
    ) -> Result<Option<CommitmentMismatch>, MemError> {
        let Some(live) = self.current_manifest().await? else {
            return Ok(None);
        };
        let Some(committed) = live.member_enc_commitment(&self.author) else {
            return Ok(None);
        };
        let digests: Vec<String> = identities
            .iter()
            .map(|identity| {
                crate::identity::member_encryption_key_digest(
                    &identity.x25519_public(),
                    Some(&identity.mlkem768_public()),
                )
            })
            .collect();
        if digests.contains(&committed.keys) {
            return Ok(None);
        }
        let Some(own) = digests.first() else {
            return Ok(None);
        };
        Ok(Some(CommitmentMismatch {
            member: self.author.clone(),
            committed: committed.fingerprint().to_owned(),
            own: crate::MemberEncCommitment::first_use(own.clone())
                .fingerprint()
                .to_owned(),
        }))
    }
}
