//! Pre-rotation migration of recovery-signed team-key wraps to founder-signed
//! wraps before a new recovery key is published.
//!
//! Publishing a replacement recovery key retires the previous recovery key
//! immediately, so any wrap signed only by the previous recovery key stops
//! being accepted by readers. This module implements the narrow, verified
//! migration path used by `provision --rotate-recovery`: before the new
//! recovery key is published, every live member's wrap signed by the current
//! trusted recovery key is audited, checked against verified key material,
//! sealed as a founder-signed wrap, verified in memory, written with a
//! pre-write check and read-back verification, and re-audited before the new
//! manifest is published.
//!
//! # Remaining non-atomic windows
//!
//! Object storage (S3) does not provide multi-object compare-and-swap across
//! `_keys/` and `_manifest/`, nor single-slot conditional overwrite keyed on
//! arbitrary previous bytes:
//!
//! - **Per-slot pre-write read to PUT.** Each slot is re-read immediately
//!   before its replacement `PUT` and aborted if it changed from the audited
//!   bytes (unless it already holds this call's replacement or another
//!   acceptable founder-signed wrap, which for the founder's own slot must
//!   also open to the verified epoch key). A concurrent writer landing in the
//!   narrow window between that pre-write `GET` and the `PUT` is not prevented
//!   by S3.
//! - **Pre-publish verification to manifest PUT.** Before publishing the new
//!   manifest, the live manifest is resolved again, the wrap slots are
//!   re-audited, every planned replacement slot and relied-on existing
//!   founder-signed founder wrap is re-read and verified, and
//!   `publish_recovery_key_for_manifest` re-checks the live manifest before
//!   writing the new manifest version. A concurrent writer on another machine
//!   publishing a manifest or modifying a wrap after that final check and
//!   before the manifest `PUT` lands cannot be ruled out by S3 alone.

use std::collections::{BTreeMap, BTreeSet};

use futures_util::StreamExt as _;

use crate::crypto::{SecretKey, key_check_value};
use crate::domain::Ss58;
use crate::error::{
    MemError, RecoveryMigrationIssue, RecoveryMigrationReason, RecoveryRotationAbort,
};
use crate::identity::RecipientKeys;
use crate::identity::RecoveryPublicKey;
use crate::identity::{
    AdminLockGuard, Identity, MemberKey, Slot, TeamManifest, WrappedKey, decode_stored_wrap,
    listed_wrap_epochs, load_member_keys, read_slot, unwrap_team_key, wrapped_key_key,
};
use crate::oplog::VerifyingKey;

use super::blob::get_in_order_capped;
use super::keycheck::{PublishedCheck, read_key_check};
use super::{MemoryStore, RecoveryForceNotice, RecoveryKeyRotation};

/// Encapsulates verified replacement wrap construction so no wrap can be
/// written by recovery-key migration or founder recovery without passing every
/// in-memory check.
pub(super) mod verified_replacement {
    use crate::crypto::SecretKey;
    use crate::domain::Ss58;
    use crate::error::MemError;
    use crate::identity::{
        Identity, RecipientKeys, SealedWrap, TeamManifest, WrappedKey, accepted_wrap,
        unwrap_team_key, wrap_team_key, wrapped_key_key,
    };
    use crate::oplog::{Signer, VerifyingKey};

    /// Slot state observed during the pre-write audit.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum AuditedSlot {
        /// No object existed at the slot during audit (write create-only).
        Missing,
        /// Exact bytes observed at the slot during audit.
        Bytes(Vec<u8>),
        /// An oversized object exceeded the read cap during audit.
        Oversized,
    }

    /// Why a read-back verification failed for a [`VerifiedReplacement`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum ReadBackFailure {
        /// Stored bytes differed from the exact replacement bytes written.
        BytesMismatch,
        /// Opening the wrap with the required recipient identity failed or
        /// yielded a different key.
        OpenFailed,
    }

    /// Inputs required to seal and verify one replacement wrap in memory.
    pub(crate) struct ReplacementSpec<'a> {
        pub(crate) team: &'a str,
        pub(crate) epoch: u64,
        pub(crate) recipient: Ss58,
        pub(crate) recipient_keys: RecipientKeys,
        pub(crate) held_key: &'a SecretKey,
        pub(crate) audited_slot: AuditedSlot,
        pub(crate) expected_provisioner: VerifyingKey,
        pub(crate) accepted_manifests: &'a [&'a TeamManifest],
        pub(crate) expected_founder: Option<&'a Ss58>,
        pub(crate) provisioner_signer: &'a dyn Signer,
        pub(crate) open_check_recipient: &'a Ss58,
        pub(crate) open_check_identity: Option<(usize, &'a Identity)>,
    }

    /// A replacement wrap that has been sealed, serialized, re-parsed,
    /// signature-checked, manifest-checked (against every required manifest),
    /// and (for the checked recipient's own slot) opened and compared in
    /// constant time against the verified epoch key.
    #[derive(Debug)]
    pub(crate) struct VerifiedReplacement {
        epoch: u64,
        recipient: Ss58,
        object_key: String,
        audited_slot: AuditedSlot,
        replacement_bytes: Vec<u8>,
        open_check_identity_idx: Option<usize>,
    }

    impl VerifiedReplacement {
        /// Seal one replacement wrap and verify the exact bytes to be stored
        /// before any write occurs.
        pub(crate) fn seal_and_verify(spec: ReplacementSpec<'_>) -> Result<Self, MemError> {
            let open_check_identity = if spec.recipient == *spec.open_check_recipient {
                Some(spec.open_check_identity.ok_or_else(|| {
                    MemError::Malformed(format!(
                        "missing matching identity while sealing replacement wrap for epoch {}",
                        spec.epoch
                    ))
                })?)
            } else {
                None
            };

            let wrapped = wrap_team_key(
                spec.team,
                spec.held_key,
                &spec.recipient,
                &spec.recipient_keys.x25519,
                spec.recipient_keys.mlkem768.as_deref(),
                spec.epoch,
                spec.provisioner_signer,
            )?;
            let replacement_bytes = serde_json::to_vec(&wrapped)?;
            let parsed: WrappedKey = serde_json::from_slice(&replacement_bytes)?;

            let accepted_everywhere = !spec.accepted_manifests.is_empty()
                && spec.accepted_manifests.iter().all(|manifest| {
                    accepted_wrap(
                        &replacement_bytes,
                        spec.team,
                        spec.epoch,
                        &spec.recipient,
                        Some(manifest),
                        spec.expected_founder,
                    )
                });

            if !parsed.verify()
                || !parsed.matches_slot(spec.team, spec.epoch, &spec.recipient)
                || !spec.recipient_keys.sealed_by(&parsed)
                || parsed.provisioner != spec.expected_provisioner
                || parsed.provisioner != spec.provisioner_signer.verifying_key()
                || !accepted_everywhere
            {
                return Err(MemError::Malformed(format!(
                    "sealed replacement wrap for epoch {}, member {} failed pre-write \
                     verification",
                    spec.epoch,
                    spec.recipient.as_str()
                )));
            }

            let open_check_identity_idx = if let Some((idx, identity)) = open_check_identity {
                let opened =
                    unwrap_team_key(spec.team, &parsed, &identity.recipient_secret(), spec.epoch)?;
                if !opened.ct_eq(spec.held_key) {
                    return Err(MemError::Crypto);
                }
                Some(idx)
            } else {
                None
            };

            Ok(Self {
                object_key: wrapped_key_key(spec.team, spec.epoch, spec.recipient.as_str()),
                epoch: spec.epoch,
                recipient: spec.recipient,
                audited_slot: spec.audited_slot,
                replacement_bytes,
                open_check_identity_idx,
            })
        }

        /// Verify bytes read back after writing this replacement wrap.
        pub(crate) fn verify_read_back_bytes(
            &self,
            team: &str,
            read_bytes: &[u8],
            held_key: &SecretKey,
            open_identities: &[Identity],
        ) -> Result<(), ReadBackFailure> {
            if read_bytes != self.replacement_bytes {
                return Err(ReadBackFailure::BytesMismatch);
            }

            if let Some(idx) = self.open_check_identity_idx {
                let open_ok = open_identities.get(idx).is_some_and(|identity| {
                    let Ok(parsed) = serde_json::from_slice::<WrappedKey>(read_bytes) else {
                        return false;
                    };
                    let Ok(opened) =
                        unwrap_team_key(team, &parsed, &identity.recipient_secret(), self.epoch)
                    else {
                        return false;
                    };
                    opened.ct_eq(held_key)
                });
                if !open_ok {
                    return Err(ReadBackFailure::OpenFailed);
                }
            }

            Ok(())
        }

        pub(crate) fn epoch(&self) -> u64 {
            self.epoch
        }

        pub(crate) fn recipient(&self) -> &Ss58 {
            &self.recipient
        }

        pub(crate) fn object_key(&self) -> &str {
            &self.object_key
        }

        pub(crate) fn audited_slot(&self) -> &AuditedSlot {
            &self.audited_slot
        }

        pub(crate) fn replacement_bytes(&self) -> &[u8] {
            &self.replacement_bytes
        }

        pub(crate) fn to_sealed_wrap(&self) -> SealedWrap {
            SealedWrap::from_verified_parts(
                self.recipient.clone(),
                self.epoch,
                self.object_key.clone(),
                self.replacement_bytes.clone(),
            )
        }
    }
}

use verified_replacement::{AuditedSlot, ReadBackFailure, ReplacementSpec, VerifiedReplacement};

/// One live member's wrap slot signed by the retiring recovery key.
struct RecoverySlotTarget {
    epoch: u64,
    recipient: Ss58,
    audited_bytes: Vec<u8>,
    wrapped: WrappedKey,
}

/// Output of auditing every `(candidate_epoch, live_member)` wrap slot.
struct AuditSnapshot {
    targets: Vec<RecoverySlotTarget>,
    founder_signed_wraps: BTreeMap<u64, WrappedKey>,
}

/// Result of verifying the held key for one epoch during pre-rotation checks.
enum EpochKeyVerdict {
    Verified(SecretKey),
    Blocked(Vec<RecoveryMigrationReason>),
}

/// Safe slot ready to be sealed into a [`VerifiedReplacement`].
struct SafeSlotPlan {
    target: RecoverySlotTarget,
    recipient_keys: RecipientKeys,
    founder_identity_idx: Option<usize>,
}

/// Result of partitioning audited recovery-signed wrap targets.
struct TargetClassification {
    safe_slots: Vec<SafeSlotPlan>,
    skipped_issues: Vec<RecoveryMigrationIssue>,
    forced_skipped_bytes: BTreeMap<(u64, Ss58), Vec<u8>>,
}

/// Result of checking that the founder holds a usable wrap for each migrated
/// epoch other than epoch 0.
struct FounderWrapCheck {
    issues: Vec<RecoveryMigrationIssue>,
    verified_founder_wrap_epochs: BTreeSet<u64>,
}

/// Shared context for checking that a wrap slot holds an acceptable
/// founder-signed wrap (and, for the founder's own slot, opens with a supplied
/// identity to the verified epoch key).
struct SlotCheckContext<'a> {
    team: &'a str,
    manifest: &'a TeamManifest,
    founder_identities: &'a [Identity],
}

impl SlotCheckContext<'_> {
    /// Whether `bytes` is an accepted founder-signed wrap for `(epoch,
    /// recipient)`, and for the founder's own slot also opens with one of
    /// `founder_identities` to `verified_key`.
    fn is_acceptable_founder_wrap(
        &self,
        bytes: &[u8],
        epoch: u64,
        recipient: &Ss58,
        verified_key: &SecretKey,
    ) -> bool {
        let Some(wrapped) =
            parse_accepted_founder_wrap(bytes, self.team, epoch, recipient, self.manifest)
        else {
            return false;
        };
        if *recipient == self.manifest.founder {
            opens_to_verified_key(
                self.team,
                &wrapped,
                self.founder_identities,
                epoch,
                verified_key,
            )
        } else {
            true
        }
    }

    /// Whether `bytes` is an acceptable state for `replacement`: either this
    /// run's exact replacement bytes or another acceptable founder-signed wrap.
    fn is_acceptable_replacement(
        &self,
        bytes: &[u8],
        replacement: &VerifiedReplacement,
        verified_key: &SecretKey,
    ) -> bool {
        if bytes == replacement.replacement_bytes() {
            return true;
        }
        self.is_acceptable_founder_wrap(
            bytes,
            replacement.epoch(),
            replacement.recipient(),
            verified_key,
        )
    }
}

/// Verified in-memory migration plan built before any write occurs.
struct MigrationPlan {
    replacements: Vec<VerifiedReplacement>,
    verified_keys: BTreeMap<u64, SecretKey>,
    skipped_issues: Vec<RecoveryMigrationIssue>,
    founder_wrap_issues: Vec<RecoveryMigrationIssue>,
    forced_skipped_bytes: BTreeMap<(u64, Ss58), Vec<u8>>,
    verified_founder_wrap_epochs: BTreeSet<u64>,
}

impl MemoryStore {
    /// Founder action: rotate the team's recovery key to `new_recovery_key`,
    /// migrating live members' wraps signed by the previous trusted recovery
    /// key to founder-signed wraps BEFORE publishing the new manifest.
    ///
    /// When the live manifest has no trusted recovery key yet (first recovery
    /// key), no wrap migration runs and the new recovery key is published
    /// directly, matching [`publish_recovery_key`](Self::publish_recovery_key).
    ///
    /// When a trusted recovery key is active:
    ///
    /// 1. Resolves the manifest through `current_manifest`, requires this
    ///    signer to be the live founder, and audits every `(epoch, live_member)`
    ///    slot across the union of listed `_keys/` epochs and `held_epochs`.
    /// 2. Verifies every epoch's held key against the founder's wrap and/or
    ///    the published key check, checks every recipient's verified
    ///    non-low-order member key, checks that a matching identity in
    ///    `founder_identities` can open any migrated founder slot, and checks
    ///    that for every migrated epoch other than epoch 0 the founder holds a
    ///    usable wrap of its own. Refuses with
    ///    [`MemError::RecoveryMigrationBlocked`] (and zero writes) if any
    ///    problem is found and `force` is `false`.
    /// 3. Seals and verifies every safe replacement wrap in memory before the
    ///    first write.
    /// 4. Writes founder slots first, then other members' slots in a fixed
    ///    order, re-reading each slot immediately before `PUT` and reading it
    ///    back afterwards.
    /// 5. Re-resolves the manifest, re-audits wrap slots, re-reads every
    ///    planned replacement slot and every relied-on existing founder-signed
    ///    founder wrap, and publishes the new recovery key only if the manifest
    ///    is unchanged and every checked slot is still valid.
    ///
    /// # Errors
    ///
    /// - [`MemError::Malformed`] if `new_recovery_key` is the identity point.
    /// - [`MemError::ManifestUnavailable`] if no manifest is published.
    /// - [`MemError::Unauthorized`] if this signer is not the live founder.
    /// - [`MemError::RecoveryMigrationBlocked`] if any wrap cannot be safely
    ///   migrated and `force` is `false`.
    /// - [`MemError::RecoveryRotationAborted`] if a slot or manifest changes
    ///   mid-run, or a read-back or pre-publish verification fails (never
    ///   skipped by `force`).
    /// - [`MemError::Storage`] or other backend/crypto errors (never skipped by
    ///   `force`).
    pub async fn rotate_recovery_key(
        &self,
        new_recovery_key: impl Into<RecoveryPublicKey>,
        founder_identities: &[Identity],
        force: bool,
    ) -> Result<RecoveryKeyRotation, MemError> {
        self.rotate_recovery_key_with_notice(
            new_recovery_key.into(),
            founder_identities,
            force,
            |_| Ok(()),
        )
        .await
    }

    /// Same as [`rotate_recovery_key`](Self::rotate_recovery_key), invoking
    /// `before_writes` with a [`RecoveryForceNotice`] after auditing and
    /// in-memory verification succeed and strictly BEFORE any bucket write
    /// occurs (when `force` is `true` and at least one blocking issue was
    /// bypassed).
    ///
    /// # Errors
    ///
    /// Returns whatever [`rotate_recovery_key`](Self::rotate_recovery_key)
    /// returns, or any error returned by `before_writes` (aborting before any
    /// write).
    pub async fn rotate_recovery_key_with_notice<F>(
        &self,
        new_recovery_key: impl Into<RecoveryPublicKey>,
        founder_identities: &[Identity],
        force: bool,
        before_writes: F,
    ) -> Result<RecoveryKeyRotation, MemError>
    where
        F: FnOnce(&RecoveryForceNotice<'_>) -> Result<(), MemError>,
    {
        let guard = self.acquire_admin_lock_if_configured().await?;
        self.rotate_recovery_key_with_notice_inner(
            guard.as_ref(),
            new_recovery_key.into(),
            founder_identities,
            force,
            before_writes,
        )
        .await
    }

    pub(super) async fn rotate_recovery_key_with_notice_inner<F>(
        &self,
        guard: Option<&AdminLockGuard>,
        new_recovery_key: RecoveryPublicKey,
        founder_identities: &[Identity],
        force: bool,
        before_writes: F,
    ) -> Result<RecoveryKeyRotation, MemError>
    where
        F: FnOnce(&RecoveryForceNotice<'_>) -> Result<(), MemError>,
    {
        if new_recovery_key.sr25519.is_identity_point() {
            return Err(MemError::Malformed(
                "refusing to name the Ristretto identity point as a recovery key: it \
                 authenticates anyone, which would make the escape hatch a standing open door"
                    .to_owned(),
            ));
        }

        let resolved = self.resolve_for_admin_op(guard).await?;
        let audited_manifest =
            resolved
                .tip()
                .cloned()
                .ok_or_else(|| MemError::ManifestUnavailable {
                    team: self.team.clone(),
                })?;

        if audited_manifest.founder != self.author {
            return Err(MemError::Unauthorized(format!(
                "only the team founder may name a recovery key: {:?} is not founder {:?}",
                self.author.as_str(),
                audited_manifest.founder.as_str(),
            )));
        }

        self.require_no_unrotated_post_recovery_wraps(guard, &resolved.chain)
            .await?;

        // First recovery key (no trusted recovery key live yet): skip migration
        // and publish directly, matching `publish_recovery_key`.
        let Some(old_recovery_key) = audited_manifest.trusted_recovery_key().copied() else {
            let (manifest, previous_recovery_key) = self
                .publish_recovery_key_from_live_inner(
                    guard,
                    &resolved.chain,
                    &audited_manifest,
                    new_recovery_key,
                )
                .await?;
            return Ok(RecoveryKeyRotation {
                manifest,
                previous_recovery_key,
                migrated: BTreeSet::new(),
                skipped: Vec::new(),
                founder_wrap_warnings: Vec::new(),
            });
        };

        let audit = self
            .audit_recovery_signed_wraps(&audited_manifest, old_recovery_key)
            .await?;
        let plan = self
            .plan_recovery_migration(&audited_manifest, audit, founder_identities, force)
            .await?;

        let notice = RecoveryForceNotice {
            skipped_slots: &plan.skipped_issues,
            founder_wrap_warnings: &plan.founder_wrap_issues,
        };
        if !notice.is_empty() {
            before_writes(&notice)?;
        }

        let migrated = self
            .write_recovery_replacements(&audited_manifest, &plan, founder_identities)
            .await?;

        self.verify_pre_publish_state(
            guard,
            &audited_manifest,
            old_recovery_key,
            &plan,
            founder_identities,
        )
        .await?;

        let (manifest, previous_recovery_key) = self
            .publish_recovery_key_for_manifest(guard, &audited_manifest, new_recovery_key)
            .await?;

        Ok(RecoveryKeyRotation {
            manifest,
            previous_recovery_key,
            migrated,
            skipped: plan.skipped_issues,
            founder_wrap_warnings: plan.founder_wrap_issues,
        })
    }

    /// Audit every `(candidate_epoch, live_member)` wrap slot without writing.
    async fn audit_recovery_signed_wraps(
        &self,
        manifest: &TeamManifest,
        old_recovery_key: VerifyingKey,
    ) -> Result<AuditSnapshot, MemError> {
        let mut candidate_epochs = listed_wrap_epochs(self.blob.as_ref(), &self.team).await?;
        candidate_epochs.extend(self.held_epochs());

        let live_members = live_members_including_founder(manifest);
        let mut requests = Vec::with_capacity(candidate_epochs.len() * live_members.len());
        for epoch in candidate_epochs {
            for member in &live_members {
                let key = wrapped_key_key(&self.team, epoch, member.as_str());
                requests.push(((epoch, member.clone()), key));
            }
        }

        let mut targets = Vec::new();
        let mut founder_signed_wraps = BTreeMap::new();
        // WS-C: wrap objects are read under the wrap cap.
        let mut fetched = std::pin::pin!(get_in_order_capped(
            self.blob.as_ref(),
            requests,
            crate::identity::MAX_WRAP_OBJECT_BYTES
        ));
        while let Some(((epoch, recipient), result)) = fetched.next().await {
            let bytes = match result {
                Ok(bytes) => bytes,
                Err(MemError::NotFound { .. }) => continue,
                Err(MemError::BlobTooLarge { key, cap }) => {
                    tracing::warn!(
                        epoch,
                        object_key = %key,
                        cap,
                        "skipping an oversized wrap slot during recovery-key migration audit"
                    );
                    continue;
                }
                Err(err) => return Err(err),
            };

            let Ok(wrapped) = decode_stored_wrap(&bytes, &self.team, &recipient) else {
                continue;
            };
            if !wrapped.matches_slot(&self.team, epoch, &recipient)
                || manifest.retires_wrap(&wrapped)
                || !manifest.authorizes_provisioner(&wrapped.provisioner)
                || !wrapped.verify()
            {
                continue;
            }
            if wrapped.provisioner == manifest.founder_key {
                if recipient == manifest.founder {
                    founder_signed_wraps.insert(epoch, wrapped);
                }
                continue;
            }
            if wrapped.provisioner == old_recovery_key {
                targets.push(RecoverySlotTarget {
                    epoch,
                    recipient,
                    audited_bytes: bytes,
                    wrapped,
                });
            }
        }

        Ok(AuditSnapshot {
            targets,
            founder_signed_wraps,
        })
    }

    /// Verify every audited target, collect every blocking problem, and (when
    /// permitted) seal and verify every safe replacement in memory.
    async fn plan_recovery_migration(
        &self,
        manifest: &TeamManifest,
        audit: AuditSnapshot,
        founder_identities: &[Identity],
        force: bool,
    ) -> Result<MigrationPlan, MemError> {
        if audit.targets.is_empty() {
            return Ok(MigrationPlan {
                replacements: Vec::new(),
                verified_keys: BTreeMap::new(),
                skipped_issues: Vec::new(),
                founder_wrap_issues: Vec::new(),
                forced_skipped_bytes: BTreeMap::new(),
                verified_founder_wrap_epochs: BTreeSet::new(),
            });
        }

        let member_keys: BTreeMap<Ss58, MemberKey> =
            load_member_keys(self.blob.as_ref(), &self.team)
                .await?
                .into_iter()
                .map(|member_key| (member_key.ss58.clone(), member_key))
                .collect();

        let (epoch_verdicts, founder_recovery_epochs) = self
            .evaluate_epoch_verdicts(manifest, &audit, founder_identities)
            .await?;

        let classification = classify_migration_targets(
            manifest,
            audit.targets,
            &epoch_verdicts,
            &member_keys,
            founder_identities,
        );

        let verified_keys: BTreeMap<u64, SecretKey> = epoch_verdicts
            .into_iter()
            .filter_map(|(epoch, verdict)| match verdict {
                EpochKeyVerdict::Verified(key) => Some((epoch, key)),
                EpochKeyVerdict::Blocked(_) => None,
            })
            .collect();

        let check_ctx = SlotCheckContext {
            team: &self.team,
            manifest,
            founder_identities,
        };
        let founder_wrap_check = check_founder_wraps_for_migration(
            &check_ctx,
            &classification.safe_slots,
            &verified_keys,
            &founder_recovery_epochs,
            &audit.founder_signed_wraps,
        );

        if !force
            && (!classification.skipped_issues.is_empty() || !founder_wrap_check.issues.is_empty())
        {
            let mut issues = classification.skipped_issues;
            issues.extend(founder_wrap_check.issues);
            issues.sort();
            return Err(MemError::RecoveryMigrationBlocked {
                team: self.team.clone(),
                issues,
            });
        }

        let replacements = self.seal_verified_replacements(
            manifest,
            classification.safe_slots,
            &verified_keys,
            founder_identities,
        )?;

        Ok(MigrationPlan {
            replacements,
            verified_keys,
            skipped_issues: classification.skipped_issues,
            founder_wrap_issues: founder_wrap_check.issues,
            forced_skipped_bytes: classification.forced_skipped_bytes,
            verified_founder_wrap_epochs: founder_wrap_check.verified_founder_wrap_epochs,
        })
    }

    /// Evaluate the key-verification verdict for every target epoch and collect
    /// the epochs where the founder's own slot is a recovery-signed target.
    async fn evaluate_epoch_verdicts(
        &self,
        manifest: &TeamManifest,
        audit: &AuditSnapshot,
        founder_identities: &[Identity],
    ) -> Result<(BTreeMap<u64, EpochKeyVerdict>, BTreeSet<u64>), MemError> {
        let target_epochs: BTreeSet<u64> =
            audit.targets.iter().map(|target| target.epoch).collect();
        let founder_recovery_wraps: BTreeMap<u64, &WrappedKey> = audit
            .targets
            .iter()
            .filter(|target| target.recipient == manifest.founder)
            .map(|target| (target.epoch, &target.wrapped))
            .collect();

        let mut epoch_verdicts = BTreeMap::new();
        for epoch in target_epochs {
            let verdict = self
                .check_epoch_key_for_migration(
                    epoch,
                    founder_recovery_wraps.get(&epoch).copied(),
                    audit.founder_signed_wraps.get(&epoch),
                    founder_identities,
                )
                .await?;
            epoch_verdicts.insert(epoch, verdict);
        }

        let founder_recovery_epochs = founder_recovery_wraps.keys().copied().collect();
        Ok((epoch_verdicts, founder_recovery_epochs))
    }

    /// Sort safe slots (founder's own slots first, then others in a fixed
    /// `(epoch, recipient)` order) and seal + verify every replacement in
    /// memory before any write occurs.
    fn seal_verified_replacements(
        &self,
        manifest: &TeamManifest,
        mut safe_slots: Vec<SafeSlotPlan>,
        verified_keys: &BTreeMap<u64, SecretKey>,
        founder_identities: &[Identity],
    ) -> Result<Vec<VerifiedReplacement>, MemError> {
        safe_slots.sort_by(|left, right| {
            (
                left.target.recipient != manifest.founder,
                left.target.epoch,
                &left.target.recipient,
            )
                .cmp(&(
                    right.target.recipient != manifest.founder,
                    right.target.epoch,
                    &right.target.recipient,
                ))
        });

        let mut replacements = Vec::with_capacity(safe_slots.len());
        for slot in safe_slots {
            let held_key =
                verified_keys
                    .get(&slot.target.epoch)
                    .ok_or(MemError::KeyUnavailable {
                        epoch: slot.target.epoch,
                    })?;
            let founder_identity = slot
                .founder_identity_idx
                .and_then(|idx| founder_identities.get(idx).map(|id| (idx, id)));
            let accepted_manifests = [manifest];
            let verified = VerifiedReplacement::seal_and_verify(ReplacementSpec {
                team: &self.team,
                epoch: slot.target.epoch,
                recipient: slot.target.recipient,
                recipient_keys: slot.recipient_keys,
                held_key,
                audited_slot: AuditedSlot::Bytes(slot.target.audited_bytes),
                expected_provisioner: manifest.founder_key,
                accepted_manifests: &accepted_manifests,
                expected_founder: self.founder.as_ref(),
                provisioner_signer: self.signer.as_ref(),
                open_check_recipient: &manifest.founder,
                open_check_identity: founder_identity,
            })?;
            replacements.push(verified);
        }
        Ok(replacements)
    }

    /// Prove that this store holds the right key for `epoch`:
    /// (a) if the founder's own slot needs migration and opens with one of
    ///     `founder_identities`, it must equal the held key;
    /// (b) if the team's published key check is usable, the held key must match;
    /// (c) at least one of (a), (b), or an existing founder-signed wrap in the
    ///     founder's own slot must positively confirm the held key, and any
    ///     contradiction is always a problem.
    async fn check_epoch_key_for_migration(
        &self,
        epoch: u64,
        founder_recovery_wrap: Option<&WrappedKey>,
        founder_signed_wrap: Option<&WrappedKey>,
        founder_identities: &[Identity],
    ) -> Result<EpochKeyVerdict, MemError> {
        let held_key = match self.key_for_epoch(epoch) {
            Ok(key) => key,
            Err(MemError::KeyUnavailable { .. }) => {
                return Ok(EpochKeyVerdict::Blocked(vec![
                    RecoveryMigrationReason::MissingHeldKey,
                ]));
            }
            Err(err) => return Err(err),
        };

        let mut reasons = Vec::new();
        let mut confirmed_by_recovery_wrap = false;
        if let Some(wrap) = founder_recovery_wrap
            && let Some(opened) =
                open_with_any_identity(&self.team, wrap, founder_identities, epoch)
        {
            if opened.ct_eq(&held_key) {
                confirmed_by_recovery_wrap = true;
            } else {
                reasons.push(RecoveryMigrationReason::HeldKeyMismatchesFounderWrap);
            }
        }

        let mut confirmed_by_key_check = false;
        if let PublishedCheck::Value(check) =
            read_key_check(self.blob.as_ref(), &self.team, epoch).await?
        {
            if check == key_check_value(&held_key, &self.team, epoch) {
                confirmed_by_key_check = true;
            } else {
                reasons.push(RecoveryMigrationReason::HeldKeyMismatchesKeyCheck);
            }
        }

        let mut confirmed_by_founder_wrap = false;
        if let Some(wrap) = founder_signed_wrap
            && let Some(opened) =
                open_with_any_identity(&self.team, wrap, founder_identities, epoch)
        {
            if opened.ct_eq(&held_key) {
                confirmed_by_founder_wrap = true;
            } else {
                reasons.push(RecoveryMigrationReason::HeldKeyMismatchesFounderWrap);
            }
        }

        let confirmed =
            confirmed_by_recovery_wrap || confirmed_by_key_check || confirmed_by_founder_wrap;
        if !confirmed && reasons.is_empty() {
            reasons.push(RecoveryMigrationReason::HeldKeyUnverified);
        }

        if reasons.is_empty() {
            Ok(EpochKeyVerdict::Verified(held_key))
        } else {
            Ok(EpochKeyVerdict::Blocked(reasons))
        }
    }

    /// Write each verified replacement in order (founder slots first), with a
    /// pre-write slot check and post-write read-back verification.
    async fn write_recovery_replacements(
        &self,
        manifest: &TeamManifest,
        plan: &MigrationPlan,
        founder_identities: &[Identity],
    ) -> Result<BTreeSet<(u64, Ss58)>, MemError> {
        let check_ctx = SlotCheckContext {
            team: &self.team,
            manifest,
            founder_identities,
        };
        let mut migrated = BTreeSet::new();
        for replacement in &plan.replacements {
            let held_key =
                plan.verified_keys
                    .get(&replacement.epoch())
                    .ok_or(MemError::KeyUnavailable {
                        epoch: replacement.epoch(),
                    })?;

            // Re-read immediately before writing so we never overwrite a slot
            // that changed after the audit. This GET and the PUT below are not
            // atomic on S3 (see the module docs for the remaining window).
            match read_slot(self.blob.as_ref(), replacement.object_key()).await? {
                Slot::Bytes(current)
                    if check_ctx.is_acceptable_replacement(&current, replacement, held_key) =>
                {
                    continue;
                }
                Slot::Bytes(current)
                    if matches!(
                        replacement.audited_slot(),
                        AuditedSlot::Bytes(expected) if current == *expected
                    ) => {}
                Slot::Bytes(_) | Slot::Missing | Slot::Oversized { .. } => {
                    return Err(MemError::RecoveryRotationAborted {
                        team: self.team.clone(),
                        reason: RecoveryRotationAbort::SlotChangedBeforeWrite {
                            epoch: replacement.epoch(),
                            recipient: replacement.recipient().clone(),
                        },
                    });
                }
            }

            self.blob
                .put(
                    replacement.object_key(),
                    replacement.replacement_bytes().to_vec(),
                )
                .await?;

            let read_back = match read_slot(self.blob.as_ref(), replacement.object_key()).await? {
                Slot::Bytes(bytes) => bytes,
                Slot::Missing => {
                    return Err(MemError::RecoveryRotationAborted {
                        team: self.team.clone(),
                        reason: RecoveryRotationAbort::ReadBackMissing {
                            epoch: replacement.epoch(),
                            recipient: replacement.recipient().clone(),
                        },
                    });
                }
                Slot::Oversized { .. } => {
                    return Err(MemError::RecoveryRotationAborted {
                        team: self.team.clone(),
                        reason: RecoveryRotationAbort::ReadBackMismatch {
                            epoch: replacement.epoch(),
                            recipient: replacement.recipient().clone(),
                        },
                    });
                }
            };

            replacement
                .verify_read_back_bytes(&self.team, &read_back, held_key, founder_identities)
                .map_err(|failure| MemError::RecoveryRotationAborted {
                    team: self.team.clone(),
                    reason: match failure {
                        ReadBackFailure::BytesMismatch => RecoveryRotationAbort::ReadBackMismatch {
                            epoch: replacement.epoch(),
                            recipient: replacement.recipient().clone(),
                        },
                        ReadBackFailure::OpenFailed => {
                            RecoveryRotationAbort::ReadBackFounderOpenFailed {
                                epoch: replacement.epoch(),
                                recipient: replacement.recipient().clone(),
                            }
                        }
                    },
                })?;
            migrated.insert((replacement.epoch(), replacement.recipient().clone()));
        }

        Ok(migrated)
    }

    /// Before publishing the new recovery key, verify the live manifest is
    /// unchanged, no recovery-signed wrap remains except the exact slots
    /// allowed by `--force` with unchanged bytes, every planned replacement
    /// still holds an acceptable wrap, and every relied-on existing
    /// founder-signed founder wrap is still present and opens to the verified
    /// key.
    async fn verify_pre_publish_state(
        &self,
        guard: Option<&AdminLockGuard>,
        audited_manifest: &TeamManifest,
        old_recovery_key: VerifyingKey,
        plan: &MigrationPlan,
        founder_identities: &[Identity],
    ) -> Result<(), MemError> {
        let resolved = self.resolve_for_admin_op(guard).await?;
        let live = resolved.tip();
        if live != Some(audited_manifest) {
            return Err(MemError::RecoveryRotationAborted {
                team: self.team.clone(),
                reason: RecoveryRotationAbort::ManifestChanged {
                    expected_version: audited_manifest.version,
                    actual_version: live.map(|manifest| manifest.version),
                },
            });
        }

        let post_audit = self
            .audit_recovery_signed_wraps(audited_manifest, old_recovery_key)
            .await?;
        for target in post_audit.targets {
            let allowed = plan
                .forced_skipped_bytes
                .get(&(target.epoch, target.recipient.clone()))
                .is_some_and(|expected| *expected == target.audited_bytes);
            if !allowed {
                return Err(MemError::RecoveryRotationAborted {
                    team: self.team.clone(),
                    reason: RecoveryRotationAbort::UnexpectedSlotBeforePublish {
                        epoch: target.epoch,
                        recipient: target.recipient,
                    },
                });
            }
        }

        let check_ctx = SlotCheckContext {
            team: &self.team,
            manifest: audited_manifest,
            founder_identities,
        };
        self.verify_slots_before_publish(&check_ctx, plan).await
    }

    /// Re-read every planned replacement slot (including slots left alone
    /// because they already held an acceptable wrap) and every relied-on
    /// existing founder-signed founder wrap as late as practical before
    /// publishing the new recovery key.
    async fn verify_slots_before_publish(
        &self,
        check_ctx: &SlotCheckContext<'_>,
        plan: &MigrationPlan,
    ) -> Result<(), MemError> {
        for replacement in &plan.replacements {
            let held_key =
                plan.verified_keys
                    .get(&replacement.epoch())
                    .ok_or(MemError::KeyUnavailable {
                        epoch: replacement.epoch(),
                    })?;
            let valid = matches!(
                read_slot(self.blob.as_ref(), replacement.object_key()).await?,
                Slot::Bytes(current)
                    if check_ctx.is_acceptable_replacement(&current, replacement, held_key)
            );
            if !valid {
                return Err(MemError::RecoveryRotationAborted {
                    team: self.team.clone(),
                    reason: RecoveryRotationAbort::ReplacementInvalidBeforePublish {
                        epoch: replacement.epoch(),
                        recipient: replacement.recipient().clone(),
                    },
                });
            }
        }

        for &epoch in &plan.verified_founder_wrap_epochs {
            let held_key = plan
                .verified_keys
                .get(&epoch)
                .ok_or(MemError::KeyUnavailable { epoch })?;
            let founder_slot =
                wrapped_key_key(&self.team, epoch, check_ctx.manifest.founder.as_str());
            let valid = matches!(
                read_slot(self.blob.as_ref(), &founder_slot).await?,
                Slot::Bytes(current)
                    if check_ctx.is_acceptable_founder_wrap(
                        &current,
                        epoch,
                        &check_ctx.manifest.founder,
                        held_key,
                    )
            );
            if !valid {
                return Err(MemError::RecoveryRotationAborted {
                    team: self.team.clone(),
                    reason: RecoveryRotationAbort::FounderWrapInvalidBeforePublish {
                        epoch,
                        recipient: check_ctx.manifest.founder.clone(),
                    },
                });
            }
        }

        Ok(())
    }

    /// Publish a manifest naming `recovery_key` only if the live manifest
    /// resolved immediately before publishing still equals `expected_manifest`.
    ///
    /// A cross-machine race still exists between this manifest resolution and
    /// the subsequent `PUT` landing on S3 (see the module docs).
    async fn publish_recovery_key_for_manifest(
        &self,
        guard: Option<&AdminLockGuard>,
        expected_manifest: &TeamManifest,
        recovery_key: RecoveryPublicKey,
    ) -> Result<(TeamManifest, Option<VerifyingKey>), MemError> {
        let resolved = self.resolve_for_admin_op(guard).await?;
        let live = resolved.tip();
        if live != Some(expected_manifest) {
            return Err(MemError::RecoveryRotationAborted {
                team: self.team.clone(),
                reason: RecoveryRotationAbort::ManifestChanged {
                    expected_version: expected_manifest.version,
                    actual_version: live.map(|manifest| manifest.version),
                },
            });
        }
        self.publish_recovery_key_from_live_inner(
            guard,
            &resolved.chain,
            expected_manifest,
            recovery_key,
        )
        .await
    }
}

/// Partition audited targets into safe slots and every blocking issue found.
fn classify_migration_targets(
    manifest: &TeamManifest,
    targets: Vec<RecoverySlotTarget>,
    epoch_verdicts: &BTreeMap<u64, EpochKeyVerdict>,
    member_keys: &BTreeMap<Ss58, MemberKey>,
    founder_identities: &[Identity],
) -> TargetClassification {
    let mut safe_slots = Vec::new();
    let mut skipped_issues = Vec::new();
    let mut forced_skipped_bytes = BTreeMap::new();

    for target in targets {
        let mut slot_reasons = Vec::new();
        if let Some(EpochKeyVerdict::Blocked(epoch_reasons)) = epoch_verdicts.get(&target.epoch) {
            slot_reasons.extend(epoch_reasons.iter().copied());
        }

        let mut recipient_keys = None;
        let mut founder_identity_idx = None;
        // WS-C (CRY-02): the one sealing rule, under the commitment of the
        // live manifest the migration replaces.
        match member_keys.get(&target.recipient).map(|member_key| {
            (
                member_key,
                crate::identity::sealable_recipient(Some(manifest), member_key),
            )
        }) {
            None => slot_reasons.push(RecoveryMigrationReason::MissingMemberKey),
            Some((_, Err(crate::identity::SealRefusal::LowOrder))) => {
                slot_reasons.push(RecoveryMigrationReason::LowOrderMemberKey);
            }
            Some((_, Err(crate::identity::SealRefusal::NotCommitted))) => {
                slot_reasons.push(RecoveryMigrationReason::UncommittedMemberKey);
            }
            Some((_, Err(crate::identity::SealRefusal::Classical))) => {
                slot_reasons.push(RecoveryMigrationReason::ClassicalMemberKey);
            }
            Some((member_key, Ok(keys))) => {
                recipient_keys = Some(keys);
                if target.recipient == manifest.founder {
                    let matched = founder_identities
                        .iter()
                        .position(|id| id.x25519_public() == member_key.x25519_public);
                    if let Some(idx) = matched {
                        founder_identity_idx = Some(idx);
                    } else {
                        slot_reasons.push(RecoveryMigrationReason::FounderIdentityMismatch);
                    }
                }
            }
        }

        if let Some(keys) = recipient_keys
            && slot_reasons.is_empty()
        {
            safe_slots.push(SafeSlotPlan {
                target,
                recipient_keys: keys,
                founder_identity_idx,
            });
        } else {
            for reason in slot_reasons {
                skipped_issues.push(RecoveryMigrationIssue {
                    epoch: target.epoch,
                    recipient: target.recipient.clone(),
                    reason,
                });
            }
            forced_skipped_bytes.insert((target.epoch, target.recipient), target.audited_bytes);
        }
    }

    skipped_issues.sort();
    TargetClassification {
        safe_slots,
        skipped_issues,
        forced_skipped_bytes,
    }
}

/// For every epoch other than epoch 0 with a safe slot to migrate, verify that
/// the founder holds a usable wrap of its own (either a safe founder target in
/// this run, or an existing accepted founder-signed wrap that opens with a
/// supplied identity to the verified epoch key).
fn check_founder_wraps_for_migration(
    ctx: &SlotCheckContext<'_>,
    safe_slots: &[SafeSlotPlan],
    verified_keys: &BTreeMap<u64, SecretKey>,
    founder_recovery_epochs: &BTreeSet<u64>,
    founder_signed_wraps: &BTreeMap<u64, WrappedKey>,
) -> FounderWrapCheck {
    let mut safe_epochs = BTreeSet::new();
    let mut founder_safe_epochs = BTreeSet::new();
    for slot in safe_slots {
        safe_epochs.insert(slot.target.epoch);
        if slot.target.recipient == ctx.manifest.founder {
            founder_safe_epochs.insert(slot.target.epoch);
        }
    }

    let mut issues = Vec::new();
    let mut verified_founder_wrap_epochs = BTreeSet::new();

    for epoch in safe_epochs {
        if epoch == 0 || founder_safe_epochs.contains(&epoch) {
            continue;
        }
        let Some(verified_key) = verified_keys.get(&epoch) else {
            continue;
        };
        if let Some(wrap) = founder_signed_wraps.get(&epoch) {
            if opens_to_verified_key(ctx.team, wrap, ctx.founder_identities, epoch, verified_key) {
                verified_founder_wrap_epochs.insert(epoch);
            } else {
                issues.push(RecoveryMigrationIssue {
                    epoch,
                    recipient: ctx.manifest.founder.clone(),
                    reason: RecoveryMigrationReason::FounderWrapUnopenable,
                });
            }
        } else if !founder_recovery_epochs.contains(&epoch) {
            issues.push(RecoveryMigrationIssue {
                epoch,
                recipient: ctx.manifest.founder.clone(),
                reason: RecoveryMigrationReason::MissingFounderWrap,
            });
        }
    }

    FounderWrapCheck {
        issues,
        verified_founder_wrap_epochs,
    }
}

/// Every live member listed on `manifest`, always including `manifest.founder`.
pub(super) fn live_members_including_founder(manifest: &TeamManifest) -> BTreeSet<Ss58> {
    let mut members = manifest.members.clone();
    members.insert(manifest.founder.clone());
    members
}

/// Try opening `wrapped` at `epoch` with each identity in `identities` in
/// order (seed first, then mnemonic).
pub(super) fn open_with_any_identity(
    team: &str,
    wrapped: &WrappedKey,
    identities: &[Identity],
    epoch: u64,
) -> Option<SecretKey> {
    for identity in identities {
        if let Ok(key) = unwrap_team_key(team, wrapped, &identity.recipient_secret(), epoch) {
            return Some(key);
        }
    }
    None
}

/// Whether any identity in `identities` opens `wrapped` at `epoch` to
/// `verified_key`, compared in constant time.
pub(super) fn opens_to_verified_key(
    team: &str,
    wrapped: &WrappedKey,
    identities: &[Identity],
    epoch: u64,
    verified_key: &SecretKey,
) -> bool {
    identities.iter().any(|identity| {
        unwrap_team_key(team, wrapped, &identity.recipient_secret(), epoch)
            .is_ok_and(|opened| opened.ct_eq(verified_key))
    })
}

/// Parse `bytes` as an accepted wrap for `(team, epoch, recipient)` under
/// `manifest` signed by `expected_provisioner`.
pub(super) fn parse_accepted_wrap_by(
    bytes: &[u8],
    team: &str,
    epoch: u64,
    recipient: &Ss58,
    manifest: &TeamManifest,
    expected_provisioner: &VerifyingKey,
) -> Option<WrappedKey> {
    let wrapped = decode_stored_wrap(bytes, team, recipient).ok()?;
    (wrapped.matches_slot(team, epoch, recipient)
        && !manifest.retires_wrap(&wrapped)
        && wrapped.provisioner == *expected_provisioner
        && manifest.authorizes_provisioner(&wrapped.provisioner)
        && wrapped.verify())
    .then_some(wrapped)
}

/// Parse `bytes` as an accepted founder-signed wrap for `(team, epoch,
/// recipient)` under `manifest`.
fn parse_accepted_founder_wrap(
    bytes: &[u8],
    team: &str,
    epoch: u64,
    recipient: &Ss58,
    manifest: &TeamManifest,
) -> Option<WrappedKey> {
    parse_accepted_wrap_by(
        bytes,
        team,
        epoch,
        recipient,
        manifest,
        &manifest.founder_key,
    )
}
