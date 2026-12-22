//! Safe founder recovery on rotated teams, pending recovery handover checks,
//! and historical post-recovery wrap detection.
//!
//! When a team has rotated above epoch 0, publishing a recovery manifest retires
//! the previous founder as an accepted provisioner immediately. Because the
//! recovery key `R` is already an accepted provisioner under the live manifest
//! (as the trusted recovery key) and remains one under the published manifest
//! (as the new founder), every wrap replacement and new epoch must be signed by
//! `R`, verified, written, and re-audited strictly BEFORE the recovery manifest
//! is published.
//!
//! # Remaining non-atomic windows
//!
//! Object storage (S3) provides no multi-object transaction across
//! `_memberkeys/`, `_keys/`, `_keycheck/`, `_manifest/`, and local disk:
//!
//! - **Per-slot pre-write read to `PUT` (old epochs).** Each old-epoch wrap
//!   slot is re-read immediately before writing and aborted if it changed from
//!   its audited state (unless it already holds this run's exact bytes or
//!   another acceptable `R`-signed wrap, which for `R`'s own slot must open to
//!   the verified key). A concurrent write landing between that `GET` and the
//!   `PUT` cannot be prevented by S3 alone.
//! - **Pre-publish verification to manifest `PUT`.** Before publishing the
//!   planned recovery manifest, the store re-resolves the roster strictly,
//!   re-audits all wraps above epoch 0, re-reads every relied-on slot, and
//!   confirms the planned manifest elects the new epoch as newest accepted. A
//!   concurrent change on another machine landing between that check and the
//!   manifest `PUT` is checked again immediately after publishing.
//! - **Pending recovery handover finished by `admin roster restore`.** Without
//!   changing `confirmed-roster.json`, `restore` does not hold `R`'s secret
//!   seed or any `--force` skip list. Before publishing an unpublished pending
//!   recovery manifest on a rotated team, `restore` verifies strictly from the
//!   bucket that `R`'s member key is valid, no old-founder wraps remain above
//!   epoch 0, `R` holds wraps at every live epoch above 0 with bytes distinct
//!   from member slots, and the pending manifest elects the newest accepted
//!   epoch (with its key check and every required live member's `R`-signed wrap
//!   present). It refuses if any old-founder wrap remains (including one skipped
//!   by `--force`), and it cannot decrypt `R`'s wraps without `R`'s seed.

use std::collections::{BTreeMap, BTreeSet};

use futures_util::StreamExt as _;
use zeroize::Zeroize as _;

use crate::crypto::{SecretKey, key_check_value};
use crate::domain::Ss58;
use crate::error::{
    FounderRecoveryAbort, MemError, RecoveryMigrationIssue, RecoveryMigrationReason,
};
use crate::identity::RecoveryPublicKey;
use crate::identity::{
    AdminLockGuard, Identity, MemberKey, RecipientKeys, Slot, TeamManifest, WrappedKey,
    decode_stored_wrap, first_provisioned_epoch, is_low_order_x25519, load_member_keys,
    manifest_key, member_key_key, next_free_manifest_version, parse_wrap_slot, publish_member_key,
    read_slot, unwrap_team_key, wrap_keys_above, wrapped_key_key,
};
use crate::oplog::{Signer, VerifyingKey};

use super::blob::{CreateOnly, CreateOutcome, get_in_order_capped};
use super::confirmed_roster::{AdminResolution, ResolvedRoster};
use super::keycheck::{
    PublishedCheck, WriteMode, key_check_epochs, read_key_check, write_key_check,
};
use super::membership::{ClaimResult, EpochClaim};
use super::recovery_migration::{
    live_members_including_founder, open_with_any_identity, opens_to_verified_key,
    parse_accepted_wrap_by,
    verified_replacement::{AuditedSlot, ReadBackFailure, ReplacementSpec, VerifiedReplacement},
};
use super::{Joined, MemoryStore};

/// Maximum distance above the base epoch floor (without any historical or
/// hinted epoch) at which historical-only or hinted wraps are included when
/// guarding founder commands or choosing the next rotation epoch.
///
/// Advancing past a historical or hinted epoch within this window writes zero
/// extra objects (skipped epoch numbers create no objects, and members discover
/// keys by listing their own wraps). Because the cap is fixed once from the
/// non-historical, non-hinted floor, each rotation advances by at most
/// `1_000_000` beyond that floor (plus any consecutive occupied slots). Over
/// `u64::MAX` (`18_446_744_073_709_551_615`), even a `1_000_000`-epoch jump on
/// every rotation would take more than 18 trillion rotations (over 584,000
/// years at one rotation per second), so the `u64` range cannot run out in
/// practice.
pub(super) const MAX_HISTORICAL_EPOCH_DELTA: u64 = 1_000_000;

/// Inputs required by [`MemoryStore::recover_founder`] and
/// [`MemoryStore::recover_founder_with_notice`].
#[derive(Debug)]
pub struct RecoverFounderOptions<'a> {
    /// Identity derived from the recovery seed (`Identity::from_seed`). Its
    /// address and verifying key must match `recovery_signer`.
    pub recovery_identity: &'a Identity,
    /// Candidate identities for this store's author (`author_seed_hex` first,
    /// then legacy `HIPPIUS_MEM_MNEMONIC` when set), used to load and verify
    /// existing epoch keys on a rotated team.
    pub author_identities: &'a [Identity],
    /// Highest epoch the caller knows the team has rotated to out of band.
    pub known_max_epoch: u64,
    /// When `true`, skip old-epoch migration problems after notifying the
    /// caller before any write, while still refusing every non-skippable error
    /// (missing required new-epoch recipients, member-key mismatch, storage,
    /// claim, slot-change, or roster errors).
    pub force: bool,
}

/// Outcome of [`MemoryStore::recover_founder`] (and
/// [`MemoryStore::recover_founder_with_notice`]).
#[derive(Debug, Clone)]
pub struct FounderRecovery {
    /// The newly published manifest naming the recovery identity as founder and
    /// naming the fresh successor recovery key.
    pub manifest: TeamManifest,
    /// Key-migration and new-epoch details when the team had rotated above
    /// epoch 0 before recovery; `None` on an unrotated team.
    pub rotation: Option<FounderRecoveryRotation>,
}

/// Key-migration and new-epoch details of a [`FounderRecovery`] on a rotated
/// team.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FounderRecoveryRotation {
    /// Whether the new founder's member key had to be published by this call.
    pub founder_member_key: Joined,
    /// `(epoch, recipient)` old-epoch wrap slots written as `R`-signed wraps by
    /// this call.
    pub migrated: BTreeSet<(u64, Ss58)>,
    /// Old-epoch migration problems skipped because `force` was enabled.
    pub skipped: Vec<RecoveryMigrationIssue>,
    /// The newly minted epoch above every previously accepted epoch.
    pub new_epoch: u64,
    /// Live members (including the new founder) confirmed to hold an accepted
    /// `R`-signed wrap of `new_epoch`.
    pub wrapped: BTreeSet<Ss58>,
    /// Live members on the roster who did not receive a wrap of `new_epoch`
    /// (they had no usable member key and did not hold a required wrap above
    /// epoch 0, or their key has no ML-KEM-768 part; they still need `join` and
    /// `provision`).
    pub unwrapped_members: BTreeSet<Ss58>,
}

/// Read-only warning reported by [`MemoryStore::inspect_roster`] when this
/// machine's confirmed manifest history includes a founder handover and an
/// earlier, no longer accepted provisioner signed a wrap above the newest
/// currently accepted epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostRecoveryWrapWarning {
    /// Highest historical-only wrap epoch within `1_000_000` epochs above
    /// `newest_accepted_epoch`, if any.
    pub historical_epoch: Option<u64>,
    /// Newest epoch currently accepted under the live manifest (`0` if none
    /// above 0).
    pub newest_accepted_epoch: u64,
    /// Highest historical-only wrap epoch ignored because it exceeded
    /// `newest_accepted_epoch + 1_000_000`, if any.
    pub ignored_huge_epoch: Option<u64>,
}

/// Unconfirmed read-only hint reported when valid bucket manifests suggest an
/// earlier founder whose key signed a wrap above the newest currently accepted
/// epoch, without confirmed handover history on this machine.
///
/// Bucket objects are untrusted: this hint never blocks commands, changes
/// trust, opens wraps, or changes exit codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnconfirmedPostRecoveryWrapHint {
    /// Highest hinted wrap epoch within `1_000_000` epochs above
    /// `newest_accepted_epoch`, if any.
    pub hinted_epoch: Option<u64>,
    /// Newest epoch currently accepted under the live manifest (`0` if none
    /// above 0).
    pub newest_accepted_epoch: u64,
    /// Highest hinted wrap epoch ignored because it exceeded
    /// `newest_accepted_epoch + 1_000_000`, if any.
    pub ignored_huge_epoch: Option<u64>,
}

/// Outcome of checking for unconfirmed predecessor wraps from bucket manifests
/// during read-only inspection (`admin roster show`, `doctor`) or after
/// `admin roster confirm` saves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnconfirmedPostRecoveryHintStatus {
    /// Check succeeded and found no unconfirmed predecessor wraps above the
    /// newest accepted epoch.
    None,
    /// Check succeeded and found at least one unconfirmed predecessor wrap
    /// above the newest accepted epoch.
    Hint(UnconfirmedPostRecoveryWrapHint),
    /// Extra bucket reads for the unconfirmed hint failed; the enclosing
    /// read-only or confirm command still succeeded.
    CheckFailed(String),
}

/// Result of scanning wraps signed by earlier, no longer accepted provisioners
/// from a confirmed manifest chain (or unconfirmed bucket predecessor keys).
pub(super) struct HistoricalWrapScan {
    pub(super) newest_accepted_epoch: u64,
    pub(super) highest_within_cap: Option<u64>,
    pub(super) ignored_huge_epoch: Option<u64>,
}

/// Every listed wrap above epoch 0, and the newest accepted epoch among them.
type PrelistedWraps<'a> = (&'a [(u64, String)], Option<u64>);

/// Inputs to [`MemoryStore::choose_next_epoch`], shared by
/// `next_rotation_epoch` and founder recovery so both enforce the exact same
/// bounded historical and unconfirmed-hint epoch rules.
pub(super) struct NextEpochInput<'a> {
    pub(super) known_max_epoch: u64,
    pub(super) manifest: Option<&'a TeamManifest>,
    pub(super) chain: &'a [TeamManifest],
    pub(super) bucket_valid: &'a [TeamManifest],
    pub(super) prelisted_wraps: Option<PrelistedWraps<'a>>,
    pub(super) known_historical_max: Option<u64>,
    pub(super) retired_already_scanned: bool,
}

/// Result of auditing confirmed-history retired provisioner wraps above the
/// newest accepted epoch (within [`MAX_HISTORICAL_EPOCH_DELTA`] of the base
/// floor) during founder recovery.
#[derive(Default)]
struct HistoricalRecoveryAudit {
    epochs_within_cap: BTreeSet<u64>,
    highest_within_cap: Option<u64>,
    live_members_by_epoch: BTreeMap<u64, BTreeSet<Ss58>>,
}

/// Context passed to [`MemoryStore::plan_rotated_founder_recovery`].
struct RecoveryPlanInput<'a> {
    live: &'a TeamManifest,
    chain: &'a [TeamManifest],
    bucket_valid: &'a [TeamManifest],
    listed_wraps_above_0: Vec<(u64, String)>,
    newest_accepted_above_0: Option<u64>,
    historical: HistoricalRecoveryAudit,
    retired_already_scanned: bool,
}

/// Context passed when recording one fetched wrap slot into [`RecoveryAudit`].
struct AuditSlotContext<'a> {
    live: &'a TeamManifest,
    live_members: &'a BTreeSet<Ss58>,
    recovery_ss58: &'a Ss58,
    recovery_vk: VerifyingKey,
}

/// Unsealed parts assembled before sealing a [`VerifiedFounderRecoveryPlan`].
struct PlannedRecoveryParts<'a> {
    live: &'a TeamManifest,
    planned_manifest: TeamManifest,
    publish_r_member_key: Option<MemberKey>,
    old_plan: OldEpochPlan,
    new_epoch: u64,
    new_recipients: NewEpochRecipients,
}

/// Raw wrap record observed during founder recovery's pre-write audit.
struct AcceptedSlot {
    raw_bytes: Vec<u8>,
    wrapped: WrappedKey,
}

/// One live member's non-`R`-signed wrap slot at an old epoch `> 0`.
struct OldMemberTarget {
    epoch: u64,
    recipient: Ss58,
    audited_bytes: Vec<u8>,
}

/// Output of auditing every `(epoch > 0, recipient)` slot before any write.
struct RecoveryAudit {
    live_accepted_by_epoch: BTreeMap<u64, BTreeSet<Ss58>>,
    member_targets: Vec<OldMemberTarget>,
    kept_member_r_wraps: BTreeMap<(u64, Ss58), Vec<u8>>,
    author_accepted_wraps: BTreeMap<u64, WrappedKey>,
    recovery_slots: BTreeMap<u64, AuditedSlot>,
    recovery_accepted_wraps: BTreeMap<u64, AcceptedSlot>,
}

/// Result of verifying the key for one old epoch `> 0`.
enum EpochKeyCheck {
    Verified(SecretKey),
    Blocked(Vec<RecoveryMigrationReason>),
}

/// One safe old-epoch slot ready for `VerifiedReplacement::seal_and_verify`.
struct PlannedOldSlot {
    epoch: u64,
    recipient: Ss58,
    recipient_keys: RecipientKeys,
    audited_slot: AuditedSlot,
}

/// Classification of old-epoch wrap slots during planning.
struct OldEpochPlan {
    safe_slots: Vec<PlannedOldSlot>,
    verified_keys: BTreeMap<u64, SecretKey>,
    verified_existing_r_wrap_epochs: BTreeSet<u64>,
    kept_member_r_wraps: BTreeMap<(u64, Ss58), Vec<u8>>,
    skipped_issues: Vec<RecoveryMigrationIssue>,
    forced_skipped_slots: BTreeMap<(u64, Ss58), AuditedSlot>,
}

/// Planned recipients for the newly minted epoch.
struct NewEpochRecipients {
    member_recipients: Vec<(Ss58, RecipientKeys)>,
    required_live_members: BTreeSet<Ss58>,
    unwrapped_members: BTreeSet<Ss58>,
}

/// Verified in-memory plan built before any write occurs on a rotated team.
struct VerifiedFounderRecoveryPlan {
    live: TeamManifest,
    planned_manifest: TeamManifest,
    recovery_ss58: Ss58,
    recovery_vk: VerifyingKey,
    recovery_x25519: [u8; 32],
    publish_r_member_key: Option<MemberKey>,
    old_replacements: Vec<VerifiedReplacement>,
    verified_keys: BTreeMap<u64, SecretKey>,
    verified_existing_r_wrap_epochs: BTreeSet<u64>,
    kept_member_r_wraps: BTreeMap<(u64, Ss58), Vec<u8>>,
    skipped_issues: Vec<RecoveryMigrationIssue>,
    forced_skipped_slots: BTreeMap<(u64, Ss58), AuditedSlot>,
    new_epoch: u64,
    new_key: SecretKey,
    r_claim_wrap: VerifiedReplacement,
    new_epoch_member_wraps: Vec<VerifiedReplacement>,
    required_live_members: BTreeSet<Ss58>,
    unwrapped_members: BTreeSet<Ss58>,
}

/// Witness returned once every pre-publish write (steps 6a–6c) has succeeded.
struct ExecutedFounderRecoveryWrites {
    founder_member_key: Joined,
    migrated: BTreeSet<(u64, Ss58)>,
    claim: EpochClaim,
    wrapped: BTreeSet<Ss58>,
}

/// Witness returned once step 7 pre-publish re-verification has passed.
struct PrePublishVerified {
    rechecked_chain: Vec<TeamManifest>,
}

/// Shared context for checking an `R`-signed wrap slot during founder recovery.
struct RecoverySlotContext<'a> {
    team: &'a str,
    live: &'a TeamManifest,
    recovery_ss58: &'a Ss58,
    recovery_vk: VerifyingKey,
    recovery_identity: &'a Identity,
}

impl RecoverySlotContext<'_> {
    fn is_acceptable_r_wrap(
        &self,
        bytes: &[u8],
        epoch: u64,
        recipient: &Ss58,
        verified_key: &SecretKey,
    ) -> bool {
        let Some(wrapped) = parse_accepted_wrap_by(
            bytes,
            self.team,
            epoch,
            recipient,
            self.live,
            &self.recovery_vk,
        ) else {
            return false;
        };
        if recipient == self.recovery_ss58 {
            opens_to_verified_key(
                self.team,
                &wrapped,
                std::slice::from_ref(self.recovery_identity),
                epoch,
                verified_key,
            )
        } else {
            true
        }
    }

    fn is_acceptable_replacement(
        &self,
        bytes: &[u8],
        replacement: &VerifiedReplacement,
        verified_key: &SecretKey,
    ) -> bool {
        if bytes == replacement.replacement_bytes() {
            return true;
        }
        self.is_acceptable_r_wrap(
            bytes,
            replacement.epoch(),
            replacement.recipient(),
            verified_key,
        )
    }
}

impl MemoryStore {
    /// Recovery action: consume `recovery_signer` (matching the live manifest's
    /// trusted recovery key) to become the new founder and name
    /// `fresh_recovery_key` as the next escape hatch.
    ///
    /// On an unrotated team (no accepted wrap above epoch 0 for any recipient
    /// and no locally held key above epoch 0), publishes only the recovery
    /// manifest with no member-key or wrap writes.
    ///
    /// On a rotated team, BEFORE publishing the recovery manifest:
    ///
    /// 1. Audits every epoch above 0 with live-member wraps, verifies candidate
    ///    epoch keys against this author's accepted wraps and/or published key
    ///    checks, and plans `R`-signed wraps for live members whose wraps were
    ///    not signed by `R` and for `R` itself. Refuses with
    ///    [`MemError::FounderRecoveryMigrationBlocked`] (and zero writes) if
    ///    any old-epoch problem is found and `options.force` is `false`.
    /// 2. Always plans a new epoch above every accepted epoch, every locally
    ///    held epoch, `options.known_max_epoch`, and (up to `1_000_000` above
    ///    that base floor) historical/hinted epochs, requiring every live
    ///    member (other than `R`) who holds an accepted wrap at any epoch above
    ///    0 (or a confirmed-history wrap from an earlier unrotated recovery) to
    ///    have a usable member key (`force` never skips this).
    /// 3. Seals and verifies every wrap in memory against BOTH the live
    ///    manifest and the planned recovery manifest, opening wraps addressed
    ///    to `R` with `options.recovery_identity` and comparing in constant
    ///    time.
    /// 4. Writes in strict order (never deleting any wrap): `R`'s member key
    ///    (when missing), old-epoch wraps (`R`'s slots first), then the new
    ///    epoch (`R`'s claim wrap first, key check, member wraps, final claim
    ///    check).
    /// 5. Re-resolves the roster strictly, re-audits wraps, re-reads every
    ///    relied-on slot, confirms BOTH the live manifest and the planned
    ///    manifest elect the new epoch as newest accepted, publishes the exact
    ///    planned manifest, and checks again after publishing.
    ///
    /// # Errors
    ///
    /// - [`MemError::Malformed`] if `fresh_recovery_key` is the identity point
    ///   or `options.recovery_identity` does not match `recovery_signer`.
    /// - [`MemError::ManifestUnavailable`] if no manifest is published.
    /// - [`MemError::Unauthorized`] if `recovery_signer` does not match the
    ///   live manifest's trusted recovery key.
    /// - [`MemError::FounderRecoveryMigrationBlocked`] if old-epoch checks fail
    ///   (including historical wraps from an earlier unrotated recovery) and
    ///   `options.force` is `false`.
    /// - [`MemError::FounderRecoveryRequiredRecipientsUnusable`] or
    ///   [`MemError::MemberKeyMismatch`] if new-epoch recipients or `R`'s
    ///   member key cannot be prepared safely (never skipped by `force`).
    /// - [`MemError::EpochTaken`], [`MemError::RotationClaimUnknown`], or
    ///   [`MemError::FounderRecoveryAborted`] if a write, claim, read-back, or
    ///   pre-publish verification fails before publishing.
    /// - [`MemError::RosterPublishOutcomeUnknown`] or
    ///   [`MemError::RosterPublishedButConfirmationFailed`] if a failure occurs
    ///   after `pending` is saved locally.
    /// - [`MemError::FounderRecoveryPostPublishEpochCheckFailed`] if the
    ///   manifest was published but post-publish verification did not confirm
    ///   the new epoch as newest accepted.
    pub async fn recover_founder<S: Signer>(
        &self,
        recovery_signer: &S,
        fresh_recovery_key: impl Into<RecoveryPublicKey>,
        options: RecoverFounderOptions<'_>,
    ) -> Result<FounderRecovery, MemError> {
        self.recover_founder_with_notice(
            recovery_signer,
            fresh_recovery_key.into(),
            options,
            |_| Ok(()),
        )
        .await
    }

    /// Same as [`recover_founder`](Self::recover_founder), invoking
    /// `before_writes` with every skipped old-epoch issue after in-memory
    /// verification succeeds and strictly BEFORE any bucket write occurs (when
    /// `options.force` is `true` and at least one old-epoch issue was skipped).
    ///
    /// # Errors
    ///
    /// Returns whatever [`recover_founder`](Self::recover_founder) returns, or
    /// any error returned by `before_writes` (aborting with zero writes).
    pub async fn recover_founder_with_notice<S: Signer, F>(
        &self,
        recovery_signer: &S,
        fresh_recovery_key: impl Into<RecoveryPublicKey>,
        options: RecoverFounderOptions<'_>,
        before_writes: F,
    ) -> Result<FounderRecovery, MemError>
    where
        F: FnOnce(&[RecoveryMigrationIssue]) -> Result<(), MemError>,
    {
        let guard = self.acquire_admin_lock_if_configured().await?;
        self.recover_founder_with_notice_inner(
            guard.as_ref(),
            recovery_signer,
            fresh_recovery_key.into(),
            options,
            before_writes,
        )
        .await
    }

    pub(super) async fn recover_founder_with_notice_inner<S: Signer, F>(
        &self,
        guard: Option<&AdminLockGuard>,
        recovery_signer: &S,
        fresh_recovery_key: RecoveryPublicKey,
        options: RecoverFounderOptions<'_>,
        before_writes: F,
    ) -> Result<FounderRecovery, MemError>
    where
        F: FnOnce(&[RecoveryMigrationIssue]) -> Result<(), MemError>,
    {
        let (admin, live) = self
            .validate_founder_recovery_start(
                guard,
                recovery_signer,
                &fresh_recovery_key,
                options.recovery_identity,
            )
            .await?;
        let resolved = admin.resolved;
        let bucket_valid = admin.bucket_valid;

        let Some(plan_input) = self
            .detect_recovery_rotation_state(
                guard,
                &live,
                &resolved.chain,
                &bucket_valid,
                options.known_max_epoch,
            )
            .await?
        else {
            return self
                .publish_unrotated_recovery_manifest(
                    guard,
                    &resolved.chain,
                    live,
                    recovery_signer,
                    fresh_recovery_key,
                )
                .await;
        };

        // Steps 3–5: build and verify the complete in-memory plan before any write.
        let plan = self
            .plan_rotated_founder_recovery(
                plan_input,
                recovery_signer,
                fresh_recovery_key,
                &options,
            )
            .await?;

        if !plan.skipped_issues.is_empty() {
            before_writes(&plan.skipped_issues)?;
        }

        // Step 6: execute ordered, checked writes.
        let writes = self
            .execute_founder_recovery_writes(&plan, options.recovery_identity)
            .await?;

        // Step 7: strict pre-publish re-verification and publish of exact planned manifest.
        let pre_publish = self
            .verify_founder_recovery_before_publish(
                guard,
                &resolved,
                &plan,
                &writes.claim,
                options.recovery_identity,
            )
            .await?;

        self.publish_and_record_manifest_with_guard(
            guard,
            &pre_publish.rechecked_chain,
            &plan.planned_manifest,
        )
        .await?;

        if self.author == plan.recovery_ss58 && writes.claim.epoch > self.current_epoch() {
            self.set_current_epoch(writes.claim.epoch);
        }

        // Step 8: post-publish check that the published manifest still elects the new epoch.
        self.verify_post_publish_elected_epoch(&plan.planned_manifest, writes.claim.epoch)
            .await?;

        Ok(FounderRecovery {
            manifest: plan.planned_manifest,
            rotation: Some(FounderRecoveryRotation {
                founder_member_key: writes.founder_member_key,
                migrated: writes.migrated,
                skipped: plan.skipped_issues,
                new_epoch: writes.claim.epoch,
                wrapped: writes.wrapped,
                unwrapped_members: plan.unwrapped_members,
            }),
        })
    }

    /// Step 2: decide whether the team has rotated above epoch 0 (including
    /// confirmed-history wraps from an earlier unrotated recovery), returning
    /// `Ok(None)` when the team is unrotated.
    async fn detect_recovery_rotation_state<'a>(
        &self,
        guard: Option<&AdminLockGuard>,
        live: &'a TeamManifest,
        chain: &'a [TeamManifest],
        bucket_valid: &'a [TeamManifest],
        known_max_epoch: u64,
    ) -> Result<Option<RecoveryPlanInput<'a>>, MemError> {
        let listed_wraps_above_0 = wrap_keys_above(self.blob.as_ref(), &self.team, 0).await?;
        let newest_accepted_above_0 = if listed_wraps_above_0.is_empty() {
            None
        } else {
            first_provisioned_epoch(
                self.blob.as_ref(),
                &self.team,
                listed_wraps_above_0.clone(),
                Some(live),
                self.founder.as_ref(),
            )
            .await?
        };
        let (historical, retired_already_scanned) = if guard.is_some() {
            self.audit_confirmed_historical_wraps_for_recovery(
                live,
                chain,
                &listed_wraps_above_0,
                newest_accepted_above_0,
                known_max_epoch,
            )
            .await?
        } else {
            (HistoricalRecoveryAudit::default(), false)
        };
        if newest_accepted_above_0.is_none()
            && self.highest_epoch().is_none_or(|e| e == 0)
            && historical.epochs_within_cap.is_empty()
        {
            return Ok(None);
        }
        Ok(Some(RecoveryPlanInput {
            live,
            chain,
            bucket_valid,
            listed_wraps_above_0,
            newest_accepted_above_0,
            historical,
            retired_already_scanned,
        }))
    }

    /// Step 1: validate keys, resolve strictly (keeping valid bucket manifests
    /// from the same scan), and check authorization and identity binding.
    ///
    /// Unlike other guarded founder commands, recovery does not stop on
    /// confirmed historical wraps from an earlier unrotated recovery: recovery
    /// always mints a fresh epoch, so step 2 handles them safely instead.
    async fn validate_founder_recovery_start<S: Signer>(
        &self,
        guard: Option<&AdminLockGuard>,
        recovery_signer: &S,
        fresh_recovery_key: &RecoveryPublicKey,
        recovery_identity: &Identity,
    ) -> Result<(AdminResolution, TeamManifest), MemError> {
        if fresh_recovery_key.sr25519.is_identity_point() {
            return Err(MemError::Malformed(
                "refusing to name the Ristretto identity point as the fresh recovery key: it \
                 authenticates anyone, which would make the escape hatch a standing open door"
                    .to_owned(),
            ));
        }

        let admin = self.resolve_for_admin_op_with_manifests(guard).await?;
        let live = admin
            .resolved
            .tip()
            .cloned()
            .ok_or_else(|| MemError::ManifestUnavailable {
                team: self.team.clone(),
            })?;

        if live.trusted_recovery_key().copied() != Some(recovery_signer.verifying_key()) {
            return Err(MemError::Unauthorized(
                "the provided recovery seed does not match this team's published recovery key"
                    .to_owned(),
            ));
        }

        fresh_recovery_key.require_usable_after(&live)?;
        validate_recovery_identity(recovery_signer, recovery_identity)?;
        Ok((admin, live))
    }

    /// Publish a plain recovery manifest on a team that has never rotated above
    /// epoch 0, keeping the exact existing write set.
    async fn publish_unrotated_recovery_manifest<S: Signer>(
        &self,
        guard: Option<&AdminLockGuard>,
        base_chain: &[TeamManifest],
        live: TeamManifest,
        recovery_signer: &S,
        fresh_recovery_key: RecoveryPublicKey,
    ) -> Result<FounderRecovery, MemError> {
        let version =
            next_free_manifest_version(self.blob.as_ref(), &self.team, Some(live.version)).await?;
        // WS-C: no epoch is minted; the record is carried (or started).
        let epoch_versions = self
            .epoch_record_for_publish(Some(&live), None, version)
            .await?;
        let pq = recovery_pq_fields(&live, &fresh_recovery_key, epoch_versions);
        let manifest = TeamManifest::create_signed_hybrid(
            recovery_signer,
            self.team.clone(),
            live.members,
            version,
            Some(fresh_recovery_key.sr25519),
            pq,
        );
        self.publish_and_record_manifest_with_guard(guard, base_chain, &manifest)
            .await?;
        Ok(FounderRecovery {
            manifest,
            rotation: None,
        })
    }

    /// Steps 3–5: audit old epochs, check `R`'s member key and required
    /// new-epoch recipients, pick `new_epoch`, construct the planned manifest,
    /// and seal + verify every wrap in memory before any write occurs.
    async fn plan_rotated_founder_recovery<S: Signer>(
        &self,
        input: RecoveryPlanInput<'_>,
        recovery_signer: &S,
        fresh_recovery_key: RecoveryPublicKey,
        options: &RecoverFounderOptions<'_>,
    ) -> Result<VerifiedFounderRecoveryPlan, MemError> {
        let live = input.live;
        let recovery_ss58 = recovery_signer.author_ss58();
        let recovery_vk = recovery_signer.verifying_key();

        let member_keys: BTreeMap<Ss58, MemberKey> =
            load_member_keys(self.blob.as_ref(), &self.team)
                .await?
                .into_iter()
                .map(|mk| (mk.ss58.clone(), mk))
                .collect();

        let publish_r_member_key = plan_recovery_member_key(
            &self.team,
            recovery_signer,
            options.recovery_identity,
            &member_keys,
        )?;

        let audit = self
            .audit_old_epochs_for_recovery(
                live,
                &recovery_ss58,
                recovery_vk,
                &input.listed_wraps_above_0,
            )
            .await?;
        let mut old_plan = self
            .classify_old_epochs_for_recovery(live, &audit, &member_keys, recovery_vk, options)
            .await?;
        append_historical_recovery_issues(
            &mut old_plan.skipped_issues,
            &input.historical,
            &recovery_ss58,
        );

        if !options.force && !old_plan.skipped_issues.is_empty() {
            return Err(MemError::FounderRecoveryMigrationBlocked {
                team: self.team.clone(),
                issues: old_plan.skipped_issues,
            });
        }

        let new_recipients = plan_new_epoch_recipients(
            &self.team,
            live,
            &recovery_ss58,
            &member_keys,
            &audit.live_accepted_by_epoch,
            &input.historical.live_members_by_epoch,
        )?;

        let new_epoch = self
            .choose_next_epoch(NextEpochInput {
                // WS-C: above every epoch the signed record lists, which the
                // takeover's own link must introduce its epoch above.
                known_max_epoch: live
                    .highest_recorded_epoch()
                    .map_or(options.known_max_epoch, |recorded| {
                        options.known_max_epoch.max(recorded)
                    }),
                manifest: Some(live),
                chain: input.chain,
                bucket_valid: input.bucket_valid,
                prelisted_wraps: Some((&input.listed_wraps_above_0, input.newest_accepted_above_0)),
                known_historical_max: input.historical.highest_within_cap,
                retired_already_scanned: input.retired_already_scanned,
            })
            .await?;

        let planned_manifest = self
            .build_planned_recovery_manifest(live, recovery_signer, fresh_recovery_key, new_epoch)
            .await?;

        self.seal_verified_recovery_plan(
            PlannedRecoveryParts {
                live,
                planned_manifest,
                publish_r_member_key,
                old_plan,
                new_epoch,
                new_recipients,
            },
            recovery_signer,
            options.recovery_identity,
        )
    }

    /// Seal and verify all old-epoch replacements and new-epoch wraps in memory
    /// against both `live` and `planned_manifest`.
    fn seal_verified_recovery_plan<S: Signer>(
        &self,
        parts: PlannedRecoveryParts<'_>,
        recovery_signer: &S,
        recovery_identity: &Identity,
    ) -> Result<VerifiedFounderRecoveryPlan, MemError> {
        let accepted_manifests = [parts.live, &parts.planned_manifest];
        let old_replacements = self.seal_old_recovery_replacements(
            parts.old_plan.safe_slots,
            &parts.old_plan.verified_keys,
            &accepted_manifests,
            recovery_signer,
            recovery_identity,
        )?;
        let (new_key, r_claim_wrap, new_epoch_member_wraps) = self.seal_new_epoch_recovery_wraps(
            parts.new_epoch,
            parts.new_recipients.member_recipients,
            &accepted_manifests,
            recovery_signer,
            recovery_identity,
        )?;

        Ok(VerifiedFounderRecoveryPlan {
            live: parts.live.clone(),
            planned_manifest: parts.planned_manifest,
            recovery_ss58: recovery_signer.author_ss58(),
            recovery_vk: recovery_signer.verifying_key(),
            recovery_x25519: recovery_identity.x25519_public(),
            publish_r_member_key: parts.publish_r_member_key,
            old_replacements,
            verified_keys: parts.old_plan.verified_keys,
            verified_existing_r_wrap_epochs: parts.old_plan.verified_existing_r_wrap_epochs,
            kept_member_r_wraps: parts.old_plan.kept_member_r_wraps,
            skipped_issues: parts.old_plan.skipped_issues,
            forced_skipped_slots: parts.old_plan.forced_skipped_slots,
            new_epoch: parts.new_epoch,
            new_key,
            r_claim_wrap,
            new_epoch_member_wraps,
            required_live_members: parts.new_recipients.required_live_members,
            unwrapped_members: parts.new_recipients.unwrapped_members,
        })
    }

    async fn build_planned_recovery_manifest<S: Signer>(
        &self,
        live: &TeamManifest,
        recovery_signer: &S,
        fresh_recovery_key: RecoveryPublicKey,
        new_epoch: u64,
    ) -> Result<TeamManifest, MemError> {
        let next_version =
            next_free_manifest_version(self.blob.as_ref(), &self.team, Some(live.version)).await?;
        // WS-C: the takeover introduces `new_epoch` at this version.
        let epoch_versions = self
            .epoch_record_for_publish(Some(live), Some(new_epoch), next_version)
            .await?;
        let planned_manifest = TeamManifest::create_signed_hybrid(
            recovery_signer,
            self.team.clone(),
            live.members.clone(),
            next_version,
            Some(fresh_recovery_key.sr25519),
            recovery_pq_fields(live, &fresh_recovery_key, epoch_versions),
        );
        if !planned_manifest.verify() {
            return Err(MemError::Malformed(format!(
                "planned recovery manifest version {next_version} for team {} failed verification",
                self.team
            )));
        }
        Ok(planned_manifest)
    }

    /// Generate a fresh key for `new_epoch` and seal + verify `R`'s claim wrap
    /// and every member wrap in memory against both manifests.
    fn seal_new_epoch_recovery_wraps<S: Signer>(
        &self,
        new_epoch: u64,
        member_recipients: Vec<(Ss58, RecipientKeys)>,
        accepted_manifests: &[&TeamManifest],
        recovery_signer: &S,
        recovery_identity: &Identity,
    ) -> Result<(SecretKey, VerifiedReplacement, Vec<VerifiedReplacement>), MemError> {
        let recovery_ss58 = recovery_signer.author_ss58();
        let recovery_vk = recovery_signer.verifying_key();
        let new_key = SecretKey::generate();
        let r_claim_wrap = VerifiedReplacement::seal_and_verify(ReplacementSpec {
            team: &self.team,
            epoch: new_epoch,
            recipient: recovery_ss58.clone(),
            recipient_keys: RecipientKeys::of_identity(recovery_identity),
            held_key: &new_key,
            audited_slot: AuditedSlot::Missing,
            expected_provisioner: recovery_vk,
            accepted_manifests,
            expected_founder: self.founder.as_ref(),
            provisioner_signer: recovery_signer,
            open_check_recipient: &recovery_ss58,
            open_check_identity: Some((0, recovery_identity)),
        })?;

        let mut member_wraps = Vec::with_capacity(member_recipients.len());
        for (recipient, recipient_keys) in member_recipients {
            let verified = VerifiedReplacement::seal_and_verify(ReplacementSpec {
                team: &self.team,
                epoch: new_epoch,
                recipient,
                recipient_keys,
                held_key: &new_key,
                audited_slot: AuditedSlot::Missing,
                expected_provisioner: recovery_vk,
                accepted_manifests,
                expected_founder: self.founder.as_ref(),
                provisioner_signer: recovery_signer,
                open_check_recipient: &recovery_ss58,
                open_check_identity: None,
            })?;
            member_wraps.push(verified);
        }

        Ok((new_key, r_claim_wrap, member_wraps))
    }

    /// Audit every `(epoch > 0, recipient)` slot across live members, `R`, and
    /// this store's author using `get_in_order_capped`.
    async fn audit_old_epochs_for_recovery(
        &self,
        live: &TeamManifest,
        recovery_ss58: &Ss58,
        recovery_vk: VerifyingKey,
        listed_wraps_above_0: &[(u64, String)],
    ) -> Result<RecoveryAudit, MemError> {
        let mut candidate_epochs: BTreeSet<u64> = listed_wraps_above_0
            .iter()
            .map(|(epoch, _)| *epoch)
            .collect();
        candidate_epochs.extend(self.held_epochs().into_iter().filter(|&e| e > 0));

        let live_members = live_members_including_founder(live);
        let mut fetch_recipients = live_members.clone();
        fetch_recipients.insert(recovery_ss58.clone());
        fetch_recipients.insert(self.author.clone());

        let mut requests = Vec::with_capacity(candidate_epochs.len() * fetch_recipients.len());
        for epoch in candidate_epochs {
            for recipient in &fetch_recipients {
                let key = wrapped_key_key(&self.team, epoch, recipient.as_str());
                requests.push(((epoch, recipient.clone()), key));
            }
        }

        let mut audit = RecoveryAudit {
            live_accepted_by_epoch: BTreeMap::new(),
            member_targets: Vec::new(),
            kept_member_r_wraps: BTreeMap::new(),
            author_accepted_wraps: BTreeMap::new(),
            recovery_slots: BTreeMap::new(),
            recovery_accepted_wraps: BTreeMap::new(),
        };

        let slot_ctx = AuditSlotContext {
            live,
            live_members: &live_members,
            recovery_ss58,
            recovery_vk,
        };
        // WS-C: wrap objects are read under the wrap cap.
        let mut fetched = std::pin::pin!(get_in_order_capped(
            self.blob.as_ref(),
            requests,
            crate::identity::MAX_WRAP_OBJECT_BYTES
        ));
        while let Some(((epoch, recipient), result)) = fetched.next().await {
            let slot = match result {
                Ok(bytes) => AuditedSlot::Bytes(bytes),
                Err(MemError::NotFound { .. }) => AuditedSlot::Missing,
                Err(MemError::BlobTooLarge { key, cap }) => {
                    tracing::warn!(
                        epoch,
                        object_key = %key,
                        cap,
                        "skipping an oversized wrap slot during founder recovery audit"
                    );
                    AuditedSlot::Oversized
                }
                Err(err) => return Err(err),
            };
            self.record_audited_recovery_slot(&mut audit, &slot_ctx, epoch, recipient, slot);
        }
        Ok(audit)
    }

    fn record_audited_recovery_slot(
        &self,
        audit: &mut RecoveryAudit,
        ctx: &AuditSlotContext<'_>,
        epoch: u64,
        recipient: Ss58,
        slot: AuditedSlot,
    ) {
        if recipient == *ctx.recovery_ss58 {
            audit.recovery_slots.insert(epoch, slot.clone());
        }

        let AuditedSlot::Bytes(bytes) = slot else {
            return;
        };
        let Ok(wrapped) = decode_stored_wrap(&bytes, &self.team, &recipient) else {
            return;
        };
        if !wrapped.matches_slot(&self.team, epoch, &recipient)
            || ctx.live.retires_wrap(&wrapped)
            || !ctx.live.authorizes_provisioner(&wrapped.provisioner)
            || !wrapped.verify()
        {
            return;
        }

        if recipient == self.author {
            audit.author_accepted_wraps.insert(epoch, wrapped.clone());
        }
        if recipient == *ctx.recovery_ss58 {
            audit.recovery_accepted_wraps.insert(
                epoch,
                AcceptedSlot {
                    raw_bytes: bytes.clone(),
                    wrapped: wrapped.clone(),
                },
            );
        }
        if ctx.live_members.contains(&recipient) {
            audit
                .live_accepted_by_epoch
                .entry(epoch)
                .or_default()
                .insert(recipient.clone());
            if recipient != *ctx.recovery_ss58 {
                if wrapped.provisioner == ctx.recovery_vk {
                    audit.kept_member_r_wraps.insert((epoch, recipient), bytes);
                } else {
                    audit.member_targets.push(OldMemberTarget {
                        epoch,
                        recipient,
                        audited_bytes: bytes,
                    });
                }
            }
        }
    }

    /// Verify every old epoch `> 0` that has at least one accepted wrap for a
    /// live member, and classify every planned slot into safe replacements or
    /// blocking issues.
    async fn classify_old_epochs_for_recovery(
        &self,
        live: &TeamManifest,
        audit: &RecoveryAudit,
        member_keys: &BTreeMap<Ss58, MemberKey>,
        recovery_vk: VerifyingKey,
        options: &RecoverFounderOptions<'_>,
    ) -> Result<OldEpochPlan, MemError> {
        let mut plan = OldEpochPlan {
            safe_slots: Vec::new(),
            verified_keys: BTreeMap::new(),
            verified_existing_r_wrap_epochs: BTreeSet::new(),
            kept_member_r_wraps: audit.kept_member_r_wraps.clone(),
            skipped_issues: Vec::new(),
            forced_skipped_slots: BTreeMap::new(),
        };
        let mut epoch_verdicts = BTreeMap::new();

        for &epoch in audit.live_accepted_by_epoch.keys() {
            let existing_r_wrap = audit
                .recovery_accepted_wraps
                .get(&epoch)
                .filter(|slot| slot.wrapped.provisioner == recovery_vk);

            let (verdict, r_wrap_unopenable) = self
                .verify_old_epoch_key(
                    epoch,
                    audit.author_accepted_wraps.get(&epoch),
                    existing_r_wrap.map(|slot| &slot.wrapped),
                    options.author_identities,
                    options.recovery_identity,
                )
                .await?;

            record_recovery_slot_verdict(
                &mut plan,
                epoch,
                &verdict,
                r_wrap_unopenable,
                existing_r_wrap,
                audit.recovery_slots.get(&epoch),
                options.recovery_identity,
            );
            epoch_verdicts.insert(epoch, verdict);
        }

        classify_old_member_targets(
            &mut plan,
            live,
            &audit.member_targets,
            &epoch_verdicts,
            member_keys,
        );
        plan.skipped_issues.sort();
        plan.skipped_issues.dedup();
        Ok(plan)
    }

    /// Verify the key for one old epoch `> 0`, reusing the verification rules of
    /// `recovery_migration`: any contradiction blocks, and at least one trusted
    /// source (an accepted wrap addressed to this author, a matching published
    /// key check, or an existing accepted `R`-signed wrap addressed to `R`) must
    /// positively confirm the key.
    async fn verify_old_epoch_key(
        &self,
        epoch: u64,
        author_wrap: Option<&WrappedKey>,
        existing_r_wrap: Option<&WrappedKey>,
        author_identities: &[Identity],
        recovery_identity: &Identity,
    ) -> Result<(EpochKeyCheck, bool), MemError> {
        let held_key = match self.key_for_epoch(epoch) {
            Ok(key) => Some(key),
            Err(MemError::KeyUnavailable { .. }) => None,
            Err(err) => return Err(err),
        };
        let author_opened = author_wrap
            .and_then(|wrap| open_with_any_identity(&self.team, wrap, author_identities, epoch));
        let recovery_opened = existing_r_wrap.and_then(|wrap| {
            unwrap_team_key(
                &self.team,
                wrap,
                &recovery_identity.recipient_secret(),
                epoch,
            )
            .ok()
        });
        let r_wrap_unopenable = existing_r_wrap.is_some() && recovery_opened.is_none();

        let published_check = read_key_check(self.blob.as_ref(), &self.team, epoch).await?;

        let Some(candidate) = held_key
            .as_ref()
            .or(author_opened.as_ref())
            .or(recovery_opened.as_ref())
        else {
            return Ok((
                EpochKeyCheck::Blocked(vec![RecoveryMigrationReason::MissingHeldKey]),
                r_wrap_unopenable,
            ));
        };

        let mut reasons = Vec::new();
        let mut confirmed = false;

        if held_key.is_some() {
            if let Some(opened) = &author_opened {
                if opened.ct_eq(candidate) {
                    confirmed = true;
                } else {
                    reasons.push(RecoveryMigrationReason::HeldKeyMismatchesAuthorWrap);
                }
            }
            if let Some(opened) = &recovery_opened {
                if opened.ct_eq(candidate) {
                    confirmed = true;
                } else {
                    reasons.push(RecoveryMigrationReason::HeldKeyMismatchesRecoveryWrap);
                }
            }
        } else if author_opened.is_some() {
            confirmed = true;
            if let Some(opened) = &recovery_opened
                && !opened.ct_eq(candidate)
            {
                reasons.push(RecoveryMigrationReason::HeldKeyMismatchesRecoveryWrap);
            }
        } else {
            confirmed = true;
        }

        if let PublishedCheck::Value(check) = published_check {
            if check == key_check_value(candidate, &self.team, epoch) {
                confirmed = true;
            } else {
                reasons.push(RecoveryMigrationReason::HeldKeyMismatchesKeyCheck);
            }
        }

        if !confirmed && reasons.is_empty() {
            reasons.push(RecoveryMigrationReason::HeldKeyUnverified);
        }

        let verdict = if reasons.is_empty() {
            EpochKeyCheck::Verified(copy_secret_key(candidate))
        } else {
            EpochKeyCheck::Blocked(reasons)
        };
        Ok((verdict, r_wrap_unopenable))
    }

    /// Sort safe old-epoch slots (`R`'s own slots first, then `(epoch, recipient)`)
    /// and seal + verify every replacement against both manifests in memory.
    fn seal_old_recovery_replacements<S: Signer>(
        &self,
        mut safe_slots: Vec<PlannedOldSlot>,
        verified_keys: &BTreeMap<u64, SecretKey>,
        accepted_manifests: &[&TeamManifest],
        recovery_signer: &S,
        recovery_identity: &Identity,
    ) -> Result<Vec<VerifiedReplacement>, MemError> {
        let recovery_ss58 = recovery_signer.author_ss58();
        let recovery_vk = recovery_signer.verifying_key();
        safe_slots.sort_by(|left, right| {
            (left.recipient != recovery_ss58, left.epoch, &left.recipient).cmp(&(
                right.recipient != recovery_ss58,
                right.epoch,
                &right.recipient,
            ))
        });

        let mut replacements = Vec::with_capacity(safe_slots.len());
        for slot in safe_slots {
            let held_key = verified_keys
                .get(&slot.epoch)
                .ok_or(MemError::KeyUnavailable { epoch: slot.epoch })?;
            let open_check_identity =
                (slot.recipient == recovery_ss58).then_some((0, recovery_identity));
            let verified = VerifiedReplacement::seal_and_verify(ReplacementSpec {
                team: &self.team,
                epoch: slot.epoch,
                recipient: slot.recipient,
                recipient_keys: slot.recipient_keys,
                held_key,
                audited_slot: slot.audited_slot,
                expected_provisioner: recovery_vk,
                accepted_manifests,
                expected_founder: self.founder.as_ref(),
                provisioner_signer: recovery_signer,
                open_check_recipient: &recovery_ss58,
                open_check_identity,
            })?;
            replacements.push(verified);
        }
        Ok(replacements)
    }

    /// Shared epoch-selection helper used by both `next_rotation_epoch`
    /// (`rotate_key`) and founder recovery.
    ///
    /// Computes `base_floor = max(local_ring, known_max_epoch, newest_accepted)`
    /// strictly WITHOUT any historical or hinted epoch, fixes
    /// `cap = base_floor.saturating_add(MAX_HISTORICAL_EPOCH_DELTA)` ONCE (so
    /// no historical or hinted epoch can raise `cap` in the same call), and
    /// advances `floor` above wraps signed by retired provisioners from
    /// `input.chain` or unconfirmed predecessor founder keys from
    /// `input.bucket_valid` within `cap`. Then selects the first epoch strictly
    /// above `floor` not held by any wrap or key-check object. Any bucket read
    /// failure returns `Err` with zero writes.
    pub(super) async fn choose_next_epoch(
        &self,
        input: NextEpochInput<'_>,
    ) -> Result<u64, MemError> {
        let local = self.highest_epoch().unwrap_or(0).max(input.known_max_epoch);
        let (wraps_above_base, held_wrap_epochs, newest_accepted) =
            if let Some((listed, newest_above_0)) = input.prelisted_wraps {
                let held_epochs: BTreeSet<u64> = listed.iter().map(|(e, _)| *e).collect();
                let base_floor = local.max(newest_above_0.unwrap_or(0));
                let cap = base_floor.saturating_add(MAX_HISTORICAL_EPOCH_DELTA);
                let scan_list: Vec<(u64, String)> = listed
                    .iter()
                    .filter(|(e, _)| *e > base_floor && *e <= cap)
                    .cloned()
                    .collect();
                (scan_list, held_epochs, newest_above_0)
            } else {
                let wraps = wrap_keys_above(self.blob.as_ref(), &self.team, local).await?;
                let held_epochs: BTreeSet<u64> = wraps.iter().map(|(e, _)| *e).collect();
                let newest_above_local = first_provisioned_epoch(
                    self.blob.as_ref(),
                    &self.team,
                    wraps.clone(),
                    input.manifest,
                    self.founder.as_ref(),
                )
                .await?;
                let base_floor = local.max(newest_above_local.unwrap_or(0));
                let cap = base_floor.saturating_add(MAX_HISTORICAL_EPOCH_DELTA);
                let scan_list: Vec<(u64, String)> = wraps
                    .into_iter()
                    .filter(|(e, _)| *e > base_floor && *e <= cap)
                    .collect();
                (scan_list, held_epochs, newest_above_local)
            };

        let base_floor = local.max(newest_accepted.unwrap_or(0));
        let cap = base_floor.saturating_add(MAX_HISTORICAL_EPOCH_DELTA);
        let mut floor = base_floor;

        if let Some(hist) = input.known_historical_max
            && hist <= cap
        {
            floor = floor.max(hist);
        }

        let retired = retired_provisioners_after_handover(input.chain);
        let hinted =
            unconfirmed_predecessor_founder_keys(input.bucket_valid, input.chain, &retired);
        let mut extra_keys = Vec::new();
        if !input.retired_already_scanned {
            extra_keys.extend(retired);
        }
        extra_keys.extend(hinted);

        if !extra_keys.is_empty() && !wraps_above_base.is_empty() {
            // Anchor the cap strictly to `base_floor` (without any historical
            // or hinted epoch) so the limit never moves up in the same call.
            let scan = self
                .scan_retired_wraps_above(
                    wraps_above_base,
                    &extra_keys,
                    base_floor,
                    newest_accepted.unwrap_or(0),
                    input.manifest,
                )
                .await?;
            if let Some(extra_epoch) = scan.highest_within_cap {
                floor = floor.max(extra_epoch);
            }
        }

        let mut held = held_wrap_epochs;
        held.extend(key_check_epochs(self.blob.as_ref(), &self.team).await?);

        let mut candidate = floor;
        loop {
            candidate = candidate.checked_add(1).ok_or_else(|| {
                MemError::Malformed(format!("team {} has no epoch left to rotate to", self.team))
            })?;
            if !held.contains(&candidate) {
                return Ok(candidate);
            }
        }
    }

    /// Step 6: write `R`'s member key (if missing), old-epoch wraps (`R` first),
    /// then claim and distribute the new epoch.
    async fn execute_founder_recovery_writes(
        &self,
        plan: &VerifiedFounderRecoveryPlan,
        recovery_identity: &Identity,
    ) -> Result<ExecutedFounderRecoveryWrites, MemError> {
        // Step 6a: R's member key, when missing.
        let founder_member_key = self.write_recovery_member_key_if_missing(plan).await?;

        // Step 6b: old epochs (R's own wraps first, then members').
        let migrated = self
            .write_old_epoch_recovery_wraps(plan, recovery_identity)
            .await?;

        // Step 6c: new epoch — reuse rotate_key's claim path. WS-C: no
        // announced link, since recovery claims before it publishes the
        // manifest recording the epoch, so any object in the slot stops it.
        let claim = match self
            .claim_rotation_epoch(plan.new_epoch, plan.r_claim_wrap.to_sealed_wrap(), None)
            .await?
        {
            ClaimResult::Claimed(claim) => claim,
            ClaimResult::EpochTaken => {
                return Err(MemError::EpochTaken {
                    team: self.team.clone(),
                    epoch: plan.new_epoch,
                });
            }
            ClaimResult::Unknown(source) => {
                return Err(MemError::RotationClaimUnknown {
                    team: self.team.clone(),
                    epoch: plan.new_epoch,
                    source: Box::new(source),
                });
            }
        };

        // Add the new key to this store's ring ONLY when this store's author IS
        // the recovery identity `R` (which just claimed `new_epoch`). A store
        // running as another author (an existing member or a non-member
        // operator) never receives the new key in its local ring here.
        if self.author == plan.recovery_ss58 {
            self.add_epoch_key(claim.epoch, copy_secret_key(&plan.new_key));
        }

        self.publish_recovery_new_epoch_key_check(claim.epoch, &plan.new_key)
            .await?;

        let mut wrapped = self
            .write_recovery_new_epoch_member_wraps(claim.epoch, &plan.new_epoch_member_wraps)
            .await?;

        for required in &plan.required_live_members {
            if !wrapped.contains(required) {
                return Err(MemError::FounderRecoveryAborted {
                    team: self.team.clone(),
                    reason: FounderRecoveryAbort::NewEpochRecipientNotConfirmed {
                        epoch: claim.epoch,
                        recipient: required.clone(),
                    },
                });
            }
        }

        // Final check: R's claim slot must remain byte-identical.
        let claim_ok = matches!(
            read_slot(self.blob.as_ref(), &claim.founder_key).await?,
            Slot::Bytes(stored) if stored == claim.founder_bytes
        );
        if !claim_ok {
            return Err(MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: FounderRecoveryAbort::NewEpochClaimChanged { epoch: claim.epoch },
            });
        }
        wrapped.insert(plan.recovery_ss58.clone());

        Ok(ExecutedFounderRecoveryWrites {
            founder_member_key,
            migrated,
            claim,
            wrapped,
        })
    }

    /// Step 6a: publish `R`'s member key if missing, refusing if a different
    /// verified key appeared, and read back exact bytes.
    async fn write_recovery_member_key_if_missing(
        &self,
        plan: &VerifiedFounderRecoveryPlan,
    ) -> Result<Joined, MemError> {
        let Some(member_key) = &plan.publish_r_member_key else {
            return Ok(Joined::Already);
        };
        let key = member_key_key(&self.team, plan.recovery_ss58.as_str());
        if let Slot::Bytes(existing_raw) = read_slot(self.blob.as_ref(), &key).await?
            && let Ok(existing) = serde_json::from_slice::<MemberKey>(&existing_raw)
            && existing.ss58 == plan.recovery_ss58
            && existing.verify()
        {
            if existing.x25519_public != plan.recovery_x25519 {
                return Err(MemError::MemberKeyMismatch {
                    team: self.team.clone(),
                    member: plan.recovery_ss58.as_str().to_owned(),
                });
            }
            // Same x25519 key: already joined, unless the stored record lacks
            // the ML-KEM key the planned one adds (a pre-hybrid record), which
            // is replaced below.
            if existing.mlkem768_public == member_key.mlkem768_public {
                return Ok(Joined::Already);
            }
        }

        let expected_bytes = serde_json::to_vec(member_key)?;
        publish_member_key(self.blob.as_ref(), &self.team, member_key).await?;
        let read_back_ok = matches!(
            read_slot(self.blob.as_ref(), &key).await?,
            Slot::Bytes(stored) if stored == expected_bytes
        );
        if !read_back_ok {
            return Err(MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: FounderRecoveryAbort::MemberKeyReadBackMismatch {
                    member: plan.recovery_ss58.clone(),
                },
            });
        }
        Ok(Joined::Now)
    }

    /// Step 6b: write each verified old-epoch replacement (`R`'s slots first),
    /// checking each slot immediately before writing and reading back after.
    async fn write_old_epoch_recovery_wraps(
        &self,
        plan: &VerifiedFounderRecoveryPlan,
        recovery_identity: &Identity,
    ) -> Result<BTreeSet<(u64, Ss58)>, MemError> {
        let check_ctx = RecoverySlotContext {
            team: &self.team,
            live: &plan.live,
            recovery_ss58: &plan.recovery_ss58,
            recovery_vk: plan.recovery_vk,
            recovery_identity,
        };
        let mut migrated = BTreeSet::new();
        for replacement in &plan.old_replacements {
            let held_key =
                plan.verified_keys
                    .get(&replacement.epoch())
                    .ok_or(MemError::KeyUnavailable {
                        epoch: replacement.epoch(),
                    })?;
            if self
                .write_one_old_epoch_replacement(&check_ctx, replacement, held_key)
                .await?
            {
                migrated.insert((replacement.epoch(), replacement.recipient().clone()));
            }
        }
        Ok(migrated)
    }

    /// Write and verify one old-epoch replacement slot, returning `true` when
    /// this call wrote the slot or `false` when it already held an acceptable
    /// `R`-signed wrap.
    async fn write_one_old_epoch_replacement(
        &self,
        check_ctx: &RecoverySlotContext<'_>,
        replacement: &VerifiedReplacement,
        held_key: &SecretKey,
    ) -> Result<bool, MemError> {
        let use_create_only = match (
            read_slot(self.blob.as_ref(), replacement.object_key()).await?,
            replacement.audited_slot(),
        ) {
            (Slot::Bytes(current), _)
                if check_ctx.is_acceptable_replacement(&current, replacement, held_key) =>
            {
                return Ok(false);
            }
            (Slot::Missing, AuditedSlot::Missing) => true,
            (Slot::Bytes(current), AuditedSlot::Bytes(expected)) if current == *expected => false,
            (Slot::Oversized { .. }, AuditedSlot::Oversized) => false,
            _ => {
                return Err(MemError::FounderRecoveryAborted {
                    team: self.team.clone(),
                    reason: FounderRecoveryAbort::SlotChangedBeforeWrite {
                        epoch: replacement.epoch(),
                        recipient: replacement.recipient().clone(),
                    },
                });
            }
        };

        let already_existed = if use_create_only {
            matches!(
                self.blob
                    .put_if_absent(
                        replacement.object_key(),
                        replacement.replacement_bytes().to_vec(),
                    )
                    .await?,
                CreateOutcome::AlreadyExists
            )
        } else {
            self.blob
                .put(
                    replacement.object_key(),
                    replacement.replacement_bytes().to_vec(),
                )
                .await?;
            false
        };

        let read_back = self.read_back_old_epoch_slot(replacement).await?;

        if already_existed {
            if !check_ctx.is_acceptable_replacement(&read_back, replacement, held_key) {
                return Err(MemError::FounderRecoveryAborted {
                    team: self.team.clone(),
                    reason: FounderRecoveryAbort::SlotChangedBeforeWrite {
                        epoch: replacement.epoch(),
                        recipient: replacement.recipient().clone(),
                    },
                });
            }
            return Ok(false);
        }

        replacement
            .verify_read_back_bytes(
                &self.team,
                &read_back,
                held_key,
                std::slice::from_ref(check_ctx.recovery_identity),
            )
            .map_err(|failure| MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: match failure {
                    ReadBackFailure::BytesMismatch => FounderRecoveryAbort::ReadBackMismatch {
                        epoch: replacement.epoch(),
                        recipient: replacement.recipient().clone(),
                    },
                    ReadBackFailure::OpenFailed => {
                        FounderRecoveryAbort::ReadBackRecoveryOpenFailed {
                            epoch: replacement.epoch(),
                            recipient: replacement.recipient().clone(),
                        }
                    }
                },
            })?;
        Ok(true)
    }

    async fn read_back_old_epoch_slot(
        &self,
        replacement: &VerifiedReplacement,
    ) -> Result<Vec<u8>, MemError> {
        match read_slot(self.blob.as_ref(), replacement.object_key()).await? {
            Slot::Bytes(bytes) => Ok(bytes),
            Slot::Missing => Err(MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: FounderRecoveryAbort::ReadBackMissing {
                    epoch: replacement.epoch(),
                    recipient: replacement.recipient().clone(),
                },
            }),
            Slot::Oversized { .. } => Err(MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: FounderRecoveryAbort::ReadBackMismatch {
                    epoch: replacement.epoch(),
                    recipient: replacement.recipient().clone(),
                },
            }),
        }
    }

    /// Publish the new epoch's key check during founder recovery. Any refused,
    /// unusable, mismatched, or failed key check is an error because the
    /// recovery manifest has not been published yet.
    async fn publish_recovery_new_epoch_key_check(
        &self,
        epoch: u64,
        key: &SecretKey,
    ) -> Result<(), MemError> {
        let ours = key_check_value(key, &self.team, epoch);
        let blob = self.blob.as_ref();

        match read_key_check(blob, &self.team, epoch).await? {
            PublishedCheck::Value(found) if found == ours => return Ok(()),
            PublishedCheck::Value(_) | PublishedCheck::Unusable => {
                return Err(MemError::FounderRecoveryAborted {
                    team: self.team.clone(),
                    reason: FounderRecoveryAbort::NewEpochKeyCheckRefused { epoch },
                });
            }
            PublishedCheck::Absent => {}
        }

        let write_mode = match self.create_only().await {
            CreateOnly::Enforced => WriteMode::CreateOnly,
            CreateOnly::NotEnforced => WriteMode::Replace,
        };
        let _ = write_key_check(blob, &self.team, epoch, key, write_mode).await?;

        if read_key_check(blob, &self.team, epoch).await? != PublishedCheck::Value(ours) {
            return Err(MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: FounderRecoveryAbort::NewEpochKeyCheckRefused { epoch },
            });
        }
        Ok(())
    }

    /// Write each planned member wrap for `new_epoch` without overwriting any
    /// existing object and require every slot to read back with this run's
    /// exact bytes.
    async fn write_recovery_new_epoch_member_wraps(
        &self,
        epoch: u64,
        member_wraps: &[VerifiedReplacement],
    ) -> Result<BTreeSet<Ss58>, MemError> {
        let mut confirmed = BTreeSet::new();
        for wrap in member_wraps {
            match read_slot(self.blob.as_ref(), wrap.object_key()).await? {
                Slot::Bytes(current) if current == wrap.replacement_bytes() => {
                    confirmed.insert(wrap.recipient().clone());
                    continue;
                }
                Slot::Missing => {
                    let _ = self
                        .blob
                        .put_if_absent(wrap.object_key(), wrap.replacement_bytes().to_vec())
                        .await?;
                }
                Slot::Bytes(_) | Slot::Oversized { .. } => {
                    return Err(MemError::FounderRecoveryAborted {
                        team: self.team.clone(),
                        reason: FounderRecoveryAbort::NewEpochRecipientNotConfirmed {
                            epoch,
                            recipient: wrap.recipient().clone(),
                        },
                    });
                }
            }

            let ok = matches!(
                read_slot(self.blob.as_ref(), wrap.object_key()).await?,
                Slot::Bytes(stored) if stored == wrap.replacement_bytes()
            );
            if !ok {
                return Err(MemError::FounderRecoveryAborted {
                    team: self.team.clone(),
                    reason: FounderRecoveryAbort::NewEpochRecipientNotConfirmed {
                        epoch,
                        recipient: wrap.recipient().clone(),
                    },
                });
            }
            confirmed.insert(wrap.recipient().clone());
        }
        Ok(confirmed)
    }

    /// Step 7: re-resolve the roster strictly, re-audit all epochs `> 0`,
    /// re-read every relied-on slot, and check that BOTH `plan.live` and
    /// `plan.planned_manifest` elect `claim.epoch` as the newest accepted epoch.
    async fn verify_founder_recovery_before_publish(
        &self,
        guard: Option<&AdminLockGuard>,
        initial_resolved: &ResolvedRoster,
        plan: &VerifiedFounderRecoveryPlan,
        claim: &EpochClaim,
        recovery_identity: &Identity,
    ) -> Result<PrePublishVerified, MemError> {
        let rechecked = self
            .resolve_for_admin_op_with_manifests(guard)
            .await?
            .resolved;
        if rechecked.chain != initial_resolved.chain || rechecked.tip() != Some(&plan.live) {
            return Err(MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: FounderRecoveryAbort::ManifestChanged {
                    expected_version: plan.live.version,
                    actual_version: rechecked.tip().map(|m| m.version),
                },
            });
        }

        let target_manifest_key = manifest_key(&self.team, plan.planned_manifest.version);
        if !matches!(
            read_slot(self.blob.as_ref(), &target_manifest_key).await?,
            Slot::Missing
        ) {
            return Err(MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: FounderRecoveryAbort::ManifestChanged {
                    expected_version: plan.live.version,
                    actual_version: Some(plan.planned_manifest.version),
                },
            });
        }

        let post_wraps = wrap_keys_above(self.blob.as_ref(), &self.team, 0).await?;
        self.verify_post_write_audit(plan, &post_wraps, recovery_identity)
            .await?;
        self.verify_relied_slots_before_publish(plan, claim, recovery_identity)
            .await?;

        let live_elected = first_provisioned_epoch(
            self.blob.as_ref(),
            &self.team,
            post_wraps.clone(),
            Some(&plan.live),
            self.founder.as_ref(),
        )
        .await?;
        if live_elected != Some(claim.epoch) {
            return Err(MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: FounderRecoveryAbort::LiveManifestEpochMismatch {
                    expected_epoch: claim.epoch,
                    elected_epoch: live_elected,
                },
            });
        }

        let elected = first_provisioned_epoch(
            self.blob.as_ref(),
            &self.team,
            post_wraps,
            Some(&plan.planned_manifest),
            Some(&plan.planned_manifest.founder),
        )
        .await?;
        if elected != Some(claim.epoch) {
            return Err(MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: FounderRecoveryAbort::PlannedManifestEpochMismatch {
                    expected_epoch: claim.epoch,
                    elected_epoch: elected,
                },
            });
        }

        Ok(PrePublishVerified {
            rechecked_chain: rechecked.chain,
        })
    }

    /// Re-audit all wraps above epoch 0 before publishing: no accepted wrap
    /// that needs migration may remain except the exact forced-skipped slots
    /// with unchanged bytes/state.
    async fn verify_post_write_audit(
        &self,
        plan: &VerifiedFounderRecoveryPlan,
        post_wraps: &[(u64, String)],
        recovery_identity: &Identity,
    ) -> Result<(), MemError> {
        let post_audit = self
            .audit_old_epochs_for_recovery(
                &plan.live,
                &plan.recovery_ss58,
                plan.recovery_vk,
                post_wraps,
            )
            .await?;

        for target in &post_audit.member_targets {
            let allowed = plan
                .forced_skipped_slots
                .get(&(target.epoch, target.recipient.clone()))
                .is_some_and(|expected| matches!(expected, AuditedSlot::Bytes(b) if *b == target.audited_bytes));
            if !allowed {
                return Err(MemError::FounderRecoveryAborted {
                    team: self.team.clone(),
                    reason: FounderRecoveryAbort::UnexpectedSlotBeforePublish {
                        epoch: target.epoch,
                        recipient: target.recipient.clone(),
                    },
                });
            }
        }

        for &epoch in post_audit.live_accepted_by_epoch.keys() {
            if let Some(expected_slot) = plan
                .forced_skipped_slots
                .get(&(epoch, plan.recovery_ss58.clone()))
            {
                let current_slot = post_audit
                    .recovery_slots
                    .get(&epoch)
                    .cloned()
                    .unwrap_or(AuditedSlot::Missing);
                if current_slot != *expected_slot {
                    return Err(MemError::FounderRecoveryAborted {
                        team: self.team.clone(),
                        reason: FounderRecoveryAbort::UnexpectedSlotBeforePublish {
                            epoch,
                            recipient: plan.recovery_ss58.clone(),
                        },
                    });
                }
                continue;
            }
            let r_valid = post_audit
                .recovery_accepted_wraps
                .get(&epoch)
                .is_some_and(|slot| {
                    slot.wrapped.provisioner == plan.recovery_vk
                        && unwrap_team_key(
                            &self.team,
                            &slot.wrapped,
                            &recovery_identity.recipient_secret(),
                            epoch,
                        )
                        .is_ok()
                });
            if !r_valid {
                return Err(MemError::FounderRecoveryAborted {
                    team: self.team.clone(),
                    reason: FounderRecoveryAbort::UnexpectedSlotBeforePublish {
                        epoch,
                        recipient: plan.recovery_ss58.clone(),
                    },
                });
            }
        }

        // Also ensure every forced-skipped slot still matches its audited state.
        for ((epoch, recipient), expected_slot) in &plan.forced_skipped_slots {
            let key = wrapped_key_key(&self.team, *epoch, recipient.as_str());
            let current = match read_slot(self.blob.as_ref(), &key).await? {
                Slot::Missing => AuditedSlot::Missing,
                Slot::Bytes(bytes) => AuditedSlot::Bytes(bytes),
                Slot::Oversized { .. } => AuditedSlot::Oversized,
            };
            if current != *expected_slot {
                return Err(MemError::FounderRecoveryAborted {
                    team: self.team.clone(),
                    reason: FounderRecoveryAbort::UnexpectedSlotBeforePublish {
                        epoch: *epoch,
                        recipient: recipient.clone(),
                    },
                });
            }
        }

        Ok(())
    }

    /// Re-read every slot this recovery relies on before publishing: `R`'s
    /// member key, every old replacement, every kept `R`-signed wrap, and the
    /// new epoch's claim wrap, key check, and member wraps.
    async fn verify_relied_slots_before_publish(
        &self,
        plan: &VerifiedFounderRecoveryPlan,
        claim: &EpochClaim,
        recovery_identity: &Identity,
    ) -> Result<(), MemError> {
        self.verify_relied_old_slots_before_publish(plan, recovery_identity)
            .await?;
        self.verify_relied_new_epoch_slots_before_publish(plan, claim)
            .await
    }

    async fn verify_relied_old_slots_before_publish(
        &self,
        plan: &VerifiedFounderRecoveryPlan,
        recovery_identity: &Identity,
    ) -> Result<(), MemError> {
        self.verify_recovery_member_key_present(plan).await?;

        let check_ctx = RecoverySlotContext {
            team: &self.team,
            live: &plan.live,
            recovery_ss58: &plan.recovery_ss58,
            recovery_vk: plan.recovery_vk,
            recovery_identity,
        };

        for replacement in &plan.old_replacements {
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
                return Err(MemError::FounderRecoveryAborted {
                    team: self.team.clone(),
                    reason: FounderRecoveryAbort::ReliedSlotInvalidBeforePublish {
                        epoch: replacement.epoch(),
                        recipient: replacement.recipient().clone(),
                    },
                });
            }
        }

        for &epoch in &plan.verified_existing_r_wrap_epochs {
            let held_key = plan
                .verified_keys
                .get(&epoch)
                .ok_or(MemError::KeyUnavailable { epoch })?;
            let r_key = wrapped_key_key(&self.team, epoch, plan.recovery_ss58.as_str());
            let valid = matches!(
                read_slot(self.blob.as_ref(), &r_key).await?,
                Slot::Bytes(current)
                    if check_ctx.is_acceptable_r_wrap(
                        &current,
                        epoch,
                        &plan.recovery_ss58,
                        held_key,
                    )
            );
            if !valid {
                return Err(MemError::FounderRecoveryAborted {
                    team: self.team.clone(),
                    reason: FounderRecoveryAbort::ReliedSlotInvalidBeforePublish {
                        epoch,
                        recipient: plan.recovery_ss58.clone(),
                    },
                });
            }
        }

        for (epoch, recipient) in plan.kept_member_r_wraps.keys() {
            let slot_key = wrapped_key_key(&self.team, *epoch, recipient.as_str());
            let valid = matches!(
                read_slot(self.blob.as_ref(), &slot_key).await?,
                Slot::Bytes(current)
                    if parse_accepted_wrap_by(
                        &current,
                        &self.team,
                        *epoch,
                        recipient,
                        &plan.live,
                        &plan.recovery_vk,
                    )
                    .is_some()
            );
            if !valid {
                return Err(MemError::FounderRecoveryAborted {
                    team: self.team.clone(),
                    reason: FounderRecoveryAbort::ReliedSlotInvalidBeforePublish {
                        epoch: *epoch,
                        recipient: recipient.clone(),
                    },
                });
            }
        }

        Ok(())
    }

    async fn verify_recovery_member_key_present(
        &self,
        plan: &VerifiedFounderRecoveryPlan,
    ) -> Result<(), MemError> {
        let mk_key = member_key_key(&self.team, plan.recovery_ss58.as_str());
        let mk_ok = matches!(
            read_slot(self.blob.as_ref(), &mk_key).await?,
            Slot::Bytes(raw)
                if serde_json::from_slice::<MemberKey>(&raw).is_ok_and(|mk| {
                    mk.ss58 == plan.recovery_ss58
                        && mk.x25519_public == plan.recovery_x25519
                        && mk.verify()
                })
        );
        if !mk_ok {
            return Err(MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: FounderRecoveryAbort::MemberKeyReadBackMismatch {
                    member: plan.recovery_ss58.clone(),
                },
            });
        }
        Ok(())
    }

    async fn verify_relied_new_epoch_slots_before_publish(
        &self,
        plan: &VerifiedFounderRecoveryPlan,
        claim: &EpochClaim,
    ) -> Result<(), MemError> {
        let claim_ok = matches!(
            read_slot(self.blob.as_ref(), &claim.founder_key).await?,
            Slot::Bytes(stored) if stored == claim.founder_bytes
        );
        if !claim_ok {
            return Err(MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: FounderRecoveryAbort::NewEpochClaimChanged { epoch: claim.epoch },
            });
        }

        let expected_check = key_check_value(&plan.new_key, &self.team, claim.epoch);
        if read_key_check(self.blob.as_ref(), &self.team, claim.epoch).await?
            != PublishedCheck::Value(expected_check)
        {
            return Err(MemError::FounderRecoveryAborted {
                team: self.team.clone(),
                reason: FounderRecoveryAbort::NewEpochKeyCheckRefused { epoch: claim.epoch },
            });
        }

        for wrap in &plan.new_epoch_member_wraps {
            let valid = matches!(
                read_slot(self.blob.as_ref(), wrap.object_key()).await?,
                Slot::Bytes(stored) if stored == wrap.replacement_bytes()
            );
            if !valid {
                return Err(MemError::FounderRecoveryAborted {
                    team: self.team.clone(),
                    reason: FounderRecoveryAbort::NewEpochRecipientNotConfirmed {
                        epoch: claim.epoch,
                        recipient: wrap.recipient().clone(),
                    },
                });
            }
        }

        Ok(())
    }

    /// Step 8: verify after publishing that `published` still elects
    /// `expected_epoch` as the newest accepted epoch.
    pub(super) async fn verify_post_publish_elected_epoch(
        &self,
        published: &TeamManifest,
        expected_epoch: u64,
    ) -> Result<(), MemError> {
        let check_result = async {
            let wraps = wrap_keys_above(self.blob.as_ref(), &self.team, 0).await?;
            first_provisioned_epoch(
                self.blob.as_ref(),
                &self.team,
                wraps,
                Some(published),
                Some(&published.founder),
            )
            .await
        }
        .await;

        match check_result {
            Ok(Some(elected)) if elected == expected_epoch => Ok(()),
            Ok(other) => Err(MemError::FounderRecoveryPostPublishEpochCheckFailed {
                team: self.team.clone(),
                version: published.version,
                expected_epoch,
                detail: format!("newest accepted epoch under the published manifest is {other:?}"),
            }),
            Err(err) => Err(MemError::FounderRecoveryPostPublishEpochCheckFailed {
                team: self.team.clone(),
                version: published.version,
                expected_epoch,
                detail: format!("could not verify the newest accepted epoch: {err}"),
            }),
        }
    }

    /// Verify bucket prerequisites before `admin roster restore` publishes an
    /// unpublished `pending` recovery handover manifest (`base_tip -> pending`).
    ///
    /// Returns `Ok(None)` when the team has not rotated above epoch 0 under
    /// `base_tip`, or `Ok(Some(new_epoch))` when all bucket-verifiable checks
    /// pass on a rotated team. Refuses with [`MemError::RosterRestoreRefused`]
    /// if any check fails or any unmigrated old-founder wrap remains (including
    /// slots skipped by `--force`, which `confirmed-roster.json` does not
    /// record).
    pub(super) async fn verify_pending_recovery_handover_for_restore(
        &self,
        base_tip: &TeamManifest,
        pending: &TeamManifest,
    ) -> Result<Option<u64>, MemError> {
        let wraps = wrap_keys_above(self.blob.as_ref(), &self.team, 0).await?;
        let newest_under_base = if wraps.is_empty() {
            None
        } else {
            first_provisioned_epoch(
                self.blob.as_ref(),
                &self.team,
                wraps.clone(),
                Some(base_tip),
                self.founder.as_ref(),
            )
            .await?
        };
        let Some(new_epoch) = newest_under_base else {
            return Ok(None);
        };

        let newest_under_pending = first_provisioned_epoch(
            self.blob.as_ref(),
            &self.team,
            wraps.clone(),
            Some(pending),
            Some(&pending.founder),
        )
        .await?;
        if newest_under_pending != Some(new_epoch) {
            return Err(MemError::RosterRestoreRefused {
                team: self.team.clone(),
                detail: format!(
                    "pending recovery manifest version {} would elect epoch \
                     {newest_under_pending:?} instead of the newest accepted epoch {new_epoch} \
                     under version {}; refusing to publish without verified recovery wraps",
                    pending.version, base_tip.version
                ),
            });
        }

        let member_keys: BTreeMap<Ss58, MemberKey> =
            load_member_keys(self.blob.as_ref(), &self.team)
                .await?
                .into_iter()
                .map(|mk| (mk.ss58.clone(), mk))
                .collect();
        let r_has_key = member_keys
            .get(&pending.founder)
            .is_some_and(|mk| !is_low_order_x25519(&mk.x25519_public));
        if !r_has_key {
            return Err(MemError::RosterRestoreRefused {
                team: self.team.clone(),
                detail: format!(
                    "new founder {} has no valid published member key; refusing to publish \
                     pending recovery manifest version {}",
                    pending.founder.as_str(),
                    pending.version
                ),
            });
        }

        if !matches!(
            read_key_check(self.blob.as_ref(), &self.team, new_epoch).await?,
            PublishedCheck::Value(_)
        ) {
            return Err(MemError::RosterRestoreRefused {
                team: self.team.clone(),
                detail: format!(
                    "new epoch {new_epoch} has no usable published key check; refusing to publish \
                     pending recovery manifest version {}",
                    pending.version
                ),
            });
        }

        self.verify_pending_recovery_wraps(base_tip, pending, new_epoch, &wraps, &member_keys)
            .await?;

        Ok(Some(new_epoch))
    }

    /// Audit every `(epoch > 0, live_member ∪ {R})` wrap slot for an unpublished
    /// pending recovery handover during `admin roster restore`.
    async fn verify_pending_recovery_wraps(
        &self,
        base_tip: &TeamManifest,
        pending: &TeamManifest,
        new_epoch: u64,
        wraps: &[(u64, String)],
        member_keys: &BTreeMap<Ss58, MemberKey>,
    ) -> Result<(), MemError> {
        let audit = self
            .audit_old_epochs_for_recovery(base_tip, &pending.founder, pending.founder_key, wraps)
            .await?;

        if !audit.member_targets.is_empty() {
            return Err(MemError::RosterRestoreRefused {
                team: self.team.clone(),
                detail: format!(
                    "pending recovery manifest version {} still has {} wrap(s) signed by the \
                     previous founder above epoch 0; without changing `confirmed-roster.json`, \
                     `restore` cannot distinguish late or modified wraps from `--force` skips. {}",
                    pending.version,
                    audit.member_targets.len(),
                    format_unfinished_forced_recovery_steps(pending.version, &pending.founder),
                ),
            });
        }

        let Some(r_new_wrap) = audit
            .recovery_accepted_wraps
            .get(&new_epoch)
            .filter(|slot| slot.wrapped.provisioner == pending.founder_key)
        else {
            return Err(MemError::RosterRestoreRefused {
                team: self.team.clone(),
                detail: format!(
                    "new founder {} has no accepted self-signed wrap at new epoch {new_epoch}",
                    pending.founder.as_str()
                ),
            });
        };

        // Every old epoch with any accepted live-member wrap must also have an
        // accepted wrap for R whose bytes differ from other members' wraps at
        // that epoch.
        for &epoch in audit.live_accepted_by_epoch.keys() {
            let Some(r_slot) = audit
                .recovery_accepted_wraps
                .get(&epoch)
                .filter(|slot| slot.wrapped.provisioner == pending.founder_key)
            else {
                return Err(MemError::RosterRestoreRefused {
                    team: self.team.clone(),
                    detail: format!(
                        "new founder {} has no accepted self-signed wrap at epoch {epoch}. {}",
                        pending.founder.as_str(),
                        format_unfinished_forced_recovery_steps(pending.version, &pending.founder),
                    ),
                });
            };
            let duplicated_member_slot = audit
                .kept_member_r_wraps
                .iter()
                .any(|((ep, _), bytes)| *ep == epoch && bytes == &r_slot.raw_bytes);
            if duplicated_member_slot {
                return Err(MemError::RosterRestoreRefused {
                    team: self.team.clone(),
                    detail: format!(
                        "new founder wrap at epoch {epoch} duplicates another member's wrap bytes"
                    ),
                });
            }
        }

        self.verify_pending_recovery_new_epoch_holders(
            pending,
            new_epoch,
            &audit,
            r_new_wrap,
            member_keys,
        )
    }

    /// Check that every live member (other than `pending.founder`) holding an
    /// accepted wrap at any epoch above 0 below `new_epoch` holds a usable
    /// member key and an `R`-signed wrap at `new_epoch` with bytes distinct
    /// from `R`'s own wrap.
    fn verify_pending_recovery_new_epoch_holders(
        &self,
        pending: &TeamManifest,
        new_epoch: u64,
        audit: &RecoveryAudit,
        r_new_wrap: &AcceptedSlot,
        member_keys: &BTreeMap<Ss58, MemberKey>,
    ) -> Result<(), MemError> {
        let mut required_holders: BTreeMap<Ss58, u64> = BTreeMap::new();
        for (&prev_epoch, prev_holders) in audit.live_accepted_by_epoch.range(..new_epoch) {
            for holder in prev_holders {
                if *holder != pending.founder {
                    required_holders.insert(holder.clone(), prev_epoch);
                }
            }
        }
        for (holder, held_epoch) in required_holders {
            let usable_key = member_keys
                .get(&holder)
                .is_some_and(|mk| !is_low_order_x25519(&mk.x25519_public));
            let held_new = audit
                .kept_member_r_wraps
                .get(&(new_epoch, holder.clone()))
                .is_some_and(|bytes| bytes != &r_new_wrap.raw_bytes);
            if !usable_key || !held_new {
                return Err(MemError::RosterRestoreRefused {
                    team: self.team.clone(),
                    detail: format!(
                        "live member {} held epoch {held_epoch} but does not hold a valid \
                         member key and new-founder-signed wrap at new epoch {new_epoch}",
                        holder.as_str()
                    ),
                });
            }
        }
        Ok(())
    }

    /// Guard for founder commands other than `rotate_key` and `recover_founder`:
    /// when this store uses a confirmed roster chain that includes an earlier
    /// founder handover, refuse with [`MemError::PostRecoveryRotationRequired`]
    /// before any write if an earlier, no longer accepted provisioner signed a
    /// wrap above the newest accepted epoch (within
    /// [`MAX_HISTORICAL_EPOCH_DELTA`]).
    pub(super) async fn require_no_unrotated_post_recovery_wraps(
        &self,
        guard: Option<&AdminLockGuard>,
        confirmed_chain: &[TeamManifest],
    ) -> Result<(), MemError> {
        if guard.is_none() {
            return Ok(());
        }
        let Some(scan) = self
            .scan_historical_post_recovery_wraps(confirmed_chain, 0)
            .await?
        else {
            return Ok(());
        };
        if let Some(historical_epoch) = scan.highest_within_cap {
            return Err(MemError::PostRecoveryRotationRequired {
                team: self.team.clone(),
                historical_epoch,
                newest_accepted_epoch: scan.newest_accepted_epoch,
            });
        }
        Ok(())
    }

    /// Audit wraps signed by earlier, no longer accepted provisioners from this
    /// machine's confirmed manifest chain during founder recovery.
    ///
    /// Historical wraps are never accepted, opened, or migrated; they are
    /// collected only so recovery treats the team as rotated, reports them as
    /// old-epoch problems ([`RecoveryMigrationReason::NoLongerAcceptedProvisioner`]),
    /// enforces the required-recipient rule for live members who held them, and
    /// mints the new epoch above them (within [`MAX_HISTORICAL_EPOCH_DELTA`]).
    async fn audit_confirmed_historical_wraps_for_recovery(
        &self,
        live: &TeamManifest,
        confirmed_chain: &[TeamManifest],
        listed_wraps_above_0: &[(u64, String)],
        newest_accepted_above_0: Option<u64>,
        known_max_epoch: u64,
    ) -> Result<(HistoricalRecoveryAudit, bool), MemError> {
        let retired = retired_provisioners_after_handover(confirmed_chain);
        if retired.is_empty() {
            return Ok((HistoricalRecoveryAudit::default(), false));
        }

        let newest_accepted = newest_accepted_above_0.unwrap_or(0);
        let base_floor = self
            .highest_epoch()
            .unwrap_or(0)
            .max(known_max_epoch)
            .max(newest_accepted);
        let cap = base_floor.saturating_add(MAX_HISTORICAL_EPOCH_DELTA);
        let live_members = live_members_including_founder(live);

        let candidates: Vec<((u64, Ss58), String)> = listed_wraps_above_0
            .iter()
            .filter(|(epoch, _)| *epoch > newest_accepted && *epoch <= cap)
            .filter_map(|(epoch, key)| {
                let (parsed_epoch, recipient) = parse_wrap_slot(&self.team, key)?;
                (parsed_epoch == *epoch).then_some(((*epoch, recipient), key.clone()))
            })
            .collect();
        if candidates.is_empty() {
            return Ok((HistoricalRecoveryAudit::default(), true));
        }

        let mut audit = HistoricalRecoveryAudit::default();
        // WS-C: wrap objects are read under the wrap cap.
        let mut fetched = std::pin::pin!(get_in_order_capped(
            self.blob.as_ref(),
            candidates,
            crate::identity::MAX_WRAP_OBJECT_BYTES
        ));
        while let Some(((epoch, recipient), result)) = fetched.next().await {
            let bytes = match result {
                Ok(bytes) => bytes,
                Err(MemError::NotFound { .. }) => continue,
                Err(MemError::BlobTooLarge { key, cap: byte_cap }) => {
                    tracing::warn!(
                        epoch,
                        object_key = %key,
                        cap = byte_cap,
                        "skipping an oversized wrap object while auditing historical recovery wraps"
                    );
                    continue;
                }
                Err(err) => return Err(err),
            };
            let Ok(wrapped) = decode_stored_wrap(&bytes, &self.team, &recipient) else {
                continue;
            };
            if !wrapped.matches_slot(&self.team, epoch, &recipient)
                || live.retires_wrap(&wrapped)
                || !retired.contains(&wrapped.provisioner)
                || !wrapped.verify()
            {
                continue;
            }
            audit.epochs_within_cap.insert(epoch);
            audit.highest_within_cap = Some(
                audit
                    .highest_within_cap
                    .map_or(epoch, |prev| prev.max(epoch)),
            );
            if live_members.contains(&recipient) {
                audit
                    .live_members_by_epoch
                    .entry(epoch)
                    .or_default()
                    .insert(recipient);
            }
        }
        Ok((audit, true))
    }

    /// Check valid bucket manifests for unconfirmed earlier-founder wraps above
    /// the newest accepted epoch. Never returns `Err`: if extra bucket reads
    /// fail, returns [`UnconfirmedPostRecoveryHintStatus::CheckFailed`].
    pub(super) async fn inspect_unconfirmed_post_recovery_hint(
        &self,
        bucket_valid: &[TeamManifest],
        chain: &[TeamManifest],
        exclude: &[VerifyingKey],
    ) -> UnconfirmedPostRecoveryHintStatus {
        let Some(live) = chain.last() else {
            return UnconfirmedPostRecoveryHintStatus::None;
        };
        let hinted_keys = unconfirmed_predecessor_founder_keys(bucket_valid, chain, exclude);
        if hinted_keys.is_empty() {
            return UnconfirmedPostRecoveryHintStatus::None;
        }
        match self.scan_unconfirmed_hint_wraps(live, &hinted_keys).await {
            Ok(Some(hint)) => UnconfirmedPostRecoveryHintStatus::Hint(hint),
            Ok(None) => UnconfirmedPostRecoveryHintStatus::None,
            Err(err) => UnconfirmedPostRecoveryHintStatus::CheckFailed(err.to_string()),
        }
    }

    async fn scan_unconfirmed_hint_wraps(
        &self,
        live: &TeamManifest,
        hinted_keys: &[VerifyingKey],
    ) -> Result<Option<UnconfirmedPostRecoveryWrapHint>, MemError> {
        let wraps = wrap_keys_above(self.blob.as_ref(), &self.team, 0).await?;
        let newest_accepted_epoch = if wraps.is_empty() {
            0
        } else {
            first_provisioned_epoch(
                self.blob.as_ref(),
                &self.team,
                wraps.clone(),
                Some(live),
                self.founder.as_ref(),
            )
            .await?
            .unwrap_or(0)
        };
        let scan = self
            .scan_retired_wraps_above(
                wraps,
                hinted_keys,
                newest_accepted_epoch,
                newest_accepted_epoch,
                Some(live),
            )
            .await?;
        Ok(
            (scan.highest_within_cap.is_some() || scan.ignored_huge_epoch.is_some()).then_some(
                UnconfirmedPostRecoveryWrapHint {
                    hinted_epoch: scan.highest_within_cap,
                    newest_accepted_epoch: scan.newest_accepted_epoch,
                    ignored_huge_epoch: scan.ignored_huge_epoch,
                },
            ),
        )
    }

    /// Scan wraps signed by earlier, no longer accepted provisioners from a
    /// signed, confirmed manifest chain containing a handover.
    ///
    /// Returns `Ok(None)` when `confirmed_chain` contains no founder handover
    /// (or no retired provisioners). Never inspects unconfirmed bucket
    /// manifests to guess earlier founders.
    pub(super) async fn scan_historical_post_recovery_wraps(
        &self,
        confirmed_chain: &[TeamManifest],
        extra_floor: u64,
    ) -> Result<Option<HistoricalWrapScan>, MemError> {
        let Some(live) = confirmed_chain.last() else {
            return Ok(None);
        };
        let retired = retired_provisioners_after_handover(confirmed_chain);
        if retired.is_empty() {
            return Ok(None);
        }

        let wraps = wrap_keys_above(self.blob.as_ref(), &self.team, 0).await?;
        let newest_accepted_epoch = if wraps.is_empty() {
            0
        } else {
            first_provisioned_epoch(
                self.blob.as_ref(),
                &self.team,
                wraps.clone(),
                Some(live),
                self.founder.as_ref(),
            )
            .await?
            .unwrap_or(0)
        };
        let non_historical_floor = newest_accepted_epoch.max(extra_floor);
        let scan = self
            .scan_retired_wraps_above(
                wraps,
                &retired,
                non_historical_floor,
                newest_accepted_epoch,
                Some(live),
            )
            .await?;
        Ok(Some(scan))
    }

    /// Scan already-listed `wraps` (sorted descending by epoch) for wraps signed
    /// by `retired` above `non_historical_floor`, applying
    /// [`MAX_HISTORICAL_EPOCH_DELTA`].
    pub(super) async fn scan_retired_wraps_above(
        &self,
        wraps: Vec<(u64, String)>,
        retired: &[VerifyingKey],
        non_historical_floor: u64,
        newest_accepted_epoch: u64,
        live: Option<&TeamManifest>,
    ) -> Result<HistoricalWrapScan, MemError> {
        let cap = non_historical_floor.saturating_add(MAX_HISTORICAL_EPOCH_DELTA);
        let mut above_cap = Vec::new();
        let mut within_cap = Vec::new();
        for (epoch, key) in wraps {
            if epoch > cap {
                above_cap.push((epoch, key));
            } else if epoch > non_historical_floor {
                within_cap.push((epoch, key));
            }
        }

        let ignored_huge_epoch = self
            .find_first_signed_wrap(above_cap, retired, live)
            .await?;
        if let Some(epoch) = ignored_huge_epoch {
            tracing::warn!(
                team = %self.team,
                epoch,
                floor = non_historical_floor,
                max_delta = MAX_HISTORICAL_EPOCH_DELTA,
                "ignoring historical-only wrap at an epoch more than 1,000,000 above the \
                 current epoch floor"
            );
        }
        let highest_within_cap = self
            .find_first_signed_wrap(within_cap, retired, live)
            .await?;

        Ok(HistoricalWrapScan {
            newest_accepted_epoch,
            highest_within_cap,
            ignored_huge_epoch,
        })
    }

    /// Return the epoch of the first candidate wrap in descending order whose
    /// signature verifies under one of `signers`, or `None`.
    async fn find_first_signed_wrap(
        &self,
        candidates: Vec<(u64, String)>,
        signers: &[VerifyingKey],
        live: Option<&TeamManifest>,
    ) -> Result<Option<u64>, MemError> {
        if candidates.is_empty() {
            return Ok(None);
        }
        let slot_candidates: Vec<((u64, Ss58), String)> = candidates
            .into_iter()
            .filter_map(|(epoch, key)| {
                let (parsed_epoch, recipient) = parse_wrap_slot(&self.team, &key)?;
                (parsed_epoch == epoch).then_some(((epoch, recipient), key))
            })
            .collect();
        // WS-C: wrap objects are read under the wrap cap.
        let mut fetched = std::pin::pin!(get_in_order_capped(
            self.blob.as_ref(),
            slot_candidates,
            crate::identity::MAX_WRAP_OBJECT_BYTES
        ));
        while let Some(((epoch, recipient), result)) = fetched.next().await {
            let bytes = match result {
                Ok(bytes) => bytes,
                Err(MemError::NotFound { .. }) => continue,
                Err(MemError::BlobTooLarge { key, cap: byte_cap }) => {
                    tracing::warn!(
                        epoch,
                        object_key = %key,
                        cap = byte_cap,
                        "skipping an oversized wrap object while checking post-recovery wraps"
                    );
                    continue;
                }
                Err(err) => return Err(err),
            };
            let Ok(wrapped) = decode_stored_wrap(&bytes, &self.team, &recipient) else {
                continue;
            };
            if wrapped.matches_slot(&self.team, epoch, &recipient)
                && !live.is_some_and(|live| live.retires_wrap(&wrapped))
                && signers.contains(&wrapped.provisioner)
                && wrapped.verify()
            {
                return Ok(Some(epoch));
            }
        }
        Ok(None)
    }
}

/// Whether `base_tip -> pending` is a founder recovery handover.
pub(super) fn is_recovery_handover(base_tip: &TeamManifest, pending: &TeamManifest) -> bool {
    base_tip.founder != pending.founder
        && base_tip.trusted_recovery_key() == Some(&pending.founder_key)
}

/// Earlier provisioners (founders and trusted recovery keys) from a confirmed
/// manifest chain that contains a founder handover, excluding keys still
/// accepted by the live tip manifest.
pub(super) fn retired_provisioners_after_handover(chain: &[TeamManifest]) -> Vec<VerifyingKey> {
    let Some(live) = chain.last() else {
        return Vec::new();
    };
    let has_handover = chain
        .windows(2)
        .any(|pair| pair[0].founder_key != pair[1].founder_key);
    if !has_handover {
        return Vec::new();
    }

    let mut seen = BTreeSet::new();
    let mut retired = Vec::new();
    for manifest in chain {
        for candidate in
            std::iter::once(manifest.founder_key).chain(manifest.trusted_recovery_key().copied())
        {
            if !candidate.is_identity_point()
                && !live.authorizes_provisioner(&candidate)
                && seen.insert(*candidate.as_bytes())
            {
                retired.push(candidate);
            }
        }
    }
    retired
}

/// Unconfirmed candidate earlier-founder keys inferred solely from valid,
/// correctly signed manifests in `bucket_valid` whose trusted recovery key
/// equals the `founder_key` of the FIRST manifest in `chain`, or of another
/// earlier founder found this way, and whose own founder differs (excluding
/// keys still authorized by `chain`'s tip or already in `exclude`).
///
/// Bucket objects are untrusted: callers must never use these keys to block a
/// command, change authority, or open wraps.
pub(super) fn unconfirmed_predecessor_founder_keys(
    bucket_valid: &[TeamManifest],
    chain: &[TeamManifest],
    exclude: &[VerifyingKey],
) -> Vec<VerifyingKey> {
    let (Some(first), Some(live)) = (chain.first(), chain.last()) else {
        return Vec::new();
    };
    let mut seen: BTreeSet<[u8; 32]> = exclude.iter().map(|vk| *vk.as_bytes()).collect();
    let mut hinted = Vec::new();
    // Each key is followed once, so the walk ends after at most one pass over
    // the manifests per distinct founder.
    let mut followed = BTreeSet::from([*first.founder_key.as_bytes()]);
    let mut pending = vec![first.founder_key];
    while let Some(successor) = pending.pop() {
        for manifest in bucket_valid {
            let founder_key = manifest.founder_key;
            if manifest.trusted_recovery_key() != Some(&successor)
                || founder_key.is_identity_point()
                || !followed.insert(*founder_key.as_bytes())
            {
                continue;
            }
            pending.push(founder_key);
            if !live.authorizes_provisioner(&founder_key) && seen.insert(*founder_key.as_bytes()) {
                hinted.push(founder_key);
            }
        }
    }
    hinted
}

/// Append [`RecoveryMigrationReason::NoLongerAcceptedProvisioner`] issues for
/// every historical epoch found in confirmed history above the newest accepted
/// epoch.
fn append_historical_recovery_issues(
    skipped_issues: &mut Vec<RecoveryMigrationIssue>,
    historical: &HistoricalRecoveryAudit,
    recovery_ss58: &Ss58,
) {
    if historical.epochs_within_cap.is_empty() {
        return;
    }
    for &epoch in &historical.epochs_within_cap {
        if let Some(members) = historical.live_members_by_epoch.get(&epoch)
            && !members.is_empty()
        {
            for member in members {
                skipped_issues.push(RecoveryMigrationIssue {
                    epoch,
                    recipient: member.clone(),
                    reason: RecoveryMigrationReason::NoLongerAcceptedProvisioner,
                });
            }
        } else {
            skipped_issues.push(RecoveryMigrationIssue {
                epoch,
                recipient: recovery_ss58.clone(),
                reason: RecoveryMigrationReason::NoLongerAcceptedProvisioner,
            });
        }
    }
    skipped_issues.sort();
    skipped_issues.dedup();
}

/// Ordered operator escape-hatch instructions included in
/// [`MemError::RosterRestoreRefused`] when an unpublished pending recovery
/// handover cannot be restored because forced/unmigrated old-epoch slots remain.
fn format_unfinished_forced_recovery_steps(pending_version: u64, pending_founder: &Ss58) -> String {
    format!(
        "To recover safely from an unfinished `recover --force`:\n\
         1. Keep BOTH recovery seeds (the old seed you entered and the new seed printed by \
            `recover`).\n\
         2. Run `hippius-mem admin roster show` and compare every member, the live founder, and \
            the version against a trusted record; make sure pending manifest version \
            {pending_version} is NOT in the bucket (if `show` reports it IS in the bucket and \
            elected as the tip, stop here and run `hippius-mem admin roster restore --yes` — \
            recovery is then finished and the NEW seed is the live recovery seed).\n\
         3. Only if pending version {pending_version} is not in the bucket, run `hippius-mem \
            admin roster reset --yes` (it keeps a backup of `confirmed-roster.json`, and removes \
            this machine's local confirmed history; if `founder_ss58` is pinned to a recovered \
            founder or earlier manifests are absent, this machine loses the local handover history \
            used by the confirmed post-recovery wrap check).\n\
         4. Run `hippius-mem admin roster show` again and compare every member, the live founder, \
            and the version against your trusted record. If pending version {pending_version} \
            (with new founder {}) appeared in the meantime, do NOT run `recover` again: confirm \
            only if it is right, update `founder_ss58` and `author_seed_hex`, and note that the \
            NEW seed is now the live recovery seed (then run `hippius-mem provision \
            --rotate-recovery`).\n\
         5. Otherwise, confirm the CURRENT roster with `hippius-mem admin roster confirm <code>` \
            ONLY if every member, founder, and version is right, then run `hippius-mem recover` \
            (or `recover --force`) again with the OLD recovery seed, which is still the live \
            recovery seed",
        pending_founder.as_str(),
    )
}

/// Verify that `recovery_identity` matches `recovery_signer` in both verifying
/// key and SS58 address and has a non-low-order X25519 public key.
fn validate_recovery_identity<S: Signer>(
    recovery_signer: &S,
    recovery_identity: &Identity,
) -> Result<(), MemError> {
    if recovery_identity.verifying_key != recovery_signer.verifying_key()
        || recovery_identity.ss58 != recovery_signer.author_ss58()
    {
        return Err(MemError::Malformed(
            "supplied recovery identity does not match the recovery signer's key and address"
                .to_owned(),
        ));
    }
    if is_low_order_x25519(&recovery_identity.x25519_public()) {
        return Err(MemError::Malformed(
            "supplied recovery identity has a low-order X25519 public key".to_owned(),
        ));
    }
    Ok(())
}

/// Check `R`'s published member key: keep if identical, refuse if different, or
/// prepare a signed `MemberKey` to publish in step 6a if missing.
fn plan_recovery_member_key<S: Signer>(
    team: &str,
    recovery_signer: &S,
    recovery_identity: &Identity,
    member_keys: &BTreeMap<Ss58, MemberKey>,
) -> Result<Option<MemberKey>, MemError> {
    let recovery_ss58 = recovery_signer.author_ss58();
    let recovery_x25519 = recovery_identity.x25519_public();
    if let Some(existing) = member_keys.get(&recovery_ss58) {
        if existing.matches_identity(recovery_identity) {
            return Ok(None);
        }
        // The same x25519 key with no ML-KEM key is a record from a release
        // before hybrid wraps: fall through and republish it with the ML-KEM
        // key, so later provisioning seals hybrid wraps to R.
        if existing.x25519_public != recovery_x25519 {
            return Err(MemError::MemberKeyMismatch {
                team: team.to_owned(),
                member: recovery_ss58.as_str().to_owned(),
            });
        }
    }
    let member_key = MemberKey::create_signed(recovery_signer, recovery_identity);
    if !member_key.verify() {
        return Err(MemError::Unauthorized(format!(
            "newly signed member key for recovery identity {} failed verification",
            recovery_ss58.as_str()
        )));
    }
    Ok(Some(member_key))
}

/// Compute the new epoch's member recipients (excluding `R`, which is always
/// claimed separately) and enforce that every live member (other than `R`)
/// holding an accepted wrap at any epoch above 0 under `live` — or a
/// confirmed-history wrap from an earlier unrotated recovery — has a usable
/// member key.
fn plan_new_epoch_recipients(
    team: &str,
    live: &TeamManifest,
    recovery_ss58: &Ss58,
    member_keys: &BTreeMap<Ss58, MemberKey>,
    live_accepted_by_epoch: &BTreeMap<u64, BTreeSet<Ss58>>,
    historical_live_by_epoch: &BTreeMap<u64, BTreeSet<Ss58>>,
) -> Result<NewEpochRecipients, MemError> {
    let live_members = live_members_including_founder(live);
    let mut required_member_epochs: BTreeMap<Ss58, u64> = BTreeMap::new();
    for (&epoch, holders) in historical_live_by_epoch
        .iter()
        .chain(live_accepted_by_epoch.iter())
    {
        for holder in holders {
            if holder != recovery_ss58 && live_members.contains(holder) {
                required_member_epochs
                    .entry(holder.clone())
                    .and_modify(|prev| *prev = (*prev).max(epoch))
                    .or_insert(epoch);
            }
        }
    }
    let mut member_recipients = Vec::new();
    let mut unwrapped_members = BTreeSet::new();
    let mut required_issues = Vec::new();

    for member in live_members {
        if member == *recovery_ss58 {
            continue;
        }
        // WS-C (CRY-02): the one sealing rule, under the commitment of the
        // live manifest this recovery replaces.
        match member_keys
            .get(&member)
            .map(|mk| crate::identity::sealable_recipient(Some(live), mk))
        {
            Some(Ok(keys)) => {
                member_recipients.push((member, keys));
            }
            // Anyone who can write the bucket can strip the ML-KEM key from a
            // record nothing commits to. That must cost one member their wrap
            // until they run `join`, not the team its recovery.
            Some(Err(crate::identity::SealRefusal::Classical)) => {
                required_member_epochs.remove(&member);
                unwrapped_members.insert(member);
            }
            Some(Err(refusal)) => {
                if let Some(&held_epoch) = required_member_epochs.get(&member) {
                    required_issues.push(RecoveryMigrationIssue {
                        epoch: held_epoch,
                        recipient: member,
                        reason: match refusal {
                            crate::identity::SealRefusal::LowOrder => {
                                RecoveryMigrationReason::LowOrderMemberKey
                            }
                            crate::identity::SealRefusal::NotCommitted => {
                                RecoveryMigrationReason::UncommittedMemberKey
                            }
                            crate::identity::SealRefusal::Classical => {
                                RecoveryMigrationReason::ClassicalMemberKey
                            }
                        },
                    });
                } else {
                    unwrapped_members.insert(member);
                }
            }
            None => {
                if let Some(&held_epoch) = required_member_epochs.get(&member) {
                    required_issues.push(RecoveryMigrationIssue {
                        epoch: held_epoch,
                        recipient: member,
                        reason: RecoveryMigrationReason::MissingMemberKey,
                    });
                } else {
                    unwrapped_members.insert(member);
                }
            }
        }
    }

    if !required_issues.is_empty() {
        required_issues.sort();
        let headline_epoch = required_issues
            .iter()
            .map(|issue| issue.epoch)
            .max()
            .unwrap_or(0);
        return Err(MemError::FounderRecoveryRequiredRecipientsUnusable {
            team: team.to_owned(),
            epoch: headline_epoch,
            issues: required_issues,
        });
    }

    Ok(NewEpochRecipients {
        member_recipients,
        required_live_members: required_member_epochs.into_keys().collect(),
        unwrapped_members,
    })
}

/// Record `R`'s own slot verdict for one old epoch `> 0`.
fn record_recovery_slot_verdict(
    plan: &mut OldEpochPlan,
    epoch: u64,
    verdict: &EpochKeyCheck,
    r_wrap_unopenable: bool,
    existing_r_wrap: Option<&AcceptedSlot>,
    audited_r_slot: Option<&AuditedSlot>,
    recovery_identity: &Identity,
) {
    let recovery_ss58 = &recovery_identity.ss58;
    let recovery_keys = RecipientKeys::of_identity(recovery_identity);
    match (verdict, existing_r_wrap) {
        (EpochKeyCheck::Verified(key), Some(existing)) => {
            plan.verified_keys.insert(epoch, copy_secret_key(key));
            if r_wrap_unopenable {
                plan.skipped_issues.push(RecoveryMigrationIssue {
                    epoch,
                    recipient: recovery_ss58.clone(),
                    reason: RecoveryMigrationReason::RecoveryWrapUnopenable,
                });
                plan.forced_skipped_slots.insert(
                    (epoch, recovery_ss58.clone()),
                    AuditedSlot::Bytes(existing.raw_bytes.clone()),
                );
            } else {
                plan.verified_existing_r_wrap_epochs.insert(epoch);
            }
        }
        (EpochKeyCheck::Verified(key), None) => {
            plan.verified_keys.insert(epoch, copy_secret_key(key));
            let audited_slot = audited_r_slot.cloned().unwrap_or(AuditedSlot::Missing);
            plan.safe_slots.push(PlannedOldSlot {
                epoch,
                recipient: recovery_ss58.clone(),
                recipient_keys: recovery_keys,
                audited_slot,
            });
        }
        (EpochKeyCheck::Blocked(reasons), Some(existing)) => {
            for &reason in reasons {
                plan.skipped_issues.push(RecoveryMigrationIssue {
                    epoch,
                    recipient: recovery_ss58.clone(),
                    reason,
                });
            }
            if r_wrap_unopenable {
                plan.skipped_issues.push(RecoveryMigrationIssue {
                    epoch,
                    recipient: recovery_ss58.clone(),
                    reason: RecoveryMigrationReason::RecoveryWrapUnopenable,
                });
            }
            plan.forced_skipped_slots.insert(
                (epoch, recovery_ss58.clone()),
                AuditedSlot::Bytes(existing.raw_bytes.clone()),
            );
        }
        (EpochKeyCheck::Blocked(reasons), None) => {
            for &reason in reasons {
                plan.skipped_issues.push(RecoveryMigrationIssue {
                    epoch,
                    recipient: recovery_ss58.clone(),
                    reason,
                });
            }
            let audited_slot = audited_r_slot.cloned().unwrap_or(AuditedSlot::Missing);
            plan.forced_skipped_slots
                .insert((epoch, recovery_ss58.clone()), audited_slot);
        }
    }
}

/// Classify each live member's non-`R`-signed old-epoch wrap target into either
/// a safe planned replacement or blocking issues.
fn classify_old_member_targets(
    plan: &mut OldEpochPlan,
    live: &TeamManifest,
    member_targets: &[OldMemberTarget],
    epoch_verdicts: &BTreeMap<u64, EpochKeyCheck>,
    member_keys: &BTreeMap<Ss58, MemberKey>,
) {
    let live_members = live_members_including_founder(live);
    for target in member_targets {
        if !live_members.contains(&target.recipient) {
            continue;
        }
        let mut slot_reasons = Vec::new();
        if let Some(EpochKeyCheck::Blocked(epoch_reasons)) = epoch_verdicts.get(&target.epoch) {
            slot_reasons.extend(epoch_reasons.iter().copied());
        }

        // WS-C (CRY-02): the one sealing rule, under the live manifest's
        // commitment.
        let recipient_keys = match member_keys
            .get(&target.recipient)
            .map(|mk| crate::identity::sealable_recipient(Some(live), mk))
        {
            None => {
                slot_reasons.push(RecoveryMigrationReason::MissingMemberKey);
                None
            }
            Some(Err(crate::identity::SealRefusal::LowOrder)) => {
                slot_reasons.push(RecoveryMigrationReason::LowOrderMemberKey);
                None
            }
            Some(Err(crate::identity::SealRefusal::NotCommitted)) => {
                slot_reasons.push(RecoveryMigrationReason::UncommittedMemberKey);
                None
            }
            Some(Err(crate::identity::SealRefusal::Classical)) => {
                slot_reasons.push(RecoveryMigrationReason::ClassicalMemberKey);
                None
            }
            Some(Ok(keys)) => Some(keys),
        };

        if let Some(keys) = recipient_keys
            && slot_reasons.is_empty()
        {
            plan.safe_slots.push(PlannedOldSlot {
                epoch: target.epoch,
                recipient: target.recipient.clone(),
                recipient_keys: keys,
                audited_slot: AuditedSlot::Bytes(target.audited_bytes.clone()),
            });
        } else {
            for reason in slot_reasons {
                plan.skipped_issues.push(RecoveryMigrationIssue {
                    epoch: target.epoch,
                    recipient: target.recipient.clone(),
                    reason,
                });
            }
            plan.forced_skipped_slots.insert(
                (target.epoch, target.recipient.clone()),
                AuditedSlot::Bytes(target.audited_bytes.clone()),
            );
        }
    }
}

/// Copy a [`SecretKey`] while immediately wiping the transient stack buffer.
fn copy_secret_key(key: &SecretKey) -> SecretKey {
    let mut raw = *key.expose_bytes();
    let copied = SecretKey::from_bytes(raw);
    raw.zeroize();
    copied
}

/// The post-quantum fields of a takeover manifest: the members' ML-DSA
/// fingerprints carried from `live` (the founder vouched for them), and the
/// fresh recovery key's ML-DSA key when known.
fn recovery_pq_fields(
    live: &TeamManifest,
    fresh_recovery_key: &RecoveryPublicKey,
    epoch_versions: BTreeMap<u64, Option<u64>>,
) -> crate::identity::ManifestPqFields {
    crate::identity::ManifestPqFields {
        recovery_mldsa65: fresh_recovery_key.mldsa65.clone(),
        member_pq_keys: live.member_pq_keys.clone(),
        // WS-C (CRY-02): carried like the ML-DSA fingerprints; the `/v2`
        // retirement too, or the takeover would not chain (a format-3 link's
        // successor keeps both).
        member_enc_keys: live.member_enc_keys.clone(),
        retires_v2_wraps: live.retires_legacy_wraps(),
        retires_classical_signatures: live.retires_classical_signatures(),
        // WS-C: see `MemoryStore::epoch_record_for_publish`.
        epoch_versions,
    }
}
