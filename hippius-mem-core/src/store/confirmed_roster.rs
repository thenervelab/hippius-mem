//! Strict confirmed-roster resolution, save-before-publish, admin session
//! locking, and `admin roster` operations (`inspect`, `confirm`, `restore`,
//! `reset`) on [`MemoryStore`].
//!
//! # Remaining non-atomic storage windows
//!
//! Object storage (S3) has no multi-object transaction across `_manifest/`,
//! `_keys/`, and local disk:
//!
//! - **Manifest publish (`publish_manifest_strict`)**: after saving `pending`
//!   locally, the store checks that the target slot is empty, calls
//!   [`publish_manifest`], reads the object back, verifies a strict resolution
//!   elects it as the tip, and only then clears `pending` locally. A concurrent
//!   writer on another machine can still land in the window between the empty
//!   slot check and the `PUT`, or between the post-publish verification and the
//!   final local save.
//! - **Restore (`restore_roster`)**: missing slots are written create-only
//!   (`put_if_absent`, which on a gateway ignoring `If-None-Match` behaves as a
//!   plain `PUT`, caught on read-back when another writer wins). Unauthorized
//!   non-empty slots are re-read immediately before `PUT`; a concurrent writer
//!   landing between that second `GET` and `PUT` cannot be prevented by S3
//!   alone.
//! - **Cross-machine administration**: local confirmation state protects
//!   founder commands run on this machine; another machine holding an older
//!   confirmed roster cannot know about a newer manifest the bucket does not
//!   serve.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use crate::domain::Ss58;
use crate::error::{MemError, RecoveryMigrationIssue};
use crate::identity::{
    AdminLockGuard, ConfirmedRoster, ConfirmedRosterSize, ConfirmedRosterState, ConfirmedWriteKind,
    Identity, MAX_MANIFEST_OBJECT_BYTES, Provisioned, RosterCode, RosterCodeInput, Slot,
    TeamManifest, authority_of, elect_chain, manifest_key, publish_manifest,
    publish_manifest_create_only, read_slot, resolve_anchor_founder, verify_chain,
    wrapped_keys_prefix,
};
use crate::oplog::{Signer, VerifyingKey};

use super::blob::{CreateOnly, CreateOutcome};
use super::founder_recovery::{is_recovery_handover, retired_provisioners_after_handover};
use super::{
    FounderRecovery, Joined, KeyShares, MemoryStore, PostRecoveryWrapWarning,
    RecoverFounderOptions, RecoveryForceNotice, RecoveryKeyRotation, RotationOutcome,
    UnconfirmedPostRecoveryHintStatus,
};

/// Strict or bucket-loaded admin resolution carrying both the elected or
/// confirmed chain and the bucket's valid manifests from the same scan.
pub(super) struct AdminResolution {
    pub(super) resolved: ResolvedRoster,
    pub(super) bucket_valid: Vec<TeamManifest>,
}

/// Strict resolution outcome: the elected manifest chain from anchor to tip
/// (empty when no manifest is in force).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRoster {
    /// Elected chain in ascending version order from anchor to tip.
    pub chain: Vec<TeamManifest>,
}

impl ResolvedRoster {
    /// The live tip manifest, or `None` when no manifest is in force.
    #[must_use]
    pub fn tip(&self) -> Option<&TeamManifest> {
        self.chain.last()
    }
}

/// Read-only inspection of a team's bucket manifests against this machine's
/// local `confirmed-roster.json` (used by `admin roster show` and `doctor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterInspection {
    /// Team name.
    pub team: String,
    /// Pinned founder configured on this store, if any.
    pub pinned_founder: Option<Ss58>,
    /// Anchor founder determined from the pin or bucket genesis (never from the
    /// local confirmed file).
    pub anchor: Option<Ss58>,
    /// On-disk size of `confirmed-roster.json` relative to the configured byte
    /// cap, when a valid local file exists.
    pub file_size: Option<ConfirmedRosterSize>,
    /// Classified local/bucket confirmation status.
    pub status: RosterStatus,
    /// Read-only warning when this machine's confirmed manifest history
    /// includes a founder handover and an earlier, no longer accepted
    /// provisioner signed a wrap above the newest accepted epoch.
    pub post_recovery_wraps: Option<PostRecoveryWrapWarning>,
    /// Separate, unconfirmed read-only hint from bucket manifests when no
    /// confirmed handover history covers an earlier founder (never trusted and
    /// never blocks any command).
    pub unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus,
}

/// Read-only classification of this machine's confirmed roster state relative
/// to the bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RosterStatus {
    /// Local confirmed chain is valid and matches (or is extended by) the
    /// bucket's strictly elected chain.
    Confirmed {
        /// Tip version recorded in `confirmed-roster.json`.
        saved_tip_version: u64,
        /// Strictly elected tip manifest in the bucket.
        tip: TeamManifest,
        /// Length of the strictly elected chain in the bucket.
        chain_len: usize,
        /// Whether the bucket extends the saved chain with newer versions.
        extended: bool,
    },
    /// Local file records the explicit `none` (no manifest) confirmation.
    ConfirmedNoManifest {
        /// Strictly elected tip if a manifest has since appeared in the bucket.
        bucket_tip: Option<TeamManifest>,
        /// Length of the strictly elected chain in the bucket (`0` when still empty).
        chain_len: usize,
    },
    /// No local `confirmed-roster.json` exists yet; strict bucket read
    /// succeeded.
    NotConfirmed {
        /// Strictly elected tip manifest, if any.
        tip: Option<TeamManifest>,
        /// Length of the strictly elected chain (`0` when no valid manifest).
        chain_len: usize,
        /// Whether the bucket meets the first-time setup rule (no `_manifest/`
        /// objects and no `_keys/` objects).
        first_time_setup: bool,
    },
    /// An unfinished manifest publish (`pending`) is recorded locally.
    PendingPublish {
        /// Tip version of the confirmed chain `pending` extends, if any.
        base_tip_version: Option<u64>,
        /// The pending manifest.
        pending: TeamManifest,
        /// Whether the exact pending manifest is in the bucket and elected as
        /// the tip (so the next founder action or `restore` can finish it).
        ready_to_finish: bool,
        /// Human-readable status note.
        reason: String,
    },
    /// One or more manifests in the confirmed chain are missing from the bucket.
    MissingEntries {
        /// Missing version numbers from the confirmed chain.
        missing_versions: Vec<u64>,
        /// Tip version recorded locally.
        saved_tip_version: u64,
    },
    /// The saved chain starts at a different anchor than the pin or bucket
    /// genesis.
    AnchorMismatch {
        /// Anchor required by the pin or bucket genesis.
        expected_anchor: Ss58,
        /// Anchor at the start of the saved chain.
        saved_anchor: Ss58,
    },
    /// The bucket holds an authorized manifest history conflicting with the
    /// saved chain.
    Conflict {
        /// Neutral description of the conflict.
        detail: String,
    },
    /// The local `confirmed-roster.json` exists but could not be read, parsed,
    /// or verified.
    LocalFileInvalid {
        /// Why the local file was rejected.
        detail: String,
    },
    /// No local state directory is configured or resolvable.
    StateDirUnavailable,
}

/// Outcome of [`AdminSession::confirm_roster`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedOutcome {
    /// Team name.
    pub team: String,
    /// Confirmed tip manifest, or `None` when confirming the `none` state.
    pub tip: Option<TeamManifest>,
    /// The code that was confirmed.
    pub code: RosterCodeInput,
    /// Number of manifests in the confirmed chain (`0` for `none`).
    pub chain_len: usize,
    /// Separate, unconfirmed read-only hint checked after saving local
    /// confirmation (never blocks or fails `confirm_roster`).
    pub unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus,
}

/// Planned or executed action for one canonical manifest slot during
/// [`AdminSession::restore_roster`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreSlotAction {
    /// Slot already holds the identical manifest; left untouched.
    Keep,
    /// Slot is empty; written create-only (`put_if_absent`).
    Create,
    /// Slot holds an unauthorized/malformed/oversized object; re-read
    /// immediately before replacing with `put`.
    Replace,
}

/// One slot entry in a [`RestoreOutcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreSlotPlan {
    /// Manifest version.
    pub version: u64,
    /// Canonical bucket object key.
    pub object_key: String,
    /// Whether this entry came from the local `pending` field.
    pub is_pending: bool,
    /// Action planned or taken for this slot.
    pub action: RestoreSlotAction,
}

/// Outcome of [`AdminSession::restore_roster`] (either list-only or applied).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    /// Team name.
    pub team: String,
    /// `false` for list-only dry run; `true` when `--yes` applied the plan.
    pub applied: bool,
    /// Per-slot actions in ascending version order (saved chain, then pending).
    pub slots: Vec<RestoreSlotPlan>,
    /// Whether an unfinished `pending` manifest was promoted to confirmed tip.
    pub pending_finalized: bool,
    /// Highest version in the restored chain.
    pub tip_version: u64,
}

/// Snapshot of a non-empty slot captured during restore planning so the second
/// read immediately before `PUT` can verify the slot did not change.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SlotSnapshot {
    Bytes(Vec<u8>),
    Oversized,
}

/// Internal classification result for [`MemoryStore::inspect_roster`].
struct ClassifiedRosterStatus {
    file_size: Option<ConfirmedRosterSize>,
    status: RosterStatus,
    post_recovery_wraps: Option<PostRecoveryWrapWarning>,
    unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus,
}

impl ClassifiedRosterStatus {
    fn simple(file_size: Option<ConfirmedRosterSize>, status: RosterStatus) -> Self {
        Self {
            file_size,
            status,
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus::None,
        }
    }
}

/// Internal per-slot restore plan including the serialized manifest and any
/// expected pre-write snapshot.
struct PlannedRestoreSlot {
    manifest: TeamManifest,
    bytes: Vec<u8>,
    object_key: String,
    is_pending: bool,
    action: RestoreSlotAction,
    expected_before_replace: Option<SlotSnapshot>,
}

/// Active exclusive admin session holding the per-team `admin.lock` (when
/// confirmed-roster enforcement is configured on [`MemoryStore`]).
///
/// Acquiring one session at the outermost level of a multi-step command (such
/// as `remove`, `provision`, `rotate`, or `admin share-epoch-keys`) holds
/// `admin.lock` across the entire command without taking it twice, and confirms
/// an optional `--roster-code` once before the command's first bucket write.
///
/// Dropping the session releases `admin.lock`.
#[derive(Debug)]
pub struct AdminSession<'a> {
    store: &'a MemoryStore,
    lock: Option<AdminLockGuard>,
}

impl<'a> AdminSession<'a> {
    /// Borrow the underlying [`MemoryStore`].
    #[must_use]
    pub const fn store(&self) -> &'a MemoryStore {
        self.store
    }

    /// Resolve and (when `code` is provided or bucket extends the saved chain)
    /// durably confirm the roster ONCE at the start of a founder or key-sharing
    /// command, before any bucket write.
    ///
    /// # Errors
    ///
    /// Any strict-resolution, code-mismatch, confirmation-required, lock, or
    /// local persistence error.
    pub async fn confirm_for_command(
        &mut self,
        code: Option<RosterCodeInput>,
    ) -> Result<ResolvedRoster, MemError> {
        let Some(guard) = &self.lock else {
            let manifest = self.store.current_manifest().await?;
            return Ok(ResolvedRoster {
                chain: manifest.into_iter().collect(),
            });
        };
        self.store.resolve_strict_under_lock(guard, code).await
    }

    /// `admin roster confirm <code>`: confirm the current bucket roster (or
    /// `none`) when this machine has no confirmed file yet, or when it holds
    /// the `none` state and a manifest has since appeared. Changes nothing in
    /// the bucket.
    ///
    /// # Errors
    ///
    /// Refuses if a confirmed chain, `pending` publish, bad local file, missing
    /// state directory, code mismatch, or strict bucket read error is present.
    pub async fn confirm_roster(
        &mut self,
        code: RosterCodeInput,
    ) -> Result<ConfirmedOutcome, MemError> {
        let Some(guard) = &self.lock else {
            return Err(MemError::StateDirUnavailable {
                team: self.store.team.clone(),
            });
        };
        let saved = guard.load(&self.store.team)?;
        match saved.as_ref().map(ConfirmedRoster::state) {
            Some(ConfirmedRosterState::Chain(_)) => {
                return Err(MemError::ConfirmedRosterAlreadyExists {
                    team: self.store.team.clone(),
                });
            }
            Some(ConfirmedRosterState::Pending { pending, .. }) => {
                return Err(MemError::RosterPublishPending {
                    team: self.store.team.clone(),
                    version: pending.version,
                    detail: "an unfinished publish is recorded locally and cannot be overridden by confirm"
                        .to_owned(),
                });
            }
            Some(ConfirmedRosterState::NoManifest) | None => {}
        }

        let scan = self.store.scan_manifests_strict().await?;
        let anchor = resolve_anchor_founder(&scan.valid, self.store.founder.as_ref());
        let bucket_chain = anchor
            .as_ref()
            .map(|a| elect_chain(scan.valid.clone(), a))
            .unwrap_or_default();

        if let Some(tip) = bucket_chain.last().cloned() {
            let expected = RosterCodeInput::Manifest(RosterCode::for_manifest(&tip));
            if code != expected {
                return Err(MemError::RosterCodeMismatch {
                    team: self.store.team.clone(),
                    supplied: code,
                });
            }
            let roster = ConfirmedRoster::from_chain(self.store.team.clone(), bucket_chain.clone())
                .map_err(|reason| MemError::ConfirmedRosterInvalid {
                    path: guard.file_path(),
                    reason,
                })?;
            guard.save_durably(&roster, ConfirmedWriteKind::Confirm)?;
            let confirmed_retired = retired_provisioners_after_handover(&bucket_chain);
            let unconfirmed_post_recovery_hint = self
                .store
                .inspect_unconfirmed_post_recovery_hint(
                    &scan.valid,
                    &bucket_chain,
                    &confirmed_retired,
                )
                .await;
            Ok(ConfirmedOutcome {
                team: self.store.team.clone(),
                tip: Some(tip),
                code,
                chain_len: bucket_chain.len(),
                unconfirmed_post_recovery_hint,
            })
        } else {
            if matches!(
                saved.as_ref().map(ConfirmedRoster::state),
                Some(ConfirmedRosterState::NoManifest)
            ) {
                return Err(MemError::ConfirmedRosterAlreadyExists {
                    team: self.store.team.clone(),
                });
            }
            if code != RosterCodeInput::None {
                return Err(MemError::RosterCodeMismatch {
                    team: self.store.team.clone(),
                    supplied: code,
                });
            }
            let roster = ConfirmedRoster::no_manifest(self.store.team.clone());
            guard.save_durably(&roster, ConfirmedWriteKind::Confirm)?;
            Ok(ConfirmedOutcome {
                team: self.store.team.clone(),
                tip: None,
                code,
                chain_len: 0,
                unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus::None,
            })
        }
    }

    /// `admin roster restore [--yes]`: plan (when `apply == false`) or apply
    /// (when `apply == true`) restoration of the locally confirmed chain (and
    /// any `pending` manifest) back to their canonical bucket keys, lowest
    /// version first.
    ///
    /// Never changes members and never signs anything. Refuses before any write
    /// if any slot holds an authorized different manifest or if the bucket
    /// holds an authorized newer history that does not extend the saved chain.
    ///
    /// # Errors
    ///
    /// Returns [`MemError::RosterConflict`], [`MemError::RosterAnchorMismatch`],
    /// [`MemError::RosterRestoreRefused`], or storage/local file errors.
    pub async fn restore_roster(&mut self, apply: bool) -> Result<RestoreOutcome, MemError> {
        let Some(guard) = &self.lock else {
            return Err(MemError::StateDirUnavailable {
                team: self.store.team.clone(),
            });
        };
        let saved = guard.load(&self.store.team)?;
        let (target_chain, had_pending) = load_restore_target(&self.store.team, saved)?;

        let (plan, planned_full, pending_recovery_epoch) =
            self.store.plan_restore(&target_chain, had_pending).await?;
        let summary: Vec<RestoreSlotPlan> = plan
            .iter()
            .map(|slot| RestoreSlotPlan {
                version: slot.manifest.version,
                object_key: slot.object_key.clone(),
                is_pending: slot.is_pending,
                action: slot.action,
            })
            .collect();
        let tip_version = target_chain.last().map_or(0, |m| m.version);

        if !apply {
            return Ok(RestoreOutcome {
                team: self.store.team.clone(),
                applied: false,
                slots: summary,
                pending_finalized: false,
                tip_version,
            });
        }

        // Check that the resulting local confirmed-roster file fits within the
        // byte cap BEFORE writing any object to the bucket.
        if had_pending || planned_full.len() > target_chain.len() {
            let planned_roster = ConfirmedRoster::from_chain(self.store.team.clone(), planned_full)
                .map_err(|reason| MemError::ConfirmedRosterInvalid {
                    path: guard.file_path(),
                    reason,
                })?;
            guard.check_size(&planned_roster)?;
        }

        self.store.execute_restore_plan(&plan).await?;

        // Strict resolution MUST succeed at the end before `pending` is cleared.
        let scan = self.store.scan_manifests_strict().await?;
        let kind = if had_pending {
            ChainKind::Pending
        } else {
            ChainKind::Confirmed
        };
        let resolved_chain = reconcile_chain_against_bucket(
            &self.store.team,
            self.store.founder.as_ref(),
            &target_chain,
            &scan.valid,
            kind,
        )?;
        let mut pending_finalized = false;
        if had_pending || resolved_chain.len() > target_chain.len() {
            let final_roster =
                ConfirmedRoster::from_chain(self.store.team.clone(), resolved_chain.clone())
                    .map_err(|reason| MemError::ConfirmedRosterInvalid {
                        path: guard.file_path(),
                        reason,
                    })?;
            let write_kind = if had_pending {
                ConfirmedWriteKind::FinishPending
            } else {
                ConfirmedWriteKind::Confirm
            };
            guard.save_durably(&final_roster, write_kind)?;
            pending_finalized = had_pending;
        }
        if let Some(tip) = resolved_chain.last() {
            self.store.update_watermark_and_marker(tip).await;
        }
        if let Some(expected_epoch) = pending_recovery_epoch
            && let Some(pending) = target_chain.last()
        {
            self.store
                .verify_post_publish_elected_epoch(pending, expected_epoch)
                .await?;
        }

        Ok(RestoreOutcome {
            team: self.store.team.clone(),
            applied: true,
            slots: summary,
            pending_finalized,
            tip_version: resolved_chain.last().map_or(tip_version, |m| m.version),
        })
    }

    /// `admin roster reset --yes`: atomically rename `confirmed-roster.json` to
    /// a unique backup file in the same state directory without reading,
    /// deleting, or overwriting any older backup. Changes nothing in the
    /// bucket. Works even when the file is unreadable.
    ///
    /// # Errors
    ///
    /// [`MemError::StateDirUnavailable`] or [`MemError::Io`].
    pub fn reset_roster(&mut self) -> Result<Option<PathBuf>, MemError> {
        let Some(guard) = &self.lock else {
            return Err(MemError::StateDirUnavailable {
                team: self.store.team.clone(),
            });
        };
        guard.backup_and_reset()
    }

    /// Guarded [`MemoryStore::publish_membership`] under this held session.
    ///
    /// **The caller owns the lifecycle decision.** Publishing a manifest that
    /// drops a member, or a first manifest that leaves out an author, drops
    /// every op they signed, their `forget` and `redact` included, so the
    /// notes only they hid come back. This call shows no plan and asks
    /// nothing: decide first with
    /// [`departing_on_publish`](Self::departing_on_publish),
    /// [`MemoryStore::lifecycle_before_removal`] and
    /// [`MemoryStore::carry_lifecycle_before_removal`] (the CLI does).
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::publish_membership`].
    pub async fn publish_membership(&mut self, members: BTreeSet<Ss58>) -> Result<(), MemError> {
        self.store
            .publish_membership_inner(self.lock.as_ref(), members)
            .await
    }

    /// The members a [`publish_membership`](Self::publish_membership) of
    /// `members` under this held session would drop, after the same
    /// authorization, roster and pin checks it makes, and without writing
    /// anything. The founder is never among them: the manifest always lists
    /// its signer, so a member list may leave the founder out.
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::publish_membership`]'s checks before its first write.
    pub async fn departing_on_publish(
        &mut self,
        members: &BTreeSet<Ss58>,
    ) -> Result<BTreeSet<Ss58>, MemError> {
        self.store
            .departing_on_publish_inner(self.lock.as_ref(), members)
            .await
    }

    /// Guarded [`MemoryStore::publish_recovery_key`] under this held session.
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::publish_recovery_key`].
    pub async fn publish_recovery_key(
        &mut self,
        recovery_key: impl Into<crate::identity::RecoveryPublicKey>,
    ) -> Result<(TeamManifest, Option<VerifyingKey>), MemError> {
        self.store
            .publish_recovery_key_inner(self.lock.as_ref(), recovery_key.into())
            .await
    }

    /// Guarded [`MemoryStore::rotate_recovery_key`] under this held session.
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::rotate_recovery_key`].
    pub async fn rotate_recovery_key(
        &mut self,
        new_recovery_key: impl Into<crate::identity::RecoveryPublicKey>,
        founder_identities: &[Identity],
        force: bool,
    ) -> Result<RecoveryKeyRotation, MemError> {
        self.store
            .rotate_recovery_key_with_notice_inner(
                self.lock.as_ref(),
                new_recovery_key.into(),
                founder_identities,
                force,
                |_| Ok(()),
            )
            .await
    }

    /// Guarded [`MemoryStore::rotate_recovery_key_with_notice`] under this held
    /// session.
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::rotate_recovery_key_with_notice`].
    pub async fn rotate_recovery_key_with_notice<F>(
        &mut self,
        new_recovery_key: impl Into<crate::identity::RecoveryPublicKey>,
        founder_identities: &[Identity],
        force: bool,
        before_writes: F,
    ) -> Result<RecoveryKeyRotation, MemError>
    where
        F: FnOnce(&RecoveryForceNotice<'_>) -> Result<(), MemError>,
    {
        self.store
            .rotate_recovery_key_with_notice_inner(
                self.lock.as_ref(),
                new_recovery_key.into(),
                founder_identities,
                force,
                before_writes,
            )
            .await
    }

    /// Guarded [`MemoryStore::recover_founder`] under this held session.
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::recover_founder`].
    pub async fn recover_founder<S: Signer>(
        &mut self,
        recovery_signer: &S,
        fresh_recovery_key: impl Into<crate::identity::RecoveryPublicKey>,
        options: RecoverFounderOptions<'_>,
    ) -> Result<FounderRecovery, MemError> {
        self.store
            .recover_founder_with_notice_inner(
                self.lock.as_ref(),
                recovery_signer,
                fresh_recovery_key.into(),
                options,
                |_| Ok(()),
            )
            .await
    }

    /// Guarded [`MemoryStore::recover_founder_with_notice`] under this held
    /// session.
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::recover_founder_with_notice`].
    pub async fn recover_founder_with_notice<S: Signer, F>(
        &mut self,
        recovery_signer: &S,
        fresh_recovery_key: impl Into<crate::identity::RecoveryPublicKey>,
        options: RecoverFounderOptions<'_>,
        before_writes: F,
    ) -> Result<FounderRecovery, MemError>
    where
        F: FnOnce(&[RecoveryMigrationIssue]) -> Result<(), MemError>,
    {
        self.store
            .recover_founder_with_notice_inner(
                self.lock.as_ref(),
                recovery_signer,
                fresh_recovery_key.into(),
                options,
                before_writes,
            )
            .await
    }

    /// Guarded [`MemoryStore::rotate_key`] under this held session.
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::rotate_key`].
    pub async fn rotate_key(&mut self, known_max_epoch: u64) -> Result<RotationOutcome, MemError> {
        self.store
            .rotate_key_inner(self.lock.as_ref(), known_max_epoch)
            .await
    }

    /// `provision --accept-rekey`: publish the live member list again with
    /// the encryption-key commitment of each member in `members` moved to its
    /// pending re-key (see [`MemoryStore::pending_member_rekeys`]). Returns
    /// the re-keys adopted.
    ///
    /// # Errors
    ///
    /// [`MemError::Unauthorized`] naming a member with no pending re-key, or
    /// what [`MemoryStore::publish_membership`] reports.
    pub async fn accept_member_rekeys(
        &mut self,
        members: &BTreeSet<Ss58>,
    ) -> Result<Vec<crate::PendingRekey>, MemError> {
        self.store
            .accept_member_rekeys_inner(self.lock.as_ref(), members)
            .await
    }

    /// `provision --retire-v2`: set the founder-signed `/v2` retire marker
    /// when the proof that no reader still depends on a `/v2` wrap holds,
    /// else change nothing and return what blocked it.
    ///
    /// # Errors
    ///
    /// [`MemError::ManifestUnavailable`], [`MemError::Unauthorized`] for a
    /// signer other than the founder, or what reading the bucket or
    /// publishing reports.
    pub async fn retire_legacy_wraps(
        &mut self,
        identities: &[Identity],
    ) -> Result<super::RetireOutcome, MemError> {
        self.store
            .retire_legacy_wraps_inner(self.lock.as_ref(), identities)
            .await
    }

    /// `provision --retire-classical`: publish the founder-signed retirement of
    /// classical-only signatures (and of `/v2` wraps) when the proof that no
    /// reader still depends on one holds, else change nothing and return what
    /// blocked it.
    ///
    /// # Errors
    ///
    /// As [`retire_legacy_wraps`](Self::retire_legacy_wraps).
    pub async fn retire_classical_signatures(
        &mut self,
        identities: &[Identity],
    ) -> Result<super::RetireOutcome, MemError> {
        self.store
            .retire_classical_signatures_inner(self.lock.as_ref(), identities)
            .await
    }

    /// Guarded [`MemoryStore::provision_members`] under this held session.
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::provision_members`].
    pub async fn provision_members(&mut self) -> Result<Provisioned, MemError> {
        self.store.provision_members_inner(self.lock.as_ref()).await
    }

    /// Guarded [`MemoryStore::publish_rotating_founder_key`] under this held
    /// session.
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::publish_rotating_founder_key`].
    pub async fn publish_rotating_founder_key(
        &mut self,
        identity: &Identity,
    ) -> Result<Joined, MemError> {
        self.store
            .publish_rotating_founder_key_inner(self.lock.as_ref(), identity)
            .await
    }

    /// Guarded [`MemoryStore::preflight_initial_manifest_rotation`] under this
    /// held session.
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::preflight_initial_manifest_rotation`].
    pub async fn preflight_initial_manifest_rotation(
        &mut self,
        identities: &[Identity],
    ) -> Result<bool, MemError> {
        self.store
            .preflight_initial_manifest_rotation_inner(self.lock.as_ref(), identities)
            .await
    }

    /// Guarded [`MemoryStore::adopt_shared_epoch_keys`] under this held
    /// session.
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::adopt_shared_epoch_keys`].
    pub async fn adopt_shared_epoch_keys(
        &mut self,
        identity: &Identity,
    ) -> Result<Vec<u64>, MemError> {
        self.store
            .adopt_shared_epoch_keys_inner(self.lock.as_ref(), identity)
            .await
    }

    /// Guarded [`MemoryStore::share_epoch_keys`] under this held session.
    ///
    /// # Errors
    ///
    /// As [`MemoryStore::share_epoch_keys`].
    pub async fn share_epoch_keys(&mut self, identity: &Identity) -> Result<KeyShares, MemError> {
        self.store
            .share_epoch_keys_inner(self.lock.as_ref(), identity)
            .await
    }
}

impl MemoryStore {
    /// Start an exclusive admin session, acquiring this team's cross-process
    /// `admin.lock` once when confirmed-roster enforcement is configured
    /// ([`with_confirmed_roster`](Self::with_confirmed_roster)).
    ///
    /// Hold the returned [`AdminSession`] across an entire founder or
    /// key-sharing command so `admin.lock` is taken once at the outermost level
    /// and never contended with itself.
    ///
    /// # Errors
    ///
    /// [`MemError::StateDirUnavailable`], [`MemError::AdminLockBusy`], or
    /// [`MemError::AdminLockUnavailable`] when confirmed-roster enforcement is
    /// configured and the lock cannot be acquired.
    pub async fn begin_admin_session(&self) -> Result<AdminSession<'_>, MemError> {
        let lock = match &self.confirmed_roster {
            Some(config) => Some(config.acquire_lock(&self.team).await?),
            None => None,
        };
        Ok(AdminSession { store: self, lock })
    }

    /// Read-only inspection of the bucket's strictly scanned manifests against
    /// this machine's local `confirmed-roster.json`. Never acquires
    /// `admin.lock` and never writes any local file or bucket object.
    ///
    /// # Errors
    ///
    /// Any strict bucket listing or fetch failure (except oversized objects,
    /// which are ignored as non-candidates).
    pub async fn inspect_roster(&self) -> Result<RosterInspection, MemError> {
        let scan = self.scan_manifests_strict().await?;
        let anchor = resolve_anchor_founder(&scan.valid, self.founder.as_ref());
        let bucket_chain = anchor
            .as_ref()
            .map(|a| elect_chain(scan.valid.clone(), a))
            .unwrap_or_default();

        let classified = self
            .classify_roster_status(&scan.valid, scan.any_manifest_objects, &bucket_chain)
            .await?;

        Ok(RosterInspection {
            team: self.team.clone(),
            pinned_founder: self.founder.clone(),
            anchor,
            file_size: classified.file_size,
            status: classified.status,
            post_recovery_wraps: classified.post_recovery_wraps,
            unconfirmed_post_recovery_hint: classified.unconfirmed_post_recovery_hint,
        })
    }

    async fn inspect_post_recovery_wraps(
        &self,
        confirmed_chain: &[TeamManifest],
    ) -> Result<Option<PostRecoveryWrapWarning>, MemError> {
        Ok(self
            .scan_historical_post_recovery_wraps(confirmed_chain, 0)
            .await?
            .and_then(|scan| {
                (scan.highest_within_cap.is_some() || scan.ignored_huge_epoch.is_some()).then_some(
                    PostRecoveryWrapWarning {
                        historical_epoch: scan.highest_within_cap,
                        newest_accepted_epoch: scan.newest_accepted_epoch,
                        ignored_huge_epoch: scan.ignored_huge_epoch,
                    },
                )
            }))
    }

    async fn classify_state_dir_unavailable(
        &self,
        bucket_valid: &[TeamManifest],
        bucket_chain: &[TeamManifest],
    ) -> ClassifiedRosterStatus {
        let unconfirmed_post_recovery_hint = if bucket_chain.is_empty() {
            UnconfirmedPostRecoveryHintStatus::None
        } else {
            self.inspect_unconfirmed_post_recovery_hint(bucket_valid, bucket_chain, &[])
                .await
        };
        ClassifiedRosterStatus {
            file_size: None,
            status: RosterStatus::StateDirUnavailable,
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint,
        }
    }

    async fn classify_roster_status(
        &self,
        bucket_valid: &[TeamManifest],
        any_manifest_objects: bool,
        bucket_chain: &[TeamManifest],
    ) -> Result<ClassifiedRosterStatus, MemError> {
        let Some(config) = &self.confirmed_roster else {
            return Ok(self
                .classify_state_dir_unavailable(bucket_valid, bucket_chain)
                .await);
        };
        let loaded = match config.load_readonly_with_size(&self.team) {
            Ok(loaded) => loaded,
            Err(MemError::StateDirUnavailable { .. }) => {
                return Ok(self
                    .classify_state_dir_unavailable(bucket_valid, bucket_chain)
                    .await);
            }
            Err(MemError::ConfirmedRosterInvalid { reason, .. }) => {
                return Ok(ClassifiedRosterStatus::simple(
                    None,
                    RosterStatus::LocalFileInvalid {
                        detail: reason.to_string(),
                    },
                ));
            }
            Err(err) => return Err(err),
        };
        let (saved, file_size) = loaded.unzip();

        let mut confirmed_chain_for_scan = None;
        let status = match saved.map(|r| r.state().clone()) {
            None => {
                let first_time_setup = if bucket_chain.is_empty() && !any_manifest_objects {
                    self.blob
                        .list(&wrapped_keys_prefix(&self.team))
                        .await?
                        .is_empty()
                } else {
                    false
                };
                RosterStatus::NotConfirmed {
                    tip: bucket_chain.last().cloned(),
                    chain_len: bucket_chain.len(),
                    first_time_setup,
                }
            }
            Some(ConfirmedRosterState::NoManifest) => RosterStatus::ConfirmedNoManifest {
                bucket_tip: bucket_chain.last().cloned(),
                chain_len: bucket_chain.len(),
            },
            Some(ConfirmedRosterState::Pending { base, pending }) => {
                self.classify_pending_status(&base, *pending, bucket_valid)?
            }
            Some(ConfirmedRosterState::Chain(saved_chain)) => {
                let (chain_status, resolved_chain) = classify_chain_status(
                    &self.team,
                    self.founder.as_ref(),
                    &saved_chain,
                    bucket_valid,
                )?;
                confirmed_chain_for_scan = resolved_chain;
                chain_status
            }
        };

        let (post_recovery_wraps, unconfirmed_post_recovery_hint) =
            if let Some(chain) = &confirmed_chain_for_scan {
                let confirmed_warn = self.inspect_post_recovery_wraps(chain).await?;
                let confirmed_retired = retired_provisioners_after_handover(chain);
                let unconfirmed = self
                    .inspect_unconfirmed_post_recovery_hint(bucket_valid, chain, &confirmed_retired)
                    .await;
                (confirmed_warn, unconfirmed)
            } else if matches!(
                status,
                RosterStatus::NotConfirmed { .. } | RosterStatus::ConfirmedNoManifest { .. }
            ) && !bucket_chain.is_empty()
            {
                let unconfirmed = self
                    .inspect_unconfirmed_post_recovery_hint(bucket_valid, bucket_chain, &[])
                    .await;
                (None, unconfirmed)
            } else {
                (None, UnconfirmedPostRecoveryHintStatus::None)
            };

        Ok(ClassifiedRosterStatus {
            file_size,
            status,
            post_recovery_wraps,
            unconfirmed_post_recovery_hint,
        })
    }

    fn classify_pending_status(
        &self,
        base: &[TeamManifest],
        pending: TeamManifest,
        bucket_valid: &[TeamManifest],
    ) -> Result<RosterStatus, MemError> {
        let base_tip_version = base.last().map(|m| m.version);
        match evaluate_pending(
            &self.team,
            self.founder.as_ref(),
            base,
            &pending,
            bucket_valid,
        ) {
            Ok((ready_to_finish, reason)) => Ok(RosterStatus::PendingPublish {
                base_tip_version,
                pending,
                ready_to_finish,
                reason,
            }),
            Err(MemError::RosterAnchorMismatch {
                expected_anchor,
                saved_anchor,
                ..
            }) => Ok(RosterStatus::AnchorMismatch {
                expected_anchor,
                saved_anchor,
            }),
            Err(err) => Err(err),
        }
    }

    /// Read-only helper for [`MemoryStore::current_manifest`]: load verified
    /// confirmed entries (never `pending`) matching `chain_anchor` via the
    /// shared [`anchored_view`] rule, without taking `admin.lock` and without
    /// ever creating, modifying, or failing reads.
    pub(super) fn load_confirmed_entries_for_read(
        &self,
        chain_anchor: Option<&Ss58>,
    ) -> Vec<TeamManifest> {
        let Some(chain_anchor) = chain_anchor else {
            return Vec::new();
        };
        let Some(config) = &self.confirmed_roster else {
            return Vec::new();
        };
        match config.load_readonly(&self.team) {
            Ok(Some(roster)) => {
                let entries = roster.confirmed_entries();
                if entries.is_empty() {
                    return Vec::new();
                }
                match anchored_view(
                    &self.team,
                    self.founder.as_ref(),
                    entries,
                    ChainKind::Confirmed,
                ) {
                    Ok(view) if &view.anchor == chain_anchor => view.suffix.to_vec(),
                    Ok(_) | Err(MemError::RosterAnchorMismatch { .. }) => {
                        tracing::warn!(
                            team = %self.team,
                            "ignoring local confirmed roster on read path because its anchor \
                             does not match the active anchor"
                        );
                        Vec::new()
                    }
                    Err(err) => {
                        tracing::warn!(
                            team = %self.team,
                            error = %err,
                            "ignoring local confirmed roster on read path"
                        );
                        Vec::new()
                    }
                }
            }
            Ok(None) | Err(MemError::StateDirUnavailable { .. }) => Vec::new(),
            Err(err) => {
                tracing::warn!(
                    team = %self.team,
                    error = %err,
                    "ignoring unreadable or invalid local confirmed roster file on read path"
                );
                Vec::new()
            }
        }
    }

    /// Acquire `admin.lock` for a single direct library call when `confirmed_roster`
    /// is configured, or `Ok(None)` when unconfigured.
    pub(super) async fn acquire_admin_lock_if_configured(
        &self,
    ) -> Result<Option<AdminLockGuard>, MemError> {
        match &self.confirmed_roster {
            Some(config) => Ok(Some(config.acquire_lock(&self.team).await?)),
            None => Ok(None),
        }
    }

    /// Resolve the roster for a founder/admin operation: strictly when
    /// `guard` is `Some` (confirmed-roster enforcement enabled), or via
    /// [`current_manifest`](Self::current_manifest) when `guard` is `None`
    /// (unguarded library/test mode).
    pub(super) async fn resolve_for_admin_op(
        &self,
        guard: Option<&AdminLockGuard>,
    ) -> Result<ResolvedRoster, MemError> {
        if let Some(guard) = guard {
            self.resolve_strict_under_lock(guard, None).await
        } else {
            let manifest = self.current_manifest().await?;
            Ok(ResolvedRoster {
                chain: manifest.into_iter().collect(),
            })
        }
    }

    /// Resolve the roster for a founder/admin operation that also chooses an
    /// epoch (`rotate_key`, `recover_founder`), returning both the elected or
    /// confirmed chain and the bucket's valid manifests from the same single
    /// manifest scan.
    pub(super) async fn resolve_for_admin_op_with_manifests(
        &self,
        guard: Option<&AdminLockGuard>,
    ) -> Result<AdminResolution, MemError> {
        if let Some(guard) = guard {
            self.resolve_strict_under_lock_with_manifests(guard, None)
                .await
        } else {
            self.current_manifest_strict_with_bucket_valid().await
        }
    }

    /// On first-time setup (no confirmed file yet and no manifest), durably
    /// save the explicit `NoManifest` state before a non-manifest bucket write
    /// (`_keys/` or `_memberkeys/`).
    pub(super) fn persist_no_manifest_if_unconfirmed(
        &self,
        guard: Option<&AdminLockGuard>,
        resolved: &ResolvedRoster,
    ) -> Result<(), MemError> {
        let Some(guard) = guard else {
            return Ok(());
        };
        if !resolved.chain.is_empty() {
            return Ok(());
        }
        if guard.load(&self.team)?.is_none() {
            let roster = ConfirmedRoster::no_manifest(self.team.clone());
            guard.save_durably(&roster, ConfirmedWriteKind::Confirm)?;
        }
        Ok(())
    }

    /// Internal strict resolver executed under the held `AdminLockGuard`.
    pub(super) async fn resolve_strict_under_lock(
        &self,
        guard: &AdminLockGuard,
        code: Option<RosterCodeInput>,
    ) -> Result<ResolvedRoster, MemError> {
        self.resolve_strict_under_lock_with_manifests(guard, code)
            .await
            .map(|admin| admin.resolved)
    }

    async fn resolve_strict_under_lock_with_manifests(
        &self,
        guard: &AdminLockGuard,
        code: Option<RosterCodeInput>,
    ) -> Result<AdminResolution, MemError> {
        let saved = guard.load(&self.team)?;
        let scan = self.scan_manifests_strict().await?;
        let bucket_valid = scan.valid;
        let bucket_anchor = resolve_anchor_founder(&bucket_valid, self.founder.as_ref());
        let bucket_chain = bucket_anchor
            .as_ref()
            .map(|a| elect_chain(bucket_valid.clone(), a))
            .unwrap_or_default();

        let resolved = match saved.map(|r| r.state().clone()) {
            Some(ConfirmedRosterState::Pending { base, pending }) => {
                self.resolve_pending_under_lock(guard, base, *pending, &bucket_valid, code)?
            }
            Some(ConfirmedRosterState::Chain(saved_chain)) => {
                let resolved_chain = reconcile_chain_against_bucket(
                    &self.team,
                    self.founder.as_ref(),
                    &saved_chain,
                    &bucket_valid,
                    ChainKind::Confirmed,
                )?;
                if let Some(supplied) = code {
                    let expected = resolved_chain
                        .last()
                        .map(|tip| RosterCodeInput::Manifest(RosterCode::for_manifest(tip)));
                    if Some(supplied) != expected {
                        return Err(MemError::RosterCodeMismatch {
                            team: self.team.clone(),
                            supplied,
                        });
                    }
                }
                if resolved_chain.len() > saved_chain.len() {
                    let extended =
                        ConfirmedRoster::from_chain(self.team.clone(), resolved_chain.clone())
                            .map_err(|reason| MemError::ConfirmedRosterInvalid {
                                path: guard.file_path(),
                                reason,
                            })?;
                    guard.save_durably(&extended, ConfirmedWriteKind::Confirm)?;
                }
                ResolvedRoster {
                    chain: resolved_chain,
                }
            }
            Some(ConfirmedRosterState::NoManifest) => {
                self.resolve_from_no_manifest_under_lock(guard, bucket_chain, code)?
            }
            None => {
                self.resolve_without_file_under_lock(
                    guard,
                    bucket_chain,
                    scan.any_manifest_objects,
                    code,
                )
                .await?
            }
        };
        Ok(AdminResolution {
            resolved,
            bucket_valid,
        })
    }

    fn resolve_pending_under_lock(
        &self,
        guard: &AdminLockGuard,
        base: Vec<TeamManifest>,
        pending: TeamManifest,
        bucket_valid: &[TeamManifest],
        code: Option<RosterCodeInput>,
    ) -> Result<ResolvedRoster, MemError> {
        let (ready_to_finish, detail) = evaluate_pending(
            &self.team,
            self.founder.as_ref(),
            &base,
            &pending,
            bucket_valid,
        )?;
        if !ready_to_finish {
            return Err(MemError::RosterPublishPending {
                team: self.team.clone(),
                version: pending.version,
                detail,
            });
        }
        if let Some(supplied) = code {
            let expected = RosterCodeInput::Manifest(RosterCode::for_manifest(&pending));
            if supplied != expected {
                return Err(MemError::RosterCodeMismatch {
                    team: self.team.clone(),
                    supplied,
                });
            }
        }
        let mut chain = base;
        chain.push(pending);
        let confirmed =
            ConfirmedRoster::from_chain(self.team.clone(), chain.clone()).map_err(|reason| {
                MemError::ConfirmedRosterInvalid {
                    path: guard.file_path(),
                    reason,
                }
            })?;
        guard.save_durably(&confirmed, ConfirmedWriteKind::FinishPending)?;
        Ok(ResolvedRoster { chain })
    }

    fn resolve_from_no_manifest_under_lock(
        &self,
        guard: &AdminLockGuard,
        bucket_chain: Vec<TeamManifest>,
        code: Option<RosterCodeInput>,
    ) -> Result<ResolvedRoster, MemError> {
        let Some(tip) = bucket_chain.last() else {
            if let Some(supplied) = code
                && supplied != RosterCodeInput::None
            {
                return Err(MemError::RosterCodeMismatch {
                    team: self.team.clone(),
                    supplied,
                });
            }
            return Ok(ResolvedRoster { chain: Vec::new() });
        };

        // A manifest appeared after the `none` state: require explicit
        // confirmation rather than treating `none` as the start of its chain.
        let expected = RosterCodeInput::Manifest(RosterCode::for_manifest(tip));
        match code {
            None => Err(MemError::RosterConfirmationRequired {
                team: self.team.clone(),
                has_manifest: true,
            }),
            Some(supplied) if supplied != expected => Err(MemError::RosterCodeMismatch {
                team: self.team.clone(),
                supplied,
            }),
            Some(_) => {
                let confirmed =
                    ConfirmedRoster::from_chain(self.team.clone(), bucket_chain.clone()).map_err(
                        |reason| MemError::ConfirmedRosterInvalid {
                            path: guard.file_path(),
                            reason,
                        },
                    )?;
                guard.save_durably(&confirmed, ConfirmedWriteKind::Confirm)?;
                Ok(ResolvedRoster {
                    chain: bucket_chain,
                })
            }
        }
    }

    async fn resolve_without_file_under_lock(
        &self,
        guard: &AdminLockGuard,
        bucket_chain: Vec<TeamManifest>,
        any_manifest_objects: bool,
        code: Option<RosterCodeInput>,
    ) -> Result<ResolvedRoster, MemError> {
        if let Some(tip) = bucket_chain.last() {
            let expected = RosterCodeInput::Manifest(RosterCode::for_manifest(tip));
            return match code {
                None => Err(MemError::RosterConfirmationRequired {
                    team: self.team.clone(),
                    has_manifest: true,
                }),
                Some(supplied) if supplied != expected => Err(MemError::RosterCodeMismatch {
                    team: self.team.clone(),
                    supplied,
                }),
                Some(_) => {
                    let confirmed =
                        ConfirmedRoster::from_chain(self.team.clone(), bucket_chain.clone())
                            .map_err(|reason| MemError::ConfirmedRosterInvalid {
                                path: guard.file_path(),
                                reason,
                            })?;
                    guard.save_durably(&confirmed, ConfirmedWriteKind::Confirm)?;
                    Ok(ResolvedRoster {
                        chain: bucket_chain,
                    })
                }
            };
        }

        // No valid manifest elected from the bucket.
        match code {
            Some(RosterCodeInput::None) => {
                let confirmed = ConfirmedRoster::no_manifest(self.team.clone());
                guard.save_durably(&confirmed, ConfirmedWriteKind::Confirm)?;
                Ok(ResolvedRoster { chain: Vec::new() })
            }
            Some(supplied @ RosterCodeInput::Manifest(_)) => Err(MemError::RosterCodeMismatch {
                team: self.team.clone(),
                supplied,
            }),
            None => {
                let keys_empty = self
                    .blob
                    .list(&wrapped_keys_prefix(&self.team))
                    .await?
                    .is_empty();
                if any_manifest_objects || !keys_empty {
                    return Err(MemError::RosterConfirmationRequired {
                        team: self.team.clone(),
                        has_manifest: false,
                    });
                }
                Ok(ResolvedRoster { chain: Vec::new() })
            }
        }
    }

    /// WS-C: the unguarded publish paths get the same successor check the
    /// guarded one makes through `verify_chain`: never write a link the
    /// chain's authorities refuse after `base_chain`'s tip (one that drops or
    /// alters the format-3 record, commitments or retire marker included).
    fn refuse_unless_successor(
        &self,
        base_chain: &[TeamManifest],
        manifest: &TeamManifest,
    ) -> Result<(), MemError> {
        let Some(tip) = base_chain.last() else {
            return Ok(());
        };
        if crate::identity::authority_of(tip, manifest).is_some() {
            return Ok(());
        }
        let reason = crate::identity::successor_regression(tip, manifest).map_or_else(
            || "its signer has no authority after it".to_owned(),
            |regression| regression.to_string(),
        );
        Err(MemError::Malformed(format!(
            "refusing to publish manifest version {} for team {} on top of version {}: {reason}",
            manifest.version, self.team, tip.version
        )))
    }

    /// WS-C: publish a link that introduces a key epoch (a rotation's)
    /// without an admin lock: only into an empty version slot (create-only
    /// where the backend enforces it) and read back, so two founder machines
    /// racing for one version cannot both go on to key the epoch their link
    /// records. The guarded path makes the same checks in
    /// [`publish_and_record_manifest_with_guard`](Self::publish_and_record_manifest_with_guard).
    ///
    /// # Errors
    ///
    /// [`MemError::RosterConflict`] when the slot is taken or the read-back
    /// shows another writer's link; the successor refusal; or whatever the
    /// bucket reports.
    pub(super) async fn publish_epoch_link_unguarded(
        &self,
        base_chain: &[TeamManifest],
        manifest: &TeamManifest,
    ) -> Result<(), MemError> {
        self.refuse_unless_successor(base_chain, manifest)?;
        let key = manifest_key(&manifest.team, manifest.version);
        let conflict = || MemError::RosterConflict {
            team: self.team.clone(),
            detail: format!(
                "another writer published manifest version {} while this machine rotated \
                 (no key was written); retry the rotation",
                manifest.version
            ),
        };
        if !matches!(read_slot(self.blob.as_ref(), &key).await?, Slot::Missing) {
            return Err(conflict());
        }
        let outcome = match self.create_only().await {
            CreateOnly::Enforced => {
                publish_manifest_create_only(self.blob.as_ref(), manifest).await?
            }
            CreateOnly::NotEnforced => {
                publish_manifest(self.blob.as_ref(), manifest).await?;
                CreateOutcome::Created
            }
        };
        let expected = serde_json::to_vec(manifest)?;
        if outcome == CreateOutcome::AlreadyExists
            || self
                .blob
                .get_capped(&key, MAX_MANIFEST_OBJECT_BYTES)
                .await?
                != expected
        {
            return Err(conflict());
        }
        self.update_watermark_and_marker(manifest).await;
        Ok(())
    }

    /// Save-before-publishing protocol when `guard` is `Some`, or direct
    /// publish + watermark/marker update when `guard` is `None`.
    pub(super) async fn publish_and_record_manifest_with_guard(
        &self,
        guard: Option<&AdminLockGuard>,
        base_chain: &[TeamManifest],
        manifest: &TeamManifest,
    ) -> Result<(), MemError> {
        let Some(guard) = guard else {
            self.refuse_unless_successor(base_chain, manifest)?;
            return self.publish_and_record_manifest(manifest).await;
        };

        // Verify `manifest` extends `base_chain` under the chain rules and the
        // anchored view, and confirm both `Pending` and final `Chain` fit
        // within the local byte cap before any write.
        let mut extended = base_chain.to_vec();
        extended.push(manifest.clone());
        verify_chain(&self.team, &extended).map_err(|reason| {
            MemError::Malformed(format!(
                "refusing to publish manifest version {} for team {}: {reason}",
                manifest.version, self.team
            ))
        })?;
        if let Some(pinned) = &self.founder
            && base_chain.is_empty()
            && &manifest.founder != pinned
        {
            return Err(MemError::Unauthorized(format!(
                "only the pinned team founder may publish the initial manifest: {:?} is not \
                 founder {:?}",
                manifest.founder.as_str(),
                pinned.as_str()
            )));
        }
        let _ = anchored_view(
            &self.team,
            self.founder.as_ref(),
            &extended,
            ChainKind::Pending,
        )?;

        let pending_roster =
            ConfirmedRoster::with_pending(self.team.clone(), base_chain.to_vec(), manifest.clone())
                .map_err(|reason| MemError::ConfirmedRosterInvalid {
                    path: guard.file_path(),
                    reason,
                })?;
        let final_roster =
            ConfirmedRoster::from_chain(self.team.clone(), extended).map_err(|reason| {
                MemError::ConfirmedRosterInvalid {
                    path: guard.file_path(),
                    reason,
                }
            })?;
        guard.check_size(&pending_roster)?;
        guard.check_size(&final_roster)?;

        let expected_bytes = serde_json::to_vec(manifest)?;

        // Durably save `pending` before any bucket write.
        guard.save_durably(&pending_roster, ConfirmedWriteKind::Pending)?;

        // Read target slot (must be empty), publish, read back exact bytes, and
        // require strict resolution to elect `manifest` as the tip. Every
        // failure after `pending` is saved wraps the source error in
        // `RosterPublishOutcomeUnknown` so callers know `pending` exists
        // locally and the publish may or may not have landed.
        if let Err(source) = self
            .publish_and_verify_manifest_slot(base_chain, manifest, &expected_bytes)
            .await
        {
            return Err(MemError::RosterPublishOutcomeUnknown {
                team: self.team.clone(),
                version: manifest.version,
                source: Box::new(source),
            });
        }

        // Durably turn `pending` into the confirmed tip.
        if let Err(err) = guard.save_durably(&final_roster, ConfirmedWriteKind::FinishPending) {
            let source = match err {
                MemError::Io(io_err) => io_err,
                other => std::io::Error::other(other.to_string()),
            };
            return Err(MemError::RosterPublishedButConfirmationFailed {
                team: self.team.clone(),
                version: manifest.version,
                path: guard.file_path(),
                source,
            });
        }

        // Update the in-memory watermark and best-effort durable marker.
        self.update_watermark_and_marker(manifest).await;
        Ok(())
    }

    async fn publish_and_verify_manifest_slot(
        &self,
        base_chain: &[TeamManifest],
        manifest: &TeamManifest,
        expected_bytes: &[u8],
    ) -> Result<(), MemError> {
        let key = manifest_key(&manifest.team, manifest.version);
        match read_slot(self.blob.as_ref(), &key).await? {
            Slot::Missing => {}
            Slot::Bytes(_) | Slot::Oversized { .. } => {
                return Err(MemError::RosterConflict {
                    team: self.team.clone(),
                    detail: format!("target slot {key} is not empty"),
                });
            }
        }

        // Create-only where the backend enforces it, so a manifest another
        // founder machine published between the check above and this write is
        // not overwritten. Elsewhere a plain write, and the read-back below is
        // the only guard.
        let outcome = match self.create_only().await {
            CreateOnly::Enforced => {
                publish_manifest_create_only(self.blob.as_ref(), manifest).await?
            }
            CreateOnly::NotEnforced => {
                publish_manifest(self.blob.as_ref(), manifest).await?;
                CreateOutcome::Created
            }
        };

        let read_back = self
            .blob
            .get_capped(&key, MAX_MANIFEST_OBJECT_BYTES)
            .await?;
        if read_back != expected_bytes {
            if outcome == CreateOutcome::AlreadyExists {
                return Err(MemError::RosterConflict {
                    team: self.team.clone(),
                    detail: format!("target slot {key} was filled concurrently"),
                });
            }
            return Err(MemError::Storage(format!(
                "read-back of {key} did not match the published bytes"
            )));
        }

        let scan = self.scan_manifests_strict().await?;
        let (elected_as_tip, reason) = evaluate_pending(
            &self.team,
            self.founder.as_ref(),
            base_chain,
            manifest,
            &scan.valid,
        )?;
        if !elected_as_tip {
            return Err(MemError::RosterConflict {
                team: self.team.clone(),
                detail: format!("post-publish strict resolution did not elect it as tip: {reason}"),
            });
        }
        Ok(())
    }

    async fn plan_restore(
        &self,
        target_chain: &[TeamManifest],
        had_pending: bool,
    ) -> Result<(Vec<PlannedRestoreSlot>, Vec<TeamManifest>, Option<u64>), MemError> {
        let kind = if had_pending {
            ChainKind::Pending
        } else {
            ChainKind::Confirmed
        };
        let view = anchored_view(&self.team, self.founder.as_ref(), target_chain, kind)?;
        let saved_genesis_anchor = &view.full[0].founder;

        let scan = self.scan_manifests_strict().await?;
        let target_index = ManifestIndex::from_slice(view.full);
        check_unpinned_genesis_anchor(
            &self.team,
            self.founder.as_ref(),
            &view,
            &target_index,
            &scan.valid,
        )?;

        let mut plan = Vec::with_capacity(view.full.len());
        let mut replaced_versions = BTreeSet::new();
        for (idx, entry) in view.full.iter().enumerate() {
            let pred = idx.checked_sub(1).map(|prev| &view.full[prev]);
            let is_pending = had_pending && idx + 1 == view.full.len();
            let slot_plan = self
                .plan_restore_slot(entry, pred, saved_genesis_anchor, &view.anchor, is_pending)
                .await?;
            if slot_plan.action == RestoreSlotAction::Replace {
                replaced_versions.insert(entry.version);
            }
            plan.push(slot_plan);
        }

        // Verify that no authorized history in the bucket conflicts with
        // `view.suffix` (including authorized newer branches or gap entries).
        let mut simulated: Vec<TeamManifest> = scan
            .valid
            .iter()
            .filter(|m| !replaced_versions.contains(&m.version))
            .cloned()
            .collect();
        let simulated_index = ManifestIndex::from_slice(&simulated);
        let to_add: Vec<TeamManifest> = view
            .full
            .iter()
            .filter(|entry| !simulated_index.contains(entry))
            .cloned()
            .collect();
        simulated.extend(to_add);

        let elected_after = elect_chain(simulated, &view.anchor);
        if !elected_after.starts_with(view.suffix) {
            return Err(MemError::RosterConflict {
                team: self.team.clone(),
                detail: "the bucket holds an authorized manifest history that does not extend \
                         the saved chain"
                    .to_owned(),
            });
        }
        let elected_after_index = ManifestIndex::from_slice(&elected_after);
        let bucket_chain = elect_chain(scan.valid, &view.anchor);
        if !bucket_chain
            .iter()
            .all(|m| elected_after_index.contains_signed(m))
        {
            return Err(MemError::RosterConflict {
                team: self.team.clone(),
                detail: "the bucket elects an authorized conflicting branch that does not extend \
                         the saved chain"
                    .to_owned(),
            });
        }

        let planned_full = extend_full_history(&self.team, &view, &elected_after)?;

        // If `restore` is about to publish an unpublished `pending` recovery
        // handover manifest, verify the bucket wrap/keycheck prerequisites
        // before any publish occurs so `restore` cannot skip recovery checks.
        let mut pending_recovery_epoch = None;
        if had_pending
            && view.full.len() >= 2
            && plan
                .last()
                .is_some_and(|slot| slot.action != RestoreSlotAction::Keep)
        {
            let base_tip = &view.full[view.full.len() - 2];
            let pending = &view.full[view.full.len() - 1];
            if is_recovery_handover(base_tip, pending) {
                pending_recovery_epoch = self
                    .verify_pending_recovery_handover_for_restore(base_tip, pending)
                    .await?;
            }
        }

        Ok((plan, planned_full, pending_recovery_epoch))
    }

    async fn plan_restore_slot(
        &self,
        entry: &TeamManifest,
        predecessor: Option<&TeamManifest>,
        saved_genesis_anchor: &Ss58,
        active_anchor: &Ss58,
        is_pending: bool,
    ) -> Result<PlannedRestoreSlot, MemError> {
        let key = manifest_key(&self.team, entry.version);
        let bytes = serde_json::to_vec(entry)?;
        let (action, expected_before_replace) = match read_slot(self.blob.as_ref(), &key).await? {
            Slot::Missing => (RestoreSlotAction::Create, None),
            Slot::Oversized { .. } => (RestoreSlotAction::Replace, Some(SlotSnapshot::Oversized)),
            Slot::Bytes(raw) => {
                if let Ok(existing) = serde_json::from_slice::<TeamManifest>(&raw) {
                    if existing == *entry {
                        (RestoreSlotAction::Keep, None)
                    } else if replaces_stripped_twin(entry, &existing) {
                        // The slot holds this very manifest with its hybrid
                        // signature stripped, which a pre-format-3 manifest
                        // still verifies without: restore the signed original.
                        (RestoreSlotAction::Replace, Some(SlotSnapshot::Bytes(raw)))
                    } else if is_authorized_conflict_at_slot(
                        &self.team,
                        self.founder.as_ref(),
                        &existing,
                        entry.version,
                        predecessor,
                        saved_genesis_anchor,
                        active_anchor,
                    ) {
                        return Err(MemError::RosterConflict {
                            team: self.team.clone(),
                            detail: format!(
                                "slot {key} holds a different authorized manifest at version {}",
                                entry.version
                            ),
                        });
                    } else {
                        (RestoreSlotAction::Replace, Some(SlotSnapshot::Bytes(raw)))
                    }
                } else {
                    (RestoreSlotAction::Replace, Some(SlotSnapshot::Bytes(raw)))
                }
            }
        };
        Ok(PlannedRestoreSlot {
            manifest: entry.clone(),
            bytes,
            object_key: key,
            is_pending,
            action,
            expected_before_replace,
        })
    }

    async fn execute_restore_plan(&self, plan: &[PlannedRestoreSlot]) -> Result<(), MemError> {
        for slot in plan {
            match slot.action {
                RestoreSlotAction::Keep => {}
                RestoreSlotAction::Create => {
                    self.restore_create_slot(slot).await?;
                }
                RestoreSlotAction::Replace => {
                    self.restore_replace_slot(slot).await?;
                }
            }
        }
        Ok(())
    }

    async fn restore_create_slot(&self, slot: &PlannedRestoreSlot) -> Result<(), MemError> {
        match self
            .blob
            .put_if_absent(&slot.object_key, slot.bytes.clone())
            .await?
        {
            CreateOutcome::Created => {
                let read_back = self
                    .blob
                    .get_capped(&slot.object_key, MAX_MANIFEST_OBJECT_BYTES)
                    .await?;
                if read_back != slot.bytes {
                    return Err(MemError::RosterRestoreRefused {
                        team: self.team.clone(),
                        detail: format!(
                            "read-back of {} after create-only write did not match written bytes",
                            slot.object_key
                        ),
                    });
                }
                Ok(())
            }
            CreateOutcome::AlreadyExists => {
                let read_back = self
                    .blob
                    .get_capped(&slot.object_key, MAX_MANIFEST_OBJECT_BYTES)
                    .await?;
                if serde_json::from_slice::<TeamManifest>(&read_back)
                    .ok()
                    .as_ref()
                    == Some(&slot.manifest)
                {
                    Ok(())
                } else {
                    Err(MemError::RosterRestoreRefused {
                        team: self.team.clone(),
                        detail: format!(
                            "slot {} was populated concurrently during restore with different \
                             content",
                            slot.object_key
                        ),
                    })
                }
            }
        }
    }

    async fn restore_replace_slot(&self, slot: &PlannedRestoreSlot) -> Result<(), MemError> {
        // Second read immediately before writing so we never overwrite a slot
        // that changed after the initial plan read.
        let current = read_slot(self.blob.as_ref(), &slot.object_key).await?;
        match (&current, &slot.expected_before_replace) {
            (Slot::Bytes(raw), _)
                if serde_json::from_slice::<TeamManifest>(raw).ok().as_ref()
                    == Some(&slot.manifest) =>
            {
                return Ok(());
            }
            (Slot::Missing, _) => return self.restore_create_slot(slot).await,
            (Slot::Bytes(raw), Some(SlotSnapshot::Bytes(expected))) if raw == expected => {}
            (Slot::Oversized { .. }, Some(SlotSnapshot::Oversized)) => {}
            _ => {
                return Err(MemError::RosterRestoreRefused {
                    team: self.team.clone(),
                    detail: format!(
                        "slot {} changed between planning and write; re-run `hippius-mem admin \
                         roster restore`",
                        slot.object_key
                    ),
                });
            }
        }

        self.blob.put(&slot.object_key, slot.bytes.clone()).await?;
        let read_back = self
            .blob
            .get_capped(&slot.object_key, MAX_MANIFEST_OBJECT_BYTES)
            .await?;
        if read_back != slot.bytes {
            return Err(MemError::RosterRestoreRefused {
                team: self.team.clone(),
                detail: format!(
                    "read-back of {} after replace did not match written bytes",
                    slot.object_key
                ),
            });
        }
        Ok(())
    }
}

/// Extract the `(target_chain, had_pending)` restore target from a loaded
/// confirmed roster, refusing `NoManifest` or missing files.
fn load_restore_target(
    team: &str,
    saved: Option<ConfirmedRoster>,
) -> Result<(Vec<TeamManifest>, bool), MemError> {
    match saved.map(|r| r.state().clone()) {
        Some(ConfirmedRosterState::Chain(entries)) => Ok((entries, false)),
        Some(ConfirmedRosterState::Pending { mut base, pending }) => {
            base.push(*pending);
            Ok((base, true))
        }
        Some(ConfirmedRosterState::NoManifest) => Err(MemError::RosterRestoreRefused {
            team: team.to_owned(),
            detail: "confirmed roster records no manifest; nothing to restore".to_owned(),
        }),
        None => Err(MemError::RosterRestoreRefused {
            team: team.to_owned(),
            detail: "no confirmed roster file exists on this machine".to_owned(),
        }),
    }
}

/// Version-keyed index of manifests for O(1)-average exact-content lookup.
///
/// Keying by `manifest.version` avoids quadratic `Vec::contains` scans over
/// long manifest chains while keeping exact `TeamManifest` equality (`==`) on
/// every lookup.
pub(super) struct ManifestIndex<'a>(HashMap<u64, Vec<&'a TeamManifest>>);

impl<'a> ManifestIndex<'a> {
    pub(super) fn from_slice(manifests: &'a [TeamManifest]) -> Self {
        let mut by_version: HashMap<u64, Vec<&'a TeamManifest>> =
            HashMap::with_capacity(manifests.len());
        for manifest in manifests {
            by_version
                .entry(manifest.version)
                .or_default()
                .push(manifest);
        }
        Self(by_version)
    }

    pub(super) fn contains(&self, target: &TeamManifest) -> bool {
        self.0
            .get(&target.version)
            .is_some_and(|slot| slot.iter().any(|existing| **existing == *target))
    }

    /// Whether the index holds `target` or a twin of it: the same signed
    /// content under the same classical signature, differing only in the
    /// post-quantum fields. A pre-format-3 hybrid manifest still verifies
    /// with those stripped, so the stripped copy is the same manifest, not a
    /// conflicting one; for the conflict checks only. Presence checks stay
    /// exact, so a chain whose hybrid link was replaced by its stripped twin
    /// reads as missing that link, which `restore` repairs.
    pub(super) fn contains_signed(&self, target: &TeamManifest) -> bool {
        self.0.get(&target.version).is_some_and(|slot| {
            slot.iter()
                .any(|existing| existing.same_signed_content(target))
        })
    }
}

/// Whether restoring `entry` over `existing` puts back a hybrid signature
/// someone stripped: the same signed manifest, `entry` hybrid, `existing` not.
fn replaces_stripped_twin(entry: &TeamManifest, existing: &TeamManifest) -> bool {
    entry.pq_signature.is_some()
        && existing.pq_signature.is_none()
        && entry.same_signed_content(existing)
}

/// Whether the saved chain being anchored is an already-confirmed chain or an
/// unfinished `[base..., pending]` publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainKind {
    Confirmed,
    Pending,
}

/// The anchored view of a non-empty saved manifest chain under the active
/// anchor.
struct AnchoredView<'a> {
    /// Anchor founder used for bucket and combined elections.
    anchor: Ss58,
    /// Full saved history (kept intact on disk; every entry must still exist in
    /// the bucket with identical content).
    full: &'a [TeamManifest],
    /// Non-empty suffix of `full` elected under `anchor`.
    suffix: &'a [TeamManifest],
}

/// Compute the anchored view of a non-empty `saved_chain` under
/// `pinned_founder`.
///
/// The pin (when set) always chooses the anchor; the local file never does:
///
/// - When unpinned (`None`) or when `pinned == saved_chain[0].founder`, the
///   anchored suffix is the entire `saved_chain`.
/// - When `pinned != saved_chain[0].founder`, the saved history is accepted
///   ONLY if `pinned` is the founder of the saved tip (or, for an unfinished
///   `Pending` publish `[base..., pending]`, the founder of `base`'s tip so a
///   subsequent recovery can complete before `founder_ss58` is updated) AND
///   [`elect_chain`] over `saved_chain` anchored at `pinned` returns exactly a
///   non-empty suffix of `saved_chain`.
/// - Any other pin returns [`MemError::RosterAnchorMismatch`].
fn anchored_view<'a>(
    team: &str,
    pinned_founder: Option<&Ss58>,
    saved_chain: &'a [TeamManifest],
    kind: ChainKind,
) -> Result<AnchoredView<'a>, MemError> {
    let Some(first) = saved_chain.first() else {
        return Err(MemError::RosterConflict {
            team: team.to_owned(),
            detail: "saved confirmed chain is empty".to_owned(),
        });
    };
    let saved_anchor = &first.founder;
    let Some(pinned) = pinned_founder else {
        return Ok(AnchoredView {
            anchor: saved_anchor.clone(),
            full: saved_chain,
            suffix: saved_chain,
        });
    };
    if pinned == saved_anchor {
        return Ok(AnchoredView {
            anchor: pinned.clone(),
            full: saved_chain,
            suffix: saved_chain,
        });
    }

    let matches_tip = saved_chain.last().is_some_and(|tip| &tip.founder == pinned);
    let matches_pending_base_tip = kind == ChainKind::Pending
        && saved_chain.len() >= 2
        && &saved_chain[saved_chain.len() - 2].founder == pinned;
    if matches_tip || matches_pending_base_tip {
        let elected = elect_chain(saved_chain.to_vec(), pinned);
        if !elected.is_empty() && saved_chain.ends_with(&elected) {
            let suffix_start = saved_chain.len() - elected.len();
            return Ok(AnchoredView {
                anchor: pinned.clone(),
                full: saved_chain,
                suffix: &saved_chain[suffix_start..],
            });
        }
    }

    Err(MemError::RosterAnchorMismatch {
        team: team.to_owned(),
        expected_anchor: pinned.clone(),
        saved_anchor: saved_anchor.clone(),
    })
}

/// Enforce the unpinned anchor rule: when no founder pin is configured and the
/// bucket has manifests, its genesis founder must match `view.anchor` (unless
/// the lowest bucket entry is already part of `view.full`, in which case a
/// lower saved entry is missing instead).
fn check_unpinned_genesis_anchor(
    team: &str,
    pinned_founder: Option<&Ss58>,
    view: &AnchoredView<'_>,
    saved_index: &ManifestIndex<'_>,
    bucket_valid: &[TeamManifest],
) -> Result<(), MemError> {
    if pinned_founder.is_none()
        && let Some(bucket_anchor) = resolve_anchor_founder(bucket_valid, None)
        && bucket_anchor != view.anchor
    {
        let lowest = bucket_valid.iter().min_by_key(|m| m.version);
        if !lowest.is_some_and(|m| saved_index.contains(m)) {
            return Err(MemError::RosterAnchorMismatch {
                team: team.to_owned(),
                expected_anchor: bucket_anchor,
                saved_anchor: view.anchor.clone(),
            });
        }
    }
    Ok(())
}

/// Append any newer manifests in `elected_suffix` (beyond `view.suffix`) onto
/// `view.full`, verifying the full resulting history with [`verify_chain`].
fn extend_full_history(
    team: &str,
    view: &AnchoredView<'_>,
    elected_suffix: &[TeamManifest],
) -> Result<Vec<TeamManifest>, MemError> {
    let mut full_resolved = view.full.to_vec();
    let newer = &elected_suffix[view.suffix.len()..];
    if !newer.is_empty() {
        full_resolved.extend_from_slice(newer);
        if let Err(reason) = verify_chain(team, &full_resolved) {
            return Err(MemError::RosterConflict {
                team: team.to_owned(),
                detail: format!(
                    "appending newer bucket manifests to the saved history failed full-chain \
                     verification: {reason}"
                ),
            });
        }
    }
    Ok(full_resolved)
}

/// Whether `existing` in canonical slot `version` is an authorized conflicting
/// manifest (which `restore` must refuse rather than overwrite).
fn is_authorized_conflict_at_slot(
    team: &str,
    pinned_founder: Option<&Ss58>,
    existing: &TeamManifest,
    version: u64,
    predecessor: Option<&TeamManifest>,
    saved_genesis_anchor: &Ss58,
    active_anchor: &Ss58,
) -> bool {
    if existing.founder_key.is_identity_point()
        || existing.team != team
        || existing.version != version
        || !existing.verify()
    {
        return false;
    }
    match predecessor {
        Some(pred) => authority_of(pred, existing).is_some(),
        None => {
            // At the genesis slot: a different manifest signed by the saved
            // genesis founder or the active anchor is an authorized conflict;
            // on an unpinned team any valid manifest at the genesis slot also
            // changes the anchor.
            &existing.founder == saved_genesis_anchor
                || &existing.founder == active_anchor
                || pinned_founder.is_none()
        }
    }
}

fn classify_chain_status(
    team: &str,
    pinned_founder: Option<&Ss58>,
    saved_chain: &[TeamManifest],
    bucket_valid: &[TeamManifest],
) -> Result<(RosterStatus, Option<Vec<TeamManifest>>), MemError> {
    let saved_tip_version = saved_chain.last().map_or(0, |m| m.version);
    match reconcile_chain_against_bucket(
        team,
        pinned_founder,
        saved_chain,
        bucket_valid,
        ChainKind::Confirmed,
    ) {
        Ok(resolved) => {
            let extended = resolved.len() > saved_chain.len();
            let chain_len = resolved.len();
            match resolved.last().cloned() {
                Some(tip) => Ok((
                    RosterStatus::Confirmed {
                        saved_tip_version,
                        tip,
                        chain_len,
                        extended,
                    },
                    Some(resolved),
                )),
                None => Ok((
                    RosterStatus::Conflict {
                        detail: "resolved chain was unexpectedly empty".to_owned(),
                    },
                    None,
                )),
            }
        }
        Err(MemError::MissingConfirmedManifests {
            missing_versions, ..
        }) => Ok((
            RosterStatus::MissingEntries {
                missing_versions,
                saved_tip_version,
            },
            None,
        )),
        Err(MemError::RosterAnchorMismatch {
            expected_anchor,
            saved_anchor,
            ..
        }) => Ok((
            RosterStatus::AnchorMismatch {
                expected_anchor,
                saved_anchor,
            },
            None,
        )),
        Err(MemError::RosterConflict { detail, .. }) => {
            Ok((RosterStatus::Conflict { detail }, None))
        }
        Err(err) => Err(err),
    }
}

/// Reconcile a non-empty `saved_chain` against `bucket_valid` using
/// [`anchored_view`] and [`elect_chain`].
///
/// Compares the bucket against `view.suffix` under `view.anchor` for both
/// elections, requires every entry in `view.full` (including entries before
/// `view.suffix`) to be present in `bucket_valid` with identical content, and
/// returns the full saved history extended by any valid newer entries (verified
/// via [`verify_chain`]).
fn reconcile_chain_against_bucket(
    team: &str,
    pinned_founder: Option<&Ss58>,
    saved_chain: &[TeamManifest],
    bucket_valid: &[TeamManifest],
    kind: ChainKind,
) -> Result<Vec<TeamManifest>, MemError> {
    let view = anchored_view(team, pinned_founder, saved_chain, kind)?;
    let saved_index = ManifestIndex::from_slice(view.full);
    check_unpinned_genesis_anchor(team, pinned_founder, &view, &saved_index, bucket_valid)?;

    let bucket_index = ManifestIndex::from_slice(bucket_valid);
    let bucket_chain = elect_chain(bucket_valid.to_vec(), &view.anchor);
    let mut combined = bucket_valid.to_vec();
    for entry in view.suffix {
        if !bucket_index.contains(entry) {
            combined.push(entry.clone());
        }
    }
    let combined_chain = elect_chain(combined, &view.anchor);
    let combined_index = ManifestIndex::from_slice(&combined_chain);

    if !combined_chain.starts_with(view.suffix)
        || !bucket_chain
            .iter()
            .all(|m| combined_index.contains_signed(m))
    {
        return Err(MemError::RosterConflict {
            team: team.to_owned(),
            detail: "the bucket holds an authorized manifest history that conflicts with this \
                     machine's confirmed chain"
                .to_owned(),
        });
    }

    let missing_versions: Vec<u64> = view
        .full
        .iter()
        .filter(|entry| !bucket_index.contains(entry))
        .map(|entry| entry.version)
        .collect();
    if !missing_versions.is_empty() {
        return Err(MemError::MissingConfirmedManifests {
            team: team.to_owned(),
            missing_versions,
        });
    }

    if bucket_chain != combined_chain || !bucket_chain.starts_with(view.suffix) {
        return Err(MemError::RosterConflict {
            team: team.to_owned(),
            detail: "bucket election disagreed with the confirmed chain".to_owned(),
        });
    }

    extend_full_history(team, &view, &bucket_chain)
}

/// Check whether `pending` (extending `base`) is present in `bucket_valid` with
/// every entry of `base` (including entries before the anchored suffix) and
/// elected as the exact tip under the active anchor.
fn evaluate_pending(
    team: &str,
    pinned_founder: Option<&Ss58>,
    base: &[TeamManifest],
    pending: &TeamManifest,
    bucket_valid: &[TeamManifest],
) -> Result<(bool, String), MemError> {
    let mut target_chain = base.to_vec();
    target_chain.push(pending.clone());
    let view = anchored_view(team, pinned_founder, &target_chain, ChainKind::Pending)?;
    let target_index = ManifestIndex::from_slice(view.full);
    check_unpinned_genesis_anchor(team, pinned_founder, &view, &target_index, bucket_valid)?;

    let bucket_index = ManifestIndex::from_slice(bucket_valid);
    if !bucket_index.contains(pending) {
        return Ok((
            false,
            format!(
                "pending manifest version {} is not present in the bucket",
                pending.version
            ),
        ));
    }
    let missing_base: Vec<u64> = base
        .iter()
        .filter(|entry| !bucket_index.contains(entry))
        .map(|entry| entry.version)
        .collect();
    if !missing_base.is_empty() {
        return Ok((
            false,
            format!(
                "confirmed base manifest version(s) {missing_base:?} are missing from the bucket"
            ),
        ));
    }

    let bucket_chain = elect_chain(bucket_valid.to_vec(), &view.anchor);
    let mut combined = bucket_valid.to_vec();
    for entry in view.suffix {
        if !bucket_index.contains(entry) {
            combined.push(entry.clone());
        }
    }
    let combined_chain = elect_chain(combined, &view.anchor);

    if bucket_chain == view.suffix && combined_chain == view.suffix {
        Ok((
            true,
            format!(
                "pending manifest version {} is in the bucket and elected as the tip",
                pending.version
            ),
        ))
    } else {
        Ok((
            false,
            format!(
                "pending manifest version {} is not elected as the tip in the bucket",
                pending.version
            ),
        ))
    }
}
