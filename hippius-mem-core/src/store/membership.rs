//! Team membership manifests, founder recovery, per-epoch team-key rotation,
//! member key provisioning/sharing, and published team-key checks.

use std::collections::BTreeSet;
use std::sync::PoisonError;
use std::time::Instant;

use crate::crypto::{SecretKey, content_hash, key_check_value, open};
use crate::domain::Ss58;
use crate::error::{MemError, RotationConflictReason, RotationIncompleteReason};
use crate::identity::RecoveryPublicKey;
use crate::identity::{
    AdminLockGuard, Identity, KeyShare, MemberKey, ProvisionProgress, Provisioned, SealedWrap,
    Slot, TeamManifest, WrappedKey, accepted_wrap_pq, elect_chain, elect_live,
    first_provisioned_epoch_pq, key_share_key, key_shares_prefix, load_member_keys,
    next_free_manifest_version, open_key_share, parse_key_share_key, provision_wraps,
    provision_wraps_into, provisioner_authorized, provisioner_authorized_pq, publish_manifest,
    publish_member_key, read_slot, read_wrapped_key, resolve_anchor_founder, seal_key_share,
    seal_wraps, unauthorized_wrap, unwrap_team_key, wrap_epochs_addressed_to, wrap_keys_above,
};
use crate::oplog::{NotePointer, VerifyingKey};

use super::blob::{CreateOnly, CreateOutcome, probe_create_only};
use super::confirmed_roster::{AdminResolution, ManifestIndex, ResolvedRoster};
use super::keycheck::{PublishedCheck, WriteMode, key_check_key, read_key_check, write_key_check};
use super::{
    Joined, KeyCheckPublished, KeyProbe, KeyShares, MemoryStore, PublishKeyCheck, RotationOutcome,
    TeamKeyCheck,
};

/// WS-C: how many times the end of a rotation writes the founder's wrap back
/// over an object no reader accepts before it reports the slot as tampered.
const FOUNDER_SLOT_REPAIR_ATTEMPTS: usize = 3;

/// A verdict this process holds for one epoch, and when it was reached.
#[derive(Debug, Clone, Copy)]
pub(super) struct KnownKeyCheck {
    found: TeamKeyCheck,
    at: Instant,
}

/// How many of an epoch's oldest notes [`MemoryStore::probe_epoch_key`] tries,
/// counting a missing or altered blob, so the probe costs at most this many
/// GETs. Its majority result is reported
/// at boot, withholds a key-check publish and can fail `doctor`, so the number
/// must be large enough that a few stray notes sealed under another key do not
/// decide it. Arbitrary within that reasoning.
pub(super) const KEY_PROBE_NOTES: usize = 16;

impl MemoryStore {
    /// Fetch and add the team key for each requested epoch this member can unwrap.
    ///
    /// Operates on this store's own team ([`MemoryStore::team`]); the team
    /// is not a parameter, so a caller cannot bootstrap a foreign team's epoch
    /// over this ring (epochs are small integers that collide across teams, and
    /// [`MemoryStore::add_epoch_key`] replaces, so a mismatched team could
    /// overwrite a live key).
    ///
    /// For every `epoch` in `epochs`, look up this member's [`crate::WrappedKey`]
    /// in the bucket under this store's author address and unwrap it with
    /// `identity`'s x25519 secret; on success the
    /// key joins the ring (via [`MemoryStore::add_epoch_key`]). Epochs this member
    /// cannot unwrap — no wrap addressed to them (a non-member, or one removed
    /// before that epoch), a tampered wrap, a backend miss, or a wrap whose
    /// provisioner the manifest does not authorize (a bucket-planted wrap
    /// that verifies under its own signature but was never sealed by the
    /// founder or its named recovery key — see [`crate::fetch_team_key`]'s
    /// "Provisioner authorization" docs) — are skipped, so a removed member
    /// still bootstraps the older epochs they retain, and an unauthorized wrap
    /// never reaches [`MemoryStore::add_epoch_key`]. Returns how many keys were
    /// added. Does not change the active write epoch.
    ///
    /// The manifest that authorizes provisioners is resolved once, through the
    /// same rollback watermark and durable marker as `sync`
    /// (`current_manifest`), not read raw from the
    /// bucket: a garbled or deleted newest manifest must not bring back a
    /// recovery key it retired. [`wrapped_epochs`](Self::wrapped_epochs) lists
    /// the epochs to pass.
    ///
    /// # Errors
    ///
    /// Whatever resolving the manifest reports. An epoch that does not unwrap
    /// is skipped, not an error.
    pub async fn bootstrap_epoch_keys(
        &self,
        identity: &Identity,
        epochs: &[u64],
    ) -> Result<usize, MemError> {
        let manifest = self.current_manifest().await?;
        let mut added = 0_usize;
        for &epoch in epochs {
            // Refused BEFORE `add_epoch_key` ever installs the key into the ring.
            match self.open_wrap(identity, epoch, manifest.as_ref()).await {
                Ok(key) => {
                    self.add_epoch_key(epoch, key);
                    added += 1;
                }
                Err(err) => tracing::warn!(
                    team = %self.team,
                    epoch,
                    error = %err,
                    "skipping an epoch this member cannot bootstrap (no wrap, unwrap failed, or \
                     an unauthorized provisioner)"
                ),
            }
        }
        Ok(added)
    }

    /// The key of `epoch`, from the wrap addressed to this store's author,
    /// under the rules [`bootstrap_epoch_keys`](Self::bootstrap_epoch_keys)
    /// applies, without adding it to the ring. For a diagnosis (`doctor`) that
    /// must name why a member's server would not load the key.
    ///
    /// # Errors
    ///
    /// [`MemError::NotFound`] when no wrap is addressed to this author at
    /// `epoch`, [`MemError::Serialize`] when it does not decode,
    /// [`MemError::Unauthorized`] when the manifest in force does not authorize
    /// its provisioner, [`MemError::Crypto`] when `identity` does not open it, or
    /// whatever resolving the manifest or the GET reports.
    pub async fn open_epoch_key(
        &self,
        identity: &Identity,
        epoch: u64,
    ) -> Result<SecretKey, MemError> {
        let manifest = self.current_manifest().await?;
        self.open_wrap(identity, epoch, manifest.as_ref()).await
    }

    /// Read, authorize against `manifest`, and open this author's wrap of
    /// `epoch` with `identity`'s x25519 secret.
    async fn open_wrap(
        &self,
        identity: &Identity,
        epoch: u64,
        manifest: Option<&TeamManifest>,
    ) -> Result<SecretKey, MemError> {
        // The wrap sits under the address the member key was signed with, which
        // is this store's author (`join_as_member`), not `identity.ss58`: the two
        // differ whenever `author_seed_hex` is not the mnemonic's seed, which is
        // the per-machine setup `join --bundle` and the installer create.
        let recipient = self.signer.author_ss58();
        let wrapped =
            read_wrapped_key(self.blob.as_ref(), &self.team, epoch, recipient.as_str()).await?;
        if !wrapped.matches_slot(&self.team, epoch, &recipient) {
            return Err(MemError::Crypto);
        }
        if !provisioner_authorized_pq(
            &wrapped,
            manifest,
            self.founder.as_ref(),
            self.founder_pq_pin.is_some(),
        ) {
            return Err(unauthorized_wrap(&self.team, epoch, &recipient));
        }
        unwrap_team_key(&self.team, &wrapped, &identity.recipient_secret(), epoch)
    }

    /// The epochs at which the bucket holds a wrap addressed to this store's
    /// author, ascending: what [`bootstrap_epoch_keys`](Self::bootstrap_epoch_keys)
    /// tries. One LIST of `{team}/_keys/`. Unauthenticated: an epoch listed here
    /// may hold a planted wrap, which the bootstrap refuses.
    ///
    /// Listing beats walking `0..=newest`: rotations may skip epochs another
    /// object holds, and a GET per epoch would follow an epoch number anyone
    /// with bucket write can raise.
    ///
    /// # Errors
    ///
    /// Whatever [`BlobStore::list`](super::BlobStore::list) reports.
    pub async fn wrapped_epochs(&self) -> Result<Vec<u64>, MemError> {
        wrap_epochs_addressed_to(self.blob.as_ref(), &self.team, &self.signer.author_ss58()).await
    }

    /// Whether the verdict held for `epoch` is "no published check, and the
    /// key opened fewer than half of the notes tried". No I/O.
    pub(super) fn key_opened_few_notes(&self, epoch: u64) -> bool {
        self.key_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&epoch)
            .is_some_and(|held| {
                held.found
                    == TeamKeyCheck::Unpublished {
                        probe: Some(KeyProbe::FailsToOpen),
                    }
            })
    }

    /// Compare this machine's key for the current epoch against the team's
    /// published key check. With none published, also try the key on the
    /// epoch's oldest notes and report what that showed. Never publishes and
    /// never refuses on the probe: see the `keycheck` module docs.
    ///
    /// One GET; with no check, also an op-log read and up to
    /// `KEY_PROBE_NOTES` note GETs. The verdict is kept for the write path.
    ///
    /// # Errors
    ///
    /// [`MemError::KeyUnavailable`] when this machine has no key for the epoch;
    /// [`MemError::Storage`] when a read fails.
    pub async fn check_team_key(&self) -> Result<TeamKeyCheck, MemError> {
        let epoch = self.current_epoch();
        let key = self.key_for_epoch(epoch)?;
        let found = match self.published_key_check(epoch, &key).await? {
            Some(found) => found,
            None => TeamKeyCheck::Unpublished {
                probe: Some(self.probe_epoch_key(epoch, &key).await?),
            },
        };
        self.remember_key_check(epoch, found);
        Ok(found)
    }

    /// Publish this machine's key check for `epoch`: a write, then a read back
    /// that decides the outcome. Before writing, the key is tried on the
    /// epoch's oldest notes ([`probe_team_key`](Self::probe_team_key)), and
    /// nothing is written when it fails to open most of them
    /// ([`KeyCheckPublished::KeyFailsOnNotes`]). An epoch with no notes, or
    /// one whose notes cannot be tried, is published: there is no evidence
    /// against the key, and refusing would leave a new team or epoch with no
    /// way to publish. With [`PublishKeyCheck::IfAbsent`] the write is
    /// create-only where the gateway enforces that (probed once per process),
    /// and a plain PUT after the existence check where it does not or cannot be
    /// measured, which the outcome says. With [`PublishKeyCheck::Replace`] it is
    /// a plain PUT that overwrites another key's check or an unusable object,
    /// so it works on a gateway without conditional writes.
    ///
    /// Costs one GET before and one after the write, the key probe's op-log
    /// read and up to `KEY_PROBE_NOTES` note GETs, plus, the first time in a
    /// process for [`PublishKeyCheck::IfAbsent`], the create-only probe (two
    /// PUTs and a DELETE). The key probe is skipped when the published check
    /// is already this key's or the call is refused before writing.
    ///
    /// # Errors
    ///
    /// [`MemError::KeyUnavailable`] when this machine has no key for `epoch`;
    /// [`MemError::Storage`] or [`MemError::Serialize`] when a read or the write
    /// fails.
    pub async fn publish_team_key_check(
        &self,
        epoch: u64,
        mode: PublishKeyCheck,
    ) -> Result<KeyCheckPublished, MemError> {
        let key = self.key_for_epoch(epoch)?;
        let ours = key_check_value(&key, &self.team, epoch);
        let blob = self.blob.as_ref();

        match read_key_check(blob, &self.team, epoch).await? {
            PublishedCheck::Value(found) if found == ours => {
                self.remember_key_check(epoch, TeamKeyCheck::Matches);
                return Ok(KeyCheckPublished::AlreadyPublished);
            }
            PublishedCheck::Value(_) | PublishedCheck::Unusable
                if mode == PublishKeyCheck::IfAbsent =>
            {
                return Ok(KeyCheckPublished::Refused);
            }
            PublishedCheck::Value(_) | PublishedCheck::Unusable | PublishedCheck::Absent => {}
        }

        // Deliberately no override: a key that fails on most of an epoch's
        // notes is the wrong key for whoever wrote them, and publishing it locks
        // them out. If those notes were themselves sealed under a wrong key,
        // `rotate` moves the team to a new epoch, whose check is published with
        // no notes to probe.
        if self.probe_epoch_key(epoch, &key).await? == KeyProbe::FailsToOpen {
            return Ok(KeyCheckPublished::KeyFailsOnNotes);
        }

        let create_only = match mode {
            PublishKeyCheck::IfAbsent => Some(self.create_only().await),
            PublishKeyCheck::Replace => None,
        };
        // A gateway that ignores the condition makes a create-only PUT a plain
        // one, and one that rejects the header would refuse it, so a plain PUT
        // is used wherever the condition is not known to hold.
        let write = match create_only {
            Some(CreateOnly::Enforced) => WriteMode::CreateOnly,
            Some(CreateOnly::NotEnforced) | None => WriteMode::Replace,
        };
        write_key_check(blob, &self.team, epoch, &key, write).await?;

        // Read back whatever the write did: a lost race, or a retried request
        // that found its own first attempt, both show here.
        if read_key_check(blob, &self.team, epoch).await? != PublishedCheck::Value(ours) {
            return Ok(KeyCheckPublished::Refused);
        }
        self.remember_key_check(epoch, TeamKeyCheck::Matches);
        Ok(KeyCheckPublished::Published { create_only })
    }

    /// Try this machine's key for `epoch` on that epoch's `KEY_PROBE_NOTES`
    /// oldest notes, and report the majority outcome, whatever
    /// the team has published. For `doctor`, which reports it beside the
    /// published check. Keeps no verdict, so the write path is unaffected.
    ///
    /// An op-log read and up to `KEY_PROBE_NOTES` note GETs.
    ///
    /// # Errors
    ///
    /// [`MemError::KeyUnavailable`] when this machine has no key for `epoch`;
    /// [`MemError::Storage`] when the op-log read fails.
    pub async fn probe_team_key(&self, epoch: u64) -> Result<KeyProbe, MemError> {
        let key = self.key_for_epoch(epoch)?;
        self.probe_epoch_key(epoch, &key).await
    }

    /// The epochs this machine holds a key for, oldest first.
    #[must_use]
    pub fn held_epochs(&self) -> Vec<u64> {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .copied()
            .collect()
    }

    /// Whether the blob store enforces create-only writes, probed once per
    /// process. A probe that fails (a gateway that rejects the header, or one
    /// that is down) is warned and reads as [`CreateOnly::NotEnforced`] for this
    /// call, and is not kept, so the next call probes again.
    pub(super) async fn create_only(&self) -> CreateOnly {
        let known = *self
            .create_only
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(known) = known {
            return known;
        }

        match probe_create_only(self.blob.as_ref(), &self.team).await {
            Ok(measured) => {
                *self
                    .create_only
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(measured);
                measured
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "could not tell whether the storage gateway enforces create-only writes; \
                     proceeding without relying on create-only enforcement"
                );
                CreateOnly::NotEnforced
            }
        }
    }

    fn remember_key_check(&self, epoch: u64, found: TeamKeyCheck) {
        self.key_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                epoch,
                KnownKeyCheck {
                    found,
                    at: Instant::now(),
                },
            );
    }

    /// The verdict the published key check alone gives for `epoch`, or `None`
    /// when no usable one is published. One GET, no op-log read.
    async fn published_key_check(
        &self,
        epoch: u64,
        key: &SecretKey,
    ) -> Result<Option<TeamKeyCheck>, MemError> {
        Ok(
            match read_key_check(self.blob.as_ref(), &self.team, epoch).await? {
                PublishedCheck::Value(check)
                    if check == key_check_value(key, &self.team, epoch) =>
                {
                    Some(TeamKeyCheck::Matches)
                }
                PublishedCheck::Value(_) => Some(TeamKeyCheck::Mismatch),
                PublishedCheck::Absent | PublishedCheck::Unusable => None,
            },
        )
    }

    /// Try `key` on the [`KEY_PROBE_NOTES`] oldest notes sealed under `epoch`,
    /// and report the majority outcome.
    ///
    /// Only an AEAD failure on a blob whose content hash matches its signed op
    /// counts against the key: a missing or altered blob says nothing about it,
    /// and counts for neither side. It still uses one of the attempts, so a
    /// bucket that lost its oldest blobs costs at most the bound in GETs.
    pub(super) async fn probe_epoch_key(
        &self,
        epoch: u64,
        key: &SecretKey,
    ) -> Result<KeyProbe, MemError> {
        let (members_view, _raw_lamport_tip) = self.read_and_filter().await?;
        // `converge` keys by note id, a ULID, so iteration runs oldest first.
        let converged = crate::oplog::converge_with(&members_view, &self.reseal_policy());
        let pointers: Vec<&NotePointer> = converged
            .values()
            .filter_map(|state| state.pointer.as_ref())
            .filter(|pointer| pointer.key_epoch == epoch)
            .collect();
        if pointers.is_empty() {
            return Ok(KeyProbe::NoNotes);
        }

        let (mut opened, mut failed) = (0_usize, 0_usize);
        for pointer in pointers.into_iter().take(KEY_PROBE_NOTES) {
            let Ok(ciphertext) = self
                .blob
                .get_capped(&pointer.object_key, super::MAX_NOTE_BLOB_BYTES)
                .await
            else {
                continue;
            };
            if content_hash(&ciphertext) != pointer.cid {
                continue;
            }
            if open(key, &ciphertext, pointer.object_key.as_bytes()).is_ok() {
                opened += 1;
            } else {
                failed += 1;
            }
        }

        Ok(match opened.cmp(&failed) {
            std::cmp::Ordering::Greater => KeyProbe::Opens,
            std::cmp::Ordering::Less => KeyProbe::FailsToOpen,
            std::cmp::Ordering::Equal => KeyProbe::Inconclusive,
        })
    }

    /// Refuse to seal a note under `epoch` when the founder provisioned a
    /// newer epoch, which a removed member holds no key for.
    ///
    /// Only note bodies are fenced: an op about an older note carries nothing a
    /// holder of the older key lacks. A checkpoint of an index that lacks the
    /// newer epoch's notes is not written at all (see
    /// [`maybe_persist_checkpoint`](Self::maybe_persist_checkpoint)).
    ///
    /// Looks every time (one LIST of `_keys/`, see
    /// [`newest_provisioned_epoch`](Self::newest_provisioned_epoch)), before
    /// the body is sealed, and fails the write when the lookup fails. An answer
    /// kept for a minute used to let a process that had just written keep
    /// sealing under the older key for up to that minute after a rotation, a
    /// `refresh` included. What remains: a rotation whose wraps land after this
    /// LIST can still follow one write sealed under the older key.
    ///
    /// # Errors
    ///
    /// [`MemError::EpochSuperseded`] when a newer epoch exists, or whatever the
    /// lookup reports.
    pub(super) async fn require_newest_epoch(&self, epoch: u64) -> Result<(), MemError> {
        match self.newest_provisioned_epoch(epoch).await? {
            Some(newest) => Err(MemError::EpochSuperseded {
                team: self.team.clone(),
                epoch,
                newest,
            }),
            None => Ok(()),
        }
    }

    /// Refuse a write sealed under `epoch` when the team's published key check
    /// is another key's.
    ///
    /// Consults only what is cheap: the verdict this process holds, re-read
    /// from the published check (one GET) when it is older than
    /// [`KEY_CHECK_RECHECK`](super::KEY_CHECK_RECHECK). It never reads the op-log, because a write must
    /// not wait on a full read. A re-read that fails keeps the verdict held;
    /// only a first read that fails fails the write.
    ///
    /// # Errors
    ///
    /// [`MemError::TeamKeyMismatch`] on a mismatch; [`MemError::KeyUnavailable`] or
    /// [`MemError::Storage`] when the key, or a first read of the check, fails.
    pub(super) async fn require_team_key(&self, epoch: u64) -> Result<(), MemError> {
        let held = self
            .key_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&epoch)
            .copied();
        let found = match held {
            Some(held) if held.at.elapsed() < self.key_check_recheck => held.found,
            _ => self.reread_key_check(epoch, held).await?,
        };

        match found {
            TeamKeyCheck::Mismatch => Err(MemError::TeamKeyMismatch {
                team: self.team.clone(),
                epoch,
                object_key: key_check_key(&self.team, epoch),
            }),
            TeamKeyCheck::Matches | TeamKeyCheck::Unpublished { .. } => Ok(()),
        }
    }

    /// Read `epoch`'s published check again and keep the result. With none
    /// published, the probe result `held` carried is kept with it.
    async fn reread_key_check(
        &self,
        epoch: u64,
        held: Option<KnownKeyCheck>,
    ) -> Result<TeamKeyCheck, MemError> {
        let key = self.key_for_epoch(epoch)?;
        let found = match (self.published_key_check(epoch, &key).await, held) {
            (Ok(Some(found)), _) => found,
            (Ok(None), held) => TeamKeyCheck::Unpublished {
                probe: match held.map(|held| held.found) {
                    Some(TeamKeyCheck::Unpublished { probe }) => probe,
                    _ => None,
                },
            },
            (Err(err), Some(held)) => {
                tracing::warn!(epoch, error = %err, "could not re-read the team-key check; keeping the last verdict");
                held.found
            }
            (Err(err), None) => return Err(err),
        };
        self.remember_key_check(epoch, found);
        Ok(found)
    }

    /// The newest epoch above `floor` at which the team's founder provisioned a
    /// key, or `None` when there is none.
    ///
    /// An epoch counts only when one of its wraps verifies under a provisioner
    /// the current manifest authorizes (see [`crate::fetch_team_key`]), so an
    /// object a bucket writer plants under `_keys/` moves nothing. One LIST of
    /// the team's `_keys/` prefix; only when it names an epoch above `floor`,
    /// a manifest read and one GET per candidate wrap, newest first, until one
    /// counts.
    ///
    /// # Errors
    ///
    /// Whatever the listing, the manifest read or a wrap GET reports.
    pub async fn newest_provisioned_epoch(&self, floor: u64) -> Result<Option<u64>, MemError> {
        let candidates = wrap_keys_above(self.blob.as_ref(), &self.team, floor).await?;
        if candidates.is_empty() {
            return Ok(None);
        }
        let manifest = self.current_manifest().await?;
        first_provisioned_epoch_pq(
            self.blob.as_ref(),
            &self.team,
            candidates,
            manifest.as_ref(),
            self.founder.as_ref(),
            self.founder_pq_pin.is_some(),
        )
        .await
    }

    /// Resolve the team manifest currently in force: load it from the bucket,
    /// then apply the SAME trusted-founder resolution, durable-marker
    /// anti-rollback seed, and monotonic-version watermark that
    /// [`read_and_filter`](Self::read_and_filter) always has.
    ///
    /// Factored out of `read_and_filter` so [`history`](Self::history) can call
    /// it too and derive its agent-visible flags from the identical membership
    /// view `sync` converges into the index — the view `recall`/`get` read —
    /// rather than resolving its own, subtly divergent, manifest. See
    /// `read_and_filter`'s doc for why each step here (the founder bind, the
    /// durable-marker seed, the monotonic watermark) matters; this is a literal
    /// extraction, not a re-derivation.
    ///
    /// Mutates `self.applied_manifest` (the in-process anti-rollback watermark)
    /// and best-effort persists the durable marker exactly as `read_and_filter`
    /// always has — calling this from an additional site only ever RAISES that
    /// watermark, never regresses it, so `history` sharing it is safe.
    ///
    /// # Errors
    ///
    /// Whatever [`crate::load_manifest`] reports — a bucket listing failure only; a
    /// per-object fault is skipped-and-warned inside `load_manifest`, never
    /// fatal.
    pub(super) async fn current_manifest(&self) -> Result<Option<TeamManifest>, MemError> {
        // Load the bucket's valid manifests once and elect from the bucket
        // alone BEFORE consulting any local file, so neither the marker nor the
        // confirmed roster file can ever influence `chain_anchor` or
        // `direct_founder`.
        let bucket_valid = self.scan_manifests().await?;
        let chain_anchor = resolve_anchor_founder(&bucket_valid, self.founder.as_ref());
        let bucket_loaded = chain_anchor
            .as_ref()
            .and_then(|anchor| elect_live(bucket_valid.clone(), anchor));
        let direct_founder = self
            .founder
            .as_ref()
            .or_else(|| bucket_loaded.as_ref().map(|manifest| &manifest.founder));

        // Read-only: if a valid local confirmed roster file matches
        // `chain_anchor`, add its verified anchored entries (never `pending`)
        // as candidates alongside the bucket's without changing `chain_anchor`
        // or `direct_founder`. A bad or mismatched file warns and is ignored;
        // reads never fail because of it and never write it.
        let mut combined_valid = bucket_valid;
        let confirmed_entries = self.load_confirmed_entries_for_read(chain_anchor.as_ref());
        if !confirmed_entries.is_empty() {
            let bucket_index = ManifestIndex::from_slice(&combined_valid);
            let missing_from_bucket: Vec<TeamManifest> = confirmed_entries
                .into_iter()
                .filter(|entry| !bucket_index.contains(entry))
                .collect();
            combined_valid.extend(missing_from_bucket);
        }
        let combined_chain = chain_anchor
            .as_ref()
            .map(|anchor| elect_chain(combined_valid.clone(), anchor))
            .unwrap_or_default();
        self.record_reseal_grants(&combined_chain);
        let loaded = combined_chain.last().cloned();

        // Durable anti-rollback: seed the monotonic watermark from the local marker
        // (which survives a restart the in-memory watermark does not).
        // `monotonic_manifest` keeps the higher of the seeded and already-applied
        // versions, so the bucket manifest applied next can only raise it.
        let from_marker = self
            .load_verified_marker(
                direct_founder,
                chain_anchor.as_ref(),
                &combined_valid,
                loaded.as_ref(),
            )
            .await;
        if let Some(marker) = &from_marker {
            self.monotonic_manifest(Some(marker.clone()));
        }
        let manifest = self.monotonic_manifest(loaded);
        self.record_reseal_grants(manifest.as_slice());
        // Persist the applied manifest when it advanced past what the marker held,
        // so a later cold start refuses a bucket rolled back below this version.
        // Best-effort: a write failure only lets rollback protection lag, it must
        // not fail the caller.
        if let (Some(applied), Some(marker)) = (&manifest, &self.manifest_marker)
            && from_marker.as_ref().map(|m| m.version) != Some(applied.version)
            && let Err(err) = marker.store(applied).await
        {
            tracing::warn!(
                error = %err,
                version = applied.version,
                "failed to persist the durable manifest marker; cross-restart rollback protection may lag"
            );
        }
        Ok(manifest)
    }

    /// Strict manifest resolution for unguarded epoch-choosing commands
    /// (`rotate_key`, `recover_founder`), returning both the elected chain and
    /// the bucket's valid manifests from a single `_manifest/` scan so any
    /// listing or fetch error stops before writing.
    pub(super) async fn current_manifest_strict_with_bucket_valid(
        &self,
    ) -> Result<AdminResolution, MemError> {
        let scan = self.scan_manifests_strict().await?;
        let bucket_valid = scan.valid;
        let chain_anchor = resolve_anchor_founder(&bucket_valid, self.founder.as_ref());
        let bucket_chain = chain_anchor
            .as_ref()
            .map(|anchor| elect_chain(bucket_valid.clone(), anchor))
            .unwrap_or_default();
        let direct_founder = self
            .founder
            .as_ref()
            .or_else(|| bucket_chain.last().map(|manifest| &manifest.founder));

        let mut combined_valid = bucket_valid.clone();
        let confirmed_entries = self.load_confirmed_entries_for_read(chain_anchor.as_ref());
        if !confirmed_entries.is_empty() {
            let bucket_index = ManifestIndex::from_slice(&combined_valid);
            let missing_from_bucket: Vec<TeamManifest> = confirmed_entries
                .into_iter()
                .filter(|entry| !bucket_index.contains(entry))
                .collect();
            combined_valid.extend(missing_from_bucket);
        }
        let combined_chain = chain_anchor
            .as_ref()
            .map(|anchor| elect_chain(combined_valid.clone(), anchor))
            .unwrap_or_default();
        self.record_reseal_grants(&combined_chain);
        let loaded = combined_chain.last().cloned();

        let from_marker = self
            .load_verified_marker(
                direct_founder,
                chain_anchor.as_ref(),
                &combined_valid,
                loaded.as_ref(),
            )
            .await;
        if let Some(marker) = &from_marker {
            self.monotonic_manifest(Some(marker.clone()));
        }
        let manifest = self.monotonic_manifest(loaded);
        if let (Some(applied), Some(marker)) = (&manifest, &self.manifest_marker)
            && from_marker.as_ref().map(|m| m.version) != Some(applied.version)
            && let Err(err) = marker.store(applied).await
        {
            tracing::warn!(
                error = %err,
                version = applied.version,
                "failed to persist the durable manifest marker; cross-restart rollback protection may lag"
            );
        }
        let chain = match manifest {
            Some(tip) if combined_chain.last() == Some(&tip) => combined_chain,
            Some(tip) => vec![tip],
            None => Vec::new(),
        };
        Ok(AdminResolution {
            resolved: ResolvedRoster { chain },
            bucket_valid,
        })
    }

    /// Refuse to DOWNGRADE membership: return whichever of the freshly-`loaded`
    /// manifest and the store's already-applied one has the higher version, and
    /// update the cached watermark.
    ///
    /// The manifest bucket is untrusted (removing a member does not revoke their
    /// bucket write access), so an attacker can delete the newest manifest object;
    /// [`crate::load_manifest`] would then elect an older version — or `None` — re-admitting
    /// removed members. Keeping the higher version already applied makes that
    /// rollback a no-op for a running member. The watermark is in-memory, so this
    /// holds WITHIN a process; a cross-restart rollback (cold cache) is the residual
    /// only durable/anchored manifest versioning would close, documented on
    /// [`applied_manifest`](MemoryStore::applied_manifest).
    /// Record the delegate re-seal grant of every manifest in `chain`, a chain
    /// of custody this process verified (see [`crate::oplog::ResealPolicy`]).
    pub(super) fn record_reseal_grants(&self, chain: &[TeamManifest]) {
        // The same verified chain decides whose signed coding taste counts.
        self.record_taste_founders(chain);
        let mut grants = self
            .reseal_grants
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for manifest in chain {
            let mut keys = vec![manifest.founder_key];
            if let Some(recovery) = manifest.trusted_recovery_key() {
                keys.push(*recovery);
            }
            grants.add_grant(
                manifest.version,
                crate::oplog::DelegateGrant {
                    keys,
                    members: manifest.members.clone(),
                },
            );
        }
    }

    /// The re-seal policy readers apply: the content's author, plus the
    /// delegates of every manifest version this process has verified, for
    /// authors that version did not list. Current as of the last manifest
    /// resolution.
    pub(super) fn reseal_policy(&self) -> crate::oplog::ResealPolicy {
        self.reseal_grants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(super) fn monotonic_manifest(&self, loaded: Option<TeamManifest>) -> Option<TeamManifest> {
        let mut applied = self
            .applied_manifest
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match (&*applied, loaded) {
            // A lower-version reload is a rollback (the newest object was deleted);
            // keep the higher version we already trust.
            (Some(current), Some(new)) if new.version < current.version => {
                tracing::warn!(
                    applied_version = current.version,
                    loaded_version = new.version,
                    "refusing to apply an older team manifest (possible rollback via object deletion); keeping the higher version"
                );
                Some(current.clone())
            }
            // Every manifest object vanished while we hold one — also a rollback.
            (Some(current), None) => {
                tracing::warn!(
                    applied_version = current.version,
                    "the team manifest disappeared from storage (possible deletion); keeping the last applied version"
                );
                Some(current.clone())
            }
            // Two different manifests cannot both be version N of one honest
            // chain: the founder signs each version once. Keep the one already
            // trusted, so a replacement at the same version cannot change the
            // roster without the version moving.
            (Some(current), Some(new)) if new.version == current.version && new != *current => {
                tracing::warn!(
                    version = current.version,
                    "refusing a team manifest that differs from the applied one at the same \
                     version; keeping the applied one"
                );
                Some(current.clone())
            }
            // First load, or a version at/above the watermark: apply and record it.
            (_, Some(new)) => {
                *applied = Some(new.clone());
                Some(new)
            }
            (None, None) => None,
        }
    }

    /// Whether this store may trust `manifest`, bound to `trusted_founder` — the
    /// pinned founder, or (unpinned) the founder of the manifest elected from
    /// the bucket alone.
    ///
    /// Requires a valid signature, a matching `team`, and — when an anchor exists —
    /// that exact founder. That founder gate is what stops a purely-LOCAL marker
    /// from introducing a founder the bucket path (`load_manifest`) would reject:
    /// `TeamManifest::verify` only proves a manifest is self-consistently signed by
    /// its OWN `founder_key`, so without this bind anyone who could write the marker
    /// file could self-sign a higher-version manifest and seize membership on this
    /// node. When there is NEITHER a pin NOR a bucket manifest, no founder anchor
    /// exists and the marker is trusted on signature + team alone — so the durable
    /// guarantee is only a true security boundary with a pinned founder
    /// (`HIPPIUS_MEM_FOUNDER_SS58`); unpinned it is anti-accidental-rollback only.
    pub(super) fn manifest_is_trusted(
        &self,
        manifest: &TeamManifest,
        trusted_founder: Option<&Ss58>,
    ) -> bool {
        !manifest.founder_key.is_identity_point()
            && manifest.verify()
            && manifest.team == self.team
            && trusted_founder.is_none_or(|f| &manifest.founder == f)
    }

    /// Whether a local durable marker `manifest` is trusted under
    /// `direct_founder`, `chain_anchor`, and the bucket's valid manifests
    /// `bucket_valid`.
    ///
    /// Accepts `manifest` when [`manifest_is_trusted`](Self::manifest_is_trusted)
    /// holds under `direct_founder` (the pin, else the founder of the manifest
    /// elected from the bucket alone — or `None` when neither exists), OR —
    /// after a founder recovery — when `manifest` passes signature, team, and
    /// identity-point checks AND feeding `bucket_valid` plus `manifest` into
    /// [`elect_live`] under `chain_anchor` (the pin, else the bucket's genesis
    /// founder) elects `manifest` itself. Neither `direct_founder` nor
    /// `chain_anchor` ever comes from the marker.
    ///
    /// This is a best-effort safeguard, not a guarantee: a marker that cannot
    /// be proven this way is not trusted. Operators must update `founder_ss58`
    /// on every machine after `recover`, and revoke a removed member's sub-token
    /// before running `remove`.
    fn marker_is_trusted(
        &self,
        manifest: &TeamManifest,
        direct_founder: Option<&Ss58>,
        chain_anchor: Option<&Ss58>,
        bucket_valid: &[TeamManifest],
    ) -> bool {
        if self.manifest_is_trusted(manifest, direct_founder) {
            return true;
        }
        let Some(anchor) = chain_anchor else {
            return false;
        };
        if manifest.founder_key.is_identity_point()
            || !manifest.verify()
            || manifest.team != self.team
        {
            return false;
        }
        let mut candidates = bucket_valid.to_vec();
        if !candidates.contains(manifest) {
            candidates.push(manifest.clone());
        }
        elect_live(candidates, anchor).as_ref() == Some(manifest)
    }

    /// Load the durable manifest marker, returning it only if it verifies against
    /// `direct_founder`, `chain_anchor`, and `bucket_valid`.
    ///
    /// Best-effort: a missing marker, a read/parse error, or a manifest that fails
    /// [`marker_is_trusted`](Self::marker_is_trusted) all yield `None` — the store
    /// then relies on the bucket, never trusting an unverified local file. If the
    /// marker exactly equals one of `bucket_valid` and `bucket_live`, the
    /// manifest elected from the bucket alone, is NEWER, the marker is merely out
    /// of date: that is logged at debug level. An older `bucket_live` may be a
    /// rollback, so it still warns. Neither is seeded.
    async fn load_verified_marker(
        &self,
        direct_founder: Option<&Ss58>,
        chain_anchor: Option<&Ss58>,
        bucket_valid: &[TeamManifest],
        bucket_live: Option<&TeamManifest>,
    ) -> Option<TeamManifest> {
        let marker = self.manifest_marker.as_ref()?;
        match marker.load().await {
            Ok(Some(manifest))
                if self.marker_is_trusted(
                    &manifest,
                    direct_founder,
                    chain_anchor,
                    bucket_valid,
                ) =>
            {
                Some(manifest)
            }
            Ok(Some(manifest))
                if bucket_live.is_some_and(|live| live.version > manifest.version)
                    && bucket_valid.contains(&manifest) =>
            {
                tracing::debug!(
                    team = %self.team,
                    version = manifest.version,
                    "not seeding a durable manifest marker already held in the bucket because \
                     a newer manifest was elected"
                );
                None
            }
            Ok(Some(manifest)) => {
                tracing::warn!(
                    team = %self.team,
                    version = manifest.version,
                    "ignoring a durable manifest marker that fails verification (bad signature, \
                     wrong team, or does not chain from the trusted founder)"
                );
                None
            }
            Ok(None) => None,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "could not read the durable manifest marker; continuing without it"
                );
                None
            }
        }
    }

    /// Publish a new membership manifest for this store's team, with the local
    /// signer acting as founder.
    ///
    /// Only the founder may change membership: if a manifest already exists, this
    /// signer must be its founder (else [`MemError::Unauthorized`]), and the new
    /// manifest takes the next version. If NO manifest exists, this signer
    /// becomes the founder at version 0 — claiming a previously open team. The
    /// founder is always inserted into `members` by
    /// [`TeamManifest::create_signed`], so a founder cannot lock themselves out.
    ///
    /// The live manifest's **recovery key is carried forward** onto the new
    /// version. A membership change is not a statement about recovery, so
    /// silently dropping the key would make the first `add`/`remove` after
    /// provisioning retire the team's escape hatch without anyone asking for it —
    /// and, worse, without anyone noticing until a recovery was actually needed.
    /// It is read through [`TeamManifest::trusted_recovery_key`], so a degenerate
    /// key is dropped rather than propagated onto a fresh signature.
    ///
    /// After this returns, a subsequent [`MemoryStore::sync`] (on this or any
    /// teammate's store) converges only members' ops.
    ///
    /// **The caller owns the lifecycle decision.** Publishing a manifest that
    /// drops a member, or a first manifest that leaves out an author, drops
    /// every op they signed, their `forget` and `redact` included, so the
    /// notes only they hid come back. This call shows no plan and asks
    /// nothing: decide first with
    /// [`MemoryStore::lifecycle_before_removal`] and
    /// [`MemoryStore::carry_lifecycle_before_removal`] (the CLI does).
    ///
    /// # Errors
    ///
    /// [`MemError::Unauthorized`] if a manifest exists and this signer is not its
    /// founder (a permanent permission denial a caller must surface, not retry),
    /// or whatever [`crate::load_manifest`] / [`publish_manifest`] report (storage,
    /// deserialization, or founder-consistency failures).
    pub async fn publish_membership(&self, members: BTreeSet<Ss58>) -> Result<(), MemError> {
        let guard = self.acquire_admin_lock_if_configured().await?;
        self.publish_membership_inner(guard.as_ref(), members).await
    }

    pub(super) async fn publish_membership_inner(
        &self,
        guard: Option<&AdminLockGuard>,
        members: BTreeSet<Ss58>,
    ) -> Result<(), MemError> {
        self.publish_membership_with(guard, members, &super::ManifestChanges::default())
            .await
    }

    /// WS-C: [`publish_membership_inner`](Self::publish_membership_inner),
    /// also making the founder's explicit `changes` (accepted re-keys, the
    /// `/v2` retirement).
    pub(super) async fn publish_membership_with(
        &self,
        guard: Option<&AdminLockGuard>,
        members: BTreeSet<Ss58>,
        changes: &super::ManifestChanges,
    ) -> Result<(), MemError> {
        let (resolved, _) = self.membership_publish_checks(guard).await?;
        self.publish_membership_on(guard, &resolved, members, changes)
            .await
    }

    /// WS-C: a rotation's own publish on a format-3 team: the unchanged
    /// member list of `sealed_for`, recording `epoch` at the new link's
    /// version. The rotation already made the founder checks (it is also the
    /// command that clears the post-recovery requirement), so only the roster
    /// is resolved again: any tip other than `sealed_for` is a
    /// [`MemError::RosterConflict`] before anything is written.
    async fn publish_rotation_manifest(
        &self,
        guard: Option<&AdminLockGuard>,
        sealed_for: &TeamManifest,
        epoch: u64,
    ) -> Result<(), MemError> {
        let resolved = self.resolve_for_admin_op(guard).await?;
        if resolved.tip() != Some(sealed_for) {
            return Err(MemError::RosterConflict {
                team: self.team.clone(),
                detail: format!(
                    "team roster changed from version {} while preparing epoch {epoch} \
                     (nothing was written); retry the rotation",
                    sealed_for.version
                ),
            });
        }
        let changes = super::ManifestChanges {
            introduced_epoch: Some(epoch),
            ..super::ManifestChanges::default()
        };
        self.publish_membership_on(guard, &resolved, sealed_for.members.clone(), &changes)
            .await
    }

    /// Sign and publish `members` with `changes` on top of `resolved`, after
    /// the caller's checks.
    async fn publish_membership_on(
        &self,
        guard: Option<&AdminLockGuard>,
        resolved: &ResolvedRoster,
        mut members: BTreeSet<Ss58>,
        changes: &super::ManifestChanges,
    ) -> Result<(), MemError> {
        // The signed manifest always lists its founder, so its commitments
        // must be carried whether or not the caller named it: otherwise a
        // publish that leaves the founder out drops the founder's commitment
        // and the chain refuses the link.
        members.insert(self.author.clone());
        let current = resolved.tip();
        let applied_version = current.map(|manifest| manifest.version);
        if let Some(expected_version) = changes.expected_tip_version
            && applied_version != Some(expected_version)
        {
            return Err(MemError::Malformed(format!(
                "team {} manifest changed (expected version {expected_version}, found {:?}) \
                 while preparing this update; retry",
                self.team, applied_version
            )));
        }
        let next_version =
            next_free_manifest_version(self.blob.as_ref(), &self.team, applied_version).await?;
        // Carried forward, not re-derived: the caller asked to change membership,
        // not to retire the recovery key. Read through `trusted_recovery_key` so a
        // degenerate key already in the bucket is dropped here instead of being
        // re-signed onto a fresh manifest.
        let recovery_key = current
            .and_then(TeamManifest::trusted_recovery_key)
            .copied();
        // WS-C (CRY-02): commit each member's encryption keys alongside the
        // ML-DSA fingerprints, moving one only on the founder's acceptance,
        // and carry the `/v2` retirement forward.
        let member_pq_keys = self.member_pq_commitments(current, &members).await?;
        let plan = crate::identity::member_enc_commitments(
            self.blob.as_ref(),
            &self.team,
            current,
            &members,
            &member_pq_keys,
            &changes.accept_rekeys,
        )
        .await?;
        for (member, expected) in &changes.expected_rekey_commitments {
            if plan.commitments.get(member) != Some(expected) {
                return Err(MemError::Unauthorized(format!(
                    "member {}'s published encryption key changed before acceptance could be \
                     published for team {}; inspect the new fingerprint and retry",
                    member.as_str(),
                    self.team
                )));
            }
        }
        super::warn_pending_rekeys(&self.team, &plan.pending);
        // WS-C: the signed record of which version introduced each epoch;
        // only a rotation's own publish adds one.
        let epoch_versions = self
            .epoch_record_for_publish(current, changes.introduced_epoch, next_version)
            .await?;
        let pq = crate::identity::ManifestPqFields {
            recovery_mldsa65: current
                .filter(|_| recovery_key.is_some())
                .and_then(|manifest| manifest.recovery_mldsa65.clone()),
            member_pq_keys,
            member_enc_keys: plan.commitments,
            retires_v2_wraps: changes.retire_v2_wraps
                || current.is_some_and(TeamManifest::retires_legacy_wraps),
            retires_classical_signatures: changes.retire_classical_signatures
                || current.is_some_and(TeamManifest::retires_classical_signatures),
            epoch_versions,
        };
        let manifest = TeamManifest::create_signed_hybrid(
            self.signer.as_ref(),
            self.team.clone(),
            members,
            next_version,
            recovery_key,
            pq,
        );
        if guard.is_none() && changes.introduced_epoch.is_some() {
            self.publish_epoch_link_unguarded(&resolved.chain, &manifest)
                .await?;
        } else {
            self.publish_and_record_manifest_with_guard(guard, &resolved.chain, &manifest)
                .await?;
        }
        Ok(())
    }

    /// The members the roster resolved for this admin operation lists that a
    /// publish of `members` drops, after every check
    /// [`publish_membership`](Self::publish_membership) makes before it
    /// writes, and without writing anything. The founder never departs: the
    /// manifest it signs always lists it, whether or not `members` names it.
    /// On a team with no manifest yet, every author with a verified op whom
    /// `members` leaves out: the first manifest filters their ops out too.
    ///
    /// # Errors
    ///
    /// As [`publish_membership`](Self::publish_membership)'s checks: not the
    /// pinned or manifest founder, the roster cannot be resolved, or wraps
    /// from before a founder recovery still need a rotation.
    pub(super) async fn departing_on_publish_inner(
        &self,
        guard: Option<&AdminLockGuard>,
        members: &BTreeSet<Ss58>,
    ) -> Result<BTreeSet<Ss58>, MemError> {
        let (resolved, _) = self.membership_publish_checks(guard).await?;
        if let Some(tip) = resolved.tip() {
            return Ok(tip
                .members
                .iter()
                .filter(|member| **member != tip.founder && !members.contains(*member))
                .cloned()
                .collect());
        }
        // An open team: the manifest this publish creates names its signer as
        // founder and filters out everyone else it does not list.
        Ok(self
            .oplog
            .read_all(&self.team)
            .await?
            .iter()
            .map(|op| &op.author)
            .filter(|author| **author != self.author && !members.contains(*author))
            .cloned()
            .collect())
    }

    /// The checks a membership publish makes before it writes: the resolved
    /// roster and the manifest version it applies on top of.
    async fn membership_publish_checks(
        &self,
        guard: Option<&AdminLockGuard>,
    ) -> Result<(ResolvedRoster, Option<u64>), MemError> {
        let resolved = self.resolve_for_admin_op(guard).await?;
        // When a founder is pinned, only that identity may write membership — even
        // the genesis (version-0) manifest. Without this guard a non-founder could
        // publish a v0 manifest naming themselves; `load_manifest`'s pin would
        // ignore it, but rejecting it here keeps the prefix clean and turns the
        // attempt into the permission error it is, rather than a silent no-op.
        if let Some(pinned) = &self.founder
            && &self.author != pinned
        {
            return Err(MemError::Unauthorized(format!(
                "only the pinned team founder may change membership: {:?} is not founder {:?}",
                self.author.as_str(),
                pinned.as_str(),
            )));
        }
        let applied_version = match resolved.tip() {
            Some(manifest) => {
                if manifest.founder != self.author {
                    // A founder-authorization denial: the signer is intact but not
                    // permitted. `Unauthorized`, not `Storage` — the caller must
                    // surface a permission error, never retry it as a backend blip.
                    return Err(MemError::Unauthorized(format!(
                        "only the team founder may change membership: {:?} is not founder {:?}",
                        self.author.as_str(),
                        manifest.founder.as_str(),
                    )));
                }
                Some(manifest.version)
            }
            None => None,
        };
        self.require_no_unrotated_post_recovery_wraps(guard, &resolved.chain)
            .await?;
        Ok((resolved, applied_version))
    }

    /// The ML-DSA fingerprint the next manifest commits to for each of
    /// `members`: the one `current` already commits to, else the one the
    /// member's published, verified [`MemberKey`] is signed with now (the
    /// founder vouches for the key it sees when it lists the member). A
    /// member whose key carries no hybrid signature gets none yet.
    ///
    /// The ML-DSA key derives from the same seed as the sr25519 address, so a
    /// member's fingerprint never changes; a published key under another one
    /// is a forgery, and is left out with a warning rather than committed.
    ///
    /// # Errors
    ///
    /// Whatever loading the member keys reports.
    pub(super) async fn member_pq_commitments(
        &self,
        current: Option<&TeamManifest>,
        members: &BTreeSet<Ss58>,
    ) -> Result<std::collections::BTreeMap<Ss58, String>, MemError> {
        let mut commitments: std::collections::BTreeMap<Ss58, String> = current
            .map(|manifest| {
                manifest
                    .member_pq_keys
                    .iter()
                    .filter(|(member, _)| members.contains(*member))
                    .map(|(member, fp)| (member.clone(), fp.clone()))
                    .collect()
            })
            .unwrap_or_default();
        if members
            .iter()
            .all(|member| commitments.contains_key(member))
        {
            return Ok(commitments);
        }
        for key in load_member_keys(self.blob.as_ref(), &self.team).await? {
            if !members.contains(&key.ss58) {
                continue;
            }
            let Some(public) = key.mldsa65_public() else {
                continue;
            };
            let fingerprint = crate::pq_fingerprint(public);
            match commitments.get(&key.ss58) {
                None => {
                    commitments.insert(key.ss58.clone(), fingerprint);
                }
                Some(committed) if committed != &fingerprint => tracing::warn!(
                    team = %self.team,
                    member = %key.ss58.as_str(),
                    "a published member key is signed with an ML-DSA key other than the one \
                     the team's manifest commits to; keeping the committed one"
                ),
                Some(_) => {}
            }
        }
        Ok(commitments)
    }

    /// Publish `manifest`, then raise the rollback watermark and the durable
    /// marker to it (unguarded library path).
    pub(super) async fn publish_and_record_manifest(
        &self,
        manifest: &TeamManifest,
    ) -> Result<(), MemError> {
        publish_manifest(self.blob.as_ref(), manifest).await?;
        self.update_watermark_and_marker(manifest).await;
        Ok(())
    }

    /// Raise the in-memory rollback watermark and best-effort persist the
    /// durable manifest marker to `manifest`.
    pub(super) async fn update_watermark_and_marker(&self, manifest: &TeamManifest) {
        self.monotonic_manifest(Some(manifest.clone()));
        if let Some(marker) = &self.manifest_marker
            && let Err(err) = marker.store(manifest).await
        {
            tracing::warn!(
                error = %err,
                version = manifest.version,
                "failed to persist the durable manifest marker; cross-restart rollback protection may lag"
            );
        }
    }

    /// Founder action: publish a manifest naming `recovery_key`, at
    /// `live.version + 1` — carrying the live team and members forward
    /// unchanged. Returns the new manifest AND whichever recovery key was
    /// trusted and live BEFORE this call (`None` if none was named), so a
    /// caller can warn the operator when this call retires a previous key an
    /// operator may still be holding offline.
    ///
    /// This is what the CLI's `provision` calls by default: once membership is
    /// published, it extends the manifest chain by one link that additionally
    /// names a recovery key — the escape hatch
    /// [`MemoryStore::recover_founder`] can use if the founder key is ever
    /// lost.
    ///
    /// # Recovery-carrying manifests are additive-forward, never an overwrite
    ///
    /// This method used to re-sign the LIVE version in place, on the reasoning
    /// that naming a recovery key changes no membership and so should not
    /// consume a version. Rewriting a version that already exists turned out to
    /// break two separate guarantees, and BOTH are fixed by the same rule: no
    /// publish path may ever change the contents of a version that has already
    /// been published.
    ///
    /// - **Chain of custody.** The bucket is untrusted, so an overwrite does
    ///   not destroy the old bytes — it only stops serving them. Anyone who
    ///   read the bucket before the overwrite holds a founder-signed manifest,
    ///   valid forever, that names a recovery key the founder has since
    ///   RETIRED. Replaying it puts two founder-signed manifests at one
    ///   version, where the founder-beats-recovery rank has nothing to say, and
    ///   whichever one wins decides whether the retired key still governs.
    ///   Publishing forward means a retirement never contends with the manifest
    ///   it retires: the retiring manifest simply out-versions it, and
    ///   `load_manifest`'s canonical-key binding leaves the replay nowhere to
    ///   stand (see `identity::manifest`'s module docs).
    /// - **Read compatibility.** A manifest naming a recovery key signs under
    ///   `MANIFEST_DOMAIN_V2`. A binary released before that tag existed cannot
    ///   verify one, and correctly skips it. Overwriting the team's ONLY
    ///   manifest with v2-signed bytes therefore left such a binary with no
    ///   verifiable manifest at all — and `load_manifest`'s `None` means OPEN
    ///   TEAM, so generating a recovery key silently switched membership
    ///   filtering off for every reader that had not upgraded. Publishing
    ///   forward leaves the lower-version, v1-format manifest exactly as it was,
    ///   so an old binary still elects it and still reads the frozen roster.
    ///
    /// `monotonic_manifest` then applies the new version on every
    /// reader's next sync as an unambiguous advance, rather than as a
    /// same-version replacement its rollback watermark has to be read carefully
    /// to allow.
    ///
    /// `recovery_key` is `VerifyingKey`, not `Option`: there is no retirement
    /// path through this method (nothing in this crate ever calls it with
    /// `None`) — a team that wants to stop trusting any recovery key can
    /// still do so via [`publish_membership`](Self::publish_membership), which
    /// carries the CURRENT recovery key forward only when one is already
    /// live, or by publishing a fresh version through this method naming a
    /// replacement. The Ristretto [identity point](VerifyingKey::is_identity_point)
    /// is refused outright: naming it would make the escape hatch a standing
    /// open door anyone could walk through, which defeats the entire point of
    /// [`TeamManifest::trusted_recovery_key`] screening it on read — refusing
    /// it here on write is what makes that screening's premise ("no legitimate
    /// caller ever names it") actually true, rather than merely relied upon.
    ///
    /// Authorization here checks `self.author == live.founder` directly — NOT
    /// `self.founder` (this store's config pin). This is a narrower, safe
    /// authorization surface than [`publish_membership`](Self::publish_membership)'s: `publish_membership`
    /// additionally refuses under a STALE pin because it must also handle the
    /// "no manifest yet, pin set" genesis case (rejecting a wasted v0 publish
    /// attempt before it happens); this method NEVER writes a genesis manifest
    /// (`ManifestUnavailable` when none exists), so that concern does not
    /// apply, and the founder-identity check alone — already derived from the
    /// untrusted-bucket-resistant chain election — is the complete
    /// authorization this metadata-only change needs. Concretely: right after
    /// a recovery, the correct new founder (their `author_seed_hex` now
    /// derives the recovery identity) can name a fresh recovery key through
    /// this method EVEN BEFORE re-pinning `founder_ss58` locally, while
    /// [`publish_membership`](Self::publish_membership)/[`rotate_key`](Self::rotate_key) would still
    /// refuse them until the pin catches up — deliberate, since naming a
    /// recovery key changes no membership and the founder-identity check is
    /// already sufficient.
    ///
    /// # Errors
    ///
    /// [`MemError::Malformed`] if `recovery_key` is the identity point.
    /// [`MemError::ManifestUnavailable`] if no manifest has been published yet
    /// for this team (there is no live founder/membership to name a recovery
    /// key on — publish membership first), or [`MemError::Unauthorized`] if
    /// this signer is not that manifest's founder. Otherwise whatever
    /// [`crate::load_manifest`] / [`publish_manifest`] report.
    pub async fn publish_recovery_key(
        &self,
        recovery_key: impl Into<RecoveryPublicKey>,
    ) -> Result<(TeamManifest, Option<VerifyingKey>), MemError> {
        let guard = self.acquire_admin_lock_if_configured().await?;
        self.publish_recovery_key_inner(guard.as_ref(), recovery_key.into())
            .await
    }

    pub(super) async fn publish_recovery_key_inner(
        &self,
        guard: Option<&AdminLockGuard>,
        recovery_key: RecoveryPublicKey,
    ) -> Result<(TeamManifest, Option<VerifyingKey>), MemError> {
        if recovery_key.sr25519.is_identity_point() {
            return Err(MemError::Malformed(
                "refusing to name the Ristretto identity point as a recovery key: it \
                 authenticates anyone, which would make the escape hatch a standing open door"
                    .to_owned(),
            ));
        }

        let resolved = self.resolve_for_admin_op(guard).await?;
        let live = resolved
            .tip()
            .cloned()
            .ok_or_else(|| MemError::ManifestUnavailable {
                team: self.team.clone(),
            })?;

        self.publish_recovery_key_from_live_inner(guard, &resolved.chain, &live, recovery_key)
            .await
    }

    /// Publish a forward manifest naming `recovery_key` on top of an already
    /// resolved `live` manifest and its chain, enforcing founder authorization.
    pub(super) async fn publish_recovery_key_from_live_inner(
        &self,
        guard: Option<&AdminLockGuard>,
        base_chain: &[TeamManifest],
        live: &TeamManifest,
        recovery_key: RecoveryPublicKey,
    ) -> Result<(TeamManifest, Option<VerifyingKey>), MemError> {
        if live.founder != self.author {
            return Err(MemError::Unauthorized(format!(
                "only the team founder may name a recovery key: {:?} is not founder {:?}",
                self.author.as_str(),
                live.founder.as_str(),
            )));
        }

        recovery_key.require_usable_after(live)?;
        self.require_no_unrotated_post_recovery_wraps(guard, base_chain)
            .await?;

        let previous_recovery_key = live.trusted_recovery_key().copied();

        // A forward link, never an overwrite — see `publish_recovery_key`'s
        // docs: the version is the first one above the live manifest no object
        // holds.
        let version =
            next_free_manifest_version(self.blob.as_ref(), &self.team, Some(live.version)).await?;
        let manifest = TeamManifest::create_signed_hybrid(
            self.signer.as_ref(),
            self.team.clone(),
            live.members.clone(),
            version,
            Some(recovery_key.sr25519),
            {
                // WS-C (CRY-02): commit each member's encryption keys too,
                // and carry the `/v2` retirement forward.
                let member_pq_keys = self
                    .member_pq_commitments(Some(live), &live.members)
                    .await?;
                let plan = crate::identity::member_enc_commitments(
                    self.blob.as_ref(),
                    &self.team,
                    Some(live),
                    &live.members,
                    &member_pq_keys,
                    &BTreeSet::new(),
                )
                .await?;
                super::warn_pending_rekeys(&self.team, &plan.pending);
                crate::identity::ManifestPqFields {
                    recovery_mldsa65: recovery_key.mldsa65,
                    member_pq_keys,
                    member_enc_keys: plan.commitments,
                    retires_v2_wraps: live.retires_legacy_wraps(),
                    retires_classical_signatures: live.retires_classical_signatures(),
                    epoch_versions: self
                        .epoch_record_for_publish(Some(live), None, version)
                        .await?,
                }
            },
        );
        self.publish_and_record_manifest_with_guard(guard, base_chain, &manifest)
            .await?;
        Ok((manifest, previous_recovery_key))
    }

    /// The trusted membership manifest of this store's team, or `None` when no
    /// manifest has been published (the team is **open**).
    ///
    /// This is the full founder-signed record, for callers that need more than
    /// the member set — e.g. the CLI's `remove`, which must compare a removal
    /// target against the manifest's `founder` to refuse founder self-removal.
    /// Trust semantics are identical to every other manifest consumer here:
    /// the load is gated by this store's pinned founder, so a manifest planted
    /// by a different signer never surfaces.
    ///
    /// # Errors
    ///
    /// Whatever [`crate::load_manifest`] reports (storage, deserialization, or a
    /// founder-consistency failure).
    pub async fn membership_manifest(&self) -> Result<Option<TeamManifest>, MemError> {
        self.current_manifest().await
    }

    /// The current member set of this store's team.
    ///
    /// Returns the highest valid manifest's members, or an empty set when no
    /// manifest has been published — an empty set means the team is **open**
    /// (every verified author converges), not that the team has no writers.
    ///
    /// # Errors
    ///
    /// Whatever [`crate::load_manifest`] reports (storage, deserialization, or a
    /// founder-consistency failure).
    pub async fn members(&self) -> Result<BTreeSet<Ss58>, MemError> {
        Ok(self
            .membership_manifest()
            .await?
            .map(|manifest| manifest.members)
            .unwrap_or_default())
    }

    /// Founder action: wrap every epoch key this store's ring holds to every
    /// published member key the founder-signed manifest authorizes, so those
    /// members can decrypt the notes of every epoch, not only the current one.
    ///
    /// The manifest is the entitlement: a current member receives every epoch
    /// the founder holds, including epochs minted before they joined (the team
    /// shares its history with members, as epoch 0 always did); a removed member
    /// is not listed and receives nothing new. An epoch the ring does not hold
    /// (the caller did not bootstrap it) is not wrapped.
    ///
    /// Only a signer a reader accepts wraps from may run it: the live manifest's
    /// founder or its trusted recovery key; with no manifest, the pinned founder
    /// (whose fail-closed gate then wraps to no one), or anyone on an open team,
    /// where readers accept any wrap. Anyone else is refused before any read of
    /// member keys or any write, because a wrap only they signed would be
    /// refused by every reader and, written over an accepted one, would strand
    /// the notes sealed under the key it held.
    ///
    /// The manifest gate is threaded with THIS store's pinned founder
    /// (`self.founder`, the same pin [`MemoryStore::sync`] uses), so a bucket
    /// writer who plants a self-signed member key for a non-member address is not
    /// wrapped the key — provisioning read-authz is gated by the same signed
    /// authority as write convergence, and fails closed when a pin has no manifest.
    ///
    /// Create-only per wrap slot (see `provision_wraps`): a slot that already
    /// holds a wrap a reader accepts is kept, so re-running it is safe and
    /// writes only the wraps that are missing.
    ///
    /// # Errors
    ///
    /// [`MemError::Unauthorized`] if this signer may not provision (see above),
    /// or whatever [`crate::load_manifest`] / [`load_member_keys`] / the wrap reads and
    /// writes report.
    pub async fn provision_members(&self) -> Result<Provisioned, MemError> {
        let guard = self.acquire_admin_lock_if_configured().await?;
        self.provision_members_inner(guard.as_ref()).await
    }

    pub(super) async fn provision_members_inner(
        &self,
        guard: Option<&AdminLockGuard>,
    ) -> Result<Provisioned, MemError> {
        let resolved = self.resolve_for_admin_op(guard).await?;
        let manifest = resolved.tip();
        self.require_provisioner(manifest)?;
        self.require_no_unrotated_post_recovery_wraps(guard, &resolved.chain)
            .await?;
        self.persist_no_manifest_if_unconfirmed(guard, &resolved)?;

        let member_keys = load_member_keys(self.blob.as_ref(), &self.team).await?;
        self.require_hybrid_member_keys(
            &member_keys,
            manifest.map(|manifest| &manifest.members),
            manifest.map(|manifest| &manifest.founder),
        )?;
        let mut wraps = Vec::new();
        let retired = self.retired_epochs().await?;
        for epoch in self.held_epochs() {
            // An epoch a finished rekey deleted is never wrapped again, even
            // when this process still holds its key.
            if retired.contains(&epoch) {
                continue;
            }
            let team_key = self.key_for_epoch(epoch)?;
            // This store's own signer is the provisioner: it signs every wrap
            // this call produces, recorded in each `WrappedKey` as proof of who
            // sealed it.
            wraps.extend(seal_wraps(
                &self.team,
                &team_key,
                epoch,
                &member_keys,
                manifest,
                self.founder.as_ref(),
                self.signer.as_ref(),
            )?);
        }
        provision_wraps(
            self.blob.as_ref(),
            &self.team,
            wraps,
            manifest,
            self.founder.as_ref(),
        )
        .await
    }

    /// Before any write of a founder command: with hybrid wraps required
    /// ([`set_require_hybrid_wraps`](Self::set_require_hybrid_wraps)), fail with
    /// [`MemError::ClassicalMemberKeys`] when a member that would receive a wrap
    /// has published no ML-KEM-768 key.
    ///
    /// `planned_members` is the roster the command is about to publish (`rotate
    /// --members`), or `None` for the manifest in force. This machine's own
    /// author is left out: the command republishes its key with its ML-KEM key
    /// before sealing (see [`upgrade_member_key`](Self::upgrade_member_key)),
    /// and the check inside `provision_members` / `rotate_key` still covers it.
    ///
    /// # Errors
    ///
    /// [`MemError::ClassicalMemberKeys`], or whatever resolving the manifest or
    /// loading the member keys reports.
    pub async fn preflight_require_hybrid(
        &self,
        planned_members: Option<&BTreeSet<Ss58>>,
    ) -> Result<(), MemError> {
        if !self
            .require_hybrid_wraps
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Ok(());
        }
        let manifest = self.current_manifest().await?;
        let member_keys: Vec<MemberKey> = load_member_keys(self.blob.as_ref(), &self.team)
            .await?
            .into_iter()
            .filter(|key| key.ss58 != self.author)
            .collect();
        let roster = planned_members.or(manifest.as_ref().map(|manifest| &manifest.members));
        let founder = manifest
            .as_ref()
            .map(|manifest| &manifest.founder)
            .or(self.founder.as_ref());
        self.require_hybrid_member_keys(&member_keys, roster, founder)
    }

    /// The members that published a verified member key but hold no wrap of
    /// `epoch`, ascending, leaving out this store's own author (a founder
    /// holds the key directly): after `provision`, a joiner the team's member list
    /// does not name (or, on a pinned team with no list, every joiner). One
    /// LIST of member keys, a GET per key, and one LIST of `_keys/`.
    ///
    /// # Errors
    ///
    /// Whatever loading the member keys or listing the wraps reports.
    pub async fn members_without_wrap(&self, epoch: u64) -> Result<Vec<Ss58>, MemError> {
        let wrapped: BTreeSet<Ss58> =
            crate::identity::wrapped_key_recipients(self.blob.as_ref(), &self.team, epoch)
                .await?
                .into_iter()
                .collect();
        Ok(load_member_keys(self.blob.as_ref(), &self.team)
            .await?
            .into_iter()
            .map(|key| key.ss58)
            .filter(|ss58| ss58 != &self.author && !wrapped.contains(ss58))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect())
    }

    /// Refuse a signer whose wraps no reader would accept (see
    /// [`provision_members`](Self::provision_members)).
    fn require_provisioner(&self, manifest: Option<&TeamManifest>) -> Result<(), MemError> {
        let founder = match (manifest, &self.founder) {
            (Some(manifest), _) => {
                if manifest.authorizes_provisioner(&self.signer.verifying_key()) {
                    return Ok(());
                }
                &manifest.founder
            }
            (None, Some(pinned)) => {
                if &self.author == pinned {
                    return Ok(());
                }
                pinned
            }
            (None, None) => return Ok(()),
        };
        Err(MemError::Unauthorized(format!(
            "only the team founder or its recovery key may provision team-key wraps: {:?} is \
             not founder {:?}, and members' readers refuse a wrap it signs",
            self.author.as_str(),
            founder.as_str(),
        )))
    }

    /// Founder action: rotate the team key — mint a fresh key at a fresh epoch,
    /// claim the epoch with the founder's own wrap first, advance this store's
    /// write epoch, publish the key check, and distribute wraps to the CURRENT
    /// manifest's published members.
    ///
    /// The claim-first order ensures no wrap is ever deleted and no member wrap
    /// is written before the founder's wrap at `{team}/_keys/{epoch:020}/{founder}`
    /// is written and read back verbatim:
    ///
    /// 1. Resolve the roster, check authorization, pick `new_epoch`, generate
    ///    `new_key`, seal all wraps, split out the founder's own wrap (refusing
    ///    with [`MemError::FounderHasNoMemberKey`] if absent), and verify the
    ///    founder's wrap in memory.
    /// 2. Resolve the roster a second time immediately before claiming; if the
    ///    chain changed, stop with [`MemError::RosterConflict`] and no writes.
    /// 3. Claim `new_epoch` by writing the founder's wrap with `put_if_absent`
    ///    (checking for an existing object first when the gateway does not
    ///    enforce create-only writes) and always reading it back. Exact bytes
    ///    mean the claim succeeded; otherwise no member wraps are written.
    /// 4. Immediately add `new_key` to the ring and advance the write epoch.
    /// 5. Publish the key check (best-effort; [`KeyCheckPublished::Refused`] is
    ///    treated as a conflict before any member wrap is written), then
    ///    distribute member wraps through `provision_wraps` (keeping already
    ///    accepted wraps).
    /// 6. Read back the founder's wrap slot on every gateway after distribution
    ///    to detect a concurrent change.
    ///
    /// Two founder machines running at the same time on a gateway that does not
    /// enforce create-only writes can still conflict; this order detects a
    /// conflict where possible rather than preventing it. All founder commands
    /// must run on one machine.
    ///
    /// `known_max_epoch` is the highest epoch the caller knows the team has
    /// rotated to out of band (the CLI passes its configured `max_epoch`). The
    /// new epoch is the first above the highest of the local ring,
    /// `known_max_epoch`, and the newest epoch the founder provisioned in the
    /// bucket, that no wrap or key check object holds.
    ///
    /// Authorization mirrors [`publish_membership`](Self::publish_membership):
    /// rotation decides who can read future notes, which is membership-shaped
    /// power, so it is founder-only and fail-closed under a pin. With neither a
    /// pin nor a manifest the team is open and every published verified key is
    /// wrapped — the same fallback [`provision_members`](Self::provision_members)
    /// inherits from `provision_team_key`.
    ///
    /// # Errors
    ///
    /// - [`MemError::Unauthorized`] when this signer is not the pinned founder
    ///   (or not the trusted manifest's founder) — surface, never retry.
    /// - [`MemError::ManifestUnavailable`] when a founder pin is set but no
    ///   manifest signed by that founder can be loaded: fail-closed, because the
    ///   untrusted bucket withholding the manifest must not downgrade a pinned
    ///   team to open.
    /// - [`MemError::FounderHasNoMemberKey`] when no wrap of the new epoch
    ///   would be addressed to this signer (it has no published member key).
    ///   Refused before any wrap is written.
    /// - [`MemError::RosterConflict`] when the roster changes between the
    ///   initial check and the pre-claim check (nothing was written).
    /// - [`MemError::EpochTaken`] when another object already holds the
    ///   founder's claim slot for the chosen epoch (no member wraps written).
    /// - [`MemError::RotationClaimUnknown`] when whether the founder's claim
    ///   wrap landed could not be confirmed (no member wraps written).
    /// - [`MemError::RotationPartlyDistributed`] when the claim succeeded (the
    ///   epoch is active for the founder) but member wrap distribution or the
    ///   post-distribution founder-slot check failed.
    /// - [`MemError::RotationConflict`] when a published key check for another
    ///   key was found before distribution, the founder's wrap slot was
    ///   missing or changed after distribution, or, on an open team, a member's
    ///   slot already held a wrap from another signer.
    /// - Whatever roster resolution / [`load_member_keys`] / sealing report.
    pub async fn rotate_key(&self, known_max_epoch: u64) -> Result<RotationOutcome, MemError> {
        let guard = self.acquire_admin_lock_if_configured().await?;
        self.rotate_key_inner(guard.as_ref(), known_max_epoch).await
    }

    pub(super) async fn rotate_key_inner(
        &self,
        guard: Option<&AdminLockGuard>,
        known_max_epoch: u64,
    ) -> Result<RotationOutcome, MemError> {
        // Step 1: strict resolution, authz, epoch selection, key generation,
        // and wrap sealing — all before any write.
        let admin = self.resolve_for_admin_op_with_manifests(guard).await?;
        let resolved = admin.resolved;
        let manifest = resolved.tip();
        self.require_rotator(manifest)?;

        let member_keys = load_member_keys(self.blob.as_ref(), &self.team).await?;
        self.require_hybrid_member_keys(
            &member_keys,
            manifest.map(|manifest| &manifest.members),
            manifest.map(|manifest| &manifest.founder),
        )?;
        let new_epoch = self
            .next_rotation_epoch(
                known_max_epoch,
                manifest,
                &resolved.chain,
                &admin.bucket_valid,
            )
            .await?;
        let new_key = SecretKey::generate();
        let mut member_wraps = seal_wraps(
            &self.team,
            &new_key,
            new_epoch,
            &member_keys,
            manifest,
            self.founder.as_ref(),
            self.signer.as_ref(),
        )?;
        let Some(founder_idx) = member_wraps
            .iter()
            .position(|wrap| wrap.recipient() == &self.author)
        else {
            return Err(self.no_founder_wrap_error(&member_keys, manifest));
        };
        let founder_wrap = member_wraps.remove(founder_idx);
        verify_founder_claim_wrap(
            &founder_wrap,
            &self.team,
            new_epoch,
            &self.author,
            &self.signer.verifying_key(),
            manifest,
            self.founder.as_ref(),
        )?;

        // Step 2: resolve the roster again immediately before the claim; it
        // must be the exact same chain as step 1, or stop with no writes.
        let rechecked = self
            .resolve_for_admin_op_with_manifests(guard)
            .await?
            .resolved;
        if rechecked.chain != resolved.chain {
            return Err(MemError::RosterConflict {
                team: self.team.clone(),
                detail: format!(
                    "team roster changed while preparing epoch {new_epoch} (nothing was written); \
                     retry the rotation"
                ),
            });
        }
        self.persist_no_manifest_if_unconfirmed(guard, &resolved)?;

        // Step 2b (WS-C): on a format-3 team, publish the unchanged member
        // list as the direct successor of the tip the wraps were sealed for,
        // recording `new_epoch` as introduced at that link's version, BEFORE
        // any key material is written. Crash order:
        // - the publish fails or another link won the version: nothing was
        //   written, rerun;
        // - the publish landed and the claim never did: the record lists an
        //   epoch no key exists for; a rerun picks an epoch above every
        //   recorded one (`next_rotation_epoch`), so that number is never
        //   used, and no later link can record it differently;
        // - after the claim: as before (`provision` finishes distribution),
        //   and the epoch members use is already recorded by its own link.
        // A legacy team is not upgraded by a rotation; its first format-3
        // manifest records this epoch as unknown.
        //
        // Once that link landed it is the claim (WS-C): the link names the
        // epoch publicly, so the claim slot only stops it for a wrap a reader
        // would accept as the founder's (see `claim_rotation_epoch`).
        let announced = manifest.filter(|tip| tip.has_v3_layout());
        if let Some(tip) = announced {
            self.publish_rotation_manifest(guard, tip, new_epoch)
                .await?;
        }

        // Step 3: claim the epoch by writing and reading back the founder's
        // wrap first. Never delete any wrap.
        let claim = match self
            .claim_rotation_epoch(new_epoch, founder_wrap, announced)
            .await?
        {
            ClaimResult::Claimed(claim) => claim,
            ClaimResult::EpochTaken => {
                return Err(MemError::EpochTaken {
                    team: self.team.clone(),
                    epoch: new_epoch,
                });
            }
            ClaimResult::Unknown(source) => {
                return Err(MemError::RotationClaimUnknown {
                    team: self.team.clone(),
                    epoch: new_epoch,
                    source: Box::new(source),
                });
            }
        };

        // Step 4: commit the claimed epoch in memory BEFORE any other await.
        self.add_epoch_key(claim.epoch, new_key);
        self.set_current_epoch(claim.epoch);

        // Steps 5-8: key check, member wrap distribution, and post-distribution
        // founder-slot verification.
        let authorized = authorized_members_for_rotation(manifest, &member_keys, &self.author);
        self.distribute_after_claim(claim, member_wraps, &authorized, manifest)
            .await
    }

    /// Claim `epoch` by writing `founder_wrap` to `_keys/{epoch}/{founder}` and
    /// always reading it back. On a gateway that does not enforce create-only
    /// writes, checks the slot before writing. Never deletes any object.
    ///
    /// WS-C: `announced` is the manifest the rotation's own link, already
    /// published, carries forward (same founder and recovery key). That link
    /// names the epoch to every bucket reader, so an occupied slot stops the
    /// claim only when it holds a wrap a reader would accept as the
    /// founder's wrap of `epoch` under it ([`accepted_wrap_pq`]); any other
    /// object is replaced, as `provision` replaces one. After a write landed,
    /// the read-back stops the claim only for such a wrap that is not this
    /// one, or a failed read: junk a writer puts back is still the claim, and
    /// `distribute_after_claim` repairs the slot. An accepted wrap is
    /// never overwritten: on a team with one founder it can only come from
    /// another of the founder's machines, and replacing it would split the
    /// epoch's key. With no `announced` link (a legacy or open team, or
    /// founder recovery, which claims before it publishes) any object in the
    /// slot is [`ClaimResult::EpochTaken`].
    pub(super) async fn claim_rotation_epoch(
        &self,
        epoch: u64,
        founder_wrap: SealedWrap,
        announced: Option<&TeamManifest>,
    ) -> Result<ClaimResult, MemError> {
        let blob = self.blob.as_ref();
        let replaceable = |slot: &Slot| {
            announced.is_some_and(|link| {
                !self.accepted_founder_claim(slot, epoch, founder_wrap.recipient(), link)
            })
        };
        if self.create_only().await == CreateOnly::NotEnforced {
            let slot = read_slot(blob, founder_wrap.object_key()).await?;
            match &slot {
                Slot::Missing => {}
                Slot::Bytes(_) | Slot::Oversized { .. } if replaceable(&slot) => {
                    return Ok(self
                        .replace_unaccepted_claim(epoch, founder_wrap, announced)
                        .await);
                }
                Slot::Bytes(_) | Slot::Oversized { .. } => {
                    return Ok(ClaimResult::EpochTaken);
                }
            }
        }

        let write_result = blob
            .put_if_absent(founder_wrap.object_key(), founder_wrap.bytes().to_vec())
            .await;
        let read_result = read_slot(blob, founder_wrap.object_key()).await;
        if let (Ok(CreateOutcome::AlreadyExists) | Err(_), Ok(slot)) = (&write_result, &read_result)
            && !matches!(slot, Slot::Missing)
            && replaceable(slot)
            && !matches!(slot, Slot::Bytes(stored) if stored == founder_wrap.bytes())
        {
            return Ok(self
                .replace_unaccepted_claim(epoch, founder_wrap, announced)
                .await);
        }

        let (founder, founder_key, founder_bytes) = founder_wrap.into_parts();
        match (write_result, read_result) {
            (_, Ok(Slot::Bytes(stored))) if stored == founder_bytes => {
                Ok(ClaimResult::Claimed(EpochClaim {
                    epoch,
                    founder,
                    founder_key,
                    founder_bytes,
                }))
            }
            (
                Ok(CreateOutcome::AlreadyExists) | Err(_),
                Ok(Slot::Bytes(_) | Slot::Oversized { .. }),
            ) => Ok(ClaimResult::EpochTaken),
            (Ok(CreateOutcome::Created), Ok(Slot::Missing)) => {
                Ok(ClaimResult::Unknown(MemError::Storage(format!(
                    "create-only claim write at {founder_key} reported Created, but read-back \
                     found no object"
                ))))
            }
            // WS-C: the claim landed and another object replaced it. Under
            // the rotation's own link that is a claim unless a reader accepts
            // the object as the founder's (another founder machine): a writer
            // looping on the slot cannot stop the rotation, and the
            // post-distribution check puts the founder's wrap back.
            (Ok(CreateOutcome::Created), Ok(slot @ (Slot::Bytes(_) | Slot::Oversized { .. })))
                if let Some(link) = announced =>
            {
                let claim = EpochClaim {
                    epoch,
                    founder,
                    founder_key,
                    founder_bytes,
                };
                Ok(self.claim_despite_replacement(claim, &slot, link))
            }
            (Ok(CreateOutcome::Created), Ok(Slot::Bytes(_) | Slot::Oversized { .. })) => {
                Ok(ClaimResult::Unknown(MemError::Storage(format!(
                    "create-only claim write at {founder_key} reported Created, but read-back \
                     found different content"
                ))))
            }
            (Ok(CreateOutcome::AlreadyExists), Ok(Slot::Missing)) => {
                Ok(ClaimResult::Unknown(MemError::Storage(format!(
                    "create-only claim write at {founder_key} reported AlreadyExists, but \
                     read-back found no object"
                ))))
            }
            (Err(write_err), Ok(Slot::Missing)) => Ok(ClaimResult::Unknown(write_err)),
            (Ok(_), Err(read_err)) => Ok(ClaimResult::Unknown(read_err)),
            (Err(write_err), Err(read_err)) => {
                tracing::warn!(
                    key = %founder_key,
                    write_error = %write_err,
                    read_error = %read_err,
                    "both the founder claim write and its read-back failed; claim outcome is \
                     unknown"
                );
                Ok(ClaimResult::Unknown(write_err))
            }
        }
    }

    /// WS-C: whether `slot` holds a wrap a reader would accept as `founder`'s
    /// wrap of `epoch` under `link`: current format (a `/v2` wrap signs
    /// neither team nor recipient), matching the slot, signed by a provisioner
    /// `link` authorizes, and verifying.
    fn accepted_founder_claim(
        &self,
        slot: &Slot,
        epoch: u64,
        founder: &Ss58,
        link: &TeamManifest,
    ) -> bool {
        match slot {
            Slot::Bytes(stored) => accepted_wrap_pq(
                stored,
                &self.team,
                epoch,
                founder,
                Some(link),
                self.founder.as_ref(),
                self.founder_pq_pin.is_some(),
            ),
            Slot::Missing | Slot::Oversized { .. } => false,
        }
    }

    /// WS-C: the claim when this rotation's own link already names `epoch`
    /// and the founder's slot holds an object no reader accepts: overwrite it
    /// with the founder's wrap and read it back. The link is the claim, so
    /// only two read-backs stop it: an accepted founder wrap that is not this
    /// one ([`ClaimResult::EpochTaken`]: another founder machine keyed the
    /// epoch) and a failed read ([`ClaimResult::Unknown`]). Anything else, junk
    /// a writer put back or no object, is [`ClaimResult::Claimed`]: a writer
    /// that keeps rewriting the slot cannot stop the rotation, and the
    /// post-distribution check repairs the founder's slot.
    async fn replace_unaccepted_claim(
        &self,
        epoch: u64,
        founder_wrap: SealedWrap,
        announced: Option<&TeamManifest>,
    ) -> ClaimResult {
        let blob = self.blob.as_ref();
        tracing::warn!(
            key = %founder_wrap.object_key(),
            epoch,
            "replacing an object in the founder's claim slot that no reader accepts (this \
             rotation's own manifest link already records the epoch)"
        );
        let (founder, founder_key, founder_bytes) = founder_wrap.into_parts();
        let write_result = blob.put(&founder_key, founder_bytes.clone()).await;
        let read_result = read_slot(blob, &founder_key).await;
        match (write_result, read_result) {
            (_, Ok(Slot::Bytes(stored))) if stored == founder_bytes => {
                ClaimResult::Claimed(EpochClaim {
                    epoch,
                    founder,
                    founder_key,
                    founder_bytes,
                })
            }
            (_, Ok(slot))
                if announced.is_some_and(|link| {
                    self.accepted_founder_claim(&slot, epoch, &founder, link)
                }) =>
            {
                ClaimResult::EpochTaken
            }
            (_, Err(read_err)) => ClaimResult::Unknown(read_err),
            (Err(write_err), Ok(_)) => ClaimResult::Unknown(write_err),
            (Ok(()), Ok(_)) => {
                tracing::warn!(
                    key = %founder_key,
                    epoch,
                    "the founder's claim slot holds an object no reader accepts right after it \
                     was replaced; claiming the epoch its own manifest link records anyway (the \
                     slot is repaired after distribution)"
                );
                ClaimResult::Claimed(EpochClaim {
                    epoch,
                    founder,
                    founder_key,
                    founder_bytes,
                })
            }
        }
    }

    /// WS-C: a claim whose write landed and whose read-back shows `slot`
    /// instead, under the rotation's own `link`: [`ClaimResult::EpochTaken`]
    /// when a reader accepts `slot` as the founder's wrap (another founder
    /// machine), otherwise still the claim.
    fn claim_despite_replacement(
        &self,
        claim: EpochClaim,
        slot: &Slot,
        link: &TeamManifest,
    ) -> ClaimResult {
        if self.accepted_founder_claim(slot, claim.epoch, &claim.founder, link) {
            return ClaimResult::EpochTaken;
        }
        tracing::warn!(
            key = %claim.founder_key,
            epoch = claim.epoch,
            "the founder's claim was replaced by an object no reader accepts right after it \
             landed; claiming the epoch its own manifest link records anyway (the slot is \
             repaired after distribution)"
        );
        ClaimResult::Claimed(claim)
    }

    /// WS-C: after distribution, while the key is still in memory, put the
    /// founder's wrap back when its slot holds an object no reader accepts
    /// (junk, or no object) and the rotation's own link announced the epoch,
    /// so a founder process started later can open the epoch. Tries
    /// [`FOUNDER_SLOT_REPAIR_ATTEMPTS`] times; returns the last read of the
    /// slot. An accepted founder wrap that is not this one is never
    /// overwritten (it is a conflict, reported by the caller).
    async fn repair_founder_slot(
        &self,
        claim: &EpochClaim,
        link: &TeamManifest,
        mut slot: Result<Slot, MemError>,
    ) -> Result<Slot, MemError> {
        for _ in 0..FOUNDER_SLOT_REPAIR_ATTEMPTS {
            match &slot {
                Ok(Slot::Bytes(stored)) if *stored == claim.founder_bytes => return slot,
                Err(_) => return slot,
                Ok(current)
                    if self.accepted_founder_claim(current, claim.epoch, &claim.founder, link) =>
                {
                    return slot;
                }
                Ok(_) => {}
            }
            tracing::warn!(
                key = %claim.founder_key,
                epoch = claim.epoch,
                "the founder's wrap of the epoch this rotation claimed was replaced by an object \
                 no reader accepts; writing it again from the key in memory"
            );
            if let Err(err) = self
                .blob
                .put(&claim.founder_key, claim.founder_bytes.clone())
                .await
            {
                tracing::warn!(key = %claim.founder_key, error = %err, "rewriting the founder's wrap failed");
            }
            slot = read_slot(self.blob.as_ref(), &claim.founder_key).await;
        }
        slot
    }

    /// Publish the key check, distribute member wraps via `provision_wraps`,
    /// and re-read the founder's claim slot to detect conflicts. Requires an
    /// [`EpochClaim`] witness so member wraps cannot be written without a
    /// confirmed claim.
    async fn distribute_after_claim(
        &self,
        claim: EpochClaim,
        member_wraps: Vec<SealedWrap>,
        authorized: &BTreeSet<Ss58>,
        manifest: Option<&TeamManifest>,
    ) -> Result<RotationOutcome, MemError> {
        let key_check = self
            .publish_team_key_check(claim.epoch, PublishKeyCheck::IfAbsent)
            .await;
        if matches!(key_check, Ok(KeyCheckPublished::Refused)) {
            let wrapped = BTreeSet::from([claim.founder]);
            let missing = authorized.difference(&wrapped).cloned().collect();
            return Err(MemError::RotationConflict {
                team: self.team.clone(),
                epoch: claim.epoch,
                reason: RotationConflictReason::KeyCheckRefused,
                wrapped,
                missing,
                distribution_error: None,
            });
        }

        let mut progress = ProvisionProgress::default();
        let distribution = provision_wraps_into(
            self.blob.as_ref(),
            &self.team,
            member_wraps,
            manifest,
            self.founder.as_ref(),
            &mut progress,
        )
        .await;
        let (post_check, tampered) = self.check_founder_slot(&claim, manifest).await;

        let mut wrapped = progress.confirmed_for_epoch(claim.epoch);
        // With a manifest, only its founder rotates, so every claim uses one
        // slot. An open team lets any member rotate and each claims its own
        // slot, so a kept wrap from another signer may hold another key.
        let others = if manifest.is_none() {
            progress.kept_from_other_signers(claim.epoch, &self.signer.verifying_key())
        } else {
            BTreeSet::new()
        };
        wrapped.retain(|member| !others.contains(member));

        if tampered {
            let missing = authorized.difference(&wrapped).cloned().collect();
            return Err(self.founder_wrap_tampered(&claim, wrapped, missing, distribution.err()));
        }
        let conflict = match &post_check {
            Ok(Slot::Missing) => Some(RotationConflictReason::FounderWrapMissing),
            Ok(Slot::Bytes(stored)) if *stored == claim.founder_bytes => None,
            Ok(Slot::Bytes(_) | Slot::Oversized { .. }) => {
                Some(RotationConflictReason::FounderWrapChanged)
            }
            Err(_) => None,
        };
        if conflict.is_none() {
            wrapped.insert(claim.founder);
        }
        let missing = authorized.difference(&wrapped).cloned().collect();
        let conflict = conflict
            .or_else(|| (!others.is_empty()).then_some(RotationConflictReason::OtherSignerWrap));
        if let Some(reason) = conflict {
            return Err(MemError::RotationConflict {
                team: self.team.clone(),
                epoch: claim.epoch,
                reason,
                wrapped,
                missing,
                distribution_error: distribution.err().map(Box::new),
            });
        }

        let (reason, source) = match (distribution, post_check) {
            (Ok(()), Ok(_)) => {
                return Ok(RotationOutcome {
                    new_epoch: claim.epoch,
                    wrapped,
                    key_check,
                });
            }
            (Err(err), Ok(_)) => (RotationIncompleteReason::DistributionFailed, err),
            (Ok(()), Err(err)) => (RotationIncompleteReason::FounderVerificationFailed, err),
            (Err(err), Err(check_err)) => {
                tracing::warn!(
                    key = %claim.founder_key,
                    error = %check_err,
                    "post-distribution read of the founder's claim wrap also failed"
                );
                (
                    RotationIncompleteReason::DistributionAndVerificationFailed,
                    err,
                )
            }
        };
        Err(MemError::RotationPartlyDistributed {
            team: self.team.clone(),
            epoch: claim.epoch,
            reason,
            wrapped,
            missing,
            source: Box::new(source),
        })
    }

    /// WS-C: the post-distribution read of the founder's slot, and whether
    /// it shows tampering. On a format-3 team the rotation's own link
    /// announced the epoch, so an unaccepted object in the slot is repaired
    /// now, while the key is in memory; what still is not the founder's wrap
    /// after the repair is tampering (no other key is involved), not a
    /// conflict.
    async fn check_founder_slot(
        &self,
        claim: &EpochClaim,
        manifest: Option<&TeamManifest>,
    ) -> (Result<Slot, MemError>, bool) {
        let post_check = read_slot(self.blob.as_ref(), &claim.founder_key).await;
        let Some(link) = manifest.filter(|tip| tip.has_v3_layout()) else {
            return (post_check, false);
        };
        let post_check = self.repair_founder_slot(claim, link, post_check).await;
        let tampered = match &post_check {
            Ok(Slot::Bytes(stored)) if *stored == claim.founder_bytes => false,
            Ok(slot) => !self.accepted_founder_claim(slot, claim.epoch, &claim.founder, link),
            Err(_) => false,
        };
        (post_check, tampered)
    }

    /// WS-C: the error of a rotation whose founder slot a writer kept
    /// replacing after distribution (see [`RotationIncompleteReason::FounderWrapTampered`]).
    fn founder_wrap_tampered(
        &self,
        claim: &EpochClaim,
        wrapped: BTreeSet<Ss58>,
        missing: BTreeSet<Ss58>,
        distribution_error: Option<MemError>,
    ) -> MemError {
        let source = distribution_error.unwrap_or_else(|| {
            MemError::Storage(format!(
                "{} still held an object no reader accepts after {FOUNDER_SLOT_REPAIR_ATTEMPTS} \
                 rewrites",
                claim.founder_key
            ))
        });
        MemError::RotationPartlyDistributed {
            team: self.team.clone(),
            epoch: claim.epoch,
            reason: RotationIncompleteReason::FounderWrapTampered,
            wrapped,
            missing,
            source: Box::new(source),
        }
    }

    /// WS-C: why sealing produced no wrap for this founder. A founder record
    /// the sealing rule refused is a stale record, not a missing one, so the
    /// error says how to repair it.
    fn no_founder_wrap_error(
        &self,
        member_keys: &[MemberKey],
        manifest: Option<&TeamManifest>,
    ) -> MemError {
        let own = member_keys.iter().find(|key| key.ss58 == self.author);
        if let Some(guidance) = own.and_then(|key| {
            crate::identity::sealable_recipient(manifest, key)
                .err()?
                .guidance(&key.ss58)
        }) {
            return MemError::MemberKeyNotCommitted {
                team: self.team.clone(),
                member: self.author.as_str().to_owned(),
                guidance,
            };
        }
        MemError::FounderHasNoMemberKey {
            team: self.team.clone(),
            founder: self.author.as_str().to_owned(),
        }
    }

    /// Refuse a signer that may not rotate the team key (see
    /// [`rotate_key`](Self::rotate_key)'s authorization).
    fn require_rotator(&self, manifest: Option<&TeamManifest>) -> Result<(), MemError> {
        match (manifest, &self.founder) {
            (Some(manifest), _) if manifest.founder != self.author => {
                Err(MemError::Unauthorized(format!(
                    "only the team founder may rotate the team key: {:?} is not founder {:?}",
                    self.author.as_str(),
                    manifest.founder.as_str(),
                )))
            }
            // Even the pinned founder gets a refusal here: with no trusted
            // manifest the wrap gate is fail-closed and would wrap to no one, so
            // the actionable fix (publish membership) is named instead of
            // minting a dead epoch.
            (None, Some(pinned)) if &self.author != pinned => Err(MemError::Unauthorized(format!(
                "only the pinned team founder may rotate the team key: {:?} is not founder {:?}",
                self.author.as_str(),
                pinned.as_str(),
            ))),
            (None, Some(_)) => Err(MemError::ManifestUnavailable {
                team: self.team.clone(),
            }),
            // Open team (no pin, no manifest) or the founder themselves.
            (Some(_) | None, _) => Ok(()),
        }
    }

    /// The epoch a rotation mints: the first epoch above the highest of the
    /// local ring, `known_max_epoch` and the newest epoch the founder
    /// provisioned on the bucket that no object under `{team}/_keys/{epoch}/`
    /// or at `{team}/_keycheck/{epoch}` holds (see [`rotate_key`](Self::rotate_key)).
    ///
    /// Stepping over a held epoch, rather than refusing it, is what keeps one
    /// object anyone with bucket write can put at the next epoch (a stray key
    /// check, a wrap no founder signed) from blocking every later `rotate` and
    /// `remove` for good, which would keep the key a removed member holds
    /// live. Members load rotated keys by listing their own wraps
    /// ([`wrapped_epochs`](Self::wrapped_epochs)), so a skipped epoch costs
    /// them nothing. One LIST of `_keys/` and one of `_keycheck/`, and a GET
    /// per listed wrap above the local floor until one is the founder's.
    async fn next_rotation_epoch(
        &self,
        known_max_epoch: u64,
        manifest: Option<&TeamManifest>,
        chain: &[TeamManifest],
        bucket_valid: &[TeamManifest],
    ) -> Result<u64, MemError> {
        // WS-C: never reuse an epoch the signed record lists (one a crashed
        // rotation recorded but never keyed included).
        let known_max_epoch = manifest
            .and_then(TeamManifest::highest_recorded_epoch)
            .map_or(known_max_epoch, |recorded| known_max_epoch.max(recorded));
        self.choose_next_epoch(super::founder_recovery::NextEpochInput {
            known_max_epoch,
            manifest,
            chain,
            bucket_valid,
            prelisted_wraps: None,
            known_historical_max: None,
            retired_already_scanned: false,
        })
        .await
    }

    /// This author's currently published verified [`MemberKey`], if any.
    async fn own_published_member_key(&self) -> Result<Option<MemberKey>, MemError> {
        Ok(load_member_keys(self.blob.as_ref(), &self.team)
            .await?
            .into_iter()
            .find(|key| key.ss58 == self.author))
    }

    /// Member action: publish `identity`'s signed [`MemberKey`] when this
    /// author has no verified published member key yet, or keep an existing
    /// published key that already matches `identity` without rewriting it.
    ///
    /// Never replaces a different published member key: epochs already wrapped
    /// to the old key stay wrapped to it (`provision_wraps` keeps accepted
    /// wraps), and replacing it silently also breaks `admin share-epoch-keys`
    /// for those epochs. Call [`replace_member_key`](Self::replace_member_key)
    /// only when the operator explicitly asks to re-key.
    ///
    /// # Errors
    ///
    /// [`MemError::MemberKeyMismatch`] if this author already has a verified
    /// published member key naming a different x25519 key (refused before any
    /// write), [`MemError::Unauthorized`] if the freshly built key fails
    /// verification, or [`MemError::Serialize`] / [`MemError::Storage`] from
    /// the reads or publish.
    pub async fn join_as_member(&self, identity: &Identity) -> Result<(), MemError> {
        self.ensure_member_key(identity, std::slice::from_ref(identity))
            .await
            .map(|_| ())
    }

    /// Member action: ensure this author has a verified published [`MemberKey`]
    /// matching one of `accepted_identities`.
    ///
    /// - When no verified member key is published for this author yet, signs
    ///   and publishes `publish_identity`'s key and returns [`Joined::Now`].
    /// - When a verified member key is already published and matches ANY
    ///   identity in `accepted_identities`, keeps it (no write) and returns
    ///   [`Joined::Already`], or, when it lacks that identity's ML-KEM-768 key,
    ///   republishes it with the same x25519 key and returns [`Joined::Upgraded`].
    /// - When a verified member key is already published and matches NONE of
    ///   `accepted_identities`, refuses before any write with
    ///   [`MemError::MemberKeyMismatch`].
    ///
    /// # Errors
    ///
    /// [`MemError::MemberKeyMismatch`] when the published key matches none of
    /// `accepted_identities`, or whatever reading member keys or publishing
    /// reports.
    pub async fn ensure_member_key(
        &self,
        publish_identity: &Identity,
        accepted_identities: &[Identity],
    ) -> Result<Joined, MemError> {
        if let Some(existing) = self.own_published_member_key().await? {
            if let Some(matching) = accepted_identities
                .iter()
                .find(|id| id.x25519_public() == existing.x25519_public)
            {
                return Ok(
                    if self.upgrade_member_key_record(&existing, matching).await? {
                        Joined::Upgraded
                    } else {
                        Joined::Already
                    },
                );
            }
            return Err(MemError::MemberKeyMismatch {
                team: self.team.clone(),
                member: self.author.as_str().to_owned(),
            });
        }
        self.replace_member_key(publish_identity).await?;
        Ok(Joined::Now)
    }

    /// Member action: add the ML-KEM-768 key to this author's published
    /// [`MemberKey`] when it lacks one, so provisioners seal hybrid wraps to it.
    ///
    /// Finds the identity in `accepted_identities` whose x25519 key the
    /// published record carries and, when the record has no ML-KEM key (it was
    /// published by a release before hybrid wraps) or one that is not that
    /// identity's, republishes it from that identity. The x25519 key does not
    /// change, so every wrap already sealed to it still opens. Returns whether
    /// it wrote. Writes nothing when no record is published or none of
    /// `accepted_identities` matches it (that is `join --replace-key`'s job).
    ///
    /// # Errors
    ///
    /// Whatever reading or publishing the member key reports.
    pub async fn upgrade_member_key(
        &self,
        accepted_identities: &[Identity],
    ) -> Result<bool, MemError> {
        let Some(existing) = self.own_published_member_key().await? else {
            return Ok(false);
        };
        let Some(matching) = accepted_identities
            .iter()
            .find(|id| id.x25519_public() == existing.x25519_public)
        else {
            return Ok(false);
        };
        self.upgrade_member_key_record(&existing, matching).await
    }

    /// Republish `existing` from `identity` (whose x25519 key it carries) when
    /// it lacks `identity`'s ML-KEM key, or lacks the hybrid signature this
    /// store's signer can make. Returns whether it wrote.
    async fn upgrade_member_key_record(
        &self,
        existing: &MemberKey,
        identity: &Identity,
    ) -> Result<bool, MemError> {
        let lacks_hybrid_signature = self
            .signer
            .pq_signing_key()
            .is_some_and(|key| existing.mldsa65_public() != Some(key.public().as_slice()));
        if existing.matches_identity(identity) && !lacks_hybrid_signature {
            return Ok(false);
        }
        self.replace_member_key(identity).await?;
        tracing::info!(
            team = %self.team,
            member = %self.author.as_str(),
            "published this member's ML-KEM-768 and ML-DSA-65 keys; wraps of new epochs will \
             be hybrid and the member key carries a hybrid signature"
        );
        Ok(true)
    }

    /// Member action: unconditionally publish `identity`'s signed
    /// [`MemberKey`], overwriting any previously published member key for this
    /// author.
    ///
    /// Only for explicit re-keying (`join --replace-key`): epochs already
    /// wrapped to the old key remain wrapped to it and stay unreadable without
    /// the old mnemonic or seed; the founder must run `rotate` for the new key
    /// to receive a new epoch.
    ///
    /// # Errors
    ///
    /// [`MemError::Unauthorized`] if the freshly built key fails verification,
    /// or [`MemError::Serialize`] / [`MemError::Storage`] from the publish.
    pub async fn replace_member_key(&self, identity: &Identity) -> Result<(), MemError> {
        // WS-C (CRY-02): when the live manifest commits this member to other
        // encryption keys, sign that this record replaces them, with a counter
        // above the commitment's and above the statement of the record this
        // overwrites, so the founder can accept it.
        let live = self.current_manifest().await?;
        let committed = live
            .as_ref()
            .and_then(|manifest| manifest.member_enc_commitment(&self.author));
        let previous_counter = load_member_keys(self.blob.as_ref(), &self.team)
            .await?
            .iter()
            .filter(|key| key.ss58 == self.author)
            .map(|key| key.rekey_counter_for(&self.team))
            .max()
            .unwrap_or(0);
        let member_key = MemberKey::create_signed_rekey(
            self.signer.as_ref(),
            identity,
            &self.team,
            committed,
            previous_counter,
        )?;
        publish_member_key(self.blob.as_ref(), &self.team, &member_key).await
    }

    /// Founder action before a rotation: check that this signer may rotate
    /// (the authorization [`rotate_key`](Self::rotate_key) applies), then
    /// publish its member key, naming `identity`'s x25519 key, when this author
    /// has none, so the new epoch is wrapped to the founder.
    ///
    /// Never replaces a published member key with another x25519 key (one
    /// naming the same x25519 key but no ML-KEM-768 key is not touched here
    /// either; `ensure_member_key` and `upgrade_member_key` republish that): one that names another x25519
    /// key was made with another mnemonic, and the epochs already wrapped to it
    /// stay wrapped to it (wraps are kept, see `provision_wraps`). Replacing it
    /// would leave no mnemonic that opens both the older epochs and the new
    /// one, so that is refused instead. Nothing is written when this errs.
    ///
    /// The manifest, one LIST and a GET per member key, then the publish only
    /// when needed.
    ///
    /// # Errors
    ///
    /// What [`rotate_key`](Self::rotate_key) refuses this signer for
    /// ([`MemError::Unauthorized`], [`MemError::ManifestUnavailable`]),
    /// [`MemError::MemberKeyMismatch`] when this author's published member key
    /// names another x25519 key, or whatever the reads or the publish report.
    pub async fn publish_rotating_founder_key(
        &self,
        identity: &Identity,
    ) -> Result<Joined, MemError> {
        let guard = self.acquire_admin_lock_if_configured().await?;
        self.publish_rotating_founder_key_inner(guard.as_ref(), identity)
            .await
    }

    pub(super) async fn publish_rotating_founder_key_inner(
        &self,
        guard: Option<&AdminLockGuard>,
        identity: &Identity,
    ) -> Result<Joined, MemError> {
        let resolved = self.resolve_for_admin_op(guard).await?;
        self.require_rotator(resolved.tip())?;
        self.persist_no_manifest_if_unconfirmed(guard, &resolved)?;

        self.ensure_member_key(identity, std::slice::from_ref(identity))
            .await
    }

    /// Preflight `rotate --members` before publishing membership: check whether
    /// this call is bootstrapping the team's FIRST manifest under a founder
    /// pin, and verify that this signer is authorized and has no mismatched
    /// published member key, WITHOUT writing anything.
    ///
    /// Returns `Ok(true)` only when a founder pin is set, equals this signer,
    /// and no manifest exists yet — the caller then publishes membership first,
    /// publishes the founder's member key if missing via
    /// [`publish_rotating_founder_key`](Self::publish_rotating_founder_key), and
    /// rotates via [`rotate_key`](Self::rotate_key). Returns `Ok(false)` when a
    /// manifest already exists or no founder pin is set (after checking
    /// `require_rotator`), so the caller follows the ordinary path.
    ///
    /// Never weakens `require_rotator` for plain `rotate` or `rotate_key`.
    ///
    /// # Errors
    ///
    /// - [`MemError::Unauthorized`] when this signer is not the pinned founder
    ///   (or not the live manifest's founder) — refused before any write.
    /// - [`MemError::MemberKeyMismatch`] when this author already has a
    ///   verified published member key that matches none of `identities` —
    ///   refused before membership is published.
    /// - Whatever reading the manifest or member keys reports.
    pub async fn preflight_initial_manifest_rotation(
        &self,
        identities: &[Identity],
    ) -> Result<bool, MemError> {
        let guard = self.acquire_admin_lock_if_configured().await?;
        self.preflight_initial_manifest_rotation_inner(guard.as_ref(), identities)
            .await
    }

    pub(super) async fn preflight_initial_manifest_rotation_inner(
        &self,
        guard: Option<&AdminLockGuard>,
        identities: &[Identity],
    ) -> Result<bool, MemError> {
        let resolved = self.resolve_for_admin_op(guard).await?;
        let manifest = resolved.tip();
        if let (None, Some(pinned)) = (manifest, &self.founder) {
            if &self.author != pinned {
                return Err(MemError::Unauthorized(format!(
                    "only the pinned team founder may rotate the team key: {:?} is not \
                     founder {:?}",
                    self.author.as_str(),
                    pinned.as_str(),
                )));
            }
            if let Some(existing) = self.own_published_member_key().await?
                && !identities
                    .iter()
                    .any(|id| id.x25519_public() == existing.x25519_public)
            {
                return Err(MemError::MemberKeyMismatch {
                    team: self.team.clone(),
                    member: self.author.as_str().to_owned(),
                });
            }
            Ok(true)
        } else {
            self.require_rotator(manifest)?;
            self.require_no_unrotated_post_recovery_wraps(guard, &resolved.chain)
                .await?;
            Ok(false)
        }
    }

    /// Member action: send the founder what it needs to load each epoch key it
    /// holds no wrap of, for every epoch this member holds a wrap the founder
    /// or the recovery key signed. Returns the epochs shared and the epochs
    /// it could not share.
    ///
    /// The repair for an epoch a founder minted before it had a member key: the
    /// founder-signed wraps of that epoch reached the members only, and only
    /// the founder may wrap it again. For each such epoch this seals the AEAD
    /// key of this member's own founder-signed wrap to the founder's member key
    /// (see `seal_key_share`) and writes it to
    /// `{team}/_keyshares/{epoch:020}/{member}`. The founder's
    /// [`adopt_shared_epoch_keys`](Self::adopt_shared_epoch_keys) opens the
    /// founder-signed wrap with it using this member's currently published
    /// member key in the wrap's AAD, so the founder never trusts this member
    /// for the key itself — and a share is written only when `identity` matches
    /// this author's currently published member key (otherwise the founder
    /// could not open it). An epoch where the founder already holds a wrap a
    /// reader accepts is skipped. That includes a founder wrap sealed to a
    /// mnemonic the founder no longer uses: a wrap does not record its
    /// recipient key, so this cannot tell it is stale (see `provision_wraps`).
    ///
    /// One LIST of `_keys/`, the manifest and member keys, then up to two wrap
    /// GETs and one PUT per epoch this member holds a wrap of.
    ///
    /// # Errors
    ///
    /// [`MemError::ManifestUnavailable`] when the team has no manifest (no
    /// founder to share with), [`MemError::FounderHasNoMemberKey`] when the
    /// founder has not joined, or whatever a read or write reports. A wrap this
    /// member cannot open, one no reader accepts, or one whose identity does
    /// not match this author's currently published member key is skipped with a
    /// warning and listed in [`KeyShares::skipped`].
    pub async fn share_epoch_keys(&self, identity: &Identity) -> Result<KeyShares, MemError> {
        let guard = self.acquire_admin_lock_if_configured().await?;
        self.share_epoch_keys_inner(guard.as_ref(), identity).await
    }

    pub(super) async fn share_epoch_keys_inner(
        &self,
        guard: Option<&AdminLockGuard>,
        identity: &Identity,
    ) -> Result<KeyShares, MemError> {
        let resolved = self.resolve_for_admin_op(guard).await?;
        let manifest = resolved
            .tip()
            .cloned()
            .ok_or_else(|| MemError::ManifestUnavailable {
                team: self.team.clone(),
            })?;
        let member_keys = load_member_keys(self.blob.as_ref(), &self.team).await?;
        let founder_key = founder_member_key(&self.team, &manifest, &member_keys)?;
        let identity_matches_published = member_keys
            .iter()
            .find(|key| key.ss58 == self.author)
            .is_some_and(|key| key.x25519_public == identity.x25519_public());

        let mut outcome = KeyShares::default();
        let own = wrap_epochs_addressed_to(self.blob.as_ref(), &self.team, &self.author).await?;
        for epoch in own {
            if self
                .accepted_wrap_at(epoch, &manifest.founder, &manifest)
                .await?
                .is_some()
            {
                continue;
            }
            // `adopt_shared_epoch_keys` authenticates `own_wrap` against this
            // author's currently published member key (`_memberkeys/{author}`).
            // Writing a share from any other identity (or with no published
            // key) would fail on the founder's side, so skip it honestly here.
            if !identity_matches_published {
                tracing::warn!(
                    epoch,
                    member = %self.author.as_str(),
                    "this identity does not match this member's currently published member key, \
                     so the founder could not open a share from it; not sharing this epoch"
                );
                outcome.skipped.push(epoch);
                continue;
            }
            let Some(own_wrap) = self
                .accepted_wrap_at(epoch, &self.author, &manifest)
                .await?
            else {
                tracing::warn!(
                    epoch,
                    "this member's wrap of the epoch is not one the founder or the recovery key \
                     signed; not sharing it"
                );
                outcome.skipped.push(epoch);
                continue;
            };
            // A share sealed with X25519 only would put a hybrid wrap's key back
            // within reach of anyone who breaks X25519, so a hybrid wrap is
            // shared only to a founder that has published an ML-KEM key.
            if own_wrap.is_hybrid() && founder_key.mlkem768_public().is_none() {
                tracing::warn!(
                    epoch,
                    founder = %manifest.founder.as_str(),
                    "this member's wrap of the epoch is hybrid but the founder's published member \
                     key has no ML-KEM-768 key; not sharing it until the founder runs this release"
                );
                outcome.skipped.push(epoch);
                continue;
            }
            let share = match seal_key_share(
                &self.team,
                epoch,
                &own_wrap,
                &identity.recipient_secret(),
                &founder_key.x25519_public,
                founder_key.mlkem768_public(),
            ) {
                Ok(share) => share,
                Err(err) => {
                    tracing::warn!(
                        epoch,
                        error = %err,
                        "this member's wrap of the epoch does not open with this identity; \
                         not sharing it"
                    );
                    outcome.skipped.push(epoch);
                    continue;
                }
            };
            let share_key = key_share_key(&self.team, epoch, self.author.as_str());
            self.blob
                .put(&share_key, serde_json::to_vec(&share)?)
                .await?;
            outcome.shared.push(epoch);
        }
        Ok(outcome)
    }

    /// The wrap of `epoch` addressed to `recipient`, when the slot holds one a
    /// reader accepts under `manifest`.
    async fn accepted_wrap_at(
        &self,
        epoch: u64,
        recipient: &Ss58,
        manifest: &TeamManifest,
    ) -> Result<Option<WrappedKey>, MemError> {
        let slot = crate::wrapped_key_key(&self.team, epoch, recipient.as_str());
        let stored = match read_slot(self.blob.as_ref(), &slot).await? {
            Slot::Bytes(bytes) => bytes,
            Slot::Missing => return Ok(None),
            Slot::Oversized { key, cap } => {
                tracing::warn!(
                    object_key = %key,
                    cap,
                    "treating an oversized wrap slot exceeding the read cap as unaccepted"
                );
                return Ok(None);
            }
        };
        if !accepted_wrap_pq(
            &stored,
            &self.team,
            epoch,
            recipient,
            Some(manifest),
            self.founder.as_ref(),
            self.founder_pq_pin.is_some(),
        ) {
            return Ok(None);
        }
        Ok(Some(serde_json::from_slice(&stored)?))
    }

    /// Founder action: add to this store's ring the key of every epoch it does
    /// not hold, from the key shares members published with
    /// [`share_epoch_keys`](Self::share_epoch_keys). Returns the epochs added,
    /// ascending. Writes nothing: a following
    /// [`provision_members`](Self::provision_members) wraps them to the founder
    /// and to every member.
    ///
    /// A share is used only to open the holder's wrap of the same epoch, and
    /// only when the manifest's founder or recovery key signed that wrap, so
    /// the key added is one the founder sealed. A share this founder cannot
    /// open, or one whose key does not open the holder's wrap, is skipped
    /// with a warning.
    ///
    /// Adopts nothing on a team with no manifest: every signer's wrap is
    /// accepted there, so a share cannot show the founder chose its key.
    ///
    /// The manifest, one LIST of `_keyshares/`; when it names an epoch the ring
    /// lacks, the member keys, then two GETs per such share.
    ///
    /// # Errors
    ///
    /// [`MemError::Unauthorized`] when this signer is neither the founder nor
    /// the recovery key (checked before any share is read), or whatever the
    /// LIST, the manifest or member-key reads report.
    pub async fn adopt_shared_epoch_keys(&self, identity: &Identity) -> Result<Vec<u64>, MemError> {
        let guard = self.acquire_admin_lock_if_configured().await?;
        self.adopt_shared_epoch_keys_inner(guard.as_ref(), identity)
            .await
    }

    pub(super) async fn adopt_shared_epoch_keys_inner(
        &self,
        guard: Option<&AdminLockGuard>,
        identity: &Identity,
    ) -> Result<Vec<u64>, MemError> {
        // With no manifest every signer's wrap is accepted, so a share would not
        // show that the founder chose the key it opens, and there is no founder
        // to repair epochs for (the same reason `share_epoch_keys` refuses).
        let resolved = self.resolve_for_admin_op(guard).await?;
        let Some(manifest) = resolved.tip().cloned() else {
            return Ok(Vec::new());
        };
        self.require_provisioner(Some(&manifest))?;

        let held = self.held_epochs();
        let shares: Vec<(u64, String, String)> = self
            .blob
            .list(&key_shares_prefix(&self.team))
            .await?
            .into_iter()
            .filter_map(|key| {
                let (epoch, holder) = parse_key_share_key(&self.team, &key)?;
                let holder = holder.to_owned();
                (!held.contains(&epoch)).then_some((epoch, holder, key))
            })
            .collect();
        if shares.is_empty() {
            return Ok(Vec::new());
        }
        let member_keys = load_member_keys(self.blob.as_ref(), &self.team).await?;

        let mut adopted = Vec::new();
        for (epoch, holder, share_key) in &shares {
            if adopted.contains(epoch) {
                continue;
            }
            let Some(holder_key) = member_keys.iter().find(|key| key.ss58.as_str() == holder)
            else {
                continue;
            };
            match self
                .open_share(identity, *epoch, share_key, holder_key, &manifest)
                .await
            {
                Ok(key) => {
                    self.add_epoch_key(*epoch, key);
                    adopted.push(*epoch);
                }
                Err(err) => tracing::warn!(
                    epoch,
                    holder,
                    error = %err,
                    "skipping a key share that does not open the holder's founder-signed wrap"
                ),
            }
        }
        Ok(adopted)
    }

    /// The key of `epoch` from the share at `share_key`, by the rules
    /// [`adopt_shared_epoch_keys`](Self::adopt_shared_epoch_keys) applies.
    async fn open_share(
        &self,
        identity: &Identity,
        epoch: u64,
        share_key: &str,
        holder_key: &MemberKey,
        manifest: &TeamManifest,
    ) -> Result<SecretKey, MemError> {
        // WS-C: a key share is a wrap-sized object; read it under that cap.
        let share: KeyShare = serde_json::from_slice(
            &self
                .blob
                .get_capped(share_key, crate::identity::MAX_WRAP_OBJECT_BYTES)
                .await?,
        )?;
        let holder = holder_key.ss58.as_str();
        let holder_wrap = read_wrapped_key(self.blob.as_ref(), &self.team, epoch, holder).await?;
        if !holder_wrap.matches_slot(&self.team, epoch, &holder_key.ss58) {
            return Err(MemError::Crypto);
        }
        if !provisioner_authorized_pq(
            &holder_wrap,
            Some(manifest),
            self.founder.as_ref(),
            self.founder_pq_pin.is_some(),
        ) {
            return Err(unauthorized_wrap(&self.team, epoch, &holder_key.ss58));
        }
        open_key_share(
            &self.team,
            epoch,
            &share,
            &identity.recipient_secret(),
            &holder_wrap,
            &holder_key.x25519_public,
        )
    }
}

/// Witness that the founder's claim wrap at `{team}/_keys/{epoch:020}/{founder}`
/// was written and read back verbatim. Only [`MemoryStore::claim_rotation_epoch`]
/// constructs this value, so member wraps cannot be written without a confirmed
/// claim.
pub(super) struct EpochClaim {
    pub(super) epoch: u64,
    pub(super) founder: Ss58,
    pub(super) founder_key: String,
    pub(super) founder_bytes: Vec<u8>,
}

/// Typed result of [`MemoryStore::claim_rotation_epoch`].
pub(super) enum ClaimResult {
    /// The founder's claim wrap is stored verbatim at the claim slot.
    Claimed(EpochClaim),
    /// Another object already holds the claim slot; nothing was claimed.
    EpochTaken,
    /// Whether the claim landed could not be confirmed; no member wrap may be
    /// written.
    Unknown(MemError),
}

/// Check in memory that the founder's claim wrap parses, verifies, names
/// `epoch` and `provisioner`, and is accepted under the resolved roster. Does
/// not decrypt the wrap: the store may not hold the founder's private X25519
/// key.
fn verify_founder_claim_wrap(
    founder_wrap: &SealedWrap,
    team: &str,
    epoch: u64,
    founder: &Ss58,
    provisioner: &VerifyingKey,
    manifest: Option<&TeamManifest>,
    pinned_founder: Option<&Ss58>,
) -> Result<(), MemError> {
    let parsed: WrappedKey = serde_json::from_slice(founder_wrap.bytes())?;
    if !parsed.matches_slot(team, epoch, founder)
        || parsed.provisioner != *provisioner
        || !provisioner_authorized(&parsed, manifest, pinned_founder)
        || !parsed.verify()
    {
        return Err(MemError::Malformed(format!(
            "founder wrap for epoch {epoch} failed pre-write verification"
        )));
    }
    Ok(())
}

/// Every member authorized to hold a wrap of the newly rotated epoch: the live
/// manifest's members, or every verified published member key on an open team
/// (no manifest), always including `founder`.
fn authorized_members_for_rotation(
    manifest: Option<&TeamManifest>,
    member_keys: &[MemberKey],
    founder: &Ss58,
) -> BTreeSet<Ss58> {
    let mut authorized = match manifest {
        Some(manifest) => manifest.members.clone(),
        None => member_keys
            .iter()
            .filter(|key| key.verify())
            .map(|key| key.ss58.clone())
            .collect(),
    };
    authorized.insert(founder.clone());
    authorized
}

/// The founder's published member key, to seal key shares to. A hybrid
/// manifest names the founder's ML-DSA key, so a founder member key signed with
/// another one is not the founder's, whatever its sr25519 signature says.
///
/// # Errors
///
/// [`MemError::FounderHasNoMemberKey`] when there is no such key.
fn founder_member_key<'a>(
    team: &str,
    manifest: &TeamManifest,
    member_keys: &'a [MemberKey],
) -> Result<&'a MemberKey, MemError> {
    let expected = manifest.signer_pq_key_digest();
    let founder_key = member_keys.iter().find(|key| key.ss58 == manifest.founder);
    // WS-C (CRY-02): the one sealing rule decides whether a share may be
    // sealed to the founder's record, under the live manifest's commitment.
    if let Some(key) = founder_key
        && let Err(refusal) = crate::identity::sealable_recipient(Some(manifest), key)
        && let Some(guidance) = refusal.guidance(&key.ss58)
    {
        return Err(MemError::MemberKeyNotCommitted {
            team: team.to_owned(),
            member: key.ss58.as_str().to_owned(),
            guidance,
        });
    }
    founder_key
        .filter(|key| {
            let ok = expected.is_none() || key.pq_key_digest() == expected;
            if !ok {
                tracing::warn!(
                    team,
                    founder = %manifest.founder.as_str(),
                    "the founder's published member key is not signed with the ML-DSA key of \
                     the team manifest; sharing no epoch keys to it"
                );
            }
            ok
        })
        .ok_or_else(|| MemError::FounderHasNoMemberKey {
            team: team.to_owned(),
            founder: manifest.founder.as_str().to_owned(),
        })
}
