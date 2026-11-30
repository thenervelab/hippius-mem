//! Tests for local confirmed-roster enforcement, strict resolution,
//! save-before-publish, `admin roster` operations, and `admin.lock`.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;

use zeroize::Zeroizing;

use super::*;
use crate::error::ConfirmedRosterFileError;
use crate::identity::{
    CONFIRMED_ROSTER_FILE_NAME, ConfirmedRosterConfig, ConfirmedRosterState, ConfirmedWriteKind,
    Identity, RosterCode, RosterCodeInput, WriteHook, manifest_key, publish_member_key,
    wrapped_key_key, wrapped_keys_prefix,
};
use crate::store::{RestoreSlotAction, RosterStatus};

const MEMBER_M_SEED: [u8; 32] = [21_u8; 32];
const MEMBER_C_SEED: [u8; 32] = [22_u8; 32];
const RECOVERY_1_SEED: [u8; 32] = [51_u8; 32];
const RECOVERY_2_SEED: [u8; 32] = [52_u8; 32];
const ALT_FOUNDER_SEED: [u8; 32] = [61_u8; 32];

/// Fault-injecting and write-counting [`BlobStore`] fake.
///
/// Forwards every trait method (including [`BlobStore::put_if_absent`]) to an
/// inner [`MemoryBlobStore`], records every write key, and supports targeted
/// list/get/put/read-back faults for testing strict reads, save-before-publish,
/// and `restore`.
struct FaultBlob {
    inner: MemoryBlobStore,
    writes: Mutex<Vec<String>>,
    faults: Mutex<FaultConfig>,
    put_counter: AtomicUsize,
}

#[derive(Default)]
struct FaultConfig {
    fail_list_prefix: Option<String>,
    fail_get_key: Option<String>,
    ghost_listed_key: Option<String>,
    oversized_key: Option<String>,
    non_empty_slot_key: Option<String>,
    fail_put_key: Option<String>,
    fail_put_after_n: Option<usize>,
    vanish_after_put_key: Option<String>,
    corrupt_readback_key: Option<String>,
    inject_after_put: Option<(String, String, Vec<u8>)>,
}

/// What [`FaultBlob`] does with one write.
struct PutFault {
    vanish: bool,
    corrupt: bool,
    inject: Option<(String, Vec<u8>)>,
}

impl FaultBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            writes: Mutex::new(Vec::new()),
            faults: Mutex::new(FaultConfig::default()),
            put_counter: AtomicUsize::new(0),
        }
    }

    fn write_mark(&self) -> usize {
        self.writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn writes_since(&self, mark: usize) -> Vec<String> {
        self.writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .skip(mark)
            .cloned()
            .collect()
    }

    fn set_faults(&self, f: impl FnOnce(&mut FaultConfig)) {
        let mut guard = self.faults.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut guard);
    }

    fn reset_faults(&self) {
        let mut guard = self.faults.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = FaultConfig::default();
        self.put_counter.store(0, Ordering::SeqCst);
    }

    async fn put_direct(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn delete_direct(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }

    fn record_write(&self, key: &str) {
        self.writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(key.to_owned());
    }

    fn check_put_fault(&self, key: &str) -> Result<PutFault, MemError> {
        let count = self.put_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let mut guard = self.faults.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.fail_put_key.as_deref() == Some(key) {
            return Err(MemError::Storage(format!("injected put failure for {key}")));
        }
        if guard.fail_put_after_n == Some(count) {
            return Err(MemError::Storage(format!(
                "injected put failure on write #{count} ({key})"
            )));
        }
        let vanish = guard.vanish_after_put_key.as_deref() == Some(key);
        let corrupt = guard.corrupt_readback_key.as_deref() == Some(key);
        let inject = guard
            .inject_after_put
            .as_ref()
            .filter(|(trigger, _, _)| trigger == key)
            .map(|(_, k, v)| (k.clone(), v.clone()));
        if inject.is_some() {
            guard.inject_after_put = None;
        }
        Ok(PutFault {
            vanish,
            corrupt,
            inject,
        })
    }
}

#[async_trait::async_trait]
impl BlobStore for FaultBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.record_write(key);
        let PutFault {
            vanish,
            corrupt,
            inject,
        } = self.check_put_fault(key)?;
        if vanish {
            return Ok(());
        }
        let stored = if corrupt {
            b"corrupted-after-write".to_vec()
        } else {
            bytes
        };
        self.inner.put(key, stored).await?;
        if let Some((extra_key, extra_bytes)) = inject {
            self.inner.put(&extra_key, extra_bytes).await?;
        }
        Ok(())
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.record_write(key);
        let PutFault {
            vanish,
            corrupt,
            inject,
        } = self.check_put_fault(key)?;
        if vanish {
            return Ok(CreateOutcome::Created);
        }
        let stored = if corrupt {
            b"corrupted-after-write".to_vec()
        } else {
            bytes
        };
        let outcome = self.inner.put_if_absent(key, stored).await?;
        if let Some((extra_key, extra_bytes)) = inject {
            self.inner.put(&extra_key, extra_bytes).await?;
        }
        Ok(outcome)
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        let (fail_get, ghost, oversized, non_empty_slot) = {
            let guard = self.faults.lock().unwrap_or_else(PoisonError::into_inner);
            (
                guard.fail_get_key.as_deref() == Some(key),
                guard.ghost_listed_key.as_deref() == Some(key),
                guard.oversized_key.as_deref() == Some(key),
                guard.non_empty_slot_key.as_deref() == Some(key),
            )
        };
        if fail_get {
            return Err(MemError::Storage(format!("injected get failure for {key}")));
        }
        if ghost {
            return Err(MemError::NotFound { id: key.to_owned() });
        }
        if oversized {
            return Err(MemError::BlobTooLarge {
                key: key.to_owned(),
                cap: 1024,
            });
        }
        if non_empty_slot {
            return Ok(b"preexisting-slot-contents".to_vec());
        }
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let (fail_list, ghost) = {
            let guard = self.faults.lock().unwrap_or_else(PoisonError::into_inner);
            let fail = guard
                .fail_list_prefix
                .as_deref()
                .is_some_and(|p| prefix.starts_with(p));
            let ghost = guard
                .ghost_listed_key
                .as_ref()
                .filter(|k| k.starts_with(prefix))
                .cloned();
            (fail, ghost)
        };
        if fail_list {
            return Err(MemError::Storage(format!(
                "injected list failure for {prefix}"
            )));
        }
        let mut keys = self.inner.list(prefix).await?;
        if let Some(ghost_key) = ghost
            && !keys.contains(&ghost_key)
        {
            keys.push(ghost_key);
        }
        Ok(keys)
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.record_write(key);
        self.inner.delete(key).await
    }
}

fn signer_for(seed: [u8; 32]) -> Result<Sr25519Signer, MemError> {
    Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)
}

fn identity_for(seed: [u8; 32]) -> Result<Identity, MemError> {
    Identity::from_seed(Zeroizing::new(seed), NetworkPrefix::HIPPIUS)
}

fn guarded_store(
    blob: &Arc<FaultBlob>,
    seed: [u8; 32],
    state_dir: &Path,
    pinned_founder: Option<crate::Ss58>,
) -> Result<MemoryStore, MemError> {
    let as_dyn: Arc<dyn BlobStore> = Arc::clone(blob) as Arc<dyn BlobStore>;
    Ok(store_over(as_dyn, seed)?
        .with_pinned_founder(pinned_founder)
        .with_confirmed_roster(ConfirmedRosterConfig::in_state_dir(state_dir.to_path_buf())))
}

async fn publish_keys_for_f_m_c(
    blob: &Arc<FaultBlob>,
) -> Result<(crate::Ss58, crate::Ss58, crate::Ss58), MemError> {
    let mut out = Vec::new();
    for seed in [SOLO_SEED, MEMBER_M_SEED, MEMBER_C_SEED] {
        let signer = signer_for(seed)?;
        let identity = identity_for(seed)?;
        let mk = MemberKey::create_signed(&signer, &identity);
        publish_member_key(&blob.inner, TEAM, &mk).await?;
        out.push(mk.ss58);
    }
    let [f, m, c] = <[crate::Ss58; 3]>::try_from(out)
        .map_err(|_| MemError::Malformed("three member keys".to_owned()))?;
    Ok((f, m, c))
}

fn confirmed_path(state_dir: &Path) -> PathBuf {
    state_dir.join(CONFIRMED_ROSTER_FILE_NAME)
}

fn fail_on_write_kind(target: ConfirmedWriteKind) -> WriteHook {
    Arc::new(move |kind| {
        if kind == target {
            Err(io::Error::other(format!(
                "injected local write failure for {kind:?}"
            )))
        } else {
            Ok(())
        }
    })
}

/// Set up a team where founder published v0=[F, M, C] and v1=[F, M] (removing C),
/// confirmed in `founder_state`.
async fn setup_removed_member_team(
    blob: &Arc<FaultBlob>,
    founder_state: &Path,
) -> Result<(crate::Ss58, crate::Ss58, crate::Ss58), MemError> {
    let (f, m, c) = publish_keys_for_f_m_c(blob).await?;
    let founder = guarded_store(blob, SOLO_SEED, founder_state, Some(f.clone()))?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone(), c.clone()]))
        .await?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;
    Ok((f, m, c))
}

// ---------------------------------------------------------------------------
// 1. Confirmed-roster refusals on incomplete history and read-path survival
// ---------------------------------------------------------------------------

#[tokio::test]
async fn refuses_to_rotate_or_provision_when_confirmed_roster_is_incomplete() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let confirmed_dir = tempfile::tempdir()?;
    let unconfirmed_dir = tempfile::tempdir()?;
    let (f, _m, _c) = setup_removed_member_team(&blob, confirmed_dir.path()).await?;

    // Remove the newest manifest (v1) from the bucket.
    blob.delete_direct(&manifest_key(TEAM, 1)).await?;

    let recovery_vk = signer_for(RECOVERY_1_SEED)?.verifying_key();
    let founder_id = identity_for(SOLO_SEED)?;

    // Confirmed founder machine refuses every key/roster operation with zero writes.
    let founder = guarded_store(&blob, SOLO_SEED, confirmed_dir.path(), Some(f.clone()))?;
    let mark = blob.write_mark();
    assert!(matches!(
        founder.rotate_key(0).await,
        Err(MemError::MissingConfirmedManifests { .. })
    ));
    assert!(matches!(
        founder.provision_members().await,
        Err(MemError::MissingConfirmedManifests { .. })
    ));
    assert!(matches!(
        founder.publish_recovery_key(recovery_vk).await,
        Err(MemError::MissingConfirmedManifests { .. })
    ));
    assert!(matches!(
        founder
            .rotate_recovery_key(recovery_vk, std::slice::from_ref(&founder_id), false)
            .await,
        Err(MemError::MissingConfirmedManifests { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());

    // Unconfirmed founder machine (correct pin, no confirmed file) also refuses
    // with zero writes instead of minting an epoch for the removed member.
    let unconfirmed = guarded_store(&blob, SOLO_SEED, unconfirmed_dir.path(), Some(f))?;
    let mark = blob.write_mark();
    assert!(matches!(
        unconfirmed.rotate_key(0).await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(matches!(
        unconfirmed.provision_members().await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(matches!(
        unconfirmed.publish_recovery_key(recovery_vk).await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(matches!(
        unconfirmed
            .rotate_recovery_key(recovery_vk, std::slice::from_ref(&founder_id), false)
            .await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());
    Ok(())
}

#[tokio::test]
async fn refuses_to_publish_membership_when_confirmed_roster_is_incomplete() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let confirmed_dir = tempfile::tempdir()?;
    let unconfirmed_dir = tempfile::tempdir()?;
    let (f, m, c) = setup_removed_member_team(&blob, confirmed_dir.path()).await?;

    blob.delete_direct(&manifest_key(TEAM, 1)).await?;

    // Confirmed machine refuses to republish or reuse v1.
    let founder = guarded_store(&blob, SOLO_SEED, confirmed_dir.path(), Some(f.clone()))?;
    let mark = blob.write_mark();
    let err = founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone(), c.clone()]))
        .await;
    assert!(matches!(
        err,
        Err(MemError::MissingConfirmedManifests { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());

    // Unconfirmed machine refuses to publish from v0.
    let unconfirmed = guarded_store(&blob, SOLO_SEED, unconfirmed_dir.path(), Some(f.clone()))?;
    let mark = blob.write_mark();
    let err = unconfirmed
        .publish_membership(BTreeSet::from([f, m, c]))
        .await;
    assert!(matches!(
        err,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());
    Ok(())
}

#[tokio::test]
async fn reads_preserve_recovered_founder_when_intermediate_manifest_is_missing() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let founder_dir = tempfile::tempdir()?;
    let reader_dir = tempfile::tempdir()?;
    let (f1, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let rec1 = signer_for(RECOVERY_1_SEED)?;
    let rec2 = signer_for(RECOVERY_2_SEED)?;

    // v0(F1) -> v1(F1, rec=R1) -> v2(R1 takes over, rec=R2) -> v3(R1 updates members)
    let founder1 = guarded_store(&blob, SOLO_SEED, founder_dir.path(), Some(f1.clone()))?;
    founder1
        .publish_membership(BTreeSet::from([f1.clone(), m.clone()]))
        .await?;
    founder1.publish_recovery_key(rec1.verifying_key()).await?;
    let v2 = founder1
        .recover_founder(&rec1, rec2.verifying_key())
        .await?;
    let r1_store = guarded_store(
        &blob,
        RECOVERY_1_SEED,
        founder_dir.path(),
        Some(v2.founder.clone()),
    )?;
    r1_store
        .publish_membership(BTreeSet::from([v2.founder.clone(), m.clone()]))
        .await?;

    // A reader pinned to F1 confirms the v3 chain, then the bucket's copy of the
    // history is incomplete.
    let reader_pinned = guarded_store(&blob, MEMBER_M_SEED, reader_dir.path(), Some(f1.clone()))?;
    let v3 = load_manifest(&blob.inner, TEAM, Some(&f1))
        .await?
        .ok_or("v3 present")?;
    assert_eq!(v3.version, 3);
    {
        let mut session = reader_pinned.begin_admin_session().await?;
        session
            .confirm_roster(RosterCodeInput::Manifest(RosterCode::for_manifest(&v3)))
            .await?;
    }

    blob.delete_direct(&manifest_key(TEAM, 1)).await?;

    // With confirmed file, pinned reader adds verified confirmed entries under the
    // same anchor and still elects v3 (R1).
    let preserved = reader_pinned
        .current_manifest()
        .await?
        .ok_or("v3 preserved via confirmed file")?;
    assert_eq!(preserved.version, 3);
    assert_eq!(preserved.founder, v2.founder);

    // Unpinned reader whose bucket has NO manifests never lets a confirmed file
    // choose an anchor or elect a manifest.
    let empty_blob = Arc::new(FaultBlob::new());
    let unpinned_reader = guarded_store(&empty_blob, MEMBER_M_SEED, reader_dir.path(), None)?;
    assert_eq!(unpinned_reader.current_manifest().await?, None);
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. Existing ManifestMarker never counts as confirmation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn manifest_marker_never_counts_as_confirmation() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let setup_dir = tempfile::tempdir()?;
    let marker_dir = tempfile::tempdir()?;
    let state_dir = tempfile::tempdir()?;
    let (f, m, _c) = publish_keys_for_f_m_c(&blob).await?;

    let setup_store = guarded_store(&blob, SOLO_SEED, setup_dir.path(), Some(f.clone()))?;
    setup_store
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;

    let marker: Arc<dyn ManifestMarker> = Arc::new(crate::FileManifestMarker::new(
        marker_dir.path().join("marker.json"),
    ));
    let founder = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f.clone()))?
        .with_manifest_marker(Some(Arc::clone(&marker)));

    // Read path populates the durable marker, NOT `confirmed-roster.json`.
    let seen = founder.current_manifest().await?;
    assert_eq!(seen.as_ref().map(|m| m.version), Some(0));
    assert!(marker.load().await?.is_some());
    assert!(!confirmed_path(state_dir.path()).exists());

    let mark = blob.write_mark();
    assert!(matches!(
        founder
            .publish_membership(BTreeSet::from([f.clone()]))
            .await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(matches!(
        founder.rotate_key(0).await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(matches!(
        founder.provision_members().await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Missing/garbled/replaced entries, full-chain rule, anchor mismatch, extension
// ---------------------------------------------------------------------------

#[tokio::test]
async fn missing_garbled_or_replaced_entry_at_start_middle_and_end_refuses() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f, m, c) = publish_keys_for_f_m_c(&blob).await?;
    let founder = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f.clone()))?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone(), c.clone()]))
        .await?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;
    founder
        .publish_membership(BTreeSet::from([f.clone()]))
        .await?;

    let raw_v0 = blob.inner.get(&manifest_key(TEAM, 0)).await?;
    let raw_v1 = blob.inner.get(&manifest_key(TEAM, 1)).await?;
    let raw_v2 = blob.inner.get(&manifest_key(TEAM, 2)).await?;

    // Missing at start (v0), middle (v1), and end (v2).
    for (ver, backup) in [(0, &raw_v0), (1, &raw_v1), (2, &raw_v2)] {
        let key = manifest_key(TEAM, ver);
        blob.delete_direct(&key).await?;
        let mark = blob.write_mark();
        let err = founder.provision_members().await;
        assert!(matches!(
            err,
            Err(MemError::MissingConfirmedManifests { .. })
        ));
        assert!(blob.writes_since(mark).is_empty());

        // Garbled at each position is also rejected with zero writes.
        blob.put_direct(&key, b"{not-json".to_vec()).await?;
        let err = founder.provision_members().await;
        assert!(matches!(
            err,
            Err(MemError::MissingConfirmedManifests { .. })
        ));
        assert!(blob.writes_since(mark).is_empty());

        blob.put_direct(&key, backup.clone()).await?;
    }

    // Replacing middle v1 with a different authorized manifest signed by the same
    // founder is an authorized conflict.
    let founder_signer = signer_for(SOLO_SEED)?;
    let alt_v1 = TeamManifest::create_signed(
        &founder_signer,
        TEAM.to_owned(),
        BTreeSet::from([f.clone(), c]),
        1,
    );
    blob.put_direct(&manifest_key(TEAM, 1), serde_json::to_vec(&alt_v1)?)
        .await?;
    let mark = blob.write_mark();
    assert!(matches!(
        founder.provision_members().await,
        Err(MemError::RosterConflict { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());
    Ok(())
}

#[tokio::test]
async fn full_chain_rejects_manifest_signed_by_replaced_recovery_key() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f1, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let r1 = signer_for(RECOVERY_1_SEED)?;
    let r2 = signer_for(RECOVERY_2_SEED)?;

    // Confirmed chain: v0(F1, rec=R1) -> v1(F1, rec=R2) -> v2(F1, rec=R2).
    let founder = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f1.clone()))?;
    let f1_signer = signer_for(SOLO_SEED)?;
    let v0 = TeamManifest::create_signed_with_recovery(
        &f1_signer,
        TEAM.to_owned(),
        BTreeSet::from([f1.clone(), m.clone()]),
        0,
        Some(r1.verifying_key()),
    );
    publish_manifest(&blob.inner, &v0).await?;
    {
        let mut session = founder.begin_admin_session().await?;
        session
            .confirm_roster(RosterCodeInput::Manifest(RosterCode::for_manifest(&v0)))
            .await?;
    }
    founder.publish_recovery_key(r2.verifying_key()).await?;
    founder
        .publish_membership(BTreeSet::from([f1.clone()]))
        .await?;

    // Delete v1 and v2; place a manifest signed by the replaced R1 at v1, then at v3.
    blob.delete_direct(&manifest_key(TEAM, 1)).await?;
    blob.delete_direct(&manifest_key(TEAM, 2)).await?;

    let alt_r1_v1 = TeamManifest::create_signed(
        &r1,
        TEAM.to_owned(),
        BTreeSet::from([r1.author_ss58(), m.clone()]),
        1,
    );
    blob.put_direct(&manifest_key(TEAM, 1), serde_json::to_vec(&alt_r1_v1)?)
        .await?;
    let mark = blob.write_mark();
    assert!(matches!(
        founder.provision_members().await,
        Err(MemError::RosterConflict { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());

    // Remove alt v1 and place v3 signed by replaced R1 instead.
    blob.delete_direct(&manifest_key(TEAM, 1)).await?;
    let alt_r1_v3 = TeamManifest::create_signed(
        &r1,
        TEAM.to_owned(),
        BTreeSet::from([r1.author_ss58(), m]),
        3,
    );
    blob.put_direct(&manifest_key(TEAM, 3), serde_json::to_vec(&alt_r1_v3)?)
        .await?;
    let mark = blob.write_mark();
    assert!(matches!(
        founder.provision_members().await,
        Err(MemError::RosterConflict { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());
    Ok(())
}

#[tokio::test]
async fn anchor_mismatch_pinned_and_unpinned_refuses() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f1, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let alt_signer = signer_for(ALT_FOUNDER_SEED)?;
    let f2 = alt_signer.author_ss58();

    // Machine confirms chain anchored at F1.
    let founder1 = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f1.clone()))?;
    founder1
        .publish_membership(BTreeSet::from([f1.clone(), m.clone()]))
        .await?;

    // Pinned to a different founder F2 -> anchor mismatch, zero writes.
    let pinned_f2 = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f2.clone()))?;
    let mark = blob.write_mark();
    assert!(matches!(
        pinned_f2.provision_members().await,
        Err(MemError::RosterAnchorMismatch { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());

    // Unpinned, bucket genesis replaced by F2 -> anchor mismatch, zero writes.
    let f2_v0 = TeamManifest::create_signed(&alt_signer, TEAM.to_owned(), BTreeSet::from([f2]), 0);
    blob.put_direct(&manifest_key(TEAM, 0), serde_json::to_vec(&f2_v0)?)
        .await?;
    let unpinned = guarded_store(&blob, SOLO_SEED, state_dir.path(), None)?;
    let mark = blob.write_mark();
    assert!(matches!(
        unpinned.provision_members().await,
        Err(MemError::RosterAnchorMismatch { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());
    Ok(())
}

#[tokio::test]
async fn valid_extension_is_persisted_durably_before_first_bucket_write() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let machine_a = tempfile::tempdir()?;
    let machine_b = tempfile::tempdir()?;
    let (f, m, c) = publish_keys_for_f_m_c(&blob).await?;

    // Machine A publishes and confirms v0.
    let store_a = guarded_store(&blob, SOLO_SEED, machine_a.path(), Some(f.clone()))?;
    store_a
        .publish_membership(BTreeSet::from([f.clone(), m.clone(), c.clone()]))
        .await?;

    // Machine B confirms v0 and publishes v1 extending v0.
    let v0 = load_manifest(&blob.inner, TEAM, Some(&f))
        .await?
        .ok_or("v0 present")?;
    let store_b = guarded_store(&blob, SOLO_SEED, machine_b.path(), Some(f.clone()))?;
    {
        let mut s = store_b.begin_admin_session().await?;
        s.confirm_roster(RosterCodeInput::Manifest(RosterCode::for_manifest(&v0)))
            .await?;
    }
    store_b
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;

    // If saving the extended chain fails on Machine A, stop with ZERO bucket writes.
    let failing_cfg = ConfirmedRosterConfig::in_state_dir(machine_a.path().to_path_buf())
        .with_write_hook(fail_on_write_kind(ConfirmedWriteKind::Confirm));
    let store_a_fail = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, SOLO_SEED)?
        .with_pinned_founder(Some(f.clone()))
        .with_confirmed_roster(failing_cfg);
    let mark = blob.write_mark();
    assert!(matches!(
        store_a_fail.provision_members().await,
        Err(MemError::Io(_))
    ));
    assert!(blob.writes_since(mark).is_empty());

    // Without the write failure, Machine A persists v0..=v1 and wraps only [F, M].
    let provisioned = store_a.provision_members().await?;
    assert!(
        !provisioned.written.iter().any(|(_, member)| member == &c),
        "removed member C must not receive a wrap"
    );
    let saved = crate::identity::load_confirmed_roster(
        &confirmed_path(machine_a.path()),
        TEAM,
        crate::MAX_CONFIRMED_ROSTER_BYTES,
    )?
    .ok_or("confirmed file present")?;
    let ConfirmedRosterState::Chain(entries) = saved.state() else {
        return Err("expected confirmed chain".into());
    };
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].version, 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Strict bucket reads
// ---------------------------------------------------------------------------

#[tokio::test]
async fn strict_reads_stop_on_list_get_and_ghost_errors_but_skip_invalid_objects() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let founder = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f.clone()))?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;

    // List error stops action with zero writes.
    blob.set_faults(|cfg| cfg.fail_list_prefix = Some(format!("{TEAM}/_manifest/")));
    let mark = blob.write_mark();
    assert!(matches!(
        founder.provision_members().await,
        Err(MemError::Storage(_))
    ));
    assert!(blob.writes_since(mark).is_empty());
    blob.reset_faults();

    // Get error stops action with zero writes.
    blob.set_faults(|cfg| cfg.fail_get_key = Some(manifest_key(TEAM, 0)));
    let mark = blob.write_mark();
    assert!(matches!(
        founder.provision_members().await,
        Err(MemError::Storage(_))
    ));
    assert!(blob.writes_since(mark).is_empty());
    blob.reset_faults();

    // Listed-but-missing object (NotFound) stops action with zero writes.
    blob.set_faults(|cfg| cfg.ghost_listed_key = Some(manifest_key(TEAM, 99)));
    let mark = blob.write_mark();
    assert!(matches!(
        founder.provision_members().await,
        Err(MemError::NotFound { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());
    blob.reset_faults();

    // Malformed and oversized (`BlobTooLarge`) objects in unrelated slots are
    // skipped as non-candidates.
    blob.put_direct(&manifest_key(TEAM, 50), b"not json".to_vec())
        .await?;
    blob.put_direct(&manifest_key(TEAM, 51), b"oversized-sentinel".to_vec())
        .await?;
    blob.set_faults(|cfg| cfg.oversized_key = Some(manifest_key(TEAM, 51)));
    founder.provision_members().await?;
    blob.reset_faults();
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. First-time setup exception and explicit `none` state
// ---------------------------------------------------------------------------

#[tokio::test]
async fn first_time_setup_exception_and_explicit_none_state() -> TestResult {
    // (1) Completely empty `_manifest/` and `_keys/` succeeds without a roster code.
    let empty_blob = Arc::new(FaultBlob::new());
    let dir1 = tempfile::tempdir()?;
    let f = signer_for(SOLO_SEED)?.author_ss58();
    let founder1 = guarded_store(&empty_blob, SOLO_SEED, dir1.path(), Some(f.clone()))?;
    founder1
        .publish_membership(BTreeSet::from([f.clone()]))
        .await?;
    assert!(confirmed_path(dir1.path()).exists());

    // (2) Non-empty `_manifest/` (even a single malformed object) disqualifies
    // first-time setup and requires explicit `none` confirmation.
    let bad_manifest_blob = Arc::new(FaultBlob::new());
    bad_manifest_blob
        .put_direct(&manifest_key(TEAM, 0), b"garbled".to_vec())
        .await?;
    let dir2 = tempfile::tempdir()?;
    let founder2 = guarded_store(&bad_manifest_blob, SOLO_SEED, dir2.path(), None)?;
    let mark = bad_manifest_blob.write_mark();
    assert!(matches!(
        founder2
            .publish_membership(BTreeSet::from([f.clone()]))
            .await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(bad_manifest_blob.writes_since(mark).is_empty());

    // (3) Empty `_manifest/` with non-empty `_keys/` disqualifies first-time setup.
    let keys_blob = Arc::new(FaultBlob::new());
    let (_, m, _) = publish_keys_for_f_m_c(&keys_blob).await?;
    keys_blob
        .put_direct(
            &format!("{}epoch_0.json", wrapped_keys_prefix(TEAM)),
            b"{}".to_vec(),
        )
        .await?;
    let dir3 = tempfile::tempdir()?;
    let founder3 = guarded_store(&keys_blob, SOLO_SEED, dir3.path(), None)?;
    let mark = keys_blob.write_mark();
    assert!(matches!(
        founder3.provision_members().await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(keys_blob.writes_since(mark).is_empty());

    // Confirming `none` saves the explicit `NoManifest` state and lets open-team
    // `provision_members` proceed.
    {
        let mut session = founder3.begin_admin_session().await?;
        session.confirm_roster(RosterCodeInput::None).await?;
    }
    founder3.provision_members().await?;

    // Pinned founder fail-closed rule still refuses `rotate_key` when no manifest
    // exists, even with `NoManifest` confirmed.
    let pinned_no_manifest = guarded_store(&keys_blob, SOLO_SEED, dir3.path(), Some(f.clone()))?;
    assert!(matches!(
        pinned_no_manifest.rotate_key(0).await,
        Err(MemError::ManifestUnavailable { .. })
    ));

    // When a manifest appears later, `NoManifest` is NOT treated as the start of
    // its chain; founder actions require a fresh confirmation.
    let f_signer = signer_for(SOLO_SEED)?;
    let v0 = TeamManifest::create_signed(
        &f_signer,
        TEAM.to_owned(),
        BTreeSet::from([f.clone(), m]),
        0,
    );
    publish_manifest(&keys_blob.inner, &v0).await?;
    let mark = keys_blob.write_mark();
    assert!(matches!(
        founder3.provision_members().await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(keys_blob.writes_since(mark).is_empty());
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. Roster codes: mismatch, non-override, and once-per-command session
// ---------------------------------------------------------------------------

#[tokio::test]
async fn roster_code_mismatch_stops_and_never_overrides_conflict_missing_or_pending() -> TestResult
{
    let blob = Arc::new(FaultBlob::new());
    let dir_confirmed = tempfile::tempdir()?;
    let dir_unconfirmed = tempfile::tempdir()?;
    let (f, m, _c) = setup_removed_member_team(&blob, dir_confirmed.path()).await?;
    let v1 = load_manifest(&blob.inner, TEAM, Some(&f))
        .await?
        .ok_or("v1 present")?;
    let good_code = RosterCodeInput::Manifest(RosterCode::for_manifest(&v1));
    let wrong_code: RosterCodeInput = "0000-0000-0000-0000-0000-0000-0000-0000".parse()?;

    // Wrong code without confirmed file -> RosterCodeMismatch, zero writes.
    let unconfirmed = guarded_store(&blob, SOLO_SEED, dir_unconfirmed.path(), Some(f.clone()))?;
    let mark = blob.write_mark();
    {
        let mut session = unconfirmed.begin_admin_session().await?;
        assert!(matches!(
            session.confirm_for_command(Some(wrong_code)).await,
            Err(MemError::RosterCodeMismatch { .. })
        ));
    }
    assert!(blob.writes_since(mark).is_empty());

    // Wrong code with confirmed file -> RosterCodeMismatch, zero writes.
    let confirmed = guarded_store(&blob, SOLO_SEED, dir_confirmed.path(), Some(f.clone()))?;
    {
        let mut session = confirmed.begin_admin_session().await?;
        assert!(matches!(
            session.confirm_for_command(Some(wrong_code)).await,
            Err(MemError::RosterCodeMismatch { .. })
        ));
    }

    // Correct code never overrides a missing saved entry.
    let raw_v1 = blob.inner.get(&manifest_key(TEAM, 1)).await?;
    blob.delete_direct(&manifest_key(TEAM, 1)).await?;
    {
        let mut session = confirmed.begin_admin_session().await?;
        assert!(matches!(
            session.confirm_for_command(Some(good_code)).await,
            Err(MemError::MissingConfirmedManifests { .. })
        ));
    }
    blob.put_direct(&manifest_key(TEAM, 1), raw_v1).await?;

    // Multi-step command on unconfirmed machine confirms code once, then runs
    // publish + rotate cleanly inside the same AdminSession.
    {
        let mut session = unconfirmed.begin_admin_session().await?;
        session.confirm_for_command(Some(good_code)).await?;
        session.publish_membership(BTreeSet::from([f, m])).await?;
        assert_eq!(session.rotate_key(0).await?.new_epoch, 1);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 7. Save-before-publish (Step C) at every stop point
// ---------------------------------------------------------------------------

#[tokio::test]
async fn save_before_publish_failure_before_put_during_put_and_on_readback() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f, m, c) = publish_keys_for_f_m_c(&blob).await?;
    let founder = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f.clone()))?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone(), c]))
        .await?;

    // (a) Failure saving `pending` -> zero bucket writes, no pending left.
    let fail_pending_store = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, SOLO_SEED)?
        .with_pinned_founder(Some(f.clone()))
        .with_confirmed_roster(
            ConfirmedRosterConfig::in_state_dir(state_dir.path().to_path_buf())
                .with_write_hook(fail_on_write_kind(ConfirmedWriteKind::Pending)),
        );
    let mark = blob.write_mark();
    assert!(matches!(
        fail_pending_store
            .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
            .await,
        Err(MemError::Io(_))
    ));
    assert!(blob.writes_since(mark).is_empty());

    // (a2) Target slot unexpectedly non-empty at Step 3a -> stops with zero
    // bucket writes, returns RosterPublishOutcomeUnknown, and leaves `pending`.
    blob.set_faults(|cfg| cfg.non_empty_slot_key = Some(manifest_key(TEAM, 1)));
    let mark = blob.write_mark();
    assert!(matches!(
        founder
            .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
            .await,
        Err(MemError::RosterPublishOutcomeUnknown { version: 1, .. })
    ));
    assert!(blob.writes_since(mark).is_empty());
    blob.reset_faults();
    assert!(matches!(
        founder.provision_members().await,
        Err(MemError::RosterPublishPending { version: 1, .. })
    ));
    {
        let mut session = founder.begin_admin_session().await?;
        assert!(session.restore_roster(true).await?.pending_finalized);
    }

    // (b) Bucket PUT failure after saving `pending` -> returns
    // `RosterPublishOutcomeUnknown` keeping the `Storage` source error, leaves
    // `pending` on disk, and stops the next founder action with `RosterPublishPending`.
    blob.set_faults(|cfg| cfg.fail_put_key = Some(manifest_key(TEAM, 2)));
    let put_err = founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await
        .err()
        .ok_or("expected put error")?;
    assert!(matches!(
        put_err,
        MemError::RosterPublishOutcomeUnknown {
            version: 2,
            ref source,
            ..
        } if matches!(source.as_ref(), MemError::Storage(_))
    ));
    assert!(
        put_err
            .to_string()
            .contains("may or may not have been published")
    );
    blob.reset_faults();
    assert!(matches!(
        founder.provision_members().await,
        Err(MemError::RosterPublishPending { version: 2, .. })
    ));

    // Restore clears pending into the bucket.
    {
        let mut session = founder.begin_admin_session().await?;
        assert!(session.restore_roster(true).await?.pending_finalized);
    }

    // (c) Read-back missing (`vanish_after_put_key`) on v3 -> leaves `pending`
    // and keeps `NotFound` as source.
    blob.set_faults(|cfg| cfg.vanish_after_put_key = Some(manifest_key(TEAM, 3)));
    assert!(matches!(
        founder
            .publish_membership(BTreeSet::from([f.clone()]))
            .await,
        Err(MemError::RosterPublishOutcomeUnknown {
            version: 3,
            ref source,
            ..
        }) if matches!(source.as_ref(), MemError::NotFound { .. })
    ));
    blob.reset_faults();
    assert!(matches!(
        founder.provision_members().await,
        Err(MemError::RosterPublishPending { version: 3, .. })
    ));
    {
        let mut session = founder.begin_admin_session().await?;
        assert!(session.restore_roster(true).await?.pending_finalized);
    }

    // (d) Read-back mismatch on v4 -> leaves `pending` with `RosterPublishOutcomeUnknown`.
    blob.set_faults(|cfg| cfg.corrupt_readback_key = Some(manifest_key(TEAM, 4)));
    assert!(matches!(
        founder.publish_membership(BTreeSet::from([f, m])).await,
        Err(MemError::RosterPublishOutcomeUnknown { version: 4, .. })
    ));
    blob.reset_faults();
    assert!(matches!(
        founder.provision_members().await,
        Err(MemError::RosterPublishPending { version: 4, .. })
    ));
    Ok(())
}

#[tokio::test]
async fn save_before_publish_competing_tip_step4_failure_and_auto_finish() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f, m, c) = publish_keys_for_f_m_c(&blob).await?;
    let founder = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f.clone()))?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone(), c.clone()]))
        .await?;

    // (a) Post-publish strict resolution does not elect pending (competing v2
    // lands alongside v1) -> leaves `pending` in place with `RosterPublishOutcomeUnknown`.
    let f_signer = signer_for(SOLO_SEED)?;
    let competing_v2 = TeamManifest::create_signed(
        &f_signer,
        TEAM.to_owned(),
        BTreeSet::from([f.clone(), c]),
        2,
    );
    let competing_bytes = serde_json::to_vec(&competing_v2)?;
    blob.set_faults(|cfg| {
        cfg.inject_after_put = Some((
            manifest_key(TEAM, 1),
            manifest_key(TEAM, 2),
            competing_bytes,
        ));
    });
    assert!(matches!(
        founder
            .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
            .await,
        Err(MemError::RosterPublishOutcomeUnknown { version: 1, .. })
    ));
    blob.reset_faults();
    blob.delete_direct(&manifest_key(TEAM, 2)).await?;

    // Now the exact pending v1 IS elected as the tip: next strict resolution
    // automatically finishes Step 4 without needing `restore`.
    founder.provision_members().await?;
    let saved = crate::identity::load_confirmed_roster(
        &confirmed_path(state_dir.path()),
        TEAM,
        crate::MAX_CONFIRMED_ROSTER_BYTES,
    )?
    .ok_or("confirmed file present")?;
    assert!(matches!(
        saved.state(),
        ConfirmedRosterState::Chain(entries) if entries.last().map(|e| e.version) == Some(1)
    ));

    // (b) Step 4 failure (promoting pending -> confirmed fails locally): returns
    // `RosterPublishedButConfirmationFailed` and caller does NOT run rotation.
    let fail_finish_store = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, SOLO_SEED)?
        .with_pinned_founder(Some(f.clone()))
        .with_confirmed_roster(
            ConfirmedRosterConfig::in_state_dir(state_dir.path().to_path_buf())
                .with_write_hook(fail_on_write_kind(ConfirmedWriteKind::FinishPending)),
        );
    let err = fail_finish_store
        .publish_membership(BTreeSet::from([f]))
        .await;
    assert!(matches!(
        err,
        Err(MemError::RosterPublishedButConfirmationFailed { version: 2, .. })
    ));
    let err_msg = format!("{}", err.err().ok_or("expected error")?);
    assert!(err_msg.contains("WAS published"));

    // Next normal action auto-finishes Step 4 for v2.
    founder.provision_members().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 8. Local file edge cases, size limits, unavailable state dir, permissions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn local_file_edge_cases_size_limits_and_permissions() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let founder = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f.clone()))?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;

    let file = confirmed_path(state_dir.path());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&file)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "confirmed-roster.json must be 0600 on Unix");
    }

    // Save valid bytes so we can restore between corruption checks.
    let valid_bytes = std::fs::read(&file)?;

    // Malformed JSON, unknown version, unknown field, wrong team all refuse
    // with `ConfirmedRosterInvalid` and zero bucket writes.
    let bad_payloads = [
        "{not-json".to_owned(),
        r#"{"version":99,"team":"team","state":{"kind":"no_manifest"}}"#.to_owned(),
        r#"{"version":1,"team":"team","state":{"kind":"no_manifest"},"extra":true}"#.to_owned(),
        r#"{"version":1,"team":"other-team","state":{"kind":"no_manifest"}}"#.to_owned(),
    ];
    for payload in bad_payloads {
        std::fs::write(&file, payload.as_bytes())?;
        let mark = blob.write_mark();
        assert!(matches!(
            founder.provision_members().await,
            Err(MemError::ConfirmedRosterInvalid { .. })
        ));
        assert!(blob.writes_since(mark).is_empty());
    }

    // Oversized on read -> ConfirmedRosterInvalid { reason: Oversized }.
    let tiny_read_store = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, SOLO_SEED)?
        .with_pinned_founder(Some(f.clone()))
        .with_confirmed_roster(
            ConfirmedRosterConfig::in_state_dir(state_dir.path().to_path_buf()).with_max_bytes(64),
        );
    std::fs::write(&file, &valid_bytes)?;
    assert!(matches!(
        tiny_read_store.provision_members().await,
        Err(MemError::ConfirmedRosterInvalid {
            reason: ConfirmedRosterFileError::Oversized { .. },
            ..
        })
    ));

    // Oversized on write -> refused BEFORE any bucket write.
    let tiny_write_dir = tempfile::tempdir()?;
    let tiny_write_store = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, SOLO_SEED)?
        .with_pinned_founder(Some(f.clone()))
        .with_confirmed_roster(
            ConfirmedRosterConfig::in_state_dir(tiny_write_dir.path().to_path_buf())
                .with_max_bytes(64),
        );
    let v0 = load_manifest(&blob.inner, TEAM, Some(&f))
        .await?
        .ok_or("v0 present")?;
    let mark = blob.write_mark();
    {
        let mut session = tiny_write_store.begin_admin_session().await?;
        assert!(matches!(
            session
                .confirm_roster(RosterCodeInput::Manifest(RosterCode::for_manifest(&v0)))
                .await,
            Err(MemError::ConfirmedRosterTooLarge { .. })
        ));
    }
    assert!(blob.writes_since(mark).is_empty());

    // Unavailable state dir always refuses with StateDirUnavailable, zero writes.
    let unavailable = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, SOLO_SEED)?
        .with_pinned_founder(Some(f))
        .with_confirmed_roster(ConfirmedRosterConfig::unavailable());
    let mark = blob.write_mark();
    assert!(matches!(
        unavailable.provision_members().await,
        Err(MemError::StateDirUnavailable { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());

    // Unreadable file (0000) on Unix -> ConfirmedRosterInvalid, zero writes.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000))?;
        let mark = blob.write_mark();
        let res = founder.provision_members().await;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
        assert!(matches!(res, Err(MemError::ConfirmedRosterInvalid { .. })));
        assert!(blob.writes_since(mark).is_empty());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 9. `admin roster restore`, `reset`, `show`, `confirm`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restore_plans_applies_resumes_refuses_conflicts_and_finalizes_pending() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f, m, c) = publish_keys_for_f_m_c(&blob).await?;
    let founder = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f.clone()))?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone(), c.clone()]))
        .await?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;
    founder
        .publish_membership(BTreeSet::from([f.clone()]))
        .await?;

    // Keep v0 identical, delete v1 (Create), garble v2 (Replace).
    blob.delete_direct(&manifest_key(TEAM, 1)).await?;
    blob.put_direct(&manifest_key(TEAM, 2), b"unauthorized-garbage".to_vec())
        .await?;

    // Dry-run (`apply = false`) reports exact plan and performs ZERO bucket writes.
    let mark = blob.write_mark();
    {
        let mut session = founder.begin_admin_session().await?;
        let plan = session.restore_roster(false).await?;
        assert!(!plan.applied);
        assert_eq!(plan.slots.len(), 3);
        assert_eq!(plan.slots[0].action, RestoreSlotAction::Keep);
        assert_eq!(plan.slots[1].action, RestoreSlotAction::Create);
        assert_eq!(plan.slots[2].action, RestoreSlotAction::Replace);
    }
    assert!(blob.writes_since(mark).is_empty());

    // Interrupt apply after the first write (v1 created, v2 put fails), then resume.
    blob.reset_faults(); // Count only the writes `restore` makes.
    blob.set_faults(|cfg| cfg.fail_put_after_n = Some(2));
    {
        let mut session = founder.begin_admin_session().await?;
        assert!(matches!(
            session.restore_roster(true).await,
            Err(MemError::Storage(_))
        ));
    }
    blob.reset_faults();
    {
        let mut session = founder.begin_admin_session().await?;
        let resumed = session.restore_roster(true).await?;
        assert!(resumed.applied);
        assert_eq!(resumed.slots[0].action, RestoreSlotAction::Keep);
        assert_eq!(resumed.slots[1].action, RestoreSlotAction::Keep);
        assert_eq!(resumed.slots[2].action, RestoreSlotAction::Replace);
    }

    // Authorized conflict in slot v1 refuses BEFORE any bucket write.
    let f_signer = signer_for(SOLO_SEED)?;
    let conflicting_v1 = TeamManifest::create_signed(
        &f_signer,
        TEAM.to_owned(),
        BTreeSet::from([f.clone(), c]),
        1,
    );
    blob.put_direct(&manifest_key(TEAM, 1), serde_json::to_vec(&conflicting_v1)?)
        .await?;
    blob.delete_direct(&manifest_key(TEAM, 2)).await?;
    let mark = blob.write_mark();
    {
        let mut session = founder.begin_admin_session().await?;
        assert!(matches!(
            session.restore_roster(true).await,
            Err(MemError::RosterConflict { .. })
        ));
    }
    assert!(blob.writes_since(mark).is_empty());
    Ok(())
}

#[tokio::test]
async fn reset_creates_unique_backups_works_on_unreadable_and_leaves_bucket_unchanged() -> TestResult
{
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let founder = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f.clone()))?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;

    let mark = blob.write_mark();
    let backup1 = {
        let mut session = founder.begin_admin_session().await?;
        session.reset_roster()?.ok_or("first backup created")?
    };
    assert!(backup1.exists());
    assert!(!confirmed_path(state_dir.path()).exists());
    assert!(blob.writes_since(mark).is_empty());

    // Confirm again and reset a second time: first backup must stay intact.
    let v0 = load_manifest(&blob.inner, TEAM, Some(&f))
        .await?
        .ok_or("v0 present")?;
    let backup1_bytes = std::fs::read(&backup1)?;
    {
        let mut session = founder.begin_admin_session().await?;
        session
            .confirm_roster(RosterCodeInput::Manifest(RosterCode::for_manifest(&v0)))
            .await?;
    }
    let backup2 = {
        let mut session = founder.begin_admin_session().await?;
        session.reset_roster()?.ok_or("second backup created")?
    };
    assert_ne!(backup1, backup2);
    assert_eq!(std::fs::read(&backup1)?, backup1_bytes);
    assert!(backup2.exists());

    // Works even when `confirmed-roster.json` is unreadable (0000 on Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let file = confirmed_path(state_dir.path());
        std::fs::write(&file, b"unreadable")?;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000))?;
        let backup3 = {
            let mut session = founder.begin_admin_session().await?;
            session.reset_roster()?.ok_or("third backup created")?
        };
        std::fs::set_permissions(&backup3, std::fs::Permissions::from_mode(0o600))?;
        assert!(backup3.exists());
        assert!(!file.exists());
    }
    assert!(blob.writes_since(mark).is_empty());
    Ok(())
}

#[tokio::test]
async fn inspect_is_read_only_and_confirm_refuses_when_already_confirmed() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let setup_dir = tempfile::tempdir()?;
    let inspect_dir = tempfile::tempdir()?;
    let (f, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let setup = guarded_store(&blob, SOLO_SEED, setup_dir.path(), Some(f.clone()))?;
    setup
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;

    let store = guarded_store(&blob, SOLO_SEED, inspect_dir.path(), Some(f.clone()))?;
    let mark = blob.write_mark();
    let inspection = store.inspect_roster().await?;
    assert!(matches!(
        inspection.status,
        RosterStatus::NotConfirmed {
            tip: Some(_),
            first_time_setup: false,
            ..
        }
    ));
    assert!(blob.writes_since(mark).is_empty());
    assert!(!confirmed_path(inspect_dir.path()).exists());

    let v0 = load_manifest(&blob.inner, TEAM, Some(&f))
        .await?
        .ok_or("v0 present")?;
    let code = RosterCodeInput::Manifest(RosterCode::for_manifest(&v0));
    {
        let mut session = store.begin_admin_session().await?;
        session.confirm_roster(code).await?;
        assert!(matches!(
            session.confirm_roster(code).await,
            Err(MemError::ConfirmedRosterAlreadyExists { .. })
        ));
    }
    assert!(blob.writes_since(mark).is_empty());
    Ok(())
}

// ---------------------------------------------------------------------------
// 10. Admin lock contention, release, and writer-lock coexistence
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_lock_contention_release_and_writer_lock_coexistence() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f, m, _c) = publish_keys_for_f_m_c(&blob).await?;

    let fast_cfg = ConfirmedRosterConfig::in_state_dir(state_dir.path().to_path_buf())
        .with_acquire_timeout(Duration::from_millis(80));
    let store1 = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, SOLO_SEED)?
        .with_pinned_founder(Some(f.clone()))
        .with_confirmed_roster(fast_cfg.clone());
    let store2 = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, SOLO_SEED)?
        .with_pinned_founder(Some(f.clone()))
        .with_confirmed_roster(fast_cfg);

    // While store1 holds an AdminSession, store2 times out with AdminLockBusy.
    let mut session1 = store1.begin_admin_session().await?;
    assert!(matches!(
        store2.begin_admin_session().await,
        Err(MemError::AdminLockBusy { .. })
    ));

    // Multi-step operations inside session1 do not deadlock with themselves.
    session1
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;
    session1.provision_members().await?;

    // Simultaneously, an op-log writer holding `writer.lock` writes without deadlocking.
    let writer_lock = WriterLock::new(
        state_dir.path().join("writer.lock"),
        state_dir.path().join("writer-tip-v3.json"),
        state_dir.path().join("writer-tip.json"),
        "test-endpoint".to_owned(),
    );
    let writer = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, MEMBER_M_SEED)?
        .with_writer_lock(Some(Arc::new(writer_lock)));
    writer.remember(sample_input()).await?;

    // Dropping session1 releases `admin.lock` so store2 can acquire it immediately.
    drop(session1);
    let _session2 = store2.begin_admin_session().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 11. Read path survival, share_epoch_keys, adopt, preflight, member/library flows
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reads_survive_bad_confirmed_file_and_never_write_it() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let setup_dir = tempfile::tempdir()?;
    let reader_dir = tempfile::tempdir()?;
    let (f, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let founder = guarded_store(&blob, SOLO_SEED, setup_dir.path(), Some(f.clone()))?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;

    // Missing confirmed file: reads succeed and do not create it.
    let reader = guarded_store(&blob, MEMBER_M_SEED, reader_dir.path(), Some(f.clone()))?;
    assert_eq!(reader.current_manifest().await?.map(|m| m.version), Some(0));
    reader.sync().await?;
    assert!(!confirmed_path(reader_dir.path()).exists());

    // Corrupt confirmed file: reads still succeed and leave the file untouched.
    let bad = b"not-valid-confirmed-roster";
    std::fs::write(confirmed_path(reader_dir.path()), bad)?;
    assert_eq!(reader.current_manifest().await?.map(|m| m.version), Some(0));
    reader.sync().await?;
    assert_eq!(std::fs::read(confirmed_path(reader_dir.path()))?, bad);
    Ok(())
}

#[tokio::test]
async fn share_and_adopt_epoch_keys_require_confirmed_roster() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let founder_dir = tempfile::tempdir()?;
    let member_dir = tempfile::tempdir()?;
    let (f, m, _c) = publish_keys_for_f_m_c(&blob).await?;

    // Founder publishes v0=[F, M] and rotates to epoch 1, then loses its own
    // epoch-1 wrap so M is the only holder of epoch 1 in the bucket.
    let founder_setup = guarded_store(&blob, SOLO_SEED, founder_dir.path(), Some(f.clone()))?;
    founder_setup
        .publish_membership(BTreeSet::from([f.clone(), m]))
        .await?;
    assert_eq!(founder_setup.rotate_key(0).await?.new_epoch, 1);
    blob.delete_direct(&wrapped_key_key(TEAM, 1, f.as_str()))
        .await?;

    let v0 = load_manifest(&blob.inner, TEAM, Some(&f))
        .await?
        .ok_or("v0 present")?;
    let code = RosterCodeInput::Manifest(RosterCode::for_manifest(&v0));

    let member_id = identity_for(MEMBER_M_SEED)?;
    let founder_id = identity_for(SOLO_SEED)?;
    let member = guarded_store(&blob, MEMBER_M_SEED, member_dir.path(), Some(f.clone()))?;

    // Unconfirmed member refuses share_epoch_keys with zero writes.
    let mark = blob.write_mark();
    assert!(matches!(
        member.share_epoch_keys(&member_id).await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());

    // Confirming with `--roster-code` writes confirmed-roster.json and shares epoch 1.
    {
        let mut session = member.begin_admin_session().await?;
        session.confirm_for_command(Some(code)).await?;
        let shares = session.share_epoch_keys(&member_id).await?;
        assert_eq!(shares.shared, vec![1]);
    }
    assert!(confirmed_path(member_dir.path()).exists());

    // Unconfirmed founder refuses adopt_shared_epoch_keys with zero writes.
    let fresh_founder_dir = tempfile::tempdir()?;
    let unconfirmed_founder =
        guarded_store(&blob, SOLO_SEED, fresh_founder_dir.path(), Some(f.clone()))?;
    let mark = blob.write_mark();
    assert!(matches!(
        unconfirmed_founder
            .adopt_shared_epoch_keys(&founder_id)
            .await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());

    // Confirmed fresh founder (holding only epoch 0 in its ring) adopts epoch 1.
    let fresh_confirmed_founder = guarded_store(&blob, SOLO_SEED, founder_dir.path(), Some(f))?;
    let adopted = fresh_confirmed_founder
        .adopt_shared_epoch_keys(&founder_id)
        .await?;
    assert_eq!(adopted, vec![1]);
    Ok(())
}

#[tokio::test]
async fn preflight_and_rotating_founder_key_are_guarded_with_zero_writes() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let setup_dir = tempfile::tempdir()?;
    let unconfirmed_dir = tempfile::tempdir()?;
    let (f, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let setup = guarded_store(&blob, SOLO_SEED, setup_dir.path(), Some(f.clone()))?;
    setup
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;

    let unconfirmed = guarded_store(&blob, SOLO_SEED, unconfirmed_dir.path(), Some(f))?;
    let founder_id = identity_for(SOLO_SEED)?;
    let mark = blob.write_mark();
    assert!(matches!(
        unconfirmed.publish_rotating_founder_key(&founder_id).await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(matches!(
        unconfirmed
            .preflight_initial_manifest_rotation(&[founder_id])
            .await,
        Err(MemError::RosterConfirmationRequired { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());
    Ok(())
}

#[tokio::test]
async fn member_normal_flow_and_unguarded_library_mode_keep_working() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let member_dir = tempfile::tempdir()?;
    let f = signer_for(SOLO_SEED)?.author_ss58();
    let m = signer_for(MEMBER_M_SEED)?.author_ss58();

    // Unguarded library store (without `with_confirmed_roster`) keeps existing behavior.
    let unguarded_founder = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, SOLO_SEED)?;
    unguarded_founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;

    // Guarded member without a confirmed file can join, sync, remember, and recall,
    // and never creates `confirmed-roster.json`.
    let member = guarded_store(&blob, MEMBER_M_SEED, member_dir.path(), Some(f))?;
    let member_id = identity_for(MEMBER_M_SEED)?;
    member.join_as_member(&member_id).await?;
    member.sync().await?;
    let note_id = member.remember(sample_input()).await?;
    let mut query = recall_for(&sample_input().summary);
    query.repo = sample_input().repo;
    let hits = member.recall(query)?;
    assert!(hits.pointers.iter().any(|h| h.note_id == note_id));
    assert!(!confirmed_path(member_dir.path()).exists());
    Ok(())
}

// ---------------------------------------------------------------------------
// 12. Anchored view after founder recovery, pin updates, and size limits
// ---------------------------------------------------------------------------

const RECOVERY_3_SEED: [u8; 32] = [53_u8; 32];
const RECOVERY_4_SEED: [u8; 32] = [54_u8; 32];

async fn publish_member_key_for(
    blob: &Arc<FaultBlob>,
    seed: [u8; 32],
) -> Result<crate::Ss58, MemError> {
    let signer = signer_for(seed)?;
    let identity = identity_for(seed)?;
    let mk = MemberKey::create_signed(&signer, &identity);
    publish_member_key(&blob.inner, TEAM, &mk).await?;
    Ok(mk.ss58)
}

async fn setup_recovered_v2_team(
    blob: &Arc<FaultBlob>,
    state_dir: &Path,
) -> Result<(crate::Ss58, crate::Ss58, crate::Ss58, TeamManifest), MemError> {
    let (f1, m, c) = publish_keys_for_f_m_c(blob).await?;
    let f2 = publish_member_key_for(blob, RECOVERY_1_SEED).await?;
    let rec1 = signer_for(RECOVERY_1_SEED)?;
    let rec2 = signer_for(RECOVERY_2_SEED)?;
    let founder1 = guarded_store(blob, SOLO_SEED, state_dir, Some(f1.clone()))?;
    founder1
        .publish_membership(BTreeSet::from([f1.clone(), m.clone(), c]))
        .await?;
    founder1.publish_recovery_key(rec1.verifying_key()).await?;
    let v2 = founder1
        .recover_founder(&rec1, rec2.verifying_key())
        .await?;
    Ok((f1, f2, m, v2))
}

#[tokio::test]
async fn recovery_then_pin_update_allows_founder_actions_and_keeps_full_history() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f1, f2, m, v2) = setup_recovered_v2_team(&blob, state_dir.path()).await?;
    assert_eq!(v2.founder, f2);

    // With pin still F1, F2 publish_membership returns Unauthorized (existing behavior).
    let stale_pin_f2 = guarded_store(&blob, RECOVERY_1_SEED, state_dir.path(), Some(f1.clone()))?;
    assert!(matches!(
        stale_pin_f2
            .publish_membership(BTreeSet::from([f2.clone(), m.clone()]))
            .await,
        Err(MemError::Unauthorized(_))
    ));

    // Updating pin to F2 alone writes nothing; inspect_roster reports Confirmed.
    let before_bytes = std::fs::read(confirmed_path(state_dir.path()))?;
    let founder2 = guarded_store(&blob, RECOVERY_1_SEED, state_dir.path(), Some(f2.clone()))?;
    let inspected = founder2.inspect_roster().await?;
    assert_eq!(inspected.anchor, Some(f2.clone()));
    assert!(matches!(
        inspected.status,
        RosterStatus::Confirmed {
            saved_tip_version: 2,
            chain_len: 3,
            extended: false,
            ..
        }
    ));
    assert_eq!(
        std::fs::read(confirmed_path(state_dir.path()))?,
        before_bytes
    );

    // Every founder action now succeeds under pin F2: publish, provision, rotate,
    // publish_recovery_key, rotate_recovery_key, and restore.
    founder2
        .publish_membership(BTreeSet::from([f2.clone(), m.clone()]))
        .await?;
    founder2.provision_members().await?;
    assert_eq!(founder2.rotate_key(0).await?.new_epoch, 1);
    founder2
        .publish_recovery_key(signer_for(RECOVERY_3_SEED)?.verifying_key())
        .await?;
    let f2_id = identity_for(RECOVERY_1_SEED)?;
    founder2
        .rotate_recovery_key(
            signer_for(RECOVERY_4_SEED)?.verifying_key(),
            std::slice::from_ref(&f2_id),
            false,
        )
        .await?;

    // Full saved history v0..=v5 is preserved on disk.
    let saved = crate::identity::load_confirmed_roster(
        &confirmed_path(state_dir.path()),
        TEAM,
        crate::MAX_CONFIRMED_ROSTER_BYTES,
    )?
    .ok_or("confirmed file present")?;
    let versions: Vec<u64> = saved
        .confirmed_entries()
        .iter()
        .map(|e| e.version)
        .collect();
    assert_eq!(versions, vec![0, 1, 2, 3, 4, 5]);
    assert_eq!(saved.confirmed_entries()[0].founder, f1);
    assert_eq!(saved.confirmed_entries()[5].founder, f2);

    // Delete v0 (before suffix) and v4 (inside suffix) and restore both under pin F2.
    blob.delete_direct(&manifest_key(TEAM, 0)).await?;
    blob.delete_direct(&manifest_key(TEAM, 4)).await?;
    {
        let mut session = founder2.begin_admin_session().await?;
        let restored = session.restore_roster(true).await?;
        assert!(restored.applied);
        assert_eq!(restored.slots[0].action, RestoreSlotAction::Create);
        assert_eq!(restored.slots[4].action, RestoreSlotAction::Create);
    }

    // Going back to old pin F1 gives Confirmed without changing the file,
    // and still refuses F2's publish_membership.
    let file_after = std::fs::read(confirmed_path(state_dir.path()))?;
    let back_to_f1 = guarded_store(&blob, RECOVERY_1_SEED, state_dir.path(), Some(f1))?;
    assert!(matches!(
        back_to_f1.inspect_roster().await?.status,
        RosterStatus::Confirmed {
            saved_tip_version: 5,
            chain_len: 6,
            ..
        }
    ));
    assert!(matches!(
        back_to_f1.publish_membership(BTreeSet::from([f2, m])).await,
        Err(MemError::Unauthorized(_))
    ));
    assert_eq!(std::fs::read(confirmed_path(state_dir.path()))?, file_after);
    Ok(())
}

#[tokio::test]
async fn two_recoveries_in_a_row_with_each_pin_and_pin_rejections() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f1, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let f2 = publish_member_key_for(&blob, RECOVERY_1_SEED).await?;
    let f3 = publish_member_key_for(&blob, RECOVERY_2_SEED).await?;
    let rec1 = signer_for(RECOVERY_1_SEED)?;
    let rec2 = signer_for(RECOVERY_2_SEED)?;
    let rec3 = signer_for(RECOVERY_3_SEED)?;
    let stranger = signer_for(ALT_FOUNDER_SEED)?.author_ss58();

    // Recovery 1 under pin F1: v0(F1) -> v1(F1, rec=F2) -> v2(F2, rec=F3).
    let store_f1 = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f1.clone()))?;
    store_f1
        .publish_membership(BTreeSet::from([f1.clone(), m.clone()]))
        .await?;
    store_f1.publish_recovery_key(rec1.verifying_key()).await?;
    store_f1
        .recover_founder(&rec1, rec2.verifying_key())
        .await?;

    // Update pin to F2, publish v3(F2), then Recovery 2 under pin F2 -> v4(F3, rec=R3).
    let store_f2 = guarded_store(&blob, RECOVERY_1_SEED, state_dir.path(), Some(f2.clone()))?;
    store_f2
        .publish_membership(BTreeSet::from([f2.clone(), m.clone()]))
        .await?;
    let v4 = store_f2
        .recover_founder(&rec2, rec3.verifying_key())
        .await?;
    assert_eq!(v4.version, 4);
    assert_eq!(v4.founder, f3);

    let file_before = std::fs::read(confirmed_path(state_dir.path()))?;

    // Pin = F2 (now a founder in the MIDDLE) -> RosterAnchorMismatch, zero writes, file unchanged.
    let mark = blob.write_mark();
    assert!(matches!(
        store_f2.provision_members().await,
        Err(MemError::RosterAnchorMismatch { .. })
    ));
    assert!(matches!(
        store_f2.inspect_roster().await?.status,
        RosterStatus::AnchorMismatch { .. }
    ));
    assert!(blob.writes_since(mark).is_empty());
    assert_eq!(
        std::fs::read(confirmed_path(state_dir.path()))?,
        file_before
    );

    // Pin = Stranger -> RosterAnchorMismatch, zero writes, file unchanged.
    let store_stranger = guarded_store(&blob, RECOVERY_2_SEED, state_dir.path(), Some(stranger))?;
    assert!(matches!(
        store_stranger.provision_members().await,
        Err(MemError::RosterAnchorMismatch { .. })
    ));
    assert_eq!(
        std::fs::read(confirmed_path(state_dir.path()))?,
        file_before
    );

    // Pin = F1 (original genesis founder) -> Confirmed, file unchanged.
    assert!(matches!(
        store_f1.inspect_roster().await?.status,
        RosterStatus::Confirmed {
            saved_tip_version: 4,
            chain_len: 5,
            extended: false,
            ..
        }
    ));
    assert_eq!(
        std::fs::read(confirmed_path(state_dir.path()))?,
        file_before
    );

    // Pin = F3 (tip founder) -> accepted and extends full v0..=v5 history.
    let store_f3 = guarded_store(&blob, RECOVERY_2_SEED, state_dir.path(), Some(f3.clone()))?;
    store_f3.publish_membership(BTreeSet::from([f3, m])).await?;
    let saved = crate::identity::load_confirmed_roster(
        &confirmed_path(state_dir.path()),
        TEAM,
        crate::MAX_CONFIRMED_ROSTER_BYTES,
    )?
    .ok_or("confirmed file present")?;
    let ConfirmedRosterState::Chain(entries) = saved.state() else {
        return Err("expected Chain".into());
    };
    assert_eq!(entries.len(), 6);
    assert_eq!(entries[0].founder, f1);
    Ok(())
}

#[tokio::test]
async fn anchored_view_missing_before_and_inside_suffix_and_pending_pin_change() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f1, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let f2 = publish_member_key_for(&blob, RECOVERY_1_SEED).await?;
    let rec1 = signer_for(RECOVERY_1_SEED)?;
    let rec2 = signer_for(RECOVERY_2_SEED)?;
    let stranger = signer_for(ALT_FOUNDER_SEED)?.author_ss58();

    let store_f1 = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f1.clone()))?;
    store_f1
        .publish_membership(BTreeSet::from([f1.clone(), m.clone()]))
        .await?;
    store_f1.publish_recovery_key(rec1.verifying_key()).await?;

    // Unfinished recovery publish (v2 PUT fails) while pin changes.
    blob.set_faults(|cfg| cfg.fail_put_key = Some(manifest_key(TEAM, 2)));
    assert!(matches!(
        store_f1.recover_founder(&rec1, rec2.verifying_key()).await,
        Err(MemError::RosterPublishOutcomeUnknown { version: 2, .. })
    ));
    blob.reset_faults();

    // Stranger pin refuses with RosterAnchorMismatch and leaves pending file untouched.
    let pending_bytes = std::fs::read(confirmed_path(state_dir.path()))?;
    let store_stranger = guarded_store(&blob, RECOVERY_1_SEED, state_dir.path(), Some(stranger))?;
    assert!(matches!(
        store_stranger.provision_members().await,
        Err(MemError::RosterAnchorMismatch { .. })
    ));
    assert!(matches!(
        store_stranger.inspect_roster().await?.status,
        RosterStatus::AnchorMismatch { .. }
    ));
    assert_eq!(
        std::fs::read(confirmed_path(state_dir.path()))?,
        pending_bytes
    );

    // Updating pin to F2 while v2(F2) is pending: restore finishes it and keeps v0..=v2.
    let store_f2 = guarded_store(&blob, RECOVERY_1_SEED, state_dir.path(), Some(f2.clone()))?;
    assert!(matches!(
        store_f2.inspect_roster().await?.status,
        RosterStatus::PendingPublish {
            ready_to_finish: false,
            ..
        }
    ));
    {
        let mut session = store_f2.begin_admin_session().await?;
        let outcome = session.restore_roster(true).await?;
        assert!(outcome.pending_finalized);
    }

    // Missing entry BEFORE suffix (v0) and INSIDE suffix (v2) both fail closed with zero writes.
    let raw_v0 = blob.inner.get(&manifest_key(TEAM, 0)).await?;
    blob.delete_direct(&manifest_key(TEAM, 0)).await?;
    let mark = blob.write_mark();
    assert!(matches!(
        store_f2.provision_members().await,
        Err(MemError::MissingConfirmedManifests { ref missing_versions, .. })
            if missing_versions == &[0]
    ));
    assert!(blob.writes_since(mark).is_empty());
    blob.put_direct(&manifest_key(TEAM, 0), raw_v0).await?;

    let raw_v2 = blob.inner.get(&manifest_key(TEAM, 2)).await?;
    blob.delete_direct(&manifest_key(TEAM, 2)).await?;
    let mark = blob.write_mark();
    assert!(matches!(
        store_f2.provision_members().await,
        Err(MemError::MissingConfirmedManifests { ref missing_versions, .. })
            if missing_versions == &[2]
    ));
    assert!(blob.writes_since(mark).is_empty());
    blob.put_direct(&manifest_key(TEAM, 2), raw_v2).await?;

    // Unfinished Step 4 publish on v3 while pin stays F2 auto-finishes on next command.
    let fail_finish_f2 = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, RECOVERY_1_SEED)?
        .with_pinned_founder(Some(f2.clone()))
        .with_confirmed_roster(
            ConfirmedRosterConfig::in_state_dir(state_dir.path().to_path_buf())
                .with_write_hook(fail_on_write_kind(ConfirmedWriteKind::FinishPending)),
        );
    assert!(matches!(
        fail_finish_f2
            .publish_membership(BTreeSet::from([f2.clone(), m]))
            .await,
        Err(MemError::RosterPublishedButConfirmationFailed { version: 3, .. })
    ));
    store_f2.provision_members().await?;
    let saved = crate::identity::load_confirmed_roster(
        &confirmed_path(state_dir.path()),
        TEAM,
        crate::MAX_CONFIRMED_ROSTER_BYTES,
    )?
    .ok_or("confirmed file present")?;
    assert_eq!(saved.confirmed_entries().len(), 4);
    Ok(())
}

#[tokio::test]
async fn chain_first_confirmed_with_new_pin_rejects_reverting_to_old_pin() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let founder_dir = tempfile::tempdir()?;
    let fresh_dir = tempfile::tempdir()?;
    let (f1, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let f2 = publish_member_key_for(&blob, RECOVERY_1_SEED).await?;
    let rec1 = signer_for(RECOVERY_1_SEED)?;
    let rec2 = signer_for(RECOVERY_2_SEED)?;

    // Build v0(F1) -> v1(F1, rec=F2) -> v2(F2, rec=R2).
    let founder1 = guarded_store(&blob, SOLO_SEED, founder_dir.path(), Some(f1.clone()))?;
    founder1
        .publish_membership(BTreeSet::from([f1.clone(), m.clone()]))
        .await?;
    founder1.publish_recovery_key(rec1.verifying_key()).await?;
    let v2 = founder1
        .recover_founder(&rec1, rec2.verifying_key())
        .await?;

    // Fresh machine already pinned to F2 confirms v2 -> saved chain starts at v2(F2).
    let fresh_f2 = guarded_store(&blob, RECOVERY_1_SEED, fresh_dir.path(), Some(f2.clone()))?;
    {
        let mut session = fresh_f2.begin_admin_session().await?;
        let outcome = session
            .confirm_roster(RosterCodeInput::Manifest(RosterCode::for_manifest(&v2)))
            .await?;
        assert_eq!(outcome.chain_len, 1);
    }
    fresh_f2.publish_membership(BTreeSet::from([f2, m])).await?;
    let file_bytes = std::fs::read(confirmed_path(fresh_dir.path()))?;

    // Reverting to old pin F1 returns RosterAnchorMismatch and never changes the file.
    let reverted_f1 = guarded_store(&blob, RECOVERY_1_SEED, fresh_dir.path(), Some(f1))?;
    let mark = blob.write_mark();
    assert!(matches!(
        reverted_f1.provision_members().await,
        Err(MemError::RosterAnchorMismatch { .. })
    ));
    assert!(matches!(
        reverted_f1.inspect_roster().await?.status,
        RosterStatus::AnchorMismatch { .. }
    ));
    assert!(blob.writes_since(mark).is_empty());
    assert_eq!(std::fs::read(confirmed_path(fresh_dir.path()))?, file_bytes);
    Ok(())
}

#[tokio::test]
async fn size_limit_enforced_before_bucket_write_and_reported_by_inspect() -> TestResult {
    let blob = Arc::new(FaultBlob::new());
    let state_dir = tempfile::tempdir()?;
    let (f, m, _c) = publish_keys_for_f_m_c(&blob).await?;
    let founder = guarded_store(&blob, SOLO_SEED, state_dir.path(), Some(f.clone()))?;
    founder
        .publish_membership(BTreeSet::from([f.clone(), m.clone()]))
        .await?;
    let v0_size = usize::try_from(std::fs::metadata(confirmed_path(state_dir.path()))?.len())?;

    // Cap just large enough for v0, too small for [v0, pending v1] -> refuses BEFORE any bucket write.
    let tight_cap = v0_size + 16;
    let tight_store = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, SOLO_SEED)?
        .with_pinned_founder(Some(f.clone()))
        .with_confirmed_roster(
            ConfirmedRosterConfig::in_state_dir(state_dir.path().to_path_buf())
                .with_max_bytes(tight_cap),
        );
    let mark = blob.write_mark();
    assert!(matches!(
        tight_store
            .publish_membership(BTreeSet::from([f.clone()]))
            .await,
        Err(MemError::ConfirmedRosterTooLarge { .. })
    ));
    assert!(blob.writes_since(mark).is_empty());

    // `inspect_roster` reports file_size >= 75% at tight_cap and < 75% at a roomy cap.
    let near = tight_store.inspect_roster().await?;
    assert!(near.file_size.is_some_and(|s| s.is_near_limit()));

    let roomy_store = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, SOLO_SEED)?
        .with_pinned_founder(Some(f))
        .with_confirmed_roster(
            ConfirmedRosterConfig::in_state_dir(state_dir.path().to_path_buf())
                .with_max_bytes(v0_size * 2),
        );
    let roomy = roomy_store.inspect_roster().await?;
    assert!(roomy.file_size.is_some_and(|s| !s.is_near_limit()));
    Ok(())
}
