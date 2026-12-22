use super::*;
use crate::domain::Ss58;
use crate::error::{RotationConflictReason, RotationIncompleteReason};
use crate::identity::{
    ConfirmedRosterConfig, Identity, RosterCodeInput, manifest_key, publish_member_key,
    wrapped_key_key,
};
use zeroize::Zeroizing;

/// Team-scoped bootstrap: a wrap published under a DIFFERENT team must never
/// load into this store's ring. [`MemoryStore::bootstrap_epoch_keys`] derives
/// the team from `self.team`, not a caller argument, so it cannot be pointed
/// at a foreign team. Epochs are small integers that collide across teams and
/// [`MemoryStore::add_epoch_key`] REPLACES, so without this scoping a foreign
/// team's wrap could silently overwrite a live key. Pins the invariant against
/// a future refactor reintroducing a `team` parameter.
#[tokio::test]
async fn bootstrap_epoch_keys_is_scoped_to_the_stores_own_team() -> TestResult {
    // All-zero-entropy BIP-39 vector: a deterministic, valid mnemonic.
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());

    let identity = crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
    let signer = crate::signer_from_mnemonic(PHRASE, NetworkPrefix::HIPPIUS)?;
    let store = store_over(blob.clone(), SOLO_SEED)?;
    // Signed by the store's author, as `join_as_member` publishes it: the
    // wrap is stored under that address.
    let member_key = crate::MemberKey::create_signed(store.signer.as_ref(), &identity);
    let epoch1_key = SecretKey::from_bytes(EPOCH1_KEY);

    // Provision the member's epoch-1 wrap under a FOREIGN team, then bootstrap
    // a store configured for `TEAM`: the foreign wrap must be invisible.
    crate::provision_team_key(
        blob.as_ref(),
        "other-team",
        &epoch1_key,
        1,
        std::slice::from_ref(&member_key),
        None,
        &signer,
    )
    .await?;
    let added = store.bootstrap_epoch_keys(&identity, &[1]).await?;
    assert_eq!(
        added, 0,
        "a wrap under a foreign team must not load into this ring"
    );

    // Positive control: the SAME wrap under THIS store's own team DOES load,
    // so the team name is the only thing that gated the negative case.
    crate::provision_team_key(
        blob.as_ref(),
        TEAM,
        &epoch1_key,
        1,
        &[member_key],
        None,
        &signer,
    )
    .await?;
    let added = store.bootstrap_epoch_keys(&identity, &[1]).await?;
    assert_eq!(added, 1, "a wrap under this store's own team loads");
    Ok(())
}

/// A member whose author seed is not its mnemonic's (the documented setup:
/// `join --bundle` and the installer mint a random seed per machine) loads
/// the key of an epoch the founder rotated to after it joined. The wrap is
/// stored under the author address the member key was signed with, and the
/// bootstrap looked it up under the mnemonic's address instead, so no member
/// ever received a rotated key.
#[tokio::test]
async fn a_member_with_its_own_author_seed_loads_a_rotated_epoch() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let identity = crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
    let member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    assert_ne!(
        member.author, identity.ss58,
        "the fixture needs the two to differ"
    );
    member.join_as_member(&identity).await?;

    founder
        .join_as_member(&crate::derive_identity(
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
            NetworkPrefix::HIPPIUS,
        )?)
        .await?;
    let rotation = founder.rotate_key(0).await?;
    assert!(
        rotation.wrapped.contains(&member.author),
        "{:?}",
        rotation.wrapped
    );
    let sealed_at_1 = founder.remember(numbered_input(7)).await?;

    let restarted = store_over(Arc::clone(&blob), OTHER_SEED)?;
    let added = restarted
        .bootstrap_epoch_keys(&identity, &[0, rotation.new_epoch])
        .await?;
    assert_eq!(added, 1, "the rotated epoch's wrap loads");
    restarted.sync().await?;
    assert_eq!(restarted.get(sealed_at_1).await?.summary, "numbered note 7");
    Ok(())
}

/// A founder that rotated, restarted, and did not raise its `max_epoch`
/// rotates again to a NEW epoch, leaving the earlier epoch's wraps as they
/// were. The new epoch used to be one past the local ring and `max_epoch`
/// only, so the second rotation minted epoch 1 again with a new key and
/// overwrote its wraps: notes sealed under the first epoch-1 key could not
/// be opened after a restart.
#[tokio::test]
async fn a_rotation_with_a_stale_max_epoch_mints_a_new_epoch() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let identity = crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder.join_as_member(&identity).await?;

    let first = founder.rotate_key(0).await?;
    let wrap_key = crate::wrapped_key_key(TEAM, first.new_epoch, founder.author.as_str());
    let first_wrap = blob.get(&wrap_key).await?;

    let restarted = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let second = restarted.rotate_key(0).await?;

    assert_eq!(second.new_epoch, first.new_epoch + 1);
    assert_eq!(
        blob.get(&wrap_key).await?,
        first_wrap,
        "epoch 1's wrap is untouched"
    );
    Ok(())
}

/// After the founder rotates, a machine that never loaded the new key
/// refuses to seal under the old one, which a removed member still holds,
/// instead of writing as if nothing happened.
#[tokio::test]
async fn a_write_under_an_epoch_the_founder_rotated_past_is_refused() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let identity = crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder.join_as_member(&identity).await?;
    let member = store_over(Arc::clone(&blob), [21_u8; 32])?.with_key_check_recheck(Duration::ZERO);
    member.remember(sample_input()).await?;

    assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);

    let refused = member.remember(sample_input()).await;
    assert!(
        matches!(
            refused,
            Err(MemError::EpochSuperseded {
                epoch: 0,
                newest: 1,
                ..
            })
        ),
        "got {refused:?}"
    );
    founder.remember(sample_input()).await?;
    Ok(())
}

/// A process the founder rotated past syncs without replacing the team's
/// checkpoint. It used to seal its index, which lacks every note under the
/// newer key, under the older key at the same checkpoint key (the shared
/// Lamport tip), so every up-to-date teammate fell back to a full replay.
#[tokio::test]
async fn a_process_the_founder_rotated_past_keeps_the_teams_checkpoint() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let identity = crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder.join_as_member(&identity).await?;
    founder.remember(numbered_input(1)).await?;
    assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);
    founder.remember(numbered_input(2)).await?;
    founder.sync().await?;
    let checkpoints = blob.list(&snapshot_prefix(TEAM)).await?;
    let [checkpoint] = checkpoints.as_slice() else {
        return Err(format!("one checkpoint expected: {checkpoints:?}").into());
    };
    let written = blob.get(checkpoint).await?;

    let lagging = store_over(Arc::clone(&blob), OTHER_SEED)?;
    lagging.sync().await?;

    assert_eq!(blob.list(&snapshot_prefix(TEAM)).await?, checkpoints);
    assert_eq!(
        blob.get(checkpoint).await?,
        written,
        "the team's checkpoint is kept"
    );
    Ok(())
}

/// A process that wrote a moment ago is refused its next write as soon as
/// the founder rotates: it looks for a newer epoch before every body seal.
/// It used to keep its answer for a minute, so a session that had just
/// written sealed its next notes under the key a removed member holds.
#[tokio::test]
async fn a_write_right_after_a_rotation_is_refused() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder
        .join_as_member(&crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?)
        .await?;
    let member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    member.remember(numbered_input(1)).await?;

    assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);
    let refused = member.remember(numbered_input(2)).await;
    assert!(
        matches!(
            refused,
            Err(MemError::EpochSuperseded {
                epoch: 0,
                newest: 1,
                ..
            })
        ),
        "{refused:?}"
    );
    Ok(())
}

/// A process that holds no key for a note's epoch reports that, by epoch,
/// instead of "not found": `get` names the epoch and `keyless_notes` counts
/// the note. Both used to read as if the note did not exist, which invites
/// an agent to write it again.
#[tokio::test]
async fn a_note_under_an_epoch_this_process_lacks_reads_as_key_unavailable() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder
        .join_as_member(&crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?)
        .await?;
    assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);
    let sealed_at_1 = founder.remember(numbered_input(1)).await?;
    founder.remember(numbered_input(2)).await?;

    let lagging = store_over(Arc::clone(&blob), OTHER_SEED)?;
    lagging.sync().await?;
    assert_eq!(lagging.keyless_notes(), BTreeMap::from([(1, 2)]));
    let refused = lagging.get(sealed_at_1).await;
    assert!(
        matches!(refused, Err(MemError::KeyUnavailable { epoch: 1 })),
        "{refused:?}"
    );
    let unknown = lagging.get(NoteId::new()).await;
    assert!(
        matches!(unknown, Err(MemError::NotFound { .. })),
        "{unknown:?}"
    );
    Ok(())
}

/// A note edited under an epoch this process lacks is no longer served in
/// its older version, and a keyless note that is then forgotten reads as
/// not found and leaves the warning. The older version used to stay in the
/// index (it was still live), so `get` and `recall` served superseded text
/// while `keyless_notes` counted the same note; and a forgotten note stayed
/// keyless for the life of the process, which also stopped its checkpoints.
#[tokio::test]
async fn keyless_notes_follow_the_live_set() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder
        .join_as_member(&crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?)
        .await?;
    let note = founder.remember(numbered_input(1)).await?;
    let lagging = store_over(Arc::clone(&blob), OTHER_SEED)?;
    lagging.sync().await?;
    assert_eq!(lagging.get(note).await?.summary, "numbered note 1");

    assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);
    founder.edit(note, numbered_input(2)).await?;
    lagging.sync().await?;
    let refused = lagging.get(note).await;
    assert!(
        matches!(refused, Err(MemError::KeyUnavailable { epoch: 1 })),
        "the superseded version is not served: {refused:?}"
    );
    assert!(lagging.list_records()?.is_empty());
    assert_eq!(lagging.keyless_notes(), BTreeMap::from([(1, 1)]));

    founder.forget(note).await?;
    lagging.sync().await?;
    let gone = lagging.get(note).await;
    assert!(matches!(gone, Err(MemError::NotFound { .. })), "{gone:?}");
    assert!(lagging.keyless_notes().is_empty());
    Ok(())
}

/// A bucket whose note blobs (keys with no `/_`-prefixed segment) fail to
/// read while `failing` is set.
struct FlakyNoteBlob {
    inner: MemoryBlobStore,
    failing: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl BlobStore for FlakyNoteBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }
    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        if !key.contains("/_") && self.failing.load(Ordering::SeqCst) {
            return Err(MemError::Storage("the gateway is down".to_owned()));
        }
        self.inner.get(key).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// A note blob that fails to read leaves a keyless note keyless, even once
/// the key has arrived: the note is still not indexed. It used to be
/// dropped from the map, so `get` said "not found", which invites an agent
/// to write the note again, until a later sync read the blob.
#[tokio::test]
async fn a_failed_read_keeps_a_note_keyless() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let flaky = Arc::new(FlakyNoteBlob {
        inner: MemoryBlobStore::default(),
        failing: std::sync::atomic::AtomicBool::new(false),
    });
    let blob: Arc<dyn BlobStore> = Arc::clone(&flaky) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder
        .join_as_member(&crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?)
        .await?;
    assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);
    let note = founder.remember(numbered_input(1)).await?;
    let lagging = store_over(Arc::clone(&blob), OTHER_SEED)?;
    lagging.sync().await?;
    assert_eq!(lagging.keyless_notes(), BTreeMap::from([(1, 1)]));

    // The key arrives, and the edit puts the note in the next sync's tail,
    // so that sync reads its blob again, and the read fails.
    lagging.add_epoch_key(1, founder.key_for_epoch(1)?);
    founder.edit(note, numbered_input(2)).await?;
    flaky.failing.store(true, Ordering::SeqCst);
    lagging.sync().await?;
    assert_eq!(lagging.keyless_notes(), BTreeMap::from([(1, 1)]));
    let refused = lagging.get(note).await;
    assert!(
        matches!(refused, Err(MemError::KeyUnavailable { epoch: 1 })),
        "{refused:?}"
    );
    Ok(())
}

/// A rotation steps over an epoch that a key check or a wrap the founder did
/// not sign already holds, and leaves those objects alone. It used to
/// refuse with `EpochTaken`, so one such object at the next epoch blocked
/// every later `rotate` and `remove`. The founder's restarted server still
/// loads the new epoch: it lists its own wraps and skips the planted one.
#[tokio::test]
async fn a_rotation_steps_over_epochs_other_objects_hold() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let identity = crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder.join_as_member(&identity).await?;
    let check = key_check_key(TEAM, 1);
    let planted = crate::wrapped_key_key(TEAM, 2, founder.author.as_str());
    blob.put(&check, b"a check".to_vec()).await?;
    blob.put(&planted, b"not a wrap".to_vec()).await?;

    let rotation = founder.rotate_key(0).await?;

    assert_eq!(rotation.new_epoch, 3);
    assert_eq!(blob.get(&check).await?, b"a check".to_vec());
    assert_eq!(blob.get(&planted).await?, b"not a wrap".to_vec());
    let restarted = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let epochs = restarted.wrapped_epochs().await?;
    assert_eq!(epochs, [2, 3]);
    assert_eq!(restarted.bootstrap_epoch_keys(&identity, &epochs).await?, 1);
    assert_eq!(restarted.highest_epoch(), Some(3));
    Ok(())
}

/// A member's server bootstraps a rotated key only when a provisioner the
/// manifest in force authorizes signed its wrap. With the newest manifest
/// object garbled, the bucket's newest readable manifest still names a
/// recovery key the newest one retired; a wrap that key signed is refused,
/// because the bootstrap resolves the manifest through the rollback
/// watermark. It used to read the bucket's manifest raw.
#[tokio::test]
async fn a_bootstrap_refuses_a_wrap_only_a_rolled_back_manifest_authorizes() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let identity = crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
    let member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    member.join_as_member(&identity).await?;
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            member.author.clone(),
        ]))
        .await?;
    let retired = Sr25519Signer::from_seed_with_prefix(&[55_u8; 32], NetworkPrefix::HIPPIUS)?;
    let (named, _) = founder
        .publish_recovery_key(retired.verifying_key())
        .await?;
    let replacement = Sr25519Signer::from_seed_with_prefix(&[56_u8; 32], NetworkPrefix::HIPPIUS)?;
    let (newest, _) = founder
        .publish_recovery_key(replacement.verifying_key())
        .await?;
    assert_eq!(newest.version, named.version + 1);
    member.sync().await?;
    garble_manifest(&blob, newest.version).await?;

    let forged = crate::wrap_team_key(
        TEAM,
        &SecretKey::generate(),
        &identity.ss58,
        &identity.x25519_public(),
        None,
        5,
        &retired,
    )?;
    blob.put(
        &crate::wrapped_key_key(TEAM, 5, member.author.as_str()),
        serde_json::to_vec(&forged)?,
    )
    .await?;

    assert_eq!(member.bootstrap_epoch_keys(&identity, &[5]).await?, 0);
    assert_eq!(member.highest_epoch(), Some(0));
    Ok(())
}

/// A founder machine that never applied manifest v1 (no marker) and finds
/// it garbled publishes the next roster at v2, leaving v1's object alone.
/// It used to sign v1 again from v0's roster and overwrite the object, so
/// readers that had applied v1 refused the new one and readers that had not
/// took a roster v1 had changed.
#[tokio::test]
async fn a_publish_never_reuses_a_version_an_unreadable_manifest_holds() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    let garbled_key = format!("{TEAM}/_manifest/{:020}", 1);
    blob.put(&garbled_key, b"garbled".to_vec()).await?;

    let restarted = store_over(Arc::clone(&blob), SOLO_SEED)?;
    restarted
        .publish_membership(BTreeSet::from([restarted.author.clone()]))
        .await?;

    assert_eq!(blob.get(&garbled_key).await?, b"garbled".to_vec());
    let current = load_manifest(blob.as_ref(), TEAM, None)
        .await?
        .ok_or("a manifest is published")?;
    assert_eq!(current.version, 2);
    Ok(())
}

/// What the store does at the first create-only wrap write (the founder's
/// claim wrap).
#[derive(Debug, Clone, Copy)]
enum ClaimSlotFault {
    /// Another rotation at the same epoch wins the claim slot just before it.
    TakenByAnother,
    /// The write is stored, then answered `AlreadyExists`: a create whose
    /// response was lost and whose retry found its own object.
    StoredThenTaken,
    /// The write is stored, then answered with an error: every attempt's
    /// response was lost.
    StoredThenFails,
}

/// A [`MemoryBlobStore`] that injects `fault` at the first `_keys/` create-only
/// write (the founder's claim) and counts deletes under `_keys/`.
struct ClaimSlotStore {
    inner: MemoryBlobStore,
    fault: ClaimSlotFault,
    wraps_written: AtomicUsize,
    key_deletes: AtomicUsize,
}

impl ClaimSlotStore {
    fn new(fault: ClaimSlotFault) -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            fault,
            wraps_written: AtomicUsize::new(0),
            key_deletes: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl BlobStore for ClaimSlotStore {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        if !key.contains("/_keys/") || self.wraps_written.fetch_add(1, Ordering::Relaxed) != 0 {
            return self.inner.put_if_absent(key, bytes).await;
        }
        match self.fault {
            ClaimSlotFault::TakenByAnother => {
                self.inner
                    .put(key, b"the other machine's wrap".to_vec())
                    .await?;
                self.inner.put_if_absent(key, bytes).await
            }
            ClaimSlotFault::StoredThenTaken => {
                self.inner.put_if_absent(key, bytes).await?;
                Ok(CreateOutcome::AlreadyExists)
            }
            ClaimSlotFault::StoredThenFails => {
                self.inner.put_if_absent(key, bytes).await?;
                Err(MemError::Storage("response lost".into()))
            }
        }
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        if key.contains("/_keys/") {
            self.key_deletes.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.delete(key).await
    }
}

/// A founder and one member, both with published member keys, over a
/// store that injects `fault` at the founder's claim write.
async fn founder_and_member_over(
    fault: ClaimSlotFault,
) -> Result<(Arc<ClaimSlotStore>, MemoryStore), Box<dyn std::error::Error>> {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let store_blob = Arc::new(ClaimSlotStore::new(fault));
    let blob: Arc<dyn BlobStore> = Arc::clone(&store_blob) as Arc<dyn BlobStore>;
    let identity = crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    founder.join_as_member(&identity).await?;
    member.join_as_member(&identity).await?;
    Ok((store_blob, founder))
}

/// A rotation that loses the founder's claim slot to another rotation at the
/// same epoch fails with `EpochTaken`, leaves the other machine's wrap as it
/// was, writes no member wrap, and deletes nothing.
#[tokio::test]
async fn a_rotation_that_loses_a_wrap_slot_leaves_no_wrap_of_its_own() -> TestResult {
    let (blob, founder) = founder_and_member_over(ClaimSlotFault::TakenByAnother).await?;

    let refused = founder.rotate_key(0).await;

    assert!(
        matches!(refused, Err(MemError::EpochTaken { epoch: 1, .. })),
        "got {refused:?}"
    );
    let left = blob.list(&format!("{TEAM}/_keys/{:020}/", 1)).await?;
    assert_eq!(left.len(), 1, "only the other machine's wrap: {left:?}");
    assert_eq!(
        blob.get(&left[0]).await?,
        b"the other machine's wrap".to_vec()
    );
    assert_eq!(blob.key_deletes.load(Ordering::SeqCst), 0);
    assert_eq!(founder.newest_provisioned_epoch(0).await?, None);
    assert_eq!(founder.current_epoch(), 0, "the write epoch did not move");
    Ok(())
}

/// A founder claim write answered `AlreadyExists` for the exact wrap it stored
/// itself counts as claimed, so the rotation distributes the member wraps and
/// completes with both wraps and zero deletes.
#[tokio::test]
async fn a_rotation_whose_retried_wrap_finds_itself_completes() -> TestResult {
    let (blob, founder) = founder_and_member_over(ClaimSlotFault::StoredThenTaken).await?;

    let rotated = founder.rotate_key(0).await?;

    assert_eq!(rotated.new_epoch, 1);
    assert_eq!(rotated.wrapped.len(), 2, "both members: {rotated:?}");
    let stored = blob.list(&format!("{TEAM}/_keys/{:020}/", 1)).await?;
    assert_eq!(stored.len(), 2, "{stored:?}");
    assert_eq!(blob.key_deletes.load(Ordering::SeqCst), 0);
    assert_eq!(founder.current_epoch(), 1);
    Ok(())
}

/// A founder claim write that reports an error after the store kept its exact
/// bytes is confirmed by the mandatory read-back, so the rotation commits the
/// epoch, deletes nothing, and completes distribution.
#[tokio::test]
async fn a_rotation_whose_failed_claim_was_stored_completes_without_deleting() -> TestResult {
    let (blob, founder) = founder_and_member_over(ClaimSlotFault::StoredThenFails).await?;

    let rotated = founder.rotate_key(0).await?;

    assert_eq!(rotated.new_epoch, 1);
    assert_eq!(rotated.wrapped.len(), 2, "both members: {rotated:?}");
    let stored = blob.list(&format!("{TEAM}/_keys/{:020}/", 1)).await?;
    assert_eq!(stored.len(), 2, "{stored:?}");
    assert_eq!(blob.key_deletes.load(Ordering::SeqCst), 0);
    assert_eq!(founder.current_epoch(), 1);
    Ok(())
}

/// A [`MemoryBlobStore`] whose key-check reads and writes fail, as a
/// gateway refusing that prefix would; listings work.
struct KeyCheckUnreachable(MemoryBlobStore);

#[async_trait::async_trait]
impl BlobStore for KeyCheckUnreachable {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.0.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        if key.contains("/_keycheck/") {
            return Err(MemError::Storage("key check refused".into()));
        }
        self.0.put_if_absent(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        if key.contains("/_keycheck/") {
            return Err(MemError::Storage("key check refused".into()));
        }
        self.0.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        self.0.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.0.delete(key).await
    }
}

/// A rotation whose key-check publish fails still completes, and its
/// outcome carries the publish error, so `admin rotate` can say why the
/// check is missing instead of only that it is.
#[tokio::test]
async fn a_rotation_reports_why_its_key_check_was_not_published() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(KeyCheckUnreachable(MemoryBlobStore::default()));
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder
        .join_as_member(&crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?)
        .await?;

    let rotated = founder.rotate_key(0).await?;

    assert_eq!(rotated.new_epoch, 1);
    assert!(
        matches!(&rotated.key_check, Err(MemError::Storage(msg)) if msg == "key check refused"),
        "{:?}",
        rotated.key_check
    );
    Ok(())
}

/// Wrap keys above the floor that hold no wrap the founder provisioned are
/// fetched several at a time, not one round trip each. Each write rechecks
/// this once a minute.
#[tokio::test]
async fn the_newest_provisioned_epoch_lookup_fetches_concurrently() -> TestResult {
    let bucket = Arc::new(PeakGetsBlob::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&bucket) as Arc<dyn BlobStore>;
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?;
    for epoch in 1..=40 {
        blob.put(
            &crate::wrapped_key_key(TEAM, epoch, store.author.as_str()),
            b"{}".to_vec(),
        )
        .await?;
    }

    assert_eq!(store.newest_provisioned_epoch(0).await?, None);
    assert!(bucket.peak.load(Ordering::SeqCst) > 1, "GETs overlap");
    Ok(())
}

#[test]
fn held_epochs_lists_every_key_in_the_ring() -> TestResult {
    let store = store_over(Arc::new(MemoryBlobStore::default()), SOLO_SEED)?;
    store.add_epoch_key(3, SecretKey::from_bytes([3; 32]));
    assert_eq!(store.held_epochs(), [0, 3]);
    Ok(())
}

/// The probe tries at most `KEY_PROBE_NOTES` notes, oldest first: eight that
/// open and eight that fail are a tie, whatever newer notes say.
#[tokio::test]
async fn the_key_probe_stops_at_its_bound() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let right = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    let wrong = store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?;
    for i in 0..8 {
        right.remember(numbered_input(i)).await?;
    }
    // Ids minted in one millisecond sort at random; the last batch must be newer.
    std::thread::sleep(std::time::Duration::from_millis(5));
    for i in 8..17 {
        wrong.remember(numbered_input(i)).await?;
    }

    assert_eq!(
        store_with_team_key(&blob, READER_SEED, TEST_KEY)?
            .check_team_key()
            .await?,
        TeamKeyCheck::Unpublished {
            probe: Some(KeyProbe::Inconclusive)
        }
    );
    Ok(())
}

/// A missing blob uses one of the probe's attempts: with every note blob
/// of the epoch gone, the probe stops at `super::KEY_PROBE_NOTES` GETs. Missing
/// blobs used to be skipped without counting, so the probe walked the
/// whole epoch, one GET per note, at every boot.
#[tokio::test]
async fn missing_blobs_count_toward_the_key_probe_bound() -> TestResult {
    let fake = Arc::new(CountingGets::new("/mem_"));
    let blob = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let writer = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    for i in 0..super::KEY_PROBE_NOTES + 4 {
        writer.remember(numbered_input(i)).await?;
    }
    for key in blob.list(&format!("{TEAM}/")).await? {
        if key.contains("/mem_") {
            blob.delete(&key).await?;
        }
    }
    let reader = store_with_team_key(&blob, READER_SEED, TEST_KEY)?;
    let before = fake.gets.load(Ordering::SeqCst);

    let probe = reader
        .probe_epoch_key(0, &SecretKey::from_bytes(TEST_KEY))
        .await?;

    assert_eq!(probe, KeyProbe::Inconclusive, "nothing could be read");
    assert_eq!(
        fake.gets.load(Ordering::SeqCst) - before,
        super::KEY_PROBE_NOTES
    );
    Ok(())
}

/// A store that counts GETs of keys containing `counted`.
struct CountingGets {
    inner: MemoryBlobStore,
    counted: &'static str,
    gets: std::sync::atomic::AtomicUsize,
}

impl CountingGets {
    fn new(counted: &'static str) -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            counted,
            gets: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl BlobStore for CountingGets {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        if key.contains(self.counted) {
            self.gets.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// Writes inside the re-check interval reuse the verdict: one GET of the
/// published check, not one per write.
#[tokio::test]
async fn writes_inside_the_recheck_interval_read_the_check_once() -> TestResult {
    let fake = Arc::new(CountingGets::new("/_keycheck/"));
    let store = store_over(Arc::clone(&fake) as Arc<dyn BlobStore>, SOLO_SEED)?;
    store.remember(numbered_input(0)).await?;
    store.remember(numbered_input(1)).await?;
    assert_eq!(fake.gets.load(Ordering::SeqCst), 1);
    Ok(())
}

/// A re-read that still finds no check keeps the probe result, so a write
/// under a key that opened few notes keeps saying so.
#[tokio::test]
async fn a_reread_keeps_the_probe_result() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?
        .remember(numbered_input(0))
        .await?;
    let wrong =
        store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?.with_key_check_recheck(Duration::ZERO);
    wrong.check_team_key().await?;

    let written = wrong.remember_impl(numbered_input(1), None).await?;
    assert_eq!(written.degraded, [super::Degradation::TeamKeyUnverified]);
    Ok(())
}

/// A store like [`store_over`] whose epoch-0 team key is `key`.
pub(super) fn store_with_team_key(
    blob: &Arc<dyn BlobStore>,
    seed: [u8; 32],
    key: [u8; 32],
) -> Result<MemoryStore, MemError> {
    let signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
        &seed,
        NetworkPrefix::HIPPIUS,
    )?);
    Ok(MemoryStore::new(
        Arc::clone(blob),
        Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
        OpLogStore::new(Arc::clone(blob)),
        Arc::new(NoopAnchor),
        signer,
        BTreeMap::from([(0, SecretKey::from_bytes(key))]),
        0,
        TEAM.to_string(),
        NO_ANCHOR_THRESHOLD,
    ))
}

/// A well-formed key that is not the team's [`TEST_KEY`].
pub(super) const WRONG_KEY: [u8; 32] = [0x42; 32];

pub(super) async fn op_count(blob: &Arc<dyn BlobStore>) -> Result<usize, MemError> {
    Ok(blob.list(&format!("{TEAM}/_oplog/")).await?.len())
}

/// The note-blob keys in the bucket: everything under the team that is not
/// an op, head, key check or probe object.
pub(super) async fn note_blob_count(blob: &Arc<dyn BlobStore>) -> Result<usize, MemError> {
    Ok(blob
        .list(&format!("{TEAM}/"))
        .await?
        .iter()
        .filter(|key| !key.contains("/_"))
        .count())
}

/// A right-key client publishes the key check, and a client holding a
/// different key is then refused before it uploads anything.
///
/// Regression test: a wrong key was accepted silently, and its writes were
/// sealed where no teammate could read them. The refusal also used to come
/// after the note's ciphertext was uploaded.
#[tokio::test]
async fn a_wrong_team_key_is_refused_once_a_key_check_is_published() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let right = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    right.remember(numbered_input(0)).await?;
    assert_eq!(
        right
            .publish_team_key_check(0, PublishKeyCheck::IfAbsent)
            .await?,
        KeyCheckPublished::Published {
            create_only: Some(CreateOnly::Enforced)
        }
    );
    assert_eq!(
        right
            .publish_team_key_check(0, PublishKeyCheck::IfAbsent)
            .await?,
        KeyCheckPublished::AlreadyPublished
    );

    let wrong = store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?;
    assert_eq!(wrong.check_team_key().await?, TeamKeyCheck::Mismatch);

    let (ops, blobs) = (op_count(&blob).await?, note_blob_count(&blob).await?);
    let result = wrong.remember(numbered_input(1)).await;
    assert!(
        matches!(result, Err(MemError::TeamKeyMismatch { epoch: 0, .. })),
        "a wrong-key write must be refused, got {result:?}"
    );
    assert_eq!(op_count(&blob).await?, ops, "no op appended");
    assert_eq!(
        note_blob_count(&blob).await?,
        blobs,
        "no ciphertext uploaded"
    );

    let again = store_with_team_key(&blob, READER_SEED, TEST_KEY)?;
    assert_eq!(again.check_team_key().await?, TeamKeyCheck::Matches);
    Ok(())
}

/// Booting never publishes a check, whichever key the booting server
/// holds.
///
/// Regression test: a server booting on an epoch with no check published
/// one from its own key.
#[tokio::test]
async fn booting_never_publishes_a_key_check() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let wrong = store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?;
    assert_eq!(
        wrong.check_team_key().await?,
        TeamKeyCheck::Unpublished {
            probe: Some(KeyProbe::NoNotes)
        }
    );
    wrong.remember(numbered_input(0)).await?;
    assert_eq!(
        wrong.check_team_key().await?,
        TeamKeyCheck::Unpublished {
            probe: Some(KeyProbe::Opens)
        }
    );
    assert!(
        matches!(
            read_key_check(blob.as_ref(), TEAM, 0).await?,
            PublishedCheck::Absent
        ),
        "no check may appear without a deliberate publish"
    );

    let right = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    assert_eq!(
        right.check_team_key().await?,
        TeamKeyCheck::Unpublished {
            probe: Some(KeyProbe::FailsToOpen)
        }
    );
    right.remember(numbered_input(1)).await?;
    Ok(())
}

/// The probe is reported, never acted on: with most of the oldest notes
/// written under a wrong key, the right key probes `FailsToOpen` and the
/// wrong one `Opens`, neither is refused or publishes, and an explicit
/// publish by the right key then settles it.
///
/// Regression test: the probe's majority decided both the verdict and
/// what was published.
#[tokio::test]
async fn a_wrong_key_majority_among_the_oldest_notes_decides_nothing() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let right = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    let wrong =
        store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?.with_key_check_recheck(Duration::ZERO);
    right.remember(numbered_input(0)).await?;
    wrong.remember(numbered_input(1)).await?;
    wrong.remember(numbered_input(2)).await?;

    let fresh_right = store_with_team_key(&blob, READER_SEED, TEST_KEY)?;
    assert_eq!(
        fresh_right.check_team_key().await?,
        TeamKeyCheck::Unpublished {
            probe: Some(KeyProbe::FailsToOpen)
        }
    );
    assert_eq!(
        wrong.check_team_key().await?,
        TeamKeyCheck::Unpublished {
            probe: Some(KeyProbe::Opens)
        }
    );
    let written = fresh_right.remember_impl(numbered_input(3), None).await?;
    assert_eq!(
        written.degraded,
        [super::Degradation::TeamKeyUnverified],
        "a write under a key that opens few notes says so"
    );
    assert!(matches!(
        read_key_check(blob.as_ref(), TEAM, 0).await?,
        PublishedCheck::Absent
    ));

    fresh_right
        .publish_team_key_check(0, PublishKeyCheck::IfAbsent)
        .await?;
    let result = wrong.remember(numbered_input(4)).await;
    assert!(
        matches!(result, Err(MemError::TeamKeyMismatch { .. })),
        "the running wrong-key server re-reads and is refused, got {result:?}"
    );
    Ok(())
}

/// A tie between notes that open and notes that fail is inconclusive for
/// either key.
#[tokio::test]
async fn a_probe_tie_is_inconclusive() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let right = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    let wrong = store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?;
    right.remember(numbered_input(0)).await?;
    wrong.remember(numbered_input(1)).await?;

    for key in [TEST_KEY, WRONG_KEY] {
        assert_eq!(
            store_with_team_key(&blob, READER_SEED, key)?
                .check_team_key()
                .await?,
            TeamKeyCheck::Unpublished {
                probe: Some(KeyProbe::Inconclusive)
            }
        );
    }
    Ok(())
}

/// Two keys publishing at once: one check lands, the other publisher hears
/// it was refused, and the stored check is the winner's.
///
/// Regression test: both PUTs succeeded unconditionally and both clients
/// believed they had published, so the loser kept writing under a key the
/// bucket rejected.
#[tokio::test]
async fn of_two_concurrent_publishers_exactly_one_wins() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(YieldingBlob(MemoryBlobStore::default()));
    let first = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    let second = store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?;

    let (a, b) = tokio::join!(
        first.publish_team_key_check(0, PublishKeyCheck::IfAbsent),
        second.publish_team_key_check(0, PublishKeyCheck::IfAbsent)
    );
    let (a, b) = (a?, b?);
    let published = |found: KeyCheckPublished| matches!(found, KeyCheckPublished::Published { .. });
    assert!(
        published(a) != published(b),
        "exactly one publisher wins: {a:?} {b:?}"
    );

    let (winner, loser) = if published(a) {
        (&first, &second)
    } else {
        (&second, &first)
    };
    assert_eq!(winner.check_team_key().await?, TeamKeyCheck::Matches);
    assert_eq!(loser.check_team_key().await?, TeamKeyCheck::Mismatch);
    Ok(())
}

/// A store that yields before every call, so two joined futures interleave
/// at each request the way two processes would.
pub(super) struct YieldingBlob(pub(super) MemoryBlobStore);

#[async_trait::async_trait]
impl BlobStore for YieldingBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        tokio::task::yield_now().await;
        self.0.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        tokio::task::yield_now().await;
        self.0.put_if_absent(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        tokio::task::yield_now().await;
        self.0.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        tokio::task::yield_now().await;
        self.0.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        tokio::task::yield_now().await;
        self.0.delete(key).await
    }
}

/// A store whose first GET of each key-check object misses it: the window
/// in which another publisher writes between this one's read and its write.
struct MissesFirstKeyCheckGet {
    inner: MemoryBlobStore,
    missed: std::sync::Mutex<BTreeSet<String>>,
}

#[async_trait::async_trait]
impl BlobStore for MissesFirstKeyCheckGet {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        let first = key.contains("/_keycheck/")
            && self
                .missed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key.to_owned());
        if first {
            return Err(MemError::NotFound { id: key.to_owned() });
        }
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// A publish whose first read missed an existing check (another publisher
/// wrote in between) does not overwrite it: the create-only write refuses
/// and the read back reports the loss.
#[tokio::test]
async fn a_publish_never_overwrites_a_check_its_first_read_missed() -> TestResult {
    let inner = MemoryBlobStore::default();
    let winner = SecretKey::from_bytes(TEST_KEY);
    super::keycheck::write_key_check(&inner, TEAM, 0, &winner, WriteMode::CreateOnly).await?;
    let blob: Arc<dyn BlobStore> = Arc::new(MissesFirstKeyCheckGet {
        inner,
        missed: std::sync::Mutex::new(BTreeSet::new()),
    });

    let late = store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?;
    assert_eq!(
        late.publish_team_key_check(0, PublishKeyCheck::IfAbsent)
            .await?,
        KeyCheckPublished::Refused
    );
    assert_eq!(
        store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?
            .check_team_key()
            .await?,
        TeamKeyCheck::Matches,
        "the first publisher's check survives"
    );
    Ok(())
}

/// A gateway that ignores the create-only condition, standing in for one
/// whose support is not known.
struct IgnoresCreateOnly(MemoryBlobStore);

#[async_trait::async_trait]
impl BlobStore for IgnoresCreateOnly {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.0.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.0.put(key, bytes).await?;
        Ok(CreateOutcome::Created)
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.0.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        self.0.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.0.delete(key).await
    }
}

/// A machine whose key does not open the team's notes cannot publish its
/// key check, with or without `Replace`, and leaves no check object; the
/// right key then publishes as usual.
///
/// Regression test: the publish wrote any key's check, so one run from a
/// machine with the wrong key made every right-key client refused.
#[tokio::test]
async fn a_key_that_does_not_open_the_teams_notes_is_not_published() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let right = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    right.remember(numbered_input(0)).await?;
    right.remember(numbered_input(1)).await?;

    let wrong = store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?;
    for mode in [PublishKeyCheck::IfAbsent, PublishKeyCheck::Replace] {
        assert_eq!(
            wrong.publish_team_key_check(0, mode).await?,
            KeyCheckPublished::KeyFailsOnNotes,
            "{mode:?}"
        );
        assert!(
            blob.list(&key_check_key(TEAM, 0)).await?.is_empty(),
            "{mode:?} wrote a check"
        );
    }
    assert_eq!(wrong.probe_team_key(0).await?, KeyProbe::FailsToOpen);

    assert_eq!(
        right
            .publish_team_key_check(0, PublishKeyCheck::IfAbsent)
            .await?,
        KeyCheckPublished::Published {
            create_only: Some(CreateOnly::Enforced)
        }
    );
    assert_eq!(
        wrong
            .publish_team_key_check(0, PublishKeyCheck::Replace)
            .await?,
        KeyCheckPublished::KeyFailsOnNotes,
        "a right-key check is not replaced by a key that fails on the notes"
    );
    assert_eq!(right.check_team_key().await?, TeamKeyCheck::Matches);
    assert_eq!(right.probe_team_key(0).await?, KeyProbe::Opens);
    Ok(())
}

/// On a gateway that ignores the condition, the publish still refuses to
/// replace an existing check (it reads first) and says the create-only
/// write was not enforced.
#[tokio::test]
async fn a_publish_says_when_the_gateway_does_not_enforce_create_only() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(IgnoresCreateOnly(MemoryBlobStore::default()));
    let right = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    assert_eq!(
        right
            .publish_team_key_check(0, PublishKeyCheck::IfAbsent)
            .await?,
        KeyCheckPublished::Published {
            create_only: Some(CreateOnly::NotEnforced)
        }
    );
    let wrong = store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?;
    assert_eq!(
        wrong
            .publish_team_key_check(0, PublishKeyCheck::IfAbsent)
            .await?,
        KeyCheckPublished::Refused
    );
    assert_eq!(right.check_team_key().await?, TeamKeyCheck::Matches);
    Ok(())
}

/// A wrong or unusable check is never overwritten by an ordinary publish,
/// is reported as no check when unusable, and `Replace` recovers from
/// either; a server that held a mismatch then writes again after re-reading.
///
/// Regression test: there was no in-product way to undo a wrong check, an
/// unusable object was treated as absent and overwritten, and a mismatch
/// was kept until restart.
#[tokio::test]
async fn a_wrong_or_unusable_check_is_replaced_only_on_purpose() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let right =
        store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?.with_key_check_recheck(Duration::ZERO);
    let other_key = store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?;
    other_key
        .publish_team_key_check(0, PublishKeyCheck::IfAbsent)
        .await?;

    assert_eq!(right.check_team_key().await?, TeamKeyCheck::Mismatch);
    assert_eq!(
        right
            .publish_team_key_check(0, PublishKeyCheck::IfAbsent)
            .await?,
        KeyCheckPublished::Refused
    );
    assert!(right.remember(numbered_input(0)).await.is_err());

    blob.put(&key_check_key(TEAM, 0), b"not a check".to_vec())
        .await?;
    assert_eq!(
        right.check_team_key().await?,
        TeamKeyCheck::Unpublished {
            probe: Some(KeyProbe::NoNotes)
        }
    );
    assert_eq!(
        right
            .publish_team_key_check(0, PublishKeyCheck::IfAbsent)
            .await?,
        KeyCheckPublished::Refused,
        "an unusable object is not overwritten without Replace"
    );

    other_key
        .publish_team_key_check(0, PublishKeyCheck::Replace)
        .await?;
    assert!(
        right.remember(numbered_input(1)).await.is_err(),
        "mismatch again"
    );
    assert!(matches!(
        right
            .publish_team_key_check(0, PublishKeyCheck::Replace)
            .await?,
        KeyCheckPublished::Published { .. }
    ));
    right.remember(numbered_input(2)).await?;
    Ok(())
}

/// A server whose key matched a check that is later replaced by another
/// key's re-reads it and is refused.
///
/// Regression test: a match was kept for the process lifetime, so after a
/// wrong check was replaced the servers that had matched it kept writing
/// notes their teammates could not read.
#[tokio::test]
async fn a_server_that_matched_a_replaced_check_is_refused() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let right = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    right.remember(numbered_input(0)).await?;
    right.remember(numbered_input(1)).await?;
    // A wrong check written directly, as a build that published without
    // trying the key on the notes did.
    super::keycheck::write_key_check(
        blob.as_ref(),
        TEAM,
        0,
        &SecretKey::from_bytes(WRONG_KEY),
        WriteMode::Replace,
    )
    .await?;
    let wrong =
        store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?.with_key_check_recheck(Duration::ZERO);
    wrong.remember(numbered_input(2)).await?;

    assert!(matches!(
        right
            .publish_team_key_check(0, PublishKeyCheck::Replace)
            .await?,
        KeyCheckPublished::Published { .. }
    ));

    let result = wrong.remember(numbered_input(1)).await;
    assert!(
        matches!(result, Err(MemError::TeamKeyMismatch { .. })),
        "got {result:?}"
    );
    Ok(())
}

/// A gateway without create-only writes (the default `put_if_absent`
/// refuses) can still publish: `Replace` never needs it, and `IfAbsent`
/// falls back to a plain PUT after its existence check and says so.
#[tokio::test]
async fn a_gateway_without_create_only_writes_can_still_publish() -> TestResult {
    struct PlainOnly(MemoryBlobStore);

    #[async_trait::async_trait]
    impl BlobStore for PlainOnly {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.0.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.0.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.0.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.0.delete(key).await
        }
    }

    let blob: Arc<dyn BlobStore> = Arc::new(PlainOnly(MemoryBlobStore::default()));
    let right = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    assert_eq!(
        right
            .publish_team_key_check(0, PublishKeyCheck::Replace)
            .await?,
        KeyCheckPublished::Published { create_only: None }
    );
    assert_eq!(
        right
            .publish_team_key_check(1, PublishKeyCheck::IfAbsent)
            .await
            .err()
            .map(|err| err.to_string()),
        Some(MemError::KeyUnavailable { epoch: 1 }.to_string()),
        "only epoch 0 is held"
    );

    let other: Arc<dyn BlobStore> = Arc::new(PlainOnly(MemoryBlobStore::default()));
    let fresh = store_with_team_key(&other, SOLO_SEED, TEST_KEY)?;
    assert_eq!(
        fresh
            .publish_team_key_check(0, PublishKeyCheck::IfAbsent)
            .await?,
        KeyCheckPublished::Published {
            create_only: Some(CreateOnly::NotEnforced)
        }
    );
    Ok(())
}

/// A server that started while no check was published, and so writes,
/// re-reads the check and is refused once a right-key operator publishes.
///
/// Regression test: the first verdict was kept for the process lifetime,
/// so a long-running wrong-key server kept writing.
#[tokio::test]
async fn a_running_server_re_reads_an_unpublished_check() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let right = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    right.remember(numbered_input(0)).await?;
    right.remember(numbered_input(1)).await?;
    let wrong =
        store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?.with_key_check_recheck(Duration::ZERO);
    wrong.check_team_key().await?;
    wrong.remember(numbered_input(2)).await?;

    assert!(matches!(
        right
            .publish_team_key_check(0, PublishKeyCheck::IfAbsent)
            .await?,
        KeyCheckPublished::Published { .. }
    ));

    let result = wrong.remember(numbered_input(1)).await;
    assert!(
        matches!(result, Err(MemError::TeamKeyMismatch { .. })),
        "got {result:?}"
    );
    Ok(())
}

/// A wrong-key client must not publish an index checkpoint under the shared
/// checkpoint key once the team's key check is published.
#[tokio::test]
async fn a_wrong_team_key_writes_no_checkpoint() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let right = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?;
    right.remember(numbered_input(0)).await?;
    right
        .publish_team_key_check(0, PublishKeyCheck::IfAbsent)
        .await?;
    let checkpoints = || async { blob.list(&snapshot_prefix(TEAM)).await };
    let before = checkpoints().await?;

    let wrong = store_with_team_key(&blob, OTHER_SEED, WRONG_KEY)?;
    let result = wrong.snapshot().await;
    assert!(
        matches!(result, Err(MemError::TeamKeyMismatch { .. })),
        "got {result:?}"
    );
    assert_eq!(checkpoints().await?, before, "no checkpoint may be written");
    Ok(())
}

/// A blob store that counts LISTs of the wrapped-key prefix.
#[derive(Default)]
struct KeyListCountingBlob {
    inner: MemoryBlobStore,
    key_lists: AtomicUsize,
}

#[async_trait::async_trait]
impl BlobStore for KeyListCountingBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        if prefix.starts_with(&format!("{TEAM}/_keys/")) {
            self.key_lists.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.list(prefix).await
    }
    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// Each write looks for a newer epoch with exactly one LIST of the wrapped
/// keys: the fence costs one request per write, never more.
#[tokio::test]
async fn each_write_looks_for_a_newer_epoch_once() -> TestResult {
    let bucket = Arc::new(KeyListCountingBlob::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&bucket) as Arc<dyn BlobStore>;
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?;
    store.remember(numbered_input(0)).await?;

    for n in 1..=2 {
        let before = bucket.key_lists.load(Ordering::SeqCst);
        store.remember(numbered_input(n)).await?;
        assert_eq!(
            bucket.key_lists.load(Ordering::SeqCst),
            before + 1,
            "write {n}"
        );
    }
    Ok(())
}

/// A process refused under epoch 0 because the founder rotated writes as
/// soon as it loads the rotated key: the refusal it holds is about sealing
/// under epoch 0, not about the epoch it now seals under.
#[tokio::test]
async fn loading_the_rotated_key_lifts_the_refusal_at_once() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let identity = crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
    let member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    member.join_as_member(&identity).await?;
    founder
        .join_as_member(&crate::derive_identity(
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
            NetworkPrefix::HIPPIUS,
        )?)
        .await?;
    let rotation = founder.rotate_key(0).await?;

    let refused = member.remember(numbered_input(1)).await;
    assert!(
        matches!(refused, Err(MemError::EpochSuperseded { epoch: 0, .. })),
        "got {refused:?}"
    );
    // As the binary's epoch bootstrap does once a newer epoch's wrap loads.
    let added = member
        .bootstrap_epoch_keys(&identity, &[0, rotation.new_epoch])
        .await?;
    assert_eq!(added, 1, "the rotated epoch's wrap loads");
    member.set_current_epoch(rotation.new_epoch);

    member.remember(numbered_input(2)).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Claim-first rotation order, claim outcomes, conflicts, and recovery tests
// ---------------------------------------------------------------------------

/// One recorded write or delete on [`RecordingRotationBlob`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum BlobMutation {
    Put(String),
    PutIfAbsent(String),
    Delete(String),
}

impl BlobMutation {
    fn key(&self) -> &str {
        match self {
            Self::Put(k) | Self::PutIfAbsent(k) | Self::Delete(k) => k,
        }
    }

    fn is_delete(&self) -> bool {
        matches!(self, Self::Delete(_))
    }

    fn is_non_probe(&self) -> bool {
        !self.key().contains("/_probe/")
    }
}

/// Fault injected on the founder's claim `put_if_absent`.
#[derive(Debug, Clone, Copy, Default)]
enum ClaimWriteMode {
    #[default]
    Normal,
    AlreadyExistsSameBytes,
    AlreadyExistsOtherBytes,
    ErrorAfterStored,
    ErrorNotStored,
    ErrorWithOtherBytes,
}

/// Fault injected on the mandatory read-back GET after the claim write.
#[derive(Debug, Clone, Copy, Default)]
enum ClaimReadBackMode {
    #[default]
    Normal,
    FailRead,
    Missing,
    DifferentBytes,
}

/// Fault injected on the post-distribution GET of the founder's claim slot.
#[derive(Debug, Clone, Copy, Default)]
enum PostDistClaimMode {
    #[default]
    Normal,
    ReplaceBytes,
    DeleteSlot,
    FailRead,
}

#[derive(Default)]
struct RotationBlobState {
    ops: Vec<BlobMutation>,
    ignore_create_only: bool,
    claim_key: Option<String>,
    claim_write_mode: ClaimWriteMode,
    claim_readback_mode: ClaimReadBackMode,
    post_dist_claim_mode: PostDistClaimMode,
    claim_write_attempted: bool,
    claim_gets_after_write: usize,
    fail_write_key: Option<String>,
    stop_from_non_probe_write_n: Option<usize>,
    non_probe_writes: usize,
    manifest_lists: usize,
    inject_before_manifest_list: Option<(usize, String, Vec<u8>)>,
    pause_before_claim: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    pause_after_claim: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    inject_on_keycheck_get: Option<(String, Vec<u8>)>,
    /// Right after the next plain `put` to this key lands, another writer's
    /// bytes replace it (a full interleave on a non-enforcing gateway).
    overwrite_after_put: Option<(String, Vec<u8>)>,
    /// A writer looping on one slot: after each of the next `n` writes of
    /// this process that land at the key, these bytes replace them.
    rewrite_after_writes: Option<(String, Vec<u8>, usize)>,
    /// What `PostDistClaimMode::ReplaceBytes` writes (default: junk).
    post_dist_replacement: Option<Vec<u8>>,
    /// The first write to each listed slot waits for the others, before and
    /// after it is stored.
    paired_claims: BTreeSet<String>,
    pair_barrier: Option<Arc<tokio::sync::Barrier>>,
}

/// Recording and fault-injecting [`BlobStore`] for claim-first rotation tests.
struct RecordingRotationBlob {
    inner: MemoryBlobStore,
    state: Mutex<RotationBlobState>,
}

impl RecordingRotationBlob {
    fn new(ignore_create_only: bool) -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            state: Mutex::new(RotationBlobState {
                ignore_create_only,
                ..RotationBlobState::default()
            }),
        }
    }

    fn configure(&self, f: impl FnOnce(&mut RotationBlobState)) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut guard);
    }

    fn ops(&self) -> Vec<BlobMutation> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ops
            .clone()
    }

    fn clear_ops(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.ops.clear();
        guard.non_probe_writes = 0;
        guard.manifest_lists = 0;
        guard.claim_write_attempted = false;
        guard.claim_gets_after_write = 0;
    }

    fn non_probe_writes_recorded(&self) -> Vec<String> {
        self.ops()
            .into_iter()
            .filter(|op| !op.is_delete() && op.is_non_probe())
            .map(|op| op.key().to_owned())
            .collect()
    }

    fn non_probe_deletes_recorded(&self) -> Vec<String> {
        self.ops()
            .into_iter()
            .filter(|op| op.is_delete() && op.is_non_probe())
            .map(|op| op.key().to_owned())
            .collect()
    }

    async fn put_direct(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    fn check_write_fault(&self, key: &str, is_put_if_absent: bool) -> Result<(), MemError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.ops.push(if is_put_if_absent {
            BlobMutation::PutIfAbsent(key.to_owned())
        } else {
            BlobMutation::Put(key.to_owned())
        });
        if guard.fail_write_key.as_deref() == Some(key) {
            return Err(MemError::Storage(format!(
                "injected write failure on {key}"
            )));
        }
        if !key.contains("/_probe/") {
            guard.non_probe_writes += 1;
            if guard
                .stop_from_non_probe_write_n
                .is_some_and(|limit| guard.non_probe_writes >= limit)
            {
                return Err(MemError::Storage(format!(
                    "stopped at write #{} ({key})",
                    guard.non_probe_writes
                )));
            }
        }
        Ok(())
    }
}

impl RecordingRotationBlob {
    /// The looping writer of `rewrite_after_writes`, after a write landed.
    async fn rewrite_if_looping(&self, key: &str) -> Result<(), MemError> {
        let rewrite = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.rewrite_after_writes.as_mut() {
                Some((at, bytes, left)) if at == key && *left > 0 => {
                    *left -= 1;
                    Some(bytes.clone())
                }
                _ => None,
            }
        };
        if let Some(bytes) = rewrite {
            self.inner.put(key, bytes).await?;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl BlobStore for RecordingRotationBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.check_write_fault(key, false)?;
        self.inner.put(key, bytes).await?;
        let overwrite = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard
                .overwrite_after_put
                .as_ref()
                .is_some_and(|(at, _)| at == key)
            {
                guard.overwrite_after_put.take()
            } else {
                None
            }
        };
        if let Some((at, other)) = overwrite {
            self.inner.put(&at, other).await?;
        }
        self.rewrite_if_looping(key).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        let pause_before = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.claim_key.as_deref() == Some(key) {
                guard.pause_before_claim.take()
            } else {
                None
            }
        };
        if let Some((entered, resume)) = pause_before {
            entered.notify_one();
            resume.notified().await;
        }

        let pair = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.paired_claims.remove(key) {
                guard.pair_barrier.clone()
            } else {
                None
            }
        };
        if let Some(barrier) = &pair {
            barrier.wait().await;
        }

        self.check_write_fault(key, true)?;
        let (ignore_create_only, claim_mode, pause) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let is_claim = guard.claim_key.as_deref() == Some(key);
            let mode = if is_claim {
                guard.claim_write_attempted = true;
                Some(guard.claim_write_mode)
            } else {
                None
            };
            let pause = if is_claim {
                guard.pause_after_claim.take()
            } else {
                None
            };
            (guard.ignore_create_only, mode, pause)
        };

        let result = match claim_mode {
            Some(ClaimWriteMode::AlreadyExistsSameBytes) => {
                self.inner.put(key, bytes).await?;
                Ok(CreateOutcome::AlreadyExists)
            }
            Some(ClaimWriteMode::AlreadyExistsOtherBytes) => {
                self.inner
                    .put(key, b"other-rotation-claim-bytes".to_vec())
                    .await?;
                Ok(CreateOutcome::AlreadyExists)
            }
            Some(ClaimWriteMode::ErrorAfterStored) => {
                self.inner.put(key, bytes).await?;
                Err(MemError::Storage("claim response lost after store".into()))
            }
            Some(ClaimWriteMode::ErrorNotStored) => {
                Err(MemError::Storage("claim write refused".into()))
            }
            Some(ClaimWriteMode::ErrorWithOtherBytes) => {
                self.inner
                    .put(key, b"other-rotation-claim-bytes".to_vec())
                    .await?;
                Err(MemError::Storage("claim write failed with conflict".into()))
            }
            Some(ClaimWriteMode::Normal) | None => {
                if ignore_create_only {
                    self.inner.put(key, bytes).await?;
                    Ok(CreateOutcome::Created)
                } else {
                    self.inner.put_if_absent(key, bytes).await
                }
            }
        };

        if let Some((entered, resume)) = pause {
            entered.notify_one();
            resume.notified().await;
        }
        if let Some(barrier) = &pair {
            barrier.wait().await;
        }
        if matches!(result, Ok(CreateOutcome::Created)) {
            self.rewrite_if_looping(key).await?;
        }
        result
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        let (readback, post_dist, keycheck_inject, replacement) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let keycheck_inject = if key.contains("/_keycheck/") {
                guard.inject_on_keycheck_get.take()
            } else {
                None
            };
            let replacement = guard.post_dist_replacement.clone();
            if guard.claim_key.as_deref() == Some(key) && guard.claim_write_attempted {
                guard.claim_gets_after_write += 1;
                if guard.claim_gets_after_write == 1 {
                    (
                        Some(guard.claim_readback_mode),
                        None,
                        keycheck_inject,
                        replacement,
                    )
                } else if guard.claim_gets_after_write == 2 {
                    (
                        None,
                        Some(guard.post_dist_claim_mode),
                        keycheck_inject,
                        replacement,
                    )
                } else {
                    (None, None, keycheck_inject, replacement)
                }
            } else {
                (None, None, keycheck_inject, replacement)
            }
        };

        if let Some((inject_key, inject_bytes)) = keycheck_inject {
            self.inner.put(&inject_key, inject_bytes).await?;
        }

        if let Some(mode) = readback {
            match mode {
                ClaimReadBackMode::Normal => {}
                ClaimReadBackMode::FailRead => {
                    return Err(MemError::Storage("claim read-back failed".into()));
                }
                ClaimReadBackMode::Missing => {
                    return Err(MemError::NotFound { id: key.to_owned() });
                }
                ClaimReadBackMode::DifferentBytes => {
                    return Ok(b"different-claim-readback-bytes".to_vec());
                }
            }
        }

        if let Some(mode) = post_dist {
            match mode {
                PostDistClaimMode::Normal => {}
                PostDistClaimMode::ReplaceBytes => {
                    self.inner
                        .put(
                            key,
                            replacement.unwrap_or_else(|| b"replaced-founder-wrap-bytes".to_vec()),
                        )
                        .await?;
                }
                PostDistClaimMode::DeleteSlot => {
                    self.inner.delete(key).await?;
                }
                PostDistClaimMode::FailRead => {
                    return Err(MemError::Storage(
                        "post-distribution founder read failed".into(),
                    ));
                }
            }
        }

        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let to_inject = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if prefix == format!("{TEAM}/_manifest/") {
                guard.manifest_lists += 1;
                let count = guard.manifest_lists;
                if guard
                    .inject_before_manifest_list
                    .as_ref()
                    .is_some_and(|(at, _, _)| *at == count)
                {
                    guard
                        .inject_before_manifest_list
                        .take()
                        .map(|(_, k, v)| (k, v))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((inject_key, inject_bytes)) = to_inject {
            self.inner.put(&inject_key, inject_bytes).await?;
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ops
            .push(BlobMutation::Delete(key.to_owned()));
        self.inner.delete(key).await
    }
}

fn identity_for_seed(seed: [u8; 32]) -> Result<Identity, MemError> {
    Identity::from_seed(Zeroizing::new(seed), NetworkPrefix::HIPPIUS)
}

fn sorted_three_participants() -> Result<[([u8; 32], Ss58, Identity); 3], MemError> {
    let mut entries = Vec::with_capacity(3);
    for byte in [71_u8, 72_u8, 73_u8] {
        let seed = [byte; 32];
        let signer = Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)?;
        let identity = identity_for_seed(seed)?;
        entries.push((seed, signer.author_ss58(), identity));
    }
    entries.sort_by(|a, b| a.1.as_str().cmp(b.1.as_str()));
    <[([u8; 32], Ss58, Identity); 3]>::try_from(entries)
        .map_err(|_| MemError::Malformed("expected three distinct seeds".to_owned()))
}

async fn publish_keys_direct(
    blob: &RecordingRotationBlob,
    members: &[([u8; 32], &Identity)],
) -> Result<(), MemError> {
    for (seed, identity) in members {
        let signer = Sr25519Signer::from_seed_with_prefix(seed, NetworkPrefix::HIPPIUS)?;
        let mk = MemberKey::create_signed(&signer, identity);
        publish_member_key(&blob.inner, TEAM, &mk).await?;
    }
    Ok(())
}

/// The founder's wrap is always written FIRST under `_keys/` regardless of
/// whether the founder's SS58 sorts first, in the middle, or last, and no
/// non-probe object is ever deleted.
#[tokio::test]
async fn founder_wrap_is_always_written_first_regardless_of_address_order_and_nothing_is_deleted()
-> TestResult {
    let participants = sorted_three_participants()?;
    let all_members: BTreeSet<Ss58> = participants.iter().map(|(_, s, _)| s.clone()).collect();

    for founder_idx in 0..3 {
        let blob = Arc::new(RecordingRotationBlob::new(false));
        let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
        for (seed, _, id) in &participants {
            publish_keys_direct(&blob, &[(*seed, id)]).await?;
        }
        let (founder_seed, founder_ss58, _) = &participants[founder_idx];
        let founder = store_over(Arc::clone(&as_dyn), *founder_seed)?
            .with_pinned_founder(Some(founder_ss58.clone()));
        founder.publish_membership(all_members.clone()).await?;
        blob.clear_ops();

        let outcome = founder.rotate_key(0).await?;
        assert_eq!(outcome.new_epoch, 1);
        assert_eq!(outcome.wrapped, all_members);

        // On a format-3 team the rotation's own manifest (recording epoch 1
        // at version 1) is published before any key material; the founder's
        // claim is the first key write.
        let writes = blob.non_probe_writes_recorded();
        assert_eq!(
            writes.first().map(String::as_str),
            Some(crate::identity::manifest_key(TEAM, 1).as_str()),
            "the rotation's manifest must be published first: {writes:?}"
        );
        let expected_claim = wrapped_key_key(TEAM, 1, founder_ss58.as_str());
        assert_eq!(
            writes.get(1).map(String::as_str),
            Some(expected_claim.as_str()),
            "founder index {founder_idx} ({founder_ss58:?}) must write claim first: {writes:?}"
        );
        assert_eq!(
            writes.get(2).map(String::as_str),
            Some(key_check_key(TEAM, 1).as_str()),
            "key check must follow claim before member wraps: {writes:?}"
        );
        assert!(
            blob.non_probe_deletes_recorded().is_empty(),
            "rotate_key must never delete any wrap or keycheck"
        );
    }
    Ok(())
}

/// A concurrent `provision` running right after the founder's claim writes a
/// member's wrap of the same key; the rotation succeeds, counts the kept wrap
/// in `RotationOutcome.wrapped`, deletes nothing, and every participant opens
/// the exact same key in fresh stores.
#[tokio::test]
async fn concurrent_provision_after_claim_succeeds_and_everyone_opens_same_key() -> TestResult {
    let participants = sorted_three_participants()?;
    // The founder sorts first, so its wrap is also first in address order.
    let (founder_seed, founder_ss58, founder_id) = &participants[0];
    let (alice_seed, alice_ss58, alice_id) = &participants[1];
    let (bob_seed, bob_ss58, bob_id) = &participants[2];
    let roster = BTreeSet::from([founder_ss58.clone(), alice_ss58.clone(), bob_ss58.clone()]);

    let blob = Arc::new(RecordingRotationBlob::new(false));
    let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
    publish_keys_direct(
        &blob,
        &[
            (*founder_seed, founder_id),
            (*alice_seed, alice_id),
            (*bob_seed, bob_id),
        ],
    )
    .await?;
    let founder = store_over(Arc::clone(&as_dyn), *founder_seed)?
        .with_pinned_founder(Some(founder_ss58.clone()));
    founder.publish_membership(roster.clone()).await?;
    blob.clear_ops();

    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let claim_key = wrapped_key_key(TEAM, 1, founder_ss58.as_str());
    blob.configure(|s| {
        s.claim_key = Some(claim_key);
        s.pause_after_claim = Some((Arc::clone(&entered), Arc::clone(&resume)));
    });

    let rotate_handle = tokio::spawn({
        let founder = Arc::new(founder);
        async move { founder.rotate_key(0).await }
    });

    entered.notified().await;
    // Concurrent provision in a fresh founder store opens the claimed epoch-1
    // key from the founder's wrap and writes the members' wraps.
    let provisioner = store_over(Arc::clone(&as_dyn), *founder_seed)?
        .with_pinned_founder(Some(founder_ss58.clone()));
    assert_eq!(provisioner.bootstrap_epoch_keys(founder_id, &[1]).await?, 1);
    let filled = provisioner.provision_members().await?;
    assert!(
        filled.written.contains(&(1, alice_ss58.clone()))
            && filled.written.contains(&(1, bob_ss58.clone())),
        "concurrent provision wrote members' wraps: {filled:?}"
    );
    resume.notify_one();

    let outcome = rotate_handle.await??;
    assert_eq!(outcome.new_epoch, 1);
    assert_eq!(outcome.wrapped, roster);
    assert!(blob.non_probe_deletes_recorded().is_empty());

    let fresh_founder = store_over(Arc::clone(&as_dyn), *founder_seed)?
        .with_pinned_founder(Some(founder_ss58.clone()));
    let fresh_a = store_over(Arc::clone(&as_dyn), *alice_seed)?
        .with_pinned_founder(Some(founder_ss58.clone()));
    let fresh_b = store_over(as_dyn, *bob_seed)?.with_pinned_founder(Some(founder_ss58.clone()));
    let k_f = fresh_founder.open_epoch_key(founder_id, 1).await?;
    let k_a = fresh_a.open_epoch_key(alice_id, 1).await?;
    let k_b = fresh_b.open_epoch_key(bob_id, 1).await?;
    assert_eq!(k_f.expose_bytes(), k_a.expose_bytes());
    assert_eq!(k_f.expose_bytes(), k_b.expose_bytes());
    Ok(())
}

async fn run_one_claim_case(
    ignore_create_only: bool,
    label: &str,
    write_mode: ClaimWriteMode,
    readback_mode: ClaimReadBackMode,
) -> TestResult {
    let founder_id = identity_for_seed(SOLO_SEED)?;
    let member_id = identity_for_seed(OTHER_SEED)?;
    let founder_ss58 = founder_id.ss58.clone();
    let member_ss58 = member_id.ss58.clone();
    let roster = BTreeSet::from([founder_ss58.clone(), member_ss58.clone()]);
    let claim_key = wrapped_key_key(TEAM, 1, founder_ss58.as_str());
    let member_key = wrapped_key_key(TEAM, 1, member_ss58.as_str());

    let blob = Arc::new(RecordingRotationBlob::new(ignore_create_only));
    let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
    publish_keys_direct(&blob, &[(SOLO_SEED, &founder_id), (OTHER_SEED, &member_id)]).await?;
    let founder = store_over(as_dyn, SOLO_SEED)?.with_pinned_founder(Some(founder_ss58));
    founder.publish_membership(roster.clone()).await?;
    blob.clear_ops();
    blob.configure(|s| {
        s.claim_key = Some(claim_key);
        s.claim_write_mode = write_mode;
        s.claim_readback_mode = readback_mode;
    });

    let result = founder.rotate_key(0).await;
    let writes = blob.non_probe_writes_recorded();
    assert!(
        blob.non_probe_deletes_recorded().is_empty(),
        "{label} (ignore={ignore_create_only}): must never delete"
    );

    match label {
        "created" | "already_exists_same" | "error_after_stored" => {
            let outcome = result?;
            assert_eq!(outcome.new_epoch, 1, "{label}");
            assert_eq!(outcome.wrapped, roster, "{label}");
            assert_eq!(founder.current_epoch(), 1, "{label}");
            assert!(founder.key_for_epoch(1).is_ok(), "{label}");
        }
        // WS-C: the rotation's own manifest link already records epoch 1, so
        // an object in the founder's slot that no reader accepts (these
        // bytes are not a wrap) is replaced, or, read back right after the
        // claim landed, does not stop it; the claim holds.
        "already_exists_other" | "error_other_bytes" | "readback_differs_after_created" => {
            let outcome = result?;
            assert_eq!(outcome.new_epoch, 1, "{label}");
            assert_eq!(outcome.wrapped, roster, "{label}");
            assert!(writes.contains(&member_key), "{label}: member wrap");
            assert_eq!(founder.current_epoch(), 1, "{label}");
        }
        _ => {
            assert!(
                matches!(result, Err(MemError::RotationClaimUnknown { epoch: 1, .. })),
                "{label} (ignore={ignore_create_only}): got {result:?}"
            );
            assert!(!writes.contains(&member_key), "{label}: no member wrap");
            assert_eq!(founder.current_epoch(), 0, "{label}");
            assert!(founder.key_for_epoch(1).is_err(), "{label}");
        }
    }
    Ok(())
}

/// Every claim outcome on both enforced and non-enforced create-only gateways:
/// no member wrap is written unless the claim succeeded, nothing is deleted,
/// and once the claim succeeds the ring and write epoch advance even when the
/// next step fails.
#[tokio::test]
async fn claim_outcomes_on_both_gateway_kinds_gate_member_wraps_and_ring_commit() -> TestResult {
    const CASES: [(&str, ClaimWriteMode, ClaimReadBackMode); 11] = [
        ("created", ClaimWriteMode::Normal, ClaimReadBackMode::Normal),
        (
            "already_exists_same",
            ClaimWriteMode::AlreadyExistsSameBytes,
            ClaimReadBackMode::Normal,
        ),
        (
            "already_exists_other",
            ClaimWriteMode::AlreadyExistsOtherBytes,
            ClaimReadBackMode::Normal,
        ),
        (
            "error_after_stored",
            ClaimWriteMode::ErrorAfterStored,
            ClaimReadBackMode::Normal,
        ),
        (
            "error_not_stored",
            ClaimWriteMode::ErrorNotStored,
            ClaimReadBackMode::Normal,
        ),
        (
            "error_other_bytes",
            ClaimWriteMode::ErrorWithOtherBytes,
            ClaimReadBackMode::Normal,
        ),
        (
            "readback_fails_after_created",
            ClaimWriteMode::Normal,
            ClaimReadBackMode::FailRead,
        ),
        (
            "readback_fails_after_error",
            ClaimWriteMode::ErrorNotStored,
            ClaimReadBackMode::FailRead,
        ),
        (
            "readback_missing_after_created",
            ClaimWriteMode::Normal,
            ClaimReadBackMode::Missing,
        ),
        (
            "readback_differs_after_created",
            ClaimWriteMode::Normal,
            ClaimReadBackMode::DifferentBytes,
        ),
        (
            "readback_missing_after_already_exists",
            ClaimWriteMode::AlreadyExistsOtherBytes,
            ClaimReadBackMode::Missing,
        ),
    ];
    for ignore_create_only in [false, true] {
        for (label, write_mode, readback_mode) in CASES {
            run_one_claim_case(ignore_create_only, label, write_mode, readback_mode).await?;
        }
    }

    let (_, _, founder_ss58, member_ss58) = setup_two_member_rotation(true).await?;
    let claim_key = wrapped_key_key(TEAM, 1, founder_ss58.as_str());
    let member_key = wrapped_key_key(TEAM, 1, member_ss58.as_str());

    // When claim succeeds and the very next member write fails, the ring and
    // write epoch are ALREADY updated on both gateway kinds.
    for ignore_create_only in [false, true] {
        let (blob, founder, _, _) = setup_two_member_rotation(ignore_create_only).await?;
        blob.configure(|s| {
            s.claim_key = Some(claim_key.clone());
            s.fail_write_key = Some(member_key.clone());
        });
        assert!(matches!(
            founder.rotate_key(0).await,
            Err(MemError::RotationPartlyDistributed {
                epoch: 1,
                reason: RotationIncompleteReason::DistributionFailed,
                ..
            })
        ));
        assert_eq!(founder.current_epoch(), 1);
        assert!(founder.key_for_epoch(1).is_ok());
    }
    Ok(())
}

/// WS-C: a rotation's manifest link names its epoch before the claim, so a
/// bucket writer (a removed member whose sub-token is not yet revoked, say)
/// can fill the founder's claim slot of that epoch after it is chosen. Such
/// an object is not a wrap any reader accepts as the founder's, so the claim
/// replaces it and the rotation completes, on both gateway kinds: the
/// removal's rotation cannot be blocked by its target. Covers junk bytes and
/// a well-formed wrap of the epoch the member signed itself.
#[tokio::test]
async fn a_bucket_writer_cannot_block_a_rotation_by_filling_its_announced_claim_slot() -> TestResult
{
    let f_id = identity_for_seed(SOLO_SEED)?;
    let m_id = identity_for_seed(OTHER_SEED)?;
    let member_signer = Sr25519Signer::from_seed_with_prefix(&OTHER_SEED, NetworkPrefix::HIPPIUS)?;
    let forged = serde_json::to_vec(&crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes([0x5a; 32]),
        &f_id.ss58,
        &f_id.x25519_public(),
        Some(&f_id.mlkem768_public()),
        1,
        &member_signer,
    )?)?;
    for ignore_create_only in [false, true] {
        for planted in [b"sniped-claim-slot".to_vec(), forged.clone()] {
            let (blob, founder, founder_ss58, _) =
                setup_two_member_rotation(ignore_create_only).await?;
            let claim_key = wrapped_key_key(TEAM, 1, founder_ss58.as_str());
            // List 2 is the second strict check: epoch 1 is already chosen.
            blob.configure(|s| {
                s.inject_before_manifest_list = Some((2, claim_key.clone(), planted.clone()));
            });
            let outcome = founder.rotate_key(0).await?;
            assert_eq!(outcome.new_epoch, 1, "ignore={ignore_create_only}");
            assert_eq!(founder.current_epoch(), 1);
            let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
            assert_ne!(as_dyn.get(&claim_key).await?, planted);
            let member = store_over(Arc::clone(&as_dyn), OTHER_SEED)?;
            assert_eq!(
                member.open_epoch_key(&m_id, 1).await?.expose_bytes(),
                founder.key_for_epoch(1)?.expose_bytes()
            );
            let live = founder.current_manifest().await?.ok_or("published")?;
            assert_eq!(
                live.epoch_introduced_version(1),
                crate::EpochIntroduced::At(live.version)
            );
        }
    }
    Ok(())
}

/// WS-C: without an admin lock on a gateway that does not enforce create-only
/// writes, two founder machines can both find the rotation's manifest slot
/// empty and both write it. Here the other machine's link lands right after
/// this one's: the read-back finds bytes other than its own, so this machine
/// stops with `RosterConflict` before writing any key material, and the
/// bucket keeps the other machine's link. Exactly one machine proceeds.
#[tokio::test]
async fn a_rotation_link_overwritten_before_its_read_back_writes_no_key() -> TestResult {
    let f_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let (blob, founder, founder_ss58, member_ss58) = setup_two_member_rotation(true).await?;
    let other_link = super::successor_carrying(
        blob.as_ref(),
        TEAM,
        0,
        &f_signer,
        BTreeSet::from([founder_ss58, member_ss58]),
        1,
        None,
    )
    .await?;
    let other_bytes = serde_json::to_vec(&other_link)?;
    blob.configure(|s| {
        s.overwrite_after_put = Some((manifest_key(TEAM, 1), other_bytes.clone()));
    });
    let raced = founder.rotate_key(0).await;
    assert!(
        matches!(raced, Err(MemError::RosterConflict { .. })),
        "{raced:?}"
    );
    let writes = blob.non_probe_writes_recorded();
    assert!(
        writes.iter().all(|key| !key.contains("/_keys/")),
        "{writes:?}"
    );
    assert_eq!(founder.current_epoch(), 0);
    let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
    assert_eq!(as_dyn.get(&manifest_key(TEAM, 1)).await?, other_bytes);
    Ok(())
}

/// A wrap readers accept as the founder's (`SOLO_SEED`) wrap of `epoch`, of a
/// key no rotation here mints: another founder machine's claim.
fn founder_wrap_of_another_key(epoch: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let f_id = identity_for_seed(SOLO_SEED)?;
    let f_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    Ok(serde_json::to_vec(&crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes([0x5b; 32]),
        &f_id.ss58,
        &f_id.x25519_public(),
        Some(&f_id.mlkem768_public()),
        epoch,
        &f_signer,
    )?)?)
}

/// WS-C: a writer that plants junk in the founder's claim slot after the
/// epoch is chosen and writes it again right after the claim replaces it
/// cannot stop the rotation, on either gateway kind. The claim holds (the
/// link is the claim), members are wrapped, and the end of the rotation puts
/// the founder's wrap back, so a founder process started later opens the
/// epoch.
#[tokio::test]
async fn a_writer_rewriting_the_claim_slot_after_the_replacing_put_cannot_stop_the_rotation()
-> TestResult {
    let f_id = identity_for_seed(SOLO_SEED)?;
    let m_id = identity_for_seed(OTHER_SEED)?;
    for ignore_create_only in [false, true] {
        let (blob, founder, founder_ss58, member_ss58) =
            setup_two_member_rotation(ignore_create_only).await?;
        let claim_key = wrapped_key_key(TEAM, 1, founder_ss58.as_str());
        blob.configure(|s| {
            s.inject_before_manifest_list = Some((2, claim_key.clone(), b"junk-1".to_vec()));
            s.rewrite_after_writes = Some((claim_key.clone(), b"junk-2".to_vec(), 1));
        });
        let outcome = founder.rotate_key(0).await?;
        assert_eq!(outcome.new_epoch, 1, "ignore={ignore_create_only}");
        assert_eq!(
            outcome.wrapped,
            BTreeSet::from([founder_ss58.clone(), member_ss58.clone()])
        );
        let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
        let key = founder.key_for_epoch(1)?;
        let fresh_founder = store_over(Arc::clone(&as_dyn), SOLO_SEED)?;
        assert_eq!(
            fresh_founder.open_epoch_key(&f_id, 1).await?.expose_bytes(),
            key.expose_bytes()
        );
        let member = store_over(Arc::clone(&as_dyn), OTHER_SEED)?;
        assert_eq!(
            member.open_epoch_key(&m_id, 1).await?.expose_bytes(),
            key.expose_bytes()
        );
    }
    Ok(())
}

/// WS-C: junk (or no object) in the founder's slot after the claim is put
/// back from the key in memory at the end of the rotation, so a founder
/// process started later opens the epoch. A writer that keeps replacing it
/// ends the rotation with `FounderWrapTampered`: the epoch is active, members
/// listed as wrapped hold it, the founder is listed missing, and the error
/// says what to run. Both gateway kinds.
#[tokio::test]
async fn junk_in_the_founder_slot_after_the_claim_is_repaired_from_the_key_in_memory() -> TestResult
{
    let f_id = identity_for_seed(SOLO_SEED)?;
    let m_id = identity_for_seed(OTHER_SEED)?;
    for ignore_create_only in [false, true] {
        for mode in [
            PostDistClaimMode::ReplaceBytes,
            PostDistClaimMode::DeleteSlot,
        ] {
            let (blob, founder, founder_ss58, _) =
                setup_two_member_rotation(ignore_create_only).await?;
            blob.configure(|s| {
                s.claim_key = Some(wrapped_key_key(TEAM, 1, founder_ss58.as_str()));
                s.post_dist_claim_mode = mode;
            });
            assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);
            let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
            let fresh_founder = store_over(Arc::clone(&as_dyn), SOLO_SEED)?;
            assert_eq!(
                fresh_founder.open_epoch_key(&f_id, 1).await?.expose_bytes(),
                founder.key_for_epoch(1)?.expose_bytes()
            );
        }

        let (blob, founder, founder_ss58, member_ss58) =
            setup_two_member_rotation(ignore_create_only).await?;
        let claim_key = wrapped_key_key(TEAM, 1, founder_ss58.as_str());
        blob.configure(|s| {
            s.claim_key = Some(claim_key.clone());
            s.post_dist_claim_mode = PostDistClaimMode::ReplaceBytes;
            s.rewrite_after_writes = Some((claim_key.clone(), b"junk".to_vec(), usize::MAX));
        });
        let result = founder.rotate_key(0).await;
        assert!(
            matches!(
                &result,
                Err(MemError::RotationPartlyDistributed {
                    epoch: 1,
                    reason: RotationIncompleteReason::FounderWrapTampered,
                    wrapped,
                    missing,
                    ..
                }) if wrapped == &BTreeSet::from([member_ss58.clone()])
                    && missing == &BTreeSet::from([founder_ss58.clone()])
            ),
            "ignore={ignore_create_only}: {result:?}"
        );
        let text = result.err().map(|err| err.to_string()).unwrap_or_default();
        assert!(
            text.contains("removal IS effective") && text.contains("Revoke"),
            "{text}"
        );
        assert_eq!(founder.current_epoch(), 1);
        let member = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, OTHER_SEED)?;
        assert_eq!(
            member.open_epoch_key(&m_id, 1).await?.expose_bytes(),
            founder.key_for_epoch(1)?.expose_bytes()
        );
    }
    Ok(())
}

/// WS-C: a wrap in the claim slot that a reader WOULD accept as the
/// founder's (another of the founder's machines claimed the same recorded
/// epoch with another key) is never overwritten, which would split the
/// epoch's key: the claim stops with `EpochTaken` and writes nothing under
/// `_keys/`. The other machine's key stays the epoch's; this machine's rerun
/// mints above it, under its own link, on both gateway kinds.
#[tokio::test]
async fn an_accepted_founder_wrap_in_the_claim_slot_is_kept_and_the_rerun_mints_above() -> TestResult
{
    let f_id = identity_for_seed(SOLO_SEED)?;
    let f_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let other_machine = serde_json::to_vec(&crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes([0x5b; 32]),
        &f_id.ss58,
        &f_id.x25519_public(),
        Some(&f_id.mlkem768_public()),
        1,
        &f_signer,
    )?)?;
    for ignore_create_only in [false, true] {
        let (blob, founder, founder_ss58, _) =
            setup_two_member_rotation(ignore_create_only).await?;
        let claim_key = wrapped_key_key(TEAM, 1, founder_ss58.as_str());
        blob.configure(|s| {
            s.inject_before_manifest_list = Some((2, claim_key.clone(), other_machine.clone()));
        });
        let result = founder.rotate_key(0).await;
        assert!(
            matches!(result, Err(MemError::EpochTaken { epoch: 1, .. })),
            "ignore={ignore_create_only}: {result:?}"
        );
        let writes = blob.non_probe_writes_recorded();
        assert!(
            writes
                .iter()
                .all(|key| !key.contains("/_keys/") || *key == claim_key),
            "{writes:?}"
        );
        let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
        assert_eq!(as_dyn.get(&claim_key).await?, other_machine);
        assert_eq!(founder.current_epoch(), 0);
        assert_eq!(founder.rotate_key(0).await?.new_epoch, 2);
    }
    Ok(())
}

async fn assert_member_epoch_one_state(
    store: &MemoryStore,
    identity: &Identity,
    expected_key: &SecretKey,
    should_have_wrap: bool,
) -> TestResult {
    if should_have_wrap {
        assert_eq!(
            store.open_epoch_key(identity, 1).await?.expose_bytes(),
            expected_key.expose_bytes()
        );
    } else {
        assert!(matches!(
            store.open_epoch_key(identity, 1).await,
            Err(MemError::NotFound { .. })
        ));
        assert!(matches!(
            store.remember(sample_input()).await,
            Err(MemError::EpochSuperseded {
                epoch: 0,
                newest: 1,
                ..
            })
        ));
    }
    Ok(())
}

/// Run one stop-point check: stop all key writes from `stop_from` onward (2 =
/// after claim, 3 = after key check, 4 = after member A wrap, 5 = complete;
/// the rotation's own manifest, published before them, always lands), check
/// what each participant opens, confirm unwrapped members fail with
/// `EpochSuperseded`, and verify a new guarded `provision_members` finishes.
async fn assert_stop_point_and_provision_recovery(
    participants: &[([u8; 32], Ss58, Identity); 3],
    stop_from: usize,
) -> TestResult {
    let (f_seed, f_ss58, f_id) = &participants[0];
    let (a_seed, a_ss58, a_id) = &participants[1];
    let (b_seed, b_ss58, b_id) = &participants[2];
    let roster = BTreeSet::from([f_ss58.clone(), a_ss58.clone(), b_ss58.clone()]);

    let state_dir = tempfile::tempdir()?;
    let blob = Arc::new(RecordingRotationBlob::new(false));
    let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
    publish_keys_direct(&blob, &[(*f_seed, f_id), (*a_seed, a_id), (*b_seed, b_id)]).await?;

    let founder = store_over(Arc::clone(&as_dyn), *f_seed)?
        .with_pinned_founder(Some(f_ss58.clone()))
        .with_confirmed_roster(ConfirmedRosterConfig::in_state_dir(
            state_dir.path().to_path_buf(),
        ));
    founder.publish_membership(roster).await?;
    blob.clear_ops();
    blob.configure(|s| {
        s.claim_key = Some(wrapped_key_key(TEAM, 1, f_ss58.as_str()));
        // Write 1 is the rotation's manifest.
        s.stop_from_non_probe_write_n = Some(stop_from + 1);
    });

    let outcome = founder.rotate_key(0).await;
    if stop_from == 5 {
        assert_eq!(outcome?.new_epoch, 1);
    } else {
        assert!(matches!(
            outcome,
            Err(MemError::RotationPartlyDistributed { epoch: 1, .. })
        ));
    }
    assert_eq!(founder.current_epoch(), 1);

    let key_f = store_over(Arc::clone(&as_dyn), *f_seed)?
        .with_pinned_founder(Some(f_ss58.clone()))
        .open_epoch_key(f_id, 1)
        .await?;
    let fresh_a =
        store_over(Arc::clone(&as_dyn), *a_seed)?.with_pinned_founder(Some(f_ss58.clone()));
    let fresh_b =
        store_over(Arc::clone(&as_dyn), *b_seed)?.with_pinned_founder(Some(f_ss58.clone()));
    assert_member_epoch_one_state(&fresh_a, a_id, &key_f, stop_from > 3).await?;
    assert_member_epoch_one_state(&fresh_b, b_id, &key_f, stop_from > 4).await?;

    blob.configure(|s| s.stop_from_non_probe_write_n = None);
    let new_founder = store_over(as_dyn, *f_seed)?
        .with_pinned_founder(Some(f_ss58.clone()))
        .with_confirmed_roster(ConfirmedRosterConfig::in_state_dir(
            state_dir.path().to_path_buf(),
        ));
    let epochs = new_founder.wrapped_epochs().await?;
    assert_eq!(epochs, [1]);
    assert_eq!(new_founder.bootstrap_epoch_keys(f_id, &epochs).await?, 1);
    new_founder.provision_members().await?;

    assert_member_epoch_one_state(&fresh_a, a_id, &key_f, true).await?;
    assert_member_epoch_one_state(&fresh_b, b_id, &key_f, true).await?;
    // WS-C: the epoch members use is recorded by the rotation's own link,
    // published before the stop; finishing distribution records nothing.
    let live = new_founder.current_manifest().await?.ok_or("published")?;
    assert_eq!(live.version, 1);
    assert_eq!(
        live.epoch_introduced_version(1),
        crate::EpochIntroduced::At(1)
    );
    Ok(())
}

/// Stopping after every write (claim, key check, 1st member wrap, 2nd member
/// wrap) leaves the founder able to open epoch 1, blocks unwrapped members from
/// writing under epoch 0 (`EpochSuperseded`), and lets a new guarded
/// `provision_members` process finish distributing epoch 1.
#[tokio::test]
async fn stop_after_every_write_blocks_unwrapped_members_and_new_provision_finishes_with_guard()
-> TestResult {
    let participants = sorted_three_participants()?;
    for stop_from in [2_usize, 3, 4, 5] {
        assert_stop_point_and_provision_recovery(&participants, stop_from).await?;
    }
    Ok(())
}

/// Distribution failures report the exact `wrapped` and `missing` sets
/// (including authorized members without a member key), keep already-accepted
/// member wraps, and replace unaccepted member slot bytes.
#[tokio::test]
async fn distribution_failures_report_exact_wrapped_and_missing_and_handle_existing_member_slots()
-> TestResult {
    let mut seeds = Vec::with_capacity(5);
    for byte in [81_u8, 82, 83, 84, 85] {
        let id = identity_for_seed([byte; 32])?;
        seeds.push(([byte; 32], id.ss58.clone(), id));
    }
    seeds.sort_by(|a, b| a.1.as_str().cmp(b.1.as_str()));
    let (f_seed, f_ss58, f_id) = &seeds[0];
    let (a_seed, a_ss58, a_id) = &seeds[1];
    let (b_seed, b_ss58, b_id) = &seeds[2];
    let (c_seed, c_ss58, c_id) = &seeds[3];
    let (_, d_ss58, _) = &seeds[4]; // authorized in manifest, never joined
    let roster: BTreeSet<Ss58> = seeds.iter().map(|(_, s, _)| s.clone()).collect();

    let blob = Arc::new(RecordingRotationBlob::new(false));
    let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
    publish_keys_direct(
        &blob,
        &[
            (*f_seed, f_id),
            (*a_seed, a_id),
            (*b_seed, b_id),
            (*c_seed, c_id),
        ],
    )
    .await?;
    let founder = Arc::new(
        store_over(Arc::clone(&as_dyn), *f_seed)?.with_pinned_founder(Some(f_ss58.clone())),
    );
    founder.publish_membership(roster).await?;

    let f_signer = Sr25519Signer::from_seed_with_prefix(f_seed, NetworkPrefix::HIPPIUS)?;
    // Sealed to both of A's committed keys: a classical-only wrap to a member
    // committed to an ML-KEM key is one `provision` upgrades (WS-C).
    let a_mlkem = a_id.mlkem768_public();
    let accepted_a_bytes = serde_json::to_vec(&crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes([99_u8; 32]),
        a_ss58,
        &a_id.x25519_public(),
        Some(&a_mlkem),
        1,
        &f_signer,
    )?)?;
    let a_slot = wrapped_key_key(TEAM, 1, a_ss58.as_str());
    let b_slot = wrapped_key_key(TEAM, 1, b_ss58.as_str());
    let c_slot = wrapped_key_key(TEAM, 1, c_ss58.as_str());

    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    blob.configure(|s| {
        s.claim_key = Some(wrapped_key_key(TEAM, 1, f_ss58.as_str()));
        s.pause_after_claim = Some((Arc::clone(&entered), Arc::clone(&resume)));
        s.fail_write_key = Some(c_slot);
    });
    let handle = tokio::spawn({
        let founder = Arc::clone(&founder);
        async move { founder.rotate_key(0).await }
    });
    entered.notified().await;
    blob.put_direct(&a_slot, accepted_a_bytes.clone()).await?;
    blob.put_direct(&b_slot, b"not-a-valid-wrap".to_vec())
        .await?;
    resume.notify_one();

    let Err(MemError::RotationPartlyDistributed {
        epoch: 1,
        reason: RotationIncompleteReason::DistributionFailed,
        wrapped,
        missing,
        source,
        ..
    }) = handle.await?
    else {
        return Err("expected RotationPartlyDistributed(DistributionFailed)".into());
    };
    assert_eq!(
        wrapped,
        BTreeSet::from([f_ss58.clone(), a_ss58.clone(), b_ss58.clone()])
    );
    assert_eq!(missing, BTreeSet::from([c_ss58.clone(), d_ss58.clone()]));
    assert!(matches!(*source, MemError::Storage(_)));
    assert_eq!(blob.inner.get(&a_slot).await?, accepted_a_bytes);
    assert_ne!(blob.inner.get(&b_slot).await?, b"not-a-valid-wrap".to_vec());
    let fresh_b = store_over(as_dyn, *b_seed)?.with_pinned_founder(Some(f_ss58.clone()));
    assert_eq!(
        fresh_b.open_epoch_key(b_id, 1).await?.expose_bytes(),
        founder.key_for_epoch(1)?.expose_bytes()
    );
    Ok(())
}

async fn setup_two_member_rotation(
    ignore_create_only: bool,
) -> Result<(Arc<RecordingRotationBlob>, MemoryStore, Ss58, Ss58), Box<dyn std::error::Error>> {
    let f_id = identity_for_seed(SOLO_SEED)?;
    let m_id = identity_for_seed(OTHER_SEED)?;
    let f_ss58 = f_id.ss58.clone();
    let m_ss58 = m_id.ss58.clone();
    let blob = Arc::new(RecordingRotationBlob::new(ignore_create_only));
    let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
    publish_keys_direct(&blob, &[(SOLO_SEED, &f_id), (OTHER_SEED, &m_id)]).await?;
    let founder = store_over(as_dyn, SOLO_SEED)?.with_pinned_founder(Some(f_ss58.clone()));
    founder
        .publish_membership(BTreeSet::from([f_ss58.clone(), m_ss58.clone()]))
        .await?;
    blob.clear_ops();
    Ok((blob, founder, f_ss58, m_ss58))
}

/// WS-C crash order of a rotation on a format-3 team: its manifest link is
/// published before any key write.
///
/// - The publish fails: nothing is written, and the rerun mints the same
///   epoch, recorded at its own link.
/// - The link landed and the claim never did: the record lists an epoch no
///   key exists for. The rerun mints above it (never re-using that number, so
///   no later link records it again), and its own link records the epoch
///   members use.
#[tokio::test]
async fn a_rotation_crash_before_or_after_its_manifest_link_converges_on_rerun() -> TestResult {
    let m_id = identity_for_seed(OTHER_SEED)?;

    // Crash 1: the manifest publish fails.
    let (blob, founder, _, _) = setup_two_member_rotation(false).await?;
    blob.configure(|s| s.fail_write_key = Some(manifest_key(TEAM, 1)));
    assert!(founder.rotate_key(0).await.is_err());
    assert_eq!(blob.non_probe_writes_recorded(), [manifest_key(TEAM, 1)]);
    assert_eq!(founder.current_epoch(), 0);
    assert_eq!(
        founder
            .current_manifest()
            .await?
            .ok_or("published")?
            .version,
        0
    );
    blob.configure(|s| s.fail_write_key = None);
    assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);
    let live = founder.current_manifest().await?.ok_or("published")?;
    assert_eq!(live.version, 1);
    assert_eq!(
        live.epoch_introduced_version(1),
        crate::EpochIntroduced::At(1)
    );

    // Crash 2: the link landed, the claim (write 2) never did.
    let (blob, founder, _, m_ss58) = setup_two_member_rotation(false).await?;
    blob.configure(|s| s.stop_from_non_probe_write_n = Some(2));
    assert!(founder.rotate_key(0).await.is_err());
    let writes = blob.non_probe_writes_recorded();
    assert_eq!(writes.first(), Some(&manifest_key(TEAM, 1)), "{writes:?}");
    assert!(
        blob.inner
            .list(&format!("{TEAM}/_keys/00000000000000000001/"))
            .await?
            .is_empty()
    );
    assert_eq!(founder.current_epoch(), 0);
    let hole = founder.current_manifest().await?.ok_or("published")?;
    assert_eq!(hole.version, 1);
    assert_eq!(
        hole.epoch_introduced_version(1),
        crate::EpochIntroduced::At(1)
    );

    blob.configure(|s| s.stop_from_non_probe_write_n = None);
    // A fresh founder process converges the same way.
    let rerun = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, SOLO_SEED)?
        .with_pinned_founder(Some(hole.founder.clone()));
    assert_eq!(rerun.rotate_key(0).await?.new_epoch, 2);
    let live = rerun.current_manifest().await?.ok_or("published")?;
    assert_eq!(live.version, 2);
    assert_eq!(
        live.epoch_introduced_version(2),
        crate::EpochIntroduced::At(2)
    );
    assert_eq!(
        live.epoch_introduced_version(1),
        crate::EpochIntroduced::At(1)
    );
    let member = store_over(Arc::clone(&blob) as Arc<dyn BlobStore>, OTHER_SEED)?
        .with_pinned_founder(Some(hole.founder.clone()));
    assert_eq!(member.wrapped_epochs().await?, [2]);
    assert_eq!(
        member.open_epoch_key(&m_id, 2).await?.expose_bytes(),
        rerun.key_for_epoch(2)?.expose_bytes()
    );
    assert!(live.members.contains(&m_ss58));
    Ok(())
}

/// Post-distribution founder-slot conflicts (replaced by another founder
/// wrap, unreadable), key check belonging to another key before any member
/// wrap is written, and a conflict occurring together with a distribution
/// failure (conflict wins and keeps the distribution error). WS-C: junk or a
/// missing object in the founder's slot is repaired instead (see
/// `junk_in_the_founder_slot_after_the_claim_is_repaired_from_the_key_in_memory`).
#[tokio::test]
async fn post_distribution_founder_slot_conflicts_keycheck_refused_and_combined_failure()
-> TestResult {
    let other_founder_wrap = founder_wrap_of_another_key(1)?;
    // 1. Founder slot replaced after distribution by another founder wrap.
    let (blob, founder, f_ss58, _) = setup_two_member_rotation(false).await?;
    blob.configure(|s| {
        s.claim_key = Some(wrapped_key_key(TEAM, 1, f_ss58.as_str()));
        s.post_dist_claim_mode = PostDistClaimMode::ReplaceBytes;
        s.post_dist_replacement = Some(other_founder_wrap.clone());
    });
    assert!(matches!(
        founder.rotate_key(0).await,
        Err(MemError::RotationConflict {
            epoch: 1,
            reason: RotationConflictReason::FounderWrapChanged,
            distribution_error: None,
            ..
        })
    ));

    // 3. Founder slot unreadable after distribution: partly-finished, not success.
    let (blob, founder, f_ss58, _) = setup_two_member_rotation(false).await?;
    blob.configure(|s| {
        s.claim_key = Some(wrapped_key_key(TEAM, 1, f_ss58.as_str()));
        s.post_dist_claim_mode = PostDistClaimMode::FailRead;
    });
    assert!(matches!(
        founder.rotate_key(0).await,
        Err(MemError::RotationPartlyDistributed {
            epoch: 1,
            reason: RotationIncompleteReason::FounderVerificationFailed,
            ..
        })
    ));

    // 4. Key check from another key (Refused): conflict BEFORE any member wrap.
    let (blob, founder, f_ss58, m_ss58) = setup_two_member_rotation(false).await?;
    let other_check = format!(
        "{{\"version\":1,\"team\":\"{TEAM}\",\"epoch\":1,\"check\":\"{}\"}}",
        "00".repeat(32)
    );
    blob.configure(|s| {
        s.claim_key = Some(wrapped_key_key(TEAM, 1, f_ss58.as_str()));
        s.inject_on_keycheck_get = Some((key_check_key(TEAM, 1), other_check.into_bytes()));
    });
    assert!(matches!(
        founder.rotate_key(0).await,
        Err(MemError::RotationConflict {
            epoch: 1,
            reason: RotationConflictReason::KeyCheckRefused,
            ref wrapped,
            ref missing,
            distribution_error: None,
            ..
        }) if wrapped == &BTreeSet::from([f_ss58.clone()])
            && missing == &BTreeSet::from([m_ss58.clone()])
    ));
    assert!(
        !blob
            .non_probe_writes_recorded()
            .contains(&wrapped_key_key(TEAM, 1, m_ss58.as_str()))
    );

    // 5. Conflict AND distribution failure together: conflict wins & keeps error.
    let (blob, founder, f_ss58, m_ss58) = setup_two_member_rotation(false).await?;
    blob.configure(|s| {
        s.claim_key = Some(wrapped_key_key(TEAM, 1, f_ss58.as_str()));
        s.fail_write_key = Some(wrapped_key_key(TEAM, 1, m_ss58.as_str()));
        s.post_dist_claim_mode = PostDistClaimMode::ReplaceBytes;
        s.post_dist_replacement = Some(other_founder_wrap.clone());
    });
    assert!(matches!(
        founder.rotate_key(0).await,
        Err(MemError::RotationConflict {
            epoch: 1,
            reason: RotationConflictReason::FounderWrapChanged,
            distribution_error: Some(ref inner),
            ..
        }) if matches!(**inner, MemError::Storage(_))
    ));
    Ok(())
}

/// Two concurrent rotations on one format-3 team with different member-key
/// sets (two founder machines): each publishes its own manifest link before
/// any key write, so they race for one manifest version. On a gateway
/// enforcing create-only writes the loser's link is refused and it writes
/// nothing under `_keys/` (`RosterConflict`); the chain is the winner's, and
/// its link records the epoch everyone opens. On a non-enforcing gateway, a
/// replaced claim is detected as `RotationConflict`.
#[tokio::test]
async fn two_rotations_with_different_member_sets_on_enforced_and_non_enforced_gateways()
-> TestResult {
    let participants = sorted_three_participants()?;
    let (f_seed, f_ss58, f_id) = &participants[0];
    let (a_seed, a_ss58, a_id) = &participants[1];
    let (b_seed, b_ss58, b_id) = &participants[2];
    let roster = BTreeSet::from([f_ss58.clone(), a_ss58.clone(), b_ss58.clone()]);

    // Enforced create-only gateway: rotation 1 prepares epoch 1 with {F, A}
    // and pauses right BEFORE writing its manifest link (version 1).
    // Meanwhile member B joins and rotation 2 runs with {F, A, B}: it
    // publishes version 1, claims epoch 1, and finishes. When rotation 1
    // resumes, its link is refused and it writes no key material.
    let blob = Arc::new(RecordingRotationBlob::new(false));
    let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
    publish_keys_direct(&blob, &[(*f_seed, f_id), (*a_seed, a_id)]).await?;
    let founder1 = Arc::new(
        store_over(Arc::clone(&as_dyn), *f_seed)?.with_pinned_founder(Some(f_ss58.clone())),
    );
    founder1.publish_membership(roster.clone()).await?;
    blob.clear_ops();

    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let link_key = manifest_key(TEAM, 1);
    blob.configure(|s| {
        s.claim_key = Some(link_key.clone());
        s.pause_before_claim = Some((Arc::clone(&entered), Arc::clone(&resume)));
    });

    let h1 = tokio::spawn({
        let f1 = Arc::clone(&founder1);
        async move { f1.rotate_key(0).await }
    });
    entered.notified().await;

    publish_keys_direct(&blob, &[(*b_seed, b_id)]).await?;
    let founder2 =
        store_over(Arc::clone(&as_dyn), *f_seed)?.with_pinned_founder(Some(f_ss58.clone()));
    let outcome2 = founder2.rotate_key(0).await?;
    assert_eq!(outcome2.new_epoch, 1);
    assert_eq!(outcome2.wrapped, roster);
    let winner_link = as_dyn.get(&link_key).await?;

    let mark_before_loser = blob.non_probe_writes_recorded().len();
    resume.notify_one();
    let res1 = h1.await?;
    assert!(
        matches!(res1, Err(MemError::RosterConflict { .. })),
        "losing rotation must report a roster conflict: {res1:?}"
    );
    // The losing rotation only attempted its manifest link, never any key.
    let after_writes = blob.non_probe_writes_recorded();
    assert_eq!(
        &after_writes[mark_before_loser..],
        std::slice::from_ref(&link_key),
        "losing rotation must not write any key material"
    );
    assert_eq!(as_dyn.get(&link_key).await?, winner_link);

    // One consistent chain: the winner's link is the tip, records epoch 1
    // at its own version, and every member opens the winner's key.
    let reader =
        store_over(Arc::clone(&as_dyn), *b_seed)?.with_pinned_founder(Some(f_ss58.clone()));
    let live = reader.current_manifest().await?.ok_or("published")?;
    assert_eq!(live.version, 1);
    assert_eq!(serde_json::to_vec(&live)?, winner_link);
    assert_eq!(
        live.epoch_introduced_version(1),
        crate::EpochIntroduced::At(1)
    );
    let winner_key = founder2.key_for_epoch(1)?;
    for (seed, id) in [(*a_seed, a_id), (*b_seed, b_id)] {
        let member =
            store_over(Arc::clone(&as_dyn), seed)?.with_pinned_founder(Some(f_ss58.clone()));
        assert_eq!(
            member.open_epoch_key(id, 1).await?.expose_bytes(),
            winner_key.expose_bytes()
        );
    }
    // The loser converges on a rerun: above the winner's recorded epoch.
    assert_eq!(founder1.rotate_key(0).await?.new_epoch, 2);

    // Non-enforcing gateway: a competing founder machine's wrap replaces the
    // founder's claim wrap during distribution, and the post-distribution
    // read detects it.
    let (ne_blob, ne_founder, ne_f, _) = setup_two_member_rotation(true).await?;
    let competing = founder_wrap_of_another_key(1)?;
    ne_blob.configure(|s| {
        s.claim_key = Some(wrapped_key_key(TEAM, 1, ne_f.as_str()));
        s.post_dist_claim_mode = PostDistClaimMode::ReplaceBytes;
        s.post_dist_replacement = Some(competing);
    });
    assert!(matches!(
        ne_founder.rotate_key(0).await,
        Err(MemError::RotationConflict {
            epoch: 1,
            reason: RotationConflictReason::FounderWrapChanged,
            ..
        })
    ));
    Ok(())
}

/// If the roster changes between the first and second strict check, `rotate_key`
/// stops with zero writes — tested with a guard, without a guard, and on an
/// open team with no manifest.
#[tokio::test]
async fn roster_change_between_first_and_second_check_writes_nothing() -> TestResult {
    let f_id = identity_for_seed(SOLO_SEED)?;
    let m_id = identity_for_seed(OTHER_SEED)?;
    let f_ss58 = f_id.ss58.clone();
    let m_ss58 = m_id.ss58.clone();
    let f_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let v0_members = BTreeSet::from([f_ss58.clone(), m_ss58.clone()]);

    let v1_key = manifest_key(TEAM, 1);

    // 1. With guard and without guard on a manifested team, another founder
    // machine publishes either before the second strict check (list count 2)
    // or, WS-C, after it but before the rotation's own manifest link (list
    // count 3): either way nothing is written and the chain is the other
    // machine's.
    for (list_count, guarded) in [(2, true), (2, false), (3, true), (3, false)] {
        let dir = tempfile::tempdir()?;
        let blob = Arc::new(RecordingRotationBlob::new(false));
        let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
        publish_keys_direct(&blob, &[(SOLO_SEED, &f_id), (OTHER_SEED, &m_id)]).await?;
        let mut founder =
            store_over(Arc::clone(&as_dyn), SOLO_SEED)?.with_pinned_founder(Some(f_ss58.clone()));
        if guarded {
            founder = founder.with_confirmed_roster(ConfirmedRosterConfig::in_state_dir(
                dir.path().to_path_buf(),
            ));
        }
        founder.publish_membership(v0_members.clone()).await?;
        let v1_manifest = super::successor_carrying(
            blob.as_ref(),
            TEAM,
            0,
            &f_signer,
            BTreeSet::from([f_ss58.clone()]),
            1,
            None,
        )
        .await?;
        let v1_bytes = serde_json::to_vec(&v1_manifest)?;
        blob.clear_ops();
        blob.configure(|s| {
            s.inject_before_manifest_list = Some((list_count, v1_key.clone(), v1_bytes.clone()));
        });
        let raced = founder.rotate_key(0).await;
        let case = format!("count={list_count} guarded={guarded}");
        assert!(
            matches!(raced, Err(MemError::RosterConflict { .. })),
            "{case}: {raced:?}"
        );
        assert!(blob.ops().is_empty(), "{case}: zero writes");
        assert_eq!(founder.current_epoch(), 0);
        assert_eq!(as_dyn.get(&v1_key).await?, v1_bytes);
    }

    // 2. Open team with no manifest (both guarded and unguarded).
    let v0_new =
        TeamManifest::create_signed(&f_signer, TEAM.to_owned(), BTreeSet::from([f_ss58]), 0);
    let v0_bytes = serde_json::to_vec(&v0_new)?;
    let v0_key = manifest_key(TEAM, 0);

    for guarded in [true, false] {
        let dir = tempfile::tempdir()?;
        let blob = Arc::new(RecordingRotationBlob::new(false));
        let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
        publish_keys_direct(&blob, &[(SOLO_SEED, &f_id), (OTHER_SEED, &m_id)]).await?;
        let mut founder = store_over(as_dyn, SOLO_SEED)?;
        if guarded {
            founder = founder.with_confirmed_roster(ConfirmedRosterConfig::in_state_dir(
                dir.path().to_path_buf(),
            ));
            let mut session = founder.begin_admin_session().await?;
            session.confirm_roster(RosterCodeInput::None).await?;
        }
        blob.clear_ops();
        blob.configure(|s| {
            s.inject_before_manifest_list = Some((2, v0_key.clone(), v0_bytes.clone()));
        });
        assert!(founder.rotate_key(0).await.is_err());
        assert!(blob.ops().is_empty(), "open guarded={guarded}: zero writes");
        assert_eq!(founder.current_epoch(), 0);
    }
    Ok(())
}

/// On an open team, when two members claim the same epoch in their own slots,
/// both rotations report a conflict, and neither counts the other's wrap.
#[tokio::test]
async fn open_team_rotations_that_claim_one_epoch_both_report_a_conflict() -> TestResult {
    let alice = identity_for_seed(SOLO_SEED)?;
    let carol = identity_for_seed(OTHER_SEED)?;
    let store = Arc::new(RecordingRotationBlob::new(false));
    let as_dyn: Arc<dyn BlobStore> = Arc::clone(&store) as Arc<dyn BlobStore>;
    publish_keys_direct(&store, &[(SOLO_SEED, &alice), (OTHER_SEED, &carol)]).await?;
    store.configure(|s| {
        s.paired_claims = BTreeSet::from([
            wrapped_key_key(TEAM, 1, alice.ss58.as_str()),
            wrapped_key_key(TEAM, 1, carol.ss58.as_str()),
        ]);
        s.pair_barrier = Some(Arc::new(tokio::sync::Barrier::new(2)));
    });

    let first = store_over(Arc::clone(&as_dyn), SOLO_SEED)?;
    let second = store_over(as_dyn, OTHER_SEED)?;
    let (first_result, second_result) =
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(first.rotate_key(0), second.rotate_key(0))
        })
        .await?;

    for (own, other, result) in [
        (&alice.ss58, &carol.ss58, first_result),
        (&carol.ss58, &alice.ss58, second_result),
    ] {
        let Err(MemError::RotationConflict {
            epoch: 1,
            wrapped,
            missing,
            ..
        }) = result
        else {
            return Err(format!("expected a conflict at epoch 1, got {result:?}").into());
        };
        assert_eq!(wrapped, BTreeSet::from([own.clone()]));
        assert_eq!(missing, BTreeSet::from([other.clone()]));
    }
    assert!(store.non_probe_deletes_recorded().is_empty());
    Ok(())
}

/// A team that rotated under a release that wrote `/v2` wraps keeps its
/// rotated epoch after upgrading: a member still loads the key, the
/// newest-epoch lookup still names the rotated epoch (so writes do not fall
/// back to epoch 0, which earlier members hold), and the founder's
/// `provision` rewrites the wraps in the current format.
#[tokio::test]
async fn a_team_rotated_before_the_wrap_format_change_keeps_its_epoch() -> TestResult {
    const MEMBER_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const FOUNDER_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder_identity = crate::derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
    let member_identity = crate::derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    founder.join_as_member(&founder_identity).await?;
    member.join_as_member(&member_identity).await?;

    // The bucket as the earlier release left it: epoch-1 wraps in the `/v2`
    // format for both machines, signed by the founder.
    let epoch1_key = SecretKey::from_bytes(EPOCH1_KEY);
    for (author, identity) in [
        (&founder.author, &founder_identity),
        (&member.author, &member_identity),
    ] {
        let legacy = crate::identity::seal_legacy_v2_wrap(
            TEAM,
            &epoch1_key,
            &identity.x25519_public(),
            1,
            founder.signer.as_ref(),
        )?;
        blob.put(&wrapped_key_key(TEAM, 1, author.as_str()), legacy)
            .await?;
    }
    assert_eq!(
        crate::legacy_format_wraps(blob.as_ref(), TEAM).await?.len(),
        2
    );

    // After the upgrade the rotated epoch is still the team's newest, and a
    // member loads its key.
    let upgraded_member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    assert_eq!(upgraded_member.newest_provisioned_epoch(0).await?, Some(1));
    let added = upgraded_member
        .bootstrap_epoch_keys(&member_identity, &[0, 1])
        .await?;
    assert_eq!(added, 1, "the member opens its v2 wrap of epoch 1");
    assert!(upgraded_member.held_epochs().contains(&1));

    // The founder loads epoch 1 the same way. With no published key check for
    // epoch 1, `provision` cannot tell its key is the one the `/v2` wraps hold,
    // so it keeps them rather than overwrite them.
    let upgraded_founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    upgraded_founder
        .bootstrap_epoch_keys(&founder_identity, &[0, 1])
        .await?;
    assert!(upgraded_founder.held_epochs().contains(&1));
    upgraded_founder.provision_members().await?;
    assert_eq!(
        crate::legacy_format_wraps(blob.as_ref(), TEAM).await?.len(),
        2,
        "with no key check, provision keeps the v2 wraps"
    );

    // Once the check is published (the CLI's `provision` does this before it
    // provisions), `provision` rewrites every wrap of it in the current format.
    upgraded_founder
        .publish_team_key_check(1, PublishKeyCheck::IfAbsent)
        .await?;
    upgraded_founder.provision_members().await?;
    assert!(
        crate::legacy_format_wraps(blob.as_ref(), TEAM)
            .await?
            .is_empty(),
        "provision rewrote every v2 wrap"
    );
    let rewritten = blob
        .get(&wrapped_key_key(TEAM, 1, member.author.as_str()))
        .await?;
    let rewritten: crate::WrappedKey = serde_json::from_slice(&rewritten)?;
    assert_eq!(rewritten.format, crate::WrapFormat::Current);

    // And the member still opens epoch 1 from the rewritten wrap.
    let after = store_over(Arc::clone(&blob), OTHER_SEED)?;
    assert_eq!(after.bootstrap_epoch_keys(&member_identity, &[1]).await?, 1);
    Ok(())
}
