use super::*;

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
        &identity.x25519_public(),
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

/// What the store does at the second create-only wrap write.
#[derive(Debug, Clone, Copy)]
enum SecondWrap {
    /// Another rotation at the same epoch wins the slot just before it.
    TakenByAnother,
    /// The write is stored, then answered `AlreadyExists`: a create whose
    /// response was lost and whose retry found its own object.
    StoredThenTaken,
    /// The write is stored, then answered with an error: every attempt's
    /// response was lost.
    StoredThenFails,
}

/// A [`MemoryBlobStore`] that does `second` at the second wrap write.
struct SecondWrapStore {
    inner: MemoryBlobStore,
    second: SecondWrap,
    wraps_written: AtomicUsize,
}

impl SecondWrapStore {
    fn new(second: SecondWrap) -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            second,
            wraps_written: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl BlobStore for SecondWrapStore {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        if !key.contains("/_keys/") || self.wraps_written.fetch_add(1, Ordering::Relaxed) != 1 {
            return self.inner.put_if_absent(key, bytes).await;
        }
        match self.second {
            SecondWrap::TakenByAnother => {
                self.inner
                    .put(key, b"the other machine's wrap".to_vec())
                    .await?;
                self.inner.put_if_absent(key, bytes).await
            }
            SecondWrap::StoredThenTaken => {
                self.inner.put_if_absent(key, bytes).await?;
                Ok(CreateOutcome::AlreadyExists)
            }
            SecondWrap::StoredThenFails => {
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
        self.inner.delete(key).await
    }
}

/// A founder and one member, both with published member keys, over a
/// store that does `second` at the second wrap write.
async fn founder_and_member_over(
    second: SecondWrap,
) -> Result<(Arc<dyn BlobStore>, MemoryStore), Box<dyn std::error::Error>> {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(SecondWrapStore::new(second));
    let identity = crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    founder.join_as_member(&identity).await?;
    member.join_as_member(&identity).await?;
    Ok((blob, founder))
}

/// A rotation that loses one wrap slot to another rotation at the same
/// epoch fails with `EpochTaken`, leaves the other machine's wrap as it
/// was, and deletes the wraps it had already written. Those were
/// founder-signed wraps of the key this rotation discards: left behind,
/// they marked the epoch provisioned, so the founder's writes were refused
/// while the members they reached sealed notes under that key.
#[tokio::test]
async fn a_rotation_that_loses_a_wrap_slot_leaves_no_wrap_of_its_own() -> TestResult {
    let (blob, founder) = founder_and_member_over(SecondWrap::TakenByAnother).await?;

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
    assert_eq!(founder.newest_provisioned_epoch(0).await?, None);
    assert_eq!(founder.current_epoch(), 0, "the write epoch did not move");
    Ok(())
}

/// A wrap write answered `AlreadyExists` for the wrap it stored itself
/// counts as written, so the rotation completes with both wraps. It used
/// to fail with `EpochTaken` and leave that founder-signed wrap behind,
/// so the epoch counted as provisioned under a key the founder dropped.
#[tokio::test]
async fn a_rotation_whose_retried_wrap_finds_itself_completes() -> TestResult {
    let (blob, founder) = founder_and_member_over(SecondWrap::StoredThenTaken).await?;

    let rotated = founder.rotate_key(0).await?;

    assert_eq!(rotated.new_epoch, 1);
    assert_eq!(rotated.wrapped.len(), 2, "both members: {rotated:?}");
    let stored = blob.list(&format!("{TEAM}/_keys/{:020}/", 1)).await?;
    assert_eq!(stored.len(), 2, "{stored:?}");
    assert_eq!(founder.current_epoch(), 1);
    Ok(())
}

/// A wrap write that fails after the store kept it fails the rotation and
/// deletes that wrap with the others, so the epoch is not left
/// provisioned under a key the founder dropped.
#[tokio::test]
async fn a_rotation_whose_failed_wrap_was_stored_leaves_no_wrap() -> TestResult {
    let (blob, founder) = founder_and_member_over(SecondWrap::StoredThenFails).await?;

    let refused = founder.rotate_key(0).await;

    assert!(
        matches!(&refused, Err(MemError::Storage(msg)) if msg == "response lost"),
        "got {refused:?}"
    );
    let left = blob.list(&format!("{TEAM}/_keys/{:020}/", 1)).await?;
    assert!(left.is_empty(), "no wrap of this rotation: {left:?}");
    assert_eq!(founder.newest_provisioned_epoch(0).await?, None);
    assert_eq!(founder.current_epoch(), 0, "the write epoch did not move");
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
    for epoch in 1..=40 {
        blob.put(
            &crate::wrapped_key_key(TEAM, epoch, "planted"),
            b"{}".to_vec(),
        )
        .await?;
    }
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?;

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
