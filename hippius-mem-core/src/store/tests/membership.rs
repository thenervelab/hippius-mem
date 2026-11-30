use super::*;

/// A membership publish right after naming a recovery key carries that key
/// forward even when the bucket no longer serves the manifest naming it.
/// The recovery-key publish did not raise the rollback watermark, so the
/// next publish elected the manifest before it and dropped the key.
#[tokio::test]
async fn a_publish_after_naming_a_recovery_key_keeps_it() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    let recovery =
        Sr25519Signer::from_seed_with_prefix(&[55_u8; 32], NetworkPrefix::HIPPIUS)?.verifying_key();
    founder.publish_recovery_key(recovery).await?;
    garble_manifest(&blob, 1).await?;

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    let current = load_manifest(blob.as_ref(), TEAM, None)
        .await?
        .ok_or("a manifest is published")?;
    assert_eq!(current.trusted_recovery_key(), Some(&recovery));
    Ok(())
}

/// Publish member keys for M and C to `blob`, returning their addresses.
async fn publish_m_and_c(
    blob: &Arc<dyn BlobStore>,
) -> Result<(crate::Ss58, crate::Ss58), Box<dyn std::error::Error>> {
    const PHRASE_M: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    const PHRASE_C: &str =
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
    // The founder (`SOLO_SEED`) joins too, so its rotations have a wrap to
    // address to it.
    const PHRASE_FOUNDER: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    let signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let identity = crate::derive_identity(PHRASE_FOUNDER, NetworkPrefix::HIPPIUS)?;
    crate::publish_member_key(
        blob.as_ref(),
        TEAM,
        &MemberKey::create_signed(&signer, &identity),
    )
    .await?;
    let mut addresses = Vec::new();
    for (seed, phrase) in [([21_u8; 32], PHRASE_M), ([22_u8; 32], PHRASE_C)] {
        let signer = Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)?;
        let identity = crate::derive_identity(phrase, NetworkPrefix::HIPPIUS)?;
        let member_key = MemberKey::create_signed(&signer, &identity);
        crate::publish_member_key(blob.as_ref(), TEAM, &member_key).await?;
        addresses.push(member_key.ss58);
    }
    let [m, c] = <[crate::Ss58; 2]>::try_from(addresses).map_err(|_| "two members")?;
    Ok((m, c))
}

/// A founder machine with a durable manifest marker, after it removed C:
/// manifest v0 named M and C, v1 names only M, and epoch 1 is wrapped to M.
/// Returns the bucket, the marker's directory, M's and C's addresses.
async fn founder_after_removing_c() -> Result<
    (
        Arc<dyn BlobStore>,
        tempfile::TempDir,
        crate::Ss58,
        crate::Ss58,
    ),
    Box<dyn std::error::Error>,
> {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let dir = tempfile::tempdir()?;
    let (m, c) = publish_m_and_c(&blob).await?;

    let founder = founder_with_marker(&blob, &dir)?;
    founder
        .publish_membership(BTreeSet::from([m.clone(), c.clone()]))
        .await?;
    let founder = founder_with_marker(&blob, &dir)?;
    founder
        .publish_membership(BTreeSet::from([m.clone()]))
        .await?;
    let rotation = founder.rotate_key(0).await?;
    assert!(
        !rotation.wrapped.contains(&c),
        "C was removed before the rotation"
    );
    Ok((blob, dir, m, c))
}

/// `remove`'s two steps in one process: the rotation after publishing the
/// shrunk roster uses that roster even when the bucket no longer serves it.
/// The publish did not raise the rollback watermark, so the rotation read
/// the bucket, elected the previous manifest, and wrapped the removed member.
#[tokio::test]
async fn a_rotation_after_a_publish_uses_the_published_roster() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (m, c) = publish_m_and_c(&blob).await?;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder
        .publish_membership(BTreeSet::from([m.clone(), c.clone()]))
        .await?;
    founder
        .publish_membership(BTreeSet::from([m.clone()]))
        .await?;
    garble_manifest(&blob, 1).await?;

    let rotation = founder.rotate_key(0).await?;
    assert!(!rotation.wrapped.contains(&c), "{:?}", rotation.wrapped);
    Ok(())
}

/// A recovery raises the rollback watermark like every other publish, so
/// this process keeps the recovered manifest when the bucket stops serving
/// it. It used to elect the manifest before the recovery again, with the
/// old founder and the recovery key that was just used.
#[tokio::test]
async fn a_recovery_holds_its_manifest_when_the_bucket_garbles_it() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let recovery = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;
    let fresh = Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder
        .publish_recovery_key(recovery.verifying_key())
        .await?;
    let operator = store_over(Arc::clone(&blob), [99_u8; 32])?;
    let recovered = operator
        .recover_founder(&recovery, fresh.verifying_key())
        .await?;
    garble_manifest(&blob, recovered.version).await?;

    let held = operator
        .membership_manifest()
        .await?
        .ok_or("a manifest is held")?;
    assert_eq!(held.version, recovered.version);
    assert_eq!(held.founder, recovery.author_ss58());
    Ok(())
}

/// The founder store over `blob` with its durable manifest marker in `dir`.
fn founder_with_marker(
    blob: &Arc<dyn BlobStore>,
    dir: &tempfile::TempDir,
) -> Result<MemoryStore, MemError> {
    let marker: Arc<dyn ManifestMarker> = Arc::new(crate::FileManifestMarker::new(
        dir.path().join("team.manifest.json"),
    ));
    Ok(store_over(Arc::clone(blob), SOLO_SEED)?.with_manifest_marker(Some(marker)))
}

/// The manifest object at `version`, replaced with bytes that do not parse.
pub(super) async fn garble_manifest(blob: &Arc<dyn BlobStore>, version: u64) -> TestResult {
    let key = format!("{TEAM}/_manifest/{version:020}");
    blob.put(&key, b"not a manifest".to_vec()).await?;
    Ok(())
}

/// A later `rotate` on the founder machine does not wrap the new key to a
/// member the newest manifest removed, when that manifest's object is
/// garbled. The rotation read the bucket without the rollback watermark,
/// elected the previous manifest, and wrapped the key to the removed member.
#[tokio::test]
async fn a_garbled_newest_manifest_does_not_reach_a_founders_rotation() -> TestResult {
    let (blob, dir, m, c) = founder_after_removing_c().await?;
    garble_manifest(&blob, 1).await?;

    let restarted = founder_with_marker(&blob, &dir)?;
    let rotation = restarted.rotate_key(1).await?;
    assert!(rotation.wrapped.contains(&m), "{:?}", rotation.wrapped);
    assert!(!rotation.wrapped.contains(&c), "{:?}", rotation.wrapped);
    Ok(())
}

/// The founder's next membership change after a garbled newest manifest
/// starts from that manifest, not the one before it. It used to start from
/// the previous roster, so removing M signed the removed C back in, at the
/// version readers already held, which they accepted.
#[tokio::test]
async fn a_garbled_newest_manifest_does_not_reach_a_founders_next_remove() -> TestResult {
    let (blob, dir, m, c) = founder_after_removing_c().await?;
    garble_manifest(&blob, 1).await?;

    let restarted = founder_with_marker(&blob, &dir)?;
    let mut members = restarted
        .membership_manifest()
        .await?
        .ok_or("the marker holds a manifest")?
        .members;
    assert!(!members.contains(&c), "{members:?}");
    members.remove(&m);
    restarted.publish_membership(members).await?;

    let live = load_manifest(blob.as_ref(), TEAM, None)
        .await?
        .ok_or("published")?;
    assert_eq!(live.version, 2);
    assert!(!live.members.contains(&c), "{:?}", live.members);
    Ok(())
}

/// A manifest replaced at the version a reader already applied, with
/// another roster, does not change that reader's members.
#[tokio::test]
async fn a_replaced_manifest_at_the_applied_version_is_refused() -> TestResult {
    let (blob, _dir, m, c) = founder_after_removing_c().await?;
    let reader = store_over(Arc::clone(&blob), READER_SEED)?;
    let applied = reader.members().await?;
    assert!(!applied.contains(&c), "{applied:?}");

    let founder_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let replaced = TeamManifest::create_signed(
        &founder_signer,
        TEAM.to_owned(),
        BTreeSet::from([m.clone(), c]),
        1,
    );
    blob.put(
        &format!("{TEAM}/_manifest/{:020}", 1),
        serde_json::to_vec(&replaced)?,
    )
    .await?;

    assert_eq!(reader.members().await?, applied);
    Ok(())
}

/// The objects under `team`'s `_keys/` prefix, with their bytes.
async fn wrap_objects(blob: &dyn BlobStore) -> Result<Vec<(String, Vec<u8>)>, MemError> {
    let mut objects = Vec::new();
    for key in blob.list(&format!("{TEAM}/_keys/")).await? {
        let bytes = blob.get(&key).await?;
        objects.push((key, bytes));
    }
    Ok(objects)
}

/// A founder and a member who both joined, a published roster naming the
/// member, and a rotation to epoch 1, so the member holds both epoch keys.
async fn founder_and_member_after_a_rotation(
    blob: &Arc<dyn BlobStore>,
) -> Result<(MemoryStore, MemoryStore), Box<dyn std::error::Error>> {
    const FOUNDER_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const MEMBER_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let founder = store_over(Arc::clone(blob), SOLO_SEED)?;
    let member = store_over(Arc::clone(blob), OTHER_SEED)?;
    founder
        .join_as_member(&crate::derive_identity(
            FOUNDER_PHRASE,
            NetworkPrefix::HIPPIUS,
        )?)
        .await?;
    let member_identity = crate::derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
    member.join_as_member(&member_identity).await?;
    founder
        .publish_membership(BTreeSet::from([member.author.clone()]))
        .await?;
    founder.provision_members().await?;
    let rotation = founder.rotate_key(0).await?;
    member
        .bootstrap_epoch_keys(&member_identity, &[rotation.new_epoch])
        .await?;
    assert_eq!(member.held_epochs(), [0, 1]);
    Ok((founder, member))
}

/// A member who holds every epoch key still cannot provision: readers
/// refuse a wrap only a member signed, so writing one over the founder's
/// would strand the notes sealed under that epoch. The refusal comes before
/// any write. A member's `provision` used to overwrite the founder's wraps.
#[tokio::test]
async fn a_members_provision_is_refused_before_it_writes() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (_founder, member) = founder_and_member_after_a_rotation(&blob).await?;
    let before = wrap_objects(blob.as_ref()).await?;

    for epoch in [0, 1] {
        member.set_current_epoch(epoch);
        let refused = member.provision_members().await;
        assert!(
            matches!(&refused, Err(MemError::Unauthorized(message)) if message.contains("only the team founder")),
            "epoch {epoch}: {refused:?}"
        );
    }
    assert_eq!(
        wrap_objects(blob.as_ref()).await?,
        before,
        "no wrap changed"
    );
    Ok(())
}

/// A member who joins after two rotations is wrapped every epoch the
/// founder holds, so it reads the notes sealed under each. `provision` used
/// to wrap the current epoch only, so the newcomer never read epoch 1.
#[tokio::test]
async fn provision_wraps_every_epoch_the_founder_holds_to_a_late_member() -> TestResult {
    const LATE_PHRASE: &str =
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member) = founder_and_member_after_a_rotation(&blob).await?;
    member.set_current_epoch(1);
    let sealed_at_1 = member.remember(numbered_input(1)).await?;
    assert_eq!(founder.rotate_key(0).await?.new_epoch, 2);

    let late = store_over(Arc::clone(&blob), [23_u8; 32])?;
    let late_identity = crate::derive_identity(LATE_PHRASE, NetworkPrefix::HIPPIUS)?;
    late.join_as_member(&late_identity).await?;
    founder
        .publish_membership(BTreeSet::from([member.author.clone(), late.author.clone()]))
        .await?;
    let provisioned = founder.provision_members().await?;
    let late_epochs: Vec<u64> = provisioned
        .written
        .iter()
        .filter(|(_, recipient)| recipient == &late.author)
        .map(|(epoch, _)| *epoch)
        .collect();
    assert_eq!(late_epochs, [0, 1, 2], "{provisioned:?}");

    let restarted = store_over(Arc::clone(&blob), [23_u8; 32])?;
    let epochs = restarted.wrapped_epochs().await?;
    assert_eq!(
        restarted
            .bootstrap_epoch_keys(&late_identity, &epochs)
            .await?,
        3
    );
    restarted.sync().await?;
    assert_eq!(restarted.get(sealed_at_1).await?.summary, "numbered note 1");
    Ok(())
}

/// The state a founder that rotated before it had a member key left on
/// 0.8.0: epoch 1 wrapped by the founder to the member only, and a note
/// the member sealed under it. Returns the founder's and the member's
/// stores, the member's identity and the note.
async fn epoch_one_stranded_for_the_founder(
    blob: &Arc<dyn BlobStore>,
) -> Result<(MemoryStore, MemoryStore, crate::Identity, NoteId), Box<dyn std::error::Error>> {
    const MEMBER_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let founder = store_over(Arc::clone(blob), SOLO_SEED)?;
    let member = store_over(Arc::clone(blob), OTHER_SEED)?;
    let member_identity = crate::derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
    member.join_as_member(&member_identity).await?;
    founder
        .publish_membership(BTreeSet::from([member.author.clone()]))
        .await?;
    let member_keys = crate::load_member_keys(blob.as_ref(), TEAM).await?;
    crate::rotate_team_key(
        blob.as_ref(),
        TEAM,
        &SecretKey::from_bytes(EPOCH1_KEY),
        1,
        &member_keys,
        None,
        founder.signer.as_ref(),
    )
    .await?;
    member.bootstrap_epoch_keys(&member_identity, &[1]).await?;
    member.set_current_epoch(1);
    let note = member.remember(numbered_input(1)).await?;
    Ok((founder, member, member_identity, note))
}

/// A founder that was never wrapped an epoch gets its key back from a
/// member's key share: `provision` loads it from the founder-signed wrap
/// the share opens and wraps it to the founder, whose restarted store then
/// reads the member's note. Before, nothing could give the founder that
/// epoch, and a member's attempt to wrap it overwrote the founder's wraps.
#[tokio::test]
async fn a_founder_recovers_a_stranded_epoch_from_a_members_share() -> TestResult {
    const FOUNDER_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member, member_identity, note) =
        epoch_one_stranded_for_the_founder(&blob).await?;
    let founder_identity = crate::derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;

    let refused = member.share_epoch_keys(&member_identity).await;
    assert!(
        matches!(refused, Err(MemError::FounderHasNoMemberKey { .. })),
        "{refused:?}"
    );
    assert_eq!(
        founder
            .publish_rotating_founder_key(&founder_identity)
            .await?,
        crate::Joined::Now
    );
    assert_eq!(
        founder
            .publish_rotating_founder_key(&founder_identity)
            .await?,
        crate::Joined::Already
    );
    assert_eq!(member.share_epoch_keys(&member_identity).await?.shared, [1]);
    // The share's bucket path is part of the format 0.8.1 documents.
    assert_eq!(
        blob.list(&format!("{TEAM}/_keyshares/")).await?,
        [format!(
            "{TEAM}/_keyshares/00000000000000000001/{}",
            member.author.as_str()
        )]
    );

    assert_eq!(
        founder.adopt_shared_epoch_keys(&founder_identity).await?,
        [1]
    );
    founder.provision_members().await?;

    let restarted = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let epochs = restarted.wrapped_epochs().await?;
    restarted
        .bootstrap_epoch_keys(&founder_identity, &epochs)
        .await?;
    restarted.sync().await?;
    assert_eq!(restarted.get(note).await?.summary, "numbered note 1");
    assert!(
        member.share_epoch_keys(&member_identity).await? == crate::KeyShares::default(),
        "nothing is left to share once the founder holds the epoch"
    );
    Ok(())
}

/// The member-key publish ahead of a rotation never replaces a published
/// key and writes nothing for a signer that may not rotate. A founder that
/// joined with one mnemonic and rotated with another used to have its
/// member key replaced, so the older epochs stayed wrapped to the first
/// key and the new one to the second, and no mnemonic opened both.
#[tokio::test]
async fn the_rotating_founder_key_is_published_once_and_never_replaced() -> TestResult {
    const FOUNDER_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    const OTHER_PHRASE: &str =
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    founder
        .publish_membership(BTreeSet::from([member.author.clone()]))
        .await?;
    let founder_identity = crate::derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
    let other_identity = crate::derive_identity(OTHER_PHRASE, NetworkPrefix::HIPPIUS)?;
    let member_keys = format!("{TEAM}/_memberkeys/");

    let refused = member.publish_rotating_founder_key(&other_identity).await;
    assert!(
        matches!(refused, Err(MemError::Unauthorized(_))),
        "{refused:?}"
    );
    assert!(
        blob.list(&member_keys).await?.is_empty(),
        "a non-founder writes nothing"
    );

    assert_eq!(
        founder
            .publish_rotating_founder_key(&founder_identity)
            .await?,
        crate::Joined::Now
    );
    let published = blob.list(&member_keys).await?;
    let bytes = blob.get(&published[0]).await?;
    let refused = founder.publish_rotating_founder_key(&other_identity).await;
    assert!(
        matches!(refused, Err(MemError::MemberKeyMismatch { .. })),
        "{refused:?}"
    );
    assert_eq!(blob.list(&member_keys).await?, published);
    assert_eq!(
        blob.get(&published[0]).await?,
        bytes,
        "the published key stays"
    );
    assert_eq!(
        founder
            .publish_rotating_founder_key(&founder_identity)
            .await?,
        crate::Joined::Already
    );
    Ok(())
}

/// A share is used only with a wrap the founder or the recovery key
/// signed. A member that replaced its own wrap with one it signed itself,
/// of a key of its choosing, and shared that, gives the founder nothing.
#[tokio::test]
async fn a_share_of_a_wrap_the_founder_did_not_sign_is_refused() -> TestResult {
    const FOUNDER_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member, member_identity, _note) =
        epoch_one_stranded_for_the_founder(&blob).await?;
    let founder_identity = crate::derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
    founder.join_as_member(&founder_identity).await?;

    let chosen = crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes([77_u8; 32]),
        &member_identity.x25519_public(),
        1,
        member.signer.as_ref(),
    )?;
    let share = crate::identity::seal_key_share(
        TEAM,
        1,
        &chosen,
        &member_identity.x25519_secret(),
        &founder_identity.x25519_public(),
    )?;
    blob.put(
        &crate::wrapped_key_key(TEAM, 1, member.author.as_str()),
        serde_json::to_vec(&chosen)?,
    )
    .await?;
    blob.put(
        &crate::identity::key_share_key(TEAM, 1, member.author.as_str()),
        serde_json::to_vec(&share)?,
    )
    .await?;

    assert!(
        founder
            .adopt_shared_epoch_keys(&founder_identity)
            .await?
            .is_empty()
    );
    assert_eq!(founder.held_epochs(), [0]);
    // Sharing it again is refused, and reported as such rather than as
    // nothing to share.
    assert_eq!(
        member.share_epoch_keys(&member_identity).await?.skipped,
        [1]
    );
    Ok(())
}

/// A wrap that names the founder as its provisioner but whose signature
/// does not verify is not one the founder signed, so a share of it is
/// refused. Only the signature check stands between that wrap and the
/// founder's ring: the provisioner field alone passes the authorization
/// check, so a member could otherwise plant a key of its choosing.
#[tokio::test]
async fn a_share_of_a_wrap_claiming_the_founder_without_its_signature_is_refused() -> TestResult {
    const FOUNDER_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member, member_identity, _note) =
        epoch_one_stranded_for_the_founder(&blob).await?;
    let founder_identity = crate::derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
    founder.join_as_member(&founder_identity).await?;

    let chosen = crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes([79_u8; 32]),
        &member_identity.x25519_public(),
        1,
        member.signer.as_ref(),
    )?;
    // The share is sealed from the member's own valid wrap; the planted
    // wrap is the same ciphertext with the founder named as provisioner.
    let share = crate::identity::seal_key_share(
        TEAM,
        1,
        &chosen,
        &member_identity.x25519_secret(),
        &founder_identity.x25519_public(),
    )?;
    let mut forged = chosen;
    forged.provisioner = founder.signer.verifying_key();
    blob.put(
        &crate::wrapped_key_key(TEAM, 1, member.author.as_str()),
        serde_json::to_vec(&forged)?,
    )
    .await?;
    blob.put(
        &crate::identity::key_share_key(TEAM, 1, member.author.as_str()),
        serde_json::to_vec(&share)?,
    )
    .await?;

    assert!(
        founder
            .adopt_shared_epoch_keys(&founder_identity)
            .await?
            .is_empty()
    );
    assert_eq!(founder.held_epochs(), [0]);
    Ok(())
}

/// Under a founder pin with no manifest yet, only the pinned founder may
/// provision (it wraps nobody, since the gate is fail-closed); anyone else
/// is refused. A reader would refuse every wrap a non-founder signs there.
/// Neither may rotate, and each is told the reason that applies to it.
#[tokio::test]
async fn under_a_pin_without_a_manifest_only_the_founder_provisions_and_nobody_rotates()
-> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let pin = Some(founder.author.clone());
    let founder = founder.with_pinned_founder(pin.clone());
    let member = store_over(Arc::clone(&blob), OTHER_SEED)?.with_pinned_founder(pin);

    let provisioned = founder.provision_members().await?;
    assert!(provisioned.written.is_empty(), "{provisioned:?}");
    let refused = member.provision_members().await;
    assert!(
        matches!(refused, Err(MemError::Unauthorized(_))),
        "{refused:?}"
    );

    // A rotation there is refused for both, and the error says why: the
    // founder has no manifest to rotate against, a member is not the founder.
    let founder_rotation = founder.rotate_key(0).await;
    assert!(
        matches!(founder_rotation, Err(MemError::ManifestUnavailable { .. })),
        "{founder_rotation:?}"
    );
    let member_rotation = member.rotate_key(0).await;
    assert!(
        matches!(member_rotation, Err(MemError::Unauthorized(_))),
        "{member_rotation:?}"
    );
    Ok(())
}

/// On a team with no manifest every signer's wrap is accepted, so a share
/// there proves nothing about who chose the key, and none is adopted. The
/// founder used to load the planted key and sign wraps of it, which stayed
/// accepted after the team published its manifest. A signer that may not
/// provision is refused before any share is read.
#[tokio::test]
async fn shares_are_adopted_only_on_a_team_with_a_manifest() -> TestResult {
    const FOUNDER_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    const WRITER_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let writer = store_over(Arc::clone(&blob), OTHER_SEED)?;
    let founder_identity = crate::derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
    let writer_identity = crate::derive_identity(WRITER_PHRASE, NetworkPrefix::HIPPIUS)?;
    founder.join_as_member(&founder_identity).await?;
    writer.join_as_member(&writer_identity).await?;

    let planted = crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes([78_u8; 32]),
        &writer_identity.x25519_public(),
        1,
        writer.signer.as_ref(),
    )?;
    let share = crate::identity::seal_key_share(
        TEAM,
        1,
        &planted,
        &writer_identity.x25519_secret(),
        &founder_identity.x25519_public(),
    )?;
    blob.put(
        &crate::wrapped_key_key(TEAM, 1, writer.author.as_str()),
        serde_json::to_vec(&planted)?,
    )
    .await?;
    blob.put(
        &crate::identity::key_share_key(TEAM, 1, writer.author.as_str()),
        serde_json::to_vec(&share)?,
    )
    .await?;

    assert!(
        founder
            .adopt_shared_epoch_keys(&founder_identity)
            .await?
            .is_empty()
    );
    assert_eq!(founder.held_epochs(), [0]);

    founder
        .publish_membership(BTreeSet::from([writer.author.clone()]))
        .await?;
    let refused = writer.adopt_shared_epoch_keys(&writer_identity).await;
    assert!(
        matches!(refused, Err(MemError::Unauthorized(_))),
        "{refused:?}"
    );
    Ok(())
}

/// A store whose create-only write overwrites, as a gateway that ignores
/// `If-None-Match` does.
#[derive(Debug, Default)]
struct CreateOnlyIgnoringBlob {
    inner: MemoryBlobStore,
}

#[async_trait::async_trait]
impl BlobStore for CreateOnlyIgnoringBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put(key, bytes).await?;
        Ok(CreateOutcome::Created)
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

/// The founder's re-run keeps every wrap a reader accepts, also where the
/// gateway ignores create-only writes: each wrap seals under a fresh
/// ephemeral key, so an overwrite would change the bytes.
#[tokio::test]
async fn a_founders_provision_keeps_accepted_wraps_on_any_gateway() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(CreateOnlyIgnoringBlob::default());
    let (founder, _member) = founder_and_member_after_a_rotation(&blob).await?;
    let before = wrap_objects(blob.as_ref()).await?;

    let again = founder.provision_members().await?;
    assert!(again.written.is_empty(), "{again:?}");
    assert_eq!(
        wrap_objects(blob.as_ref()).await?,
        before,
        "no wrap changed"
    );
    Ok(())
}

/// A slot holding a wrap no reader accepts (one a member signed) is
/// replaced by the founder's provision, so the member it is addressed to
/// gets a wrap that loads.
#[tokio::test]
async fn a_founders_provision_replaces_a_wrap_no_reader_accepts() -> TestResult {
    const MEMBER_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    let identity = crate::derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
    member.join_as_member(&identity).await?;
    founder
        .publish_membership(BTreeSet::from([member.author.clone()]))
        .await?;
    let slot = crate::wrapped_key_key(TEAM, 0, member.author.as_str());
    let planted = crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes(EPOCH1_KEY),
        &identity.x25519_public(),
        0,
        member.signer.as_ref(),
    )?;
    blob.put(&slot, serde_json::to_vec(&planted)?).await?;

    let provisioned = founder.provision_members().await?;
    assert!(
        provisioned.written.contains(&(0, member.author.clone())),
        "{provisioned:?}"
    );
    let stored: crate::WrappedKey = serde_json::from_slice(&blob.get(&slot).await?)?;
    assert_eq!(stored.provisioner, founder.signer.verifying_key());
    Ok(())
}

#[tokio::test]
async fn join_then_provision_considers_the_joined_member() -> TestResult {
    // Feature 5 end-to-end (founder side): a member `join`s by publishing its
    // signed member key, and the founder's `provision` then considers that key.
    // The underlying wrap/unwrap crypto is proven in the teamkey tests; this
    // pins that the store's thin wrappers publish a loadable key and provision
    // over it.
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    // Unpinned founder store with a team key at epoch 0 (via `store_over`).
    let store = store_over(blob.clone(), SOLO_SEED)?;
    let identity = crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;

    assert!(
        store.provision_members().await?.written.is_empty(),
        "no member keys are published before any join"
    );
    store.join_as_member(&identity).await?;
    assert_eq!(
        store.provision_members().await?.written.len(),
        1,
        "the joined member key is provisioned"
    );
    let again = store.provision_members().await?;
    assert!(
        again.written.is_empty() && again.kept == 1,
        "a re-run keeps the accepted wrap: {again:?}"
    );
    Ok(())
}

#[test]
fn monotonic_manifest_refuses_a_lower_version_rollback() -> TestResult {
    // M5: once a store has APPLIED a manifest version, a later reload of a LOWER
    // version (the newest object deleted from the untrusted bucket) or of NONE
    // (all deleted) must not downgrade membership — the higher version is kept.
    let store = build_store()?;
    let founder = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let manifest = |version: u64| {
        TeamManifest::create_signed(&founder, TEAM.to_string(), BTreeSet::new(), version)
    };

    assert_eq!(
        store
            .monotonic_manifest(Some(manifest(1)))
            .map(|m| m.version),
        Some(1),
        "the first manifest is applied and sets the watermark"
    );
    assert_eq!(
        store
            .monotonic_manifest(Some(manifest(0)))
            .map(|m| m.version),
        Some(1),
        "a lower-version reload (rollback via deletion) is refused"
    );
    assert_eq!(
        store.monotonic_manifest(None).map(|m| m.version),
        Some(1),
        "a vanished manifest (all objects deleted) is refused"
    );
    assert_eq!(
        store
            .monotonic_manifest(Some(manifest(2)))
            .map(|m| m.version),
        Some(2),
        "a legitimate higher version is applied and advances the watermark"
    );
    Ok(())
}

/// An in-memory [`ManifestMarker`] standing in for the on-disk file, shared
/// across simulated "restarts" (fresh stores) via its `Arc`.
#[derive(Default)]
struct InMemoryMarker {
    slot: Mutex<Option<TeamManifest>>,
}

#[async_trait::async_trait]
impl ManifestMarker for InMemoryMarker {
    async fn load(&self) -> Result<Option<TeamManifest>, MemError> {
        Ok(self
            .slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone())
    }

    async fn store(&self, manifest: &TeamManifest) -> Result<(), MemError> {
        *self.slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(manifest.clone());
        Ok(())
    }
}

#[tokio::test]
async fn durable_marker_refuses_a_cross_restart_manifest_rollback() -> TestResult {
    // The residual the durable marker closes: a COLD process must not re-accept
    // a manifest the untrusted bucket rolled back to an older version. Founder F
    // removes member A (v1); the bucket then loses v1 and serves only v0 (A
    // still a member). A cold store WITH the durable marker refuses the
    // rollback; one WITHOUT it re-admits A — the exact gap being closed.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let alice = store_over(bucket.clone(), [6_u8; 32])?;

    // v0 = {F, A}; A remembers a valid op into the shared log. v1 = {F}.
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            alice.author.clone(),
        ]))
        .await?;
    let alice_note = alice.remember(sample_input()).await?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    // A warm store with a durable marker applies v1 and persists it.
    let marker = Arc::new(InMemoryMarker::default());
    let warm = store_over(bucket.clone(), SOLO_SEED)?
        .with_manifest_marker(Some(marker.clone() as Arc<dyn ManifestMarker>));
    warm.sync().await?;
    assert!(
        warm.index.locate(alice_note)?.is_none(),
        "v1 removed A, so her note is filtered before convergence"
    );

    // The untrusted bucket rolls back: the v1 manifest object is deleted,
    // leaving only v0 = {F, A}.
    bucket
        .delete(&format!("{TEAM}/_manifest/{:020}", 1_u64))
        .await?;

    // A COLD restart WITH the durable marker seeds v1 and refuses the v0
    // rollback, so A stays filtered across the restart.
    let cold_with_marker = store_over(bucket.clone(), SOLO_SEED)?
        .with_manifest_marker(Some(marker as Arc<dyn ManifestMarker>));
    cold_with_marker.sync().await?;
    assert!(
        cold_with_marker.index.locate(alice_note)?.is_none(),
        "the durable marker refuses the rollback: A stays a non-member across the restart",
    );

    // Control: a cold restart WITHOUT the marker has no watermark, applies the
    // rolled-back v0, and re-admits A — the residual the marker closes.
    let cold_no_marker = store_over(bucket, SOLO_SEED)?;
    cold_no_marker.sync().await?;
    assert!(
        cold_no_marker.index.locate(alice_note)?.is_some(),
        "without the marker the rollback re-admits A (the residual being closed)",
    );
    Ok(())
}

#[tokio::test]
async fn durable_marker_ignores_a_manifest_for_a_different_team() -> TestResult {
    // A tampered or foreign marker file must not govern this team: a marker
    // whose manifest is bound to another team is rejected (team mismatch),
    // exactly as a bucket manifest would be, so membership follows the bucket.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let alice = store_over(bucket.clone(), [6_u8; 32])?;

    // The bucket says {F, A}; A writes a note.
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            alice.author.clone(),
        ]))
        .await?;
    let alice_note = alice.remember(sample_input()).await?;

    // The marker holds a HIGHER-version manifest for a DIFFERENT team that
    // removes A. If it were wrongly trusted, A would be filtered out.
    let signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let foreign = TeamManifest::create_signed(
        &signer,
        "other-team".to_string(),
        BTreeSet::from([founder.author.clone()]),
        99,
    );
    let marker = Arc::new(InMemoryMarker::default());
    marker.store(&foreign).await?;

    let store = store_over(bucket, SOLO_SEED)?
        .with_manifest_marker(Some(marker as Arc<dyn ManifestMarker>));
    store.sync().await?;
    assert!(
        store.index.locate(alice_note)?.is_some(),
        "a marker bound to another team is ignored; membership follows the bucket, so A remains a member",
    );
    Ok(())
}

#[tokio::test]
async fn durable_marker_by_a_different_founder_is_rejected() -> TestResult {
    // A purely-LOCAL marker must not introduce a founder the bucket path would
    // reject. The bucket's genesis is signed by F; a marker self-signed by an
    // attacker key (holding no team credentials) that removes A is bound-checked
    // against F and rejected, so membership follows the bucket and A stays.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let alice = store_over(bucket.clone(), [6_u8; 32])?;

    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            alice.author.clone(),
        ]))
        .await?;
    let alice_note = alice.remember(sample_input()).await?;

    // A higher-version manifest self-signed by an ATTACKER key (not F), removing
    // A. `verify()` passes (it is self-consistent), but its founder is not the
    // genesis founder the bucket elected.
    let attacker = Sr25519Signer::from_seed_with_prefix(&[9_u8; 32], NetworkPrefix::HIPPIUS)?;
    let forged = TeamManifest::create_signed(
        &attacker,
        TEAM.to_string(),
        BTreeSet::from([founder.author.clone()]),
        99,
    );
    let marker = Arc::new(InMemoryMarker::default());
    marker.store(&forged).await?;

    let store = store_over(bucket, SOLO_SEED)?
        .with_manifest_marker(Some(marker as Arc<dyn ManifestMarker>));
    store.sync().await?;
    assert!(
        store.index.locate(alice_note)?.is_some(),
        "a marker by a non-genesis founder is rejected; membership follows the bucket, so A stays a member",
    );
    Ok(())
}

#[test]
fn manifest_is_trusted_rejects_an_identity_point_founder() -> TestResult {
    // The marker gate's weakest configuration: NO pin and no bucket manifest,
    // so `trusted_founder` is None and the gate reduces to verify() + team.
    // A local-marker writer with NO key material could otherwise plant an
    // identity-point-founder manifest at a high version, which
    // `monotonic_manifest` would then latch as the watermark forever.
    //
    // The structural guard in `oplog::verify` closes this: the degenerate key
    // fails verification, so the manifest is untrusted even with nothing else
    // to bind it to.
    let store = build_store()?;
    let founder_key = VerifyingKey::new([0u8; 32]);
    let mut forged_sig = [0u8; 64];
    forged_sig[63] = 0x80;

    let forged = TeamManifest {
        team: TEAM.to_string(),
        members: BTreeSet::new(),
        version: u64::MAX,
        founder: crate::identity::ss58_encode(&founder_key, NetworkPrefix::HIPPIUS),
        founder_key,
        recovery_key: None,
        sig: Signature::new(forged_sig),
    };

    assert!(
        !store.manifest_is_trusted(&forged, None),
        "an identity-point founder must never be trusted, even with no pin and no bucket manifest"
    );
    Ok(())
}

#[tokio::test]
async fn publish_membership_carries_the_recovery_key_forward() -> TestResult {
    // A membership change must not silently retire the team's escape hatch.
    // Provisioning names a recovery key at v0; the first `add`/`remove`
    // afterwards republishes membership, and the recovery key has to survive
    // it — otherwise the hatch closes on the first routine admin action and
    // nobody finds out until a recovery is actually needed.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let alice = store_over(bucket.clone(), [6_u8; 32])?;
    let recovery = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;

    let provisioned = TeamManifest::create_signed_with_recovery(
        founder.signer.as_ref(),
        TEAM.to_string(),
        BTreeSet::from([founder.author.clone()]),
        0,
        Some(recovery.verifying_key()),
    );
    publish_manifest(bucket.as_ref(), &provisioned).await?;

    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            alice.author.clone(),
        ]))
        .await?;

    let live = founder
        .membership_manifest()
        .await?
        .ok_or("the republished manifest must load")?;
    assert_eq!(live.version, 1, "the membership change published v1");
    assert!(
        live.members.contains(&alice.author),
        "the membership change took effect"
    );
    assert_eq!(
        live.trusted_recovery_key(),
        Some(&recovery.verifying_key()),
        "the recovery key survives a membership change rather than being silently retired"
    );
    Ok(())
}

#[tokio::test]
async fn publish_recovery_key_names_a_fresh_key_at_the_next_version() -> TestResult {
    // `provision`'s default recovery generation: publish a FORWARD link in
    // the manifest chain naming a recovery key. It consumes a version
    // rather than overwriting the live one, so no version's contents ever
    // change after the fact — see `publish_recovery_key`'s docs for why an
    // in-place rewrite was both a takeover primitive and a
    // read-compatibility break.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let recovery = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    let (named, previous) = founder
        .publish_recovery_key(recovery.verifying_key())
        .await?;

    assert_eq!(
        named.version, 1,
        "naming a recovery key advances the chain instead of rewriting version 0"
    );
    assert_eq!(named.team, TEAM);
    assert_eq!(named.members, BTreeSet::from([founder.author.clone()]));
    assert_eq!(
        named.trusted_recovery_key(),
        Some(&recovery.verifying_key())
    );
    assert!(
        named.verify(),
        "the republished manifest must itself verify"
    );
    assert_eq!(previous, None, "no recovery key existed before this call");

    let live = founder
        .membership_manifest()
        .await?
        .ok_or("the republished manifest must load")?;
    assert_eq!(
        live.trusted_recovery_key(),
        Some(&recovery.verifying_key()),
        "the bucket reflects the newly named recovery key"
    );
    Ok(())
}

#[tokio::test]
async fn publish_recovery_key_reports_the_previous_key_it_replaces() -> TestResult {
    // Every re-run of `provision`'s recovery-key rotation
    // retires whatever recovery key an operator may already have stored
    // offline. The CLI's REPLACES warning depends on this return value —
    // pin that the SECOND call reports the FIRST key as `previous`.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let first_recovery =
        Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;
    let second_recovery =
        Sr25519Signer::from_seed_with_prefix(&[14_u8; 32], NetworkPrefix::HIPPIUS)?;

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    let (_, previous_of_first) = founder
        .publish_recovery_key(first_recovery.verifying_key())
        .await?;
    assert_eq!(
        previous_of_first, None,
        "nothing was live before the first call"
    );

    let (named, previous_of_second) = founder
        .publish_recovery_key(second_recovery.verifying_key())
        .await?;
    assert_eq!(
        previous_of_second,
        Some(first_recovery.verifying_key()),
        "the second call must report the FIRST key as the one it replaced"
    );
    assert_eq!(
        named.trusted_recovery_key(),
        Some(&second_recovery.verifying_key()),
        "the live manifest now names only the second key"
    );
    Ok(())
}

/// A recovery-key publish is ADDITIVE-FORWARD: it writes a new version and
/// leaves every earlier version's object exactly as it was.
///
/// That is what keeps an older binary — one whose `signing_bytes` has no
/// `MANIFEST_DOMAIN_V2` branch — able to read the team. Such a binary
/// cannot verify a recovery-carrying manifest, skips it, and would find
/// NOTHING left if the recovery key had been written over version 0 in
/// place: `load_manifest` returns `None`, which every reader interprets as
/// an OPEN team, silently switching membership filtering off for the whole
/// roster. Leaving the genesis untouched means the old binary still elects
/// it and still reads the frozen roster.
#[tokio::test]
async fn publish_recovery_key_leaves_the_v1_genesis_object_byte_identical() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let alice = store_over(bucket.clone(), [6_u8; 32])?;
    let recovery = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;
    let genesis_key = format!("{TEAM}/_manifest/{:020}", 0_u64);

    // A fresh provision: membership first, with no recovery key, so the
    // genesis is signed under the v1 domain and layout.
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            alice.author.clone(),
        ]))
        .await?;
    let genesis_before = bucket.get(&genesis_key).await?;

    founder
        .publish_recovery_key(recovery.verifying_key())
        .await?;

    assert_eq!(
        bucket.get(&genesis_key).await?,
        genesis_before,
        "the genesis object must not be rewritten by a recovery-key publish"
    );

    let genesis: TeamManifest = serde_json::from_slice(&genesis_before)?;
    assert_eq!(
        genesis.recovery_key, None,
        "the genesis names no recovery key, so its signed bytes stay on the v1 domain \
         (see manifest.rs's `recovery_free_manifest_is_bitwise_v1`) — a v1-only binary \
         verifies it byte for byte"
    );
    assert!(
        genesis.verify(),
        "the untouched genesis still verifies on its own"
    );
    assert_eq!(
        genesis.members,
        BTreeSet::from([founder.author.clone(), alice.author.clone()]),
        "an old binary reads the real roster from it — a frozen team, never an open one"
    );
    Ok(())
}

/// The replay attack the version-monotonic rule and the canonical-key
/// binding exist to stop, driven entirely through the public store API.
///
/// The founder names recovery key R1, then replaces it with R2. An
/// attacker with WRITE-ONLY bucket access saved the object naming R1 and
/// replays it under a key that lists ahead of every canonical one, then
/// publishes their own manifest signed by the leaked R1.
#[tokio::test]
async fn a_retired_recovery_key_cannot_be_replayed_back_into_authority() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let leaked = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;
    let fresh = Sr25519Signer::from_seed_with_prefix(&[14_u8; 32], NetworkPrefix::HIPPIUS)?;

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    let (naming_leaked, _) = founder.publish_recovery_key(leaked.verifying_key()).await?;
    let (naming_fresh, replaced) = founder.publish_recovery_key(fresh.verifying_key()).await?;

    assert_eq!(
        replaced,
        Some(leaked.verifying_key()),
        "the second call retires the first key"
    );
    assert_eq!(
        (naming_leaked.version, naming_fresh.version),
        (1, 2),
        "each recovery-key change is its own forward link, never an overwrite"
    );
    let saved = bucket
        .get(&format!("{TEAM}/_manifest/{:020}", naming_leaked.version))
        .await?;

    // The replay: the saved pre-retirement object under an attacker-chosen
    // key that sorts before every canonical zero-padded one.
    bucket.put(&format!("{TEAM}/_manifest/!a"), saved).await?;
    // The takeover: a manifest signed by the leaked key, at the next
    // version, self-consistent and validly signed.
    let takeover = TeamManifest::create_signed(
        &leaked,
        TEAM.to_string(),
        BTreeSet::from([leaked.author_ss58()]),
        naming_fresh.version.saturating_add(1),
    );
    publish_manifest(bucket.as_ref(), &takeover).await?;

    let live = load_manifest(bucket.as_ref(), TEAM, Some(&founder.author))
        .await?
        .ok_or("the founder's chain must still elect")?;
    assert_eq!(
        live.founder, founder.author,
        "a replayed pre-retirement manifest must not hand the team to the leaked key"
    );
    assert_eq!(
        live.trusted_recovery_key(),
        Some(&fresh.verifying_key()),
        "the retirement still governs after the replay"
    );
    assert!(
        !live.members.contains(&leaked.author_ss58()),
        "the takeover manifest never takes effect"
    );
    Ok(())
}

#[tokio::test]
async fn publish_recovery_key_refuses_a_non_founder() -> TestResult {
    // A non-founder signer must never be able to name a recovery key —
    // that would let anyone with a store handle mint their own escape
    // hatch into someone else's team.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let outsider = store_over(bucket.clone(), [6_u8; 32])?;
    let recovery = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    let result = outsider
        .publish_recovery_key(recovery.verifying_key())
        .await;
    assert!(
        matches!(result, Err(MemError::Unauthorized(_))),
        "a non-founder must be refused: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn publish_recovery_key_refuses_when_no_manifest_published() -> TestResult {
    // An open team (no membership manifest yet) has no live founder or
    // membership to attach a recovery key to.
    let founder = build_store()?;
    let recovery = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;

    let result = founder.publish_recovery_key(recovery.verifying_key()).await;
    assert!(
        matches!(result, Err(MemError::ManifestUnavailable { .. })),
        "naming a recovery key on an open team must be refused: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn publish_recovery_key_refuses_the_identity_point() -> TestResult {
    // I4: the type-level "no None" argument only means unrepresentable at
    // the Option layer — the identity point is still a legal
    // `VerifyingKey` bit pattern, so it needs its OWN runtime screen.
    let founder = build_store()?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    let result = founder
        .publish_recovery_key(VerifyingKey::new([0_u8; 32]))
        .await;
    assert!(
        matches!(result, Err(MemError::Malformed(_))),
        "the identity point must never be nameable as a recovery key: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn recover_founder_publishes_the_new_founder_at_the_next_version() -> TestResult {
    // The exact call the CLI's `recover` makes: given the seed matching
    // the live manifest's named recovery key, publish a fresh manifest —
    // signed by that recovery identity, who becomes the new founder — at
    // the next version, carrying members forward and naming a fresh
    // recovery key.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let recovery = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;
    let fresh_recovery =
        Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder
        .publish_recovery_key(recovery.verifying_key())
        .await?;

    // The recovering operator's OWN local store identity is irrelevant —
    // authority comes only from the `recovery_signer` argument, never
    // `self.signer`/`self.author`.
    let operator = store_over(bucket.clone(), [99_u8; 32])?;
    let recovered = operator
        .recover_founder(&recovery, fresh_recovery.verifying_key())
        .await?;

    // v0 membership, v1 the recovery-key naming, v2 the recovery itself:
    // every publish path is a forward link, so the versions simply count up.
    assert_eq!(
        recovered.version, 2,
        "recovery advances to the next version"
    );
    assert_eq!(recovered.founder, recovery.author_ss58());
    // `live.members` is carried forward, PLUS the recovery identity itself:
    // `create_signed_with_recovery` always inserts the signer (the new
    // founder) into members, so a recovered founder is never locked out of
    // their own team's roster.
    assert_eq!(
        recovered.members,
        BTreeSet::from([founder.author.clone(), recovery.author_ss58()]),
        "the old members are carried forward, and the new founder is a member too"
    );
    assert_eq!(
        recovered.trusted_recovery_key(),
        Some(&fresh_recovery.verifying_key()),
        "a fresh recovery key is named — the escape hatch never closes after one use"
    );

    let live = load_manifest(bucket.as_ref(), TEAM, None).await?;
    assert_eq!(
        live.as_ref().map(|m| m.version),
        Some(2),
        "load_manifest elects the recovered manifest as live"
    );
    Ok(())
}

#[tokio::test]
async fn recover_founder_refuses_a_mismatched_seed() -> TestResult {
    // A seed that does not match the published recovery key must never
    // authorize a takeover.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let recovery = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;
    let impostor = Sr25519Signer::from_seed_with_prefix(&[13_u8; 32], NetworkPrefix::HIPPIUS)?;
    let fresh_recovery =
        Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder
        .publish_recovery_key(recovery.verifying_key())
        .await?;

    let operator = store_over(bucket, [99_u8; 32])?;
    let result = operator
        .recover_founder(&impostor, fresh_recovery.verifying_key())
        .await;
    assert!(
        matches!(result, Err(MemError::Unauthorized(_))),
        "a mismatched seed must be refused: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn recover_founder_refuses_when_no_manifest_published() -> TestResult {
    let operator = build_store()?;
    let recovery = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;
    let fresh_recovery =
        Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;

    let result = operator
        .recover_founder(&recovery, fresh_recovery.verifying_key())
        .await;
    assert!(
        matches!(result, Err(MemError::ManifestUnavailable { .. })),
        "recovering an open team must be refused: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn recover_founder_refuses_the_identity_point_as_fresh_key() -> TestResult {
    // I4: mirrors `publish_recovery_key`'s identity-point screen — a
    // recovery that named the identity point as its NEXT recovery key
    // would leave the escape hatch standing open to anyone, which is the
    // exact hazard `trusted_recovery_key()`'s read-side screen exists to
    // keep out; refusing it here is what makes that premise actually true.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let recovery = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder
        .publish_recovery_key(recovery.verifying_key())
        .await?;

    let operator = store_over(bucket, [99_u8; 32])?;
    let result = operator
        .recover_founder(&recovery, VerifyingKey::new([0_u8; 32]))
        .await;
    assert!(
        matches!(result, Err(MemError::Malformed(_))),
        "the identity point must never be nameable as the fresh recovery key: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn recover_founder_works_when_the_store_is_still_pinned_to_the_old_founder() -> TestResult {
    // The REALISTIC `recover` scenario: the operator's config still pins
    // `founder_ss58` to the OLD (now-lost) founder — nobody has re-pinned
    // it yet, which is exactly why `recover`'s printed banner insists on
    // it. The pin only fixes where the chain ANCHORS; the walk itself
    // must still elect the recovered manifest as live even under a stale
    // pin, both for `recover_founder` itself and for every reader after.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let old_founder_ss58 = founder.author.clone();
    let recovery = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;
    let fresh_recovery =
        Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder
        .publish_recovery_key(recovery.verifying_key())
        .await?;

    // The recovering operator's store is pinned to the OLD founder —
    // exactly what `cfg.build_store()` produces from an un-updated
    // config.
    let operator = store_over(bucket.clone(), [99_u8; 32])?
        .with_pinned_founder(Some(old_founder_ss58.clone()));
    let recovered = operator
        .recover_founder(&recovery, fresh_recovery.verifying_key())
        .await?;
    assert_eq!(recovered.founder, recovery.author_ss58());

    // A FRESH store, still pinned to the OLD founder, must still elect
    // the recovered manifest as live.
    let still_pinned_reader =
        store_over(bucket, [77_u8; 32])?.with_pinned_founder(Some(old_founder_ss58));
    let live = still_pinned_reader
        .membership_manifest()
        .await?
        .ok_or("the recovered manifest must load even under the stale pin")?;
    assert_eq!(live.founder, recovery.author_ss58());
    assert_eq!(
        live.version, 2,
        "v0 membership, v1 recovery key, v2 recovery"
    );
    Ok(())
}

#[tokio::test]
async fn no_manifest_team_is_open() -> TestResult {
    // The backward-compatible / dogfood path: with NO manifest published, a
    // team is open, so an author not on any list still converges.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let a = store_over(bucket.clone(), SOLO_SEED)?;
    let b = store_over(bucket.clone(), [6_u8; 32])?;

    a.remember(sample_input()).await?;
    let b_note = b
        .remember(RememberInput {
            force: true,
            repo: RepoScope::Global,
            ..sample_input()
        })
        .await?;

    a.sync().await?;
    assert!(
        a.index.locate(b_note)?.is_some(),
        "with no manifest the team is open: an unlisted author's note still converges"
    );
    Ok(())
}

#[tokio::test]
async fn non_founder_cannot_change_membership() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let other = store_over(bucket.clone(), [6_u8; 32])?;

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    // A non-founder may not publish a new membership manifest.
    let err = other
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            other.author.clone(),
        ]))
        .await
        .err()
        .ok_or("a non-founder must not change membership")?;
    assert!(format!("{err}").contains("founder"), "got: {err}");
    Ok(())
}

#[tokio::test]
async fn members_reflects_published_manifest() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    assert!(
        founder.members().await?.is_empty(),
        "no manifest -> empty (open) member set"
    );

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    let members = founder.members().await?;
    assert!(members.contains(&founder.author), "the founder is a member");
    assert_eq!(members.len(), 1, "exactly the founder is listed");
    Ok(())
}

/// A REMOVED member's fresh machine must still adopt its own durable chain
/// head. The head re-seed searches this author's own ops in the RAW verified
/// view — their ops are filtered from the members view once the manifest drops
/// them, and a re-seed that only looked there would find nothing, adopt
/// `(0, GENESIS_PREV)`, and the author's next write would fork a SECOND
/// genesis-rooted chain: every teammate's read then quarantines part of that
/// author's history forever (and the orphan sweep refuses to run team-wide).
/// Own ops are signature-bound to the author's key, so seeding from the raw
/// view cannot reintroduce the non-member lamport-poisoning the members-view
/// mint seed closes.
#[tokio::test]
async fn a_removed_members_fresh_machine_does_not_fork_its_own_chain() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let member = store_over(bucket.clone(), [6_u8; 32])?;

    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            member.author.clone(),
        ]))
        .await?;
    founder.remember(sample_input()).await?;

    // The member writes twice while still on the manifest.
    member.sync().await?;
    for n in 0..2 {
        let mut input = sample_input();
        input.summary = format!("member note {n}");
        input.body = format!("member body {n}");
        member.remember(input).await?;
    }

    // The founder removes the member; their sub-token is not yet revoked, so
    // the bucket still accepts their writes.
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    // The removed member starts FRESH — same identity, empty clock (a new
    // machine, or wiped local state) — syncs, and writes once more.
    let fresh = store_over(bucket.clone(), [6_u8; 32])?;
    fresh.sync().await?;
    let mut last = sample_input();
    last.summary = "written after removal from a fresh machine".to_string();
    last.body = "must extend the existing chain, not fork from genesis".to_string();
    fresh.remember(last).await?;

    // The author's chain must still be ONE genesis-rooted chain: no reader
    // quarantines it, and the new op links to the pre-removal head.
    let (ops, quarantined) = founder
        .oplog
        .read_all_reporting_quarantine(founder.team())
        .await?;
    assert!(
        quarantined.is_empty(),
        "the removed member's post-removal write must not fork their chain: {quarantined:?}"
    );
    let theirs: Vec<&Op> = ops.iter().filter(|op| op.author == member.author).collect();
    assert_eq!(
        theirs.len(),
        3,
        "two pre-removal ops + the post-removal one"
    );
    assert_eq!(
        theirs[2].prev_op_hash,
        theirs[1].hash(),
        "the post-removal op must chain onto the author's own durable head"
    );
    assert!(
        theirs[2].lamport > theirs[1].lamport,
        "the post-removal op must mint strictly above the author's own last lamport"
    );
    Ok(())
}

/// A non-member's op must never advance a member's mint clock. `read_verified`
/// does not check membership, so a hostile bucket writer (here an outsider to a
/// closed team) can land validly-signed ops whose lamport runs above every
/// member's — at the extreme `u64::MAX`, which would saturate every member's
/// clock permanently and raise unclearable false `HeadRegression`s on reconcile.
/// The mint clock must seed from the MEMBER-filtered view, so a member's next op
/// orders off member causality alone, never the outsider's inflated lamport.
#[tokio::test]
async fn a_non_members_high_lamport_does_not_poison_a_members_mint_clock() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let outsider = store_over(bucket.clone(), [6_u8; 32])?;

    // Closed team: only the founder is a member; the outsider's ops verify but
    // never converge — and must never touch the founder's clock.
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder.remember(sample_input()).await?;

    // The outsider drives its own lamport well above the founder's by writing
    // several ops of its own.
    outsider.sync().await?;
    for n in 0..3 {
        let mut input = sample_input();
        input.summary = format!("outsider note {n}");
        input.body = format!("outsider body {n}");
        outsider.remember(input).await?;
    }

    // The founder syncs (seeing the outsider's higher-lamport, non-member ops)
    // then writes again.
    founder.sync().await?;
    let mut later = sample_input();
    later.summary = "the founder's post-sync note".to_string();
    later.body = "must order off member causality, not the outsider".to_string();
    let founder_latest = founder.remember(later).await?;

    // The founder's newest op must order off its own (member) causality, staying
    // below the outsider's inflated tip rather than leaping past it.
    let ops = founder.oplog.read_all(founder.team()).await?;
    let outsider_tip = ops
        .iter()
        .filter(|op| op.author == outsider.author)
        .map(|op| op.lamport)
        .max()
        .ok_or("the outsider must have written ops")?;
    let founder_new = ops
        .iter()
        .find(|op| op.note_id == founder_latest)
        .ok_or("the founder's latest op must be in the log")?
        .lamport;

    assert!(
        founder_new < outsider_tip,
        "the founder's mint clock must ignore the non-member's inflated lamport: \
         founder_new={founder_new}, outsider_tip={outsider_tip}"
    );
    Ok(())
}

/// After `recover` moves the team from F1 to F2 and F2 removes C, a machine
/// whose `founder_ss58` pin still names F1 must accept its own durable marker
/// signed by F2 when the newest manifest is deleted from the bucket: it keeps
/// the newer roster, does not overwrite its marker with the older manifest,
/// and `rotate_key` does not wrap the new epoch to the removed member.
#[tokio::test]
async fn durable_marker_survives_rollback_after_founder_recovery_under_stale_pin() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let f1 = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let f1_ss58 = f1.author.clone();
    let f2_seed = [11_u8; 32];
    let f2_signer = Sr25519Signer::from_seed_with_prefix(&f2_seed, NetworkPrefix::HIPPIUS)?;
    let f3_signer = Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;
    let (m, c) = publish_m_and_c(&bucket).await?;

    // Publish F2's own member key so F2 can rotate after recovery.
    let f2_identity =
        crate::Identity::from_seed(zeroize::Zeroizing::new(f2_seed), NetworkPrefix::HIPPIUS)?;
    let f2_store = store_over(Arc::clone(&bucket), f2_seed)?;
    f2_store.join_as_member(&f2_identity).await?;

    // v0: F1 lists {F1, M, C}. v1: F1 names F2 as recovery key.
    f1.publish_membership(BTreeSet::from([f1_ss58.clone(), m.clone(), c.clone()]))
        .await?;
    f1.publish_recovery_key(f2_signer.verifying_key()).await?;

    // v2: recovery moves the team from F1 to F2 (C still listed).
    let recovered = store_over(Arc::clone(&bucket), [99_u8; 32])?
        .with_pinned_founder(Some(f1_ss58.clone()))
        .recover_founder(&f2_signer, f3_signer.verifying_key())
        .await?;
    assert_eq!(recovered.version, 2);

    // v3: F2 removes C, leaving {F2, M}.
    f2_store
        .publish_membership(BTreeSet::from([f2_store.author.clone(), m.clone()]))
        .await?;

    // A machine running as F2 with the STALE F1 pin applies v3 and persists it
    // to its durable marker.
    let marker = Arc::new(InMemoryMarker::default());
    let warm = store_over(Arc::clone(&bucket), f2_seed)?
        .with_pinned_founder(Some(f1_ss58.clone()))
        .with_manifest_marker(Some(marker.clone() as Arc<dyn ManifestMarker>));
    let applied = warm
        .membership_manifest()
        .await?
        .ok_or("v3 must load under the stale pin")?;
    assert_eq!(applied.version, 3);
    assert_eq!(applied.founder, f2_store.author);
    assert!(!applied.members.contains(&c));

    // Delete v3 from the bucket, leaving v0..=v2 where C is still a member.
    bucket
        .delete(&format!("{TEAM}/_manifest/{:020}", 3_u64))
        .await?;

    // A restarted F2 store with the stale F1 pin keeps v3 from its marker,
    // leaves the marker at v3, and does not wrap the rotated key to C.
    let restarted = store_over(Arc::clone(&bucket), f2_seed)?
        .with_pinned_founder(Some(f1_ss58))
        .with_manifest_marker(Some(marker.clone() as Arc<dyn ManifestMarker>));
    let held = restarted
        .membership_manifest()
        .await?
        .ok_or("restarted store must keep v3 from its durable marker")?;
    assert_eq!(held.version, 3);
    assert!(!held.members.contains(&c), "C must stay removed");
    assert_eq!(
        marker.load().await?.map(|manifest| manifest.version),
        Some(3),
        "the durable marker must not be overwritten with older v2"
    );

    let rotation = restarted.rotate_key(0).await?;
    assert!(rotation.wrapped.contains(&m), "{:?}", rotation.wrapped);
    assert!(
        rotation.wrapped.contains(&f2_store.author),
        "{:?}",
        rotation.wrapped
    );
    assert!(
        !rotation.wrapped.contains(&c),
        "rotate_key must not wrap to removed member C: {:?}",
        rotation.wrapped
    );
    Ok(())
}

/// With the recovery manifest (v2) and the newest manifest (v3) both missing,
/// the restarted stale-pin store still keeps v3 from its marker.
#[tokio::test]
async fn durable_marker_survives_deletion_of_recovery_and_newest_manifests() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let f1 = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let f1_ss58 = f1.author.clone();
    let f2_seed = [11_u8; 32];
    let f2_signer = Sr25519Signer::from_seed_with_prefix(&f2_seed, NetworkPrefix::HIPPIUS)?;
    let f3_signer = Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;
    let (m, c) = publish_m_and_c(&bucket).await?;

    f1.publish_membership(BTreeSet::from([f1_ss58.clone(), m.clone(), c.clone()]))
        .await?;
    f1.publish_recovery_key(f2_signer.verifying_key()).await?;
    store_over(Arc::clone(&bucket), [99_u8; 32])?
        .with_pinned_founder(Some(f1_ss58.clone()))
        .recover_founder(&f2_signer, f3_signer.verifying_key())
        .await?;
    let f2_store = store_over(Arc::clone(&bucket), f2_seed)?;
    f2_store
        .publish_membership(BTreeSet::from([f2_store.author.clone(), m.clone()]))
        .await?;

    let marker = Arc::new(InMemoryMarker::default());
    let warm = store_over(Arc::clone(&bucket), READER_SEED)?
        .with_pinned_founder(Some(f1_ss58.clone()))
        .with_manifest_marker(Some(marker.clone() as Arc<dyn ManifestMarker>));
    assert_eq!(
        warm.membership_manifest().await?.map(|m| m.version),
        Some(3)
    );

    // Delete both v2 (recovery) and v3 (removal).
    bucket
        .delete(&format!("{TEAM}/_manifest/{:020}", 2_u64))
        .await?;
    bucket
        .delete(&format!("{TEAM}/_manifest/{:020}", 3_u64))
        .await?;

    let restarted = store_over(Arc::clone(&bucket), READER_SEED)?
        .with_pinned_founder(Some(f1_ss58))
        .with_manifest_marker(Some(marker.clone() as Arc<dyn ManifestMarker>));
    let held = restarted
        .membership_manifest()
        .await?
        .ok_or("v3 must still be elected via v1's named recovery key")?;
    assert_eq!(held.version, 3);
    assert_eq!(held.founder, f2_store.author);
    assert!(!held.members.contains(&c));
    assert_eq!(
        marker.load().await?.map(|manifest| manifest.version),
        Some(3),
        "marker must stay at v3 rather than being overwritten by v1"
    );
    Ok(())
}

/// A durable marker signed by a RETIRED recovery key must NOT be accepted:
/// `elect_live` sees the retiring manifest in the bucket and refuses to chain
/// onto the retired key.
#[tokio::test]
async fn durable_marker_signed_by_retired_recovery_key_is_rejected() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let f1 = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let f1_ss58 = f1.author.clone();
    let alice = store_over(Arc::clone(&bucket), [6_u8; 32])?;
    let retired = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;
    let active = Sr25519Signer::from_seed_with_prefix(&[14_u8; 32], NetworkPrefix::HIPPIUS)?;

    // v0: {F1, Alice}; v1: F1 names `retired`; v2: F1 replaces it with `active`.
    f1.publish_membership(BTreeSet::from([f1_ss58.clone(), alice.author.clone()]))
        .await?;
    f1.publish_recovery_key(retired.verifying_key()).await?;
    f1.publish_recovery_key(active.verifying_key()).await?;

    // Plant a v3 marker signed by the RETIRED recovery key that drops Alice.
    let stale_takeover = TeamManifest::create_signed(
        &retired,
        TEAM.to_owned(),
        BTreeSet::from([retired.author_ss58()]),
        3,
    );
    let marker = Arc::new(InMemoryMarker::default());
    marker.store(&stale_takeover).await?;

    let store = store_over(Arc::clone(&bucket), READER_SEED)?
        .with_pinned_founder(Some(f1_ss58.clone()))
        .with_manifest_marker(Some(marker.clone() as Arc<dyn ManifestMarker>));
    let live = store
        .membership_manifest()
        .await?
        .ok_or("v2 from the bucket must govern")?;
    assert_eq!(live.version, 2);
    assert_eq!(live.founder, f1_ss58);
    assert!(
        live.members.contains(&alice.author),
        "a retired recovery key's marker must not take over membership"
    );
    assert_eq!(
        marker.load().await?.map(|manifest| manifest.version),
        Some(2),
        "the rejected marker is replaced by the live bucket manifest"
    );
    Ok(())
}

/// On an unpinned team after founder recovery (v0 and v1 by F1, v1 names
/// recovery key F2, v2 is the recovery signed by F2), a local marker signed by
/// the OLD founder F1 at version 99 must be rejected: the live bucket manifest
/// v2 with F2 as founder must govern.
#[tokio::test]
async fn unpinned_post_recovery_rejects_old_founder_marker() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let f1 = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let f1_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let alice = store_over(Arc::clone(&bucket), [6_u8; 32])?;
    let f2_signer = Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], NetworkPrefix::HIPPIUS)?;
    let f3_signer = Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;

    // v0: F1 lists {F1, Alice}; v1: F1 names F2 as recovery key; v2: F2 recovers.
    f1.publish_membership(BTreeSet::from([f1.author.clone(), alice.author.clone()]))
        .await?;
    f1.publish_recovery_key(f2_signer.verifying_key()).await?;
    let recovered = store_over(Arc::clone(&bucket), [99_u8; 32])?
        .recover_founder(&f2_signer, f3_signer.verifying_key())
        .await?;
    assert_eq!(recovered.version, 2);

    // Plant a local marker signed by the OLD founder F1 at version 99.
    let stale_old_founder = TeamManifest::create_signed(
        &f1_signer,
        TEAM.to_owned(),
        BTreeSet::from([f1.author.clone()]),
        99,
    );
    let marker = Arc::new(InMemoryMarker::default());
    marker.store(&stale_old_founder).await?;

    // Unpinned reader must elect v2 with F2 as founder, not v99 with F1.
    let reader = store_over(Arc::clone(&bucket), READER_SEED)?
        .with_manifest_marker(Some(marker.clone() as Arc<dyn ManifestMarker>));
    let live = reader
        .membership_manifest()
        .await?
        .ok_or("v2 from the bucket must govern")?;
    assert_eq!(live.version, 2);
    assert_eq!(live.founder, f2_signer.author_ss58());
    assert!(
        live.members.contains(&alice.author),
        "old founder's v99 marker must not displace recovered v2"
    );
    assert_eq!(
        marker
            .load()
            .await?
            .map(|manifest| (manifest.version, manifest.founder)),
        Some((2, f2_signer.author_ss58())),
        "the rejected old-founder marker is replaced by v2"
    );
    Ok(())
}

/// On an unpinned team after founder recovery, when the newest manifest (v3,
/// signed by F2 removing C) is deleted from the bucket, a restarted F2 machine
/// keeps its genuine F2 v3 marker and rotation does not wrap to removed C.
#[tokio::test]
async fn unpinned_post_recovery_keeps_f2_marker_when_newest_manifest_deleted() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let f1 = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let f1_ss58 = f1.author.clone();
    let f2_seed = [11_u8; 32];
    let f2_signer = Sr25519Signer::from_seed_with_prefix(&f2_seed, NetworkPrefix::HIPPIUS)?;
    let f3_signer = Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;
    let (m, c) = publish_m_and_c(&bucket).await?;

    let f2_identity =
        crate::Identity::from_seed(zeroize::Zeroizing::new(f2_seed), NetworkPrefix::HIPPIUS)?;
    let f2_store = store_over(Arc::clone(&bucket), f2_seed)?;
    f2_store.join_as_member(&f2_identity).await?;

    // v0: F1 lists {F1, M, C}; v1: F1 names F2; v2: F2 recovers; v3: F2 removes C.
    f1.publish_membership(BTreeSet::from([f1_ss58, m.clone(), c.clone()]))
        .await?;
    f1.publish_recovery_key(f2_signer.verifying_key()).await?;
    let recovered = store_over(Arc::clone(&bucket), [99_u8; 32])?
        .recover_founder(&f2_signer, f3_signer.verifying_key())
        .await?;
    assert_eq!(recovered.version, 2);
    f2_store
        .publish_membership(BTreeSet::from([f2_store.author.clone(), m.clone()]))
        .await?;

    // Warm unpinned F2 store applies v3 and persists it to its marker.
    let marker = Arc::new(InMemoryMarker::default());
    let warm = store_over(Arc::clone(&bucket), f2_seed)?
        .with_manifest_marker(Some(marker.clone() as Arc<dyn ManifestMarker>));
    let applied = warm
        .membership_manifest()
        .await?
        .ok_or("v3 must load on unpinned store")?;
    assert_eq!(applied.version, 3);
    assert_eq!(applied.founder, f2_store.author);
    assert!(!applied.members.contains(&c));

    // Delete v3 from the bucket, leaving v0..=v2 where C is still a member.
    bucket
        .delete(&format!("{TEAM}/_manifest/{:020}", 3_u64))
        .await?;

    // Restarted unpinned F2 store keeps v3 from its marker and does not wrap C.
    let restarted = store_over(Arc::clone(&bucket), f2_seed)?
        .with_manifest_marker(Some(marker.clone() as Arc<dyn ManifestMarker>));
    let held = restarted
        .membership_manifest()
        .await?
        .ok_or("restarted unpinned store must keep v3 from its durable marker")?;
    assert_eq!(held.version, 3);
    assert_eq!(held.founder, f2_store.author);
    assert!(!held.members.contains(&c), "C must stay removed");
    assert_eq!(
        marker.load().await?.map(|manifest| manifest.version),
        Some(3),
        "the durable marker must stay at v3"
    );

    let rotation = restarted.rotate_key(0).await?;
    assert!(rotation.wrapped.contains(&m), "{:?}", rotation.wrapped);
    assert!(
        rotation.wrapped.contains(&f2_store.author),
        "{:?}",
        rotation.wrapped
    );
    assert!(
        !rotation.wrapped.contains(&c),
        "rotate_key must not wrap to removed member C: {:?}",
        rotation.wrapped
    );
    Ok(())
}

/// Under a stale F1 pin, when the marker holds a genuine post-recovery F2
/// manifest (v2) and the bucket has moved on to a newer genuine F2 manifest
/// (v3), the newer v3 is elected and stored in the marker.
#[tokio::test]
async fn stale_pin_advances_marker_when_bucket_has_newer_f2_manifest() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let f1 = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let f1_ss58 = f1.author.clone();
    let f2_seed = [11_u8; 32];
    let f2_signer = Sr25519Signer::from_seed_with_prefix(&f2_seed, NetworkPrefix::HIPPIUS)?;
    let f3_signer = Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;
    let (m, c) = publish_m_and_c(&bucket).await?;

    // v0: F1 lists {F1, M, C}; v1: F1 names F2; v2: F2 recovers (C still listed).
    f1.publish_membership(BTreeSet::from([f1_ss58.clone(), m.clone(), c.clone()]))
        .await?;
    f1.publish_recovery_key(f2_signer.verifying_key()).await?;
    let recovered = store_over(Arc::clone(&bucket), [99_u8; 32])?
        .with_pinned_founder(Some(f1_ss58.clone()))
        .recover_founder(&f2_signer, f3_signer.verifying_key())
        .await?;
    assert_eq!(recovered.version, 2);

    // A stale-F1-pinned machine loads v2 and persists it in its marker.
    let marker = Arc::new(InMemoryMarker::default());
    let warm = store_over(Arc::clone(&bucket), READER_SEED)?
        .with_pinned_founder(Some(f1_ss58.clone()))
        .with_manifest_marker(Some(marker.clone() as Arc<dyn ManifestMarker>));
    assert_eq!(
        warm.membership_manifest()
            .await?
            .map(|manifest| manifest.version),
        Some(2)
    );
    assert_eq!(
        marker.load().await?.map(|manifest| manifest.version),
        Some(2)
    );

    // Bucket moves on: F2 publishes v3 removing C.
    let f2_store = store_over(Arc::clone(&bucket), f2_seed)?;
    f2_store
        .publish_membership(BTreeSet::from([f2_store.author.clone(), m]))
        .await?;

    // Restarted stale-F1-pinned store sees newer v3, uses it, and updates its marker.
    let restarted = store_over(Arc::clone(&bucket), READER_SEED)?
        .with_pinned_founder(Some(f1_ss58))
        .with_manifest_marker(Some(marker.clone() as Arc<dyn ManifestMarker>));
    let live = restarted
        .membership_manifest()
        .await?
        .ok_or("newer v3 from the bucket must govern")?;
    assert_eq!(live.version, 3);
    assert_eq!(live.founder, f2_store.author);
    assert!(!live.members.contains(&c));
    assert_eq!(
        marker
            .load()
            .await?
            .map(|manifest| (manifest.version, manifest.founder)),
        Some((3, f2_store.author)),
        "the durable marker must advance to newer v3"
    );
    Ok(())
}

/// A [`BlobStore`] whose `get` returns a configured error for selected keys,
/// letting store-level tests verify `accepted_wrap_at` on oversized wrap slots
/// vs ordinary storage faults.
struct KeyFaultBlob {
    inner: MemoryBlobStore,
    oversized: Mutex<BTreeSet<String>>,
    storage_err: Mutex<BTreeSet<String>>,
}

impl KeyFaultBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            oversized: Mutex::new(BTreeSet::new()),
            storage_err: Mutex::new(BTreeSet::new()),
        }
    }
}

#[async_trait::async_trait]
impl BlobStore for KeyFaultBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.oversized
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
        self.storage_err
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
        self.inner.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        if self
            .storage_err
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(key)
        {
            return Err(MemError::Storage(format!(
                "injected storage fault on {key}"
            )));
        }
        if self
            .oversized
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(key)
        {
            return Err(MemError::BlobTooLarge {
                key: key.to_owned(),
                cap: 64 * 1024,
            });
        }
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let mut keys = self.inner.list(prefix).await?;
        for set in [&self.oversized, &self.storage_err] {
            for key in set.lock().unwrap_or_else(PoisonError::into_inner).iter() {
                if key.starts_with(prefix) && !keys.contains(key) {
                    keys.push(key.clone());
                }
            }
        }
        keys.sort();
        Ok(keys)
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// `accepted_wrap_at` (exercised through `share_epoch_keys`) treats an
/// oversized founder wrap slot as unaccepted (so the member shares the epoch),
/// treats an oversized member wrap slot as unaccepted (so the epoch is skipped),
/// and still returns an ordinary storage error.
#[tokio::test]
async fn accepted_wrap_at_treats_oversized_as_unaccepted_and_propagates_storage_error() -> TestResult
{
    const FOUNDER_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    let raw = Arc::new(KeyFaultBlob::new());
    let blob: Arc<dyn BlobStore> = raw.clone();
    let (founder, member, member_identity, _note) =
        epoch_one_stranded_for_the_founder(&blob).await?;
    let founder_identity = crate::derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
    founder.join_as_member(&founder_identity).await?;

    // Oversized founder wrap slot at epoch 1 is unaccepted -> member shares epoch 1.
    let founder_slot = crate::wrapped_key_key(TEAM, 1, founder.author.as_str());
    raw.oversized
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(founder_slot.clone());
    assert_eq!(member.share_epoch_keys(&member_identity).await?.shared, [1]);

    // Oversized member wrap slot at epoch 1 is unaccepted -> member skips epoch 1.
    let member_slot = crate::wrapped_key_key(TEAM, 1, member.author.as_str());
    raw.oversized
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(member_slot);
    let skipped = member.share_epoch_keys(&member_identity).await?;
    assert!(skipped.shared.is_empty(), "{skipped:?}");
    assert_eq!(skipped.skipped, [1]);

    // Ordinary storage error on the founder slot is still returned.
    raw.storage_err
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(founder_slot);
    let err = member.share_epoch_keys(&member_identity).await;
    assert!(
        matches!(err, Err(MemError::Storage(_))),
        "ordinary storage errors must still be returned: {err:?}"
    );
    Ok(())
}

/// Build a genuinely signed [`MemberKey`] with a chosen `x25519_public` (for
/// example a low-order point).
fn signed_member_key_with_raw_x25519(signer: &Sr25519Signer, x25519_public: [u8; 32]) -> MemberKey {
    let mut key = MemberKey {
        ss58: signer.author_ss58(),
        x25519_public,
        key_owner: signer.verifying_key(),
        sig: Signature::new([0u8; 64]),
    };
    let msg = key.signing_bytes();
    key.sig = signer.sign(&msg);
    key
}

/// One member whose published `x25519_public` is a low-order point is skipped
/// on `provision_members` and `rotate_key` while the other members succeed;
/// when the founder's own published key is low-order, `rotate_key` still
/// refuses with `FounderHasNoMemberKey` before writing any wrap.
#[tokio::test]
async fn low_order_member_key_does_not_block_provision_or_rotate_but_founder_low_order_refuses()
-> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let good_member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    let bad_seed = [29_u8; 32];
    let bad_signer = Sr25519Signer::from_seed_with_prefix(&bad_seed, NetworkPrefix::HIPPIUS)?;

    let founder_id =
        crate::Identity::from_seed(zeroize::Zeroizing::new(SOLO_SEED), NetworkPrefix::HIPPIUS)?;
    let good_id =
        crate::Identity::from_seed(zeroize::Zeroizing::new(OTHER_SEED), NetworkPrefix::HIPPIUS)?;
    founder.join_as_member(&founder_id).await?;
    good_member.join_as_member(&good_id).await?;

    // Publish a genuinely signed low-order key for `bad_signer`.
    let bad_key = signed_member_key_with_raw_x25519(&bad_signer, [0u8; 32]);
    crate::publish_member_key(blob.as_ref(), TEAM, &bad_key).await?;

    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            good_member.author.clone(),
            bad_signer.author_ss58(),
        ]))
        .await?;

    let provisioned = founder.provision_members().await?;
    assert!(
        provisioned.written.contains(&(0, founder.author.clone()))
            && provisioned
                .written
                .contains(&(0, good_member.author.clone()))
            && !provisioned.written.contains(&(0, bad_signer.author_ss58())),
        "provision must wrap valid members and skip the low-order member: {provisioned:?}"
    );

    let rotated = founder.rotate_key(0).await?;
    assert_eq!(
        rotated.wrapped,
        BTreeSet::from([founder.author.clone(), good_member.author.clone()]),
        "rotate must wrap valid members and skip the low-order member"
    );

    // Replace the founder's own member key with a low-order point: rotate_key
    // must refuse with FounderHasNoMemberKey before writing any epoch-2 wrap.
    let founder_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let bad_founder_key = signed_member_key_with_raw_x25519(&founder_signer, [0u8; 32]);
    crate::publish_member_key(blob.as_ref(), TEAM, &bad_founder_key).await?;

    let refused = founder.rotate_key(1).await;
    assert!(
        matches!(refused, Err(MemError::FounderHasNoMemberKey { .. })),
        "a founder with a low-order key gets no wrap and must be refused: {refused:?}"
    );
    assert!(
        blob.list(&format!("{TEAM}/_keys/{:020}/", 2_u64))
            .await?
            .is_empty(),
        "no epoch-2 wrap may be written when the founder gets no wrap"
    );
    Ok(())
}

/// `join_as_member` keeps a matching published key without rewriting it, refuses
/// a different key with `MemberKeyMismatch` before writing anything, and only
/// `replace_member_key` overwrites it.
#[tokio::test]
async fn join_as_member_keeps_matching_key_and_refuses_different_key() -> TestResult {
    const PHRASE_A: &str = "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    const PHRASE_B: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    let id_a = crate::derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
    let id_b = crate::derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;
    let key_path = format!("{TEAM}/_memberkeys/{}", member.author.as_str());

    // First join publishes `id_a`.
    member.join_as_member(&id_a).await?;
    let initial_bytes = blob.get(&key_path).await?;

    // Re-joining with the same identity does not rewrite the object (sr25519
    // signatures are randomized, so unchanged bytes prove no write happened).
    member.join_as_member(&id_a).await?;
    assert_eq!(blob.get(&key_path).await?, initial_bytes);

    // Joining with a different identity refuses with MemberKeyMismatch and
    // leaves the published key untouched.
    let refused = member.join_as_member(&id_b).await;
    assert!(
        matches!(refused, Err(MemError::MemberKeyMismatch { .. })),
        "different key must be refused: {refused:?}"
    );
    assert_eq!(blob.get(&key_path).await?, initial_bytes);

    // Explicit replacement writes the new key.
    member.replace_member_key(&id_b).await?;
    let loaded = crate::load_member_keys(blob.as_ref(), TEAM).await?;
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].x25519_public, id_b.x25519_public());
    Ok(())
}

/// `share_epoch_keys` must not write a share or report success when the
/// identity used does not match this author's currently published member key
/// (the founder opens the wrap using the currently published key in the AAD,
/// so such a share could never be adopted).
#[tokio::test]
async fn share_epoch_keys_skips_when_identity_does_not_match_published_member_key() -> TestResult {
    const FOUNDER_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    const OTHER_PHRASE: &str =
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member, member_identity, _note) =
        epoch_one_stranded_for_the_founder(&blob).await?;
    let founder_identity = crate::derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
    let replacement_identity = crate::derive_identity(OTHER_PHRASE, NetworkPrefix::HIPPIUS)?;
    founder.join_as_member(&founder_identity).await?;

    // Member replaces its published member key with a different x25519 key:
    // its epoch-1 wrap still opens with `member_identity`, but the founder
    // would check the wrap's AAD against `replacement_identity`.
    member.replace_member_key(&replacement_identity).await?;
    let outcome = member.share_epoch_keys(&member_identity).await?;
    assert!(outcome.shared.is_empty(), "{outcome:?}");
    assert_eq!(outcome.skipped, [1]);
    assert!(
        blob.list(&format!("{TEAM}/_keyshares/")).await?.is_empty(),
        "no share may be written when the identity does not match the published key"
    );

    // With no published member key at all, sharing must also skip without writing.
    blob.delete(&format!("{TEAM}/_memberkeys/{}", member.author.as_str()))
        .await?;
    let missing_key = member.share_epoch_keys(&member_identity).await?;
    assert!(missing_key.shared.is_empty(), "{missing_key:?}");
    assert_eq!(missing_key.skipped, [1]);
    assert!(
        blob.list(&format!("{TEAM}/_keyshares/")).await?.is_empty(),
        "no share may be written when the member has no published key"
    );

    // Control: once the published member key matches again, a normal share is
    // written and adopted by the founder.
    member.join_as_member(&member_identity).await?;
    assert_eq!(member.share_epoch_keys(&member_identity).await?.shared, [1]);
    assert_eq!(
        founder.adopt_shared_epoch_keys(&founder_identity).await?,
        [1]
    );
    Ok(())
}
