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
    // The rotation published version 2 (the same roster, recording its
    // epoch), so the manifests after the one listing C are 1 and 2.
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
    let recovery_seed = [11_u8; 32];
    let recovery = Sr25519Signer::from_seed_with_prefix(&recovery_seed, NetworkPrefix::HIPPIUS)?;
    let recovery_id = crate::Identity::from_seed(
        zeroize::Zeroizing::new(recovery_seed),
        NetworkPrefix::HIPPIUS,
    )?;
    let fresh = Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder
        .publish_recovery_key(recovery.verifying_key())
        .await?;
    let operator = store_over(Arc::clone(&blob), [99_u8; 32])?;
    let recovered = operator
        .recover_founder(
            &recovery,
            fresh.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &recovery_id,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?
        .manifest;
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
    garble_manifest(&blob, 2).await?;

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
    garble_manifest(&blob, 2).await?;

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
    assert_eq!(live.version, 3);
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
        &member.author,
        &member_identity.x25519_public(),
        None,
        1,
        member.signer.as_ref(),
    )?;
    let share = crate::identity::seal_key_share(
        TEAM,
        1,
        &chosen,
        &member_identity.recipient_secret(),
        &founder_identity.x25519_public(),
        None,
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
        &member.author,
        &member_identity.x25519_public(),
        None,
        1,
        member.signer.as_ref(),
    )?;
    // The share is sealed from the member's own valid wrap; the planted
    // wrap is the same ciphertext with the founder named as provisioner.
    let share = crate::identity::seal_key_share(
        TEAM,
        1,
        &chosen,
        &member_identity.recipient_secret(),
        &founder_identity.x25519_public(),
        None,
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
        &writer.author,
        &writer_identity.x25519_public(),
        None,
        1,
        writer.signer.as_ref(),
    )?;
    let share = crate::identity::seal_key_share(
        TEAM,
        1,
        &planted,
        &writer_identity.recipient_secret(),
        &founder_identity.x25519_public(),
        None,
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
        &member.author,
        &identity.x25519_public(),
        None,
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

/// `members_without_wrap` names a joined member that a pinned team with no
/// member list does not provision, and drops it once a wrap reaches it.
#[tokio::test]
async fn members_without_wrap_names_a_joiner_no_wrap_reached() -> TestResult {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let unpinned = store_over(blob.clone(), SOLO_SEED)?;
    let pin = Some(unpinned.author.clone());
    let founder = store_over(blob.clone(), SOLO_SEED)?.with_pinned_founder(pin);
    let identity = crate::derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
    let joiner = store_over(blob.clone(), OTHER_SEED)?;
    joiner.join_as_member(&identity).await?;
    founder.join_as_member(&identity).await?;

    assert!(founder.provision_members().await?.written.is_empty());
    assert_eq!(
        founder.members_without_wrap(0).await?,
        vec![joiner.author.clone()],
        "the founder's own key is left out"
    );

    // Unpinned (open team), the same provision reaches the joiner.
    assert!(!unpinned.provision_members().await?.written.is_empty());
    assert!(founder.members_without_wrap(0).await?.is_empty());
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
        recovery_mldsa65: None,
        member_pq_keys: std::collections::BTreeMap::new(),
        pq_signature: None,
        format: None,
        member_enc_keys: std::collections::BTreeMap::new(),
        retires_v2_wraps: false,
        epoch_versions: std::collections::BTreeMap::new(),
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
    let recovery_seed = [11_u8; 32];
    let recovery = Sr25519Signer::from_seed_with_prefix(&recovery_seed, NetworkPrefix::HIPPIUS)?;
    let recovery_id = crate::Identity::from_seed(
        zeroize::Zeroizing::new(recovery_seed),
        NetworkPrefix::HIPPIUS,
    )?;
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
        .recover_founder(
            &recovery,
            fresh_recovery.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &recovery_id,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?
        .manifest;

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
    let impostor_seed = [13_u8; 32];
    let impostor = Sr25519Signer::from_seed_with_prefix(&impostor_seed, NetworkPrefix::HIPPIUS)?;
    let impostor_id = crate::Identity::from_seed(
        zeroize::Zeroizing::new(impostor_seed),
        NetworkPrefix::HIPPIUS,
    )?;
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
        .recover_founder(
            &impostor,
            fresh_recovery.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &impostor_id,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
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
    let recovery_seed = [11_u8; 32];
    let recovery = Sr25519Signer::from_seed_with_prefix(&recovery_seed, NetworkPrefix::HIPPIUS)?;
    let recovery_id = crate::Identity::from_seed(
        zeroize::Zeroizing::new(recovery_seed),
        NetworkPrefix::HIPPIUS,
    )?;
    let fresh_recovery =
        Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;

    let result = operator
        .recover_founder(
            &recovery,
            fresh_recovery.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &recovery_id,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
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
    let recovery_seed = [11_u8; 32];
    let recovery = Sr25519Signer::from_seed_with_prefix(&recovery_seed, NetworkPrefix::HIPPIUS)?;
    let recovery_id = crate::Identity::from_seed(
        zeroize::Zeroizing::new(recovery_seed),
        NetworkPrefix::HIPPIUS,
    )?;

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder
        .publish_recovery_key(recovery.verifying_key())
        .await?;

    let operator = store_over(bucket, [99_u8; 32])?;
    let result = operator
        .recover_founder(
            &recovery,
            VerifyingKey::new([0_u8; 32]),
            crate::RecoverFounderOptions {
                recovery_identity: &recovery_id,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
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
    let recovery_seed = [11_u8; 32];
    let recovery = Sr25519Signer::from_seed_with_prefix(&recovery_seed, NetworkPrefix::HIPPIUS)?;
    let recovery_id = crate::Identity::from_seed(
        zeroize::Zeroizing::new(recovery_seed),
        NetworkPrefix::HIPPIUS,
    )?;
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
        .recover_founder(
            &recovery,
            fresh_recovery.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &recovery_id,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?
        .manifest;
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
        .recover_founder(
            &f2_signer,
            f3_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &f2_identity,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?
        .manifest;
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
    let f2_identity =
        crate::Identity::from_seed(zeroize::Zeroizing::new(f2_seed), NetworkPrefix::HIPPIUS)?;
    store_over(Arc::clone(&bucket), [99_u8; 32])?
        .with_pinned_founder(Some(f1_ss58.clone()))
        .recover_founder(
            &f2_signer,
            f3_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &f2_identity,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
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
    let f2_seed = [11_u8; 32];
    let f2_signer = Sr25519Signer::from_seed_with_prefix(&f2_seed, NetworkPrefix::HIPPIUS)?;
    let f2_identity =
        crate::Identity::from_seed(zeroize::Zeroizing::new(f2_seed), NetworkPrefix::HIPPIUS)?;
    let f3_signer = Sr25519Signer::from_seed_with_prefix(&[12_u8; 32], NetworkPrefix::HIPPIUS)?;

    // v0: F1 lists {F1, Alice}; v1: F1 names F2 as recovery key; v2: F2 recovers.
    f1.publish_membership(BTreeSet::from([f1.author.clone(), alice.author.clone()]))
        .await?;
    f1.publish_recovery_key(f2_signer.verifying_key()).await?;
    let recovered = store_over(Arc::clone(&bucket), [99_u8; 32])?
        .recover_founder(
            &f2_signer,
            f3_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &f2_identity,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?
        .manifest;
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
        .recover_founder(
            &f2_signer,
            f3_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &f2_identity,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?
        .manifest;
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
    let f2_identity =
        crate::Identity::from_seed(zeroize::Zeroizing::new(f2_seed), NetworkPrefix::HIPPIUS)?;
    let recovered = store_over(Arc::clone(&bucket), [99_u8; 32])?
        .with_pinned_founder(Some(f1_ss58.clone()))
        .recover_founder(
            &f2_signer,
            f3_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &f2_identity,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?
        .manifest;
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
        mlkem768_public: None,
        pq_sig: None,
        pq_signature: None,
        rekey: None,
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

/// Shared fixture for recovery-key rotation migration tests: founder, Alice,
/// and Bob joined with seed identities, membership published, and an active
/// initial recovery key `old_recovery`.
struct RecoveryFixture {
    raw: Arc<MemoryBlobStore>,
    old_recovery: Sr25519Signer,
    next_recovery_key: VerifyingKey,
    founder_addr: crate::Ss58,
    alice_addr: crate::Ss58,
    bob_addr: crate::Ss58,
}

fn seed_identity(seed: [u8; 32]) -> Result<crate::Identity, MemError> {
    crate::Identity::from_seed(zeroize::Zeroizing::new(seed), NetworkPrefix::HIPPIUS)
}

async fn setup_recovery_fixture() -> Result<RecoveryFixture, Box<dyn std::error::Error>> {
    let raw = Arc::new(MemoryBlobStore::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let alice = store_over(Arc::clone(&blob), OTHER_SEED)?;
    let bob_store = store_over(Arc::clone(&blob), READER_SEED)?;

    founder.join_as_member(&seed_identity(SOLO_SEED)?).await?;
    alice.join_as_member(&seed_identity(OTHER_SEED)?).await?;
    bob_store
        .join_as_member(&seed_identity(READER_SEED)?)
        .await?;

    let founder_addr = founder.author.clone();
    let alice_addr = alice.author.clone();
    let bob_addr = bob_store.author.clone();
    founder
        .publish_membership(BTreeSet::from([
            founder_addr.clone(),
            alice_addr.clone(),
            bob_addr.clone(),
        ]))
        .await?;

    let old_recovery = Sr25519Signer::from_seed_with_prefix(&[61_u8; 32], NetworkPrefix::HIPPIUS)?;
    let next_recovery_key =
        Sr25519Signer::from_seed_with_prefix(&[62_u8; 32], NetworkPrefix::HIPPIUS)?.verifying_key();
    founder
        .publish_recovery_key(old_recovery.verifying_key())
        .await?;

    Ok(RecoveryFixture {
        raw,
        old_recovery,
        next_recovery_key,
        founder_addr,
        alice_addr,
        bob_addr,
    })
}

async fn plant_signed_wrap(
    blob: &dyn BlobStore,
    epoch: u64,
    key_bytes: [u8; 32],
    recipient: &crate::Ss58,
    recipient_x25519: &[u8; 32],
    signer: &dyn Signer,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    plant_wrap_sealed_to(
        blob,
        epoch,
        key_bytes,
        recipient,
        (recipient_x25519, None),
        signer,
    )
    .await
}

/// [`plant_signed_wrap`], sealed to both of `identity`'s encryption keys:
/// the wrap `provision` itself writes to a member committed to them, which
/// it therefore never rewrites (WS-C).
async fn plant_signed_hybrid_wrap(
    blob: &dyn BlobStore,
    epoch: u64,
    key_bytes: [u8; 32],
    recipient: &crate::Ss58,
    identity: &crate::Identity,
    signer: &dyn Signer,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mlkem = identity.mlkem768_public();
    plant_wrap_sealed_to(
        blob,
        epoch,
        key_bytes,
        recipient,
        (&identity.x25519_public(), Some(&mlkem)),
        signer,
    )
    .await
}

async fn plant_wrap_sealed_to(
    blob: &dyn BlobStore,
    epoch: u64,
    key_bytes: [u8; 32],
    recipient: &crate::Ss58,
    (recipient_x25519, recipient_mlkem): (&[u8; 32], Option<&[u8]>),
    signer: &dyn Signer,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let wrapped = crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes(key_bytes),
        recipient,
        recipient_x25519,
        recipient_mlkem,
        epoch,
        signer,
    )?;
    let bytes = serde_json::to_vec(&wrapped)?;
    blob.put(
        &crate::wrapped_key_key(TEAM, epoch, recipient.as_str()),
        bytes.clone(),
    )
    .await?;
    Ok(bytes)
}

async fn assert_all_open_epochs(
    blob: &Arc<dyn BlobStore>,
    seeds: &[[u8; 32]],
    epochs: &[(u64, [u8; 32])],
) -> TestResult {
    for &seed in seeds {
        let reader = store_over(Arc::clone(blob), seed)?;
        let identity = seed_identity(seed)?;
        for &(epoch, expected) in epochs {
            let opened = reader.open_epoch_key(&identity, epoch).await?;
            assert_eq!(opened.expose_bytes(), &expected, "epoch {epoch}");
        }
    }
    Ok(())
}

/// Fails the N-th `put` (counting wraps and manifests) while armed.
struct StopAtPutBlob {
    inner: Arc<MemoryBlobStore>,
    fail_on_put: Mutex<Option<usize>>,
    puts_seen: AtomicUsize,
}

impl StopAtPutBlob {
    fn new(inner: Arc<MemoryBlobStore>, fail_on_put: Option<usize>) -> Self {
        Self {
            inner,
            fail_on_put: Mutex::new(fail_on_put),
            puts_seen: AtomicUsize::new(0),
        }
    }

    fn disarm(&self) {
        *self
            .fail_on_put
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }
}

#[async_trait::async_trait]
impl BlobStore for StopAtPutBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        let target = *self
            .fail_on_put
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(limit) = target
            && (key.contains("/_keys/") || key.contains("/_manifest/"))
            && self.puts_seen.fetch_add(1, Ordering::SeqCst) == limit
        {
            return Err(MemError::Storage(format!(
                "injected stop at put {limit} ({key})"
            )));
        }
        self.inner.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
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

/// Stopping recovery-key rotation after each single wrap write, just before R2
/// is published, or just after R2 is published leaves the founder and every
/// member able to open every epoch, and re-running finishes cleanly.
#[tokio::test]
async fn recovery_rotation_stop_after_each_write_and_around_publish_stays_readable_and_reruns()
-> TestResult {
    let ep_one = [11_u8; 32];
    let ep_two = [12_u8; 32];
    let seeds = [SOLO_SEED, OTHER_SEED, READER_SEED];

    // 6 wrap writes (founder ep1, founder ep2, alice ep1, bob ep1, alice ep2,
    // bob ep2) + 1 manifest PUT (index 6, just before R2 is published).
    for stop_at in 0..=6 {
        let fx = setup_recovery_fixture().await?;
        for (epoch, key) in [(1, ep_one), (2, ep_two)] {
            for &seed in &seeds {
                let id = seed_identity(seed)?;
                plant_signed_wrap(
                    fx.raw.as_ref(),
                    epoch,
                    key,
                    &id.ss58,
                    &id.x25519_public(),
                    &fx.old_recovery,
                )
                .await?;
            }
        }

        let gated = Arc::new(StopAtPutBlob::new(Arc::clone(&fx.raw), Some(stop_at)));
        let blob: Arc<dyn BlobStore> = gated.clone();
        let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
        founder.add_epoch_key(1, SecretKey::from_bytes(ep_one));
        founder.add_epoch_key(2, SecretKey::from_bytes(ep_two));
        let founder_id = seed_identity(SOLO_SEED)?;

        let stopped = founder
            .rotate_recovery_key(
                fx.next_recovery_key,
                std::slice::from_ref(&founder_id),
                false,
            )
            .await;
        assert!(
            matches!(stopped, Err(MemError::Storage(_))),
            "stop_at={stop_at}: {stopped:?}"
        );

        // R2 is not published yet; founder slots are migrated first; everyone
        // still opens both epochs.
        let live = load_manifest(fx.raw.as_ref(), TEAM, None)
            .await?
            .ok_or("manifest present")?;
        assert_eq!(
            live.trusted_recovery_key(),
            Some(&fx.old_recovery.verifying_key()),
            "stop_at={stop_at}"
        );
        if stop_at == 1 {
            let founder_ep1 =
                crate::read_wrapped_key(fx.raw.as_ref(), TEAM, 1, fx.founder_addr.as_str()).await?;
            assert_eq!(founder_ep1.provisioner, live.founder_key);
        }
        let raw_dyn: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
        assert_all_open_epochs(&raw_dyn, &seeds, &[(1, ep_one), (2, ep_two)]).await?;

        // Re-running from a fresh process (keys reloaded via bootstrap)
        // finishes cleanly, leaving R2 live and every wrap founder-signed.
        gated.disarm();
        let restarted = store_over(Arc::clone(&blob), SOLO_SEED)?;
        assert_eq!(
            restarted.bootstrap_epoch_keys(&founder_id, &[1, 2]).await?,
            2
        );
        let outcome = restarted
            .rotate_recovery_key(
                fx.next_recovery_key,
                std::slice::from_ref(&founder_id),
                false,
            )
            .await?;
        assert_eq!(
            outcome.manifest.trusted_recovery_key(),
            Some(&fx.next_recovery_key)
        );
        assert_all_open_epochs(&raw_dyn, &seeds, &[(1, ep_one), (2, ep_two)]).await?;
    }
    Ok(())
}

/// Stopping immediately after R2 is published (before `provision_members` runs)
/// still leaves the founder and every member able to open every migrated epoch,
/// and a subsequent `provision_members` finishes cleanly.
#[tokio::test]
async fn recovery_rotation_stop_just_after_publish_stays_readable_and_provision_finishes()
-> TestResult {
    let ep_one = [11_u8; 32];
    let seeds = [SOLO_SEED, OTHER_SEED, READER_SEED];
    let fx = setup_recovery_fixture().await?;
    for &seed in &seeds {
        let id = seed_identity(seed)?;
        plant_signed_wrap(
            fx.raw.as_ref(),
            1,
            ep_one,
            &id.ss58,
            &id.x25519_public(),
            &fx.old_recovery,
        )
        .await?;
    }
    let raw_dyn: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&raw_dyn), SOLO_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(ep_one));
    let founder_id = seed_identity(SOLO_SEED)?;
    founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await?;
    assert_all_open_epochs(&raw_dyn, &seeds, &[(1, ep_one)]).await?;
    let after = founder.provision_members().await?;
    assert!(after.kept >= 3, "{after:?}");
    Ok(())
}

#[derive(Clone, Copy)]
enum ReadBackFault {
    StorageError,
    Missing,
    DifferentBytes,
}

/// Injects `fault` on the read-back GET immediately following a `/_keys/` PUT.
struct ReadBackFaultBlob {
    inner: Arc<MemoryBlobStore>,
    fault: ReadBackFault,
    armed_key: Mutex<Option<String>>,
}

#[async_trait::async_trait]
impl BlobStore for ReadBackFaultBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await?;
        if key.contains("/_keys/") {
            *self
                .armed_key
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(key.to_owned());
        }
        Ok(())
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        let hit = {
            let mut slot = self
                .armed_key
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if slot.as_deref() == Some(key) {
                *slot = None;
                true
            } else {
                false
            }
        };
        if hit {
            return match self.fault {
                ReadBackFault::StorageError => {
                    Err(MemError::Storage("read-back get failed".to_owned()))
                }
                ReadBackFault::Missing => Err(MemError::NotFound { id: key.to_owned() }),
                ReadBackFault::DifferentBytes => Ok(b"different bytes".to_vec()),
            };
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

/// A read-back GET returning an error, missing object, or different bytes
/// aborts before R2 is published, even when `force` is enabled.
#[tokio::test]
async fn recovery_rotation_aborts_before_publish_on_read_back_error_missing_or_mismatch()
-> TestResult {
    let ep_one = [21_u8; 32];
    for fault in [
        ReadBackFault::StorageError,
        ReadBackFault::Missing,
        ReadBackFault::DifferentBytes,
    ] {
        for force in [false, true] {
            let fx = setup_recovery_fixture().await?;
            let founder_id = seed_identity(SOLO_SEED)?;
            plant_signed_wrap(
                fx.raw.as_ref(),
                1,
                ep_one,
                &fx.founder_addr,
                &founder_id.x25519_public(),
                &fx.old_recovery,
            )
            .await?;

            let faulty: Arc<dyn BlobStore> = Arc::new(ReadBackFaultBlob {
                inner: Arc::clone(&fx.raw),
                fault,
                armed_key: Mutex::new(None),
            });
            let founder = store_over(faulty, SOLO_SEED)?;
            founder.add_epoch_key(1, SecretKey::from_bytes(ep_one));

            let err = founder
                .rotate_recovery_key(
                    fx.next_recovery_key,
                    std::slice::from_ref(&founder_id),
                    force,
                )
                .await;
            match fault {
                ReadBackFault::StorageError => {
                    assert!(matches!(err, Err(MemError::Storage(_))), "{err:?}");
                }
                ReadBackFault::Missing => assert!(
                    matches!(
                        err,
                        Err(MemError::RecoveryRotationAborted {
                            reason: crate::RecoveryRotationAbort::ReadBackMissing { epoch: 1, .. },
                            ..
                        })
                    ),
                    "{err:?}"
                ),
                ReadBackFault::DifferentBytes => assert!(
                    matches!(
                        err,
                        Err(MemError::RecoveryRotationAborted {
                            reason: crate::RecoveryRotationAbort::ReadBackMismatch { epoch: 1, .. },
                            ..
                        })
                    ),
                    "{err:?}"
                ),
            }

            let live = load_manifest(fx.raw.as_ref(), TEAM, None)
                .await?
                .ok_or("manifest present")?;
            assert_eq!(
                live.trusted_recovery_key(),
                Some(&fx.old_recovery.verifying_key()),
                "R2 must not be published after a read-back failure"
            );
        }
    }
    Ok(())
}

/// Missing an epoch key refuses with no writes; with `force`, other slots are
/// migrated, the unsafe slot is not written, and R2 is published.
#[tokio::test]
async fn recovery_rotation_missing_epoch_key_refuses_and_force_skips_unsafe_slot_only() -> TestResult
{
    let fx = setup_recovery_fixture().await?;
    let founder_id = seed_identity(SOLO_SEED)?;
    let alice_id = seed_identity(OTHER_SEED)?;
    let safe_key = [31_u8; 32];
    let missing_key = [32_u8; 32];

    let safe_founder_bytes = plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        safe_key,
        &fx.founder_addr,
        &founder_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    let safe_alice_bytes = plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        safe_key,
        &fx.alice_addr,
        &alice_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    let unsafe_alice_bytes = plant_signed_wrap(
        fx.raw.as_ref(),
        2,
        missing_key,
        &fx.alice_addr,
        &alice_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;

    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(safe_key));

    // Without force: refused with typed error and zero writes.
    let refused = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await;
    let Err(MemError::RecoveryMigrationBlocked { issues, .. }) = refused else {
        return Err(format!("expected RecoveryMigrationBlocked, got {refused:?}").into());
    };
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].epoch, 2);
    assert_eq!(issues[0].recipient, fx.alice_addr);
    assert_eq!(
        issues[0].reason,
        crate::RecoveryMigrationReason::MissingHeldKey
    );
    assert_eq!(
        fx.raw
            .get(&crate::wrapped_key_key(TEAM, 1, fx.founder_addr.as_str()))
            .await?,
        safe_founder_bytes
    );
    assert_eq!(
        fx.raw
            .get(&crate::wrapped_key_key(TEAM, 1, fx.alice_addr.as_str()))
            .await?,
        safe_alice_bytes
    );

    // With force: epoch 1 is migrated, epoch 2 is left untouched, R2 is published.
    let outcome = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            true,
        )
        .await?;
    assert_eq!(
        outcome.manifest.trusted_recovery_key(),
        Some(&fx.next_recovery_key)
    );
    assert_eq!(
        outcome.migrated,
        BTreeSet::from([(1, fx.founder_addr.clone()), (1, fx.alice_addr.clone())])
    );
    assert_eq!(outcome.skipped.len(), 1);
    assert_eq!(
        fx.raw
            .get(&crate::wrapped_key_key(TEAM, 2, fx.alice_addr.as_str()))
            .await?,
        unsafe_alice_bytes
    );
    assert_all_open_epochs(&blob, &[SOLO_SEED, OTHER_SEED], &[(1, safe_key)]).await?;
    Ok(())
}

/// Held key mismatch against the founder's own wrap refuses and leaves the wrap
/// untouched, including with `force` (even if an unsigned key check matches).
#[tokio::test]
async fn recovery_rotation_mismatched_founder_wrap_refuses_and_force_keeps_wrap() -> TestResult {
    let real_key = [41_u8; 32];
    let wrong_held = [42_u8; 32];
    let fx = setup_recovery_fixture().await?;
    let founder_id = seed_identity(SOLO_SEED)?;
    let original = plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        real_key,
        &fx.founder_addr,
        &founder_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    keycheck::write_key_check(
        fx.raw.as_ref(),
        TEAM,
        1,
        &SecretKey::from_bytes(wrong_held),
        WriteMode::Replace,
    )
    .await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let founder = store_over(blob, SOLO_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(wrong_held));

    let refused = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await;
    let Err(MemError::RecoveryMigrationBlocked { issues, .. }) = refused else {
        return Err(format!("expected RecoveryMigrationBlocked, got {refused:?}").into());
    };
    assert!(
        issues
            .iter()
            .any(|i| i.reason == crate::RecoveryMigrationReason::HeldKeyMismatchesFounderWrap)
    );
    let slot_key = crate::wrapped_key_key(TEAM, 1, fx.founder_addr.as_str());
    assert_eq!(fx.raw.get(&slot_key).await?, original);

    founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            true,
        )
        .await?;
    assert_eq!(
        fx.raw.get(&slot_key).await?,
        original,
        "even with force, a mismatched wrap must not be replaced by this step"
    );
    Ok(())
}

/// Held key mismatch against the published key check refuses and leaves the
/// wrap untouched, including with `force` (even if the founder's own wrap
/// opens to the held key).
#[tokio::test]
async fn recovery_rotation_mismatched_key_check_refuses_and_force_keeps_wrap() -> TestResult {
    let real_key = [41_u8; 32];
    let wrong_held = [42_u8; 32];
    let fx = setup_recovery_fixture().await?;
    let founder_id = seed_identity(SOLO_SEED)?;
    let original = plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        wrong_held,
        &fx.founder_addr,
        &founder_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    keycheck::write_key_check(
        fx.raw.as_ref(),
        TEAM,
        1,
        &SecretKey::from_bytes(real_key),
        WriteMode::Replace,
    )
    .await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let founder = store_over(blob, SOLO_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(wrong_held));

    let refused = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await;
    let Err(MemError::RecoveryMigrationBlocked { issues, .. }) = refused else {
        return Err(format!("expected RecoveryMigrationBlocked, got {refused:?}").into());
    };
    assert!(
        issues
            .iter()
            .any(|i| i.reason == crate::RecoveryMigrationReason::HeldKeyMismatchesKeyCheck)
    );
    let slot_key = crate::wrapped_key_key(TEAM, 1, fx.founder_addr.as_str());
    assert_eq!(fx.raw.get(&slot_key).await?, original);

    founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            true,
        )
        .await?;
    assert_eq!(
        fx.raw.get(&slot_key).await?,
        original,
        "even with force, a keycheck-mismatched wrap must not be replaced"
    );
    Ok(())
}

/// When no source can confirm the held key, rotation refuses with zero writes;
/// an existing founder-signed wrap in the founder's own slot confirms it.
#[tokio::test]
async fn recovery_rotation_unverified_held_key_refuses_and_founder_signed_wrap_confirms()
-> TestResult {
    let fx = setup_recovery_fixture().await?;
    let founder_id = seed_identity(SOLO_SEED)?;
    let alice_id = seed_identity(OTHER_SEED)?;
    let ep_key = [45_u8; 32];

    // Only Alice has an R1-signed wrap; founder has no wrap and no key check.
    let alice_bytes = plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        ep_key,
        &fx.alice_addr,
        &alice_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    // An unusable (malformed) key check also must not confirm the key.
    fx.raw
        .put(&key_check_key(TEAM, 1), b"not json".to_vec())
        .await?;

    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(ep_key));

    let refused = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await;
    let Err(MemError::RecoveryMigrationBlocked { issues, .. }) = refused else {
        return Err(format!("expected RecoveryMigrationBlocked, got {refused:?}").into());
    };
    assert_eq!(issues.len(), 1);
    assert_eq!(
        issues[0].reason,
        crate::RecoveryMigrationReason::HeldKeyUnverified
    );
    assert_eq!(
        fx.raw
            .get(&crate::wrapped_key_key(TEAM, 1, fx.alice_addr.as_str()))
            .await?,
        alice_bytes
    );

    // Plant an accepted founder-signed wrap in the founder's own slot opening
    // to `ep_key`: that confirms the key and lets Alice's wrap migrate cleanly.
    let founder_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        ep_key,
        &fx.founder_addr,
        &founder_id.x25519_public(),
        &founder_signer,
    )
    .await?;
    let outcome = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await?;
    assert_eq!(
        outcome.migrated,
        BTreeSet::from([(1, fx.alice_addr.clone())])
    );
    assert_all_open_epochs(&blob, &[SOLO_SEED, OTHER_SEED], &[(1, ep_key)]).await?;
    Ok(())
}

/// Missing member key, low-order member key, and a founder identity mismatch
/// are all collected and reported together with zero writes.
#[tokio::test]
async fn recovery_rotation_refuses_missing_member_key_low_order_key_and_founder_identity_mismatch()
-> TestResult {
    let fx = setup_recovery_fixture().await?;
    let founder_id = seed_identity(SOLO_SEED)?;
    let alice_id = seed_identity(OTHER_SEED)?;
    let bob_id = seed_identity(READER_SEED)?;
    let ep_key = [46_u8; 32];

    for (addr, pubkey) in [
        (&fx.founder_addr, founder_id.x25519_public()),
        (&fx.alice_addr, alice_id.x25519_public()),
        (&fx.bob_addr, bob_id.x25519_public()),
    ] {
        plant_signed_wrap(fx.raw.as_ref(), 1, ep_key, addr, &pubkey, &fx.old_recovery).await?;
    }
    keycheck::write_key_check(
        fx.raw.as_ref(),
        TEAM,
        1,
        &SecretKey::from_bytes(ep_key),
        WriteMode::Replace,
    )
    .await?;

    // Delete Alice's published member key, replace Bob's with a low-order key,
    // and pass a non-matching identity for the founder.
    fx.raw
        .delete(&format!("{TEAM}/_memberkeys/{}", fx.alice_addr.as_str()))
        .await?;
    let bob_signer = Sr25519Signer::from_seed_with_prefix(&READER_SEED, NetworkPrefix::HIPPIUS)?;
    let low_order = signed_member_key_with_raw_x25519(&bob_signer, [0_u8; 32]);
    crate::publish_member_key(fx.raw.as_ref(), TEAM, &low_order).await?;

    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let founder = store_over(blob, SOLO_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(ep_key));
    let wrong_identity = seed_identity([99_u8; 32])?;

    let refused = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&wrong_identity),
            false,
        )
        .await;
    let Err(MemError::RecoveryMigrationBlocked { issues, .. }) = refused else {
        return Err(format!("expected RecoveryMigrationBlocked, got {refused:?}").into());
    };
    assert!(issues.iter().any(|i| {
        i.epoch == 1
            && i.recipient == fx.alice_addr
            && i.reason == crate::RecoveryMigrationReason::MissingMemberKey
    }));
    assert!(issues.iter().any(|i| {
        i.epoch == 1
            && i.recipient == fx.bob_addr
            && i.reason == crate::RecoveryMigrationReason::LowOrderMemberKey
    }));
    assert!(issues.iter().any(|i| {
        i.epoch == 1
            && i.recipient == fx.founder_addr
            && i.reason == crate::RecoveryMigrationReason::FounderIdentityMismatch
    }));
    let live = load_manifest(fx.raw.as_ref(), TEAM, None)
        .await?
        .ok_or("manifest present")?;
    assert_eq!(
        live.trusted_recovery_key(),
        Some(&fx.old_recovery.verifying_key())
    );
    Ok(())
}

/// Writes a one-shot `(key, bytes)` into `inner` when a chosen `get` or `list`
/// count fires, to exercise mid-flight slot changes, new wraps, and manifest
/// updates.
struct TriggerOnReadBlob {
    inner: Arc<MemoryBlobStore>,
    watch_get_key: Option<String>,
    watch_list_prefix: Option<String>,
    trigger_at: usize,
    hits: AtomicUsize,
    pending_put: Mutex<Option<(String, Vec<u8>)>>,
}

#[async_trait::async_trait]
impl BlobStore for TriggerOnReadBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        let to_write = if self.watch_get_key.as_deref() == Some(key)
            && self.hits.fetch_add(1, Ordering::SeqCst) == self.trigger_at
        {
            self.pending_put
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        } else {
            None
        };
        if let Some((put_key, put_bytes)) = to_write {
            self.inner.put(&put_key, put_bytes).await?;
        }
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let to_write = if self.watch_list_prefix.as_deref() == Some(prefix)
            && self.hits.fetch_add(1, Ordering::SeqCst) == self.trigger_at
        {
            self.pending_put
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        } else {
            None
        };
        if let Some((put_key, put_bytes)) = to_write {
            self.inner.put(&put_key, put_bytes).await?;
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// A slot modified between audit and write aborts before publishing, even with
/// `force`.
#[tokio::test]
async fn recovery_rotation_aborts_on_slot_change_before_write() -> TestResult {
    let ep_key = [51_u8; 32];
    let founder_id = seed_identity(SOLO_SEED)?;

    for force in [false, true] {
        let fx = setup_recovery_fixture().await?;
        let slot_key = crate::wrapped_key_key(TEAM, 1, fx.founder_addr.as_str());
        plant_signed_wrap(
            fx.raw.as_ref(),
            1,
            ep_key,
            &fx.founder_addr,
            &founder_id.x25519_public(),
            &fx.old_recovery,
        )
        .await?;
        let mutated_bytes = plant_signed_wrap(
            &MemoryBlobStore::default(),
            1,
            [99_u8; 32],
            &fx.founder_addr,
            &founder_id.x25519_public(),
            &fx.old_recovery,
        )
        .await?;
        let trigger: Arc<dyn BlobStore> = Arc::new(TriggerOnReadBlob {
            inner: Arc::clone(&fx.raw),
            watch_get_key: Some(slot_key.clone()),
            watch_list_prefix: None,
            trigger_at: 1,
            hits: AtomicUsize::new(0),
            pending_put: Mutex::new(Some((slot_key.clone(), mutated_bytes.clone()))),
        });
        let founder = store_over(trigger, SOLO_SEED)?;
        founder.add_epoch_key(1, SecretKey::from_bytes(ep_key));
        let err = founder
            .rotate_recovery_key(
                fx.next_recovery_key,
                std::slice::from_ref(&founder_id),
                force,
            )
            .await;
        assert!(
            matches!(
                err,
                Err(MemError::RecoveryRotationAborted {
                    reason: crate::RecoveryRotationAbort::SlotChangedBeforeWrite { epoch: 1, .. },
                    ..
                })
            ),
            "force={force}: {err:?}"
        );
        assert_eq!(fx.raw.get(&slot_key).await?, mutated_bytes);
    }
    Ok(())
}

/// If a slot is replaced by another accepted founder-signed wrap between audit
/// and write, it is left untouched and rotation finishes cleanly.
#[tokio::test]
async fn recovery_rotation_keeps_concurrent_founder_wrap_before_write() -> TestResult {
    let ep_key = [51_u8; 32];
    let founder_id = seed_identity(SOLO_SEED)?;
    let fx = setup_recovery_fixture().await?;
    let slot_key = crate::wrapped_key_key(TEAM, 1, fx.founder_addr.as_str());
    plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        ep_key,
        &fx.founder_addr,
        &founder_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    let founder_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let concurrent_founder_bytes = plant_signed_wrap(
        &MemoryBlobStore::default(),
        1,
        ep_key,
        &fx.founder_addr,
        &founder_id.x25519_public(),
        &founder_signer,
    )
    .await?;
    let trigger: Arc<dyn BlobStore> = Arc::new(TriggerOnReadBlob {
        inner: Arc::clone(&fx.raw),
        watch_get_key: Some(slot_key.clone()),
        watch_list_prefix: None,
        trigger_at: 1,
        hits: AtomicUsize::new(0),
        pending_put: Mutex::new(Some((slot_key.clone(), concurrent_founder_bytes.clone()))),
    });
    let founder = store_over(trigger, SOLO_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(ep_key));
    let outcome = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await?;
    assert_eq!(
        outcome.manifest.trusted_recovery_key(),
        Some(&fx.next_recovery_key)
    );
    assert_eq!(fx.raw.get(&slot_key).await?, concurrent_founder_bytes);
    Ok(())
}

/// A new recovery-signed slot appearing before publishing, or a forced-skipped
/// slot changing before publishing, aborts even with `force`.
#[tokio::test]
async fn recovery_rotation_aborts_on_new_slot_or_forced_slot_change_before_publish() -> TestResult {
    let ep_key = [52_u8; 32];
    let founder_id = seed_identity(SOLO_SEED)?;
    let alice_id = seed_identity(OTHER_SEED)?;

    // A new R1-signed slot appears right before the Step 6 re-audit.
    for force in [false, true] {
        let fx = setup_recovery_fixture().await?;
        let new_slot_key = crate::wrapped_key_key(TEAM, 1, fx.alice_addr.as_str());
        let new_wrap_bytes = plant_signed_wrap(
            &MemoryBlobStore::default(),
            1,
            ep_key,
            &fx.alice_addr,
            &alice_id.x25519_public(),
            &fx.old_recovery,
        )
        .await?;
        let trigger: Arc<dyn BlobStore> = Arc::new(TriggerOnReadBlob {
            inner: Arc::clone(&fx.raw),
            watch_get_key: None,
            watch_list_prefix: Some(format!("{TEAM}/_keys/")),
            trigger_at: 1,
            hits: AtomicUsize::new(0),
            pending_put: Mutex::new(Some((new_slot_key, new_wrap_bytes))),
        });
        let founder = store_over(trigger, SOLO_SEED)?;
        let err = founder
            .rotate_recovery_key(
                fx.next_recovery_key,
                std::slice::from_ref(&founder_id),
                force,
            )
            .await;
        assert!(
            matches!(
                err,
                Err(MemError::RecoveryRotationAborted {
                    reason: crate::RecoveryRotationAbort::UnexpectedSlotBeforePublish {
                        epoch: 1,
                        ..
                    },
                    ..
                })
            ),
            "force={force}: {err:?}"
        );
    }

    // A forced-skipped slot's bytes change before the Step 6 re-audit.
    let fx = setup_recovery_fixture().await?;
    let skipped_key = crate::wrapped_key_key(TEAM, 2, fx.alice_addr.as_str());
    plant_signed_wrap(
        fx.raw.as_ref(),
        2,
        [53_u8; 32],
        &fx.alice_addr,
        &alice_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    let altered_bytes = plant_signed_wrap(
        &MemoryBlobStore::default(),
        2,
        [54_u8; 32],
        &fx.alice_addr,
        &alice_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    let trigger: Arc<dyn BlobStore> = Arc::new(TriggerOnReadBlob {
        inner: Arc::clone(&fx.raw),
        watch_get_key: None,
        watch_list_prefix: Some(format!("{TEAM}/_keys/")),
        trigger_at: 1,
        hits: AtomicUsize::new(0),
        pending_put: Mutex::new(Some((skipped_key, altered_bytes))),
    });
    let founder = store_over(trigger, SOLO_SEED)?;
    let err = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            true,
        )
        .await;
    assert!(
        matches!(
            err,
            Err(MemError::RecoveryRotationAborted {
                reason: crate::RecoveryRotationAbort::UnexpectedSlotBeforePublish { epoch: 2, .. },
                ..
            })
        ),
        "{err:?}"
    );
    Ok(())
}

/// A manifest changing between the audit and publishing aborts, even with
/// `force`.
#[tokio::test]
async fn recovery_rotation_aborts_on_manifest_change_before_publish() -> TestResult {
    let founder_id = seed_identity(SOLO_SEED)?;

    for force in [false, true] {
        let fx = setup_recovery_fixture().await?;
        let founder_signer =
            Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
        let newer = super::successor_carrying(
            fx.raw.as_ref(),
            TEAM,
            1,
            &founder_signer,
            BTreeSet::from([fx.founder_addr.clone(), fx.alice_addr.clone()]),
            2,
            Some(fx.old_recovery.verifying_key()),
        )
        .await?;
        let newer_bytes = serde_json::to_vec(&newer)?;
        let newer_key = format!("{TEAM}/_manifest/{:020}", 2_u64);
        let trigger: Arc<dyn BlobStore> = Arc::new(TriggerOnReadBlob {
            inner: Arc::clone(&fx.raw),
            watch_get_key: None,
            watch_list_prefix: Some(format!("{TEAM}/_manifest/")),
            trigger_at: 1,
            hits: AtomicUsize::new(0),
            pending_put: Mutex::new(Some((newer_key, newer_bytes))),
        });
        let founder = store_over(trigger, SOLO_SEED)?;
        let err = founder
            .rotate_recovery_key(
                fx.next_recovery_key,
                std::slice::from_ref(&founder_id),
                force,
            )
            .await;
        assert!(
            matches!(
                err,
                Err(MemError::RecoveryRotationAborted {
                    reason: crate::RecoveryRotationAbort::ManifestChanged {
                        expected_version: 1,
                        actual_version: Some(2),
                    },
                    ..
                })
            ),
            "force={force}: {err:?}"
        );
    }
    Ok(())
}

/// Omits all keys under `{TEAM}/_keys/` from `list` to simulate S3 listing lag.
struct LaggingKeysListBlob {
    inner: Arc<MemoryBlobStore>,
}

#[async_trait::async_trait]
impl BlobStore for LaggingKeysListBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        if prefix == format!("{TEAM}/_keys/") {
            return Ok(Vec::new());
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// A slot omitted by a lagging `_keys/` listing is still found and migrated
/// when the founder holds that epoch in its key-ring.
#[tokio::test]
async fn recovery_rotation_finds_unlisted_slot_for_held_epoch() -> TestResult {
    let fx = setup_recovery_fixture().await?;
    let founder_id = seed_identity(SOLO_SEED)?;
    let alice_id = seed_identity(OTHER_SEED)?;
    let ep_key = [55_u8; 32];

    plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        ep_key,
        &fx.founder_addr,
        &founder_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        ep_key,
        &fx.alice_addr,
        &alice_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;

    let lagging: Arc<dyn BlobStore> = Arc::new(LaggingKeysListBlob {
        inner: Arc::clone(&fx.raw),
    });
    let founder = store_over(lagging, SOLO_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(ep_key));

    let outcome = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await?;
    assert_eq!(
        outcome.migrated,
        BTreeSet::from([(1, fx.founder_addr.clone()), (1, fx.alice_addr.clone())])
    );
    let raw_dyn: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    assert_all_open_epochs(&raw_dyn, &[SOLO_SEED, OTHER_SEED], &[(1, ep_key)]).await?;
    Ok(())
}

/// Verified recovery-signed wraps for live members are replaced with
/// founder-signed wraps before R2 is published; founder-signed wraps,
/// non-member wraps, and malformed/unaccepted slots are left untouched.
#[tokio::test]
async fn recovery_rotation_replaces_verified_recovery_wraps_and_keeps_founder_wraps() -> TestResult
{
    let fx = setup_recovery_fixture().await?;
    let founder_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let founder_id = seed_identity(SOLO_SEED)?;
    let alice_id = seed_identity(OTHER_SEED)?;
    let outsider_id = seed_identity([91_u8; 32])?;
    let ep_one = [61_u8; 32];
    let ep_two = [62_u8; 32];

    // Epoch 1: founder-signed wrap for Alice (must stay byte-identical).
    let founder_signed_alice = plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        ep_one,
        &fx.alice_addr,
        &alice_id.x25519_public(),
        &founder_signer,
    )
    .await?;

    // Epoch 2: R1-signed wraps for founder and Alice (must be migrated).
    plant_signed_wrap(
        fx.raw.as_ref(),
        2,
        ep_two,
        &fx.founder_addr,
        &founder_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    plant_signed_wrap(
        fx.raw.as_ref(),
        2,
        ep_two,
        &fx.alice_addr,
        &alice_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;

    // Non-member R1-signed wrap at an epoch founder doesn't even hold (must be
    // untouched and must not block).
    let outsider_slot = crate::wrapped_key_key(TEAM, 7, outsider_id.ss58.as_str());
    let outsider_bytes = plant_signed_wrap(
        fx.raw.as_ref(),
        7,
        [67_u8; 32],
        &outsider_id.ss58,
        &outsider_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;

    // Malformed slot for Bob at epoch 2 (not migrated and must not block).
    let malformed_slot = crate::wrapped_key_key(TEAM, 2, fx.bob_addr.as_str());
    fx.raw.put(&malformed_slot, b"not json".to_vec()).await?;

    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(ep_one));
    founder.add_epoch_key(2, SecretKey::from_bytes(ep_two));

    let outcome = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await?;
    assert_eq!(
        outcome.migrated,
        BTreeSet::from([(2, fx.founder_addr.clone()), (2, fx.alice_addr.clone())])
    );
    assert_eq!(
        fx.raw
            .get(&crate::wrapped_key_key(TEAM, 1, fx.alice_addr.as_str()))
            .await?,
        founder_signed_alice,
        "founder-signed wrap must be left byte-identical"
    );
    assert_eq!(
        fx.raw.get(&outsider_slot).await?,
        outsider_bytes,
        "non-member wrap must be left untouched"
    );
    assert_eq!(
        fx.raw.get(&malformed_slot).await?,
        b"not json".to_vec(),
        "malformed slot must be left untouched"
    );
    assert_all_open_epochs(&blob, &[SOLO_SEED, OTHER_SEED], &[(2, ep_two)]).await?;
    Ok(())
}

/// A non-founder (member or recovery-key holder) is refused with zero writes
/// even with `force`, and naming a first recovery key skips migration.
#[tokio::test]
async fn recovery_rotation_refuses_wrong_signer_and_allows_first_recovery_key() -> TestResult {
    let fx = setup_recovery_fixture().await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let before = load_manifest(fx.raw.as_ref(), TEAM, None)
        .await?
        .ok_or("manifest present")?;

    // Both a live member and the recovery-key holder are refused, even with
    // `force = true`.
    for seed in [OTHER_SEED, [61_u8; 32]] {
        let wrong = store_over(Arc::clone(&blob), seed)?;
        for force in [false, true] {
            let err = wrong
                .rotate_recovery_key(fx.next_recovery_key, &[], force)
                .await;
            assert!(
                matches!(err, Err(MemError::Unauthorized(_))),
                "force={force}: {err:?}"
            );
        }
    }
    assert_eq!(
        load_manifest(fx.raw.as_ref(), TEAM, None).await?,
        Some(before)
    );

    // First recovery key (no existing recovery key on manifest): publishes
    // directly with zero migration checks.
    let fresh_blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&fresh_blob), SOLO_SEED)?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    let outcome = founder
        .rotate_recovery_key(fx.next_recovery_key, &[], false)
        .await?;
    assert!(outcome.previous_recovery_key.is_none());
    assert!(outcome.migrated.is_empty());
    assert_eq!(
        outcome.manifest.trusted_recovery_key(),
        Some(&fx.next_recovery_key)
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum StorageFaultPoint {
    ListKeys,
    GetWrap,
    GetKeyCheck,
    GetMemberKey,
}

struct StorageFaultBlob {
    inner: Arc<MemoryBlobStore>,
    point: StorageFaultPoint,
}

#[async_trait::async_trait]
impl BlobStore for StorageFaultBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        let hit = match self.point {
            StorageFaultPoint::GetWrap => key.contains("/_keys/"),
            StorageFaultPoint::GetKeyCheck => key.contains("/_keycheck/"),
            StorageFaultPoint::GetMemberKey => key.contains("/_memberkeys/"),
            StorageFaultPoint::ListKeys => false,
        };
        if hit {
            return Err(MemError::Storage(format!("injected get error ({key})")));
        }
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        if matches!(self.point, StorageFaultPoint::ListKeys) && prefix == format!("{TEAM}/_keys/") {
            return Err(MemError::Storage("injected list error".to_owned()));
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// Storage errors during listing, audit, key-check lookup, or member-key
/// lookup are never skipped by `force`, and R2 is never published.
#[tokio::test]
async fn recovery_rotation_storage_errors_are_never_skipped_by_force() -> TestResult {
    let ep_key = [71_u8; 32];
    let founder_id = seed_identity(SOLO_SEED)?;

    for point in [
        StorageFaultPoint::ListKeys,
        StorageFaultPoint::GetWrap,
        StorageFaultPoint::GetKeyCheck,
        StorageFaultPoint::GetMemberKey,
    ] {
        let fx = setup_recovery_fixture().await?;
        plant_signed_wrap(
            fx.raw.as_ref(),
            1,
            ep_key,
            &fx.founder_addr,
            &founder_id.x25519_public(),
            &fx.old_recovery,
        )
        .await?;
        let faulty: Arc<dyn BlobStore> = Arc::new(StorageFaultBlob {
            inner: Arc::clone(&fx.raw),
            point,
        });
        let founder = store_over(faulty, SOLO_SEED)?;
        founder.add_epoch_key(1, SecretKey::from_bytes(ep_key));

        let err = founder
            .rotate_recovery_key(
                fx.next_recovery_key,
                std::slice::from_ref(&founder_id),
                true,
            )
            .await;
        assert!(matches!(err, Err(MemError::Storage(_))), "{err:?}");
        let live = load_manifest(fx.raw.as_ref(), TEAM, None)
            .await?
            .ok_or("manifest present")?;
        assert_eq!(
            live.trusted_recovery_key(),
            Some(&fx.old_recovery.verifying_key())
        );
    }
    Ok(())
}

/// Mutates or deletes one object when `{TEAM}/_keys/` is listed for the second
/// time (during `verify_pre_publish_state`, after every replacement write and
/// read-back has already completed).
struct PostReadBackMutateBlob {
    inner: Arc<MemoryBlobStore>,
    list_hits: AtomicUsize,
    action: Mutex<Option<(String, Option<Vec<u8>>)>>,
}

#[async_trait::async_trait]
impl BlobStore for PostReadBackMutateBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let pending = if prefix == format!("{TEAM}/_keys/")
            && self.list_hits.fetch_add(1, Ordering::SeqCst) == 1
        {
            self.action
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        } else {
            None
        };
        if let Some((target_key, replacement)) = pending {
            match replacement {
                Some(bytes) => self.inner.put(&target_key, bytes).await?,
                None => self.inner.delete(&target_key).await?,
            }
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// If the founder's verified replacement goes missing, becomes unaccepted, or
/// becomes a founder-signed wrap of another key after read-back, R2 is not
/// published, including with `force`.
#[tokio::test]
async fn recovery_rotation_aborts_when_founder_replacement_invalidated_after_read_back()
-> TestResult {
    let ep_key = [72_u8; 32];
    let wrong_key = [73_u8; 32];
    let founder_id = seed_identity(SOLO_SEED)?;
    let founder_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let untrusted_signer =
        Sr25519Signer::from_seed_with_prefix(&OTHER_SEED, NetworkPrefix::HIPPIUS)?;

    let unaccepted_bytes = plant_signed_wrap(
        &MemoryBlobStore::default(),
        1,
        ep_key,
        &founder_id.ss58,
        &founder_id.x25519_public(),
        &untrusted_signer,
    )
    .await?;
    let wrong_key_founder_bytes = plant_signed_wrap(
        &MemoryBlobStore::default(),
        1,
        wrong_key,
        &founder_id.ss58,
        &founder_id.x25519_public(),
        &founder_signer,
    )
    .await?;

    let mutations = [None, Some(unaccepted_bytes), Some(wrong_key_founder_bytes)];
    for mutated in mutations {
        for force in [false, true] {
            let fx = setup_recovery_fixture().await?;
            let slot_key = crate::wrapped_key_key(TEAM, 1, fx.founder_addr.as_str());
            plant_signed_wrap(
                fx.raw.as_ref(),
                1,
                ep_key,
                &fx.founder_addr,
                &founder_id.x25519_public(),
                &fx.old_recovery,
            )
            .await?;
            let wrapped_blob: Arc<dyn BlobStore> = Arc::new(PostReadBackMutateBlob {
                inner: Arc::clone(&fx.raw),
                list_hits: AtomicUsize::new(0),
                action: Mutex::new(Some((slot_key, mutated.clone()))),
            });
            let founder = store_over(wrapped_blob, SOLO_SEED)?;
            founder.add_epoch_key(1, SecretKey::from_bytes(ep_key));
            let err = founder
                .rotate_recovery_key(
                    fx.next_recovery_key,
                    std::slice::from_ref(&founder_id),
                    force,
                )
                .await;
            assert!(
                matches!(
                    err,
                    Err(MemError::RecoveryRotationAborted {
                        reason: crate::RecoveryRotationAbort::ReplacementInvalidBeforePublish {
                            epoch: 1,
                            ref recipient,
                        },
                        ..
                    }) if *recipient == fx.founder_addr
                ),
                "force={force}: {err:?}"
            );
            let live = load_manifest(fx.raw.as_ref(), TEAM, None)
                .await?
                .ok_or("manifest present")?;
            assert_eq!(
                live.trusted_recovery_key(),
                Some(&fx.old_recovery.verifying_key())
            );
        }
    }
    Ok(())
}

/// If a member's verified replacement goes missing or becomes unaccepted after
/// read-back, R2 is not published, including with `force`.
#[tokio::test]
async fn recovery_rotation_aborts_when_member_replacement_invalidated_after_read_back() -> TestResult
{
    let ep_key = [74_u8; 32];
    let founder_id = seed_identity(SOLO_SEED)?;
    let alice_id = seed_identity(OTHER_SEED)?;
    let founder_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let untrusted_signer =
        Sr25519Signer::from_seed_with_prefix(&READER_SEED, NetworkPrefix::HIPPIUS)?;
    let unaccepted_bytes = plant_signed_wrap(
        &MemoryBlobStore::default(),
        1,
        ep_key,
        &alice_id.ss58,
        &alice_id.x25519_public(),
        &untrusted_signer,
    )
    .await?;

    for mutated in [None, Some(unaccepted_bytes)] {
        for force in [false, true] {
            let fx = setup_recovery_fixture().await?;
            plant_signed_wrap(
                fx.raw.as_ref(),
                1,
                ep_key,
                &fx.founder_addr,
                &founder_id.x25519_public(),
                &founder_signer,
            )
            .await?;
            plant_signed_wrap(
                fx.raw.as_ref(),
                1,
                ep_key,
                &fx.alice_addr,
                &alice_id.x25519_public(),
                &fx.old_recovery,
            )
            .await?;
            let alice_slot = crate::wrapped_key_key(TEAM, 1, fx.alice_addr.as_str());
            let wrapped_blob: Arc<dyn BlobStore> = Arc::new(PostReadBackMutateBlob {
                inner: Arc::clone(&fx.raw),
                list_hits: AtomicUsize::new(0),
                action: Mutex::new(Some((alice_slot, mutated.clone()))),
            });
            let founder = store_over(wrapped_blob, SOLO_SEED)?;
            founder.add_epoch_key(1, SecretKey::from_bytes(ep_key));
            let err = founder
                .rotate_recovery_key(
                    fx.next_recovery_key,
                    std::slice::from_ref(&founder_id),
                    force,
                )
                .await;
            assert!(
                matches!(
                    err,
                    Err(MemError::RecoveryRotationAborted {
                        reason: crate::RecoveryRotationAbort::ReplacementInvalidBeforePublish {
                            epoch: 1,
                            ref recipient,
                        },
                        ..
                    }) if *recipient == fx.alice_addr
                ),
                "force={force}: {err:?}"
            );
            let live = load_manifest(fx.raw.as_ref(), TEAM, None)
                .await?
                .ok_or("manifest present")?;
            assert_eq!(
                live.trusted_recovery_key(),
                Some(&fx.old_recovery.verifying_key())
            );
        }
    }
    Ok(())
}

struct ShareOnlyEpochSetup {
    fx: RecoveryFixture,
    founder: MemoryStore,
    planted: Vec<(crate::Ss58, Vec<u8>)>,
}

/// Set up epoch 1 with R1-signed wraps for live members (no founder wrap), a
/// published key check, Alice's key share, and the founder having adopted the
/// epoch key from that share.
async fn setup_share_only_epoch_one(
    ep_key: [u8; 32],
    include_bob: bool,
) -> Result<ShareOnlyEpochSetup, Box<dyn std::error::Error>> {
    let fx = setup_recovery_fixture().await?;
    let founder_id = seed_identity(SOLO_SEED)?;
    let alice_id = seed_identity(OTHER_SEED)?;
    let mut planted = Vec::new();
    let alice_bytes = plant_signed_hybrid_wrap(
        fx.raw.as_ref(),
        1,
        ep_key,
        &fx.alice_addr,
        &alice_id,
        &fx.old_recovery,
    )
    .await?;
    planted.push((fx.alice_addr.clone(), alice_bytes));
    if include_bob {
        let bob_id = seed_identity(READER_SEED)?;
        let bob_bytes = plant_signed_hybrid_wrap(
            fx.raw.as_ref(),
            1,
            ep_key,
            &fx.bob_addr,
            &bob_id,
            &fx.old_recovery,
        )
        .await?;
        planted.push((fx.bob_addr.clone(), bob_bytes));
    }
    keycheck::write_key_check(
        fx.raw.as_ref(),
        TEAM,
        1,
        &SecretKey::from_bytes(ep_key),
        WriteMode::Replace,
    )
    .await?;
    let store_blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let alice = store_over(Arc::clone(&store_blob), OTHER_SEED)?;
    assert_eq!(alice.share_epoch_keys(&alice_id).await?.shared, [1]);
    let founder = store_over(store_blob, SOLO_SEED)?;
    assert_eq!(founder.adopt_shared_epoch_keys(&founder_id).await?, [1]);
    Ok(ShareOnlyEpochSetup {
        fx,
        founder,
        planted,
    })
}

/// When the founder holds an epoch only through a member's key share, rotation
/// without `force` refuses with no writes (reported once per epoch), the share
/// still works in a new store, and after `provision_members` writes the
/// founder's wrap the run succeeds and a new founder store opens the epoch.
#[tokio::test]
async fn recovery_rotation_share_only_founder_epoch_refuses_then_succeeds_after_provision()
-> TestResult {
    let ep_key = [81_u8; 32];
    let founder_id = seed_identity(SOLO_SEED)?;
    let ShareOnlyEpochSetup {
        fx,
        founder,
        planted,
    } = setup_share_only_epoch_one(ep_key, true).await?;

    // Without `--force`: refused once for epoch 1 with zero writes.
    let refused = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await;
    let Err(MemError::RecoveryMigrationBlocked { issues, .. }) = refused else {
        return Err(format!("expected RecoveryMigrationBlocked, got {refused:?}").into());
    };
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].epoch, 1);
    assert_eq!(issues[0].recipient, fx.founder_addr);
    assert_eq!(
        issues[0].reason,
        crate::RecoveryMigrationReason::MissingFounderWrap
    );
    assert!(
        issues[0]
            .to_string()
            .contains("hippius-mem provision --no-recovery"),
        "{}",
        issues[0]
    );
    for (addr, orig_bytes) in &planted {
        assert_eq!(
            fx.raw
                .get(&crate::wrapped_key_key(TEAM, 1, addr.as_str()))
                .await?,
            *orig_bytes
        );
    }
    let founder_slot = crate::wrapped_key_key(TEAM, 1, fx.founder_addr.as_str());
    assert!(matches!(
        fx.raw.get(&founder_slot).await,
        Err(MemError::NotFound { .. })
    ));

    // The share still works in a new founder store.
    let store_blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let fresh_founder = store_over(Arc::clone(&store_blob), SOLO_SEED)?;
    assert_eq!(
        fresh_founder.adopt_shared_epoch_keys(&founder_id).await?,
        [1]
    );

    // After `provision_members` writes the founder's wrap, rotation succeeds
    // and a new founder store opens the epoch.
    founder.provision_members().await?;
    let outcome = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await?;
    assert_eq!(
        outcome.manifest.trusted_recovery_key(),
        Some(&fx.next_recovery_key)
    );
    assert_eq!(
        outcome.migrated,
        BTreeSet::from([(1, fx.alice_addr.clone()), (1, fx.bob_addr.clone())])
    );
    assert!(outcome.skipped.is_empty());
    assert!(outcome.founder_wrap_warnings.is_empty());
    assert_all_open_epochs(
        &store_blob,
        &[SOLO_SEED, OTHER_SEED, READER_SEED],
        &[(1, ep_key)],
    )
    .await?;
    Ok(())
}

/// With `force`, a share-only founder epoch still migrates verified member
/// slots, reports them as migrated (never skipped), does not write the
/// founder's slot, and lets the member keep opening the key.
#[tokio::test]
async fn recovery_rotation_share_only_founder_epoch_force_migrates_member_not_skipped() -> TestResult
{
    let ep_key = [82_u8; 32];
    let founder_id = seed_identity(SOLO_SEED)?;
    let ShareOnlyEpochSetup { fx, founder, .. } = setup_share_only_epoch_one(ep_key, false).await?;

    let mut noticed_skipped = Vec::new();
    let mut noticed_warnings = Vec::new();
    let outcome = founder
        .rotate_recovery_key_with_notice(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            true,
            |notice| {
                noticed_skipped.extend_from_slice(notice.skipped_slots);
                noticed_warnings.extend_from_slice(notice.founder_wrap_warnings);
                Ok(())
            },
        )
        .await?;
    assert_eq!(
        outcome.manifest.trusted_recovery_key(),
        Some(&fx.next_recovery_key)
    );
    assert_eq!(
        outcome.migrated,
        BTreeSet::from([(1, fx.alice_addr.clone())])
    );
    assert!(outcome.skipped.is_empty());
    assert!(noticed_skipped.is_empty());
    assert_eq!(noticed_warnings.len(), 1);
    assert_eq!(noticed_warnings, outcome.founder_wrap_warnings);
    assert_eq!(noticed_warnings[0].epoch, 1);
    assert_eq!(noticed_warnings[0].recipient, fx.founder_addr);
    assert_eq!(
        noticed_warnings[0].reason,
        crate::RecoveryMigrationReason::MissingFounderWrap
    );
    let founder_slot = crate::wrapped_key_key(TEAM, 1, fx.founder_addr.as_str());
    assert!(matches!(
        fx.raw.get(&founder_slot).await,
        Err(MemError::NotFound { .. })
    ));
    let store_blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    assert_all_open_epochs(&store_blob, &[OTHER_SEED], &[(1, ep_key)]).await?;
    Ok(())
}

/// An existing accepted founder-signed founder wrap that does not open with any
/// supplied identity reports a distinct issue whose text does not suggest
/// `provision` will replace it.
#[tokio::test]
async fn recovery_rotation_unopenable_existing_founder_wrap_reports_distinct_issue() -> TestResult {
    let ep_key = [83_u8; 32];
    let fx = setup_recovery_fixture().await?;
    let founder_id = seed_identity(SOLO_SEED)?;
    let alice_id = seed_identity(OTHER_SEED)?;
    let unrelated_id = seed_identity([93_u8; 32])?;
    let founder_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;

    plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        ep_key,
        &fx.founder_addr,
        &unrelated_id.x25519_public(),
        &founder_signer,
    )
    .await?;
    let alice_bytes = plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        ep_key,
        &fx.alice_addr,
        &alice_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    keycheck::write_key_check(
        fx.raw.as_ref(),
        TEAM,
        1,
        &SecretKey::from_bytes(ep_key),
        WriteMode::Replace,
    )
    .await?;

    let store_blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let founder = store_over(store_blob, SOLO_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(ep_key));
    let refused = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await;
    let Err(MemError::RecoveryMigrationBlocked { issues, .. }) = refused else {
        return Err(format!("expected RecoveryMigrationBlocked, got {refused:?}").into());
    };
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].epoch, 1);
    assert_eq!(issues[0].recipient, fx.founder_addr);
    assert_eq!(
        issues[0].reason,
        crate::RecoveryMigrationReason::FounderWrapUnopenable
    );
    let rendered = issues[0].to_string();
    assert!(
        rendered.contains("founder-signed wrap") && !rendered.contains("provision"),
        "must accurately report unopenable wrap without suggesting provision replaces it: \
         {rendered}"
    );
    assert_eq!(
        fx.raw
            .get(&crate::wrapped_key_key(TEAM, 1, fx.alice_addr.as_str()))
            .await?,
        alice_bytes
    );
    let live = load_manifest(fx.raw.as_ref(), TEAM, None)
        .await?
        .ok_or("manifest present")?;
    assert_eq!(
        live.trusted_recovery_key(),
        Some(&fx.old_recovery.verifying_key())
    );
    Ok(())
}

/// If the founder's existing founder-signed wrap relied on for a migrated epoch
/// goes missing before publishing, rotation aborts before R2 is published.
#[tokio::test]
async fn recovery_rotation_aborts_when_existing_founder_wrap_goes_missing_before_publish()
-> TestResult {
    let ep_key = [84_u8; 32];
    let founder_id = seed_identity(SOLO_SEED)?;
    let alice_id = seed_identity(OTHER_SEED)?;
    let founder_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;

    for force in [false, true] {
        let fx = setup_recovery_fixture().await?;
        plant_signed_wrap(
            fx.raw.as_ref(),
            1,
            ep_key,
            &fx.founder_addr,
            &founder_id.x25519_public(),
            &founder_signer,
        )
        .await?;
        plant_signed_wrap(
            fx.raw.as_ref(),
            1,
            ep_key,
            &fx.alice_addr,
            &alice_id.x25519_public(),
            &fx.old_recovery,
        )
        .await?;
        let founder_slot = crate::wrapped_key_key(TEAM, 1, fx.founder_addr.as_str());
        let wrapped_blob: Arc<dyn BlobStore> = Arc::new(PostReadBackMutateBlob {
            inner: Arc::clone(&fx.raw),
            list_hits: AtomicUsize::new(0),
            action: Mutex::new(Some((founder_slot, None))),
        });
        let founder = store_over(wrapped_blob, SOLO_SEED)?;
        founder.add_epoch_key(1, SecretKey::from_bytes(ep_key));
        let err = founder
            .rotate_recovery_key(
                fx.next_recovery_key,
                std::slice::from_ref(&founder_id),
                force,
            )
            .await;
        assert!(
            matches!(
                err,
                Err(MemError::RecoveryRotationAborted {
                    reason: crate::RecoveryRotationAbort::FounderWrapInvalidBeforePublish {
                        epoch: 1,
                        ref recipient,
                    },
                    ..
                }) if *recipient == fx.founder_addr
            ),
            "force={force}: {err:?}"
        );
        let live = load_manifest(fx.raw.as_ref(), TEAM, None)
            .await?
            .ok_or("manifest present")?;
        assert_eq!(
            live.trusted_recovery_key(),
            Some(&fx.old_recovery.verifying_key())
        );
    }
    Ok(())
}

/// Epoch 0's key comes from local configuration, so migrating a member's epoch
/// 0 wrap does not require a founder wrap.
#[tokio::test]
async fn recovery_rotation_epoch_zero_does_not_require_founder_wrap() -> TestResult {
    let fx = setup_recovery_fixture().await?;
    let founder_id = seed_identity(SOLO_SEED)?;
    let alice_id = seed_identity(OTHER_SEED)?;

    plant_signed_wrap(
        fx.raw.as_ref(),
        0,
        TEST_KEY,
        &fx.alice_addr,
        &alice_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    keycheck::write_key_check(
        fx.raw.as_ref(),
        TEAM,
        0,
        &SecretKey::from_bytes(TEST_KEY),
        WriteMode::Replace,
    )
    .await?;

    let store_blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&store_blob), SOLO_SEED)?;
    let outcome = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await?;
    assert_eq!(
        outcome.manifest.trusted_recovery_key(),
        Some(&fx.next_recovery_key)
    );
    assert_eq!(
        outcome.migrated,
        BTreeSet::from([(0, fx.alice_addr.clone())])
    );
    assert!(outcome.skipped.is_empty());
    assert!(outcome.founder_wrap_warnings.is_empty());
    assert_all_open_epochs(&store_blob, &[OTHER_SEED], &[(0, TEST_KEY)]).await?;
    Ok(())
}

struct ConcurrentFounderWrapRun {
    fx: RecoveryFixture,
    outcome: Result<crate::RecoveryKeyRotation, MemError>,
}

/// Run a recovery rotation with `concurrent_bytes` injected into the founder's
/// epoch-1 slot immediately before its pre-write `GET`.
async fn run_with_concurrent_founder_slot_wrap(
    ep_key: [u8; 32],
    concurrent_bytes: Vec<u8>,
    force: bool,
) -> Result<ConcurrentFounderWrapRun, Box<dyn std::error::Error>> {
    let founder_id = seed_identity(SOLO_SEED)?;
    let fx = setup_recovery_fixture().await?;
    let slot_key = crate::wrapped_key_key(TEAM, 1, fx.founder_addr.as_str());
    plant_signed_wrap(
        fx.raw.as_ref(),
        1,
        ep_key,
        &fx.founder_addr,
        &founder_id.x25519_public(),
        &fx.old_recovery,
    )
    .await?;
    let trigger: Arc<dyn BlobStore> = Arc::new(TriggerOnReadBlob {
        inner: Arc::clone(&fx.raw),
        watch_get_key: Some(slot_key.clone()),
        watch_list_prefix: None,
        trigger_at: 1,
        hits: AtomicUsize::new(0),
        pending_put: Mutex::new(Some((slot_key, concurrent_bytes))),
    });
    let founder = store_over(trigger, SOLO_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(ep_key));
    let outcome = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            force,
        )
        .await;
    Ok(ConcurrentFounderWrapRun { fx, outcome })
}

/// A different founder-signed wrap appearing in the founder's slot just before
/// write aborts if it opens to another key or does not open, and is kept only
/// if it opens to the verified epoch key.
#[tokio::test]
async fn recovery_rotation_founder_slot_concurrent_wrap_checks_opened_key() -> TestResult {
    let ep_key = [85_u8; 32];
    let other_key = [86_u8; 32];
    let founder_id = seed_identity(SOLO_SEED)?;
    let unrelated_id = seed_identity([94_u8; 32])?;
    let founder_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;

    let wrong_key_bytes = plant_signed_wrap(
        &MemoryBlobStore::default(),
        1,
        other_key,
        &founder_id.ss58,
        &founder_id.x25519_public(),
        &founder_signer,
    )
    .await?;
    let unopenable_bytes = plant_signed_wrap(
        &MemoryBlobStore::default(),
        1,
        ep_key,
        &founder_id.ss58,
        &unrelated_id.x25519_public(),
        &founder_signer,
    )
    .await?;

    for bad_bytes in [wrong_key_bytes, unopenable_bytes] {
        for force in [false, true] {
            let run =
                run_with_concurrent_founder_slot_wrap(ep_key, bad_bytes.clone(), force).await?;
            assert!(
                matches!(
                    run.outcome,
                    Err(MemError::RecoveryRotationAborted {
                        reason: crate::RecoveryRotationAbort::SlotChangedBeforeWrite {
                            epoch: 1,
                            ref recipient,
                        },
                        ..
                    }) if *recipient == run.fx.founder_addr
                ),
                "force={force}: {:?}",
                run.outcome
            );
            let live = load_manifest(run.fx.raw.as_ref(), TEAM, None)
                .await?
                .ok_or("manifest present")?;
            assert_eq!(
                live.trusted_recovery_key(),
                Some(&run.fx.old_recovery.verifying_key())
            );
        }
    }

    // When the concurrent founder-signed wrap opens to the verified key, it is
    // kept untouched and rotation publishes R2.
    let matching_bytes = plant_signed_wrap(
        &MemoryBlobStore::default(),
        1,
        ep_key,
        &founder_id.ss58,
        &founder_id.x25519_public(),
        &founder_signer,
    )
    .await?;
    let run = run_with_concurrent_founder_slot_wrap(ep_key, matching_bytes.clone(), false).await?;
    let outcome = run.outcome?;
    assert_eq!(
        outcome.manifest.trusted_recovery_key(),
        Some(&run.fx.next_recovery_key)
    );
    let slot_key = crate::wrapped_key_key(TEAM, 1, run.fx.founder_addr.as_str());
    assert_eq!(run.fx.raw.get(&slot_key).await?, matching_bytes);
    let raw_dyn: Arc<dyn BlobStore> = Arc::clone(&run.fx.raw) as Arc<dyn BlobStore>;
    assert_all_open_epochs(&raw_dyn, &[SOLO_SEED], &[(1, ep_key)]).await?;
    Ok(())
}

/// Publishing a first manifest filters out notes by authors it does not list.
/// Nothing is deleted: publishing a manifest that lists them shows the notes
/// again.
#[tokio::test]
async fn a_first_manifest_filters_unlisted_authors_until_they_are_listed() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let teammate = store_over(Arc::clone(&blob), OTHER_SEED)?;
    let note_id = teammate.remember(sample_input()).await?;
    let notes_before = blob.list(&format!("{TEAM}/")).await?;

    let reader = || store_over(Arc::clone(&blob), SOLO_SEED);
    let open = reader()?;
    open.sync().await?;
    assert!(
        open.get(note_id).await.is_ok(),
        "the note is visible without a manifest"
    );

    founder.publish_membership(BTreeSet::new()).await?;
    let filtered = reader()?;
    filtered.sync().await?;
    assert!(
        filtered.get(note_id).await.is_err(),
        "a note by an unlisted author is filtered"
    );
    let stored = blob.list(&format!("{TEAM}/")).await?;
    assert!(
        notes_before.iter().all(|key| stored.contains(key)),
        "publishing a manifest deletes nothing"
    );

    founder
        .publish_membership(BTreeSet::from([teammate.author.clone()]))
        .await?;
    let listed = reader()?;
    listed.sync().await?;
    assert!(
        listed.get(note_id).await.is_ok(),
        "the note is visible again once its author is listed"
    );
    Ok(())
}

/// Fault that mutates one object when a watched key is fetched on `at_hit`.
struct GetInjectFault {
    watch_key: String,
    at_hit: usize,
    target_key: String,
    replacement: Option<Vec<u8>>,
}

/// Fault that mutates one object immediately after a watched key is written.
struct PostWriteInjectFault {
    watch_key: String,
    target_key: String,
    replacement: Option<Vec<u8>>,
}

/// Fault that mutates one object when a watched prefix is listed on `at_hit`.
struct ListInjectFault {
    watch_prefix: String,
    at_hit: usize,
    target_key: String,
    replacement: Option<Vec<u8>>,
}

/// Recording and fault-injecting [`BlobStore`] for founder-recovery tests.
struct FounderRecoveryTraceBlob {
    inner: Arc<MemoryBlobStore>,
    enforce_create_only: bool,
    writes: Mutex<Vec<String>>,
    fail_on_write: Mutex<Option<usize>>,
    write_hits: AtomicUsize,
    fail_put_key: Mutex<Option<String>>,
    fail_get_key: Mutex<Option<String>>,
    fail_list_after_n: Mutex<Option<(String, usize)>>,
    list_hits: AtomicUsize,
    vanish_put_key: Mutex<Option<String>>,
    inject_on_get: Mutex<Option<GetInjectFault>>,
    get_hits: AtomicUsize,
    inject_after_write: Mutex<Option<PostWriteInjectFault>>,
    inject_on_list: Mutex<Option<ListInjectFault>>,
    list_inject_hits: AtomicUsize,
}

impl FounderRecoveryTraceBlob {
    fn new(enforce_create_only: bool) -> Self {
        Self {
            inner: Arc::new(MemoryBlobStore::default()),
            enforce_create_only,
            writes: Mutex::new(Vec::new()),
            fail_on_write: Mutex::new(None),
            write_hits: AtomicUsize::new(0),
            fail_put_key: Mutex::new(None),
            fail_get_key: Mutex::new(None),
            fail_list_after_n: Mutex::new(None),
            list_hits: AtomicUsize::new(0),
            vanish_put_key: Mutex::new(None),
            inject_on_get: Mutex::new(None),
            get_hits: AtomicUsize::new(0),
            inject_after_write: Mutex::new(None),
            inject_on_list: Mutex::new(None),
            list_inject_hits: AtomicUsize::new(0),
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

    fn reset_faults(&self) {
        *self
            .fail_on_write
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.write_hits.store(0, Ordering::SeqCst);
        *self
            .fail_put_key
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .fail_get_key
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .fail_list_after_n
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.list_hits.store(0, Ordering::SeqCst);
        *self
            .vanish_put_key
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .inject_on_get
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.get_hits.store(0, Ordering::SeqCst);
        *self
            .inject_after_write
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .inject_on_list
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.list_inject_hits.store(0, Ordering::SeqCst);
    }

    async fn maybe_run_post_write_inject(&self, key: &str) -> Result<(), MemError> {
        let pending = {
            let mut guard = self
                .inject_after_write
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match guard.as_ref() {
                Some(fault) if fault.watch_key == key => {
                    guard.take().map(|f| (f.target_key, f.replacement))
                }
                _ => None,
            }
        };
        if let Some((target_key, maybe_bytes)) = pending {
            match maybe_bytes {
                Some(bytes) => self.inner.put(&target_key, bytes).await?,
                None => self.inner.delete(&target_key).await?,
            }
        }
        Ok(())
    }

    fn is_probe_key(key: &str) -> bool {
        key.contains("/_probe/")
    }

    fn check_write_fault(&self, key: &str) -> Result<bool, MemError> {
        if Self::is_probe_key(key) {
            return Ok(false);
        }
        if self
            .fail_put_key
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_deref()
            == Some(key)
        {
            return Err(MemError::Storage(format!(
                "injected write failure on {key}"
            )));
        }
        let target = *self
            .fail_on_write
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(stop_at) = target
            && self.write_hits.fetch_add(1, Ordering::SeqCst) == stop_at
        {
            return Err(MemError::Storage(format!(
                "injected stop at write #{stop_at} ({key})"
            )));
        }
        self.writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(key.to_owned());
        let vanish = self
            .vanish_put_key
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_deref()
            == Some(key);
        Ok(vanish)
    }
}

#[async_trait::async_trait]
impl BlobStore for FounderRecoveryTraceBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        if self.check_write_fault(key)? {
            return Ok(());
        }
        self.inner.put(key, bytes).await?;
        self.maybe_run_post_write_inject(key).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        if self.check_write_fault(key)? {
            return Ok(CreateOutcome::Created);
        }
        let out = if self.enforce_create_only {
            self.inner.put_if_absent(key, bytes).await?
        } else {
            self.inner.put(key, bytes).await?;
            CreateOutcome::Created
        };
        self.maybe_run_post_write_inject(key).await?;
        Ok(out)
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        if self
            .fail_get_key
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_deref()
            == Some(key)
        {
            return Err(MemError::Storage(format!("injected get failure on {key}")));
        }
        let pending = {
            let mut guard = self
                .inject_on_get
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match guard.as_ref() {
                Some(fault)
                    if fault.watch_key == key
                        && self.get_hits.fetch_add(1, Ordering::SeqCst) == fault.at_hit =>
                {
                    guard.take().map(|f| (f.target_key, f.replacement))
                }
                _ => None,
            }
        };
        if let Some((target_key, maybe_bytes)) = pending {
            match maybe_bytes {
                Some(bytes) => self.inner.put(&target_key, bytes).await?,
                None => self.inner.delete(&target_key).await?,
            }
        }
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let should_fail = {
            let guard = self
                .fail_list_after_n
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            matches!(
                guard.as_ref(),
                Some((watch, at))
                    if watch == prefix && self.list_hits.fetch_add(1, Ordering::SeqCst) >= *at
            )
        };
        if should_fail {
            return Err(MemError::Storage(format!(
                "injected list failure on {prefix}"
            )));
        }
        let pending = {
            let mut guard = self
                .inject_on_list
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match guard.as_ref() {
                Some(fault)
                    if fault.watch_prefix == prefix
                        && self.list_inject_hits.fetch_add(1, Ordering::SeqCst) == fault.at_hit =>
                {
                    guard.take().map(|f| (f.target_key, f.replacement))
                }
                _ => None,
            }
        };
        if let Some((target_key, maybe_bytes)) = pending {
            match maybe_bytes {
                Some(bytes) => self.inner.put(&target_key, bytes).await?,
                None => self.inner.delete(&target_key).await?,
            }
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// Fixture for a rotated team (`F1` + `Alice` active, `Bob` removed before
/// epoch 1, recovery key `R1` named).
struct RotatedTeamFixture {
    trace: Arc<FounderRecoveryTraceBlob>,
    f1_seed: [u8; 32],
    alice_seed: [u8; 32],
    bob_seed: [u8; 32],
    r1_seed: [u8; 32],
    r2_seed: [u8; 32],
    f1_id: crate::Identity,
    alice_id: crate::Identity,
    bob_id: crate::Identity,
    r1_signer: Sr25519Signer,
    r1_id: crate::Identity,
    r2_signer: Sr25519Signer,
    r2_id: crate::Identity,
}

/// The version founder recovery publishes on [`setup_rotated_team_with_bob_excluded`]'s
/// team: the one after the rotation's own link.
const RECOVERY_VERSION: u64 = 4;

async fn setup_rotated_team_with_bob_excluded(
    enforce_create_only: bool,
) -> Result<RotatedTeamFixture, Box<dyn std::error::Error>> {
    let f1_seed = SOLO_SEED;
    let alice_seed = OTHER_SEED;
    let bob_seed = READER_SEED;
    let r1_seed = [61_u8; 32];
    let r2_seed = [62_u8; 32];

    let f1_id = seed_identity(f1_seed)?;
    let alice_id = seed_identity(alice_seed)?;
    let bob_id = seed_identity(bob_seed)?;
    let r1_signer = Sr25519Signer::from_seed_with_prefix(&r1_seed, NetworkPrefix::HIPPIUS)?;
    let r1_id = seed_identity(r1_seed)?;
    let r2_signer = Sr25519Signer::from_seed_with_prefix(&r2_seed, NetworkPrefix::HIPPIUS)?;
    let r2_id = seed_identity(r2_seed)?;

    let trace = Arc::new(FounderRecoveryTraceBlob::new(enforce_create_only));
    let blob: Arc<dyn BlobStore> = Arc::clone(&trace) as Arc<dyn BlobStore>;

    let f1 = store_over(Arc::clone(&blob), f1_seed)?;
    let alice = store_over(Arc::clone(&blob), alice_seed)?;
    let removed_store = store_over(Arc::clone(&blob), bob_seed)?;
    f1.join_as_member(&f1_id).await?;
    alice.join_as_member(&alice_id).await?;
    removed_store.join_as_member(&bob_id).await?;

    // v0: {F1, Alice, Bob}, v1: name R1, v2: remove Bob -> {F1, Alice}, v3:
    // the rotation to epoch 1 (same roster, recording epoch 1 at v3).
    f1.publish_membership(BTreeSet::from([
        f1_id.ss58.clone(),
        alice_id.ss58.clone(),
        bob_id.ss58.clone(),
    ]))
    .await?;
    f1.publish_recovery_key(r1_signer.verifying_key()).await?;
    f1.publish_membership(BTreeSet::from([f1_id.ss58.clone(), alice_id.ss58.clone()]))
        .await?;
    let rot = f1.rotate_key(0).await?;
    assert_eq!(rot.new_epoch, 1);

    Ok(RotatedTeamFixture {
        trace,
        f1_seed,
        alice_seed,
        bob_seed,
        r1_seed,
        r2_seed,
        f1_id,
        alice_id,
        bob_id,
        r1_signer,
        r1_id,
        r2_signer,
        r2_id,
    })
}

/// Build a fresh process for `seed` pinned to `pin` and bootstrap every epoch
/// it can open from `blob`.
async fn fresh_bootstrapped_store(
    blob: &Arc<dyn BlobStore>,
    seed: [u8; 32],
    pin: Option<crate::Ss58>,
) -> Result<MemoryStore, Box<dyn std::error::Error>> {
    let id = seed_identity(seed)?;
    let store = store_over(Arc::clone(blob), seed)?.with_pinned_founder(pin);
    let epochs = store.wrapped_epochs().await?;
    let _ = store.bootstrap_epoch_keys(&id, &epochs).await?;
    if let Some(highest) = store.highest_epoch() {
        store.set_current_epoch(highest);
    }
    Ok(store)
}

fn assert_rotated_recovery_write_order(
    writes: &[String],
    r1_ss58: &crate::Ss58,
    alice_ss58: &crate::Ss58,
    manifest_version: u64,
    forbidden: &[&crate::Ss58],
) -> TestResult {
    let mk_pos = writes
        .iter()
        .position(|k| k.ends_with(&format!("/_memberkeys/{}", r1_ss58.as_str())))
        .ok_or("R member key written")?;
    let old_r_pos = writes
        .iter()
        .position(|k| k == &crate::wrapped_key_key(TEAM, 1, r1_ss58.as_str()))
        .ok_or("R old epoch wrap written")?;
    let old_alice_pos = writes
        .iter()
        .position(|k| k == &crate::wrapped_key_key(TEAM, 1, alice_ss58.as_str()))
        .ok_or("Alice old epoch wrap written")?;
    let claim_pos = writes
        .iter()
        .position(|k| k == &crate::wrapped_key_key(TEAM, 2, r1_ss58.as_str()))
        .ok_or("R new epoch claim written")?;
    let kc_pos = writes
        .iter()
        .position(|k| k == &crate::key_check_key(TEAM, 2))
        .ok_or("new epoch keycheck written")?;
    let new_alice_pos = writes
        .iter()
        .position(|k| k == &crate::wrapped_key_key(TEAM, 2, alice_ss58.as_str()))
        .ok_or("Alice new epoch wrap written")?;
    let manifest_pos = writes
        .iter()
        .position(|k| k == &crate::identity::manifest_key(TEAM, manifest_version))
        .ok_or("manifest written")?;
    assert!(
        mk_pos < old_r_pos
            && old_r_pos < old_alice_pos
            && old_alice_pos < claim_pos
            && claim_pos < kc_pos
            && kc_pos < new_alice_pos
            && new_alice_pos < manifest_pos,
        "unexpected write order: {writes:?}"
    );
    for addr in forbidden {
        assert!(
            !writes.iter().any(|k| k.contains(addr.as_str())),
            "non-member/removed {} must never be written: {writes:?}",
            addr.as_str()
        );
    }
    Ok(())
}

/// After rotating Bob out and running founder recovery: a fresh Alice process
/// opens epoch 1 and the new epoch, refuses to seal under epoch 0 or 1, seals
/// under the new epoch, the new founder opens everything, Bob cannot read
/// post-recovery notes, and removed/non-members never receive any wrap.
#[tokio::test]
async fn rotated_founder_recovery_protects_post_recovery_writes_and_preserves_old_epochs()
-> TestResult {
    let fx = setup_rotated_team_with_bob_excluded(true).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;

    let outsider_seed = [88_u8; 32];
    let outsider_id = seed_identity(outsider_seed)?;
    let outsider = store_over(Arc::clone(&blob), outsider_seed)?;
    outsider.join_as_member(&outsider_id).await?;

    let alice_before = fresh_bootstrapped_store(&blob, fx.alice_seed, None).await?;
    assert_eq!(alice_before.current_epoch(), 1);
    let ep1_note_id = alice_before.remember(sample_input()).await?;

    let mark = fx.trace.write_mark();
    let f1_runner =
        fresh_bootstrapped_store(&blob, fx.f1_seed, Some(fx.f1_id.ss58.clone())).await?;
    let recovery = f1_runner
        .recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: std::slice::from_ref(&fx.f1_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?;

    assert_eq!(recovery.manifest.founder, fx.r1_id.ss58);
    let rot = recovery
        .rotation
        .as_ref()
        .ok_or("rotated team must return rotation details")?;
    assert_eq!(rot.founder_member_key, crate::Joined::Now);
    assert_eq!(rot.new_epoch, 2);
    assert!(rot.skipped.is_empty() && rot.unwrapped_members.is_empty());
    assert_eq!(
        rot.wrapped,
        BTreeSet::from([
            fx.f1_id.ss58.clone(),
            fx.alice_id.ss58.clone(),
            fx.r1_id.ss58.clone(),
        ])
    );

    let writes = fx.trace.writes_since(mark);
    assert_rotated_recovery_write_order(
        &writes,
        &fx.r1_id.ss58,
        &fx.alice_id.ss58,
        recovery.manifest.version,
        &[&fx.bob_id.ss58, &outsider_id.ss58],
    )?;

    let alice_after =
        fresh_bootstrapped_store(&blob, fx.alice_seed, Some(fx.r1_id.ss58.clone())).await?;
    assert_eq!(alice_after.held_epochs(), vec![0, 1, 2]);
    assert_eq!(alice_after.current_epoch(), 2);
    alice_after.sync().await?;
    assert!(alice_after.get(ep1_note_id).await.is_ok());

    for old_ep in [0, 1] {
        alice_after.set_current_epoch(old_ep);
        assert!(matches!(
            alice_after.remember(sample_input()).await,
            Err(MemError::EpochSuperseded {
                epoch,
                newest: 2,
                ..
            }) if epoch == old_ep
        ));
    }
    alice_after.set_current_epoch(2);
    let ep2_note_id = alice_after.remember(sample_input()).await?;

    let r1_fresh = fresh_bootstrapped_store(&blob, fx.r1_seed, Some(fx.r1_id.ss58.clone())).await?;
    assert_eq!(r1_fresh.held_epochs(), vec![0, 1, 2]);
    r1_fresh.sync().await?;
    assert!(r1_fresh.get(ep1_note_id).await.is_ok());
    assert!(r1_fresh.get(ep2_note_id).await.is_ok());

    let bob_fresh =
        fresh_bootstrapped_store(&blob, fx.bob_seed, Some(fx.r1_id.ss58.clone())).await?;
    assert_eq!(bob_fresh.held_epochs(), vec![0]);
    bob_fresh.sync().await?;
    assert!(bob_fresh.get(ep2_note_id).await.is_err());
    Ok(())
}

/// Multiple rotations with gaps, running from member's machine, and two
/// recoveries in a row.
#[tokio::test]
async fn rotated_founder_recovery_handles_gaps_member_caller_and_two_recoveries() -> TestResult {
    let fx = setup_rotated_team_with_bob_excluded(true).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;

    keycheck::write_key_check(
        fx.trace.inner.as_ref(),
        TEAM,
        2,
        &SecretKey::from_bytes([77_u8; 32]),
        WriteMode::Replace,
    )
    .await?;
    let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    assert_eq!(f1.rotate_key(0).await?.new_epoch, 3);

    // Recovery 1 from Alice's machine (not the old founder's).
    let alice_machine = fresh_bootstrapped_store(&blob, fx.alice_seed, None).await?;
    let rec1 = alice_machine
        .recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: std::slice::from_ref(&fx.alice_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?;
    assert_eq!(rec1.rotation.ok_or("rot1")?.new_epoch, 4);

    // Recovery 2 immediately after Recovery 1 (R1 -> R2 -> R3).
    let r3_signer = Sr25519Signer::from_seed_with_prefix(&[63_u8; 32], NetworkPrefix::HIPPIUS)?;
    let alice_for_rec2 =
        fresh_bootstrapped_store(&blob, fx.alice_seed, Some(fx.r1_id.ss58.clone())).await?;
    let rec2 = alice_for_rec2
        .recover_founder(
            &fx.r2_signer,
            r3_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r2_id,
                author_identities: std::slice::from_ref(&fx.alice_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?;
    assert_eq!(rec2.rotation.ok_or("rot2")?.new_epoch, 5);

    let alice_final =
        fresh_bootstrapped_store(&blob, fx.alice_seed, Some(fx.r2_id.ss58.clone())).await?;
    assert_eq!(alice_final.held_epochs(), vec![0, 1, 3, 4, 5]);
    let r2_final = fresh_bootstrapped_store(&blob, fx.r2_seed, Some(fx.r2_id.ss58.clone())).await?;
    assert_eq!(r2_final.held_epochs(), vec![0, 1, 3, 4, 5]);
    Ok(())
}

/// Running founder recovery from a keyless machine refuses with zero writes;
/// with `force`, the pre-write notice fires before any write and the newly
/// minted epoch still protects writes.
#[tokio::test]
async fn rotated_founder_recovery_from_keyless_machine_refuses_then_protects_with_force()
-> TestResult {
    let fx = setup_rotated_team_with_bob_excluded(true).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    let keyless = store_over(Arc::clone(&blob), [97_u8; 32])?;
    let mark = fx.trace.write_mark();
    let refused = keyless
        .recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
        .await;
    assert!(matches!(
        refused,
        Err(MemError::FounderRecoveryMigrationBlocked { .. })
    ));
    assert!(fx.trace.writes_since(mark).is_empty());

    let notice_seen = Arc::new(AtomicBool::new(false));
    let notice_flag = Arc::clone(&notice_seen);
    let trace_ref = Arc::clone(&fx.trace);
    let forced = keyless
        .recover_founder_with_notice(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: &[],
                known_max_epoch: 0,
                force: true,
            },
            |issues| {
                assert!(!issues.is_empty());
                assert!(trace_ref.writes_since(mark).is_empty());
                notice_flag.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await?;
    assert!(notice_seen.load(Ordering::SeqCst));
    let forced_rot = forced.rotation.ok_or("forced rot")?;
    assert_eq!(forced_rot.new_epoch, 2);
    assert!(!forced_rot.skipped.is_empty());

    let alice_forced =
        fresh_bootstrapped_store(&blob, fx.alice_seed, Some(fx.r1_id.ss58.clone())).await?;
    assert_eq!(alice_forced.current_epoch(), 2);
    alice_forced.set_current_epoch(0);
    assert!(matches!(
        alice_forced.remember(sample_input()).await,
        Err(MemError::EpochSuperseded {
            epoch: 0,
            newest: 2,
            ..
        })
    ));
    Ok(())
}

/// Stopping after EVERY write on both create-only-enforced and
/// create-only-ignoring gateways leaves fresh Alice never writing under an
/// older epoch than before, and a re-run finishes cleanly.
#[tokio::test]
async fn rotated_founder_recovery_stop_after_every_write_stays_safe_and_reruns() -> TestResult {
    for enforce_create_only in [true, false] {
        let baseline_fx = setup_rotated_team_with_bob_excluded(enforce_create_only).await?;
        let baseline_blob: Arc<dyn BlobStore> =
            Arc::clone(&baseline_fx.trace) as Arc<dyn BlobStore>;
        let base_mark = baseline_fx.trace.write_mark();
        let base_f1 = fresh_bootstrapped_store(&baseline_blob, baseline_fx.f1_seed, None).await?;
        let _ = base_f1
            .recover_founder(
                &baseline_fx.r1_signer,
                baseline_fx.r2_signer.verifying_key(),
                crate::RecoverFounderOptions {
                    recovery_identity: &baseline_fx.r1_id,
                    author_identities: std::slice::from_ref(&baseline_fx.f1_id),
                    known_max_epoch: 0,
                    force: false,
                },
            )
            .await?;
        let total_writes = baseline_fx.trace.writes_since(base_mark).len();
        assert!(
            total_writes >= 7,
            "expected >= 7 writes, got {total_writes}"
        );

        for stop_at in 0..total_writes {
            let fx = setup_rotated_team_with_bob_excluded(enforce_create_only).await?;
            let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
            *fx.trace
                .fail_on_write
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(stop_at);

            let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
            assert!(
                f1.recover_founder(
                    &fx.r1_signer,
                    fx.r2_signer.verifying_key(),
                    crate::RecoverFounderOptions {
                        recovery_identity: &fx.r1_id,
                        author_identities: std::slice::from_ref(&fx.f1_id),
                        known_max_epoch: 0,
                        force: false,
                    },
                )
                .await
                .is_err()
            );

            fx.trace.reset_faults();
            let alice_mid = fresh_bootstrapped_store(&blob, fx.alice_seed, None).await?;
            assert!(alice_mid.held_epochs().contains(&1));
            alice_mid.set_current_epoch(0);
            assert!(matches!(
                alice_mid.remember(sample_input()).await,
                Err(MemError::EpochSuperseded { epoch: 0, .. })
            ));

            let f1_retry = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
            let done = f1_retry
                .recover_founder(
                    &fx.r1_signer,
                    fx.r2_signer.verifying_key(),
                    crate::RecoverFounderOptions {
                        recovery_identity: &fx.r1_id,
                        author_identities: std::slice::from_ref(&fx.f1_id),
                        known_max_epoch: 0,
                        force: false,
                    },
                )
                .await?;
            let rot = done.rotation.ok_or("rotation details on retry")?;
            let alice_done =
                fresh_bootstrapped_store(&blob, fx.alice_seed, Some(fx.r1_id.ss58.clone())).await?;
            assert!(alice_done.held_epochs().contains(&1));
            assert!(alice_done.held_epochs().contains(&rot.new_epoch));
            assert_eq!(alice_done.current_epoch(), rot.new_epoch);
        }
    }
    Ok(())
}

/// If the post-publish epoch check cannot confirm the newly minted epoch after
/// publishing, `recover_founder` returns the typed post-publish error.
#[tokio::test]
async fn rotated_founder_recovery_post_publish_check_failure_returns_typed_error() -> TestResult {
    let fx = setup_rotated_team_with_bob_excluded(true).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    *fx.trace
        .fail_list_after_n
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some((format!("{TEAM}/_keys/"), 2));
    let post_err = f1
        .recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: std::slice::from_ref(&fx.f1_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await;
    assert!(
        matches!(
            post_err,
            Err(MemError::FounderRecoveryPostPublishEpochCheckFailed { .. })
        ),
        "expected FounderRecoveryPostPublishEpochCheckFailed, got {post_err:?}"
    );
    Ok(())
}

/// Plant every step-3 blocking condition on epochs 2–5 for `f1`.
async fn plant_step3_recovery_issues(fx: &RotatedTeamFixture, f1: &MemoryStore) -> TestResult {
    let f1_signer = Sr25519Signer::from_seed_with_prefix(&fx.f1_seed, NetworkPrefix::HIPPIUS)?;
    let carol_id = seed_identity([71_u8; 32])?;
    let dave_seed = [72_u8; 32];
    let dave_id = seed_identity(dave_seed)?;

    f1.publish_membership(BTreeSet::from([
        fx.f1_id.ss58.clone(),
        fx.alice_id.ss58.clone(),
        carol_id.ss58.clone(),
        dave_id.ss58.clone(),
    ]))
    .await?;
    let dave_signer = Sr25519Signer::from_seed_with_prefix(&dave_seed, NetworkPrefix::HIPPIUS)?;
    let mut low_order_mk = MemberKey::create_signed(&dave_signer, &dave_id);
    low_order_mk.x25519_public = [0_u8; 32];
    low_order_mk.mlkem768_public = None;
    low_order_mk.pq_sig = None;
    low_order_mk.pq_signature = None;
    low_order_mk.sig = dave_signer.sign(&low_order_mk.signing_bytes());
    crate::publish_member_key(fx.trace.inner.as_ref(), TEAM, &low_order_mk).await?;

    // Epoch 2: MissingHeldKey + MissingMemberKey (Carol) + LowOrderMemberKey (Dave).
    for id in [&carol_id, &dave_id] {
        plant_signed_wrap(
            fx.trace.inner.as_ref(),
            2,
            [22_u8; 32],
            &id.ss58,
            &id.x25519_public(),
            &f1_signer,
        )
        .await?;
    }
    // Epoch 3: HeldKeyUnverified.
    plant_signed_wrap(
        fx.trace.inner.as_ref(),
        3,
        [33_u8; 32],
        &fx.alice_id.ss58,
        &fx.alice_id.x25519_public(),
        &f1_signer,
    )
    .await?;
    f1.add_epoch_key(3, SecretKey::from_bytes([33_u8; 32]));
    // Epoch 4: HeldKeyMismatchesAuthorWrap + HeldKeyMismatchesKeyCheck.
    plant_signed_wrap(
        fx.trace.inner.as_ref(),
        4,
        [44_u8; 32],
        &fx.f1_id.ss58,
        &fx.f1_id.x25519_public(),
        &f1_signer,
    )
    .await?;
    keycheck::write_key_check(
        fx.trace.inner.as_ref(),
        TEAM,
        4,
        &SecretKey::from_bytes([44_u8; 32]),
        WriteMode::Replace,
    )
    .await?;
    f1.add_epoch_key(4, SecretKey::from_bytes([45_u8; 32]));
    // Epoch 5: RecoveryWrapUnopenable.
    let unrelated_id = seed_identity([96_u8; 32])?;
    plant_signed_wrap(
        fx.trace.inner.as_ref(),
        5,
        [55_u8; 32],
        &fx.f1_id.ss58,
        &fx.f1_id.x25519_public(),
        &f1_signer,
    )
    .await?;
    plant_signed_wrap(
        fx.trace.inner.as_ref(),
        5,
        [55_u8; 32],
        &fx.r1_id.ss58,
        &unrelated_id.x25519_public(),
        &fx.r1_signer,
    )
    .await?;
    f1.add_epoch_key(5, SecretKey::from_bytes([55_u8; 32]));
    Ok(())
}

/// Every step-3 blocking problem is collected and reported together with zero
/// writes.
#[tokio::test]
async fn rotated_founder_recovery_collects_all_step3_issues_with_zero_writes() -> TestResult {
    let fx = setup_rotated_team_with_bob_excluded(true).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    plant_step3_recovery_issues(&fx, &f1).await?;

    let mark = fx.trace.write_mark();
    let refused = f1
        .recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: std::slice::from_ref(&fx.f1_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await;
    let Err(MemError::FounderRecoveryMigrationBlocked { issues, .. }) = refused else {
        return Err(format!("expected FounderRecoveryMigrationBlocked, got {refused:?}").into());
    };
    assert!(fx.trace.writes_since(mark).is_empty());
    for expected_reason in [
        crate::RecoveryMigrationReason::MissingHeldKey,
        crate::RecoveryMigrationReason::MissingMemberKey,
        crate::RecoveryMigrationReason::LowOrderMemberKey,
        crate::RecoveryMigrationReason::HeldKeyUnverified,
        crate::RecoveryMigrationReason::HeldKeyMismatchesAuthorWrap,
        crate::RecoveryMigrationReason::HeldKeyMismatchesKeyCheck,
        crate::RecoveryMigrationReason::RecoveryWrapUnopenable,
    ] {
        assert!(
            issues.iter().any(|i| i.reason == expected_reason),
            "missing {expected_reason:?} in {issues:?}"
        );
    }
    Ok(())
}

/// `force` never skips missing required recipients, identity mismatch, `R`'s
/// mismatched member key, storage errors, key-check conflicts, or claim
/// failures.
#[tokio::test]
async fn rotated_founder_recovery_force_never_skips_hard_errors() -> TestResult {
    let fx = setup_rotated_team_with_bob_excluded(true).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    assert_force_refuses_prewrite_hard_errors(&fx, &f1).await?;
    assert_force_refuses_write_phase_hard_errors(&fx, &f1).await?;
    Ok(())
}

async fn assert_force_refuses_prewrite_hard_errors(
    fx: &RotatedTeamFixture,
    f1: &MemoryStore,
) -> TestResult {
    // 1. Missing required recipient at newest accepted epoch 1.
    let alice_mk_key = crate::identity::member_key_key(TEAM, fx.alice_id.ss58.as_str());
    let saved_alice_mk = fx.trace.inner.get(&alice_mk_key).await?;
    fx.trace.inner.delete(&alice_mk_key).await?;
    let mark = fx.trace.write_mark();
    let forced_opts = |recovery_identity| crate::RecoverFounderOptions {
        recovery_identity,
        author_identities: std::slice::from_ref(&fx.f1_id),
        known_max_epoch: 0,
        force: true,
    };
    assert!(matches!(
        f1.recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            forced_opts(&fx.r1_id)
        )
        .await,
        Err(MemError::FounderRecoveryRequiredRecipientsUnusable { epoch: 1, .. })
    ));
    assert!(fx.trace.writes_since(mark).is_empty());
    fx.trace.inner.put(&alice_mk_key, saved_alice_mk).await?;

    // 2. Identity mismatch with recovery_signer.
    assert!(matches!(
        f1.recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            forced_opts(&fx.alice_id),
        )
        .await,
        Err(MemError::Malformed(_))
    ));

    // 3. Different published member key for R1 (refused, never replaced); same key kept.
    let wrong_r1_mk = MemberKey::create_signed(&fx.r1_signer, &fx.alice_id);
    crate::publish_member_key(fx.trace.inner.as_ref(), TEAM, &wrong_r1_mk).await?;
    assert!(matches!(
        f1.recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            forced_opts(&fx.r1_id)
        )
        .await,
        Err(MemError::MemberKeyMismatch { .. })
    ));
    let good_r1_mk = MemberKey::create_signed(&fx.r1_signer, &fx.r1_id);
    crate::publish_member_key(fx.trace.inner.as_ref(), TEAM, &good_r1_mk).await?;

    // 4. Storage error during audit is never skipped by `force`.
    *fx.trace
        .fail_get_key
        .lock()
        .unwrap_or_else(PoisonError::into_inner) =
        Some(crate::wrapped_key_key(TEAM, 1, fx.alice_id.ss58.as_str()));
    assert!(matches!(
        f1.recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            forced_opts(&fx.r1_id)
        )
        .await,
        Err(MemError::Storage(_))
    ));
    fx.trace.reset_faults();
    Ok(())
}

async fn assert_force_refuses_write_phase_hard_errors(
    fx: &RotatedTeamFixture,
    f1: &MemoryStore,
) -> TestResult {
    let forced_opts = || crate::RecoverFounderOptions {
        recovery_identity: &fx.r1_id,
        author_identities: std::slice::from_ref(&fx.f1_id),
        known_max_epoch: 0,
        force: true,
    };

    // 5. Key check belonging to another key at new epoch 2.
    let kc_slot = crate::key_check_key(TEAM, 2);
    let wrong_kc_bytes = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "team": TEAM,
        "epoch": 2,
        "check": crate::crypto::key_check_value(&SecretKey::from_bytes([99_u8; 32]), TEAM, 2),
    }))?;
    *fx.trace
        .inject_on_get
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(GetInjectFault {
        watch_key: kc_slot.clone(),
        at_hit: 0,
        target_key: kc_slot,
        replacement: Some(wrong_kc_bytes),
    });
    assert!(matches!(
        f1.recover_founder(&fx.r1_signer, fx.r2_signer.verifying_key(), forced_opts())
            .await,
        Err(MemError::FounderRecoveryAborted {
            reason: crate::FounderRecoveryAbort::NewEpochKeyCheckRefused { epoch: 2 },
            ..
        })
    ));
    fx.trace.reset_faults();

    // 6. Ambiguous claim result at new epoch 3 -> RotationClaimUnknown.
    *fx.trace
        .vanish_put_key
        .lock()
        .unwrap_or_else(PoisonError::into_inner) =
        Some(crate::wrapped_key_key(TEAM, 3, fx.r1_id.ss58.as_str()));
    assert!(matches!(
        f1.recover_founder(&fx.r1_signer, fx.r2_signer.verifying_key(), forced_opts())
            .await,
        Err(MemError::RotationClaimUnknown { epoch: 3, .. })
    ));
    Ok(())
}

/// Slot change before write, slot change between write and publish, late wrap,
/// and roster change all abort before publishing.
#[tokio::test]
async fn rotated_founder_recovery_aborts_on_mid_run_slot_wrap_and_roster_changes() -> TestResult {
    assert_recovery_aborts_on_slot_changes().await?;
    Box::pin(assert_recovery_aborts_on_late_wrap_and_roster_change()).await?;
    Ok(())
}

async fn assert_recovery_aborts_on_slot_changes() -> TestResult {
    // 1. Slot changed between audit and write (tamper Alice's epoch-1 slot right
    // after R's epoch-1 wrap is written) -> SlotChangedBeforeWrite.
    let fx = setup_rotated_team_with_bob_excluded(true).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    let r1_ep1 = crate::wrapped_key_key(TEAM, 1, fx.r1_id.ss58.as_str());
    let alice_ep1 = crate::wrapped_key_key(TEAM, 1, fx.alice_id.ss58.as_str());
    *fx.trace
        .inject_after_write
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(PostWriteInjectFault {
        watch_key: r1_ep1,
        target_key: alice_ep1,
        replacement: Some(b"tampered".to_vec()),
    });
    let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    assert!(matches!(
        f1.recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: std::slice::from_ref(&fx.f1_id),
                known_max_epoch: 0,
                force: true,
            },
        )
        .await,
        Err(MemError::FounderRecoveryAborted {
            reason: crate::FounderRecoveryAbort::SlotChangedBeforeWrite { epoch: 1, .. },
            ..
        })
    ));

    // 2. Slot changed between write and publish (delete Alice's epoch-1 wrap right
    // after Alice's new epoch-2 wrap is written) -> ReliedSlotInvalidBeforePublish.
    let publish_fx = setup_rotated_team_with_bob_excluded(true).await?;
    let publish_blob: Arc<dyn BlobStore> = Arc::clone(&publish_fx.trace) as Arc<dyn BlobStore>;
    let alice_ep2 = crate::wrapped_key_key(TEAM, 2, publish_fx.alice_id.ss58.as_str());
    let publish_alice_ep1 = crate::wrapped_key_key(TEAM, 1, publish_fx.alice_id.ss58.as_str());
    *publish_fx
        .trace
        .inject_after_write
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(PostWriteInjectFault {
        watch_key: alice_ep2,
        target_key: publish_alice_ep1,
        replacement: None,
    });
    let publish_founder = fresh_bootstrapped_store(&publish_blob, publish_fx.f1_seed, None).await?;
    assert!(matches!(
        publish_founder
            .recover_founder(
                &publish_fx.r1_signer,
                publish_fx.r2_signer.verifying_key(),
                crate::RecoverFounderOptions {
                    recovery_identity: &publish_fx.r1_id,
                    author_identities: std::slice::from_ref(&publish_fx.f1_id),
                    known_max_epoch: 0,
                    force: true,
                },
            )
            .await,
        Err(MemError::FounderRecoveryAborted {
            reason: crate::FounderRecoveryAbort::ReliedSlotInvalidBeforePublish { epoch: 1, .. },
            ..
        })
    ));
    Ok(())
}

async fn assert_recovery_aborts_on_late_wrap_and_roster_change() -> TestResult {
    // 3. Late-appearing old-founder wrap before publish -> UnexpectedSlotBeforePublish.
    let fx2 = setup_rotated_team_with_bob_excluded(true).await?;
    let blob2: Arc<dyn BlobStore> = Arc::clone(&fx2.trace) as Arc<dyn BlobStore>;
    let f1_signer = Sr25519Signer::from_seed_with_prefix(&fx2.f1_seed, NetworkPrefix::HIPPIUS)?;
    let late_wrap = crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes([81_u8; 32]),
        &fx2.alice_id.ss58,
        &fx2.alice_id.x25519_public(),
        None,
        5,
        &f1_signer,
    )?;
    let late_slot = crate::wrapped_key_key(TEAM, 5, fx2.alice_id.ss58.as_str());
    let f1_2 = fresh_bootstrapped_store(&blob2, fx2.f1_seed, None).await?;
    *fx2.trace
        .inject_on_list
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(ListInjectFault {
        watch_prefix: format!("{TEAM}/_keys/"),
        at_hit: 1,
        target_key: late_slot,
        replacement: Some(serde_json::to_vec(&late_wrap)?),
    });
    assert!(matches!(
        f1_2.recover_founder(
            &fx2.r1_signer,
            fx2.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx2.r1_id,
                author_identities: std::slice::from_ref(&fx2.f1_id),
                known_max_epoch: 0,
                force: true,
            },
        )
        .await,
        Err(MemError::FounderRecoveryAborted {
            reason: crate::FounderRecoveryAbort::UnexpectedSlotBeforePublish { epoch: 5, .. },
            ..
        })
    ));

    // 4. Roster changed between step 1 and step 7 -> ManifestChanged.
    let fx3 = setup_rotated_team_with_bob_excluded(true).await?;
    let blob3: Arc<dyn BlobStore> = Arc::clone(&fx3.trace) as Arc<dyn BlobStore>;
    let f1_3 = fresh_bootstrapped_store(&blob3, fx3.f1_seed, None).await?;
    let competing_v3 = TeamManifest::create_signed_with_recovery(
        &f1_signer,
        TEAM.to_owned(),
        BTreeSet::from([fx3.f1_id.ss58.clone()]),
        3,
        Some(fx3.r1_signer.verifying_key()),
    );
    *fx3.trace
        .inject_on_list
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(ListInjectFault {
        watch_prefix: format!("{TEAM}/_manifest/"),
        at_hit: 2,
        target_key: crate::identity::manifest_key(TEAM, 3),
        replacement: Some(serde_json::to_vec(&competing_v3)?),
    });
    assert!(matches!(
        f1_3.recover_founder(
            &fx3.r1_signer,
            fx3.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx3.r1_id,
                author_identities: std::slice::from_ref(&fx3.f1_id),
                known_max_epoch: 0,
                force: true,
            },
        )
        .await,
        Err(MemError::FounderRecoveryAborted {
            reason: crate::FounderRecoveryAbort::ManifestChanged { .. },
            ..
        })
    ));
    Ok(())
}

/// An unrotated team (even with an unaccepted wrap at epoch 1) behaves
/// identically to before, writing only the manifest.
#[tokio::test]
async fn unrotated_team_founder_recovery_keeps_single_manifest_write() -> TestResult {
    let trace_unrot = Arc::new(FounderRecoveryTraceBlob::new(true));
    let unrot_blob: Arc<dyn BlobStore> = Arc::clone(&trace_unrot) as Arc<dyn BlobStore>;
    let f_unrot = store_over(Arc::clone(&unrot_blob), SOLO_SEED)?;
    let r_seed = [64_u8; 32];
    let r_signer = Sr25519Signer::from_seed_with_prefix(&r_seed, NetworkPrefix::HIPPIUS)?;
    let r_id = seed_identity(r_seed)?;
    let next_r = Sr25519Signer::from_seed_with_prefix(&[65_u8; 32], NetworkPrefix::HIPPIUS)?;
    f_unrot
        .publish_membership(BTreeSet::from([f_unrot.author.clone()]))
        .await?;
    f_unrot
        .publish_recovery_key(r_signer.verifying_key())
        .await?;

    let outsider = Sr25519Signer::from_seed_with_prefix(&[95_u8; 32], NetworkPrefix::HIPPIUS)?;
    let alice_id = seed_identity(OTHER_SEED)?;
    plant_signed_wrap(
        trace_unrot.inner.as_ref(),
        1,
        [11_u8; 32],
        &alice_id.ss58,
        &alice_id.x25519_public(),
        &outsider,
    )
    .await?;

    let mark = trace_unrot.write_mark();
    let unrot_res = f_unrot
        .recover_founder(
            &r_signer,
            next_r.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &r_id,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?;
    assert!(unrot_res.rotation.is_none());
    assert_eq!(
        trace_unrot.writes_since(mark),
        vec![crate::identity::manifest_key(TEAM, 2)]
    );
    Ok(())
}

/// Helper setting up a rotated team with three active members (`F1`, `Alice`,
/// `Carol`) holding epoch 1 and `R1` named as recovery key.
async fn setup_three_member_rotated_team()
-> Result<(RotatedTeamFixture, [u8; 32], crate::Identity), Box<dyn std::error::Error>> {
    let fx = setup_rotated_team_with_bob_excluded(true).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    let carol_seed = [73_u8; 32];
    let carol_id = seed_identity(carol_seed)?;
    let carol = store_over(Arc::clone(&blob), carol_seed)?;
    carol.join_as_member(&carol_id).await?;
    let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    f1.publish_membership(BTreeSet::from([
        fx.f1_id.ss58.clone(),
        fx.alice_id.ss58.clone(),
        carol_id.ss58.clone(),
    ]))
    .await?;
    f1.provision_members().await?;
    Ok((fx, carol_seed, carol_id))
}

/// Verify one stop point of the partial-new-epoch required-recipient test:
/// stop after `stop_after`, delete a member's key, assert both `force=false`
/// and `force=true` refuse with zero writes naming an epoch held by that
/// member, then restore the key and verify the re-run wraps every live member.
async fn verify_partial_new_epoch_required_recipient_stop(stop_after: usize) -> TestResult {
    let (fx, carol_seed, carol_id) = Box::pin(setup_three_member_rotated_team()).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    *fx.trace
        .fail_on_write
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(stop_after + 1);
    let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    assert!(
        f1.recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: std::slice::from_ref(&fx.f1_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await
        .is_err()
    );
    fx.trace.reset_faults();

    let mut victim = fx.alice_id.ss58.clone();
    for candidate in [&fx.f1_id.ss58, &fx.alice_id.ss58, &carol_id.ss58] {
        let ep2_key = crate::wrapped_key_key(TEAM, 2, candidate.as_str());
        if fx.trace.inner.get(&ep2_key).await.is_err() {
            victim = candidate.clone();
            break;
        }
    }
    let victim_mk_key = crate::identity::member_key_key(TEAM, victim.as_str());
    let saved_mk = fx.trace.inner.get(&victim_mk_key).await?;
    fx.trace.inner.delete(&victim_mk_key).await?;

    for force in [false, true] {
        let mark = fx.trace.write_mark();
        let rerun = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
        let err = rerun
            .recover_founder(
                &fx.r1_signer,
                fx.r2_signer.verifying_key(),
                crate::RecoverFounderOptions {
                    recovery_identity: &fx.r1_id,
                    author_identities: std::slice::from_ref(&fx.f1_id),
                    known_max_epoch: 0,
                    force,
                },
            )
            .await;
        let Err(MemError::FounderRecoveryRequiredRecipientsUnusable { issues, .. }) = err else {
            return Err(format!(
                "expected FounderRecoveryRequiredRecipientsUnusable (force={force}), got {err:?}"
            )
            .into());
        };
        assert!(fx.trace.writes_since(mark).is_empty());
        assert!(
            issues
                .iter()
                .any(|i| i.recipient == victim && (i.epoch == 1 || i.epoch == 2)),
            "expected issue naming victim and held epoch: {issues:?}"
        );
    }

    fx.trace.inner.put(&victim_mk_key, saved_mk).await?;
    let rerun = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    let done = rerun
        .recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: std::slice::from_ref(&fx.f1_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?;
    let new_epoch = done.rotation.ok_or("rotation details")?.new_epoch;
    for member_seed in [fx.f1_seed, fx.alice_seed, carol_seed, fx.r1_seed] {
        let fresh =
            fresh_bootstrapped_store(&blob, member_seed, Some(fx.r1_id.ss58.clone())).await?;
        assert!(
            fresh.held_epochs().contains(&new_epoch),
            "member did not hold new epoch {new_epoch}: {:?}",
            fresh.held_epochs()
        );
    }
    Ok(())
}

/// After an interrupted recovery stops after the claim or after each member
/// wrap, deleting a member's published key causes a re-run to refuse with zero
/// writes (with and without `force`), naming an epoch at which that member
/// holds a wrap; restoring the key lets the re-run finish and wrap every
/// required member into the new epoch.
#[tokio::test]
async fn rotated_founder_recovery_requires_every_member_above_0_after_partial_new_epoch()
-> TestResult {
    let (base_fx, _carol_seed, _base_carol) = Box::pin(setup_three_member_rotated_team()).await?;
    let base_blob: Arc<dyn BlobStore> = Arc::clone(&base_fx.trace) as Arc<dyn BlobStore>;
    let base_mark = base_fx.trace.write_mark();
    let baseline = fresh_bootstrapped_store(&base_blob, base_fx.f1_seed, None).await?;
    let _ = baseline
        .recover_founder(
            &base_fx.r1_signer,
            base_fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &base_fx.r1_id,
                author_identities: std::slice::from_ref(&base_fx.f1_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?;
    let base_writes = base_fx.trace.writes_since(base_mark);
    let ep2_prefix = format!("{TEAM}/_keys/{:020}/", 2_u64);
    let claim_idx = base_writes
        .iter()
        .position(|k| k == &crate::wrapped_key_key(TEAM, 2, base_fx.r1_id.ss58.as_str()))
        .ok_or("claim wrap recorded")?;
    let member_wrap_indices: Vec<usize> = base_writes
        .iter()
        .enumerate()
        .filter(|(idx, k)| *idx > claim_idx && k.starts_with(&ep2_prefix))
        .map(|(idx, _)| idx)
        .collect();
    assert_eq!(member_wrap_indices.len(), 3, "{base_writes:?}");

    let mut stop_after_indices = vec![claim_idx];
    stop_after_indices.extend(member_wrap_indices);
    for stop_after in stop_after_indices {
        Box::pin(verify_partial_new_epoch_required_recipient_stop(stop_after)).await?;
    }
    Ok(())
}

/// If the live founder signs a higher epoch after recovery's writes (even for a
/// non-member, so the planned manifest would still elect the recovery epoch),
/// recovery aborts before publishing with `LiveManifestEpochMismatch`.
#[tokio::test]
async fn rotated_founder_recovery_aborts_when_live_founder_signs_higher_epoch_after_writes()
-> TestResult {
    let fx = setup_rotated_team_with_bob_excluded(true).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    let f1_signer = Sr25519Signer::from_seed_with_prefix(&fx.f1_seed, NetworkPrefix::HIPPIUS)?;
    let late_nonmember_wrap = crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes([83_u8; 32]),
        &fx.bob_id.ss58,
        &fx.bob_id.x25519_public(),
        None,
        5,
        &f1_signer,
    )?;
    let late_slot = crate::wrapped_key_key(TEAM, 5, fx.bob_id.ss58.as_str());
    let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    *fx.trace
        .inject_on_list
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(ListInjectFault {
        watch_prefix: format!("{TEAM}/_keys/"),
        at_hit: 1,
        target_key: late_slot,
        replacement: Some(serde_json::to_vec(&late_nonmember_wrap)?),
    });

    let err = f1
        .recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: std::slice::from_ref(&fx.f1_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await;
    assert!(
        matches!(
            err,
            Err(MemError::FounderRecoveryAborted {
                reason: crate::FounderRecoveryAbort::LiveManifestEpochMismatch {
                    expected_epoch: 2,
                    elected_epoch: Some(5),
                },
                ..
            })
        ),
        "expected LiveManifestEpochMismatch, got {err:?}"
    );
    assert!(
        fx.trace
            .inner
            .get(&crate::identity::manifest_key(TEAM, RECOVERY_VERSION))
            .await
            .is_err(),
        "the recovery manifest must not be published after live-manifest epoch mismatch"
    );
    Ok(())
}

struct UnguardedHintedFixture {
    trace: Arc<FounderRecoveryTraceBlob>,
    f2_seed: [u8; 32],
    f2_id: crate::Identity,
    alice_id: crate::Identity,
}

/// Helper setting up an unguarded team recovered from `F1` to `F2` (naming `R2`)
/// with `F1`-signed wraps at epochs 1, 3 (gap at 2), and 5,000,000.
async fn setup_unguarded_hinted_recovery_team()
-> Result<UnguardedHintedFixture, Box<dyn std::error::Error>> {
    let trace = Arc::new(FounderRecoveryTraceBlob::new(true));
    let blob: Arc<dyn BlobStore> = Arc::clone(&trace) as Arc<dyn BlobStore>;
    let f1_id = seed_identity(SOLO_SEED)?;
    let f1_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let alice_id = seed_identity(OTHER_SEED)?;
    let f2_seed = [61_u8; 32];
    let f2_signer = Sr25519Signer::from_seed_with_prefix(&f2_seed, NetworkPrefix::HIPPIUS)?;
    let f2_id = seed_identity(f2_seed)?;
    let r2_signer = Sr25519Signer::from_seed_with_prefix(&[62_u8; 32], NetworkPrefix::HIPPIUS)?;

    for (seed, id) in [
        (SOLO_SEED, &f1_id),
        (OTHER_SEED, &alice_id),
        (f2_seed, &f2_id),
    ] {
        store_over(Arc::clone(&blob), seed)?
            .join_as_member(id)
            .await?;
    }
    let f1_store = store_over(Arc::clone(&blob), SOLO_SEED)?;
    f1_store
        .publish_membership(BTreeSet::from([f1_id.ss58.clone(), alice_id.ss58.clone()]))
        .await?;
    f1_store
        .publish_recovery_key(f2_signer.verifying_key())
        .await?;
    let _ = f1_store
        .recover_founder(
            &f2_signer,
            r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &f2_id,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?;

    for (ep, byte) in [(1, 0x11), (3, 0x33), (5_000_000, 0x99)] {
        plant_signed_wrap(
            trace.inner.as_ref(),
            ep,
            [byte; 32],
            &alice_id.ss58,
            &alice_id.x25519_public(),
            &f1_signer,
        )
        .await?;
    }
    Ok(UnguardedHintedFixture {
        trace,
        f2_seed,
        f2_id,
        alice_id,
    })
}

/// Unguarded `rotate_key` and `recover_founder` advance past hinted predecessor
/// epochs with gaps, ignore huge hinted epochs above the cap, and return read
/// errors with zero writes.
#[tokio::test]
async fn unguarded_rotation_and_recovery_advance_past_hinted_epochs_and_fail_on_read_error()
-> TestResult {
    let UnguardedHintedFixture {
        trace,
        f2_seed,
        f2_id,
        alice_id,
    } = setup_unguarded_hinted_recovery_team().await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&trace) as Arc<dyn BlobStore>;
    let f1_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let r2_seed = [62_u8; 32];
    let r2_signer = Sr25519Signer::from_seed_with_prefix(&r2_seed, NetworkPrefix::HIPPIUS)?;
    let r2_id = seed_identity(r2_seed)?;
    let r3_signer = Sr25519Signer::from_seed_with_prefix(&[63_u8; 32], NetworkPrefix::HIPPIUS)?;

    // Pinned to F2 (unguarded): failing the extra read returns Err with zero writes.
    let f2_store =
        store_over(Arc::clone(&blob), f2_seed)?.with_pinned_founder(Some(f2_id.ss58.clone()));
    let ep3_slot = crate::wrapped_key_key(TEAM, 3, alice_id.ss58.as_str());
    *trace
        .fail_get_key
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(ep3_slot);
    let mark = trace.write_mark();
    assert!(matches!(
        f2_store.rotate_key(0).await,
        Err(MemError::Storage(_))
    ));
    assert!(trace.writes_since(mark).is_empty());
    trace.reset_faults();

    // Rotate succeeds and picks epoch 4 (> hinted 3, ignoring 5_000_000).
    let rotated = f2_store.rotate_key(0).await?;
    assert_eq!(rotated.new_epoch, 4);

    // Plant another hinted wrap at epoch 7 (gap at 5, 6); recovery also advances above 7
    // and fails closed with zero writes if reading it fails.
    plant_signed_wrap(
        trace.inner.as_ref(),
        7,
        [0x77; 32],
        &alice_id.ss58,
        &alice_id.x25519_public(),
        &f1_signer,
    )
    .await?;
    let ep7_slot = crate::wrapped_key_key(TEAM, 7, alice_id.ss58.as_str());
    *trace
        .fail_get_key
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(ep7_slot);
    let mark2 = trace.write_mark();
    let recover_err = f2_store
        .recover_founder(
            &r2_signer,
            r3_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &r2_id,
                author_identities: std::slice::from_ref(&f2_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await;
    assert!(matches!(recover_err, Err(MemError::Storage(_))));
    assert!(trace.writes_since(mark2).is_empty());
    trace.reset_faults();

    let recovered = f2_store
        .recover_founder(
            &r2_signer,
            r3_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &r2_id,
                author_identities: std::slice::from_ref(&f2_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?;
    assert_eq!(recovered.rotation.ok_or("rotation")?.new_epoch, 8);
    Ok(())
}

/// Run founder recovery from the founder's store in `fx`.
async fn recover_from_founder(
    fx: &RotatedTeamFixture,
) -> Result<Result<crate::FounderRecovery, MemError>, Box<dyn std::error::Error>> {
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    let founder = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    Ok(Box::pin(founder.recover_founder(
        &fx.r1_signer,
        fx.r2_signer.verifying_key(),
        crate::RecoverFounderOptions {
            recovery_identity: &fx.r1_id,
            author_identities: std::slice::from_ref(&fx.f1_id),
            known_max_epoch: 0,
            force: false,
        },
    ))
    .await)
}

fn arm_post_write(fx: &RotatedTeamFixture, watch_key: String, target_key: String, bytes: Vec<u8>) {
    *fx.trace
        .inject_after_write
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(PostWriteInjectFault {
        watch_key,
        target_key,
        replacement: Some(bytes),
    });
}

async fn recovery_manifest_is_published(fx: &RotatedTeamFixture) -> bool {
    let key = crate::identity::manifest_key(TEAM, RECOVERY_VERSION);
    fx.trace.inner.get(&key).await.is_ok()
}

/// A key check that changes right after it is written, or later in the run,
/// stops recovery before it publishes.
#[tokio::test]
async fn rotated_founder_recovery_stops_when_the_new_key_check_changes() -> TestResult {
    for change_after_member_wrap in [false, true] {
        let fx = setup_rotated_team_with_bob_excluded(true).await?;
        let check_key = key_check_key(TEAM, 2);
        let watch_key = if change_after_member_wrap {
            crate::wrapped_key_key(TEAM, 2, fx.alice_id.ss58.as_str())
        } else {
            check_key.clone()
        };
        arm_post_write(&fx, watch_key, check_key, b"not a key check".to_vec());

        let result = recover_from_founder(&fx).await?;
        assert!(
            matches!(
                result,
                Err(MemError::FounderRecoveryAborted {
                    reason: crate::FounderRecoveryAbort::NewEpochKeyCheckRefused { epoch: 2 },
                    ..
                })
            ),
            "{result:?}"
        );
        assert!(!recovery_manifest_is_published(&fx).await);
    }
    Ok(())
}

/// A founder-signed wrap that appears at an old epoch during the run stops
/// recovery before it publishes.
#[tokio::test]
async fn rotated_founder_recovery_stops_when_an_old_epoch_wrap_appears() -> TestResult {
    let fx = setup_rotated_team_with_bob_excluded(true).await?;
    let alice = fx.alice_id.ss58.clone();
    let old_slot = crate::wrapped_key_key(TEAM, 1, alice.as_str());
    let late_wrap = fx.trace.inner.get(&old_slot).await?;
    fx.trace.inner.delete(&old_slot).await?;
    arm_post_write(
        &fx,
        crate::wrapped_key_key(TEAM, 2, alice.as_str()),
        old_slot,
        late_wrap,
    );

    let result = recover_from_founder(&fx).await?;
    assert!(
        matches!(
            &result,
            Err(MemError::FounderRecoveryAborted {
                reason: crate::FounderRecoveryAbort::UnexpectedSlotBeforePublish {
                    epoch: 1,
                    recipient,
                },
                ..
            }) if *recipient == alice
        ),
        "{result:?}"
    );
    assert!(!recovery_manifest_is_published(&fx).await);
    Ok(())
}

/// When a newer accepted epoch appears as the manifest is published, recovery
/// reports that the manifest is published but its epoch was not confirmed.
#[tokio::test]
async fn rotated_founder_recovery_reports_a_newer_epoch_after_publishing() -> TestResult {
    let fx = setup_rotated_team_with_bob_excluded(true).await?;
    let newer = crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes([84_u8; 32]),
        &fx.alice_id.ss58,
        &fx.alice_id.x25519_public(),
        None,
        9,
        &fx.r1_signer,
    )?;
    arm_post_write(
        &fx,
        crate::identity::manifest_key(TEAM, RECOVERY_VERSION),
        crate::wrapped_key_key(TEAM, 9, fx.alice_id.ss58.as_str()),
        serde_json::to_vec(&newer)?,
    );

    let result = recover_from_founder(&fx).await?;
    assert!(
        matches!(
            result,
            Err(MemError::FounderRecoveryPostPublishEpochCheckFailed {
                version: RECOVERY_VERSION,
                expected_epoch: 2,
                ..
            })
        ),
        "{result:?}"
    );
    assert!(recovery_manifest_is_published(&fx).await);
    Ok(())
}

/// Two machines sharing one x25519 identity (mnemonic) have distinct author
/// SS58 addresses. A valid wrap bound to machine B copied into machine A's
/// slot must be rejected by `open_epoch_key` even though the shared x25519
/// secret could decrypt it.
#[tokio::test]
async fn open_epoch_key_rejects_sibling_machine_wrap_with_same_x25519() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let machine_a = store_over(bucket.clone(), [21_u8; 32])?;
    let machine_b = store_over(bucket.clone(), [22_u8; 32])?;

    let shared_identity =
        crate::Identity::from_seed(zeroize::Zeroizing::new([33_u8; 32]), NetworkPrefix::HIPPIUS)?;
    let founder_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            machine_a.author.clone(),
            machine_b.author.clone(),
        ]))
        .await?;

    let wrap_for_b = crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes([77_u8; 32]),
        &machine_b.author,
        &shared_identity.x25519_public(),
        None,
        1,
        &founder_signer,
    )?;
    // Copy machine B's valid wrap into machine A's slot.
    let slot_a = crate::wrapped_key_key(TEAM, 1, machine_a.author.as_str());
    bucket
        .put(&slot_a, serde_json::to_vec(&wrap_for_b)?)
        .await?;

    let err = machine_a.open_epoch_key(&shared_identity, 1).await;
    assert!(
        matches!(err, Err(MemError::Crypto)),
        "expected Crypto when opening another recipient's wrap from own slot, got {err:?}",
    );
    Ok(())
}

/// Rewrite `member`'s published member key as a release before hybrid wraps
/// stored it: the same signed x25519 record with no ML-KEM key and no hybrid
/// signature.
async fn downgrade_to_pre_hybrid_member_key(
    blob: &dyn BlobStore,
    member: &MemoryStore,
) -> TestResult {
    let key = crate::identity::member_key_key(&member.team, member.author.as_str());
    let mut record: MemberKey = serde_json::from_slice(&blob.get(&key).await?)?;
    record.mlkem768_public = None;
    record.pq_sig = None;
    record.pq_signature = None;
    assert!(record.verify(), "the x25519 signature alone still verifies");
    blob.put(&key, serde_json::to_vec(&record)?).await?;
    Ok(())
}

/// As [`downgrade_to_pre_hybrid_member_key`] for a member the team listed
/// before its key carried an ML-DSA signature: the founder re-lists it (drop,
/// then add back), so the manifest commits to no ML-DSA key for it, as it
/// would for a member that never ran a release with one.
async fn pre_hybrid_member(
    blob: &dyn BlobStore,
    founder: &MemoryStore,
    member: &MemoryStore,
) -> TestResult {
    downgrade_to_pre_hybrid_member_key(blob, member).await?;
    let members = founder
        .membership_manifest()
        .await?
        .ok_or("the team has a manifest")?
        .members;
    let mut without = members.clone();
    without.remove(&member.author);
    founder.publish_membership(without).await?;
    founder.publish_membership(members).await?;
    Ok(())
}

/// A member key that drops its hybrid signature after the manifest committed
/// to its ML-DSA key looks like a forgery, and gets no wrap.
#[tokio::test]
async fn a_member_key_without_its_committed_ml_dsa_key_gets_no_wrap() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member) = founder_and_member_after_a_rotation(&blob).await?;
    let manifest = founder
        .membership_manifest()
        .await?
        .ok_or("the team has a manifest")?;
    assert!(
        manifest.member_pq_fingerprint(&member.author).is_some(),
        "the manifest commits to the member's ML-DSA key"
    );
    downgrade_to_pre_hybrid_member_key(blob.as_ref(), &member).await?;
    let epoch = founder.rotate_key(0).await?.new_epoch;
    assert!(
        crate::read_wrapped_key(blob.as_ref(), &founder.team, epoch, member.author.as_str())
            .await
            .is_err(),
        "no wrap for the downgraded member key"
    );
    Ok(())
}

/// Whether `recipient`'s wrap of `epoch` is hybrid.
async fn wrap_is_hybrid(
    blob: &dyn BlobStore,
    store: &MemoryStore,
    epoch: u64,
    recipient: &crate::domain::Ss58,
) -> Result<bool, MemError> {
    Ok(
        crate::read_wrapped_key(blob, &store.team, epoch, recipient.as_str())
            .await?
            .is_hybrid(),
    )
}

/// The rollout path: a member whose published key predates hybrid wraps gets
/// no wrap under a hybrid manifest; once it republishes with its ML-KEM key (as
/// `join` and the MCP server's start do), `provision` gives it the epoch it
/// missed and the next rotation includes it, both with hybrid wraps it opens.
#[tokio::test]
async fn a_pre_hybrid_member_is_upgraded_and_the_next_rotation_is_hybrid() -> TestResult {
    const MEMBER_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member) = founder_and_member_after_a_rotation(&blob).await?;
    let member_identity = crate::derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
    assert!(wrap_is_hybrid(blob.as_ref(), &founder, 1, &member.author).await?);
    assert!(wrap_is_hybrid(blob.as_ref(), &founder, 1, &founder.author).await?);

    pre_hybrid_member(blob.as_ref(), &founder, &member).await?;
    let missed_epoch = founder.rotate_key(0).await?.new_epoch;
    let slot = crate::wrapped_key_key(TEAM, missed_epoch, member.author.as_str());
    assert!(matches!(
        blob.get(&slot).await,
        Err(MemError::NotFound { .. })
    ));

    let identities = std::slice::from_ref(&member_identity);
    assert!(member.upgrade_member_key(identities).await?, "republished");
    assert!(
        !member.upgrade_member_key(identities).await?,
        "already current"
    );

    founder.provision_members().await?;
    assert!(wrap_is_hybrid(blob.as_ref(), &founder, missed_epoch, &member.author).await?);
    let hybrid_epoch = founder.rotate_key(0).await?.new_epoch;
    assert!(wrap_is_hybrid(blob.as_ref(), &founder, hybrid_epoch, &member.author).await?);
    assert_eq!(
        member
            .bootstrap_epoch_keys(&member_identity, &[missed_epoch, hybrid_epoch])
            .await?,
        2,
        "the member opens both wraps"
    );
    Ok(())
}

/// WS-C: a re-key that only adds the ML-KEM key (same X25519 key) reaches
/// the epochs already wrapped: once the manifest commits the member to both
/// keys, `provision` rewrites the X25519-only wrap of an older epoch to a
/// hybrid one (the key proven by the epoch's key check), and the member
/// still opens it.
#[tokio::test]
async fn an_ml_kem_only_rekey_upgrades_the_older_wraps() -> TestResult {
    const MEMBER_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member) = founder_and_member_after_a_rotation(&blob).await?;
    let member_identity = crate::derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
    pre_hybrid_member(blob.as_ref(), &founder, &member).await?;
    let classical_epoch = founder.rotate_key(0).await?.new_epoch;
    // An X25519-only wrap, as earlier releases sealed to such a member.
    let wrap = crate::wrap_team_key(
        TEAM,
        &founder.key_for_epoch(classical_epoch)?,
        &member.author,
        &member_identity.x25519_public(),
        None,
        classical_epoch,
        founder.signer.as_ref(),
    )?;
    blob.put(
        &crate::wrapped_key_key(TEAM, classical_epoch, member.author.as_str()),
        serde_json::to_vec(&wrap)?,
    )
    .await?;
    assert!(!wrap_is_hybrid(blob.as_ref(), &founder, classical_epoch, &member.author).await?);

    assert!(
        member
            .upgrade_member_key(std::slice::from_ref(&member_identity))
            .await?
    );
    let members = founder
        .membership_manifest()
        .await?
        .ok_or("the team has a manifest")?
        .members;
    founder.publish_membership(members).await?;
    let provisioned = founder.provision_members().await?;
    assert!(
        provisioned
            .written
            .contains(&(classical_epoch, member.author.clone())),
        "{provisioned:?}"
    );
    assert!(wrap_is_hybrid(blob.as_ref(), &founder, classical_epoch, &member.author).await?);
    let fresh = store_over(Arc::clone(&blob), OTHER_SEED)?;
    assert_eq!(
        fresh
            .bootstrap_epoch_keys(&member_identity, &[classical_epoch])
            .await?,
        1
    );
    Ok(())
}

/// With hybrid wraps required, `provision` and `rotate` refuse a team with a
/// member that has published no ML-KEM key, before writing any wrap, and
/// proceed once it has.
#[tokio::test]
async fn requiring_hybrid_wraps_refuses_a_classical_member_before_writing() -> TestResult {
    const MEMBER_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member) = founder_and_member_after_a_rotation(&blob).await?;
    pre_hybrid_member(blob.as_ref(), &founder, &member).await?;
    founder.set_require_hybrid_wraps(true);
    let before = wrap_objects(blob.as_ref()).await?;

    let provisioned = founder.provision_members().await;
    assert!(
        matches!(&provisioned, Err(MemError::ClassicalMemberKeys { members, .. })
            if members == &vec![member.author.as_str().to_owned()]),
        "{provisioned:?}"
    );
    let rotated = founder.rotate_key(0).await;
    assert!(
        matches!(rotated, Err(MemError::ClassicalMemberKeys { .. })),
        "{rotated:?}"
    );
    assert_eq!(
        wrap_objects(blob.as_ref()).await?,
        before,
        "no wrap written"
    );

    let member_identity = crate::derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
    member
        .upgrade_member_key(std::slice::from_ref(&member_identity))
        .await?;
    let epoch = founder.rotate_key(0).await?.new_epoch;
    for recipient in [&founder.author, &member.author] {
        assert!(wrap_is_hybrid(blob.as_ref(), &founder, epoch, recipient).await?);
    }
    Ok(())
}

/// The `--require-hybrid` preflight checks the roster a command is about to
/// publish, leaves this machine's own key to the republish that follows it,
/// and does nothing unless hybrid wraps are required. `ensure_member_key`
/// reports the republish of a pre-hybrid key as an upgrade.
#[tokio::test]
async fn the_hybrid_preflight_checks_the_planned_roster() -> TestResult {
    const MEMBER_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member) = founder_and_member_after_a_rotation(&blob).await?;
    pre_hybrid_member(blob.as_ref(), &founder, &member).await?;

    founder.preflight_require_hybrid(None).await?;
    founder.set_require_hybrid_wraps(true);
    let refused = founder.preflight_require_hybrid(None).await;
    assert!(
        matches!(&refused, Err(MemError::ClassicalMemberKeys { members, .. })
            if members == &vec![member.author.as_str().to_owned()]),
        "{refused:?}"
    );
    let without_member = std::collections::BTreeSet::from([founder.author.clone()]);
    founder
        .preflight_require_hybrid(Some(&without_member))
        .await?;

    member.set_require_hybrid_wraps(true);
    member.preflight_require_hybrid(None).await?;

    let member_identity = crate::derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
    let identities = std::slice::from_ref(&member_identity);
    assert_eq!(
        member
            .ensure_member_key(&member_identity, identities)
            .await?,
        crate::Joined::Upgraded
    );
    assert_eq!(
        member
            .ensure_member_key(&member_identity, identities)
            .await?,
        crate::Joined::Already
    );
    founder.preflight_require_hybrid(None).await?;
    Ok(())
}

/// A member does not seal the founder an X25519-only key share of a hybrid
/// wrap: with the founder's member key lacking an ML-KEM key the epoch is
/// skipped, and shared once the founder has published one.
#[tokio::test]
async fn a_hybrid_wrap_is_not_shared_to_a_classical_founder_key() -> TestResult {
    const FOUNDER_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member, member_identity, _note) =
        epoch_one_stranded_for_the_founder(&blob).await?;
    assert!(wrap_is_hybrid(blob.as_ref(), &founder, 1, &member.author).await?);
    let founder_identity = crate::derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
    founder.join_as_member(&founder_identity).await?;
    downgrade_to_pre_hybrid_member_key(blob.as_ref(), &founder).await?;

    let refused = member.share_epoch_keys(&member_identity).await;
    assert!(
        matches!(&refused, Err(MemError::MemberKeyNotCommitted { guidance, .. })
            if guidance.contains("ML-KEM-768")),
        "{refused:?}"
    );

    assert!(
        founder
            .upgrade_member_key(std::slice::from_ref(&founder_identity))
            .await?
    );
    assert_eq!(member.share_epoch_keys(&member_identity).await?.shared, [1]);
    Ok(())
}

/// `provision` rewrites a classical-signed wrap only when it is its own: a
/// wrap by another provisioner may seal a different key for the epoch (two
/// rotators on an open team), so it is kept.
#[test]
fn only_the_same_provisioners_classical_wrap_is_upgraded() -> TestResult {
    let key = crate::SecretKey::from_bytes([3u8; 32]);
    let recipient = crate::derive_identity(
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        NetworkPrefix::HIPPIUS,
    )?;
    let wrap_by = |seed: [u8; 32]| -> Result<crate::WrappedKey, MemError> {
        let signer = Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)?;
        crate::wrap_team_key(
            TEAM,
            &key,
            &recipient.ss58,
            &recipient.x25519_public(),
            None,
            1,
            &signer,
        )
    };
    let new = wrap_by(SOLO_SEED)?;
    let mut own_classical = wrap_by(SOLO_SEED)?;
    own_classical.pq_signature = None;
    let mut other_classical = wrap_by(OTHER_SEED)?;
    other_classical.pq_signature = None;
    let upgrades = |stored: &crate::WrappedKey| -> Result<bool, MemError> {
        Ok(crate::identity::upgrades_to_hybrid_signature(
            &serde_json::to_vec(stored)?,
            Some(&new),
        ))
    };
    assert!(upgrades(&own_classical)?);
    assert!(
        !upgrades(&other_classical)?,
        "another provisioner's wrap is kept"
    );
    assert!(!upgrades(&new)?, "a hybrid-signed wrap is kept");
    Ok(())
}

/// With the founder's ML-DSA key pinned, a member reads the manifest and its
/// wrap; a pin no founder manifest carries leaves the team with no member
/// list; a wrap without its hybrid signature is refused under the pin and
/// accepted without one, and the founder's `provision` rewrites it with one.
#[tokio::test]
async fn a_pinned_founder_ml_dsa_key_governs_manifests_and_wraps() -> TestResult {
    const MEMBER_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, _) = founder_and_member_after_a_rotation(&blob).await?;
    let member_identity = crate::derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
    let digest = founder
        .membership_manifest()
        .await?
        .ok_or("the team has a manifest")?
        .signer_pq_key_digest()
        .ok_or("the founder's manifest is hybrid")?;
    let pinned = |pin: Option<[u8; 32]>| -> Result<MemoryStore, MemError> {
        Ok(store_over(Arc::clone(&blob), OTHER_SEED)?
            .with_pinned_founder(Some(founder.author.clone()))
            .with_pinned_founder_pq(pin))
    };

    let member = pinned(Some(digest))?;
    assert!(member.membership_manifest().await?.is_some());
    member.open_epoch_key(&member_identity, 1).await?;
    assert!(
        pinned(Some([0x5A; 32]))?
            .membership_manifest()
            .await
            .map_or(true, |manifest| manifest.is_none()),
        "a pin no founder manifest carries leaves no member list"
    );

    let slot = crate::wrapped_key_key(&founder.team, 1, member.author.as_str());
    let mut wrap: crate::WrappedKey = serde_json::from_slice(&blob.get(&slot).await?)?;
    wrap.pq_signature = None;
    assert!(wrap.verify(), "the sr25519 signature alone still verifies");
    blob.put(&slot, serde_json::to_vec(&wrap)?).await?;
    assert!(matches!(
        member.open_epoch_key(&member_identity, 1).await,
        Err(MemError::Unauthorized(_))
    ));
    pinned(None)?.open_epoch_key(&member_identity, 1).await?;

    founder.provision_members().await?;
    assert!(
        crate::read_wrapped_key(blob.as_ref(), &founder.team, 1, member.author.as_str())
            .await?
            .pq_signature
            .is_some(),
        "provision rewrote the wrap with a hybrid signature"
    );
    member.open_epoch_key(&member_identity, 1).await?;
    Ok(())
}

/// WS-C (CRY-02): a genuine record of `seed`'s member carrying other keys
/// (from `other_keys_seed`), as a bucket writer puts back an older record.
fn genuine_record_with_other_keys(
    seed: [u8; 32],
    other_keys_seed: [u8; 32],
) -> Result<MemberKey, MemError> {
    let signer = Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)?;
    Ok(MemberKey::create_signed(
        &signer,
        &seed_identity(other_keys_seed)?,
    ))
}

/// WS-C (CRY-02): a recovery-key migration seals to a member only through
/// the one sealing rule, under the live manifest's commitment: a genuine
/// record with other keys put back for Bob blocks his slot.
#[tokio::test]
async fn recovery_migration_refuses_a_member_key_the_manifest_does_not_commit_to() -> TestResult {
    let fx = setup_recovery_fixture().await?;
    let founder_id = seed_identity(SOLO_SEED)?;
    let ep_key = [47_u8; 32];
    for (addr, pubkey) in [
        (&fx.founder_addr, founder_id.x25519_public()),
        (&fx.bob_addr, seed_identity(READER_SEED)?.x25519_public()),
    ] {
        plant_signed_wrap(fx.raw.as_ref(), 1, ep_key, addr, &pubkey, &fx.old_recovery).await?;
    }
    keycheck::write_key_check(
        fx.raw.as_ref(),
        TEAM,
        1,
        &SecretKey::from_bytes(ep_key),
        WriteMode::Replace,
    )
    .await?;
    let stale = genuine_record_with_other_keys(READER_SEED, [98_u8; 32])?;
    crate::publish_member_key(fx.raw.as_ref(), TEAM, &stale).await?;

    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.raw) as Arc<dyn BlobStore>;
    let founder = store_over(blob, SOLO_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(ep_key));
    let refused = founder
        .rotate_recovery_key(
            fx.next_recovery_key,
            std::slice::from_ref(&founder_id),
            false,
        )
        .await;
    let Err(MemError::RecoveryMigrationBlocked { issues, .. }) = refused else {
        return Err(format!("expected RecoveryMigrationBlocked, got {refused:?}").into());
    };
    assert!(
        issues.iter().any(|i| {
            i.recipient == fx.bob_addr
                && i.reason == crate::RecoveryMigrationReason::UncommittedMemberKey
        }),
        "{issues:?}"
    );
    Ok(())
}

/// WS-C (CRY-02): a founder recovery re-wraps old epochs to a member only
/// through the one sealing rule, under the commitment of the manifest it
/// replaces: a genuine record with other keys put back for Carol, who holds
/// an epoch, stops the recovery before any write.
#[tokio::test]
async fn founder_recovery_refuses_a_member_key_the_manifest_does_not_commit_to() -> TestResult {
    let (fx, carol_seed, carol_id) = Box::pin(setup_three_member_rotated_team()).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    let stale = genuine_record_with_other_keys(carol_seed, [97_u8; 32])?;
    crate::publish_member_key(fx.trace.inner.as_ref(), TEAM, &stale).await?;

    let mark = fx.trace.write_mark();
    let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    let err = f1
        .recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: std::slice::from_ref(&fx.f1_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await;
    // Carol's old-epoch slot is classified first, so the old-epoch path
    // reports her; the new-epoch path applies the same rule.
    let Err(MemError::FounderRecoveryMigrationBlocked { issues, .. }) = err else {
        return Err(format!("expected FounderRecoveryMigrationBlocked, got {err:?}").into());
    };
    assert!(fx.trace.writes_since(mark).is_empty());
    assert!(
        issues.iter().any(|i| {
            i.recipient == carol_id.ss58
                && i.reason == crate::RecoveryMigrationReason::UncommittedMemberKey
        }),
        "{issues:?}"
    );
    Ok(())
}

/// WS-C (CRY-02): the new epoch a founder recovery mints is sealed to a
/// member only through the one sealing rule, under the commitment of the
/// manifest it replaces. Dave is listed and committed but holds no wrap, so
/// the old-epoch path never looks at him; a genuine older record put back for
/// him gets no wrap of the new epoch, and the recovery still completes for
/// everyone whose record matches.
#[tokio::test]
async fn founder_recovery_seals_the_new_epoch_only_to_committed_member_keys() -> TestResult {
    let (fx, _carol_seed, carol_id) = Box::pin(setup_three_member_rotated_team()).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    let dave_seed = [74_u8; 32];
    let dave_id = seed_identity(dave_seed)?;
    store_over(Arc::clone(&blob), dave_seed)?
        .join_as_member(&dave_id)
        .await?;
    let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    f1.publish_membership(BTreeSet::from([
        fx.f1_id.ss58.clone(),
        fx.alice_id.ss58.clone(),
        carol_id.ss58.clone(),
        dave_id.ss58.clone(),
    ]))
    .await?;
    assert!(
        f1.current_manifest()
            .await?
            .is_some_and(|m| m.member_enc_commitment(&dave_id.ss58).is_some()),
        "Dave is committed on first use"
    );
    let stale = genuine_record_with_other_keys(dave_seed, [95_u8; 32])?;
    crate::publish_member_key(fx.trace.inner.as_ref(), TEAM, &stale).await?;

    let recovering = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    recovering
        .recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: std::slice::from_ref(&fx.f1_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?;
    let new_epoch = 2;
    assert!(
        fx.trace
            .inner
            .get(&crate::wrapped_key_key(
                TEAM,
                new_epoch,
                carol_id.ss58.as_str()
            ))
            .await
            .is_ok(),
        "a member whose record matches gets the new epoch"
    );
    assert!(
        matches!(
            fx.trace
                .inner
                .get(&crate::wrapped_key_key(
                    TEAM,
                    new_epoch,
                    dave_id.ss58.as_str()
                ))
                .await,
            Err(MemError::NotFound { .. })
        ),
        "the put-back record gets no wrap of the new epoch"
    );
    Ok(())
}

/// WS-C: a founder recovery that mints an epoch records it, in the same
/// signed manifest, as introduced at that manifest's version, and carries
/// every entry the replaced manifest recorded.
#[tokio::test]
async fn founder_recovery_records_the_epoch_it_introduces() -> TestResult {
    let (fx, _carol_seed, carol_id) = Box::pin(setup_three_member_rotated_team()).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    f1.publish_membership(BTreeSet::from([
        fx.f1_id.ss58.clone(),
        fx.alice_id.ss58.clone(),
        carol_id.ss58.clone(),
    ]))
    .await?;
    let before = f1.current_manifest().await?.ok_or("published")?;
    assert!(!before.epoch_versions.is_empty());

    let recovering = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    let recovered = recovering
        .recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: std::slice::from_ref(&fx.f1_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?;
    let new_epoch = recovered.rotation.as_ref().ok_or("rotated")?.new_epoch;
    let manifest = recovered.manifest;
    assert_eq!(
        manifest.epoch_introduced_version(new_epoch),
        crate::EpochIntroduced::At(manifest.version)
    );
    for (epoch, introduced) in &before.epoch_versions {
        assert_eq!(manifest.epoch_versions.get(epoch), Some(introduced));
    }
    assert_eq!(
        recovering.current_manifest().await?.as_ref(),
        Some(&manifest),
        "the recorded takeover is the live manifest"
    );
    Ok(())
}

/// WS-C: founder recovery mints its epoch above every epoch the signed
/// record lists, including one a crashed rotation recorded but never keyed,
/// so the takeover's own link can record it.
#[tokio::test]
async fn founder_recovery_mints_above_an_epoch_a_crashed_rotation_recorded() -> TestResult {
    let (fx, _carol_seed, _carol_id) = Box::pin(setup_three_member_rotated_team()).await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&fx.trace) as Arc<dyn BlobStore>;
    let f1 = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    let live = f1.current_manifest().await?.ok_or("published")?;
    let hole = live.highest_recorded_epoch().ok_or("recorded")? + 1;
    let mut pq = live.pq_fields();
    pq.epoch_versions.insert(hole, Some(live.version + 1));
    let f1_signer = Sr25519Signer::from_seed_with_prefix(&fx.f1_seed, NetworkPrefix::HIPPIUS)?;
    let crashed = TeamManifest::create_signed_hybrid(
        &f1_signer,
        TEAM.to_owned(),
        live.members.clone(),
        live.version + 1,
        live.trusted_recovery_key().copied(),
        pq,
    );
    publish_manifest(blob.as_ref(), &crashed).await?;

    let recovering = fresh_bootstrapped_store(&blob, fx.f1_seed, None).await?;
    assert_eq!(
        recovering.current_manifest().await?.as_ref(),
        Some(&crashed)
    );
    let recovered = recovering
        .recover_founder(
            &fx.r1_signer,
            fx.r2_signer.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &fx.r1_id,
                author_identities: std::slice::from_ref(&fx.f1_id),
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?;
    let new_epoch = recovered.rotation.as_ref().ok_or("rotated")?.new_epoch;
    assert!(new_epoch > hole, "{new_epoch} > {hole}");
    assert_eq!(
        recovered.manifest.epoch_introduced_version(new_epoch),
        crate::EpochIntroduced::At(recovered.manifest.version)
    );
    assert_eq!(
        recovered.manifest.epoch_introduced_version(hole),
        crate::EpochIntroduced::At(crashed.version)
    );
    Ok(())
}

/// WS-C (CRY-02, issue 7): `share-epoch-keys` seals a member's shares to the
/// founder's record only through the one sealing rule, and `rotate` names a
/// stale founder record as stale (with the repair) rather than missing.
#[tokio::test]
async fn a_stale_founder_record_gets_no_share_and_is_named_stale() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let member = store_over(Arc::clone(&blob), OTHER_SEED)?;
    let member_identity = seed_identity(OTHER_SEED)?;
    founder.join_as_member(&seed_identity(SOLO_SEED)?).await?;
    member.join_as_member(&member_identity).await?;
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            member.author.clone(),
        ]))
        .await?;
    let stale = genuine_record_with_other_keys(SOLO_SEED, [96_u8; 32])?;
    crate::publish_member_key(blob.as_ref(), TEAM, &stale).await?;

    let shared = member.share_epoch_keys(&member_identity).await;
    assert!(
        matches!(shared, Err(MemError::MemberKeyNotCommitted { .. })),
        "{shared:?}"
    );
    let rotated = founder.rotate_key(0).await;
    let Err(MemError::MemberKeyNotCommitted { guidance, .. }) = rotated else {
        return Err(format!("expected MemberKeyNotCommitted, got {rotated:?}").into());
    };
    assert!(guidance.contains("join --replace-key"));
    Ok(())
}
