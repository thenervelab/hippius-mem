//! WS-C: the `/v2` retire marker, accepting a member's re-key, and the
//! member-side commitment check.

use super::*;

const FOUNDER_SEED: [u8; 32] = SOLO_SEED;
const MEMBER_SEED: [u8; 32] = [41_u8; 32];
const NEW_KEYS_SEED: [u8; 32] = [42_u8; 32];
const EPOCH_ONE: [u8; 32] = [0x5c; 32];

fn identity(seed: [u8; 32]) -> Result<crate::Identity, MemError> {
    crate::Identity::from_seed(zeroize::Zeroizing::new(seed), NetworkPrefix::HIPPIUS)
}

/// A team as a release before format 3 left it: a legacy manifest naming the
/// founder and one member, and epoch 1 wrapped to both in the `/v2` format.
/// Returns the blob, the founder's and the member's stores, and the member's
/// address.
async fn team_with_v2_wraps()
-> Result<(Arc<MemoryBlobStore>, MemoryStore, MemoryStore, crate::Ss58), Box<dyn std::error::Error>>
{
    let raw = Arc::new(MemoryBlobStore::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    let member = store_over(Arc::clone(&blob), MEMBER_SEED)?;
    let founder_id = identity(FOUNDER_SEED)?;
    let member_id = identity(MEMBER_SEED)?;
    founder.join_as_member(&founder_id).await?;
    member.join_as_member(&member_id).await?;
    let founder_signer =
        Sr25519Signer::from_seed_with_prefix(&FOUNDER_SEED, NetworkPrefix::HIPPIUS)?;
    let legacy = TeamManifest::create_signed_legacy(
        &founder_signer,
        TEAM.to_owned(),
        BTreeSet::from([founder_id.ss58.clone(), member_id.ss58.clone()]),
        0,
        None,
        crate::ManifestPqFields::default(),
    );
    publish_manifest(raw.as_ref(), &legacy).await?;
    let key = SecretKey::from_bytes(EPOCH_ONE);
    for id in [&founder_id, &member_id] {
        let wrap = crate::identity::seal_legacy_v2_wrap(
            TEAM,
            &key,
            &id.x25519_public(),
            1,
            &founder_signer,
        )?;
        raw.put(&crate::wrapped_key_key(TEAM, 1, id.ss58.as_str()), wrap)
            .await?;
    }
    Ok((raw, founder, member, member_id.ss58))
}

/// The live manifest's commitment for `member`.
async fn committed_to(
    store: &MemoryStore,
    member: &crate::Ss58,
) -> Result<Option<crate::MemberEncCommitment>, MemError> {
    Ok(store
        .current_manifest()
        .await?
        .and_then(|live| live.member_enc_commitment(member).cloned()))
}

/// The reviewer's lockout: the founder's own epoch is wrapped in `/v2`, the
/// founder publishes a format-3 manifest before rewriting it, then a fresh
/// founder process bootstraps and provisions. The format-3 layout retires
/// nothing, so the founder still holds the epoch, and so does the member.
#[tokio::test]
async fn a_format_3_publish_with_v2_wraps_left_locks_nobody_out() -> TestResult {
    let (raw, founder, member, member_ss58) = team_with_v2_wraps().await?;
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let founder_id = identity(FOUNDER_SEED)?;
    founder
        .publish_membership(BTreeSet::from([
            founder_id.ss58.clone(),
            member_ss58.clone(),
        ]))
        .await?;
    let live = founder
        .current_manifest()
        .await?
        .ok_or("the format-3 manifest is live")?;
    assert_eq!(live.format, Some(crate::MANIFEST_FORMAT_V3));
    assert!(!live.retires_legacy_wraps());

    let restarted = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    assert_eq!(restarted.bootstrap_epoch_keys(&founder_id, &[1]).await?, 1);
    assert_eq!(restarted.key_for_epoch(1)?.expose_bytes(), &EPOCH_ONE);
    restarted.provision_members().await?;
    let again = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    assert_eq!(again.bootstrap_epoch_keys(&founder_id, &[1]).await?, 1);

    let member_id = identity(MEMBER_SEED)?;
    assert_eq!(member.bootstrap_epoch_keys(&member_id, &[1]).await?, 1);
    Ok(())
}

/// `provision --retire-v2` changes nothing while any reader still needs a
/// `/v2` wrap, and lists every slot in the way; once `provision` has
/// rewritten them (the key proven by a key check), it sets the signed marker,
/// later publishes keep it, and a `/v2` wrap put back afterwards opens for
/// no one and is replaced by the next `provision`.
#[tokio::test]
async fn retiring_v2_wraps_needs_proof_and_then_sticks() -> TestResult {
    let (raw, founder, member, member_ss58) = team_with_v2_wraps().await?;
    let founder_id = identity(FOUNDER_SEED)?;
    let member_id = identity(MEMBER_SEED)?;
    let members = BTreeSet::from([founder_id.ss58.clone(), member_ss58.clone()]);
    founder.publish_membership(members.clone()).await?;
    assert_eq!(founder.bootstrap_epoch_keys(&founder_id, &[1]).await?, 1);
    let saved_member_v2 = raw
        .get(&crate::wrapped_key_key(TEAM, 1, member_ss58.as_str()))
        .await?;

    let before = raw.list(&format!("{TEAM}/_manifest/")).await?;
    let blocked = founder
        .begin_admin_session()
        .await?
        .retire_legacy_wraps(std::slice::from_ref(&founder_id))
        .await?;
    let crate::RetireOutcome::Blocked(blockers) = blocked else {
        return Err(format!("expected the retirement to be blocked, got {blocked:?}").into());
    };
    assert!(blockers.contains(&crate::RetireBlocker::LegacyWrap {
        epoch: 1,
        member: member_ss58.clone()
    }));
    assert!(blockers.contains(&crate::RetireBlocker::FounderEpoch { epoch: 1 }));
    assert_eq!(
        raw.list(&format!("{TEAM}/_manifest/")).await?,
        before,
        "a refused retirement writes nothing"
    );

    keycheck::write_key_check(
        raw.as_ref(),
        TEAM,
        1,
        &SecretKey::from_bytes(EPOCH_ONE),
        WriteMode::CreateOnly,
    )
    .await?;
    let rewritten = founder.provision_members().await?;
    assert!(rewritten.written.contains(&(1, member_ss58.clone())));
    let mut session = founder.begin_admin_session().await?;
    assert_eq!(
        session
            .retire_legacy_wraps(std::slice::from_ref(&founder_id))
            .await?,
        crate::RetireOutcome::Retired
    );
    assert_eq!(
        session
            .retire_legacy_wraps(std::slice::from_ref(&founder_id))
            .await?,
        crate::RetireOutcome::AlreadyRetired
    );
    drop(session);
    founder.publish_membership(members).await?;
    assert!(
        founder
            .current_manifest()
            .await?
            .is_some_and(|live| live.retires_legacy_wraps()),
        "a later publish keeps the marker"
    );

    // The member's old `/v2` wrap put back: dead, and replaced on provision.
    raw.put(
        &crate::wrapped_key_key(TEAM, 1, member_ss58.as_str()),
        saved_member_v2,
    )
    .await?;
    assert_eq!(member.bootstrap_epoch_keys(&member_id, &[1]).await?, 0);
    assert!(
        founder
            .provision_members()
            .await?
            .written
            .contains(&(1, member_ss58))
    );
    assert_eq!(member.bootstrap_epoch_keys(&member_id, &[1]).await?, 1);
    Ok(())
}

/// Only the founder may retire `/v2` wraps.
#[tokio::test]
async fn only_the_founder_may_retire_v2_wraps() -> TestResult {
    let (_raw, founder, member, member_ss58) = team_with_v2_wraps().await?;
    let founder_id = identity(FOUNDER_SEED)?;
    founder
        .publish_membership(BTreeSet::from([founder_id.ss58.clone(), member_ss58]))
        .await?;
    let refused = member
        .begin_admin_session()
        .await?
        .retire_legacy_wraps(&[identity(MEMBER_SEED)?])
        .await;
    assert!(
        matches!(refused, Err(MemError::Unauthorized(_))),
        "{refused:?}"
    );
    Ok(())
}

/// A member's re-key is never adopted on its own: the founder's publish keeps
/// the committed keys and lists the re-key as pending (with both
/// fingerprints); only `accept_member_rekeys` moves the commitment, and an
/// acceptance naming a member with nothing pending writes nothing. The
/// member's own machine sees the mismatch until then, and the restored old
/// record gets nothing after.
#[tokio::test]
async fn a_member_rekey_moves_the_commitment_only_when_the_founder_accepts_it() -> TestResult {
    let raw = Arc::new(MemoryBlobStore::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    let member = store_over(Arc::clone(&blob), MEMBER_SEED)?;
    let founder_id = identity(FOUNDER_SEED)?;
    let old_id = identity(MEMBER_SEED)?;
    let new_id = identity(NEW_KEYS_SEED)?;
    founder.join_as_member(&founder_id).await?;
    member.join_as_member(&old_id).await?;
    let members = BTreeSet::from([founder_id.ss58.clone(), old_id.ss58.clone()]);
    founder.publish_membership(members.clone()).await?;
    let member_key_slot = crate::identity::member_key_key(TEAM, old_id.ss58.as_str());
    let old_record = raw.get(&member_key_slot).await?;
    let original = committed_to(&founder, &old_id.ss58)
        .await?
        .ok_or("committed on first use")?;
    assert_eq!(original.rekey, 0);
    assert_eq!(
        member
            .member_key_commitment_mismatch(std::slice::from_ref(&old_id))
            .await?,
        None
    );

    member.replace_member_key(&new_id).await?;
    let pending = founder.pending_member_rekeys().await?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].committed, original);
    assert_eq!(pending[0].replacement.rekey, 1);
    let notice = crate::pending_rekey_notice(&pending[0]);
    assert!(notice.contains(original.fingerprint()));
    assert!(notice.contains(pending[0].replacement.fingerprint()));
    assert!(notice.contains("--accept-rekey"));
    assert!(
        member
            .member_key_commitment_mismatch(std::slice::from_ref(&new_id))
            .await?
            .is_some(),
        "the member's machine sees the commitment is not its key"
    );

    founder.publish_membership(members.clone()).await?;
    assert_eq!(
        committed_to(&founder, &old_id.ss58).await?,
        Some(original.clone())
    );

    let mut session = founder.begin_admin_session().await?;
    let nobody = BTreeSet::from([founder_id.ss58.clone()]);
    let before = raw.list(&format!("{TEAM}/_manifest/")).await?;
    assert!(matches!(
        session.accept_member_rekeys(&nobody).await,
        Err(MemError::Unauthorized(_))
    ));
    assert_eq!(raw.list(&format!("{TEAM}/_manifest/")).await?, before);
    let accepted = session
        .accept_member_rekeys(&BTreeSet::from([old_id.ss58.clone()]))
        .await?;
    assert_eq!(accepted.len(), 1);
    drop(session);
    let moved = committed_to(&founder, &old_id.ss58)
        .await?
        .ok_or("still committed")?;
    assert_eq!(moved, pending[0].replacement);
    assert_eq!(
        member
            .member_key_commitment_mismatch(std::slice::from_ref(&new_id))
            .await?,
        None
    );

    // The old record put back: nothing pending, nothing sealed to it.
    raw.put(&member_key_slot, old_record).await?;
    assert!(founder.pending_member_rekeys().await?.is_empty());
    founder.add_epoch_key(1, SecretKey::from_bytes(EPOCH_ONE));
    let provisioned = founder.provision_members().await?;
    assert!(!provisioned.written.contains(&(1, old_id.ss58.clone())));
    founder.publish_membership(members).await?;
    assert_eq!(committed_to(&founder, &old_id.ss58).await?, Some(moved));
    Ok(())
}

/// One object planted under an epoch nobody holds (no team key, no accepted
/// wrap) does not block `provision --retire-v2`: only epochs the founder
/// holds, or a listed member or the founder holds an accepted wrap of, are
/// checked.
#[tokio::test]
async fn a_planted_epoch_does_not_block_retirement() -> TestResult {
    let (raw, founder, _member, member_ss58) = team_with_v2_wraps().await?;
    let founder_id = identity(FOUNDER_SEED)?;
    founder
        .publish_membership(BTreeSet::from([
            founder_id.ss58.clone(),
            member_ss58.clone(),
        ]))
        .await?;
    assert_eq!(founder.bootstrap_epoch_keys(&founder_id, &[1]).await?, 1);
    keycheck::write_key_check(
        raw.as_ref(),
        TEAM,
        1,
        &SecretKey::from_bytes(EPOCH_ONE),
        WriteMode::CreateOnly,
    )
    .await?;
    founder.provision_members().await?;
    raw.put(
        &crate::wrapped_key_key(TEAM, 99, member_ss58.as_str()),
        b"junk".to_vec(),
    )
    .await?;
    founder.provision_members().await?;
    assert_eq!(
        founder
            .begin_admin_session()
            .await?
            .retire_legacy_wraps(std::slice::from_ref(&founder_id))
            .await?,
        crate::RetireOutcome::Retired
    );
    Ok(())
}

/// Accepting a member's re-key reaches the epochs already wrapped to the old
/// keys: the next provision rewrites the member's slot to the committed keys
/// (the key proven by the epoch's key check), so the new keys open the old
/// epoch and the old keys no longer do. Before the acceptance nothing moves.
#[tokio::test]
async fn an_accepted_rekey_reaches_the_epochs_already_wrapped() -> TestResult {
    let raw = Arc::new(MemoryBlobStore::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    let member = store_over(Arc::clone(&blob), MEMBER_SEED)?;
    let founder_id = identity(FOUNDER_SEED)?;
    let old_id = identity(MEMBER_SEED)?;
    let new_id = identity(NEW_KEYS_SEED)?;
    founder.join_as_member(&founder_id).await?;
    member.join_as_member(&old_id).await?;
    founder
        .publish_membership(BTreeSet::from([
            founder_id.ss58.clone(),
            old_id.ss58.clone(),
        ]))
        .await?;
    founder.add_epoch_key(1, SecretKey::from_bytes(EPOCH_ONE));
    keycheck::write_key_check(
        raw.as_ref(),
        TEAM,
        1,
        &SecretKey::from_bytes(EPOCH_ONE),
        WriteMode::CreateOnly,
    )
    .await?;
    assert!(
        founder
            .provision_members()
            .await?
            .written
            .contains(&(1, old_id.ss58.clone()))
    );

    member.replace_member_key(&new_id).await?;
    assert!(
        !founder
            .provision_members()
            .await?
            .written
            .contains(&(1, old_id.ss58.clone())),
        "an unaccepted re-key moves nothing"
    );
    let fresh = |seed| store_over(Arc::clone(&blob), seed);
    assert_eq!(
        fresh(MEMBER_SEED)?
            .bootstrap_epoch_keys(&new_id, &[1])
            .await?,
        0
    );

    founder
        .begin_admin_session()
        .await?
        .accept_member_rekeys(&BTreeSet::from([old_id.ss58.clone()]))
        .await?;
    assert!(
        founder
            .provision_members()
            .await?
            .written
            .contains(&(1, old_id.ss58.clone()))
    );
    let reader = fresh(MEMBER_SEED)?;
    assert_eq!(reader.bootstrap_epoch_keys(&new_id, &[1]).await?, 1);
    assert_eq!(reader.key_for_epoch(1)?.expose_bytes(), &EPOCH_ONE);
    assert_eq!(
        fresh(MEMBER_SEED)?
            .bootstrap_epoch_keys(&old_id, &[1])
            .await?,
        0
    );
    Ok(())
}

/// The signed epoch record from team creation on: the first manifest records
/// epoch 0 at its own version, a rotation's own publish records the epoch it
/// mints at that link's version, and every other publish carries the record
/// unchanged, even when this machine holds a key the record does not list.
#[tokio::test]
async fn the_epoch_record_starts_at_team_creation_and_is_carried() -> TestResult {
    let raw = Arc::new(MemoryBlobStore::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    let founder_id = identity(FOUNDER_SEED)?;
    founder.join_as_member(&founder_id).await?;
    let members = BTreeSet::from([founder_id.ss58.clone()]);
    founder.publish_membership(members.clone()).await?;
    let created = founder.current_manifest().await?.ok_or("published")?;
    assert_eq!(
        created.epoch_introduced_version(0),
        crate::EpochIntroduced::At(created.version)
    );
    assert_eq!(
        created.epoch_introduced_version(1),
        crate::EpochIntroduced::NoSuchEpoch
    );

    assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);
    let rotated = founder.current_manifest().await?.ok_or("published")?;
    assert_eq!(rotated.version, created.version + 1);
    assert_eq!(rotated.members, created.members);
    assert_eq!(
        rotated.epoch_introduced_version(1),
        crate::EpochIntroduced::At(rotated.version)
    );
    assert_eq!(
        rotated.epoch_introduced_version(0),
        crate::EpochIntroduced::At(created.version)
    );
    assert_eq!(rotated.highest_recorded_epoch(), Some(1));

    founder.add_epoch_key(5, SecretKey::from_bytes([0x5e; 32]));
    founder.publish_membership(members).await?;
    let carried = founder.current_manifest().await?.ok_or("published")?;
    assert!(carried.version > rotated.version);
    assert_eq!(carried.epoch_versions, rotated.epoch_versions);
    assert_eq!(
        carried.epoch_introduced_version(5),
        crate::EpochIntroduced::NoSuchEpoch
    );
    Ok(())
}

/// A team upgraded from the legacy layout: a rotation on the legacy team
/// publishes nothing (it does not upgrade the team), the first format-3
/// manifest records every epoch that already exists as unknown (never as
/// introduced by the upgrade), and the next rotation records its own epoch
/// at its own link's version.
#[tokio::test]
async fn epochs_before_the_first_format_3_manifest_are_unknown() -> TestResult {
    let (_raw, founder, _member, member_ss58) = team_with_v2_wraps().await?;
    let founder_id = identity(FOUNDER_SEED)?;
    founder.add_epoch_key(1, SecretKey::from_bytes(EPOCH_ONE));
    let legacy_epoch = founder.rotate_key(0).await?.new_epoch;
    assert_eq!(legacy_epoch, 2);
    let still_legacy = founder.current_manifest().await?.ok_or("published")?;
    assert_eq!(still_legacy.version, 0);
    assert_ne!(
        still_legacy.format,
        Some(crate::identity::MANIFEST_FORMAT_V3)
    );

    let members = BTreeSet::from([founder_id.ss58.clone(), member_ss58]);
    founder.publish_membership(members.clone()).await?;
    let first = founder.current_manifest().await?.ok_or("published")?;
    for epoch in [1, legacy_epoch] {
        assert_eq!(first.epoch_versions.get(&epoch), Some(&None), "{epoch}");
        assert_eq!(
            first.epoch_introduced_version(epoch),
            crate::EpochIntroduced::Unknown
        );
    }
    assert!(
        first.epoch_versions.values().all(Option::is_none),
        "nothing is recorded as introduced by the upgrade: {:?}",
        first.epoch_versions
    );

    let minted = founder.rotate_key(0).await?.new_epoch;
    assert_eq!(minted, legacy_epoch + 1);
    let next = founder.current_manifest().await?.ok_or("published")?;
    assert_eq!(next.version, first.version + 1);
    assert_eq!(
        next.epoch_introduced_version(minted),
        crate::EpochIntroduced::At(next.version)
    );
    assert_eq!(next.epoch_versions.len(), first.epoch_versions.len() + 1);
    assert_eq!(next.epoch_versions.get(&1), Some(&None));
    Ok(())
}

/// An epoch only `/v2` wraps carry, which the founder's machine does not
/// hold, still blocks `provision --retire-v2`: restricting the checked epochs
/// to authenticated ones leaves a genuine `/v2` epoch nobody can open in the
/// current format a blocker, so retiring it cannot lock its readers out.
#[tokio::test]
async fn an_epoch_only_v2_wraps_carry_blocks_retirement() -> TestResult {
    let (_raw, founder, _member, member_ss58) = team_with_v2_wraps().await?;
    let founder_id = identity(FOUNDER_SEED)?;
    founder
        .publish_membership(BTreeSet::from([
            founder_id.ss58.clone(),
            member_ss58.clone(),
        ]))
        .await?;
    assert!(!founder.held_epochs().contains(&1));
    let outcome = founder
        .begin_admin_session()
        .await?
        .retire_legacy_wraps(std::slice::from_ref(&founder_id))
        .await?;
    assert!(
        matches!(&outcome, crate::RetireOutcome::Blocked(blockers) if !blockers.is_empty()),
        "{outcome:?}"
    );
    assert!(
        !founder
            .current_manifest()
            .await?
            .is_some_and(|live| live.retires_legacy_wraps())
    );
    Ok(())
}

/// The manifest at `version`, read straight from the bucket.
async fn manifest_at(
    raw: &MemoryBlobStore,
    version: u64,
) -> Result<TeamManifest, Box<dyn std::error::Error>> {
    Ok(serde_json::from_slice(
        &raw.get(&crate::identity::manifest_key(TEAM, version))
            .await?,
    )?)
}

/// `team_with_v2_wraps` after `plant` runs on the legacy team, the first
/// format-3 publish, and the founder's `provision` rewriting epoch 1 to the
/// current format (its key proven by a key check): every genuine epoch is
/// ready for `provision --retire-v2`.
async fn retirable_team(
    plant: impl AsyncFnOnce(&MemoryBlobStore) -> TestResult,
) -> Result<(Arc<MemoryBlobStore>, MemoryStore, crate::Identity), Box<dyn std::error::Error>> {
    let (raw, founder, _member, member_ss58) = team_with_v2_wraps().await?;
    plant(raw.as_ref()).await?;
    let founder_id = identity(FOUNDER_SEED)?;
    founder
        .publish_membership(BTreeSet::from([founder_id.ss58.clone(), member_ss58]))
        .await?;
    assert_eq!(founder.bootstrap_epoch_keys(&founder_id, &[1]).await?, 1);
    keycheck::write_key_check(
        raw.as_ref(),
        TEAM,
        1,
        &SecretKey::from_bytes(EPOCH_ONE),
        WriteMode::CreateOnly,
    )
    .await?;
    founder.provision_members().await?;
    Ok((raw, founder, founder_id))
}

/// A current-format wrap naming the founder as provisioner whose epoch was
/// edited to 99 (so its signature no longer verifies) is not an epoch of the
/// team: it does not block `provision --retire-v2`, and the first format-3
/// record does not list it.
#[tokio::test]
async fn a_forged_wrap_naming_the_founder_is_not_an_epoch() -> TestResult {
    let member_id = identity(MEMBER_SEED)?;
    let (_raw, founder, founder_id) = retirable_team(async |raw: &MemoryBlobStore| {
        let signer = Sr25519Signer::from_seed_with_prefix(&FOUNDER_SEED, NetworkPrefix::HIPPIUS)?;
        let genuine = crate::wrap_team_key(
            TEAM,
            &SecretKey::from_bytes([0x63; 32]),
            &member_id.ss58,
            &member_id.x25519_public(),
            Some(&member_id.mlkem768_public()),
            1,
            &signer,
        )?;
        let mut forged = serde_json::to_value(&genuine)?;
        forged["epoch"] = serde_json::json!(99);
        raw.put(
            &crate::wrapped_key_key(TEAM, 99, member_id.ss58.as_str()),
            serde_json::to_vec(&forged)?,
        )
        .await?;
        Ok(())
    })
    .await?;
    let first = founder.current_manifest().await?.ok_or("published")?;
    assert!(
        !first.epoch_versions.contains_key(&99),
        "{:?}",
        first.epoch_versions
    );
    assert_eq!(
        first.epoch_introduced_version(99),
        crate::EpochIntroduced::NoSuchEpoch
    );
    assert_eq!(
        founder
            .begin_admin_session()
            .await?
            .retire_legacy_wraps(std::slice::from_ref(&founder_id))
            .await?,
        crate::RetireOutcome::Retired
    );
    Ok(())
}

/// A genuine `/v2` wrap replayed from another team of the same founder (a
/// `/v2` signature names no team) is not an epoch of this team: it neither
/// blocks `provision --retire-v2` nor enters the first format-3 record.
#[tokio::test]
async fn a_v2_wrap_replayed_from_another_team_is_not_an_epoch() -> TestResult {
    let member_id = identity(MEMBER_SEED)?;
    let founder_id = identity(FOUNDER_SEED)?;
    let (_raw, founder, _) = retirable_team(async |raw: &MemoryBlobStore| {
        let signer = Sr25519Signer::from_seed_with_prefix(&FOUNDER_SEED, NetworkPrefix::HIPPIUS)?;
        let foreign_key = SecretKey::from_bytes([0x77; 32]);
        for id in [&founder_id, &member_id] {
            let foreign = crate::identity::seal_legacy_v2_wrap(
                "another-team",
                &foreign_key,
                &id.x25519_public(),
                7,
                &signer,
            )?;
            raw.put(&crate::wrapped_key_key(TEAM, 7, id.ss58.as_str()), foreign)
                .await?;
        }
        Ok(())
    })
    .await?;
    let first = founder.current_manifest().await?.ok_or("published")?;
    assert!(
        !first.epoch_versions.contains_key(&7),
        "{:?}",
        first.epoch_versions
    );
    assert_eq!(
        founder
            .begin_admin_session()
            .await?
            .retire_legacy_wraps(std::slice::from_ref(&founder_id))
            .await?,
        crate::RetireOutcome::Retired
    );
    Ok(())
}

/// `rotate` while A is listed, then `remove A` (publish without A, then
/// rotate): the record names, for each epoch, a link whose member list is
/// the one the epoch was minted under. Epoch 1 is `At(v)` with A in v; the
/// removal's epoch is `At(w)` with A absent from w, w being the removal
/// rotation's own link right after the shrunk roster.
#[tokio::test]
async fn the_record_names_the_roster_each_epoch_was_minted_under() -> TestResult {
    let raw = Arc::new(MemoryBlobStore::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    let a = store_over(Arc::clone(&blob), MEMBER_SEED)?;
    let founder_id = identity(FOUNDER_SEED)?;
    let a_id = identity(MEMBER_SEED)?;
    founder.join_as_member(&founder_id).await?;
    a.join_as_member(&a_id).await?;
    founder
        .publish_membership(BTreeSet::from([founder_id.ss58.clone(), a_id.ss58.clone()]))
        .await?;

    let first = founder.rotate_key(0).await?.new_epoch;
    founder
        .publish_membership(BTreeSet::from([founder_id.ss58.clone()]))
        .await?;
    let shrunk = founder.current_manifest().await?.ok_or("published")?;
    let removal = founder.rotate_key(0).await?.new_epoch;
    let live = founder.current_manifest().await?.ok_or("published")?;

    let crate::EpochIntroduced::At(v) = live.epoch_introduced_version(first) else {
        return Err(format!("epoch {first} unrecorded: {:?}", live.epoch_versions).into());
    };
    assert!(manifest_at(&raw, v).await?.members.contains(&a_id.ss58));
    let crate::EpochIntroduced::At(w) = live.epoch_introduced_version(removal) else {
        return Err(format!("epoch {removal} unrecorded: {:?}", live.epoch_versions).into());
    };
    assert_eq!(w, shrunk.version + 1);
    assert_eq!(w, live.version);
    assert!(!manifest_at(&raw, w).await?.members.contains(&a_id.ss58));
    assert!(
        !shrunk.epoch_versions.contains_key(&removal),
        "the shrunk roster's own publish records nothing"
    );
    Ok(())
}

/// How many of epoch 1's keys a fresh member store opens with `id`.
async fn opened_by(blob: &Arc<dyn BlobStore>, id: &crate::Identity) -> Result<usize, MemError> {
    store_over(Arc::clone(blob), MEMBER_SEED)?
        .bootstrap_epoch_keys(id, &[1])
        .await
}

/// After an accepted re-key, the commitment is the authority. Putting back the
/// member's old record and replaying the old wrap reverts that epoch to the
/// old keys, and `provision` does not seal toward the old record; once the
/// member's machine republishes the committed record, the next `provision`
/// restores the wrap to the committed keys.
#[tokio::test]
async fn a_put_back_record_and_replayed_wrap_are_restored_to_the_committed_keys() -> TestResult {
    let raw = Arc::new(MemoryBlobStore::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    let member = store_over(Arc::clone(&blob), MEMBER_SEED)?;
    let founder_id = identity(FOUNDER_SEED)?;
    let old_id = identity(MEMBER_SEED)?;
    let new_id = identity(NEW_KEYS_SEED)?;
    founder.join_as_member(&founder_id).await?;
    member.join_as_member(&old_id).await?;
    founder
        .publish_membership(BTreeSet::from([
            founder_id.ss58.clone(),
            old_id.ss58.clone(),
        ]))
        .await?;
    founder.add_epoch_key(1, SecretKey::from_bytes(EPOCH_ONE));
    keycheck::write_key_check(
        raw.as_ref(),
        TEAM,
        1,
        &SecretKey::from_bytes(EPOCH_ONE),
        WriteMode::CreateOnly,
    )
    .await?;
    founder.provision_members().await?;
    let record_slot = crate::identity::member_key_key(TEAM, old_id.ss58.as_str());
    let wrap_slot = crate::wrapped_key_key(TEAM, 1, old_id.ss58.as_str());
    let old_record = raw.get(&record_slot).await?;
    let old_wrap = raw.get(&wrap_slot).await?;

    member.replace_member_key(&new_id).await?;
    founder
        .begin_admin_session()
        .await?
        .accept_member_rekeys(&BTreeSet::from([old_id.ss58.clone()]))
        .await?;
    founder.provision_members().await?;
    assert_eq!(
        (
            opened_by(&blob, &new_id).await?,
            opened_by(&blob, &old_id).await?
        ),
        (1, 0)
    );

    // The reviewer's reproduction: old record and old wrap put back.
    raw.put(&record_slot, old_record).await?;
    raw.put(&wrap_slot, old_wrap.clone()).await?;
    let provisioned = founder.provision_members().await?;
    assert!(!provisioned.written.contains(&(1, old_id.ss58.clone())));
    assert_eq!(
        raw.get(&wrap_slot).await?,
        old_wrap,
        "never sealed toward the old record"
    );
    assert_eq!(
        (
            opened_by(&blob, &new_id).await?,
            opened_by(&blob, &old_id).await?
        ),
        (0, 1)
    );

    // Only an identity carrying the committed keys restores the record, and
    // only while the published one does not carry them.
    assert!(
        !member
            .restore_committed_member_key(std::slice::from_ref(&old_id))
            .await?
    );
    assert!(
        member
            .restore_committed_member_key(std::slice::from_ref(&new_id))
            .await?
    );
    assert!(
        !member
            .restore_committed_member_key(std::slice::from_ref(&new_id))
            .await?
    );
    assert!(founder.pending_member_rekeys().await?.is_empty());
    let provisioned = founder.provision_members().await?;
    assert!(provisioned.written.contains(&(1, old_id.ss58.clone())));
    assert_eq!(
        (
            opened_by(&blob, &new_id).await?,
            opened_by(&blob, &old_id).await?
        ),
        (1, 0)
    );
    Ok(())
}

/// A member re-keys on another machine while this machine still holds the
/// committed (old) identity: the published record carries a signed statement
/// replacing the commitment, which is a pending re-key only the founder
/// decides. `restore_committed_member_key` leaves it alone, so the founder
/// still sees it pending and can accept it.
#[tokio::test]
async fn restoring_the_committed_record_never_erases_a_pending_rekey() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    let machine_one = store_over(Arc::clone(&blob), MEMBER_SEED)?;
    let machine_two = store_over(Arc::clone(&blob), MEMBER_SEED)?;
    let founder_id = identity(FOUNDER_SEED)?;
    let old_id = identity(MEMBER_SEED)?;
    let new_id = identity(NEW_KEYS_SEED)?;
    founder.join_as_member(&founder_id).await?;
    machine_one.join_as_member(&old_id).await?;
    founder
        .publish_membership(BTreeSet::from([
            founder_id.ss58.clone(),
            old_id.ss58.clone(),
        ]))
        .await?;

    machine_two.replace_member_key(&new_id).await?;
    assert_eq!(founder.pending_member_rekeys().await?.len(), 1);
    assert!(
        !machine_one
            .restore_committed_member_key(std::slice::from_ref(&old_id))
            .await?
    );
    assert_eq!(founder.pending_member_rekeys().await?.len(), 1);
    founder
        .begin_admin_session()
        .await?
        .accept_member_rekeys(&BTreeSet::from([old_id.ss58.clone()]))
        .await?;
    let live = founder.current_manifest().await?.ok_or("published")?;
    let committed = live
        .member_enc_commitment(&old_id.ss58)
        .ok_or("committed")?;
    assert_eq!(
        committed.keys,
        crate::identity::member_encryption_key_digest(
            &new_id.x25519_public(),
            Some(&new_id.mlkem768_public())
        )
    );
    Ok(())
}

/// The unguarded publish path refuses a successor the chain would refuse,
/// before writing it: here one that drops the epoch record.
#[tokio::test]
async fn an_unguarded_publish_never_writes_a_successor_that_drops_the_record() -> TestResult {
    let raw = Arc::new(MemoryBlobStore::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    let founder_id = identity(FOUNDER_SEED)?;
    founder.join_as_member(&founder_id).await?;
    founder
        .publish_membership(BTreeSet::from([founder_id.ss58.clone()]))
        .await?;
    assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);
    let live = founder.current_manifest().await?.ok_or("published")?;
    let signer = Sr25519Signer::from_seed_with_prefix(&FOUNDER_SEED, NetworkPrefix::HIPPIUS)?;
    let dropping = TeamManifest::create_signed_hybrid(
        &signer,
        TEAM.to_owned(),
        live.members.clone(),
        live.version + 1,
        None,
        crate::ManifestPqFields {
            member_pq_keys: live.member_pq_keys.clone(),
            member_enc_keys: live.member_enc_keys.clone(),
            ..crate::ManifestPqFields::default()
        },
    );
    let refused = founder
        .publish_and_record_manifest_with_guard(None, std::slice::from_ref(&live), &dropping)
        .await;
    assert!(
        matches!(refused, Err(MemError::Malformed(_))),
        "{refused:?}"
    );
    assert!(
        raw.get(&crate::identity::manifest_key(TEAM, live.version + 1))
            .await
            .is_err()
    );
    assert_eq!(founder.current_manifest().await?.as_ref(), Some(&live));
    Ok(())
}

/// Remove the ML-DSA signature from the object at `key`: what someone who can
/// forge sr25519 signatures, and nothing else, could write there.
async fn strip_pq_signature(raw: &MemoryBlobStore, key: &str) -> TestResult {
    let mut object: serde_json::Value = serde_json::from_slice(&raw.get(key).await?)?;
    let removed = object
        .as_object_mut()
        .and_then(|fields| fields.remove("pq_signature"));
    assert!(removed.is_some(), "{key} carried an ML-DSA signature");
    raw.put(key, serde_json::to_vec(&object)?).await?;
    Ok(())
}

/// A founder and a member on a hybrid manifest, rotated to epoch 1, which both
/// hold wraps and a key check of.
async fn hybrid_team_on_epoch_1()
-> Result<(Arc<MemoryBlobStore>, MemoryStore, crate::Ss58), Box<dyn std::error::Error>> {
    let raw = Arc::new(MemoryBlobStore::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    let founder_id = identity(FOUNDER_SEED)?;
    let member_id = identity(MEMBER_SEED)?;
    founder.join_as_member(&founder_id).await?;
    store_over(blob, MEMBER_SEED)?
        .join_as_member(&member_id)
        .await?;
    founder
        .publish_membership(BTreeSet::from([founder_id.ss58, member_id.ss58.clone()]))
        .await?;
    founder.provision_members().await?;
    assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);
    Ok((raw, founder, member_id.ss58))
}

async fn retire_classical(founder: &MemoryStore) -> Result<crate::RetireOutcome, MemError> {
    let founder_id = identity(FOUNDER_SEED)?;
    founder
        .begin_admin_session()
        .await?
        .retire_classical_signatures(std::slice::from_ref(&founder_id))
        .await
}

/// `provision --retire-classical` changes nothing while a listed member's wrap
/// has no ML-DSA signature. Once it succeeds it stays, and such a wrap opens for
/// no one until `provision` replaces it.
#[tokio::test]
async fn retiring_classical_signatures_needs_proof_and_then_sticks() -> TestResult {
    let (raw, founder, member_ss58) = hybrid_team_on_epoch_1().await?;
    let member_id = identity(MEMBER_SEED)?;
    let slot = crate::wrapped_key_key(TEAM, 1, member_ss58.as_str());
    let opens = async || {
        let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
        store_over(blob, MEMBER_SEED)?
            .bootstrap_epoch_keys(&member_id, &[1])
            .await
    };

    strip_pq_signature(&raw, &slot).await?;
    assert_eq!(opens().await?, 1, "accepted until the founder retires it");
    let before = raw.list(&format!("{TEAM}/_manifest/")).await?;
    assert_eq!(
        retire_classical(&founder).await?,
        crate::RetireOutcome::Blocked(vec![crate::RetireBlocker::ClassicalWrap {
            epoch: 1,
            member: member_ss58.clone(),
        }])
    );
    assert_eq!(raw.list(&format!("{TEAM}/_manifest/")).await?, before);

    founder.provision_members().await?;
    assert_eq!(
        retire_classical(&founder).await?,
        crate::RetireOutcome::Retired
    );
    assert_eq!(
        retire_classical(&founder).await?,
        crate::RetireOutcome::AlreadyRetired
    );
    assert_eq!(opens().await?, 1);
    founder
        .publish_membership(BTreeSet::from([
            identity(FOUNDER_SEED)?.ss58,
            member_ss58.clone(),
        ]))
        .await?;
    let live = founder.current_manifest().await?.ok_or("live manifest")?;
    assert!(live.retires_classical_signatures() && live.retires_legacy_wraps());

    strip_pq_signature(&raw, &slot).await?;
    assert_eq!(opens().await?, 0, "a wrap only sr25519 signs is dead");
    let replaced = founder.provision_members().await?;
    assert!(replaced.written.contains(&(1, member_ss58)));
    assert_eq!(opens().await?, 1);
    assert_eq!(
        founder.rotate_key(1).await?.new_epoch,
        2,
        "the team can still rotate"
    );
    Ok(())
}

/// Only sr25519 signs a rekey record a forger makes. It is ignored above the
/// team's own epochs, and everywhere once classical signatures are retired;
/// until then the records of older releases still count, and retiring signs
/// them again.
#[tokio::test]
async fn a_rekey_record_without_an_ml_dsa_signature_is_trusted_only_within_limits() -> TestResult {
    let (raw, founder, _) = hybrid_team_on_epoch_1().await?;
    let signer = Sr25519Signer::from_seed_with_prefix(&FOUNDER_SEED, NetworkPrefix::HIPPIUS)?;
    let key = |epoch: u64, suffix: &str| format!("{TEAM}/_rekey/{epoch:020}{suffix}");
    let forge = async |epoch: u64| -> TestResult {
        for (suffix, record) in [
            ("", crate::RekeyTarget::create_signed(&signer, TEAM, epoch)),
            (
                ".finished",
                crate::RekeyTarget::create_finished(&signer, TEAM, epoch),
            ),
        ] {
            raw.put(&key(epoch, suffix), serde_json::to_vec(&record)?)
                .await?;
            strip_pq_signature(&raw, &key(epoch, suffix)).await?;
        }
        Ok(())
    };

    forge(99).await?;
    assert_eq!(founder.rekey_state().await?, None, "no such epoch");

    // At an epoch the team has, the record looks like an older release's. The
    // wraps of epoch 0 show that the mark is false, so it is not signed again.
    forge(1).await?;
    let finished = Some(crate::RekeyState {
        target_epoch: 1,
        finished: true,
        finished_epoch: Some(1),
    });
    assert_eq!(founder.rekey_state().await?, finished);
    assert_eq!(
        retire_classical(&founder).await?,
        crate::RetireOutcome::Blocked(vec![crate::RetireBlocker::FalseFinishedMark { epoch: 1 }])
    );

    // A true one: the older epoch is gone.
    founder.finish_rekey().await?;
    forge(1).await?;
    assert_eq!(
        retire_classical(&founder).await?,
        crate::RetireOutcome::Retired
    );
    assert_eq!(founder.rekey_state().await?, finished, "signed again");
    strip_pq_signature(&raw, &key(1, ".finished")).await?;
    let state = founder.rekey_state().await?.ok_or("the target remains")?;
    assert!(!state.finished, "{state:?}");
    strip_pq_signature(&raw, &key(1, "")).await?;
    assert_eq!(founder.rekey_state().await?, None);

    // Another key's hybrid signature does not verify in this one's place.
    let stranger = Sr25519Signer::from_seed_with_prefix(&MEMBER_SEED, NetworkPrefix::HIPPIUS)?;
    let mut record = crate::RekeyTarget::create_signed(&signer, TEAM, 1);
    record.pq_signature = crate::RekeyTarget::create_signed(&stranger, TEAM, 1).pq_signature;
    assert!(!record.verify());
    Ok(())
}

/// A member key stripped of its ML-KEM key before the founder first lists the
/// member gets no X25519-only wrap, while the rest of the team is served. The
/// member's own republished key repairs it.
#[tokio::test]
async fn a_stripped_member_key_gets_no_wrap_under_a_hybrid_manifest() -> TestResult {
    let raw = Arc::new(MemoryBlobStore::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    let member = store_over(blob, MEMBER_SEED)?;
    let founder_id = identity(FOUNDER_SEED)?;
    let member_id = identity(MEMBER_SEED)?;
    founder.join_as_member(&founder_id).await?;
    member.join_as_member(&member_id).await?;
    let slot = format!("{TEAM}/_memberkeys/{}", member_id.ss58.as_str());
    let mut stripped: crate::MemberKey = serde_json::from_slice(&raw.get(&slot).await?)?;
    stripped.mlkem768_public = None;
    stripped.pq_sig = None;
    stripped.pq_signature = None;
    assert!(stripped.verify());
    raw.put(&slot, serde_json::to_vec(&stripped)?).await?;

    let members = BTreeSet::from([founder_id.ss58.clone(), member_id.ss58.clone()]);
    founder.publish_membership(members.clone()).await?;
    let provisioned = founder.provision_members().await?;
    assert_eq!(
        provisioned.written,
        BTreeSet::from([(0, founder_id.ss58.clone())])
    );
    assert_eq!(
        founder.rotate_key(0).await?.wrapped,
        BTreeSet::from([founder_id.ss58])
    );

    assert!(
        member
            .upgrade_member_key(std::slice::from_ref(&member_id))
            .await?
    );
    let provisioned = founder.provision_members().await?;
    assert!(provisioned.written.contains(&(1, member_id.ss58)));
    Ok(())
}

/// The founder's own ML-DSA pin must not hide a wrap that a member without the
/// pin still depends on.
#[tokio::test]
async fn a_pinned_founder_sees_the_unsigned_wraps_members_depend_on() -> TestResult {
    let (raw, founder, member_ss58) = hybrid_team_on_epoch_1().await?;
    let pin = founder
        .current_manifest()
        .await?
        .and_then(|live| live.signer_pq_key_digest());
    assert!(pin.is_some());
    strip_pq_signature(&raw, &crate::wrapped_key_key(TEAM, 1, member_ss58.as_str())).await?;
    let founder = founder.with_pinned_founder_pq(pin);
    assert_eq!(
        retire_classical(&founder).await?,
        crate::RetireOutcome::Blocked(vec![crate::RetireBlocker::ClassicalWrap {
            epoch: 1,
            member: member_ss58,
        }])
    );
    Ok(())
}

/// Nobody can tell whether the founder started a rekey whose target only
/// sr25519 signs, so retiring neither signs it nor drops it.
#[tokio::test]
async fn an_unsigned_rekey_in_progress_blocks_the_retirement() -> TestResult {
    let (raw, founder, _) = hybrid_team_on_epoch_1().await?;
    let key = format!("{TEAM}/_rekey/{:020}", 1);
    founder.publish_rekey_target(1).await?;
    strip_pq_signature(&raw, &key).await?;
    let before = raw.get(&key).await?;
    assert_eq!(
        retire_classical(&founder).await?,
        crate::RetireOutcome::Blocked(vec![crate::RetireBlocker::ClassicalRekeyTarget {
            epoch: 1
        }])
    );
    assert_eq!(raw.get(&key).await?, before, "not signed again");

    founder.publish_rekey_target(1).await?;
    assert_eq!(
        retire_classical(&founder).await?,
        crate::RetireOutcome::Retired
    );
    Ok(())
}

/// A recovery key named without its ML-DSA key: a hybrid signature by it proves
/// no more than a classical one, and it blocks the retirement, after which no
/// such key can be named.
#[tokio::test]
async fn a_recovery_key_without_an_ml_dsa_key_gets_no_extra_trust() -> TestResult {
    let (raw, founder, _) = hybrid_team_on_epoch_1().await?;
    let recovery = Sr25519Signer::from_seed_with_prefix(&NEW_KEYS_SEED, NetworkPrefix::HIPPIUS)?;
    founder
        .publish_recovery_key(recovery.verifying_key())
        .await?;
    for (suffix, record) in [
        ("", crate::RekeyTarget::create_signed(&recovery, TEAM, 99)),
        (
            ".finished",
            crate::RekeyTarget::create_finished(&recovery, TEAM, 99),
        ),
    ] {
        assert!(record.pq_signature.is_some());
        raw.put(
            &format!("{TEAM}/_rekey/{:020}{suffix}", 99),
            serde_json::to_vec(&record)?,
        )
        .await?;
    }
    assert_eq!(founder.rekey_state().await?, None, "no such epoch");
    assert_eq!(
        retire_classical(&founder).await?,
        crate::RetireOutcome::Blocked(vec![crate::RetireBlocker::ClassicalRecoveryKey])
    );

    for suffix in ["", ".finished"] {
        raw.delete(&format!("{TEAM}/_rekey/{:020}{suffix}", 99))
            .await?;
    }
    founder
        .publish_recovery_key(crate::RecoveryPublicKey::of_signer(&recovery))
        .await?;
    assert_eq!(
        retire_classical(&founder).await?,
        crate::RetireOutcome::Retired
    );
    let bare = founder.publish_recovery_key(recovery.verifying_key()).await;
    assert!(matches!(bare, Err(MemError::Malformed(_))), "{bare:?}");
    Ok(())
}

/// A `/v2` wrap copied from another team of the same founder does not make a
/// true finished mark look forged.
#[tokio::test]
async fn a_replayed_v2_wrap_does_not_contradict_a_finished_mark() -> TestResult {
    let (raw, founder, _) = hybrid_team_on_epoch_1().await?;
    let founder_id = identity(FOUNDER_SEED)?;
    let signer = Sr25519Signer::from_seed_with_prefix(&FOUNDER_SEED, NetworkPrefix::HIPPIUS)?;
    founder.publish_rekey_target(1).await?;
    founder.finish_rekey().await?;
    for suffix in ["", ".finished"] {
        strip_pq_signature(&raw, &format!("{TEAM}/_rekey/{:020}{suffix}", 1)).await?;
    }
    let foreign = crate::identity::seal_legacy_v2_wrap(
        "another-team",
        &SecretKey::from_bytes([0x77; 32]),
        &founder_id.x25519_public(),
        0,
        &signer,
    )?;
    raw.put(
        &crate::wrapped_key_key(TEAM, 0, founder_id.ss58.as_str()),
        foreign,
    )
    .await?;
    assert_eq!(
        retire_classical(&founder).await?,
        crate::RetireOutcome::Retired
    );
    Ok(())
}

/// Someone who can write the bucket strips the ML-KEM key from the record of a
/// member the manifest does not commit to. With `force`, founder recovery still
/// completes for everyone else and reports that member.
#[tokio::test]
async fn a_stripped_member_key_does_not_stop_founder_recovery() -> TestResult {
    let raw = Arc::new(MemoryBlobStore::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&blob), FOUNDER_SEED)?;
    let founder_id = identity(FOUNDER_SEED)?;
    let member_id = identity(MEMBER_SEED)?;
    founder.join_as_member(&founder_id).await?;
    store_over(Arc::clone(&blob), MEMBER_SEED)?
        .join_as_member(&member_id)
        .await?;
    let slot = format!("{TEAM}/_memberkeys/{}", member_id.ss58.as_str());
    let mut stripped: crate::MemberKey = serde_json::from_slice(&raw.get(&slot).await?)?;
    stripped.mlkem768_public = None;
    stripped.pq_sig = None;
    stripped.pq_signature = None;
    raw.put(&slot, serde_json::to_vec(&stripped)?).await?;
    founder
        .publish_membership(BTreeSet::from([
            founder_id.ss58.clone(),
            member_id.ss58.clone(),
        ]))
        .await?;
    let recovery = Sr25519Signer::from_seed_with_prefix(&NEW_KEYS_SEED, NetworkPrefix::HIPPIUS)?;
    let recovery_id = identity(NEW_KEYS_SEED)?;
    founder
        .publish_recovery_key(crate::RecoveryPublicKey::of_signer(&recovery))
        .await?;
    founder.provision_members().await?;
    let epoch = founder.rotate_key(0).await?.new_epoch;
    // The wrap an earlier release sealed to such a member.
    let wrap = crate::wrap_team_key(
        TEAM,
        &founder.key_for_epoch(epoch)?,
        &member_id.ss58,
        &member_id.x25519_public(),
        None,
        epoch,
        founder.signer.as_ref(),
    )?;
    raw.put(
        &crate::wrapped_key_key(TEAM, epoch, member_id.ss58.as_str()),
        serde_json::to_vec(&wrap)?,
    )
    .await?;

    let next = Sr25519Signer::from_seed_with_prefix(&[43_u8; 32], NetworkPrefix::HIPPIUS)?;
    let recovered = founder
        .recover_founder(
            &recovery,
            crate::RecoveryPublicKey::of_signer(&next),
            crate::RecoverFounderOptions {
                recovery_identity: &recovery_id,
                author_identities: std::slice::from_ref(&founder_id),
                known_max_epoch: 0,
                force: true,
            },
        )
        .await?;
    let rotation = recovered.rotation.ok_or("the recovery rotates")?;
    assert_eq!(rotation.unwrapped_members, BTreeSet::from([member_id.ss58]));
    assert!(rotation.wrapped.contains(&founder_id.ss58));
    Ok(())
}

/// The founder's sr25519 key with somebody else's ML-DSA key.
struct ForgedFounder {
    founder: Sr25519Signer,
    own: Sr25519Signer,
}

impl Signer for ForgedFounder {
    fn sign(&self, msg: &[u8]) -> crate::Signature {
        self.founder.sign(msg)
    }
    fn verifying_key(&self) -> crate::VerifyingKey {
        self.founder.verifying_key()
    }
    fn author_ss58(&self) -> crate::Ss58 {
        self.founder.author_ss58()
    }
    fn pq_signing_key(&self) -> Option<&crate::PqSigningKey> {
        self.own.pq_signing_key()
    }
}

/// Recovery judges a wrap as readers do: one that carries an ML-DSA key the
/// manifest does not name for its signer is refused, not counted as a wrap the
/// member can use.
#[tokio::test]
async fn recovery_refuses_a_wrap_with_an_ml_dsa_key_the_manifest_does_not_name() -> TestResult {
    let (raw, founder, address) = hybrid_team_on_epoch_1().await?;
    let live = founder.current_manifest().await?.ok_or("live manifest")?;
    let accepted = |bytes: &[u8]| {
        crate::store::recovery_migration::parse_accepted_wrap_by(
            bytes,
            TEAM,
            1,
            &address,
            &live,
            &live.founder_key,
        )
        .is_some()
    };
    let genuine = raw
        .get(&crate::wrapped_key_key(TEAM, 1, address.as_str()))
        .await?;
    assert!(accepted(&genuine));

    // Whoever forges sr25519 signs a wrap with an ML-DSA key of their own.
    let forger = ForgedFounder {
        founder: Sr25519Signer::from_seed_with_prefix(&FOUNDER_SEED, NetworkPrefix::HIPPIUS)?,
        own: Sr25519Signer::from_seed_with_prefix(&NEW_KEYS_SEED, NetworkPrefix::HIPPIUS)?,
    };
    let recipient = crate::identity::load_member_keys(raw.as_ref(), TEAM)
        .await?
        .into_iter()
        .find(|key| key.ss58 == address)
        .ok_or("the member's key")?;
    let wrap = crate::wrap_team_key(
        TEAM,
        &SecretKey::from_bytes([0x66; 32]),
        &address,
        &recipient.x25519_public,
        recipient.mlkem768_public.as_deref(),
        1,
        &forger,
    )?;
    assert!(wrap.verify(), "valid but for whose ML-DSA key it carries");
    assert!(!accepted(&serde_json::to_vec(&wrap)?));
    Ok(())
}

/// A manifest in format 3 that records no epoch vouches for none, so an
/// unsigned record naming one is ignored.
#[test]
fn an_empty_epoch_record_vouches_for_no_epoch() -> TestResult {
    let founder = Sr25519Signer::from_seed_with_prefix(&FOUNDER_SEED, NetworkPrefix::HIPPIUS)?;
    let members = BTreeSet::from([founder.author_ss58()]);
    let mut record = crate::RekeyTarget::create_finished(&founder, TEAM, 99);
    record.pq_signature = None;
    let current = TeamManifest::create_signed(&founder, TEAM.to_owned(), members.clone(), 0);
    assert!(current.verify() && current.highest_recorded_epoch().is_none());
    assert!(!crate::store::rekey::record_trusted(&record, &current));
    let legacy = TeamManifest::create_signed_legacy(
        &founder,
        TEAM.to_owned(),
        members,
        0,
        None,
        crate::ManifestPqFields::default(),
    );
    assert!(crate::store::rekey::record_trusted(&record, &legacy));
    Ok(())
}
