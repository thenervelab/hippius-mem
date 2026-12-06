//! `admin rekey` end to end, at the library seam the CLI drives: rotate to a
//! fresh epoch with hybrid wraps, publish the rekey target, let each author
//! re-seal their own notes and the founder re-seal a departed author's, check
//! progress, refuse to finish while notes remain, finish, and read every note
//! from a fresh process that holds only the new epoch's key.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning test uses `?` for setup but still asserts on outcomes; the assertions are the test, not a crash to avoid"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use hippius_mem_core::{
    BlobStore, HashEmbedder, Identity, InMemoryIndex, MemError, MemberKey, MemoryBlobStore,
    MemoryStore, NetworkPrefix, NoopAnchor, NoteId, NoteType, OpKind, OpKindLabel, OpLogStore,
    RekeyState, RememberInput, RepoScope, SecretKey, Signer, Sr25519Signer, Ss58, TeamManifest,
    WriterLock, derive_identity, publish_manifest, publish_member_key, signer_from_mnemonic,
};

const TEAM: &str = "rekey-team";
const PREFIX: NetworkPrefix = NetworkPrefix::HIPPIUS;
const ANCHOR_THRESHOLD: usize = 16;

const FOUNDER_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const ALICE_MNEMONIC: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";
const BOB_MNEMONIC: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";

const EPOCH_0_KEY: [u8; 32] = [11_u8; 32];
const NEW_EPOCH: u64 = 1;
/// Where the old epoch's wraps live.
const OLD_WRAPS: &str = "rekey-team/_keys/00000000000000000000/";

type BoxError = Box<dyn std::error::Error>;

fn identity(mnemonic: &str) -> Result<Identity, BoxError> {
    Ok(derive_identity(mnemonic, PREFIX)?)
}

/// One machine's store over the shared bucket, holding `keys`.
fn store(
    bucket: &Arc<MemoryBlobStore>,
    mnemonic: &str,
    keys: BTreeMap<u64, SecretKey>,
) -> Result<MemoryStore, BoxError> {
    let index = Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default())));
    let blob: Arc<dyn BlobStore> = bucket.clone();
    let oplog = OpLogStore::new(blob.clone());
    let signer: Arc<dyn Signer> = Arc::new(signer_from_mnemonic(mnemonic, PREFIX)?);
    let founder = identity(FOUNDER_MNEMONIC)?.ss58;
    Ok(MemoryStore::new(
        blob,
        index,
        oplog,
        Arc::new(NoopAnchor),
        signer,
        keys,
        0,
        TEAM.to_owned(),
        ANCHOR_THRESHOLD,
    )
    .with_pinned_founder(Some(founder)))
}

fn epoch0() -> BTreeMap<u64, SecretKey> {
    BTreeMap::from([(0, SecretKey::from_bytes(EPOCH_0_KEY))])
}

async fn publish_member(bucket: &Arc<MemoryBlobStore>, mnemonic: &str) -> Result<(), BoxError> {
    let signer = signer_from_mnemonic(mnemonic, PREFIX)?;
    let member_key = MemberKey::create_signed(&signer, &identity(mnemonic)?);
    publish_member_key(bucket.as_ref(), TEAM, &member_key).await?;
    Ok(())
}

fn note(summary: &str, body: &str) -> RememberInput {
    RememberInput {
        force: true,
        note_type: NoteType::Decision,
        repo: RepoScope::Repo("rekey".to_owned()),
        tags: BTreeSet::new(),
        summary: summary.to_owned(),
        body: body.to_owned(),
    }
}

/// Every object key in the bucket under `prefix`.
async fn keys_under(bucket: &MemoryBlobStore, prefix: &str) -> Result<Vec<String>, BoxError> {
    Ok(bucket.list(prefix).await?)
}

/// The team every phase works on: one shared bucket, the founder's and
/// Alice's stores, a reader that synced before the rekey, and the notes
/// written on epoch 0.
struct Team {
    bucket: Arc<MemoryBlobStore>,
    founder_ss58: Ss58,
    alice_ss58: Ss58,
    bob_ss58: Ss58,
    founder: MemoryStore,
    alice: MemoryStore,
    reader: MemoryStore,
    founder_note: NoteId,
    alice_live: NoteId,
    alice_forgotten: NoteId,
    alice_redacted: NoteId,
    bob_note: NoteId,
}

/// A team of three on epoch 0 with a note of every kind the rekey meets: live,
/// edited, forgotten, redacted, and one by a member about to leave.
async fn team_on_epoch_0() -> Result<Team, BoxError> {
    let bucket = Arc::new(MemoryBlobStore::default());
    let founder_ss58 = identity(FOUNDER_MNEMONIC)?.ss58;
    let alice_ss58 = identity(ALICE_MNEMONIC)?.ss58;
    let bob_ss58 = identity(BOB_MNEMONIC)?.ss58;

    let founder = store(&bucket, FOUNDER_MNEMONIC, epoch0())?;
    founder
        .publish_membership(BTreeSet::from([
            founder_ss58.clone(),
            alice_ss58.clone(),
            bob_ss58.clone(),
        ]))
        .await?;
    for mnemonic in [FOUNDER_MNEMONIC, ALICE_MNEMONIC, BOB_MNEMONIC] {
        publish_member(&bucket, mnemonic).await?;
    }
    founder.provision_members().await?;

    let alice = store(&bucket, ALICE_MNEMONIC, epoch0())?;
    let bob = store(&bucket, BOB_MNEMONIC, epoch0())?;
    let founder_note = founder
        .remember(note("founder decision on releases", "founder body"))
        .await?;
    let alice_live = alice
        .remember(note("alice convention on reviews", "alice first body"))
        .await?;
    alice
        .edit(
            alice_live,
            note("alice convention on reviews", "alice edited body"),
        )
        .await?;
    let alice_forgotten = alice
        .remember(note("alice note later forgotten", "alice forgotten body"))
        .await?;
    alice.forget(alice_forgotten).await?;
    let alice_redacted = alice
        .remember(note("alice note later redacted", "a leaked value"))
        .await?;
    alice.redact(alice_redacted).await?;
    let bob_note = bob
        .remember(note("bob gotcha on the gateway", "bob body"))
        .await?;

    // A long-lived reader that synced before the rekey.
    let reader = store(&bucket, ALICE_MNEMONIC, epoch0())?;
    reader.sync().await?;
    assert_eq!(reader.get(founder_note).await?.body, "founder body");

    Ok(Team {
        bucket,
        founder_ss58,
        alice_ss58,
        bob_ss58,
        founder,
        alice,
        reader,
        founder_note,
        alice_live,
        alice_forgotten,
        alice_redacted,
        bob_note,
    })
}

/// Bob leaves; the founder rotates with hybrid wraps required and publishes
/// the new epoch as the rekey target.
async fn start_rekey(team: &Team) -> Result<(), BoxError> {
    team.founder
        .publish_membership(BTreeSet::from([
            team.founder_ss58.clone(),
            team.alice_ss58.clone(),
        ]))
        .await?;
    team.founder.set_require_hybrid_wraps(true);
    team.founder.preflight_require_hybrid(None).await?;
    let rotation = team.founder.rotate_key(0).await?;
    assert_eq!(rotation.new_epoch, NEW_EPOCH);
    assert!(
        matches!(
            team.alice.publish_rekey_target(NEW_EPOCH).await,
            Err(MemError::Unauthorized(_))
        ),
        "only the founder publishes a rekey target"
    );
    team.founder.publish_rekey_target(NEW_EPOCH).await?;
    assert_eq!(team.alice.rekey_target().await?, Some(NEW_EPOCH));
    Ok(())
}

/// Before anyone re-seals: status groups every note with content by author,
/// and finishing is refused with nothing deleted.
async fn status_and_refusal_before_resealing(team: &Team) -> Result<(), BoxError> {
    let status = team.founder.rekey_status().await?;
    assert_eq!(status.target_epoch, NEW_EPOCH);
    assert_eq!(status.notes, 4, "the redacted note has no content to move");
    let by_author: BTreeMap<_, _> = status
        .pending
        .iter()
        .map(|author| {
            (
                author.author.clone(),
                (author.notes, author.tombstoned, author.member),
            )
        })
        .collect();
    assert_eq!(by_author.get(&team.founder_ss58), Some(&(1, 0, true)));
    assert_eq!(by_author.get(&team.alice_ss58), Some(&(2, 1, true)));
    assert_eq!(by_author.get(&team.bob_ss58), Some(&(1, 0, false)));

    assert!(
        matches!(
            team.founder.finish_rekey().await,
            Err(MemError::RekeyIncomplete { pending: 4, .. })
        ),
        "finish refuses while notes remain under the old epoch"
    );
    assert!(
        !keys_under(&team.bucket, OLD_WRAPS).await?.is_empty(),
        "a refused finish deletes nothing"
    );
    Ok(())
}

/// Alice re-seals her own notes (live and forgotten), the founder its own and
/// then the departed author's; history says who did it.
async fn reseal_everything(team: &Team) -> Result<(), BoxError> {
    team.alice
        .bootstrap_epoch_keys(&identity(ALICE_MNEMONIC)?, &[NEW_EPOCH])
        .await?;
    team.alice.set_current_epoch(NEW_EPOCH);
    let resealed = team.alice.reseal_own_notes().await?;
    assert_eq!(resealed.resealed, 2, "{resealed:?}");
    assert!(resealed.failed.is_empty(), "{resealed:?}");
    assert_eq!(
        team.alice.reseal_own_notes().await?.resealed,
        0,
        "a second pass has nothing left"
    );
    assert!(
        matches!(
            team.alice.reseal_departed_notes().await,
            Err(MemError::Unauthorized(_))
        ),
        "only the founder re-seals a departed author's notes"
    );

    assert_eq!(team.founder.reseal_own_notes().await?.resealed, 1);
    let departed = team.founder.reseal_departed_notes().await?;
    assert_eq!(departed.resealed, 1, "{departed:?}");
    let status = team.founder.rekey_status().await?;
    assert!(status.is_done(), "{status:?}");

    let alice_history = team.founder.history(team.alice_live).await?;
    assert_eq!(alice_history.resealed_by.as_ref(), Some(&team.alice_ss58));
    assert!(!alice_history.resealed_by_founder);
    assert!(
        alice_history
            .entries
            .iter()
            .any(|entry| entry.kind == OpKindLabel::Reseal)
    );
    let bob_history = team.founder.history(team.bob_note).await?;
    assert_eq!(bob_history.resealed_by.as_ref(), Some(&team.founder_ss58));
    assert!(bob_history.resealed_by_founder);

    // A re-seal is not an edit: the content and its author are unchanged.
    let reloaded = team.alice.get(team.alice_live).await?;
    assert_eq!(reloaded.body, "alice edited body");
    assert_eq!(reloaded.author, team.alice_ss58);

    // The reader that synced before picks the moves up incrementally.
    team.reader
        .bootstrap_epoch_keys(&identity(ALICE_MNEMONIC)?, &[NEW_EPOCH])
        .await?;
    team.reader.sync().await?;
    Ok(())
}

/// Plan, finish, and check the old epoch is gone and a second finish has
/// nothing to do.
async fn finish(team: &Team) -> Result<(), BoxError> {
    assert!(
        matches!(
            team.alice.plan_rekey_finish().await,
            Err(MemError::Unauthorized(_))
        ),
        "only the founder finishes"
    );
    let plan = team.founder.plan_rekey_finish().await?;
    assert_eq!(plan.verified_notes, 4, "{plan:?}");
    assert!(
        !plan.wraps.is_empty() && !plan.note_blobs.is_empty(),
        "{plan:?}"
    );
    assert!(
        plan.wraps.iter().all(|key| key.starts_with(OLD_WRAPS)),
        "{plan:?}"
    );
    let finished = team.founder.finish_rekey().await?;
    assert!(finished.failed.is_empty(), "{finished:?}");
    assert_eq!(finished.deleted, plan.total());
    assert!(
        keys_under(&team.bucket, OLD_WRAPS).await?.is_empty(),
        "the old epoch's wraps are gone"
    );
    for key in &plan.note_blobs {
        assert!(
            matches!(team.bucket.get(key).await, Err(MemError::NotFound { .. })),
            "old blob {key} is gone"
        );
    }
    assert_eq!(
        team.founder.plan_rekey_finish().await?.total(),
        0,
        "finishing again has nothing left to delete"
    );
    assert_eq!(
        team.alice.rekey_state().await?,
        Some(RekeyState {
            target_epoch: NEW_EPOCH,
            finished: true,
            finished_epoch: Some(NEW_EPOCH),
        }),
        "the finished mark is published"
    );
    assert_eq!(
        team.alice.reseal_own_notes().await?.target_epoch,
        None,
        "a finished rekey leaves nothing to re-seal"
    );
    Ok(())
}

/// After the finish, the earlier reader and a fresh process holding only the
/// new epoch's key read every live note.
async fn read_after_finish(team: &Team) -> Result<(), BoxError> {
    team.reader.sync().await?;
    assert_eq!(
        team.reader.get(team.founder_note).await?.body,
        "founder body"
    );
    assert_eq!(
        team.reader.get(team.alice_live).await?.body,
        "alice edited body"
    );

    let fresh = store(&team.bucket, ALICE_MNEMONIC, BTreeMap::new())?
        .with_keyless_identity(identity(ALICE_MNEMONIC)?);
    assert_eq!(fresh.sync().await?, 2, "the two live member notes");
    assert_eq!(fresh.held_epochs(), vec![NEW_EPOCH]);
    assert_eq!(fresh.get(team.founder_note).await?.body, "founder body");
    assert_eq!(fresh.get(team.alice_live).await?.body, "alice edited body");
    assert!(fresh.get(team.alice_forgotten).await.is_err());
    assert!(fresh.get(team.alice_redacted).await.is_err());
    assert!(
        fresh.get(team.bob_note).await.is_err(),
        "bob is not a member"
    );
    Ok(())
}

/// Bob is added back after the finish, so his note's old blob is gone. The
/// founder re-sealed it under a manifest version that did not list him, and
/// that version is still in every reader's chain, so the re-seal keeps
/// applying: a fresh process holding only the new epoch reads it at once.
async fn readd_departed_author(team: &Team) -> Result<(), BoxError> {
    team.founder
        .publish_membership(BTreeSet::from([
            team.founder_ss58.clone(),
            team.alice_ss58.clone(),
            team.bob_ss58.clone(),
        ]))
        .await?;
    team.founder.provision_members().await?;
    assert!(
        keys_under(&team.bucket, OLD_WRAPS).await?.is_empty(),
        "provision never wraps a retired epoch again"
    );

    let fresh = store(&team.bucket, ALICE_MNEMONIC, BTreeMap::new())?
        .with_keyless_identity(identity(ALICE_MNEMONIC)?);
    assert_eq!(fresh.sync().await?, 3, "bob's note is live again");
    assert_eq!(fresh.get(team.bob_note).await?.body, "bob body");

    let bob = store(&team.bucket, BOB_MNEMONIC, BTreeMap::new())?
        .with_keyless_identity(identity(BOB_MNEMONIC)?);
    bob.sync().await?;
    assert_eq!(bob.get(team.bob_note).await?.body, "bob body");
    assert_eq!(
        bob.reseal_own_notes().await?.resealed,
        0,
        "nothing to re-seal after the finish"
    );
    let history = fresh.history(team.bob_note).await?;
    assert_eq!(history.resealed_by.as_ref(), Some(&team.founder_ss58));
    assert!(history.resealed_by_founder, "still marked: {history:?}");
    Ok(())
}

/// The founder key is lost after the finish: the recovery key takes over and
/// publishes a member list without the old founder. The old founder's
/// re-seals were made under manifest versions that are still in the chain,
/// so they keep applying, and the reader that holds only what it held before
/// still reads the departed-then-re-added author's note.
async fn recover_founder_after_finish(team: &Team) -> Result<(), BoxError> {
    let recovery = Sr25519Signer::from_seed_with_prefix(&[41_u8; 32], PREFIX)?;
    let (named, _) = team
        .founder
        .publish_recovery_key(recovery.verifying_key())
        .await?;
    let recovered = TeamManifest::create_signed_with_recovery(
        &recovery,
        TEAM.to_owned(),
        BTreeSet::from([
            recovery.author_ss58(),
            team.alice_ss58.clone(),
            team.bob_ss58.clone(),
        ]),
        named.version + 1,
        None,
    );
    publish_manifest(team.bucket.as_ref(), &recovered).await?;

    team.reader.sync().await?;
    assert_eq!(team.reader.get(team.bob_note).await?.body, "bob body");
    assert_eq!(
        team.reader.get(team.alice_live).await?.body,
        "alice edited body"
    );
    let history = team.reader.history(team.bob_note).await?;
    assert_eq!(history.resealed_by.as_ref(), Some(&team.founder_ss58));
    assert!(history.resealed_by_founder);
    Ok(())
}

#[tokio::test]
async fn rekey_moves_every_note_and_deletes_the_old_epoch() -> Result<(), BoxError> {
    let team = team_on_epoch_0().await?;
    start_rekey(&team).await?;
    status_and_refusal_before_resealing(&team).await?;
    reseal_everything(&team).await?;
    finish(&team).await?;
    read_after_finish(&team).await?;
    readd_departed_author(&team).await?;
    recover_founder_after_finish(&team).await
}

/// A remove and a rotation while a rekey is in progress do not start a new
/// one: the target stays the epoch it named and is unfinished, notes re-sealed
/// under the newer epoch count, and finishing deletes only what is below the
/// target.
#[tokio::test]
async fn a_rotation_during_a_rekey_keeps_its_target() -> Result<(), BoxError> {
    let team = team_on_epoch_0().await?;
    team.founder.set_require_hybrid_wraps(true);
    assert_eq!(team.founder.rotate_key(0).await?.new_epoch, NEW_EPOCH);
    team.founder.publish_rekey_target(NEW_EPOCH).await?;

    // An intervening `remove`: a new member list, then a rotation.
    team.founder
        .publish_membership(BTreeSet::from([
            team.founder_ss58.clone(),
            team.alice_ss58.clone(),
        ]))
        .await?;
    assert_eq!(team.founder.rotate_key(NEW_EPOCH).await?.new_epoch, 2);
    let unfinished = Some(RekeyState {
        target_epoch: NEW_EPOCH,
        finished: false,
        finished_epoch: None,
    });
    assert_eq!(team.founder.rekey_state().await?, unfinished);

    team.alice
        .bootstrap_epoch_keys(&identity(ALICE_MNEMONIC)?, &[NEW_EPOCH, 2])
        .await?;
    team.alice.set_current_epoch(2);
    assert_eq!(team.alice.reseal_own_notes().await?.resealed, 2);
    assert_eq!(team.founder.reseal_own_notes().await?.resealed, 1);
    assert_eq!(team.founder.reseal_departed_notes().await?.resealed, 1);
    assert!(team.founder.rekey_status().await?.is_done());

    let finished = team.founder.finish_rekey().await?;
    assert!(finished.failed.is_empty(), "{finished:?}");
    assert!(keys_under(&team.bucket, OLD_WRAPS).await?.is_empty());
    assert!(
        !keys_under(&team.bucket, "rekey-team/_keys/00000000000000000001/")
            .await?
            .is_empty(),
        "the target epoch itself is kept"
    );
    assert_eq!(
        team.founder.rekey_state().await?,
        Some(RekeyState {
            target_epoch: NEW_EPOCH,
            finished: true,
            finished_epoch: Some(NEW_EPOCH),
        })
    );
    Ok(())
}

/// Two processes of one author start together (several MCP servers on one
/// machine) and both run their re-seal pass. The write locks and the re-check
/// under them mean each note is re-sealed once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_processes_of_one_author_reseal_each_note_once() -> Result<(), BoxError> {
    let team = team_on_epoch_0().await?;
    start_rekey(&team).await?;
    let dir = tempfile::tempdir()?;
    let lock = Arc::new(WriterLock::new(
        dir.path().join("writer.lock"),
        dir.path().join("writer-tip-v3.json"),
        dir.path().join("writer-tip.json"),
        "test-endpoint".to_owned(),
    ));
    let mut processes = Vec::new();
    for _ in 0..2 {
        let process = store(&team.bucket, ALICE_MNEMONIC, epoch0())?
            .with_writer_lock(Some(Arc::clone(&lock)));
        process
            .bootstrap_epoch_keys(&identity(ALICE_MNEMONIC)?, &[NEW_EPOCH])
            .await?;
        process.set_current_epoch(NEW_EPOCH);
        processes.push(Arc::new(process));
    }
    let handles: Vec<_> = processes
        .iter()
        .map(|process| {
            let process = Arc::clone(process);
            tokio::spawn(async move { process.reseal_own_notes().await })
        })
        .collect();
    let mut resealed = 0;
    for handle in handles {
        let report = handle.await??;
        assert!(report.failed.is_empty(), "{report:?}");
        resealed += report.resealed;
    }
    assert_eq!(resealed, 2, "alice's two notes, once each");

    let reseal_ops = OpLogStore::new(team.bucket.clone())
        .read_all(TEAM)
        .await?
        .iter()
        .filter(|op| op.author == team.alice_ss58 && matches!(op.kind, OpKind::Reseal { .. }))
        .count();
    assert_eq!(reseal_ops, 2, "no duplicate re-seal ops");
    Ok(())
}

#[tokio::test]
async fn reseal_is_a_no_op_without_a_rekey_target() -> Result<(), BoxError> {
    let bucket = Arc::new(MemoryBlobStore::default());
    let founder_id = identity(FOUNDER_MNEMONIC)?;
    let founder = store(&bucket, FOUNDER_MNEMONIC, epoch0())?;
    founder
        .publish_membership(BTreeSet::from([founder_id.ss58.clone()]))
        .await?;
    let id: NoteId = founder.remember(note("a note", "a body")).await?;
    let report = founder.reseal_own_notes().await?;
    assert_eq!(report.target_epoch, None);
    assert_eq!(report.resealed, 0);
    assert!(matches!(
        founder.rekey_status().await,
        Err(MemError::NoRekeyTarget { .. })
    ));
    assert_eq!(founder.get(id).await?.body, "a body");
    Ok(())
}
