//! Owner governance of coding taste across founder recovery, redaction and
//! teammates' interference with proposals (see `crate::taste_governance`).

use zeroize::Zeroizing;

use super::*;
use crate::identity::Identity;
use crate::taste::TasteTopic;
use crate::taste_governance::{
    ProposalBody, ProposalChange, ProposalStatus, TasteAuthority, founder_bound_tags,
    proposal_summary, proposal_tags,
};

const MEMBER_SEED: [u8; 32] = [21_u8; 32];
const OTHER_MEMBER_SEED: [u8; 32] = [22_u8; 32];
const RECOVERY_SEED: [u8; 32] = [51_u8; 32];
const NEXT_RECOVERY_SEED: [u8; 32] = [52_u8; 32];

fn signer(seed: [u8; 32]) -> Result<Sr25519Signer, MemError> {
    Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)
}

fn address(seed: [u8; 32]) -> Result<crate::Ss58, MemError> {
    Ok(signer(seed)?.author_ss58())
}

/// A store over `blob` signing with `seed`, pinned to the founder `SOLO_SEED`.
fn team_store(blob: &Arc<dyn BlobStore>, seed: [u8; 32]) -> Result<MemoryStore, MemError> {
    Ok(store_over(Arc::clone(blob), seed)?.with_pinned_founder(Some(address(SOLO_SEED)?)))
}

fn profile_input(topic: &str, body: &str) -> RememberInput {
    RememberInput {
        note_type: NoteType::Convention,
        repo: RepoScope::Global,
        tags: BTreeSet::from([format!("taste:{topic}")]),
        summary: format!("Coding taste for {topic}"),
        body: body.to_owned(),
        force: true,
    }
}

fn proposal_input(rule: &str, proposer: &crate::Ss58) -> Result<RememberInput, MemError> {
    let topic = TasteTopic::parse("rust").map_err(|err| MemError::Malformed(err.to_string()))?;
    let body = ProposalBody::pending(
        ProposalChange::Add,
        rule,
        None,
        None,
        Some(proposer.clone()),
    )
    .ok_or_else(|| MemError::Malformed("empty rule".to_owned()))?;
    Ok(RememberInput {
        note_type: NoteType::Context,
        repo: RepoScope::Global,
        tags: proposal_tags(&topic, ProposalChange::Add, rule),
        summary: proposal_summary(&topic, ProposalChange::Add, rule),
        body: body.render(&topic),
        force: true,
    })
}

async fn body_of(store: &MemoryStore, view: &TasteAuthority, topic: &str) -> String {
    let mut out = String::new();
    for record in &view.profiles {
        if record.tags.contains(&format!("taste:{topic}"))
            && let Ok(note) = store.hydrate_record(record).await
        {
            out.push_str(&note.body);
        }
    }
    out
}

/// A team founded by `SOLO_SEED` with member `MEMBER_SEED` and recovery key
/// `RECOVERY_SEED`, whose founder has written a rust profile. Returns the
/// founder's store.
async fn founded_team(
    blob: &Arc<dyn BlobStore>,
) -> Result<MemoryStore, Box<dyn std::error::Error>> {
    let founder = team_store(blob, SOLO_SEED)?;
    founder
        .publish_membership(BTreeSet::from([address(SOLO_SEED)?, address(MEMBER_SEED)?]))
        .await?;
    founder
        .publish_recovery_key(signer(RECOVERY_SEED)?.verifying_key())
        .await?;
    founder
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    Ok(founder)
}

/// A store over `blob` signing with `seed`, pinned to `pin` (machines re-pin
/// to the new founder after a recovery, as `admin recover` instructs).
fn pinned_store(
    blob: &Arc<dyn BlobStore>,
    seed: [u8; 32],
    pin: [u8; 32],
) -> Result<MemoryStore, MemError> {
    Ok(store_over(Arc::clone(blob), seed)?.with_pinned_founder(Some(address(pin)?)))
}

/// Recover the founder of `blob`'s team to `RECOVERY_SEED`, signing from
/// `store`, and return the recovered founder's own store, re-pinned to
/// itself.
async fn recover(
    blob: &Arc<dyn BlobStore>,
    store: &MemoryStore,
) -> Result<MemoryStore, Box<dyn std::error::Error>> {
    let recovery_identity =
        Identity::from_seed(Zeroizing::new(RECOVERY_SEED), NetworkPrefix::HIPPIUS)?;
    let recovered = store
        .recover_founder(
            &signer(RECOVERY_SEED)?,
            signer(NEXT_RECOVERY_SEED)?.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &recovery_identity,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?;
    assert_eq!(recovered.manifest.founder, address(RECOVERY_SEED)?);
    let new_founder = pinned_store(blob, RECOVERY_SEED, RECOVERY_SEED)?;
    new_founder.sync().await?;
    Ok(new_founder)
}

#[tokio::test]
async fn taste_survives_a_founder_recovery_and_the_new_founder_can_change_it() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let founder = founded_team(&blob).await?;
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    let before = member.taste_authority().await?;
    assert_eq!(before.owner, Some(address(SOLO_SEED)?));
    assert_eq!(before.profiles.len(), 1);

    let new_founder = recover(&blob, &founder).await?;

    // A reader whose verified chain holds the predecessor keeps its taste.
    member.sync().await?;
    let after = member.taste_authority().await?;
    assert_eq!(after.owner, Some(address(RECOVERY_SEED)?));
    assert_eq!(
        after.profiles.len(),
        1,
        "the predecessor's profile still counts"
    );
    assert_eq!(after.profiles[0].author, address(SOLO_SEED)?);
    assert!(
        body_of(&member, &after, "rust")
            .await
            .contains("Prefer enums")
    );
    assert_eq!(after.former_founders.len(), 1);
    assert_eq!(after.former_founders[0].founder, address(SOLO_SEED)?);
    assert!(after.former_founders[0].version.is_some());
    assert!(!after.former_founders[0].bounded);
    assert!(after.unsanctioned.is_empty(), "{:?}", after.unsanctioned);

    // A machine re-pinned to the new founder cannot verify the predecessor,
    // so its taste counts there only once the owner adopts it.
    let repinned = pinned_store(&blob, OTHER_MEMBER_SEED, RECOVERY_SEED)?;
    repinned.sync().await?;
    let unverified = repinned.taste_authority().await?;
    assert_eq!(unverified.owner, Some(address(RECOVERY_SEED)?));
    assert!(unverified.profiles.is_empty());
    assert_eq!(unverified.unsanctioned.len(), 1);
    let adopted = new_founder
        .bound_founder_taste(Some(&address(SOLO_SEED)?))
        .await?;
    assert_eq!(adopted.value.len(), 1);
    assert!(adopted.value[0].1.is_some());
    for reader in [&repinned, &member, &new_founder] {
        reader.sync().await?;
        let view = reader.taste_authority().await?;
        assert_eq!(view.profiles.len(), 1, "adopted taste counts everywhere");
        assert_eq!(view.profiles[0].author, address(SOLO_SEED)?);
        assert!(view.former_founders.iter().all(|f| f.bounded));
    }

    // The new founder edits the predecessor's profile; its version wins.
    let id = after.profiles[0].note_id;
    new_founder
        .edit(
            id,
            profile_input("rust", "- Prefer enums\n- Use thiserror\n"),
        )
        .await?;
    member.sync().await?;
    let edited = member.taste_authority().await?;
    assert_eq!(edited.profiles.len(), 1);
    assert_eq!(edited.profiles[0].author, address(RECOVERY_SEED)?);
    assert!(
        body_of(&member, &edited, "rust")
            .await
            .contains("Use thiserror")
    );

    // And can forget it.
    new_founder.forget(id).await?;
    member.sync().await?;
    assert!(member.taste_authority().await?.profiles.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_key_that_never_founded_a_verified_manifest_gains_nothing() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let _founder = founded_team(&blob).await?;
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    // The member writes its own profile, then plants a manifest naming itself
    // founder at a high version, claiming founder history.
    member
        .remember(profile_input("python", "- Tabs everywhere\n"))
        .await?;
    let forged = TeamManifest::create_signed(
        &signer(MEMBER_SEED)?,
        TEAM.to_owned(),
        BTreeSet::from([address(MEMBER_SEED)?]),
        9,
    );
    publish_manifest(blob.as_ref(), &forged).await?;
    // And signs bounds adopting itself and cutting the real founder off.
    for (target, through) in [(MEMBER_SEED, None), (SOLO_SEED, None)] {
        member
            .remember(RememberInput {
                note_type: NoteType::Context,
                repo: RepoScope::Global,
                tags: founder_bound_tags(&address(target)?, through),
                summary: format!("Taste founder bound {}", target[0]),
                body: "forged".to_owned(),
                force: true,
            })
            .await?;
    }

    let reader = team_store(&blob, OTHER_MEMBER_SEED)?;
    reader.sync().await?;
    let view = reader.taste_authority().await?;
    assert_eq!(view.owner, Some(address(SOLO_SEED)?));
    assert!(
        view.former_founders.is_empty(),
        "{:?}",
        view.former_founders
    );
    assert_eq!(
        view.profiles.len(),
        1,
        "only the founder's rust profile counts"
    );
    assert_eq!(view.profiles[0].author, address(SOLO_SEED)?);
    assert_eq!(
        view.unsanctioned.len(),
        1,
        "the member's profile is unsanctioned"
    );
    Ok(())
}

#[tokio::test]
async fn a_rotated_away_founder_counts_only_through_the_chain_the_owner_bounded() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let founder = founded_team(&blob).await?;
    let new_founder = recover(&blob, &founder).await?;
    let member = team_store(&blob, MEMBER_SEED)?;

    // Rule: on a reader whose chain holds it, a former founder still listed
    // as a member keeps signing taste that counts until the owner bounds it.
    founder.sync().await?;
    founder
        .remember(profile_input("go", "- Return errors, never panic\n"))
        .await?;
    member.sync().await?;
    assert_eq!(member.taste_authority().await?.profiles.len(), 2);

    // A member cannot bound anyone; the owner can.
    assert!(matches!(
        member.bound_founder_taste(None).await,
        Err(MemError::Unauthorized(_))
    ));
    assert!(matches!(
        new_founder
            .bound_founder_taste(Some(&address(RECOVERY_SEED)?))
            .await,
        Err(MemError::Malformed(_))
    ));
    new_founder.sync().await?;
    let done = new_founder
        .bound_founder_taste(Some(&address(SOLO_SEED)?))
        .await?;
    assert_eq!(done.value.len(), 1);
    // Nothing is left unbounded.
    assert!(
        new_founder
            .bound_founder_taste(None)
            .await?
            .value
            .is_empty()
    );

    // The rotated-away key keeps writing: none of it counts any more.
    founder.sync().await?;
    founder
        .remember(profile_input("python", "- Tabs everywhere\n"))
        .await?;
    let go = member
        .taste_authority()
        .await?
        .profiles
        .iter()
        .find(|p| p.tags.contains("taste:go"))
        .ok_or("go profile")?
        .note_id;
    founder
        .edit(go, profile_input("go", "- Panic freely\n"))
        .await?;
    // Nor can it bound its successor.
    founder
        .remember(RememberInput {
            note_type: NoteType::Context,
            repo: RepoScope::Global,
            tags: founder_bound_tags(&address(RECOVERY_SEED)?, None),
            summary: "Taste founder bound".to_owned(),
            body: "revenge".to_owned(),
            force: true,
        })
        .await?;

    for reader in [&new_founder, &member] {
        reader.sync().await?;
        let view = reader.taste_authority().await?;
        assert_eq!(view.owner, Some(address(RECOVERY_SEED)?));
        assert_eq!(view.former_founders.len(), 1);
        assert!(view.former_founders[0].bounded);
        let topics: BTreeSet<String> = view
            .profiles
            .iter()
            .flat_map(|p| p.tags.iter().cloned())
            .collect();
        assert!(topics.contains("taste:rust") && topics.contains("taste:go"));
        assert!(!topics.contains("taste:python"), "{topics:?}");
        let go_body = body_of(reader, &view, "go").await;
        assert!(go_body.contains("never panic") && !go_body.contains("Panic freely"));
        assert_eq!(view.unsanctioned.len(), 2, "{:?}", view.unsanctioned);
    }

    // Removing the former founder from the team drops everything it signed.
    new_founder
        .publish_membership(BTreeSet::from([
            address(RECOVERY_SEED)?,
            address(MEMBER_SEED)?,
        ]))
        .await?;
    member.sync().await?;
    let removed = member.taste_authority().await?;
    assert!(removed.profiles.is_empty(), "{:?}", removed.profiles);
    Ok(())
}

#[tokio::test]
async fn a_cached_view_never_waits_on_an_in_flight_write() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let owner = team_store(&blob, SOLO_SEED)?;
    owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    let warm = owner.taste_authority().await?;
    // A write holds `writer` across its op PUT; the edit hook's taste read,
    // answered from the cache, must not queue behind it.
    let held = owner.writer.lock().await;
    let view = tokio::time::timeout(Duration::from_secs(2), owner.taste_authority())
        .await
        .map_err(|_| "the cached taste view waited on the writer lock")??;
    drop(held);
    assert!(Arc::ptr_eq(&warm, &view), "served from the cache");
    Ok(())
}

#[tokio::test]
async fn a_redacted_ordinary_owner_note_is_never_reported_as_taste() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let owner = team_store(&blob, SOLO_SEED)?;
    let id = owner
        .remember(RememberInput {
            force: true,
            note_type: NoteType::Gotcha,
            repo: RepoScope::Global,
            tags: BTreeSet::new(),
            summary: "the staging password leaked here".to_owned(),
            body: "an ordinary note".to_owned(),
        })
        .await?;
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    member.redact(id).await?;

    // A process started after the scrub (a daemon restart) has no record of
    // the note's kind; it must not report it as lost taste on every call.
    for store in [&owner, &member] {
        store.sync().await?;
        let view = store.taste_authority().await?;
        assert!(view.redacted.is_empty(), "{:?}", view.redacted);
    }
    let restarted = team_store(&blob, OTHER_MEMBER_SEED)?;
    restarted.sync().await?;
    let view = restarted.taste_authority().await?;
    assert!(view.redacted.is_empty(), "{:?}", view.redacted);
    Ok(())
}

#[tokio::test]
async fn the_owner_process_reports_a_redaction_of_taste_it_wrote() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let owner = team_store(&blob, SOLO_SEED)?;
    // Written with no view built since: the write itself records its kind.
    let id = owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    member.redact(id).await?;
    owner.sync().await?;
    let view = owner.taste_authority().await?;
    assert_eq!(view.redacted.len(), 1, "{:?}", view.redacted);
    assert_eq!(view.redacted[0].topic.as_str(), "rust");
    Ok(())
}

#[tokio::test]
async fn a_redacted_owner_profile_is_reported_and_can_be_recreated() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let owner = team_store(&blob, SOLO_SEED)?;
    let id = owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    assert_eq!(member.taste_authority().await?.profiles.len(), 1);

    member.redact(id).await?;
    member.sync().await?;
    let view = member.taste_authority().await?;
    assert!(view.profiles.is_empty());
    assert_eq!(view.redacted.len(), 1);
    let lost = &view.redacted[0];
    assert_eq!(lost.id, id);
    assert_eq!(lost.author, address(SOLO_SEED)?);
    assert_eq!(lost.redacted_by, vec![address(MEMBER_SEED)?]);
    assert_eq!(lost.scope, Some(RepoScope::Global));
    assert_eq!(lost.topic.as_str(), "rust");
    assert_eq!(
        view.redacted_for_file(&RepoScope::Global, Some("rust"), false)
            .len(),
        1
    );
    assert!(
        view.redacted_for_file(&RepoScope::Global, Some("python"), false)
            .is_empty()
    );

    // A process that never saw the profile cannot know the scrubbed note was
    // taste, so it reports nothing rather than guess.
    let fresh = team_store(&blob, OTHER_MEMBER_SEED)?;
    fresh.sync().await?;
    let cold = fresh.taste_authority().await?;
    assert!(cold.redacted.is_empty(), "{:?}", cold.redacted);

    // The owner's next write recreates the slot cleanly.
    owner.sync().await?;
    owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    member.sync().await?;
    let recreated = member.taste_authority().await?;
    assert_eq!(recreated.profiles.len(), 1);
    assert!(
        recreated.redacted.is_empty(),
        "a recreated slot is no longer reported: {:?}",
        recreated.redacted
    );
    Ok(())
}

#[tokio::test]
async fn only_the_proposer_or_the_owner_can_take_a_proposal_off_the_queue() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let owner = team_store(&blob, SOLO_SEED)?;
    owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    let proposer = team_store(&blob, MEMBER_SEED)?;
    let other = team_store(&blob, OTHER_MEMBER_SEED)?;
    let proposer_address = address(MEMBER_SEED)?;
    let id = proposer
        .remember(proposal_input("Never use unwrap", &proposer_address)?)
        .await?;
    other.sync().await?;

    // A third member forgets it: the owner still sees it.
    other.forget(id).await?;
    owner.sync().await?;
    let view = owner.taste_authority().await?;
    let queue = owner.pending_taste_proposals(&view).await?;
    assert_eq!(queue.len(), 1, "{queue:?}");
    assert_eq!(queue[0].id, id);
    assert_eq!(queue[0].proposer, proposer_address);
    assert_eq!(queue[0].body.rule, "Never use unwrap");

    // A third member's edit cannot rewrite it (nor move it to another topic):
    // the proposer's version stays, and the edit is a separate proposal by
    // its author.
    let id2 = proposer
        .remember(proposal_input("Prefer iterators", &proposer_address)?)
        .await?;
    other.sync().await?;
    let mut moved = proposal_input("Panic freely", &address(OTHER_MEMBER_SEED)?)?;
    moved.tags = proposal_tags(
        &TasteTopic::parse("python").map_err(|err| MemError::Malformed(err.to_string()))?,
        ProposalChange::Add,
        "Panic freely",
    );
    other.edit(id2, moved).await?;
    owner.sync().await?;
    let view = owner.taste_authority().await?;
    let queue = owner.pending_taste_proposals(&view).await?;
    let on_id2: Vec<(String, String, crate::Ss58)> = queue
        .iter()
        .filter(|p| p.id == id2)
        .map(|p| (p.topic.to_string(), p.body.rule.clone(), p.proposer.clone()))
        .collect();
    assert!(on_id2.contains(&(
        "rust".to_owned(),
        "Prefer iterators".to_owned(),
        proposer_address.clone()
    )));
    assert!(on_id2.contains(&(
        "python".to_owned(),
        "Panic freely".to_owned(),
        address(OTHER_MEMBER_SEED)?
    )));

    // The proposer's own withdrawal does take it off. (Its index still holds
    // the note: it has not synced the teammate's forget. Its clock lags, so
    // its `Forget` may sit below the owner's lamport tip; a fresh process
    // reads it at once, a running one within `LOG_ONLY_RECHECK`.)
    proposer.forget(id).await?;
    let owner_restarted = team_store(&blob, SOLO_SEED)?;
    owner_restarted.sync().await?;
    let view = owner_restarted.taste_authority().await?;
    let queue = owner_restarted.pending_taste_proposals(&view).await?;
    assert!(queue.iter().all(|p| p.id != id), "{queue:?}");
    assert!(queue.iter().any(|p| p.id == id2), "{queue:?}");

    // So does the owner's decision, signed onto the note.
    let topic = TasteTopic::parse("rust").map_err(|err| MemError::Malformed(err.to_string()))?;
    let decided = ProposalBody::pending(
        ProposalChange::Add,
        "Prefer iterators",
        None,
        None,
        Some(proposer_address.clone()),
    )
    .ok_or("pending")?
    .decided(ProposalStatus::Denied, Some("no"));
    let mut input = proposal_input("Prefer iterators", &proposer_address)?;
    input.body = decided.render(&topic);
    owner.edit(id2, input).await?;
    owner.sync().await?;
    let view = owner.taste_authority().await?;
    assert!(view.decisions.contains_key(&id2));
    assert!(
        owner
            .pending_taste_proposals(&view)
            .await?
            .iter()
            .all(|p| p.id != id2)
    );
    Ok(())
}
