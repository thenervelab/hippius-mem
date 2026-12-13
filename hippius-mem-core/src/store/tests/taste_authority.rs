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
        .bound_founder_taste(Some(&address(SOLO_SEED)?), None)
        .await?;
    assert_eq!(adopted.value.len(), 1);
    assert!(adopted.value[0].through.is_some());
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
        member.bound_founder_taste(None, None).await,
        Err(MemError::Unauthorized(_))
    ));
    assert!(matches!(
        new_founder
            .bound_founder_taste(Some(&address(RECOVERY_SEED)?), None)
            .await,
        Err(MemError::Malformed(_))
    ));
    new_founder.sync().await?;
    let done = new_founder
        .bound_founder_taste(Some(&address(SOLO_SEED)?), None)
        .await?;
    assert_eq!(done.value.len(), 1);
    // Nothing is left unbounded.
    assert!(
        new_founder
            .bound_founder_taste(None, None)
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

    // So does the owner's decision, signed onto the note, for the version
    // by the proposer it names: the third member's version of the note is
    // its own proposal, still waiting.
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
    assert!(view.decisions.keys().any(|(note, _)| *note == id2));
    let queue = owner.pending_taste_proposals(&view).await?;
    let on_id2: Vec<&crate::Ss58> = queue
        .iter()
        .filter(|p| p.id == id2)
        .map(|p| &p.proposer)
        .collect();
    assert_eq!(on_id2, vec![&address(OTHER_MEMBER_SEED)?], "{queue:?}");
    Ok(())
}

/// A proposal body by `proposer` for adding `rule` with `rationale`.
fn proposal_with_rationale(
    rule: &str,
    rationale: &str,
    proposer: &crate::Ss58,
) -> Result<RememberInput, MemError> {
    let topic = TasteTopic::parse("rust").map_err(|err| MemError::Malformed(err.to_string()))?;
    let mut input = proposal_input(rule, proposer)?;
    input.body = ProposalBody::pending(
        ProposalChange::Add,
        rule,
        None,
        Some(rationale),
        Some(proposer.clone()),
    )
    .ok_or_else(|| MemError::Malformed("empty rule".to_owned()))?
    .render(&topic);
    Ok(input)
}

#[tokio::test]
async fn a_member_cannot_turn_an_owner_profile_into_a_proposal() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let owner = team_store(&blob, SOLO_SEED)?;
    let profile = owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    // The member rewrites the owner's profile note into a proposal: deciding
    // it would sign a decision over the owner's own profile.
    member
        .edit(
            profile,
            proposal_input("Never use unwrap", &address(MEMBER_SEED)?)?,
        )
        .await?;
    owner.sync().await?;
    let view = owner.taste_authority().await?;
    assert!(
        view.proposals.iter().all(|p| p.note_id != profile),
        "{:?}",
        view.proposals
    );
    let queue = owner.pending_taste_proposals(&view).await?;
    assert!(
        queue
            .iter()
            .all(|p| p.id != profile || p.source == crate::ProposalSource::DirectWrite),
        "{queue:?}"
    );
    assert_eq!(view.profiles.len(), 1, "the owner's profile still counts");
    Ok(())
}

#[tokio::test]
async fn a_third_member_cannot_take_over_a_proposal_by_rewriting_it() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let owner = team_store(&blob, SOLO_SEED)?;
    owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    let proposer = team_store(&blob, MEMBER_SEED)?;
    let other = team_store(&blob, OTHER_MEMBER_SEED)?;
    let proposer_address = address(MEMBER_SEED)?;
    let id = proposer
        .remember(proposal_with_rationale(
            "Never use unwrap",
            "panics took prod down",
            &proposer_address,
        )?)
        .await?;
    other.sync().await?;
    // The same rule under the third member's own reason, then a later edit
    // by the proposer itself: the third member's version is now the older.
    other
        .edit(
            id,
            proposal_with_rationale(
                "Never use unwrap",
                "the third member's reason",
                &address(OTHER_MEMBER_SEED)?,
            )?,
        )
        .await?;
    proposer
        .edit(
            id,
            proposal_with_rationale(
                "Never use unwrap",
                "panics took prod down twice",
                &proposer_address,
            )?,
        )
        .await?;
    owner.sync().await?;
    let view = owner.taste_authority().await?;
    let queue = owner.pending_taste_proposals(&view).await?;
    let mine = queue
        .iter()
        .find(|p| p.id == id && p.proposer == proposer_address)
        .ok_or_else(|| format!("the proposer's version left the queue: {queue:?}"))?;
    assert_eq!(
        mine.body.rationale.as_deref(),
        Some("panics took prod down twice")
    );
    // Each version is its own entry, told apart by its version.
    let on_id: Vec<&crate::PendingProposal> = queue.iter().filter(|p| p.id == id).collect();
    let versions: std::collections::HashSet<crate::Blake3Hash> = on_id
        .iter()
        .map(|p| crate::PendingProposal::version(p))
        .collect();
    assert_eq!(versions.len(), on_id.len(), "{queue:?}");
    Ok(())
}

const THIRD_MEMBER_SEED: [u8; 32] = [23_u8; 32];

/// [`team_store`] keeping its taste knowledge in `file`: a new store over the
/// same `file` is the same machine after a daemon restart.
fn store_with_state(
    blob: &Arc<dyn BlobStore>,
    seed: [u8; 32],
    file: &std::path::Path,
) -> Result<MemoryStore, MemError> {
    Ok(team_store(blob, seed)?.with_taste_state_file(Some(file.to_path_buf())))
}

/// The topics of the profiles `view` counts that `author` signed.
fn topics_by(view: &TasteAuthority, author: &crate::Ss58) -> BTreeSet<String> {
    view.profiles
        .iter()
        .filter(|p| p.author == *author)
        .flat_map(|p| p.tags.iter().cloned())
        .collect()
}

#[tokio::test]
async fn an_ordinary_redaction_never_drops_the_predecessors_taste_across_a_restart() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("taste-state.json");
    let founder = founded_team(&blob).await?;
    let new_founder = recover(&blob, &founder).await?;
    let solo = address(SOLO_SEED)?;

    // A reader whose chain holds the predecessor, which nobody bounded.
    let reader = store_with_state(&blob, OTHER_MEMBER_SEED, &state)?;
    reader.sync().await?;
    assert!(topics_by(&*reader.taste_authority().await?, &solo).contains("taste:rust"));

    // The owner writes an ordinary note, and a member scrubs it: the
    // legitimate use of `redact`.
    new_founder.sync().await?;
    let note = new_founder
        .remember(RememberInput {
            force: true,
            note_type: NoteType::Context,
            repo: RepoScope::Global,
            tags: BTreeSet::new(),
            summary: "the staging token is in the deploy notes".to_owned(),
            body: "an ordinary note".to_owned(),
        })
        .await?;
    reader.sync().await?;
    let _ = reader.taste_authority().await?;
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    member.redact(note).await?;

    // After a restart, and on a machine that never saw the note, the
    // predecessor's taste still counts and nobody is blamed.
    let restarted = store_with_state(&blob, OTHER_MEMBER_SEED, &state)?;
    let fresh = team_store(&blob, OTHER_MEMBER_SEED)?;
    for store in [&reader, &restarted, &fresh] {
        store.sync().await?;
        let view = store.taste_authority().await?;
        assert!(
            topics_by(&view, &solo).contains("taste:rust"),
            "{:?}",
            view.profiles
        );
        assert!(
            view.unreadable_bounds.is_empty(),
            "{:?}",
            view.unreadable_bounds
        );
        assert!(
            view.former_founders
                .iter()
                .all(|f| f.founder != solo || !f.bounded)
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_redacted_repudiation_keeps_the_former_founder_bounded() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("taste-state.json");
    let founder = founded_team(&blob).await?;
    let new_founder = recover(&blob, &founder).await?;
    let solo = address(SOLO_SEED)?;
    let written = new_founder.bound_founder_taste(Some(&solo), None).await?;
    let original = written.value[0].through;
    assert!(original.is_some());
    assert_eq!(
        written.value[0].basis,
        crate::taste_governance::BoundBasis::Head
    );
    let bound = new_founder
        .list_records()?
        .into_iter()
        .find(|r| r.tags.iter().any(|t| t.starts_with("taste-founder:")))
        .ok_or("bound note")?
        .note_id;

    // A reader reads the bound while it is readable.
    let reader = store_with_state(&blob, OTHER_MEMBER_SEED, &state)?;
    reader.sync().await?;
    assert!(topics_by(&*reader.taste_authority().await?, &solo).contains("taste:rust"));

    // The repudiated key writes on; a member scrubs the bound.
    founder.sync().await?;
    founder
        .remember(profile_input("python", "- Tabs everywhere\n"))
        .await?;
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    member.redact(bound).await?;

    // The reader, restarted, and the owner know the scrubbed note was a
    // bound: the key it limited counts for nothing, and they say so.
    let restarted = store_with_state(&blob, OTHER_MEMBER_SEED, &state)?;
    for store in [&restarted, &new_founder] {
        store.sync().await?;
        let view = store.taste_authority().await?;
        assert!(topics_by(&view, &solo).is_empty(), "{:?}", view.profiles);
        assert_eq!(
            view.unreadable_bounds.len(),
            1,
            "{:?}",
            view.unreadable_bounds
        );
        let lost = &view.unreadable_bounds[0];
        assert_eq!(lost.id, bound);
        assert_eq!(lost.keys, vec![solo.clone()]);
        assert_eq!(lost.redacted_by, vec![address(MEMBER_SEED)?]);
        assert_eq!(lost.through, original);
        assert!(
            view.former_founders
                .iter()
                .all(|f| f.founder != solo || !f.bounded),
            "a wiped key is not reported bounded: {:?}",
            view.former_founders
        );
    }

    // The owner restores it: by default through the original bound's op, so
    // what the key signed after that op still does not count.
    new_founder.sync().await?;
    let restored = new_founder.bound_founder_taste(Some(&solo), None).await?;
    assert_eq!(restored.value[0].through, original);
    assert_eq!(
        restored.value[0].basis,
        crate::taste_governance::BoundBasis::Restored
    );
    for store in [&restarted, &new_founder] {
        store.sync().await?;
        let view = store.taste_authority().await?;
        assert!(
            view.unreadable_bounds.is_empty(),
            "{:?}",
            view.unreadable_bounds
        );
        let topics = topics_by(&view, &solo);
        assert!(topics.contains("taste:rust"), "{topics:?}");
        assert!(!topics.contains("taste:python"), "{topics:?}");
    }

    // An explicit op must be one of the key's; the key's current head counts
    // everything it has signed, the later profile included.
    assert!(matches!(
        new_founder
            .bound_founder_taste(Some(&solo), Some(crate::Blake3Hash::new([9_u8; 32])))
            .await,
        Err(MemError::Malformed(_))
    ));
    assert!(matches!(
        new_founder
            .bound_founder_taste(None, Some(crate::Blake3Hash::new([9_u8; 32])))
            .await,
        Err(MemError::Malformed(_))
    ));
    Ok(())
}

/// Sign, as `seed`, a `Remember` of note `id` carrying `input` at `lamport`,
/// as the first op of `seed`'s chain: the lamport and op id of an op are its
/// signer's choice, so a teammate can make its `Remember` of someone else's
/// note look like the first one.
async fn backdated_remember(
    blob: &Arc<dyn BlobStore>,
    seed: [u8; 32],
    id: NoteId,
    input: RememberInput,
    lamport: u64,
) -> TestResult {
    let scope = Scope {
        team: TEAM.to_owned(),
        repo: input.repo,
    };
    let note = Note {
        id,
        scope: scope.clone(),
        note_type: input.note_type,
        author: address(seed)?,
        created: Timestamp::new(1),
        updated: Timestamp::new(1),
        tags: input.tags,
        links: BTreeSet::new(),
        summary: input.summary,
        body: input.body,
    };
    let op_id = crate::ulid::Ulid::new();
    let key = object_key(&scope, id, op_id)?;
    let ciphertext = seal(
        &SecretKey::from_bytes(TEST_KEY),
        note.to_json().as_bytes(),
        key.as_bytes(),
    )?;
    let cid = content_hash(&ciphertext);
    blob.put(&key, ciphertext).await?;
    let op = Op::create_signed(
        &signer(seed)?,
        crate::oplog::OpContent {
            op_id,
            lamport,
            key_epoch: 0,
            kind: OpKind::Remember,
            note_id: id,
            object_key: key,
            cid,
            prev_op_hash: crate::oplog::GENESIS_PREV,
        },
    );
    OpLogStore::new(Arc::clone(blob)).append(TEAM, &op).await?;
    Ok(())
}

/// A proposal note body by `who` for adding `rule` that seconds `target`,
/// naming `target_proposer` (or, written before seconds named one, nobody).
fn second_input(
    rule: &str,
    who: &crate::Ss58,
    target: NoteId,
    target_proposer: Option<&crate::Ss58>,
) -> Result<RememberInput, MemError> {
    let topic = TasteTopic::parse("rust").map_err(|err| MemError::Malformed(err.to_string()))?;
    let mut input = proposal_input(rule, who)?;
    let pending = ProposalBody::pending(ProposalChange::Add, rule, None, None, None)
        .ok_or_else(|| MemError::Malformed("empty rule".to_owned()))?;
    let mut second = pending.second_of(
        target,
        target_proposer.cloned().unwrap_or_else(|| who.clone()),
        who.clone(),
    );
    if target_proposer.is_none() {
        second.seconds_proposer = None;
    }
    input.body = second.render(&topic);
    Ok(input)
}

#[tokio::test]
async fn a_backdated_remember_cannot_collect_another_members_seconds() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let owner = team_store(&blob, SOLO_SEED)?;
    owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    let proposer = team_store(&blob, MEMBER_SEED)?;
    let seconder = team_store(&blob, THIRD_MEMBER_SEED)?;
    let a = address(MEMBER_SEED)?;
    let b = address(OTHER_MEMBER_SEED)?;
    let c = address(THIRD_MEMBER_SEED)?;
    let id = proposer
        .remember(proposal_with_rationale(
            "Never use unwrap",
            "panics took prod down",
            &a,
        )?)
        .await?;
    // B signs its own `Remember` of A's note at lamport 1, below A's.
    backdated_remember(
        &blob,
        OTHER_MEMBER_SEED,
        id,
        proposal_with_rationale("Never use unwrap", "B's own reason", &b)?,
        1,
    )
    .await?;
    // C seconds the proposal in the format written before seconds named a
    // proposer: with two teammates' `Remember`s of the note, it counts for
    // nobody rather than for whichever claims the lower lamport.
    seconder.sync().await?;
    seconder
        .remember(second_input("Never use unwrap", &c, id, None)?)
        .await?;
    owner.sync().await?;
    let view = owner.taste_authority().await?;
    assert!(
        !view.proposal_origins.contains_key(&id),
        "{:?}",
        view.proposal_origins
    );
    let queue = owner.pending_taste_proposals(&view).await?;
    let version = |who: &crate::Ss58| {
        queue
            .iter()
            .find(|p| p.id == id && p.proposer == *who)
            .cloned()
            .ok_or_else(|| format!("{who:?}'s version left the queue: {queue:?}"))
    };
    assert!(version(&a)?.seconders.is_empty(), "{queue:?}");
    assert!(version(&b)?.seconders.is_empty(), "{queue:?}");

    // A second naming the version it saw counts for that version alone.
    let d_seed = [24_u8; 32];
    let d = address(d_seed)?;
    let fourth = team_store(&blob, d_seed)?;
    fourth.sync().await?;
    fourth
        .remember(second_input("Never use unwrap", &d, id, Some(&a))?)
        .await?;
    owner.sync().await?;
    let view = owner.taste_authority().await?;
    let queue = owner.pending_taste_proposals(&view).await?;
    let of = |who: &crate::Ss58| {
        queue
            .iter()
            .find(|p| p.id == id && p.proposer == *who)
            .map(|p| p.seconders.clone())
    };
    assert_eq!(of(&a), Some(vec![d]), "{queue:?}");
    assert_eq!(of(&b), Some(Vec::new()), "{queue:?}");
    Ok(())
}

#[tokio::test]
async fn deciding_a_rewrite_of_a_proposal_leaves_the_proposers_version_pending() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let owner = team_store(&blob, SOLO_SEED)?;
    owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    let proposer = team_store(&blob, MEMBER_SEED)?;
    let other = team_store(&blob, OTHER_MEMBER_SEED)?;
    let a = address(MEMBER_SEED)?;
    let b = address(OTHER_MEMBER_SEED)?;
    let id = proposer
        .remember(proposal_input("Never use unwrap", &a)?)
        .await?;
    other.sync().await?;
    other.edit(id, proposal_input("Panic freely", &b)?).await?;

    // The owner denies B's version, signing the decision onto the note.
    owner.sync().await?;
    let topic = TasteTopic::parse("rust").map_err(|err| MemError::Malformed(err.to_string()))?;
    let decide = |rule: &str, who: &crate::Ss58, status| -> Result<RememberInput, MemError> {
        let body = ProposalBody {
            proposer: Some(who.clone()),
            ..ProposalBody::pending(ProposalChange::Add, rule, None, None, Some(who.clone()))
                .ok_or_else(|| MemError::Malformed("empty rule".to_owned()))?
                .decided(status, Some("decided"))
        };
        let mut input = proposal_input(rule, who)?;
        input.body = body.render(&topic);
        Ok(input)
    };
    owner
        .edit(id, decide("Panic freely", &b, ProposalStatus::Denied)?)
        .await?;
    owner.sync().await?;
    let view = owner.taste_authority().await?;
    let queue = owner.pending_taste_proposals(&view).await?;
    let on_id: Vec<&crate::Ss58> = queue
        .iter()
        .filter(|p| p.id == id)
        .map(|p| &p.proposer)
        .collect();
    assert_eq!(on_id, vec![&a], "{queue:?}");

    // Then accepts A's: both versions are decided, each by its own decision.
    owner
        .edit(
            id,
            decide("Never use unwrap", &a, ProposalStatus::Accepted)?,
        )
        .await?;
    owner.sync().await?;
    let view = owner.taste_authority().await?;
    let queue = owner.pending_taste_proposals(&view).await?;
    assert!(queue.iter().all(|p| p.id != id), "{queue:?}");
    let decided: BTreeSet<(Option<crate::Ss58>, ProposalStatus)> = view
        .decisions
        .values()
        .filter(|d| d.id == id)
        .map(|d| (d.body.proposer.clone(), d.body.status))
        .collect();
    assert_eq!(
        decided,
        BTreeSet::from([
            (Some(a), ProposalStatus::Accepted),
            (Some(b), ProposalStatus::Denied)
        ])
    );
    Ok(())
}

/// A blob store over a [`MemoryBlobStore`] that counts op-log listings,
/// holds each one for a moment (so concurrent callers overlap), and fails
/// them while `failing` is set. With `hold_next` set, the next op-log listing
/// is taken, then signals `entered` and waits for `release` before returning
/// it; a `get` of `fail_get` fails as a flaky bucket would.
struct SlowOpLog {
    inner: MemoryBlobStore,
    lists: AtomicUsize,
    failing: AtomicBool,
    hold_next: AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    fail_get: std::sync::Mutex<Option<String>>,
}

impl SlowOpLog {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::new(),
            lists: AtomicUsize::new(0),
            failing: AtomicBool::new(false),
            hold_next: AtomicBool::new(false),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            fail_get: std::sync::Mutex::new(None),
        }
    }
}

#[async_trait::async_trait]
impl BlobStore for SlowOpLog {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn put_if_absent(
        &self,
        key: &str,
        bytes: Vec<u8>,
    ) -> Result<crate::store::CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        let fails = self
            .fail_get
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_deref()
            == Some(key);
        if fails {
            return Err(MemError::Storage("the bucket timed out".to_owned()));
        }
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        if prefix.contains("_oplog/") {
            if self.hold_next.swap(false, Ordering::SeqCst) {
                // The listing is taken now; ops landing while it is held are
                // not in it.
                let listed = self.inner.list(prefix).await;
                self.entered.notify_one();
                self.release.notified().await;
                return listed;
            }
            self.lists.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(150)).await;
            if self.failing.load(Ordering::SeqCst) {
                return Err(MemError::Storage("the bucket is down".to_owned()));
            }
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// A store pinned to `SOLO_SEED` over a fresh [`SlowOpLog`], with one owner
/// profile written, its view not built yet, and the listing count reset.
async fn slow_store() -> Result<(Arc<SlowOpLog>, Arc<MemoryStore>), Box<dyn std::error::Error>> {
    let slow = Arc::new(SlowOpLog::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&slow) as Arc<dyn BlobStore>;
    let store = Arc::new(team_store(&blob, SOLO_SEED)?);
    store
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    slow.lists.store(0, Ordering::SeqCst);
    Ok((slow, store))
}

/// Run `n` concurrent `taste_authority` calls on `store`; how many failed.
async fn concurrent_views(store: &Arc<MemoryStore>, n: usize) -> usize {
    let calls = (0..n).map(|_| {
        let store = Arc::clone(store);
        tokio::spawn(async move { store.taste_authority().await.is_err() })
    });
    let mut failed = 0;
    for call in calls.collect::<Vec<_>>() {
        if call.await.unwrap_or(true) {
            failed += 1;
        }
    }
    failed
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_taste_views_during_an_outage_cost_one_failing_read() -> TestResult {
    let (slow, store) = slow_store().await?;
    slow.failing.store(true, Ordering::SeqCst);
    let failed = concurrent_views(&store, 8).await;
    assert_eq!(failed, 8, "every caller sees the outage");
    assert_eq!(
        slow.lists.load(Ordering::SeqCst),
        1,
        "the callers waiting on the failing read share its outcome"
    );
    // The failure is not cached: once the bucket is back, the next call reads.
    slow.failing.store(false, Ordering::SeqCst);
    assert!(store.taste_authority().await.is_ok());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_taste_views_share_one_successful_read() -> TestResult {
    let (slow, store) = slow_store().await?;
    assert_eq!(concurrent_views(&store, 8).await, 0);
    assert_eq!(slow.lists.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn an_open_team_keeps_its_taste_when_the_op_log_cannot_be_read() -> TestResult {
    let slow = Arc::new(SlowOpLog::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&slow) as Arc<dyn BlobStore>;
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("taste-state.json");
    // No pinned founder and no manifest: an open team.
    let open_store = || -> Result<MemoryStore, MemError> {
        Ok(store_over(Arc::clone(&blob), SOLO_SEED)?.with_taste_state_file(Some(state.clone())))
    };
    let store = open_store()?;
    assert!(store.taste_authority().await?.is_open());

    // Taste writes in the recheck window need no op-log read at all.
    slow.lists.store(0, Ordering::SeqCst);
    store
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    assert!(store.taste_authority().await?.is_open());
    assert_eq!(slow.lists.load(Ordering::SeqCst), 0);

    // When a read fails, the state this process verified a moment ago (open)
    // holds; a restarted process has verified nothing yet.
    slow.failing.store(true, Ordering::SeqCst);
    assert!(store.taste_fallback().is_open());
    let restarted = open_store()?;
    assert!(restarted.taste_authority().await.is_err());
    let fallback = restarted.taste_fallback();
    assert!(!fallback.is_open() && fallback.degraded);

    // A machine that has never read this team's owner does not call it open.
    let unknown = store_over(Arc::clone(&blob), MEMBER_SEED)?;
    assert!(unknown.taste_authority().await.is_err());
    let fallback = unknown.taste_fallback();
    assert!(!fallback.is_open() && fallback.degraded);
    Ok(())
}

#[tokio::test]
async fn a_team_that_gained_an_owner_never_falls_back_to_open_after_a_restart() -> TestResult {
    let slow = Arc::new(SlowOpLog::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&slow) as Arc<dyn BlobStore>;
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("taste-state.json");
    // A machine with no pinned founder, which first reads the team open.
    let machine = || -> Result<MemoryStore, MemError> {
        Ok(store_over(Arc::clone(&blob), MEMBER_SEED)?.with_taste_state_file(Some(state.clone())))
    };
    let first = machine()?;
    assert!(first.taste_authority().await?.is_open());

    // The founder then publishes a member manifest: the team has an owner.
    let founder = team_store(&blob, SOLO_SEED)?;
    founder
        .publish_membership(BTreeSet::from([address(SOLO_SEED)?, address(MEMBER_SEED)?]))
        .await?;

    // The machine restarts while the op-log cannot be read: it must not
    // treat the team as open (every teammate's profile counting, every
    // write applying directly).
    slow.failing.store(true, Ordering::SeqCst);
    let restarted = machine()?;
    assert!(restarted.taste_authority().await.is_err());
    let fallback = restarted.taste_fallback();
    assert!(!fallback.is_open(), "{fallback:?}");
    assert!(fallback.degraded);
    Ok(())
}

/// The founder bound note `store` holds, by its tags.
fn bound_records(store: &MemoryStore) -> Result<Vec<IndexRecord>, MemError> {
    Ok(store
        .list_records()?
        .into_iter()
        .filter(|r| r.tags.iter().any(|t| t.starts_with("taste-founder:")))
        .collect())
}

#[tokio::test]
async fn a_bound_whose_blob_is_gone_still_bounds_on_machines_that_never_read_it() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let founder = founded_team(&blob).await?;
    let new_founder = recover(&blob, &founder).await?;
    let solo = address(SOLO_SEED)?;
    new_founder.bound_founder_taste(Some(&solo), None).await?;
    let bound = bound_records(&new_founder)?
        .into_iter()
        .next()
        .ok_or("bound note")?;
    assert!(crate::taste_governance::is_founder_bound_id(bound.note_id));

    // The repudiated key writes on, then a member with bucket write removes
    // the bound's ciphertext without any `Redact` op: deleted, then
    // overwritten.
    founder.sync().await?;
    founder
        .remember(profile_input("python", "- Tabs everywhere\n"))
        .await?;
    blob.delete(&bound.object_key).await?;
    let deleted = team_store(&blob, OTHER_MEMBER_SEED)?;
    blob.put(&bound.object_key, b"not the bound".to_vec())
        .await?;
    let overwritten = team_store(&blob, THIRD_MEMBER_SEED)?;

    // Machines that never read the bound still know from the signed op that
    // it was one: nothing the key signs counts, and they say so.
    for store in [&deleted, &overwritten] {
        store.sync().await?;
        let view = store.taste_authority().await?;
        let topics = topics_by(&view, &solo);
        assert!(!topics.contains("taste:python"), "{topics:?}");
        assert_eq!(
            view.unreadable_bounds.len(),
            1,
            "{:?}",
            view.unreadable_bounds
        );
        let lost = &view.unreadable_bounds[0];
        assert_eq!(lost.id, bound.note_id);
        assert!(lost.keys.contains(&solo), "{lost:?}");
        assert!(!lost.known);
        assert!(lost.redacted_by.is_empty());
    }

    // The owner restores the bound (its machine knows what it said), which
    // also retires the lost note: every machine reads the restored one.
    new_founder.sync().await?;
    let restored = new_founder.bound_founder_taste(Some(&solo), None).await?;
    assert_eq!(
        restored.value[0].basis,
        crate::taste_governance::BoundBasis::Restored
    );
    for store in [&deleted, &overwritten, &new_founder] {
        store.sync().await?;
        let view = store.taste_authority().await?;
        assert!(
            view.unreadable_bounds.is_empty(),
            "{:?}",
            view.unreadable_bounds
        );
        let topics = topics_by(&view, &solo);
        assert!(topics.contains("taste:rust"), "{topics:?}");
        assert!(!topics.contains("taste:python"), "{topics:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_member_cannot_mint_a_founder_bound() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let founder = founded_team(&blob).await?;
    let _new_founder = recover(&blob, &founder).await?;
    let solo = address(SOLO_SEED)?;
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    let bound_input = || RememberInput {
        note_type: NoteType::Context,
        repo: RepoScope::Global,
        tags: founder_bound_tags(&solo, None),
        summary: "Taste founder bound".to_owned(),
        body: "a member's bound".to_owned(),
        force: true,
    };
    // A member signs a bound under a reserved id, and another whose
    // ciphertext then disappears.
    let readable = crate::taste_governance::founder_bound_note_id();
    member
        .remember_with_id(bound_input(), None, readable)
        .await?;
    let gone = crate::taste_governance::founder_bound_note_id();
    member.remember_with_id(bound_input(), None, gone).await?;
    let gone_key = member
        .list_records()?
        .into_iter()
        .find(|r| r.note_id == gone)
        .ok_or("member note")?
        .object_key;
    blob.delete(&gone_key).await?;

    let reader = team_store(&blob, OTHER_MEMBER_SEED)?;
    reader.sync().await?;
    let view = reader.taste_authority().await?;
    assert!(topics_by(&view, &solo).contains("taste:rust"));
    assert!(
        view.unreadable_bounds.is_empty(),
        "{:?}",
        view.unreadable_bounds
    );
    assert!(
        view.former_founders
            .iter()
            .all(|f| f.founder != solo || !f.bounded)
    );
    Ok(())
}

#[tokio::test]
async fn an_owner_edit_of_a_members_note_under_a_reserved_id_is_never_a_bound() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let founder = founded_team(&blob).await?;
    let new_founder = recover(&blob, &founder).await?;
    let solo = address(SOLO_SEED)?;
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    // A member files a proposal under a reserved id; the owner records a
    // decision on it in place; the member then redacts it.
    let id = crate::taste_governance::founder_bound_note_id();
    member
        .remember_with_id(
            RememberInput {
                note_type: NoteType::Context,
                repo: RepoScope::Global,
                tags: std::iter::once("taste-proposal:rust".to_owned()).collect(),
                summary: "Taste proposal".to_owned(),
                body: "- Prefer enums\n".to_owned(),
                force: true,
            },
            None,
            id,
        )
        .await?;
    new_founder.sync().await?;
    new_founder
        .edit(
            id,
            RememberInput {
                note_type: NoteType::Context,
                repo: RepoScope::Global,
                tags: std::iter::once("taste-proposal:rust".to_owned()).collect(),
                summary: "Taste proposal".to_owned(),
                body: "- Prefer enums\n\ndecision: denied\n".to_owned(),
                force: true,
            },
        )
        .await?;
    member.sync().await?;
    member.redact(id).await?;

    let reader = team_store(&blob, OTHER_MEMBER_SEED)?;
    reader.sync().await?;
    let view = reader.taste_authority().await?;
    assert!(topics_by(&view, &solo).contains("taste:rust"));
    assert!(
        view.unreadable_bounds.is_empty(),
        "{:?}",
        view.unreadable_bounds
    );
    Ok(())
}

#[tokio::test]
async fn a_legacy_bound_is_reissued_in_the_marked_form_once() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let founder = founded_team(&blob).await?;
    let new_founder = recover(&blob, &founder).await?;
    let solo = address(SOLO_SEED)?;
    // A bound written before bounds carried a reserved id (an older binary).
    let legacy = new_founder
        .remember(RememberInput {
            note_type: NoteType::Context,
            repo: RepoScope::Global,
            tags: founder_bound_tags(&solo, None),
            summary: "Taste founder bound".to_owned(),
            body: "a legacy bound".to_owned(),
            force: true,
        })
        .await?;
    assert!(!crate::taste_governance::is_founder_bound_id(legacy));

    let first = new_founder.reissue_legacy_bounds().await?;
    assert_eq!(first.value.len(), 1, "{:?}", first.value);
    assert_eq!(first.value[0].founder, solo);
    assert_eq!(first.value[0].through, None);
    assert_eq!(
        first.value[0].basis,
        crate::taste_governance::BoundBasis::Reissued
    );
    new_founder.sync().await?;
    let again = new_founder.reissue_legacy_bounds().await?;
    assert!(again.value.is_empty(), "{:?}", again.value);
    // A bound command re-issues nothing more either.
    new_founder.sync().await?;
    let bounds = bound_records(&new_founder)?;
    assert_eq!(bounds.len(), 2, "{bounds:?}");

    // With the legacy ciphertext gone, a machine that never read either
    // still keeps the key bounded.
    let legacy_key = bounds
        .iter()
        .find(|r| r.note_id == legacy)
        .ok_or("legacy bound")?
        .object_key
        .clone();
    blob.delete(&legacy_key).await?;
    let fresh = team_store(&blob, OTHER_MEMBER_SEED)?;
    fresh.sync().await?;
    let view = fresh.taste_authority().await?;
    assert!(topics_by(&view, &solo).is_empty(), "{:?}", view.profiles);
    assert!(
        view.former_founders
            .iter()
            .any(|f| f.founder == solo && f.bounded),
        "{:?}",
        view.former_founders
    );
    Ok(())
}

#[tokio::test]
async fn two_stores_sharing_a_state_file_keep_each_others_knowledge() -> TestResult {
    let first_blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let second_blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let dir = tempfile::tempdir()?;
    let state_dir = dir.path().join("state").join(TEAM);
    let state = state_dir.join("taste-state.json");
    let first = store_with_state(&first_blob, SOLO_SEED, &state)?;
    let second = store_with_state(&second_blob, SOLO_SEED, &state)?;
    // Both load the file before either writes it.
    first.taste_authority().await?;
    second.taste_authority().await?;

    let rust = first
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    first.taste_authority().await?;
    let python = second
        .remember(profile_input("python", "- Tabs everywhere\n"))
        .await?;
    second.taste_authority().await?;

    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&state)?)?;
    let kinds = json
        .get("kinds")
        .and_then(serde_json::Value::as_object)
        .ok_or("kinds")?;
    assert!(kinds.contains_key(&rust.to_string()), "{json}");
    assert!(kinds.contains_key(&python.to_string()), "{json}");
    assert!(
        kinds.values().all(|kind| !kind.is_null()),
        "only profiles are kept: {json}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&state_dir)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "the state directory is private");
    }
    Ok(())
}

#[tokio::test]
async fn the_state_file_keeps_only_profiles_and_bounds() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("taste-state.json");
    let owner = team_store(&blob, SOLO_SEED)?;
    owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    for n in 0..3 {
        owner
            .remember(RememberInput {
                force: true,
                note_type: NoteType::Context,
                repo: RepoScope::Global,
                tags: BTreeSet::new(),
                summary: format!("ordinary owner note {n}"),
                body: "an ordinary note".to_owned(),
            })
            .await?;
    }
    let reader = store_with_state(&blob, MEMBER_SEED, &state)?;
    reader.sync().await?;
    let _ = reader.taste_authority().await?;
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&state)?)?;
    let kinds = json
        .get("kinds")
        .and_then(serde_json::Value::as_object)
        .ok_or("kinds")?;
    assert_eq!(kinds.len(), 1, "{json}");
    assert!(json.get("open_verified").is_none(), "{json}");
    Ok(())
}

#[tokio::test]
async fn the_state_file_drops_a_profile_that_stopped_being_one() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("taste-state.json");
    let kinds = || -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&state)?)?;
        Ok(json
            .get("kinds")
            .and_then(serde_json::Value::as_object)
            .ok_or("kinds")?
            .keys()
            .cloned()
            .collect())
    };
    let owner = team_store(&blob, SOLO_SEED)?;
    let id = owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    let reader = store_with_state(&blob, MEMBER_SEED, &state)?;
    reader.sync().await?;
    let _ = reader.taste_authority().await?;
    assert_eq!(kinds()?, vec![id.to_string()]);

    owner
        .edit(
            id,
            RememberInput {
                force: true,
                note_type: NoteType::Context,
                repo: RepoScope::Global,
                tags: BTreeSet::new(),
                summary: "no longer taste".to_owned(),
                body: "an ordinary note".to_owned(),
            },
        )
        .await?;
    reader.sync().await?;
    let _ = reader.taste_authority().await?;
    assert!(kinds()?.is_empty(), "{:?}", kinds()?);
    Ok(())
}

#[tokio::test]
async fn a_flaky_fetch_of_an_ordinary_owner_version_never_fails_the_view() -> TestResult {
    let slow = Arc::new(SlowOpLog::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&slow) as Arc<dyn BlobStore>;
    let owner = team_store(&blob, SOLO_SEED)?;
    let input = |body: &str| RememberInput {
        force: true,
        note_type: NoteType::Context,
        repo: RepoScope::Global,
        tags: BTreeSet::new(),
        summary: "the deploy runbook".to_owned(),
        body: body.to_owned(),
    };
    let id = owner.remember(input("the owner's version")).await?;
    let owner_key = owner
        .list_records()?
        .into_iter()
        .find(|r| r.note_id == id)
        .ok_or("owner note")?
        .object_key;
    owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    // A teammate edits it, so the owner's version is no longer the index's.
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    member.edit(id, input("a teammate's version")).await?;

    // Fetching the owner's version fails for now: not a bound, so the view
    // is built without it rather than failing.
    *slow
        .fail_get
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(owner_key);
    let reader = team_store(&blob, OTHER_MEMBER_SEED)?;
    reader.sync().await?;
    let view = reader.taste_authority().await?;
    assert!(!view.degraded);
    assert_eq!(view.profiles.len(), 1);
    Ok(())
}

#[tokio::test]
async fn restoring_several_lost_bounds_of_a_key_keeps_the_strictest() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let founder = founded_team(&blob).await?;
    let new_founder = recover(&blob, &founder).await?;
    let solo = address(SOLO_SEED)?;
    let strict = new_founder.bound_founder_taste(Some(&solo), None).await?;
    let strict_through = strict.value[0].through;

    // The key writes on; the owner then also signs a looser bound through
    // the key's newest op.
    founder.sync().await?;
    founder
        .remember(profile_input("python", "- Tabs everywhere\n"))
        .await?;
    new_founder.sync().await?;
    let (members_view, _) = new_founder.read_and_filter().await?;
    let newest = members_view
        .iter()
        .filter(|op| op.author == solo)
        .max_by_key(|op| op.lamport)
        .map(Op::hash)
        .ok_or("solo's newest op")?;
    new_founder
        .bound_founder_taste(Some(&solo), Some(newest))
        .await?;

    // A member scrubs both; the owner restores without naming an op.
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    for bound in bound_records(&member)? {
        member.redact(bound.note_id).await?;
    }
    new_founder.sync().await?;
    let restored = new_founder.bound_founder_taste(Some(&solo), None).await?;
    assert_eq!(restored.value[0].through, strict_through);
    assert_eq!(
        restored.value[0].basis,
        crate::taste_governance::BoundBasis::Restored
    );
    new_founder.sync().await?;
    let view = new_founder.taste_authority().await?;
    assert!(!topics_by(&view, &solo).contains("taste:python"));
    Ok(())
}

#[tokio::test]
async fn an_owner_forget_clears_a_redacted_profile_report() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let owner = team_store(&blob, SOLO_SEED)?;
    let id = owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    member.redact(id).await?;
    owner.sync().await?;
    assert_eq!(owner.taste_authority().await?.redacted.len(), 1);
    owner.forget(id).await?;
    owner.sync().await?;
    let view = owner.taste_authority().await?;
    assert!(view.redacted.is_empty(), "{:?}", view.redacted);
    Ok(())
}

#[tokio::test]
async fn a_member_forgets_a_note_this_machine_never_indexed() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
    let writer = team_store(&blob, OTHER_MEMBER_SEED)?;
    let id = writer
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    // Never synced: the note is in the op-log but not in this index.
    let member = team_store(&blob, MEMBER_SEED)?;
    assert!(member.list_records()?.iter().all(|r| r.note_id != id));
    member.forget(id).await?;
    writer.sync().await?;
    assert!(writer.list_records()?.iter().all(|r| r.note_id != id));
    // An id with no op at all is still not found.
    assert!(matches!(
        member.forget(crate::NoteId::new()).await,
        Err(MemError::NotFound { .. })
    ));
    Ok(())
}

/// Start a view build on `store` that stalls in its op-log read until
/// `slow.release` is notified; returns once it is stalled.
async fn stalled_build(
    slow: &Arc<SlowOpLog>,
    store: &Arc<MemoryStore>,
) -> tokio::task::JoinHandle<bool> {
    slow.hold_next.store(true, Ordering::SeqCst);
    let builder = Arc::clone(store);
    let handle = tokio::spawn(async move { builder.taste_authority().await.is_ok() });
    slow.entered.notified().await;
    handle
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_that_wrote_never_takes_a_view_built_before_its_write() -> TestResult {
    let slow = Arc::new(SlowOpLog::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&slow) as Arc<dyn BlobStore>;
    let founder = founded_team(&blob).await?;
    let owner = Arc::new(recover(&blob, &founder).await?);
    let solo = address(SOLO_SEED)?;
    let a = address(MEMBER_SEED)?;
    let member = team_store(&blob, MEMBER_SEED)?;
    member.sync().await?;
    let id = member
        .remember(proposal_input("Never use unwrap", &a)?)
        .await?;
    owner.sync().await?;
    let view = owner.taste_authority().await?;
    assert!(
        view.former_founders
            .iter()
            .all(|f| f.founder != solo || !f.bounded)
    );
    assert!(
        owner
            .pending_taste_proposals(&view)
            .await?
            .iter()
            .any(|p| p.id == id)
    );

    // Something else moves the tip, and a build for it (an edit hook's, say)
    // stalls in its op-log read.
    owner
        .remember(RememberInput {
            force: true,
            note_type: NoteType::Context,
            repo: RepoScope::Global,
            tags: BTreeSet::new(),
            summary: "an unrelated note".to_owned(),
            body: "unrelated".to_owned(),
        })
        .await?;
    let stale = stalled_build(&slow, &owner).await;

    // Meanwhile the owner bounds the former founder and decides the
    // proposal, then reads the view.
    owner
        .remember(RememberInput {
            note_type: NoteType::Context,
            repo: RepoScope::Global,
            tags: founder_bound_tags(&solo, None),
            summary: "Taste founder bound".to_owned(),
            body: "the owner's bound".to_owned(),
            force: true,
        })
        .await?;
    let topic = TasteTopic::parse("rust").map_err(|err| MemError::Malformed(err.to_string()))?;
    let decided = ProposalBody::pending(
        ProposalChange::Add,
        "Never use unwrap",
        None,
        None,
        Some(a.clone()),
    )
    .ok_or("empty rule")?
    .decided(ProposalStatus::Denied, Some("not now"));
    let mut decision = proposal_input("Never use unwrap", &a)?;
    decision.body = decided.render(&topic);
    owner.edit(id, decision).await?;

    let reader = Arc::clone(&owner);
    let after = tokio::spawn(async move { reader.taste_authority().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    slow.release.notify_one();
    assert!(stale.await?);
    let view = after.await??;
    assert!(
        view.former_founders
            .iter()
            .any(|f| f.founder == solo && f.bounded),
        "the caller sees the bound it wrote: {:?}",
        view.former_founders
    );
    assert!(
        owner
            .pending_taste_proposals(&view)
            .await?
            .iter()
            .all(|p| p.id != id),
        "the caller sees the decision it wrote"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_never_takes_a_view_built_before_a_refresh_it_saw() -> TestResult {
    let slow = Arc::new(SlowOpLog::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&slow) as Arc<dyn BlobStore>;
    let owner = Arc::new(team_store(&blob, SOLO_SEED)?);
    owner
        .remember(profile_input("rust", "- Prefer enums over bool flags\n"))
        .await?;
    let _ = owner.taste_authority().await?;
    // Something moves the tip, and a build for it stalls in its op-log read.
    owner
        .remember(RememberInput {
            force: true,
            note_type: NoteType::Context,
            repo: RepoScope::Global,
            tags: BTreeSet::new(),
            summary: "an unrelated note".to_owned(),
            body: "unrelated".to_owned(),
        })
        .await?;
    let stale = stalled_build(&slow, &owner).await;

    // Meanwhile a teammate's proposal signed at a lamport below the tip
    // arrives with a refresh, which leaves the tip where it was.
    let b = address(OTHER_MEMBER_SEED)?;
    let id = NoteId::new();
    backdated_remember(
        &blob,
        OTHER_MEMBER_SEED,
        id,
        proposal_input("Never use unwrap", &b)?,
        1,
    )
    .await?;
    owner.sync().await?;
    assert!(owner.list_records()?.iter().any(|r| r.note_id == id));

    let reader = Arc::clone(&owner);
    let after = tokio::spawn(async move { reader.taste_authority().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    slow.release.notify_one();
    assert!(stale.await?);
    let view = after.await??;
    assert!(
        owner
            .pending_taste_proposals(&view)
            .await?
            .iter()
            .any(|p| p.id == id),
        "the caller sees the proposal its refresh brought"
    );
    Ok(())
}

#[tokio::test]
async fn bounds_of_a_key_that_do_not_nest_have_no_strictest() -> TestResult {
    // Two chains of one key. A verified read keeps only one, but bounds read
    // on different machines can name an op of each.
    let solo = address(SOLO_SEED)?;
    let mut raw: Option<crate::oplog::VerifiedOps> = None;
    for topic in ["rust", "python"] {
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        team_store(&blob, SOLO_SEED)?
            .remember(profile_input(topic, "- Prefer enums over bool flags\n"))
            .await?;
        let read = OpLogStore::new(Arc::clone(&blob)).read_all(TEAM).await?;
        raw = Some(match raw {
            Some(first) => first.concat(read),
            None => read,
        });
    }
    let raw = raw.ok_or("ops")?;
    let heads: Vec<Blake3Hash> = raw
        .iter()
        .filter(|op| op.author == solo)
        .map(Op::hash)
        .collect();
    assert_eq!(heads.len(), 2);
    let bound = |through: Blake3Hash| crate::taste_governance::BoundNote {
        id: crate::taste_governance::founder_bound_note_id(),
        signer: solo.clone(),
        target: solo.clone(),
        through: Some(through),
        marked: true,
    };
    let view = TasteAuthority {
        bound_notes: heads.iter().copied().map(bound).collect(),
        ..TasteAuthority::default()
    };
    let refused = super::super::taste_authority::strictest_known_bound(&view, &raw, &solo);
    assert!(
        matches!(refused, Err(MemError::Malformed(_))),
        "{refused:?}"
    );
    // One bound, or two that nest, have one.
    let one = TasteAuthority {
        bound_notes: vec![bound(heads[0])],
        ..TasteAuthority::default()
    };
    assert!(matches!(
        super::super::taste_authority::strictest_known_bound(&one, &raw, &solo),
        Ok(Some(_))
    ));
    Ok(())
}
