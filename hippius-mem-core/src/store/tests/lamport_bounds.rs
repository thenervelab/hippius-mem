//! OPL-01: an op's signed Lamport value is the author's choice, so ordering,
//! tips and the mint clock use its effective value (`VerifiedOps`), bounded by
//! the author's own chain. Nothing is ever excluded because of its value.

use super::*;
use crate::Ss58;
use crate::oplog::{GENESIS_PREV, MAX_LAMPORT_GAP, VerifiedOps};
use crate::store::sync::{InstallMode, OwnView, index_apply};
use crate::store::{IndexSnapshot, OpClock};

const MEMBER_SEED: [u8; 32] = [21_u8; 32];
const ATTACKER_SEED: [u8; 32] = [22_u8; 32];

fn signer_of(seed: [u8; 32]) -> Result<Sr25519Signer, MemError> {
    Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)
}

/// A validly signed `kind` op of `signer` at `lamport`, chained to `prev` (and
/// advancing it), naming `object_key`/`cid`.
fn chained(
    signer: &Sr25519Signer,
    prev: &mut Blake3Hash,
    lamport: u64,
    kind: OpKind,
    note_id: NoteId,
    object_key: String,
    cid: Blake3Hash,
) -> Op {
    let op = Op::create_signed(
        signer,
        crate::oplog::OpContent {
            op_id: Ulid::new(),
            lamport,
            key_epoch: 0,
            kind,
            note_id,
            object_key,
            cid,
            prev_op_hash: *prev,
        },
    );
    *prev = op.hash();
    op
}

/// A `Remember` of `signer` at `lamport`, chained to `prev`, naming a blob
/// nobody wrote. Only its Lamport value and its place in the chain matter.
fn planted(signer: &Sr25519Signer, prev: &mut Blake3Hash, lamport: u64) -> Result<Op, MemError> {
    let scope = Scope {
        team: TEAM.to_owned(),
        repo: RepoScope::Global,
    };
    let note_id = NoteId::new();
    Ok(chained(
        signer,
        prev,
        lamport,
        OpKind::Remember,
        note_id,
        object_key(&scope, note_id, Ulid::new())?,
        content_hash(b"planted ciphertext never written"),
    ))
}

/// The founder's team with `members` listed besides the founder.
async fn team_with(
    bucket: &Arc<dyn BlobStore>,
    members: &[[u8; 32]],
) -> Result<MemoryStore, Box<dyn std::error::Error>> {
    let founder = store_over(Arc::clone(bucket), SOLO_SEED)?;
    let mut listed = BTreeSet::from([founder.author.clone()]);
    for seed in members {
        listed.insert(signer_of(*seed)?.author_ss58());
    }
    founder.publish_membership(listed).await?;
    Ok(founder)
}

/// The Lamport value of the op `store` signed for `note_id` last.
async fn last_lamport_of(store: &MemoryStore, note_id: NoteId) -> Result<u64, MemError> {
    let ops = store.oplog.read_all(TEAM).await?;
    ops.iter()
        .filter(|op| op.note_id == note_id && op.author == store.author)
        .map(|op| op.lamport)
        .next_back()
        .ok_or_else(|| MemError::Storage("the note has no op of this author".to_owned()))
}

#[tokio::test]
async fn a_members_op_at_u64_max_does_not_saturate_the_next_honest_op() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = team_with(&bucket, &[ATTACKER_SEED]).await?;
    founder.remember(sample_input()).await?;
    let mut attacker_prev = GENESIS_PREV;
    let poison = planted(&signer_of(ATTACKER_SEED)?, &mut attacker_prev, u64::MAX)?;
    founder.oplog.append(TEAM, &poison).await?;

    founder.sync().await?;
    let mut first = sample_input();
    first.summary = "written after the poison".to_owned();
    let first = founder.remember(first).await?;
    let mut second = sample_input();
    second.summary = "written after that".to_owned();
    let second = founder.remember(second).await?;

    let first_lamport = last_lamport_of(&founder, first).await?;
    let second_lamport = last_lamport_of(&founder, second).await?;
    assert_eq!(
        first_lamport,
        MAX_LAMPORT_GAP + 1,
        "the poison counts as its bounded effective value, and the next op takes one above it"
    );
    assert_eq!(
        second_lamport,
        first_lamport + 1,
        "the clock keeps counting from there, distinct and increasing"
    );

    // The poison is not excluded: it converges, ranked below both new ops.
    let (view, _) = founder.read_and_filter().await?;
    let eff_of = |hash: Blake3Hash| {
        view.iter_effective()
            .find(|(op, _)| op.hash() == hash)
            .map(|(_, eff)| eff)
    };
    assert_eq!(eff_of(poison.hash()), Some(MAX_LAMPORT_GAP));
    assert!(
        crate::oplog::lamport_outliers(&view)
            .iter()
            .all(|outlier| outlier.op_hash == poison.hash()),
        "no op this build minted differs from its effective value"
    );
    Ok(())
}

#[tokio::test]
async fn a_team_stuck_at_u64_max_unsticks_without_a_manual_step() -> TestResult {
    // The state the original bug left a team in: a member's op at u64::MAX,
    // then honest ops an older build minted at u64::MAX too (its clock
    // saturated), all tying.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = team_with(&bucket, &[ATTACKER_SEED]).await?;
    let note_id = founder.remember(sample_input()).await?;
    let mut attacker_prev = GENESIS_PREV;
    let poison = planted(&signer_of(ATTACKER_SEED)?, &mut attacker_prev, u64::MAX)?;
    founder.oplog.append(TEAM, &poison).await?;

    let honest = signer_of(SOLO_SEED)?;
    let ops = founder.oplog.read_all(TEAM).await?;
    let remembered = ops
        .iter()
        .find(|op| op.note_id == note_id)
        .ok_or("the remember is in the log")?
        .clone();
    let mut prev = remembered.hash();
    let mut stuck = Vec::new();
    for _ in 0..2 {
        let op = chained(
            &honest,
            &mut prev,
            u64::MAX,
            OpKind::Edit,
            note_id,
            remembered.object_key.clone(),
            remembered.cid,
        );
        founder.oplog.append(TEAM, &op).await?;
        stuck.push(op);
    }

    // The process that wrote before the upgrade, and a fresh one on the same
    // identity: both write again after one ordinary sync.
    for store in [founder, store_over(Arc::clone(&bucket), SOLO_SEED)?] {
        store.sync().await?;
        let mut first = sample_input();
        first.summary = format!("edited after the upgrade by {}", store.author.as_str());
        store.edit(note_id, first).await?;
        let first_lamport = last_lamport_of(&store, note_id).await?;
        let mut second = sample_input();
        second.summary = "and edited again".to_owned();
        store.edit(note_id, second).await?;
        let second_lamport = last_lamport_of(&store, note_id).await?;

        assert!(
            first_lamport < u64::MAX && second_lamport == first_lamport + 1,
            "honest ops get distinct, increasing values below u64::MAX again: {first_lamport}, {second_lamport}"
        );
        assert_eq!(
            store.get(note_id).await?.summary,
            "and edited again",
            "the newest edit wins over the stuck ones"
        );

        let report = store.reconcile().await?;
        let mut listed: Vec<Blake3Hash> = report
            .lamport_outliers
            .iter()
            .map(|outlier| outlier.op_hash)
            .collect();
        listed.sort_by_key(|hash| *hash.as_bytes());
        let mut expected: Vec<Blake3Hash> = stuck.iter().map(Op::hash).collect();
        expected.push(poison.hash());
        expected.sort_by_key(|hash| *hash.as_bytes());
        assert_eq!(
            listed, expected,
            "reconcile lists the ops ordered by a bounded value, and nothing this build minted"
        );
    }
    Ok(())
}

/// Every honest op's effective value and every honest note's converged
/// pointer in `store`'s members view: what must not move when another member
/// rewrites or loses its own ops.
async fn honest_state(
    store: &MemoryStore,
    honest: &[Ss58],
) -> Result<(BTreeMap<[u8; 32], u64>, BTreeMap<NoteId, (Blake3Hash, u64)>), MemError> {
    let (view, _) = store.read_and_filter().await?;
    let effective = view
        .iter_effective()
        .filter(|(op, _)| honest.contains(&op.author))
        .map(|(op, eff)| (*op.hash().as_bytes(), eff))
        .collect();
    let honest_notes: BTreeSet<NoteId> = view
        .iter()
        .filter(|op| honest.contains(&op.author))
        .map(|op| op.note_id)
        .collect();
    let pointers = converge(&view)
        .into_iter()
        .filter(|(note_id, _)| honest_notes.contains(note_id))
        .filter_map(|(note_id, state)| state.pointer.map(|p| (note_id, (p.cid, p.lamport))))
        .collect();
    Ok((effective, pointers))
}

/// The review's stepping-stone set-up: honest founder and member write, a
/// third member plants two ops that each climb 2^20 above the honest tip, and
/// the honest members write again above them.
struct SteppingStones {
    bucket: Arc<dyn BlobStore>,
    founder: MemoryStore,
    member: MemoryStore,
    honest: Vec<Ss58>,
}

async fn stepping_stones() -> Result<SteppingStones, Box<dyn std::error::Error>> {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = team_with(&bucket, &[MEMBER_SEED, ATTACKER_SEED]).await?;
    let member = store_over(Arc::clone(&bucket), MEMBER_SEED)?;
    founder.remember(sample_input()).await?;
    member.sync().await?;
    let mut input = sample_input();
    input.summary = "the member's note".to_owned();
    member.remember(input).await?;

    let attacker = signer_of(ATTACKER_SEED)?;
    let (tip_view, _) = founder.read_and_filter().await?;
    let tip = tip_view.effective_tip();
    let mut prev = GENESIS_PREV;
    for lamport in [tip + (1 << 20), tip + (1 << 21)] {
        founder
            .oplog
            .append(TEAM, &planted(&attacker, &mut prev, lamport)?)
            .await?;
    }

    for (store, summary) in [(&founder, "founder above"), (&member, "member above")] {
        store.sync().await?;
        let mut input = sample_input();
        input.summary = summary.to_owned();
        store.remember(input).await?;
    }
    let honest = vec![founder.author.clone(), member.author.clone()];
    Ok(SteppingStones {
        bucket,
        founder,
        member,
        honest,
    })
}

#[tokio::test]
async fn honest_ops_converge_the_same_after_a_member_forks_away_its_stepping_stones() -> TestResult
{
    let SteppingStones {
        bucket: _,
        founder,
        member,
        honest,
    } = stepping_stones().await?;
    let before = honest_state(&founder, &honest).await?;
    assert_eq!(before.1.len(), 4, "the four honest notes converge");

    // A longer branch from genesis: chain selection now quarantines both
    // stones on every reader.
    let attacker = signer_of(ATTACKER_SEED)?;
    let mut prev = GENESIS_PREV;
    for lamport in [6, 7, 8] {
        founder
            .oplog
            .append(TEAM, &planted(&attacker, &mut prev, lamport)?)
            .await?;
    }
    let (_, quarantined) = founder.oplog.read_all_reporting_quarantine(TEAM).await?;
    assert!(
        quarantined
            .iter()
            .any(|entry| entry.author == attacker.author_ss58()),
        "the stones are cut from the attacker's chain"
    );

    for reader in [&founder, &member] {
        assert_eq!(
            honest_state(reader, &honest).await?,
            before,
            "no honest op moves and no honest note changes"
        );
    }
    for reader in [&founder, &member] {
        reader.sync().await?;
        let mut input = sample_input();
        input.summary = format!("still writing as {}", reader.author.as_str());
        let id = reader.remember(input).await?;
        reader.sync().await?;
        assert!(
            reader.get(id).await.is_ok(),
            "a new honest note converges and is served"
        );
    }
    Ok(())
}

#[tokio::test]
async fn honest_ops_converge_the_same_after_the_stones_author_is_removed() -> TestResult {
    let SteppingStones {
        bucket,
        founder,
        member,
        honest,
    } = stepping_stones().await?;
    let before = honest_state(&founder, &honest).await?;

    founder
        .publish_membership(honest.iter().cloned().collect())
        .await?;
    // A fresh reader as well: nothing it computes may depend on having seen
    // the stones.
    let fresh = store_over(bucket, [23_u8; 32])?;
    for reader in [&founder, &member, &fresh] {
        assert_eq!(
            honest_state(reader, &honest).await?,
            before,
            "removing the stones' author changes no honest op or note"
        );
    }
    founder.sync().await?;
    let mut input = sample_input();
    input.summary = "written after the removal".to_owned();
    let id = founder.remember(input).await?;
    founder.sync().await?;
    assert!(founder.get(id).await.is_ok(), "new honest notes converge");
    Ok(())
}

#[tokio::test]
async fn a_checkpoint_restore_indexes_effective_values_exactly_as_a_full_rebuild() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = team_with(&bucket, &[ATTACKER_SEED]).await?;
    let attacker = signer_of(ATTACKER_SEED)?;
    let mut attacker_prev = GENESIS_PREV;
    founder.remember(sample_input()).await?;
    founder
        .oplog
        .append(TEAM, &planted(&attacker, &mut attacker_prev, u64::MAX)?)
        .await?;
    founder.sync().await?;
    let mut input = sample_input();
    input.summary = "base note".to_owned();
    founder.remember(input).await?;
    // The checkpoint the reader restores from.
    founder.sync().await?;
    // A tail: an honest edit and a second planted op below its parent.
    let mut input = sample_input();
    input.summary = "tail note".to_owned();
    founder.remember(input).await?;
    founder
        .oplog
        .append(TEAM, &planted(&attacker, &mut attacker_prev, 3)?)
        .await?;

    let reader = store_over(Arc::clone(&bucket), [24_u8; 32])?;
    let (members, baseline) = reader.read_and_filter().await?;
    let key = reader.key_for_epoch(reader.current_epoch())?;
    let checkpoint = load_latest_snapshot(reader.blob.as_ref(), &key, TEAM)
        .await?
        .ok_or("a checkpoint must exist")?;
    let outcome = reader
        .sync_incremental(&checkpoint, members, baseline, IndexApply::Monotonic)
        .await?;
    assert!(
        matches!(outcome, IncrementalOutcome::Incremental(_)),
        "the checkpoint, keyed by an effective tip, restores incrementally"
    );

    let rebuilt = store_over(Arc::clone(&bucket), [25_u8; 32])?;
    let (members, baseline) = rebuilt.read_and_filter().await?;
    rebuilt.replay_full(members, baseline).await?;
    let records = |store: &MemoryStore| -> Result<BTreeMap<NoteId, (u64, String)>, MemError> {
        Ok(store
            .index
            .all_records()?
            .into_iter()
            .map(|record| (record.note_id, (record.lamport, record.object_key)))
            .collect())
    };
    assert_eq!(
        records(&reader)?,
        records(&rebuilt)?,
        "incremental and full paths give every note the same effective value"
    );
    Ok(())
}

#[tokio::test]
async fn a_checkpoint_keyed_above_the_effective_tip_is_not_restored() -> TestResult {
    // A build whose clock an op at u64::MAX had saturated wrote its checkpoint
    // at that key. Ordered by key it stays the newest for ever; restoring it
    // makes every sync decode (and embed) every note again.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    // An index that keeps vectors, as a model build's does, so the honest
    // checkpoint carries them: a lexical index keeps none.
    let writer = store_with_embedder(
        Arc::clone(&bucket),
        SOLO_SEED,
        Arc::new(CountingEmbedder::new()),
    )?;
    for i in 0..3 {
        let mut input = sample_input();
        input.summary = format!("checkpointed note {i}");
        writer.remember(input).await?;
    }
    writer.sync().await?;
    let key = writer.key_for_epoch(writer.current_epoch())?;
    let good = load_latest_snapshot(writer.blob.as_ref(), &key, TEAM)
        .await?
        .ok_or("the writer checkpointed")?;
    let stuck = IndexSnapshot {
        last_lamport: u64::MAX,
        records: Vec::new(),
        ..good
    };
    save_snapshot(bucket.as_ref(), &key, &stuck).await?;

    let embedder = Arc::new(CountingEmbedder::new());
    let reader = store_with_embedder(Arc::clone(&bucket), [26_u8; 32], embedder.clone())?;
    reader.sync().await?;
    assert_eq!(
        embedder.texts(),
        0,
        "the reader restores the checkpoint at its effective tip, vectors included"
    );
    Ok(())
}

#[test]
fn adopting_a_recorded_tip_of_the_op_already_held_changes_nothing() {
    // An older build recorded the SIGNED value of its last op in the writer
    // tip file. After a sync computed that op's effective value, the recorded
    // one must not raise the clock: at u64::MAX every later mint would fail.
    let head = content_hash(b"head op");
    let mut clock = OpClock {
        lamport_tip: 40,
        seen_tops: std::collections::HashMap::new(),
        generation: 0,
        counted: (40, head),
        my_last_lamport: 30,
        my_last_hash: head,
        reclaimed: std::collections::HashSet::new(),
    };
    crate::store::adopt_tip(
        &mut clock,
        SharedTip {
            lamport: u64::MAX,
            tip_hash: head,
        },
    );
    assert_eq!(
        (clock.lamport_tip, clock.my_last_lamport, clock.my_last_hash),
        (40, 30, head)
    );
}

/// The accepted cost of bounding effective values by each author's own chain
/// (review issue 1): a member who signs ops exactly `MAX_LAMPORT_GAP` above
/// their own parents raises the team clock by that much per op without any
/// of them being an outlier. Honest writers then climb at most that much per
/// op of their own, so a later honest edit can rank below an earlier one its
/// writer had seen. `reconcile` names the member's ops, and no honest op.
#[tokio::test]
async fn a_member_raising_the_clock_by_the_gap_is_named_and_honest_edits_rank_by_their_own_ops()
-> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = team_with(&bucket, &[MEMBER_SEED, ATTACKER_SEED]).await?;
    let member = store_over(Arc::clone(&bucket), MEMBER_SEED)?;

    // Honest history: the founder ends with more ops of its own than the member.
    let mut input = sample_input();
    input.summary = "the shared note".to_owned();
    let shared = founder.remember(input).await?;
    member.sync().await?;
    member.remember(sample_input()).await?;
    founder.sync().await?;
    for n in 0..3 {
        let mut input = sample_input();
        input.summary = format!("founder note {n}");
        founder.remember(input).await?;
    }

    // The member raises the clock: ten ops, each exactly the gap above its parent.
    let attacker = signer_of(ATTACKER_SEED)?;
    let mut prev = GENESIS_PREV;
    let mut raised = Vec::new();
    for n in 1..=10 {
        let op = planted(&attacker, &mut prev, n * MAX_LAMPORT_GAP)?;
        founder.oplog.append(TEAM, &op).await?;
        raised.push(op);
    }

    // The founder edits the shared note; the member sees that edit and edits
    // it again afterwards.
    founder.sync().await?;
    let mut first = sample_input();
    first.summary = "the founder's earlier edit".to_owned();
    founder.edit(shared, first).await?;
    member.sync().await?;
    assert_eq!(
        member.get(shared).await?.summary,
        "the founder's earlier edit",
        "the member saw the founder's edit before writing its own"
    );
    let mut second = sample_input();
    second.summary = "the member's later edit".to_owned();
    member.edit(shared, second).await?;

    // The documented outcome: each honest edit climbed at most the gap above
    // its own writer's previous op, and the founder had written more, so the
    // earlier edit wins on every reader.
    for reader in [&founder, &member] {
        reader.sync().await?;
        assert_eq!(
            reader.get(shared).await?.summary,
            "the founder's earlier edit",
            "after a member raised the clock, honest edits rank by their writers' own ops"
        );
    }

    let report = founder.reconcile().await?;
    assert!(report.ok, "nothing here fails the audit");
    assert!(
        report.lamport_outliers.is_empty(),
        "every op signed its effective value: the jump is invisible to lamport_outliers"
    );
    let named: BTreeSet<[u8; 32]> = report
        .lamport_jumps
        .iter()
        .map(|jump| *jump.op_hash.as_bytes())
        .collect();
    assert!(
        report
            .lamport_jumps
            .iter()
            .all(|jump| jump.author == attacker.author_ss58()),
        "no honest op is named: {:?}",
        report.lamport_jumps
    );
    let top = raised.last().ok_or("the member wrote")?;
    assert!(
        named.contains(top.hash().as_bytes()),
        "the member's top op is named"
    );
    assert!(
        named.len() >= raised.len() - 1,
        "every one of the member's ops above the honest ops is named: {} of {}",
        named.len(),
        raised.len()
    );
    Ok(())
}

const SECOND_KEY_SEED: [u8; 32] = [27_u8; 32];

/// The founder's team with the attacker (and `with`) as members, where the
/// attacker raised the clock with `steps` ops, each exactly the gap above
/// its parent, and the key of `SECOND_KEY_SEED` climbed its own chain to the
/// same top the same way. Returns the founder and the attacker's ops.
async fn raise_with_a_second_key(
    second_is_member: bool,
    steps: u64,
) -> Result<(MemoryStore, Vec<Op>), Box<dyn std::error::Error>> {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let members: &[[u8; 32]] = if second_is_member {
        &[ATTACKER_SEED, SECOND_KEY_SEED]
    } else {
        &[ATTACKER_SEED]
    };
    let founder = team_with(&bucket, members).await?;
    founder.remember(sample_input()).await?;
    let mut raised = Vec::new();
    for (seed, keep) in [(ATTACKER_SEED, true), (SECOND_KEY_SEED, false)] {
        let signer = signer_of(seed)?;
        let mut prev = GENESIS_PREV;
        for n in 1..=steps {
            let op = planted(&signer, &mut prev, n * MAX_LAMPORT_GAP)?;
            founder.oplog.append(TEAM, &op).await?;
            if keep {
                raised.push(op);
            }
        }
    }
    Ok((founder, raised))
}

/// `lamport_jumps` excuses an op that some other author's op reached, and
/// only members' ops count for that: a key the team never admitted, whose
/// ops no member converges, cannot hide a member's raise by climbing to it.
#[tokio::test]
async fn a_key_outside_the_team_cannot_hide_a_members_raise() -> TestResult {
    let (founder, raised) = raise_with_a_second_key(false, 10).await?;
    let report = founder.reconcile().await?;
    let named: BTreeSet<[u8; 32]> = report
        .lamport_jumps
        .iter()
        .map(|jump| *jump.op_hash.as_bytes())
        .collect();
    assert!(
        raised
            .iter()
            .skip(1)
            .all(|op| named.contains(op.hash().as_bytes())),
        "every raising op above the first is named: {:?}",
        report.lamport_jumps
    );
    Ok(())
}

/// The documented limit (a best-effort hint, not proof): a second MEMBER
/// whose ops reach the same values hides the raise, and is not named either,
/// because without a signed record of what each writer had seen, a value
/// some other member reached looks followed.
#[tokio::test]
async fn a_second_member_reaching_the_same_top_hides_the_raise() -> TestResult {
    let (founder, _) = raise_with_a_second_key(true, 10).await?;
    let report = founder.reconcile().await?;
    assert!(
        report.lamport_jumps.is_empty(),
        "two colluding members excuse each other: {:?}",
        report.lamport_jumps
    );
    Ok(())
}

/// The documented limit the operator meets most: after a raise, honest
/// writers keep writing, each op up to the gap above their last, and once
/// their ops reach the raised value they excuse it. Normal use erases the
/// evidence, so an empty list says nothing about what happened before.
#[tokio::test]
async fn honest_writes_that_catch_up_hide_an_earlier_raise() -> TestResult {
    let (founder, raised) = raise_with_a_second_key(false, 3).await?;
    let report = founder.reconcile().await?;
    assert!(
        !report.lamport_jumps.is_empty(),
        "the raise is named right after it"
    );
    let top = raised.last().ok_or("the member wrote")?.lamport;
    founder.sync().await?;
    let mut written = 0;
    loop {
        let mut input = sample_input();
        input.summary = format!("catching up {written}");
        let id = founder.remember(input).await?;
        written += 1;
        if last_lamport_of(&founder, id).await? > top {
            break;
        }
        assert!(written < 10, "the founder's ops climb the gap each");
    }
    let report = founder.reconcile().await?;
    assert!(
        report.lamport_jumps.is_empty(),
        "honest ops at the raised value excuse the raise: {:?}",
        report.lamport_jumps
    );
    Ok(())
}

/// The member writes op X close above the founder's ops; the founder sees X
/// and writes Y one above it. Then the member takes X out of the view.
/// Forked away, X is still a verified op the founder could have followed, so
/// Y is not named. Deleted, X is gone and Y is named, with the founder as
/// author: the documented reason a listed author is a suspect, not proof.
#[tokio::test]
async fn an_honest_op_that_followed_a_forked_away_op_is_not_named() -> TestResult {
    for delete in [false, true] {
        let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let founder = team_with(&bucket, &[ATTACKER_SEED]).await?;
        founder.remember(sample_input()).await?;
        let attacker = signer_of(ATTACKER_SEED)?;
        let (view, _) = founder.read_and_filter().await?;
        let mut prev = GENESIS_PREV;
        let followed = planted(&attacker, &mut prev, view.effective_tip() + 1000)?;
        founder.oplog.append(TEAM, &followed).await?;
        founder.sync().await?;
        let mut input = sample_input();
        input.summary = "written after seeing the member's op".to_owned();
        let after = founder.remember(input).await?;
        assert_eq!(
            last_lamport_of(&founder, after).await?,
            followed.lamport + 1,
            "the founder's op follows the member's"
        );

        if delete {
            let key = format!(
                "{TEAM}/_oplog/{:020}_{}_{}",
                followed.lamport,
                followed.op_id,
                followed.author_key.to_hex()
            );
            bucket.delete(&key).await?;
        } else {
            let mut prev = GENESIS_PREV;
            for lamport in [1, 2, 3] {
                founder
                    .oplog
                    .append(TEAM, &planted(&attacker, &mut prev, lamport)?)
                    .await?;
            }
        }

        let report = founder.reconcile().await?;
        let framed = report
            .lamport_jumps
            .iter()
            .any(|jump| jump.author == founder.author);
        if delete {
            assert!(
                framed,
                "framing by deletion remains: {:?}",
                report.lamport_jumps
            );
        } else {
            assert!(
                report
                    .quarantined_authors
                    .iter()
                    .any(|entry| entry.author == attacker.author_ss58()),
                "the member's op is a fork loser"
            );
            assert!(
                !framed,
                "the founder followed a verified op: {:?}",
                report.lamport_jumps
            );
        }
    }
    Ok(())
}

/// Where an older build left the op it wrote: the writer tip entry's
/// committed op, its pending op (not yet in the bucket), or only the
/// published head.
#[derive(Clone, Copy, Debug)]
enum Recorded {
    Committed,
    Pending,
    Head,
}

/// An older build on this machine, after this process's last look, wrote an
/// edit of `note_id` chained to this author's head, signed at `signed(parent's
/// effective value)` (`u64::MAX` when its clock was stuck), and left it as
/// `recorded` says. Returns the old build's op.
async fn older_build_tip_after(
    store: &MemoryStore,
    lock: &WriterLock,
    note_id: NoteId,
    signed: impl Fn(u64) -> u64,
    recorded: Recorded,
) -> Result<Op, Box<dyn std::error::Error>> {
    let honest = signer_of(SOLO_SEED)?;
    let (view, _) = store.read_and_filter().await?;
    let (head, head_eff) = view
        .iter_effective()
        .filter(|(op, _)| op.author == store.author)
        .last()
        .map(|(op, eff)| (op.clone(), eff))
        .ok_or("this author has a head")?;
    let mut prev = head.hash();
    let older = chained(
        &honest,
        &mut prev,
        signed(head_eff),
        OpKind::Edit,
        note_id,
        head.object_key.clone(),
        head.cid,
    );
    let older_tip = SharedTip {
        lamport: older.lamport,
        tip_hash: older.hash(),
    };
    let entry = match recorded {
        Recorded::Committed => {
            store.oplog.append(TEAM, &older).await?;
            crate::oplog::AuthorTip {
                committed: older_tip,
                committed_op_id: Some(older.op_id),
                pending: None,
            }
        }
        Recorded::Pending => crate::oplog::AuthorTip {
            committed: SharedTip {
                lamport: head.lamport,
                tip_hash: head.hash(),
            },
            committed_op_id: Some(head.op_id),
            pending: Some(older.clone()),
        },
        Recorded::Head => {
            store.oplog.append(TEAM, &older).await?;
            crate::oplog::publish_head(
                &store.blob,
                TEAM,
                &crate::HeadPointer::create_signed(&honest, TEAM, older.lamport, older.hash()),
            )
            .await?;
            return Ok(older);
        }
    };
    let guard = lock.acquire().await?.ok_or("the lock is free")?;
    guard.record(honest.verifying_key(), entry, &[]).await?;
    Ok(older)
}

/// The signed and effective values of this author's ops after `after`, in
/// order.
async fn own_values_after(store: &MemoryStore, after: &Op) -> Result<Vec<(u64, u64)>, MemError> {
    let (view, _) = store.read_and_filter().await?;
    Ok(view
        .iter_effective()
        .filter(|(op, _)| op.author == store.author)
        .skip_while(|(op, _)| op.hash() != after.hash())
        .skip(1)
        .map(|(op, eff)| (op.lamport, eff))
        .collect())
}

/// A writer tip naming another op than the held head carries the value that
/// op signed. Adopted as is, a value an older build signed past its chain
/// raises the clock: to `u64::MAX` every later mint fails, and part of the
/// way every mint jumps the team clock by the gap. Whether the value comes
/// from a tip entry, a pending op this write completes or the published head,
/// and whether this process synced before the older build wrote or never did.
#[tokio::test]
async fn an_adopted_tip_never_raises_the_clock_past_its_chain() -> TestResult {
    type SignedAbove = fn(u64) -> u64;
    let cases: [(&str, SignedAbove); 2] = [
        ("stuck at u64::MAX", |_| u64::MAX),
        ("pushed three gaps above its parent", |parent| {
            parent + 3 * MAX_LAMPORT_GAP
        }),
    ];
    let shapes = [
        (Recorded::Committed, false),
        (Recorded::Committed, true),
        (Recorded::Pending, false),
        (Recorded::Pending, true),
        // Only a process with no usable tip entry reads the head.
        (Recorded::Head, true),
    ];
    for (case, signed) in cases {
        for (recorded, fresh) in shapes {
            let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
            let (lock, _dir) = super::serialization::writer_lock_in_temp()?;
            let first = store_over(Arc::clone(&bucket), SOLO_SEED)?
                .with_writer_lock(Some(Arc::clone(&lock)));
            let note_id = first.remember(sample_input()).await?;
            first.sync().await?;
            let older = older_build_tip_after(&first, &lock, note_id, signed, recorded).await?;
            let (other_lock, _other_dir) = super::serialization::writer_lock_in_temp()?;
            let writer_lock = match recorded {
                Recorded::Head => other_lock,
                Recorded::Committed | Recorded::Pending => Arc::clone(&lock),
            };
            let writer = if fresh {
                store_over(Arc::clone(&bucket), SOLO_SEED)?.with_writer_lock(Some(writer_lock))
            } else {
                first
            };
            let case = format!("{case}, {recorded:?}, fresh {fresh}");

            // A fresh process does not know the note yet, so every case
            // writes new notes: what matters is the value each op signs.
            for n in 0..3 {
                let mut input = sample_input();
                input.summary = format!("note {n} after the older build");
                writer
                    .remember(input)
                    .await
                    .map_err(|err| format!("{case}: write {n} failed: {err}"))?;
            }

            let values = own_values_after(&writer, &older).await?;
            let (view, _) = writer.read_and_filter().await?;
            let older_eff = view
                .iter_effective()
                .find(|(op, _)| op.hash() == older.hash())
                .map(|(_, eff)| eff)
                .ok_or("the older build's op converges")?;
            assert_eq!(
                values,
                vec![
                    (older_eff + 1, older_eff + 1),
                    (older_eff + 2, older_eff + 2),
                    (older_eff + 3, older_eff + 3)
                ],
                "{case}: each op signs its effective value, one above the last"
            );
        }
    }
    Ok(())
}

/// A member raises the clock, a long-running process syncs it in, and the
/// founder removes the member. That process's next sync drops what only the
/// removed member's ops put in its clock, so its next op orders next to its
/// teammates' again rather than stepping by the gap until it reaches the
/// raised value.
#[tokio::test]
async fn removing_the_member_who_raised_the_clock_lowers_a_running_process() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = team_with(&bucket, &[MEMBER_SEED, ATTACKER_SEED]).await?;
    let running = store_over(Arc::clone(&bucket), MEMBER_SEED)?;
    founder.remember(sample_input()).await?;
    running.sync().await?;
    running.remember(sample_input()).await?;

    let attacker = signer_of(ATTACKER_SEED)?;
    let mut prev = GENESIS_PREV;
    for n in 1..=10 {
        founder
            .oplog
            .append(TEAM, &planted(&attacker, &mut prev, n * MAX_LAMPORT_GAP)?)
            .await?;
    }
    running.sync().await?;

    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            running.author.clone(),
        ]))
        .await?;
    running.sync().await?;
    let (view, _) = founder.read_and_filter().await?;
    let view_tip = view.effective_tip();

    let mut input = sample_input();
    input.summary = "written after the removal".to_owned();
    let written = running.remember(input).await?;
    let (view, _) = founder.read_and_filter().await?;
    let written_eff = view
        .iter_effective()
        .find(|(op, _)| op.note_id == written)
        .map(|(_, eff)| eff)
        .ok_or("the write converges")?;
    assert!(
        written_eff <= view_tip + 1,
        "the running process minted {written_eff}, more than one above the members' tip {view_tip}"
    );
    Ok(())
}

/// The lock-free value the taste view keys its cache on must move whenever
/// the clock does, also when a sync lowers the tip: a mirror of the highest
/// tip ever seen would stand still until the tip climbed back past it, and a
/// view built before a write would be served after it.
#[tokio::test]
async fn the_clock_mirror_moves_when_a_sync_lowers_the_tip() -> TestResult {
    let store = store_over(Arc::new(MemoryBlobStore::default()), SOLO_SEED)?;
    let mut seen = Vec::new();
    for tip in [10, 3, 4] {
        let mut clock = store.writer.lock().await;
        clock.lamport_tip = tip;
        store.observe_lamport(&mut clock);
        drop(clock);
        seen.push(store.lamport_seen.load(Ordering::Acquire));
    }
    assert!(
        seen.windows(2).all(|pair| pair[0] < pair[1]),
        "every move of the clock moves the mirror: {seen:?}"
    );
    Ok(())
}

/// Which install each sync pass takes. The monotonic fallback over a complete
/// view keeps this author's notes above its view tip (`IndexApply::Lagging`),
/// unless this author's chain is quarantined; the other cases are unchanged.
#[test]
fn the_monotonic_fallback_keeps_own_notes_the_view_lacks() {
    let stamp = OwnWriteStamp {
        hash: GENESIS_PREV,
        lamport: 0,
    };
    let cases = [
        (
            OwnView::Complete {
                my_view_tip: Some(7),
            },
            InstallMode::Monotonic,
            IndexApply::Lagging { my_view_tip: 7 },
        ),
        (
            OwnView::Complete { my_view_tip: None },
            InstallMode::Monotonic,
            IndexApply::Monotonic,
        ),
        (
            OwnView::Complete {
                my_view_tip: Some(7),
            },
            InstallMode::Authoritative,
            IndexApply::Authoritative(stamp),
        ),
        (
            OwnView::Lagging { my_view_tip: 3 },
            InstallMode::Monotonic,
            IndexApply::Lagging { my_view_tip: 3 },
        ),
        (
            OwnView::Lagging { my_view_tip: 3 },
            InstallMode::Authoritative,
            IndexApply::Lagging { my_view_tip: 3 },
        ),
    ];
    for (own_view, mode, expected) in cases {
        assert_eq!(
            index_apply(own_view, mode, stamp),
            expected,
            "{own_view:?} in {mode:?}"
        );
    }
}

/// A write that lands after a sync's read, at or below that sync's `retain`
/// baseline (right after a member raised the clock, or on the sync that
/// lowered it), must survive the monotonic fallback's install, which has no
/// stamp check to retry on it.
#[tokio::test]
async fn an_own_write_below_the_baseline_survives_the_monotonic_fallback() -> TestResult {
    let store = store_over(Arc::new(MemoryBlobStore::default()), SOLO_SEED)?;
    store.remember(sample_input()).await?;
    store.sync().await?;
    let (view, _) = store.read_and_filter().await?;
    let my_view_tip = view
        .iter_effective()
        .filter(|(op, _)| op.author == store.author)
        .map(|(_, eff)| eff)
        .max()
        .ok_or("this author has an op in the view")?;

    let mut input = sample_input();
    input.summary = "landed after the read".to_owned();
    let racing = store.remember(input).await?;
    let racing_lamport = last_lamport_of(&store, racing).await?;

    let apply = index_apply(
        OwnView::Complete {
            my_view_tip: Some(my_view_tip),
        },
        InstallMode::Monotonic,
        OwnWriteStamp {
            hash: GENESIS_PREV,
            lamport: 0,
        },
    );
    store
        .rebuild_full(view, racing_lamport + 1, apply)
        .await?
        .ok_or("a monotonic install always applies")?;
    assert!(
        store
            .index
            .all_records()?
            .iter()
            .any(|record| record.note_id == racing),
        "the acknowledged write stays indexed"
    );
    Ok(())
}

/// A bucket whose op-log LIST leaves out the ops of the author whose key hex
/// `hidden` holds, as a listing served by a lagging replica can.
struct HidingBucket {
    inner: MemoryBlobStore,
    hidden: Mutex<Option<String>>,
}

#[async_trait::async_trait]
impl BlobStore for HidingBucket {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let mut keys = self.inner.list(prefix).await?;
        let hidden = self
            .hidden
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hidden) = hidden
            && prefix.contains("/_oplog/")
        {
            keys.retain(|key| !key.ends_with(&hidden));
        }
        Ok(keys)
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// Two processes of one identity that share no writer tip file: the second
/// learns where the chain is only from the published head. When the head is
/// one op ahead of what it holds and the bucket's listing lags, the head's
/// op id lets it fetch that op by its key and check its value, so the write
/// goes through instead of failing until the listing catches up.
#[tokio::test]
async fn a_head_one_op_ahead_is_adopted_while_the_listing_lags() -> TestResult {
    let hiding = Arc::new(HidingBucket {
        inner: MemoryBlobStore::default(),
        hidden: Mutex::new(None),
    });
    let bucket: Arc<dyn BlobStore> = Arc::clone(&hiding) as Arc<dyn BlobStore>;
    let (first_lock, _first_dir) = super::serialization::writer_lock_in_temp()?;
    let (second_lock, _second_dir) = super::serialization::writer_lock_in_temp()?;
    let first = store_over(Arc::clone(&bucket), SOLO_SEED)?.with_writer_lock(Some(first_lock));
    let second = store_over(Arc::clone(&bucket), SOLO_SEED)?.with_writer_lock(Some(second_lock));
    first.remember(sample_input()).await?;
    second.sync().await?;
    let mut input = sample_input();
    input.summary = "one op ahead".to_owned();
    first.remember(input).await?;

    *hiding.hidden.lock().unwrap_or_else(PoisonError::into_inner) = Some(String::new());
    let mut input = sample_input();
    input.summary = "written while the listing lags".to_owned();
    let written = second.remember(input).await;
    *hiding.hidden.lock().unwrap_or_else(PoisonError::into_inner) = None;
    let written = written?;

    let ops = first.oplog.read_all(TEAM).await?;
    assert_eq!(ops.len(), 3, "one chain of three ops");
    assert!(
        ops.iter().any(|op| op.note_id == written),
        "the write chained to the head"
    );
    Ok(())
}

/// What a sync no longer counts is only what a removed member put in the
/// clock: a current member's op that one listing leaves out still holds it
/// up, so the next op still orders after everything this process has seen.
#[tokio::test]
async fn a_members_op_a_listing_leaves_out_still_holds_the_clock() -> TestResult {
    let hiding = Arc::new(HidingBucket {
        inner: MemoryBlobStore::default(),
        hidden: Mutex::new(None),
    });
    let bucket: Arc<dyn BlobStore> = Arc::clone(&hiding) as Arc<dyn BlobStore>;
    let founder = team_with(&bucket, &[MEMBER_SEED]).await?;
    let member = store_over(Arc::clone(&bucket), MEMBER_SEED)?;
    founder.remember(sample_input()).await?;
    member.sync().await?;
    for n in 0..5 {
        let mut input = sample_input();
        input.summary = format!("member note {n}");
        member.remember(input).await?;
    }
    founder.sync().await?;
    let (view, _) = founder.read_and_filter().await?;
    let seen = view.effective_tip();

    *hiding.hidden.lock().unwrap_or_else(PoisonError::into_inner) = Some(format!(
        "_{}",
        signer_of(MEMBER_SEED)?.verifying_key().to_hex()
    ));
    founder.sync().await?;
    let mut input = sample_input();
    input.summary = "written while the listing lags".to_owned();
    let written = founder.remember(input).await?;
    *hiding.hidden.lock().unwrap_or_else(PoisonError::into_inner) = None;

    let written_lamport = last_lamport_of(&founder, written).await?;
    assert!(
        written_lamport > seen,
        "the founder had seen {seen} and minted {written_lamport}"
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// For every op an honest writer of any version mints, the effective value
    /// is the signed value, so an honest log orders exactly as it did when
    /// readers ordered by the signed value. Simulates the older mint
    /// (`max(seen) + 1`, unclamped): authors that see only part of the log,
    /// stay offline for long stretches, and join late; and writes whose append
    /// failed, either left pending and completed by the author's next write
    /// (the op lands then, at the value it was minted with) or reclaimed (the
    /// op never lands, the clock does not move, and the next write re-mints on
    /// the same parent). At most 80 ops, so no step nears 2^24: the boundary
    /// itself is `verified.rs`'s offline-author and new-member tests.
    #[test]
    fn honest_histories_keep_every_signed_value(
        steps in proptest::collection::vec((0_usize..4, 0_u8..4), 1..80),
    ) {
        let signers: Vec<Sr25519Signer> = (0..4_u8)
            .map(|i| signer_of([40 + i; 32]))
            .collect::<Result<_, _>>()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        // How much of the log each author has synced: an author that never
        // syncs is offline, and the last two join only at their first write,
        // which syncs the whole log first.
        let mut log: Vec<Op> = Vec::new();
        let mut synced: Vec<usize> = vec![0; 4];
        let mut heads: Vec<Blake3Hash> = vec![GENESIS_PREV; 4];
        let mut pending: Vec<Option<Op>> = vec![None; 4];
        let mut joined = [true, true, false, false];
        for (author, action) in steps {
            // The next write completes a pending op first, at its minted value.
            if let Some(op) = pending[author].take() {
                log.push(op);
            }
            if action == 1 || !joined[author] {
                joined[author] = true;
                synced[author] = log.len();
            }
            let me = signers[author].author_ss58();
            let tip = log
                .iter()
                .take(synced[author])
                .chain(log.iter().filter(|op| op.author == me))
                .map(|op| op.lamport)
                .max()
                .unwrap_or(0);
            let scope = Scope { team: TEAM.to_owned(), repo: RepoScope::Global };
            let note_id = NoteId::new();
            let key = object_key(&scope, note_id, Ulid::new())
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let mut prev = heads[author];
            let op = chained(
                &signers[author],
                &mut prev,
                tip + 1,
                OpKind::Remember,
                note_id,
                key,
                content_hash(b"honest"),
            );
            match action {
                // Reclaimed: the op never lands and the head stays put.
                3 => {}
                // Left pending: the head moves on (the next write chains to
                // it), and the op lands when that write completes it.
                2 => {
                    heads[author] = prev;
                    pending[author] = Some(op);
                }
                _ => {
                    heads[author] = prev;
                    log.push(op);
                }
            }
        }
        let view = VerifiedOps::from_verified(log);
        for (op, eff) in view.iter_effective() {
            prop_assert_eq!(op.lamport, eff);
        }
        prop_assert!(crate::oplog::lamport_outliers(&view).is_empty());
        prop_assert!(crate::oplog::lamport_jumps(&view, &[]).is_empty());
    }
}
