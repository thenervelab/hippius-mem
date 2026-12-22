use super::*;

#[tokio::test]
async fn edit_updates_note_body() -> TestResult {
    let store = test_store()?;
    let id = store.remember(sample_input()).await?;
    let original = store.get(id).await?;

    store
        .edit(
            id,
            RememberInput {
                force: true,
                note_type: NoteType::Decision,
                repo: RepoScope::Global,
                tags: BTreeSet::from(["edited".to_string()]),
                summary: "edited summary line".to_string(),
                body: "the rewritten body".to_string(),
            },
        )
        .await?;

    let edited = store.get(id).await?;
    assert_eq!(edited.id, id, "edit keeps the same id");
    assert_eq!(edited.body, "the rewritten body");
    assert_eq!(edited.summary, "edited summary line");
    assert_eq!(edited.note_type, NoteType::Decision);
    assert_eq!(
        edited.created.as_millis(),
        original.created.as_millis(),
        "created is preserved across an edit"
    );
    assert!(
        edited.updated.as_millis() >= original.updated.as_millis(),
        "updated does not move backwards"
    );

    // The op-log records the edit as an Edit op after the Remember.
    let history = store.history(id).await?;
    assert_eq!(history.entries.len(), 2, "one Remember + one Edit");
    assert_eq!(history.entries[0].kind, OpKindLabel::Remember);
    assert_eq!(history.entries[1].kind, OpKindLabel::Edit);
    Ok(())
}

#[tokio::test]
async fn edit_preserves_scope_even_when_input_carries_a_different_repo() -> TestResult {
    // A note's repo is fixed at `remember`; an edit changes content, not
    // location, even when the caller passes a different `repo`. This keeps every
    // version of a note under ONE `{team}/{repo}/{mem_id}/` prefix — the
    // invariant `redact`'s prefix-scoped scrub relies on to reach all
    // ciphertext. Without it, this very edit (input repo Global vs the note's
    // `thebrain`) would strand version 2 under `/global/`, out of the scrub's
    // reach.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(bucket.clone(), SOLO_SEED)?;
    // `sample_input` lives under repo "thebrain".
    let id = store.remember(sample_input()).await?;
    store
        .edit(
            id,
            RememberInput {
                force: true,
                note_type: NoteType::Decision,
                repo: RepoScope::Global,
                tags: BTreeSet::new(),
                summary: "edited under a different input repo".to_string(),
                body: "body".to_string(),
            },
        )
        .await?;

    assert_eq!(
        store.get(id).await?.scope.repo,
        RepoScope::Repo("thebrain".to_string()),
        "edit must not relocate the note to the input's repo",
    );
    assert_eq!(
        bucket.list(&format!("{TEAM}/thebrain/{id}/")).await?.len(),
        2,
        "both versions must live under the note's original prefix",
    );
    assert!(
        bucket
            .list(&format!("{TEAM}/global/{id}/"))
            .await?
            .is_empty(),
        "no version may be stranded under the input's repo",
    );
    Ok(())
}

#[tokio::test]
async fn edit_unknown_id_is_not_found() -> TestResult {
    let store = test_store()?;
    match store
        .edit(
            NoteId::new(),
            RememberInput {
                force: true,
                note_type: NoteType::Decision,
                repo: RepoScope::Global,
                tags: BTreeSet::new(),
                summary: "x".to_string(),
                body: "y".to_string(),
            },
        )
        .await
    {
        Err(MemError::NotFound { .. }) => Ok(()),
        Err(other) => Err(format!("expected NotFound, got {other:?}").into()),
        Ok(()) => Err("editing an unknown note unexpectedly succeeded".into()),
    }
}

#[tokio::test]
async fn each_write_version_lands_at_a_distinct_key() -> TestResult {
    // H2 regression: every remember/edit writes its ciphertext under a
    // globally-unique object key (the writing op's ULID). Two writes — even
    // racing edits on two machines that both hold the same prior version —
    // can therefore never derive the same key and overwrite each other's
    // blob, losing the convergence winner's body. One remember + two edits
    // must leave THREE distinct version blobs coexisting in the bucket.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(bucket.clone(), SOLO_SEED)?;
    let id = store.remember(sample_input()).await?;
    for body in ["second body", "third body"] {
        store
            .edit(
                id,
                RememberInput {
                    force: true,
                    note_type: NoteType::Decision,
                    repo: RepoScope::Repo("thebrain".to_string()),
                    tags: BTreeSet::new(),
                    summary: format!("summary for {body}"),
                    body: body.to_string(),
                },
            )
            .await?;
    }

    // The note's three version blobs live under this prefix; the op-log and
    // anchor records sit under sibling `_oplog/` / `_anchors/` prefixes, so a
    // prefixed list returns exactly the version blobs.
    let prefix = format!("{TEAM}/thebrain/{id}/");
    let version_keys = bucket.list(&prefix).await?;
    assert_eq!(
        version_keys.len(),
        3,
        "one remember + two edits must leave three distinct version blobs, got {version_keys:?}",
    );
    // The latest edit is the live body, and it is still readable (its key was
    // not clobbered).
    assert_eq!(store.get(id).await?.body, "third body");
    Ok(())
}

#[tokio::test]
async fn concurrent_edits_from_same_base_do_not_overwrite() -> TestResult {
    // H2 (discriminating): two machines edit the SAME note from the SAME synced
    // base. The old rev-counter scheme made both derive the next revision from
    // their identical view — the SAME key — so the second edit's `put`
    // overwrote the first's ciphertext, and the convergence winner could then
    // name a key holding the LOSER's bytes (get's integrity gate rejects it).
    // Keying each version by its op's ULID gives the two edits distinct keys,
    // so both blobs coexist and the winner stays readable. This test fails on
    // the old rev-counter code (only two version blobs; get may fail) and
    // passes on the ULID-key fix.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let a = store_over(bucket.clone(), SOLO_SEED)?;
    let b = store_over(bucket.clone(), [71_u8; 32])?;

    // A creates the note (repo Global so every version shares one prefix); B
    // syncs so it holds the SAME base version A does.
    let base = RememberInput {
        force: true,
        note_type: NoteType::Reference,
        repo: RepoScope::Global,
        tags: BTreeSet::new(),
        summary: "shared base summary".to_string(),
        body: "base body".to_string(),
    };
    let id = a.remember(base).await?;
    b.sync().await?;

    // Both edit from that shared base — neither has seen the other's edit.
    let edit = |body: &str| RememberInput {
        force: true,
        note_type: NoteType::Reference,
        repo: RepoScope::Global,
        tags: BTreeSet::new(),
        summary: format!("summary {body}"),
        body: body.to_string(),
    };
    a.edit(id, edit("A body")).await?;
    b.edit(id, edit("B body")).await?;

    // Three distinct version blobs coexist: the original + both edits. The old
    // rev-counter scheme would leave only two (the second edit overwrote the
    // first at the shared ver_2 key).
    let prefix = format!("{TEAM}/global/{id}/");
    let versions = bucket.list(&prefix).await?;
    assert_eq!(
        versions.len(),
        3,
        "remember + two concurrent edits must leave three distinct version blobs, got {versions:?}"
    );

    // The convergence winner is readable on a fresh sync: its op names its own
    // intact blob, not the other edit's, so the integrity gate passes.
    a.sync().await?;
    let body = a.get(id).await?.body;
    assert!(
        body == "A body" || body == "B body",
        "the convergence winner's body must be readable, got {body:?}"
    );
    Ok(())
}

#[tokio::test]
async fn edit_converges() -> TestResult {
    // Two machines share one bucket/op-log. A remembers; B syncs and sees the
    // original. A edits; after B re-syncs, convergence's latest-wins surfaces
    // the edited version on B — the cross-machine edit propagation.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let a = store_over(bucket.clone(), SOLO_SEED)?;
    let b = store_over(bucket.clone(), [71_u8; 32])?;

    let id = a.remember(sample_input()).await?;
    b.sync().await?;
    let original = b.get(id).await?;

    a.edit(
        id,
        RememberInput {
            force: true,
            note_type: NoteType::Gotcha,
            repo: RepoScope::Repo("thebrain".to_string()),
            tags: BTreeSet::new(),
            summary: "select drops the losing branch future".to_string(),
            body: "EDITED: partial state must live in the receiver".to_string(),
        },
    )
    .await?;
    b.sync().await?;

    let edited = b.get(id).await?;
    assert_ne!(
        edited.body, original.body,
        "B sees a different body after the edit syncs"
    );
    assert!(
        edited.body.contains("EDITED"),
        "B sees A's edited body: {}",
        edited.body
    );
    Ok(())
}

#[tokio::test]
async fn get_unknown_id_is_not_found() -> TestResult {
    let store = test_store()?;
    let missing = NoteId::new();
    match store.get(missing).await {
        Err(MemError::NotFound { id }) => assert_eq!(id, missing.to_string()),
        Err(other) => return Err(format!("expected NotFound, got {other:?}").into()),
        Ok(_) => return Err("unknown id unexpectedly resolved".into()),
    }
    Ok(())
}

#[tokio::test]
async fn recall_scope_isolation() -> TestResult {
    let store = test_store()?;
    let topic = "shared retrieval topic about scope".to_string();
    let remember_in = |repo: RepoScope, body: &str| RememberInput {
        force: true,
        note_type: NoteType::Reference,
        repo,
        tags: BTreeSet::new(),
        summary: topic.clone(),
        body: body.to_string(),
    };

    let thebrain = store
        .remember(remember_in(RepoScope::Repo("thebrain".to_string()), "b1"))
        .await?;
    let other = store
        .remember(remember_in(RepoScope::Repo("other".to_string()), "b2"))
        .await?;
    let global = store.remember(remember_in(RepoScope::Global, "b3")).await?;

    let pointers = store
        .recall(RecallInput {
            text: topic,
            repo: RepoScope::Repo("thebrain".to_string()),
            k: 10,
            token_budget: None,
        })?
        .pointers;
    let ids: BTreeSet<NoteId> = pointers.iter().map(|p| p.note_id).collect();

    // A repo:thebrain recall sees thebrain + team-global, never repo:other.
    assert!(ids.contains(&thebrain));
    assert!(ids.contains(&global));
    assert!(!ids.contains(&other));

    // The vault-wide search sees all three.
    let all: BTreeSet<NoteId> = store
        .recall_all_repos("shared retrieval topic about scope", 10)?
        .pointers
        .iter()
        .map(|p| p.note_id)
        .collect();
    assert_eq!(all, BTreeSet::from([thebrain, other, global]));
    Ok(())
}

#[tokio::test]
async fn supersede_demotes_and_tags_the_superseded_note() -> TestResult {
    // Feature 1: a note that supersedes another ranks the superseded one far
    // below its replacement in recall (still returned, tagged), so a rescinded
    // decision cannot rank above the one that replaced it. Relations flow
    // op-log -> converge -> index on `sync`, so this is a converged property,
    // not a local index tweak.
    let store = build_store()?;
    let topic = "retry backoff policy for the uploader".to_string();
    let mk = |body: &str| RememberInput {
        force: true,
        note_type: NoteType::Decision,
        repo: RepoScope::Global,
        tags: BTreeSet::new(),
        summary: topic.clone(),
        body: body.to_string(),
    };
    let old = store.remember(mk("retry three times, no jitter")).await?;
    let new = store.remember(mk("retry with exponential jitter")).await?;

    // `new` supersedes `old`; the relation is source-stamped on `new`. Sync
    // rebuilds the index records with relations from the converged state.
    store.relate(new, old, LinkRel::Supersedes).await?;
    store.sync().await?;

    let pointers = store
        .recall(RecallInput {
            text: topic,
            repo: RepoScope::Global,
            k: 10,
            token_budget: None,
        })?
        .pointers;
    let old_p = pointers
        .iter()
        .find(|p| p.note_id == old)
        .ok_or("the superseded note is still returned (not dropped)")?;
    let new_p = pointers
        .iter()
        .find(|p| p.note_id == new)
        .ok_or("the superseding note is returned")?;
    assert!(
        new_p.score > old_p.score,
        "the superseding note must rank above the superseded one ({} vs {})",
        new_p.score,
        old_p.score
    );
    assert!(
        old_p
            .relations
            .iter()
            .any(|r| r.rel == LinkRel::Supersedes && r.from == new),
        "the superseded note is tagged with its superseder"
    );
    assert!(
        new_p.relations.is_empty(),
        "the superseding note carries no incoming demotion"
    );
    Ok(())
}

/// `link` with `supersedes` demotes the target in the very next recall, with
/// no refresh in between. Regression test: the relation reached the index
/// only on a sync, so the old note stayed first until refresh or restart.
#[tokio::test]
async fn supersede_demotes_without_waiting_for_a_sync() -> TestResult {
    let store = build_store()?;
    let topic = "retry backoff policy for the uploader".to_string();
    let mk = |body: &str| RememberInput {
        force: true,
        note_type: NoteType::Decision,
        repo: RepoScope::Global,
        tags: BTreeSet::new(),
        summary: topic.clone(),
        body: body.to_string(),
    };
    let old = store.remember(mk("retry three times, no jitter")).await?;
    let new = store.remember(mk("retry with exponential jitter")).await?;
    store.relate(new, old, LinkRel::Supersedes).await?;

    let pointers = store
        .recall(RecallInput {
            text: topic,
            repo: RepoScope::Global,
            k: 10,
            token_budget: None,
        })?
        .pointers;
    let score_of = |id| {
        pointers
            .iter()
            .find(|p| p.note_id == id)
            .map(|p| p.score)
            .ok_or("both notes are returned")
    };
    assert!(
        score_of(new)? > score_of(old)?,
        "the superseded note must rank below"
    );
    Ok(())
}

/// Editing a superseding note keeps the relation it carries, so the note it
/// replaced stays demoted in the very next recall. Regression test: the edit
/// indexed the new version without its relations until the next sync.
#[tokio::test]
async fn editing_a_superseding_note_keeps_the_old_one_demoted() -> TestResult {
    let store = build_store()?;
    let topic = "retry backoff policy for the uploader".to_owned();
    let input = |body: &str| RememberInput {
        summary: topic.clone(),
        body: body.to_owned(),
        ..sample_input()
    };
    let old = store
        .remember(input("retry three times, no jitter"))
        .await?;
    let new = store.remember(input("exponential jitter")).await?;
    store.relate(new, old, LinkRel::Supersedes).await?;

    store.edit(new, input("exponential jitter, capped")).await?;

    let recalled = store.recall(RecallInput {
        text: topic.clone(),
        repo: input("").repo,
        k: 10,
        token_budget: None,
    })?;
    let demoted = recalled
        .pointers
        .iter()
        .find(|pointer| pointer.note_id == old)
        .ok_or("the superseded note is still returned")?;
    assert!(
        demoted
            .relations
            .iter()
            .any(|held| held.rel == LinkRel::Supersedes && held.from == new),
        "the superseded note keeps its tag"
    );
    // The two share a summary, so only the demotion sets their scores apart.
    let live = &recalled.pointers[0];
    assert_eq!(live.note_id, new, "the live note ranks first");
    assert!(
        demoted.score < live.score / 2.0,
        "the superseded note stays demoted: {} against {}",
        demoted.score,
        live.score
    );
    Ok(())
}

/// Editing a reinforced note keeps its reinforcers and last use, which is what
/// an immediate sync would restamp.
#[tokio::test]
async fn editing_a_reinforced_note_keeps_its_reinforcement() -> TestResult {
    let store = build_store()?;
    let id = store.remember(sample_input()).await?;
    store.recall(RecallInput {
        text: sample_input().summary,
        repo: sample_input().repo,
        k: 5,
        token_budget: None,
    })?;
    store.get(id).await?;
    store.sync().await?;
    let signals = || -> Result<_, Box<dyn std::error::Error>> {
        let record = store.index.get_record(id)?.ok_or("the note is indexed")?;
        Ok((record.reinforcers, record.last_reinforced))
    };
    let recall_score = || -> Result<f32, Box<dyn std::error::Error>> {
        let found = store.recall(RecallInput {
            text: sample_input().summary,
            repo: sample_input().repo,
            k: 5,
            token_budget: None,
        })?;
        Ok(found.pointers.first().ok_or("the note is recalled")?.score)
    };
    let boosted = recall_score()?;
    let before = signals()?;
    assert_eq!(before.0.len(), 1, "the read reinforced the note");

    let mut input = sample_input();
    input.body.push_str(" Edited.");
    store.edit(id, input).await?;

    assert_eq!(signals()?, before);
    let after = recall_score()?;
    assert!(
        after > boosted * 0.99,
        "recall keeps the boost: {after} after {boosted}"
    );
    store.sync().await?;
    assert_eq!(signals()?, before, "a sync agrees");
    Ok(())
}

#[tokio::test]
async fn related_relation_emits_the_legacy_link_op() -> TestResult {
    // Backward compatibility: a plain `Related` relation still emits the
    // original `Link` op (byte-identical to pre-typed-relation writes, so old
    // signed logs keep verifying), while a typed relation emits `Relate`.
    let store = build_store()?;
    let a = store.remember(sample_input()).await?;
    let b = store.remember(sample_input()).await?;
    store.relate(a, b, LinkRel::Related).await?;
    store.relate(a, b, LinkRel::Supersedes).await?;

    let history = store.history(a).await?;
    let kinds: BTreeSet<&str> = history.entries.iter().map(|e| e.kind.as_str()).collect();
    assert!(
        kinds.contains("Link"),
        "a Related relation emits the legacy Link op"
    );
    assert!(
        kinds.contains("Relate"),
        "a typed relation emits the Relate op"
    );
    Ok(())
}

#[tokio::test]
async fn contradicts_tags_both_notes_without_demoting() -> TestResult {
    // A `Contradicts` relation is mutual and non-demoting: both notes stay
    // rank-equal but are tagged so a reader sees the tension.
    let store = build_store()?;
    let topic = "whether to cache the manifest".to_string();
    let mk = |body: &str| RememberInput {
        force: true,
        note_type: NoteType::Decision,
        repo: RepoScope::Global,
        tags: BTreeSet::new(),
        summary: topic.clone(),
        body: body.to_string(),
    };
    let one = store.remember(mk("cache it")).await?;
    let two = store.remember(mk("never cache it")).await?;
    store.relate(one, two, LinkRel::Contradicts).await?;
    store.sync().await?;

    let pointers = store
        .recall(RecallInput {
            text: topic,
            repo: RepoScope::Global,
            k: 10,
            token_budget: None,
        })?
        .pointers;
    let one_p = pointers.iter().find(|p| p.note_id == one).ok_or("one")?;
    let two_p = pointers.iter().find(|p| p.note_id == two).ok_or("two")?;
    // Mutual tag, both directions present.
    assert!(
        one_p
            .relations
            .iter()
            .any(|r| r.rel == LinkRel::Contradicts && r.from == two),
        "the asserting note is tagged as contradicting its target (mutual)"
    );
    assert!(
        two_p
            .relations
            .iter()
            .any(|r| r.rel == LinkRel::Contradicts && r.from == one),
        "the target is tagged as contradicting the asserting note"
    );
    // No demotion: neither score is knocked down by the 0.2x supersede factor,
    // so the two stay comparable (their small gap is only recency, not a 5x
    // demotion). A demoted note would sit at ~0.2x its peer.
    let (lo, hi) = if one_p.score <= two_p.score {
        (one_p.score, two_p.score)
    } else {
        (two_p.score, one_p.score)
    };
    assert!(
        hi > 0.0 && lo / hi > 0.5,
        "Contradicts must not demote either note (scores stay comparable: {lo} vs {hi})"
    );
    Ok(())
}

#[tokio::test]
async fn stored_blob_is_ciphertext_not_plaintext() -> TestResult {
    let store = test_store()?;
    let input = sample_input();
    // Guard the test's own premise: the marker really is in the body.
    assert!(input.body.contains(BODY_MARKER));
    let id = store.remember(input).await?;

    // Reach past the public API to the raw at-rest object via the store's
    // own index + blob seams (accessible because tests are a child module).
    let located = store
        .index
        .locate(id)?
        .ok_or("note not indexed after remember")?;
    let raw = store.blob.get(&located.object_key).await?;

    let needle = BODY_MARKER.as_bytes();
    let leaked = raw.windows(needle.len()).any(|window| window == needle);
    assert!(!leaked, "plaintext body leaked into the stored object");
    Ok(())
}

/// Encryption-boundary pin: `remember` must hand the blob layer sealed
/// ciphertext only — never plaintext. Where `stored_blob_is_ciphertext_not_plaintext`
/// inspects the single object resting at the note's key, this guards EVERY
/// payload that crosses `BlobStore::put` (the note body AND the op-log
/// append share the same backend), so a regression that leaked plaintext on
/// any of those writes is caught regardless of which key it lands under.
#[tokio::test]
async fn remember_never_hands_plaintext_to_blob_put() -> TestResult {
    const SUMMARY_SENTINEL: &str = "PLAINTEXT-SUMMARY-SENTINEL";
    const BODY_SENTINEL: &str = "PLAINTEXT-BODY-SENTINEL";

    let recorder = Arc::new(RecordingBlobStore::new());
    // The store borrows the recorder as `Arc<dyn BlobStore>`; we retain a
    // typed clone to read back what crossed the boundary after the write.
    let store = store_over(recorder.clone(), SOLO_SEED)?;

    let input = RememberInput {
        force: true,
        note_type: NoteType::Gotcha,
        repo: RepoScope::Repo("thebrain".to_string()),
        tags: BTreeSet::from(["sentinel".to_string()]),
        summary: SUMMARY_SENTINEL.to_string(),
        body: BODY_SENTINEL.to_string(),
    };
    store.remember(input).await?;

    let payloads = recorder.recorded_puts()?;
    // At least two writes must cross the boundary — the sealed note body and
    // the op-log append — so a regression that stopped persisting the op-log
    // cannot satisfy this guard vacuously.
    assert!(
        payloads.len() >= 2,
        "remember must persist both the note body and the op-log append"
    );
    // Allocation-free byte search, matching the sibling
    // `stored_blob_is_ciphertext_not_plaintext`: scan the raw payload for the
    // sentinel bytes directly, so the two cross-referencing tests stay
    // consistent and neither leans on the payload being valid UTF-8.
    for payload in &payloads {
        for sentinel in [SUMMARY_SENTINEL, BODY_SENTINEL] {
            let needle = sentinel.as_bytes();
            let leaked = payload.windows(needle.len()).any(|window| window == needle);
            assert!(
                !leaked,
                "plaintext sentinel {sentinel} leaked into a blob payload"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn get_detects_tampered_blob() -> TestResult {
    let store = test_store()?;
    let id = store.remember(sample_input()).await?;
    let located = store
        .index
        .locate(id)?
        .ok_or("note not indexed after remember")?;

    // Swap the stored object for unrelated bytes whose hash cannot match the
    // cid the index recorded. `get` must reject this at the integrity gate
    // before ever attempting to decrypt under the shared team key.
    store.blob.put(&located.object_key, vec![0_u8; 64]).await?;

    match store.get(id).await {
        Err(MemError::Integrity { id: reported, .. }) => assert_eq!(reported, id.to_string()),
        Err(other) => return Err(format!("expected Integrity, got {other:?}").into()),
        Ok(_) => return Err("tampered blob unexpectedly resolved".into()),
    }
    Ok(())
}

/// A process that boots after a note's blob was tampered with reports an
/// integrity failure for it, not "not found", and counts it.
///
/// Regression test: the sync skipped the note with a warning, so `get` said
/// the note did not exist, inviting the agent to write it again.
#[tokio::test]
async fn a_note_tampered_before_boot_reads_as_an_integrity_failure() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let id = writer.remember(sample_input()).await?;
    let located = writer.index.locate(id)?.ok_or("note not indexed")?;
    blob.put(&located.object_key, vec![0_u8; 64]).await?;

    let fresh = store_over(Arc::clone(&blob), READER_SEED)?;
    fresh.sync().await?;

    let result = fresh.get(id).await;
    assert!(
        matches!(
            &result,
            Err(MemError::Integrity {
                reason: IntegrityFailure::HashMismatch,
                ..
            })
        ),
        "expected a hash-mismatch Integrity failure, got {result:?}"
    );
    assert_eq!(fresh.undecodable_notes(), 1);
    Ok(())
}

/// A note sealed under another key reads as undecryptable, the reason that
/// points at the team key rather than at tampering.
#[tokio::test]
async fn a_note_under_another_key_reads_as_undecryptable() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let id = store_with_team_key(&blob, SOLO_SEED, TEST_KEY)?
        .remember(sample_input())
        .await?;

    let wrong = store_with_team_key(&blob, READER_SEED, WRONG_KEY)?;
    wrong.sync().await?;

    let result = wrong.get(id).await;
    assert!(
        matches!(
            &result,
            Err(MemError::Integrity {
                reason: IntegrityFailure::Undecryptable,
                ..
            })
        ),
        "expected an undecryptable Integrity failure, got {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn sync_skips_notes_with_unreadable_blobs_and_counts_the_rest() -> TestResult {
    let store = test_store()?;
    let keep = store.remember(sample_input()).await?;
    let broken = store
        .remember(RememberInput {
            force: true,
            repo: RepoScope::Global,
            ..sample_input()
        })
        .await?;

    // Corrupt one note's blob in place: overwrite it with bytes that cannot be
    // authenticated under the team key. The op naming it is still in the log, so
    // sync will try to hydrate it — and must skip it (warn), not abort, and not
    // count it among the live notes indexed.
    let located = store
        .index
        .locate(broken)?
        .ok_or("broken note not indexed after remember")?;
    store.blob.put(&located.object_key, vec![0_u8; 8]).await?;

    let indexed = store.sync().await?;
    assert_eq!(
        indexed, 1,
        "the readable note re-indexes; the corrupt one is skipped"
    );
    // The surviving note is the one whose blob was left intact.
    let pointers = store
        .recall(RecallInput {
            text: "select losing branch".to_string(),
            repo: RepoScope::Repo("thebrain".to_string()),
            k: 5,
            token_budget: None,
        })?
        .pointers;
    assert!(pointers.iter().any(|p| p.note_id == keep));
    Ok(())
}

#[tokio::test]
async fn relocated_object_fails_to_open() -> TestResult {
    let store = test_store()?;
    let id = store.remember(sample_input()).await?;
    let located = store
        .index
        .locate(id)?
        .ok_or("note not indexed after remember")?;
    let bytes = store.blob.get(&located.object_key).await?;

    // Sanity: the bytes open under the key they were sealed at (epoch 0).
    let key = SecretKey::from_bytes(TEST_KEY);
    open(&key, &bytes, located.object_key.as_bytes())?;

    // Relocation/replay: the SAME ciphertext fetched from a DIFFERENT object
    // key fails authentication, because the object key is the AEAD associated
    // data. `get` and `sync` both pass the key the bytes were fetched from as
    // AAD, so a gateway serving note A's bytes at note B's key is rejected here
    // rather than silently decrypted under the shared team key.
    let foreign_key = format!("{TEAM}/global/{}/ver_1", NoteId::new());
    assert!(matches!(
        open(&key, &bytes, foreign_key.as_bytes()),
        Err(MemError::Crypto)
    ));
    Ok(())
}

/// A [`MemoryIndex`] whose `upsert` always fails — stands in for a fallible
/// persistent backend so sync's systemic-fault path is testable.
struct FailingUpsertIndex;

impl MemoryIndex for FailingUpsertIndex {
    fn upsert(&self, _record: IndexRecord) -> Result<(), MemError> {
        Err(MemError::Storage("index upsert failed".to_owned()))
    }
    fn search(&self, _query: &Query) -> Result<SearchResult, MemError> {
        Ok(SearchResult {
            pointers: Vec::new(),
            total_matched: 0,
        })
    }
    fn remove(&self, _id: NoteId) -> Result<(), MemError> {
        Ok(())
    }
    fn remove_at(&self, _id: NoteId, _lamport: u64, _object_key: &str) -> Result<(), MemError> {
        Ok(())
    }
    fn locate(&self, _id: NoteId) -> Result<Option<Located>, MemError> {
        Ok(None)
    }
    fn set_relation(&self, _from: NoteId, _link: TypedLink) -> Result<(), MemError> {
        Ok(())
    }
    fn retain(&self, _keep: &BTreeSet<NoteId>, _baseline_lamport: u64) -> Result<(), MemError> {
        Ok(())
    }
    fn all_records(&self) -> Result<Vec<IndexRecord>, MemError> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn sync_propagates_index_upsert_failure() -> TestResult {
    // A real note + its signed op sit in the shared bucket (written by a
    // healthy store).
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let healthy = store_over(bucket.clone(), SOLO_SEED)?;
    healthy.remember(sample_input()).await?;

    // A second machine shares the bucket + op-log but its index rejects every
    // record. The blob decodes fine, so this is a systemic index fault, not a
    // bad blob: sync must propagate it rather than skip + undercount.
    let signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
        &SOLO_SEED,
        NetworkPrefix::HIPPIUS,
    )?);
    let broken = MemoryStore::new(
        bucket.clone(),
        Arc::new(FailingUpsertIndex),
        OpLogStore::new(bucket),
        Arc::new(NoopAnchor),
        signer,
        BTreeMap::from([(0, SecretKey::from_bytes(TEST_KEY))]),
        0,
        TEAM.to_string(),
        NO_ANCHOR_THRESHOLD,
    );
    assert!(matches!(broken.sync().await, Err(MemError::Storage(_))));
    Ok(())
}

/// An [`Embedder`] that fails on any text containing a
/// sentinel token, so the edit path's POST-append index upsert can be forced to
/// fail (its embed is the fallible step).
struct EmbedFailsOnSentinel;

impl crate::index::Embedder for EmbedFailsOnSentinel {
    fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
        if texts.iter().any(|t| t.contains("FAIL_EMBED")) {
            return Err(MemError::Embedding("simulated embed failure".to_owned()));
        }
        Ok(texts.iter().map(|_| vec![0.0_f32; 8]).collect())
    }
    fn dim(&self) -> usize {
        8
    }
    fn vector_space(&self) -> String {
        "test-fails-on-sentinel".to_owned()
    }
}

#[tokio::test]
async fn edit_keeps_the_blob_when_index_upsert_fails_after_a_durable_append() -> TestResult {
    // Regression (found in PR review): once the Edit op is DURABLY appended, a
    // failing index.upsert (an embed error) must NOT reclaim the just-written blob
    // — the op names it and a later sync re-reads both. The old code deleted the
    // blob on ANY error, silently vanishing the note on the next converge.
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let index = Arc::new(InMemoryIndex::new(Arc::new(EmbedFailsOnSentinel)));
    let signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
        &SOLO_SEED,
        NetworkPrefix::HIPPIUS,
    )?);
    let store = MemoryStore::new(
        blob.clone(),
        index,
        OpLogStore::new(blob.clone()),
        Arc::new(NoopAnchor),
        signer,
        BTreeMap::from([(0, SecretKey::from_bytes(TEST_KEY))]),
        0,
        TEAM.to_string(),
        NO_ANCHOR_THRESHOLD,
    );
    // The remember summary embeds fine; the edit summary trips the sentinel.
    let id = store.remember(sample_input()).await?;
    let mut input = sample_input();
    input.summary = "FAIL_EMBED sentinel".to_string();
    let result = store.edit(id, input).await;
    assert!(
        matches!(result, Err(MemError::Embedding(_))),
        "the post-append embed failure surfaces, got {result:?}"
    );

    // The durably-appended edit's blob is NOT reclaimed: both versions remain.
    let id_seg = format!("/{id}/");
    let versions = blob
        .list("")
        .await?
        .into_iter()
        .filter(|k| k.contains(&id_seg))
        .count();
    assert_eq!(
        versions, 2,
        "the durably-appended edit's blob must survive the index failure"
    );
    // And the Edit op is durable — history keeps the Remember and the Edit.
    assert_eq!(
        store.history(id).await?.entries.len(),
        2,
        "the Edit op is durable after the index failure"
    );
    Ok(())
}

/// A [`BlobStore`] that makes concurrent writers to the same note rendezvous:
/// once armed with a key substring, every matching `put` blocks on a shared
/// [`tokio::sync::Barrier`] until `parties` writers have arrived. That pins two
/// edits at the exact point PAST their advisory precondition check but BEFORE
/// the writer-locked commit, forcing them to race the authoritative CAS — the
/// interleaving the TOCTOU fix must survive. Only content-blob puts match the
/// substring; op-log puts land under `{team}/_oplog/...` and stay ungated, so
/// the barrier is never starved by an unrelated write.
struct RendezvousBlobStore {
    inner: MemoryBlobStore,
    gate: tokio::sync::Barrier,
    gated_on: Mutex<Option<String>>,
}

impl RendezvousBlobStore {
    fn new(parties: usize) -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            gate: tokio::sync::Barrier::new(parties),
            gated_on: Mutex::new(None),
        }
    }

    fn arm(&self, substring: String) {
        *self
            .gated_on
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(substring);
    }
}

#[async_trait::async_trait]
impl BlobStore for RendezvousBlobStore {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        // Clone the guard's contents out and drop it BEFORE awaiting: a std Mutex
        // must never be held across an await point (await_holding_lock).
        let gated_on = self
            .gated_on
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(sub) = gated_on
            && key.contains(&sub)
        {
            self.gate.wait().await;
        }
        self.inner.put(key, bytes).await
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

#[tokio::test]
async fn concurrent_precondition_edits_cannot_both_win() -> TestResult {
    // Two agents read the SAME base version and each submit a precondition edit
    // from it. The rendezvous store holds both past their advisory check, so they
    // contend in `commit_edit` under the writer lock. Exactly one must win; the
    // other must see `Conflict` and append NOTHING — this is the silent lost
    // update the old check-then-write path allowed (both would have returned Ok).
    let gate = Arc::new(RendezvousBlobStore::new(2));
    let store = Arc::new(store_over(gate.clone(), SOLO_SEED)?);
    let id = store.remember(sample_input()).await?;
    let base = store.current_version(id)?;

    // Arm only after the remember, and only for THIS note's content key so the
    // two edits' content puts are the exact pair that rendezvous.
    gate.arm(format!("/{id}/"));

    let mut ia = sample_input();
    ia.summary = "edit-A".to_owned();
    ia.body = "edit-A".to_owned();
    let mut ib = sample_input();
    ib.summary = "edit-B".to_owned();
    ib.body = "edit-B".to_owned();
    let (sa, sb) = (store.clone(), store.clone());
    let ta = tokio::spawn(async move {
        (
            "edit-A",
            sa.edit_with_precondition(id, ia, Some(base)).await,
        )
    });
    let tb = tokio::spawn(async move {
        (
            "edit-B",
            sb.edit_with_precondition(id, ib, Some(base)).await,
        )
    });
    let ((body_a, res_a), (body_b, res_b)) = (ta.await?, tb.await?);

    let wins = usize::from(res_a.is_ok()) + usize::from(res_b.is_ok());
    assert_eq!(
        wins, 1,
        "exactly one concurrent same-base edit may win (a={res_a:?}, b={res_b:?})"
    );
    for res in [&res_a, &res_b] {
        if let Err(err) = res {
            assert!(
                matches!(err, MemError::Conflict { .. }),
                "the losing edit must be a Conflict, got {err:?}"
            );
        }
    }
    // The surviving body is the winner's, and only its Edit op was appended.
    let winner_body = if res_a.is_ok() { body_a } else { body_b };
    assert_eq!(store.get(id).await?.body.as_str(), winner_body);
    let history = store.history(id).await?;
    assert_eq!(
        history.entries.len(),
        2,
        "Remember + exactly one Edit; the rejected edit appended no op"
    );
    Ok(())
}

/// A [`BlobStore`] whose `delete` always fails, standing in for a transient S3
/// fault so the redact scrub-failure path is testable. Other ops delegate to an
/// in-memory store.
struct FaultyDeleteBlobStore {
    inner: MemoryBlobStore,
}

#[async_trait::async_trait]
impl BlobStore for FaultyDeleteBlobStore {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, _key: &str) -> Result<(), MemError> {
        Err(MemError::Storage("simulated delete failure".to_owned()))
    }
}

#[tokio::test]
async fn redact_reports_failure_when_scrub_cannot_delete() -> TestResult {
    // The blob backend rejects every delete (a transient S3 fault). `redact` must
    // NOT report success while ciphertext survives: it returns the storage error,
    // leaves the note locatable so a re-run can retry, and the sealed bytes remain
    // in the bucket. The old fire-and-forget scrub returned Ok here and dropped
    // the note, asserting a deletion that never happened.
    let blob: Arc<dyn BlobStore> = Arc::new(FaultyDeleteBlobStore {
        inner: MemoryBlobStore::default(),
    });
    let store = store_over(blob.clone(), SOLO_SEED)?;
    let id = store.remember(sample_input()).await?;

    let result = store.redact(id).await;
    assert!(
        matches!(result, Err(MemError::Storage(_))),
        "a scrub that cannot delete must surface as an error, got {result:?}"
    );
    assert!(
        store.index.locate(id)?.is_some(),
        "a failed scrub must leave the note locatable for a re-run"
    );
    let id_seg = format!("/{id}/");
    let remaining = blob
        .list("")
        .await?
        .into_iter()
        .filter(|k| k.contains(&id_seg))
        .count();
    assert_eq!(
        remaining, 1,
        "the un-scrubbed ciphertext is still in the bucket, not falsely reported gone"
    );
    Ok(())
}

/// The hide is durable once the `Redact` op is, so a scrub that then fails must
/// not leave the note readable, linkable or unanchored on this machine.
#[tokio::test]
async fn a_failed_scrub_still_hides_the_note_and_queues_its_op_for_anchoring() -> TestResult {
    let blob = Arc::new(ArmableDeleteFailBlob::new());
    let store = store_over(blob.clone() as Arc<dyn BlobStore>, SOLO_SEED)?;
    let id = store.remember(sample_input()).await?;
    let other = store
        .remember(RememberInput {
            summary: "an unrelated note about the build cache".to_owned(),
            ..sample_input()
        })
        .await?;
    blob.arm();
    assert!(store.redact(id).await.is_err());

    store.flush_anchors().await?;
    let bucket = blob.clone() as Arc<dyn BlobStore>;
    let leaves: usize = read_anchor_records(&bucket, TEAM)
        .await?
        .iter()
        .map(|record| record.leaves.len())
        .sum();
    assert_eq!(leaves, 3, "two remembers and the redact have a proof");
    assert!(
        store.list_records()?.iter().all(|r| r.note_id != id),
        "not listed"
    );
    assert!(matches!(
        store.hydrate(id).await,
        Err(MemError::NotFound { .. })
    ));
    assert!(matches!(
        store.current_version(id),
        Err(MemError::NotFound { .. })
    ));
    assert!(matches!(
        store.link(id, other).await,
        Err(MemError::NotFound { .. })
    ));
    assert!(store.hydrate(other).await.is_ok(), "other notes still read");

    blob.disarm();
    store.redact(id).await?;
    assert!(store.index.locate(id)?.is_none(), "the retry finished it");
    Ok(())
}

/// A [`BlobStore`] whose `delete` fails only while armed — lets a test fail the
/// first redact's scrub, then let a later retry's scrub succeed. Other ops
/// delegate to an in-memory store.
struct ArmableDeleteFailBlob {
    inner: MemoryBlobStore,
    fail_deletes: AtomicBool,
    /// Fail the listing a scrub starts with (the whole team keyspace).
    fail_team_list: AtomicBool,
}

impl ArmableDeleteFailBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            fail_deletes: AtomicBool::new(false),
            fail_team_list: AtomicBool::new(false),
        }
    }
    fn arm(&self) {
        self.fail_deletes.store(true, Ordering::SeqCst);
    }
    fn disarm(&self) {
        self.fail_deletes.store(false, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl BlobStore for ArmableDeleteFailBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        if self.fail_team_list.load(Ordering::SeqCst) && prefix == format!("{TEAM}/") {
            return Err(MemError::Storage("simulated list failure".to_owned()));
        }
        self.inner.list(prefix).await
    }
    async fn delete(&self, key: &str) -> Result<(), MemError> {
        if self.fail_deletes.load(Ordering::SeqCst) {
            return Err(MemError::Storage(
                "simulated delete failure (armed)".to_owned(),
            ));
        }
        self.inner.delete(key).await
    }
}

/// A store over `blob` behind a local cache, a note in it, and the file its
/// sealed body is cached in.
async fn cached_note(
    blob: Arc<dyn BlobStore>,
) -> Result<(MemoryStore, NoteId, std::path::PathBuf, tempfile::TempDir), Box<dyn std::error::Error>>
{
    let dir = tempfile::tempdir()?;
    let cache: Arc<dyn BlobStore> = Arc::new(crate::store::CachingBlobStore::new(
        blob,
        dir.path().to_path_buf(),
        SecretKey::from_bytes(TEST_KEY),
    ));
    let store = store_over(cache, SOLO_SEED)?;
    let id = store.remember(sample_input()).await?;
    let key = store.index.locate(id)?.ok_or("indexed")?.object_key;
    let file = dir
        .path()
        .join(blake3::hash(key.as_bytes()).to_hex().as_str());
    assert!(file.exists(), "the write cached the body");
    Ok((store, id, file, dir))
}

#[tokio::test]
async fn a_scrub_that_cannot_list_still_drops_the_cached_body() -> TestResult {
    let blob = Arc::new(ArmableDeleteFailBlob::new());
    let (store, id, file, _dir) = cached_note(blob.clone()).await?;
    blob.fail_team_list.store(true, Ordering::SeqCst);

    assert!(store.redact(id).await.is_err());

    assert!(!file.exists());
    Ok(())
}

/// A fetch that starts after the redaction cleared the cache, while the bucket
/// still holds the body, must not cache it again.
#[tokio::test]
async fn a_fetch_after_a_failed_scrub_leaves_nothing_cached() -> TestResult {
    let blob = Arc::new(ArmableDeleteFailBlob::new());
    let (store, id, file, _dir) = cached_note(blob.clone()).await?;
    let key = store.index.locate(id)?.ok_or("indexed")?.object_key;
    blob.arm();
    assert!(store.redact(id).await.is_err());
    assert!(blob.get(&key).await.is_ok(), "the bucket still holds it");

    assert!(matches!(
        store.fetch_note_blob(id, &key).await,
        Err(MemError::NotFound { .. })
    ));
    assert!(!file.exists());
    Ok(())
}

/// The op of an unconfirmed redaction may be in the log, and the next write
/// completes it if not: the note is hidden at once either way.
#[tokio::test]
async fn an_unconfirmed_redact_hides_the_note() -> TestResult {
    let fake = Arc::new(OplogPutFailingBlob::new());
    let (store, id, file, _dir) = cached_note(fake.clone()).await?;
    let (lock, _lock_dir) = writer_lock_in_temp()?;
    let store = store.with_writer_lock(Some(lock));
    fake.arm();

    let unconfirmed = store.redact(id).await;
    assert!(
        matches!(unconfirmed, Err(MemError::WriteOutcomeUnknown { .. })),
        "got {unconfirmed:?}"
    );
    assert!(store.hydrate(id).await.is_err());
    assert!(store.list_records()?.is_empty());
    assert!(!file.exists());

    // The log does not have the op, so a sync still sees a live note: it stays
    // hidden, and can still be redacted.
    store.sync().await?;
    assert!(store.hydrate(id).await.is_err());

    fake.disarm();
    store.redact(id).await?;
    assert!(store.index.locate(id)?.is_none(), "the retry finished it");
    let bodies = fake.list(&format!("{TEAM}/")).await?;
    assert!(!bodies.iter().any(|key| key.contains(&format!("/{id}/"))));
    Ok(())
}

/// A redact whose op was refused outright changes nothing.
#[tokio::test]
async fn a_redact_that_failed_to_append_leaves_the_note_readable() -> TestResult {
    let fake = Arc::new(OplogPutFailingBlob::new());
    let store = store_over(fake.clone(), SOLO_SEED)?;
    let id = store.remember(sample_input()).await?;
    fake.arm();
    let failed = store.redact(id).await;
    assert!(
        matches!(failed, Err(MemError::Storage(_))),
        "got {failed:?}"
    );
    assert!(store.hydrate(id).await.is_ok());
    Ok(())
}

/// A sync captures the records it checkpoints, then waits on the network. A
/// note redacted meanwhile must not reach the shared checkpoint.
#[tokio::test]
async fn a_note_redacted_during_a_sync_is_left_out_of_its_checkpoint() -> TestResult {
    let store = test_store()?;
    let id = store.remember(sample_input()).await?;
    let kept = store
        .remember(RememberInput {
            summary: "an unrelated note about the build cache".to_owned(),
            ..sample_input()
        })
        .await?;
    let captured = store.index.all_records()?;
    store.redact(id).await?;

    store.persist_snapshot(captured, 2).await?;

    let key = SecretKey::from_bytes(TEST_KEY);
    let checkpoint = load_latest_snapshot(store.blob.as_ref(), &key, TEAM)
        .await?
        .ok_or("a checkpoint was written")?;
    let ids: Vec<NoteId> = checkpoint.records.iter().map(|r| r.note_id).collect();
    assert_eq!(ids, [kept]);
    Ok(())
}

/// A bogus-id `redact` must stay cheap. The retry path recovers a note's key
/// from the durable log, but reading (and signature-verifying) the ENTIRE
/// op-log for every unknown id would turn a typo into an O(full-log) network
/// + crypto pass — an easy amplification lever for any MCP caller. A keys-only
/// listing must answer "no surviving ciphertext" first.
#[tokio::test]
async fn redact_of_an_unknown_id_does_not_read_the_op_log() -> TestResult {
    let store = test_store()?;
    store.remember(sample_input()).await?;

    let before = store.oplog.verification_count_for_test();
    let missing = store.redact(NoteId::new()).await;
    assert!(
        matches!(missing, Err(MemError::NotFound { .. })),
        "an unknown id still reports NotFound, got {missing:?}"
    );
    assert_eq!(
        store.oplog.verification_count_for_test(),
        before,
        "a bogus-id redact must not fetch and verify the op-log"
    );
    Ok(())
}

/// A scrub that fails on the first `redact` must not create a permanent
/// dead-end. The `Redact` op is durable (the note is converge-hidden), but if
/// the scrub failed and a later sync then drops the note from the local index, a
/// naive retry can no longer `locate` it — and the surviving, team-key-decryptable
/// ciphertext becomes unreclaimable forever. `redact` must instead recover the
/// note's key from its converged Redact op and complete the scrub.
#[tokio::test]
async fn redact_retry_scrubs_ciphertext_after_a_sync_dropped_the_note() -> TestResult {
    let blob = Arc::new(ArmableDeleteFailBlob::new());
    let store = store_over(blob.clone() as Arc<dyn BlobStore>, SOLO_SEED)?;

    let id = store.remember(sample_input()).await?;
    let key = store
        .index
        .locate(id)?
        .ok_or("the note must be indexed")?
        .object_key;
    assert!(store.blob.get(&key).await.is_ok(), "the ciphertext exists");

    // First redact: the Redact op appends (durable, converge-hiding) but the
    // scrub delete fails, so `redact` returns an error with the bytes intact.
    blob.arm();
    let first = store.redact(id).await;
    assert!(
        first.is_err(),
        "the failed scrub must surface as an error, got {first:?}"
    );
    assert!(
        store.blob.get(&key).await.is_ok(),
        "the ciphertext is still present after the failed scrub"
    );

    // A sync converges the durable Redact op and drops the note from the local
    // index — the boundary that creates the dead-end.
    blob.disarm();
    store.sync().await?;
    assert!(
        store.index.locate(id)?.is_none(),
        "the converged redaction removes the note from the local index"
    );

    // The retry can no longer `locate` the note, but the scrub must still
    // complete from the Redact op's own key.
    let retry = store.redact(id).await;
    assert!(
        store.blob.get(&key).await.is_err(),
        "the retry must scrub the surviving ciphertext (a dead-end if it cannot); \
         retry result: {retry:?}"
    );
    retry?;
    Ok(())
}

#[tokio::test]
async fn redact_scrubs_all_versions_but_keeps_provable_op() -> TestResult {
    // redact's contract is the inverse of forget: forget hides the note but
    // keeps the blob for the audit trail; redact PERMANENTLY scrubs every
    // ciphertext version so the body can never be recovered, yet leaves the
    // signed Redact op (and its anchored leaf) so the deletion stays provable
    // in history. The leaked-secret case is precisely a *superseded* body, so
    // the scrub must reclaim EVERY version, not only the latest — hence the
    // remember + edit that leaves two version blobs before the redact.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(bucket.clone(), SOLO_SEED)?;
    let id = store.remember(sample_input()).await?;
    store
        .edit(
            id,
            RememberInput {
                force: true,
                note_type: NoteType::Decision,
                repo: RepoScope::Repo("thebrain".to_string()),
                tags: BTreeSet::new(),
                summary: "second summary".to_string(),
                body: "second body".to_string(),
            },
        )
        .await?;

    // Version blobs live under the note prefix; op-log and anchor records sit
    // under sibling prefixes, so this lists exactly the ciphertext versions.
    let prefix = format!("{TEAM}/thebrain/{id}/");
    assert_eq!(
        bucket.list(&prefix).await?.len(),
        2,
        "precondition: remember + edit must leave two version blobs to scrub",
    );

    // Prove the note IS recallable first, so the post-redact "absent"
    // assertion below cannot pass vacuously (i.e. because the query never
    // matched), mirroring forget_hides_note_and_logs_op. The query shares a
    // real token with the EDITED summary ("second summary"); the prior
    // "select losing branch" only matched via HashEmbedder collision noise,
    // which the lexical build no longer ranks on (M4).
    let query = RecallInput {
        text: "second summary".to_string(),
        repo: RepoScope::Repo("thebrain".to_string()),
        k: 5,
        token_budget: None,
    };
    assert!(
        store
            .recall(query.clone())?
            .pointers
            .iter()
            .any(|p| p.note_id == id),
        "precondition: the note is recallable before it is redacted",
    );

    store.redact(id).await?;

    // 1. Every ciphertext version is gone — the content is unrecoverable.
    assert!(
        bucket.list(&prefix).await?.is_empty(),
        "redact must delete every version blob under the note's prefix",
    );
    // 2. The note no longer surfaces and its body is unreadable.
    assert!(
        store
            .recall(query)?
            .pointers
            .iter()
            .all(|p| p.note_id != id),
        "a redacted note must not surface in recall after redaction",
    );
    assert!(
        matches!(store.get(id).await, Err(MemError::NotFound { .. })),
        "a redacted note's body must be unreadable",
    );
    // 3. The redaction stays PROVABLE: the signed Redact op survives in the
    //    log and history reports it, even though the body is gone.
    let ops = store.oplog.read_all(TEAM).await?;
    assert!(
        ops.iter()
            .any(|op| op.note_id == id && op.kind == OpKind::Redact),
        "the op-log must retain the signed Redact op after scrubbing",
    );
    let history = store.history(id).await?;
    assert!(history.redacted, "history must report the note redacted");
    assert!(history.tombstoned, "redaction always implies tombstoned");
    assert!(
        !history.entries.is_empty(),
        "the op trail must survive redaction so it stays provable",
    );
    Ok(())
}

#[tokio::test]
async fn redact_scrubs_an_orphan_blob_the_op_log_never_named() -> TestResult {
    // The completeness gain of prefix-listing over the old op-log scan: a blob
    // under the note's prefix whose op never reached this machine's log — a
    // straggler edit from an unsynced peer, or an orphan whose op failed to
    // verify — is invisible to an op-log-derived key set, yet a redaction must
    // leave NO ciphertext. Listing the note prefix finds and scrubs it; the old
    // read_all-then-filter would have left it decryptable.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(bucket.clone(), SOLO_SEED)?;
    let id = store.remember(sample_input()).await?;

    // Plant an orphan ciphertext version under the note's prefix with NO
    // matching op in the log.
    let prefix = format!("{TEAM}/thebrain/{id}/");
    let orphan_key = format!("{prefix}ver_{}", crate::ulid::Ulid::new());
    bucket
        .put(&orphan_key, b"leaked ciphertext".to_vec())
        .await?;
    assert_eq!(
        bucket.list(&prefix).await?.len(),
        2,
        "precondition: the remembered version plus the planted orphan",
    );

    store.redact(id).await?;

    assert!(
        bucket.list(&prefix).await?.is_empty(),
        "redact must scrub the orphan blob too, not only op-named versions",
    );
    Ok(())
}

#[tokio::test]
async fn forget_hides_note_and_logs_op() -> TestResult {
    let store = test_store()?;
    let id = store.remember(sample_input()).await?;

    let query = RecallInput {
        text: "select losing branch".to_string(),
        repo: RepoScope::Repo("thebrain".to_string()),
        k: 5,
        token_budget: None,
    };
    assert!(
        store
            .recall(query.clone())?
            .pointers
            .iter()
            .any(|p| p.note_id == id),
        "the note is recallable before it is forgotten"
    );

    store.forget(id).await?;

    assert!(
        store.recall(query)?.pointers.is_empty(),
        "recall must not surface a forgotten note"
    );
    // The forget is durable in the log alongside the remember.
    let ops = store.oplog.read_all(TEAM).await?;
    assert!(
        ops.iter()
            .any(|op| op.note_id == id && op.kind == OpKind::Forget),
        "the op-log must carry a Forget op for the note"
    );
    Ok(())
}

#[tokio::test]
async fn link_appends_op() -> TestResult {
    let store = test_store()?;
    let from = store.remember(sample_input()).await?;
    let to = store
        .remember(RememberInput {
            force: true,
            repo: RepoScope::Global,
            ..sample_input()
        })
        .await?;

    store.link(from, to).await?;

    let ops = store.oplog.read_all(TEAM).await?;
    assert!(
        ops.iter()
            .any(|op| op.note_id == from && op.kind == OpKind::Link { to }),
        "the op-log must carry a Link op from `from` to `to`"
    );
    Ok(())
}

#[tokio::test]
async fn preconditioned_edit_reclaims_orphan_blob_when_note_forgotten_before_lock() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(blob.clone(), SOLO_SEED)?;
    let id = store.remember(sample_input()).await?;
    let expected = store.current_version(id)?;

    // Count note blobs before the racing edit uploads its candidate version.
    let before_blobs = note_blob_count(&blob).await?;
    assert_eq!(before_blobs, 1);

    // Upload a candidate edit blob, then forget the note before `commit_edit`
    // checks `index.locate` under the writer lock — simulating a concurrent
    // `forget` winning the lock race after `edit_with_precondition` uploaded
    // its new ciphertext version.
    let op_id = Ulid::new();
    let scope = Scope {
        team: TEAM.to_owned(),
        repo: RepoScope::Repo("thebrain".to_owned()),
    };
    let candidate_key = object_key(&scope, id, op_id)?;
    let candidate_bytes = b"sealed candidate edit ciphertext".to_vec();
    let candidate_cid = content_hash(&candidate_bytes);
    blob.put(&candidate_key, candidate_bytes).await?;
    assert_eq!(note_blob_count(&blob).await?, 2);

    store.forget(id).await?;

    let record = IndexRecord {
        note_id: id,
        object_key: candidate_key.clone(),
        cid: candidate_cid,
        scope,
        note_type: NoteType::Decision,
        author: store.author.clone(),
        updated: current_millis(),
        lamport: 0,
        key_epoch: 0,
        tags: BTreeSet::new(),
        summary: "candidate summary".to_owned(),
        relations: Vec::new(),
        reinforcers: BTreeSet::new(),
        last_reinforced: None,
        embedding: None,
    };
    let res = store
        .commit_edit(
            op_id,
            OpTarget {
                note_id: id,
                object_key: candidate_key.clone(),
                cid: candidate_cid,
                key_epoch: 0,
            },
            record,
            Some(expected),
        )
        .await;

    assert!(
        matches!(res, Err(MemError::NotFound { .. })),
        "commit_edit must report NotFound when the note vanished before lock acquisition"
    );
    assert!(
        matches!(
            blob.get(&candidate_key).await,
            Err(MemError::NotFound { .. })
        ),
        "the candidate edit ciphertext must be reclaimed rather than leaked as an orphan"
    );
    Ok(())
}

#[tokio::test]
async fn hydrate_with_version_returns_verified_cid() -> TestResult {
    let store = test_store()?;
    let id = store.remember(sample_input()).await?;
    let expected_cid = store.current_version(id)?;

    let (note, cid) = store.hydrate_with_version(id).await?;
    assert_eq!(note.id, id);
    assert_eq!(cid, expected_cid);
    Ok(())
}

#[tokio::test]
async fn redact_retry_ignores_redact_op_naming_another_notes_key() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let reader = store_over(Arc::clone(&blob), OTHER_SEED)?;

    let victim_id = writer.remember(sample_input()).await?;
    let victim_key = writer
        .index
        .locate(victim_id)?
        .ok_or("victim indexed")?
        .object_key;

    let mut other_input = sample_input();
    other_input.summary = "throwaway note to redact".to_owned();
    let target_id = writer.remember(other_input).await?;

    // Append a Redact op for `target_id` whose `object_key` points to `victim_key`.
    let _ = writer
        .mint_and_append(
            Ulid::new(),
            OpKind::Redact,
            OpTarget {
                note_id: target_id,
                object_key: victim_key.clone(),
                cid: Blake3Hash::new([0u8; 32]),
                key_epoch: 0,
            },
        )
        .await?;

    // Syncing drops `target_id` from `reader`'s index while keeping `victim_id` live.
    reader.sync().await?;
    assert!(reader.index.locate(target_id)?.is_none());
    assert!(reader.index.locate(victim_id)?.is_some());

    // Retrying `redact(target_id)` must refuse (not scrub `victim_key`).
    let retry = reader.redact(target_id).await;
    assert!(
        matches!(retry, Err(MemError::NotFound { .. })),
        "a Redact op whose object_key names another note must not authorize scrubbing it: {retry:?}"
    );
    assert!(
        blob.get(&victim_key).await.is_ok(),
        "victim note's ciphertext must remain intact"
    );
    Ok(())
}

/// A [`BlobStore`] that fails `get` for one configured object key, with a
/// storage fault or (for [`oversize_get`](Self::oversize_get)) the read cap's
/// `BlobTooLarge`.
struct SingleKeyFailGetBlob {
    inner: MemoryBlobStore,
    fail_key: std::sync::Mutex<Option<String>>,
    oversized_key: std::sync::Mutex<Option<String>>,
}

impl SingleKeyFailGetBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            fail_key: std::sync::Mutex::new(None),
            oversized_key: std::sync::Mutex::new(None),
        }
    }
    fn oversize_get(&self, key: String) {
        *self
            .oversized_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(key);
    }
    fn fail_get(&self, key: String) {
        *self
            .fail_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(key);
    }
}

#[async_trait::async_trait]
impl BlobStore for SingleKeyFailGetBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        if self
            .fail_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_deref()
            == Some(key)
        {
            return Err(MemError::Storage("simulated isolated GET fault".to_owned()));
        }
        if self
            .oversized_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_deref()
            == Some(key)
        {
            return Err(MemError::BlobTooLarge {
                key: key.to_owned(),
                cap: 1,
            });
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

#[tokio::test]
async fn sweep_orphan_blobs_refuses_when_single_oplog_get_fails() -> TestResult {
    let raw = Arc::new(SingleKeyFailGetBlob::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let writer_a = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let writer_b = store_over(Arc::clone(&blob), OTHER_SEED)?;

    let id_a = writer_a.remember(sample_input()).await?;
    let mut input_b = sample_input();
    input_b.summary = "teammate note kept during isolated fault".to_owned();
    let id_b = writer_b.remember(input_b).await?;
    let key_b = writer_b.index.locate(id_b)?.ok_or("b indexed")?.object_key;
    let _ = id_a;

    // Delete B's head pointer (simulating a best-effort head publish failure)
    // and inject an isolated GET failure on B's single op-log object.
    let head_prefix = format!("{TEAM}/_heads/");
    for head in raw.inner.list(&head_prefix).await? {
        raw.inner.delete(&head).await?;
    }
    let b_suffix = crate::hex::encode(writer_b.signer.verifying_key().as_bytes());
    let b_op_key = raw
        .inner
        .list(&format!("{TEAM}/_oplog/"))
        .await?
        .into_iter()
        .find(|k| k.ends_with(&b_suffix))
        .ok_or("b op key")?;
    raw.fail_get(b_op_key);

    // Run GC from a fresh store (cold verified_cache): it must refuse rather
    // than treat B's live note blob as an orphan.
    let gc_runner = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let res = gc_runner
        .sweep_orphan_blobs_unchecked(std::time::Duration::ZERO, false)
        .await;
    assert!(
        matches!(res, Err(MemError::Storage(_))),
        "GC must abort on any failed op-log GET: {res:?}"
    );
    assert!(
        raw.inner.get(&key_b).await.is_ok(),
        "live note blob must never be deleted when an op-log GET failed"
    );
    Ok(())
}

#[tokio::test]
async fn sweep_orphan_blobs_skips_an_oversized_oplog_object() -> TestResult {
    // An object over the read cap under `_oplog/` cannot be an op. Anyone with
    // write access to the prefix can plant one, so the strict read GC uses must
    // skip it as junk instead of failing every later sweep.
    let raw = Arc::new(SingleKeyFailGetBlob::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&raw) as Arc<dyn BlobStore>;
    let writer = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let id = writer.remember(sample_input()).await?;
    let live_key = writer.index.locate(id)?.ok_or("indexed")?.object_key;

    let planted = format!("{TEAM}/_oplog/00000000000000000001_junk_oversized");
    raw.inner
        .put(&planted, b"stand-in for a huge body".to_vec())
        .await?;
    raw.oversize_get(planted);

    let gc_runner = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let report = gc_runner
        .sweep_orphan_blobs_unchecked(std::time::Duration::ZERO, false)
        .await?;
    assert_eq!(
        report.orphans_reclaimed, 0,
        "nothing is orphaned: {report:?}"
    );
    assert!(
        raw.inner.get(&live_key).await.is_ok(),
        "the live note blob must survive the sweep"
    );
    Ok(())
}

#[tokio::test]
async fn hydrate_evicts_corrupt_cached_blob_and_recovers_after_backend_repair() -> TestResult {
    let dir = tempfile::tempdir()?;
    let backing = Arc::new(MemoryBlobStore::default());
    let cache_key = SecretKey::from_bytes([0x55; 32]);
    let cached: Arc<dyn BlobStore> = Arc::new(crate::store::CachingBlobStore::new(
        Arc::clone(&backing) as Arc<dyn BlobStore>,
        dir.path().to_path_buf(),
        cache_key,
    ));

    let store = store_over(Arc::clone(&cached), SOLO_SEED)?;
    let id = store.remember(sample_input()).await?;
    let key = store.index.locate(id)?.ok_or("indexed")?.object_key;
    let good_bytes = backing.get(&key).await?;

    // Evict local cache, corrupt the backend object, and attempt `hydrate`:
    // CachingBlobStore writes the bad bytes to disk, then `hydrate` rejects
    // them AND must evict the poisoned cache entry.
    cached.evict_cache(&key).await;
    backing
        .put(&key, b"corrupt gateway error page".to_vec())
        .await?;
    assert!(
        matches!(store.hydrate(id).await, Err(MemError::Integrity { .. })),
        "corrupt blob must fail integrity check"
    );

    // Repair the backend: a subsequent `hydrate` must fetch the repaired bytes
    // instead of serving the poisoned local cache copy forever.
    backing.put(&key, good_bytes).await?;
    let recovered = store.hydrate(id).await?;
    assert_eq!(recovered.id, id);
    Ok(())
}
