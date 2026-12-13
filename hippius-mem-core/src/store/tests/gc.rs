use super::*;
use crate::store::MIN_GC_GRACE;

// ---- Orphan blob mark-and-sweep GC (CANCELSAFETY) ----

/// Craft a valid note-blob key no op names, under `store`'s team/global scope,
/// with a fresh version ULID (so its write-time is ~now for grace tests).
pub(super) fn orphan_key(store: &MemoryStore) -> Result<String, Box<dyn std::error::Error>> {
    let scope = Scope {
        team: store.team().to_owned(),
        repo: RepoScope::Global,
    };
    Ok(object_key(&scope, NoteId::new(), Ulid::new())?)
}

#[tokio::test]
async fn sweep_reclaims_an_orphan_keeps_referenced_and_never_touches_internal_namespaces()
-> TestResult {
    let store = test_store()?;
    // A real write: a referenced note blob PLUS a real op-log object under
    // `_oplog/` (which the sweep must skip). `sample_input` forces past dedup.
    let id = store.remember(sample_input()).await?;
    let live_key = store
        .index
        .locate(id)?
        .ok_or("the remembered note must be indexed")?
        .object_key;

    // The orphan: a note-shaped blob no op names (the cancelled-write leak).
    let orphan = orphan_key(&store)?;
    store
        .blob
        .put(&orphan, b"orphaned ciphertext".to_vec())
        .await?;

    // Plant objects in the internal namespaces the sweep must never touch: an
    // `_anchors` key (the tricky 4-segment shape, rejected because its id segment
    // is not a `mem_<ulid>`) and a `_snapshots` key (rejected on segment count).
    let team = store.team().to_owned();
    let fake_anchor = format!("{team}/_anchors/deadbeef/00000000000000000001");
    let fake_snapshot = format!("{team}/_snapshots/00000000000000000042");
    store
        .blob
        .put(&fake_anchor, b"not an anchor".to_vec())
        .await?;
    store
        .blob
        .put(&fake_snapshot, b"not a snapshot".to_vec())
        .await?;

    // grace = ZERO: the orphan (age >= 0) is reaped; everything referenced or
    // out-of-scope is kept regardless of age.
    let report = store
        .sweep_orphan_blobs_unchecked(Duration::ZERO, false)
        .await?;

    assert!(
        store.blob.get(&orphan).await.is_err(),
        "the orphan blob must be deleted"
    );
    assert!(
        store.blob.get(&live_key).await.is_ok(),
        "a blob a durable op names must be kept"
    );
    assert_eq!(
        store.get(id).await?.id,
        id,
        "the live note still reads after the sweep"
    );
    // The internal-namespace objects are untouched — the scope invariant.
    assert!(
        store.blob.get(&fake_anchor).await.is_ok(),
        "an `_anchors` object must never be swept"
    );
    assert!(
        store.blob.get(&fake_snapshot).await.is_ok(),
        "a `_snapshots` object must never be swept"
    );
    assert_eq!(
        report.note_blobs_scanned, 2,
        "only the live blob and the orphan are note blobs; the op-log/anchor/snapshot objects are filtered out"
    );
    assert_eq!(report.orphans_found, 1);
    assert_eq!(report.orphans_reclaimed, 1);
    Ok(())
}

#[tokio::test]
async fn sweep_keeps_orphans_younger_than_the_grace_window() -> TestResult {
    let store = test_store()?;
    let orphan = orphan_key(&store)?;
    store.blob.put(&orphan, b"young orphan".to_vec()).await?;

    // A generous grace keeps a just-written unreferenced blob: its op may still be
    // in flight, so reaping it now could race a commit.
    let kept = store
        .sweep_orphan_blobs_unchecked(Duration::from_hours(1), false)
        .await?;
    assert_eq!(kept.orphans_found, 0, "a young orphan is not yet reapable");
    assert_eq!(kept.within_grace_kept, 1, "it is counted as grace-kept");
    assert!(
        store.blob.get(&orphan).await.is_ok(),
        "the young orphan must be kept"
    );

    // Once the window is zero the same blob is reaped — proving grace, not
    // reachability, is what spared it.
    let reaped = store
        .sweep_orphan_blobs_unchecked(Duration::ZERO, false)
        .await?;
    assert_eq!(reaped.orphans_reclaimed, 1);
    assert!(store.blob.get(&orphan).await.is_err());
    Ok(())
}

/// A [`BlobStore`] that omits one specified key from every `list` while still
/// storing, serving, and deleting it normally — models an eventually-consistent
/// gateway whose LIST drops a mid-chain op-log object. Crucially the object is
/// never LISTED, so nothing is ever fetched for it and no GET fails: the chain
/// break it induces is quarantined quietly, WITHOUT tripping `read_verified`'s
/// systemic-outage guard (which keys on fetch-caused loss).
struct OplogListHidingBlob {
    inner: MemoryBlobStore,
    hidden: Mutex<Option<String>>,
}

impl OplogListHidingBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            hidden: Mutex::new(None),
        }
    }

    /// Hide `key` from every subsequent `list`.
    fn hide(&self, key: String) {
        *self.hidden.lock().unwrap_or_else(PoisonError::into_inner) = Some(key);
    }
}

#[async_trait::async_trait]
impl BlobStore for OplogListHidingBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let mut keys = self.inner.list(prefix).await?;
        // Clone the hidden key out and drop the guard on the same line — no
        // `.await` is ever held across the lock.
        let hidden = self
            .hidden
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hidden) = hidden {
            keys.retain(|k| *k != hidden);
        }
        Ok(keys)
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// A transient LIST omission that quarantines an author's op tail must never
/// let the sweep reap that author's still-live note blobs. The gateway drops
/// one MID-chain op-log object from the listing (zero failed GETs, so
/// `read_verified`'s outage guard stays silent); the resulting chain break
/// quarantines every op after the gap, dropping their `object_key`s from the
/// referenced set — so a naive sweep sees live note blobs as orphans and, past
/// the grace window, deletes bodies whose ops re-converge on a later, healed
/// read. The sweep must refuse rather than delete against that partial view.
#[tokio::test]
async fn sweep_refuses_to_reap_note_blobs_when_a_chain_break_quarantines_ops() -> TestResult {
    let blob = Arc::new(OplogListHidingBlob::new());
    let store = store_over(blob.clone() as Arc<dyn BlobStore>, SOLO_SEED)?;

    // Three writes by one author => a three-op chain (op1 <- op2 <- op3).
    // Capture each note's live ciphertext-blob key up front.
    let mut keys = Vec::new();
    for n in 0..3 {
        let mut input = sample_input();
        input.summary = format!("note {n} in a single author chain");
        input.body = format!("distinct body for note {n}");
        let id = store.remember(input).await?;
        keys.push(
            store
                .index
                .locate(id)?
                .ok_or("each note must be indexed")?
                .object_key,
        );
    }

    // Hide the MIDDLE op object (a mid-chain LIST omission). Op-log keys sort by
    // zero-padded lamport, so index 1 of three is op2. op3 then has no rooted
    // predecessor and is quarantined; op2's own note blob is merely unreferenced.
    // Both remain live notes.
    let team_oplog = format!("{}/_oplog/", store.team());
    let mut op_keys = blob.list(&team_oplog).await?;
    op_keys.sort();
    assert_eq!(op_keys.len(), 3, "one op object per write");
    blob.hide(op_keys[1].clone());

    // Precondition: the omission quarantines the tail with no failed GET, and
    // the at-risk note blobs are absent from the referenced set.
    let (ops, quarantined) = store
        .oplog
        .read_all_reporting_quarantine(store.team())
        .await?;
    assert!(
        !quarantined.is_empty(),
        "the mid-chain omission must quarantine the author's tail"
    );
    assert!(
        !ops.iter()
            .any(|op| op.object_key == keys[1] || op.object_key == keys[2]),
        "the omitted and quarantined ops' note blobs must be unreferenced in this read"
    );

    // grace = ZERO removes the age defense, isolating the quarantine hazard: a
    // naive sweep would now reap keys[1] and keys[2] as orphans.
    let swept = store
        .sweep_orphan_blobs_unchecked(Duration::ZERO, false)
        .await;
    assert!(
        swept.is_err(),
        "the sweep must refuse when a chain break leaves the referenced set incomplete, got {swept:?}"
    );
    // The refusal must point the operator at the IN-PRODUCT remediation
    // for the persistent case, not at manual bucket surgery.
    match &swept {
        Err(MemError::Storage(msg)) => assert!(
            msg.contains("admin quarantine"),
            "the refusal must name `admin quarantine` as the persistent-case remediation: {msg}"
        ),
        other => {
            return Err(
                format!("the refused sweep must be a storage refusal, got {other:?}").into(),
            );
        }
    }
    for key in &keys {
        assert!(
            store.blob.get(key).await.is_ok(),
            "every live note's ciphertext blob must survive the refused sweep: {key}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn sweep_dry_run_reports_orphans_without_deleting() -> TestResult {
    let store = test_store()?;
    let orphan = orphan_key(&store)?;
    store.blob.put(&orphan, b"orphan".to_vec()).await?;

    let report = store
        .sweep_orphan_blobs_unchecked(Duration::ZERO, true)
        .await?;
    assert_eq!(report.orphans_found, 1, "the orphan is found");
    assert_eq!(report.orphans_reclaimed, 0, "a dry run deletes nothing");
    assert!(
        store.blob.get(&orphan).await.is_ok(),
        "the orphan survives a dry run"
    );
    Ok(())
}

// ---- Persistent-quarantine remediation (`remove_quarantined_op`) ----

/// A validly-signed op for `seed`'s identity naming `prev` as its
/// predecessor — the raw material of a fork: appended beside an op that
/// already has a successor, it is exactly the planted sibling (or the
/// durable re-minted append) a PERSISTENT quarantine is made of.
fn signed_op_with_prev(seed: [u8; 32], prev: Blake3Hash, lamport: u64) -> Result<Op, MemError> {
    let signer = Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)?;
    Ok(Op::create_signed(
        &signer,
        crate::oplog::OpContent {
            op_id: Ulid::new(),
            lamport,
            key_epoch: 0,
            kind: OpKind::Remember,
            note_id: NoteId::new(),
            object_key: format!("{TEAM}/thebrain/fork-sibling/{lamport}"),
            cid: content_hash(b"fork sibling ciphertext"),
            prev_op_hash: prev,
        },
    ))
}

/// The sorted op-object keys under the test team's op-log prefix. Keys
/// sort by zero-padded lamport, so index order is chain order for a
/// single honest author.
async fn oplog_keys_sorted(blob: &Arc<dyn BlobStore>) -> Result<Vec<String>, MemError> {
    let mut keys = blob.list(&format!("{TEAM}/_oplog/")).await?;
    keys.sort();
    Ok(keys)
}

/// Append `op` to the test team's op-log and return the bucket key the
/// append created — found by diffing the listing, so the test never
/// re-derives the op-log's private key scheme.
async fn append_returning_key(
    store: &MemoryStore,
    blob: &Arc<dyn BlobStore>,
    op: &Op,
) -> Result<String, Box<dyn std::error::Error>> {
    let before: std::collections::HashSet<String> = blob
        .list(&format!("{TEAM}/_oplog/"))
        .await?
        .into_iter()
        .collect();
    store.oplog.append(TEAM, op).await?;
    blob.list(&format!("{TEAM}/_oplog/"))
        .await?
        .into_iter()
        .find(|key| !before.contains(key))
        .ok_or_else(|| "the append must add exactly one new op object".into())
}

/// Three distinct writes so the author has a three-op chain (op1 <- op2 <-
/// op3) whose surviving branch outranks any single planted sibling.
async fn remember_three(store: &MemoryStore) -> TestResult {
    for n in 0..3 {
        let mut input = sample_input();
        input.summary = format!("note {n} of a three-op quarantine fixture");
        input.body = format!("distinct body {n} for the quarantine fixture");
        store.remember(input).await?;
    }
    Ok(())
}

#[tokio::test]
async fn removing_a_fork_losing_op_object_heals_the_author_chain() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(blob.clone(), SOLO_SEED)?;
    remember_three(&store).await?;

    // Fork the chain at op1: the sibling's lone-op branch loses to the
    // op2 <- op3 continuation, so it is quarantined on every read.
    let ops = store.oplog.read_all(TEAM).await?;
    let sibling = signed_op_with_prev(SOLO_SEED, ops[0].hash(), 2)?;
    let sibling_key = append_returning_key(&store, &blob, &sibling).await?;

    // Precondition: the fork quarantines the sibling, and the sweep the
    // refusal message points at is refused.
    let (_, quarantined) = store.oplog.read_all_reporting_quarantine(TEAM).await?;
    assert!(
        !quarantined.is_empty(),
        "the planted sibling must quarantine the author before removal"
    );
    assert!(
        store
            .sweep_orphan_blobs_unchecked(Duration::ZERO, true)
            .await
            .is_err(),
        "the sweep must be refused while the quarantine stands"
    );

    let removal = store.remove_quarantined_op(&sibling_key).await?;
    assert_eq!(removal.removed.object_key, sibling_key);
    assert_eq!(
        removal.removed.op_hash,
        sibling.hash(),
        "the removal reports the exact op both reads classified"
    );
    assert!(
        removal.author_chain_whole,
        "deleting the lone losing sibling must heal the chain on re-read"
    );
    assert_eq!(removal.remaining_dropped_ops, 0);

    assert!(
        blob.get(&sibling_key).await.is_err(),
        "the losing object must actually be deleted from the bucket"
    );
    let (ops_after, quarantined_after) = store.oplog.read_all_reporting_quarantine(TEAM).await?;
    assert!(
        quarantined_after.is_empty(),
        "no quarantine may remain after the remediation: {quarantined_after:?}"
    );
    assert_eq!(ops_after.len(), 3, "every honest op survives");

    // The loop this feature closes: the orphan sweep proceeds again.
    assert!(
        store
            .sweep_orphan_blobs_unchecked(Duration::ZERO, true)
            .await
            .is_ok(),
        "the sweep must proceed once the persistent quarantine is remediated"
    );
    Ok(())
}

#[tokio::test]
async fn quarantine_removal_refuses_a_gap_classified_drop() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(blob.clone(), SOLO_SEED)?;
    remember_three(&store).await?;

    // A PERSISTENT gap: the mid-chain op object is genuinely gone, so op3
    // dangles. op3 is an honest signed write — deleting it would destroy
    // real data and the gap would remain.
    let op_keys = oplog_keys_sorted(&blob).await?;
    assert_eq!(op_keys.len(), 3, "one op object per write");
    blob.delete(&op_keys[1]).await?;

    let refused = store.remove_quarantined_op(&op_keys[2]).await;
    match refused {
        Err(MemError::Storage(msg)) => assert!(
            msg.contains("gap-classified"),
            "the refusal must explain the gap rail, got: {msg}"
        ),
        other => {
            return Err(format!("a gap-classified drop must be refused, got {other:?}").into());
        }
    }
    assert!(
        blob.get(&op_keys[2]).await.is_ok(),
        "the honest dangling tail op must never be deleted"
    );
    Ok(())
}

/// A [`BlobStore`] that omits one configured key from exactly ONE `list`
/// call (the next one), then serves normally — the transient
/// eventual-consistency lag where an op object is missing from the first
/// of two back-to-back listings. The double-read removal rail exists for
/// precisely this shape: when the two reads disagree, nothing is deleted.
struct ListOmittingOnceBlob {
    inner: MemoryBlobStore,
    hide_next: Mutex<Option<String>>,
}

impl ListOmittingOnceBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            hide_next: Mutex::new(None),
        }
    }

    /// Hide `key` from the NEXT `list` call only.
    fn hide_next(&self, key: String) {
        *self
            .hide_next
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(key);
    }
}

#[async_trait::async_trait]
impl BlobStore for ListOmittingOnceBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let mut keys = self.inner.list(prefix).await?;
        // `take()` consumes the arming in the same lock acquisition — no
        // `.await` runs while the guard lives.
        let hidden = self
            .hide_next
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(hidden) = hidden {
            keys.retain(|k| *k != hidden);
        }
        Ok(keys)
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// The double-read rail: a quarantine only ONE of the two fresh reads
/// observes must never trigger a delete — a transient listing omission is
/// indistinguishable, at one read's granularity, from a real fork.
#[tokio::test]
async fn quarantine_removal_refuses_when_the_two_reads_disagree() -> TestResult {
    let blob = Arc::new(ListOmittingOnceBlob::new());
    let store = store_over(blob.clone() as Arc<dyn BlobStore>, SOLO_SEED)?;
    remember_three(&store).await?;

    let ops = store.oplog.read_all(TEAM).await?;
    let sibling = signed_op_with_prev(SOLO_SEED, ops[0].hash(), 2)?;
    let sibling_key = {
        let blob_dyn: Arc<dyn BlobStore> = blob.clone();
        append_returning_key(&store, &blob_dyn, &sibling).await?
    };

    // The FIRST of the removal's two reads lists a world without the
    // sibling (chain whole, nothing quarantined); the second would see it.
    blob.hide_next(sibling_key.clone());
    let refused = store.remove_quarantined_op(&sibling_key).await;
    match refused {
        Err(MemError::Storage(msg)) => assert!(
            msg.contains("not among the dropped ops"),
            "the double-read rail must refuse when a read does not report the drop, got: {msg}"
        ),
        other => {
            return Err(
                format!("a one-read-only quarantine must be refused, got {other:?}").into(),
            );
        }
    }
    assert!(
        blob.get(&sibling_key).await.is_ok(),
        "nothing may be deleted when the two reads disagree"
    );

    // Discriminating check: with the listing healed, an inspection DOES
    // classify the sibling as a removable fork loser — proving the
    // refusal above came from the rail, not from the drop being
    // unobservable altogether.
    let details = store.inspect_quarantine().await?;
    let dropped = details
        .iter()
        .flat_map(|detail| detail.dropped.iter())
        .find(|dropped| dropped.object_key == sibling_key)
        .ok_or("the healed listing must classify the planted sibling")?;
    assert_eq!(dropped.class, crate::oplog::DropClass::ForkLoser);
    Ok(())
}

#[tokio::test]
async fn quarantine_removal_refuses_an_object_key_not_among_the_drops() -> TestResult {
    let store = test_store()?;
    remember_three(&store).await?;

    // Correctly-prefixed but naming no dropped op (the chain is whole):
    // unknown keys and surviving-chain keys take the same refusal.
    let bogus = format!(
        "{TEAM}/_oplog/{:020}_{}_{}",
        42,
        Ulid::new(),
        "ab".repeat(32)
    );
    let refused = store.remove_quarantined_op(&bogus).await;
    match refused {
        Err(MemError::Storage(msg)) => assert!(
            msg.contains("not among the dropped ops"),
            "an unknown object key must be refused, got: {msg}"
        ),
        other => {
            return Err(format!("an unknown object key must be refused, got {other:?}").into());
        }
    }
    Ok(())
}

#[tokio::test]
async fn quarantine_removal_refuses_a_key_outside_the_oplog_namespace() -> TestResult {
    let store = test_store()?;
    let live_key = format!("{TEAM}/thebrain/{}/ver_{}", NoteId::new(), Ulid::new());
    let refused = store.remove_quarantined_op(&live_key).await;
    match refused {
        Err(MemError::Storage(msg)) => assert!(
            msg.contains("op-log prefix"),
            "a non-op-log key must be refused by the namespace rail, got: {msg}"
        ),
        other => {
            return Err(format!("a non-op-log key must be refused, got {other:?}").into());
        }
    }
    Ok(())
}

/// A multi-op losing branch must be dismantled LEAF-FIRST: deleting the
/// branch point first would strand its successors as gap orphans the gap
/// rail then refuses forever, turning a recoverable state into a stuck
/// one. The non-leaf refusal keeps every step of the remediation
/// in-product.
#[tokio::test]
async fn quarantine_removal_walks_a_losing_branch_leaf_first() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(blob.clone(), SOLO_SEED)?;
    remember_three(&store).await?;

    // A two-op losing branch off op1: s1 <- s2. Both branches have height
    // 2 from op1, so selection falls to the `(lamport, op_id, hash)` tie
    // break, and op2 (lamport 2) deterministically beats s1 (lamport 8).
    let ops = store.oplog.read_all(TEAM).await?;
    let s1 = signed_op_with_prev(SOLO_SEED, ops[0].hash(), 8)?;
    let s1_key = append_returning_key(&store, &blob, &s1).await?;
    let s2 = signed_op_with_prev(SOLO_SEED, s1.hash(), 9)?;
    let s2_key = append_returning_key(&store, &blob, &s2).await?;

    // The branch point is refused while its successor is still listed.
    let refused = store.remove_quarantined_op(&s1_key).await;
    match refused {
        Err(MemError::Storage(msg)) => assert!(
            msg.contains("leaf-first"),
            "a non-leaf fork loser must be refused with the leaf-first rail, got: {msg}"
        ),
        other => {
            return Err(format!("a non-leaf fork loser must be refused, got {other:?}").into());
        }
    }
    assert!(
        blob.get(&s1_key).await.is_ok(),
        "the branch point survives its refused removal"
    );

    // Leaf first: s2 goes, but the author is not yet whole.
    let first = store.remove_quarantined_op(&s2_key).await?;
    assert!(
        !first.author_chain_whole,
        "removing the leaf alone leaves the branch point quarantined"
    );
    assert_eq!(first.remaining_dropped_ops, 1);

    // Then the branch point, now a leaf itself: the chain heals.
    let second = store.remove_quarantined_op(&s1_key).await?;
    assert!(second.author_chain_whole);
    assert_eq!(second.remaining_dropped_ops, 0);

    let (ops_after, quarantined_after) = store.oplog.read_all_reporting_quarantine(TEAM).await?;
    assert!(quarantined_after.is_empty());
    assert_eq!(ops_after.len(), 3, "the honest chain is intact");
    Ok(())
}

/// A [`BlobStore`] that serves the stored bytes for one configured key on
/// the FIRST `get` after arming, then a configured alternate payload on
/// every later `get` of that key — the bucket-side byte swap the removal
/// path's hash-agreement rail exists to catch. Op-log keys are not
/// content-addressed, so the same key can serve two DIFFERENT, each
/// individually valid, signed ops across successive reads; a removal that
/// content-samples the key only once cannot notice.
struct SwapOnLaterGetsBlob {
    inner: MemoryBlobStore,
    swap: Mutex<Option<SwapArming>>,
}

/// One armed swap: `key`'s first post-arming `get` serves the stored
/// bytes; every later `get` serves `alternate`.
struct SwapArming {
    key: String,
    alternate: Vec<u8>,
    gets_seen: usize,
}

impl SwapOnLaterGetsBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            swap: Mutex::new(None),
        }
    }

    /// Serve `alternate` for every `get` of `key` after the next one.
    fn swap_after_first_get(&self, key: String, alternate: Vec<u8>) {
        *self.swap.lock().unwrap_or_else(PoisonError::into_inner) = Some(SwapArming {
            key,
            alternate,
            gets_seen: 0,
        });
    }
}

#[async_trait::async_trait]
impl BlobStore for SwapOnLaterGetsBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        // Decide under the lock, release it before any `.await`.
        let swapped = {
            let mut swap = self.swap.lock().unwrap_or_else(PoisonError::into_inner);
            match swap.as_mut() {
                Some(arming) if arming.key == key => {
                    arming.gets_seen += 1;
                    if arming.gets_seen >= 2 {
                        Some(arming.alternate.clone())
                    } else {
                        None
                    }
                }
                Some(_) | None => None,
            }
        };
        if let Some(bytes) = swapped {
            return Ok(bytes);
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

/// The hash-agreement rail must be LIVE: when the bucket serves different
/// (each individually valid, signed) bytes at the candidate key across the
/// removal's two verification reads, the removal must refuse. This is only
/// possible if the removal path's content reads are genuinely independent —
/// the candidate key must be evicted from the verified-op cache before each
/// read, or the second read reuses the first read's cached op and the
/// comparison can never fail (the dead-rail defect this test pins).
#[tokio::test]
async fn quarantine_removal_refuses_when_the_bucket_swaps_bytes_between_the_reads() -> TestResult {
    let blob = Arc::new(SwapOnLaterGetsBlob::new());
    let store = store_over(blob.clone() as Arc<dyn BlobStore>, SOLO_SEED)?;
    remember_three(&store).await?;

    // Two DIFFERENT, individually valid signed siblings of op1: either
    // one, alone, classifies as a removable fork-loser leaf when served at
    // the sibling's listed key.
    let ops = store.oplog.read_all(TEAM).await?;
    let stored = signed_op_with_prev(SOLO_SEED, ops[0].hash(), 8)?;
    let swapped = signed_op_with_prev(SOLO_SEED, ops[0].hash(), 8)?;
    assert_ne!(
        stored.hash(),
        swapped.hash(),
        "the swap must be genuinely different content (distinct op_id), not a re-serve"
    );
    let sibling_key = {
        let blob_dyn: Arc<dyn BlobStore> = blob.clone();
        append_returning_key(&store, &blob_dyn, &stored).await?
    };

    // The removal's FIRST verification read sees `stored`; the second (and
    // any later) get of the same key serves `swapped` instead.
    blob.swap_after_first_get(sibling_key.clone(), serde_json::to_vec(&swapped)?);

    let refused = store.remove_quarantined_op(&sibling_key).await;
    match refused {
        Err(MemError::Storage(msg)) => assert!(
            msg.contains("changed between the two verification reads"),
            "a between-reads byte swap must trip the hash-agreement rail, got: {msg}"
        ),
        other => {
            return Err(format!(
                "a between-reads byte swap must refuse the removal, got {other:?}"
            )
            .into());
        }
    }
    // Checked via `list` (which the fake never rewrites), not `get` (which
    // it does): nothing may be deleted on a voided verdict.
    let blob_dyn: Arc<dyn BlobStore> = blob.clone();
    assert!(
        blob_dyn
            .list(&format!("{TEAM}/_oplog/"))
            .await?
            .contains(&sibling_key),
        "nothing may be deleted when the two reads saw different bytes"
    );
    Ok(())
}

/// A [`BlobStore`] that starts including one extra `(key, bytes)` object
/// in listings (and serving it on `get`) only after a configured number of
/// further `list` calls on that key's prefix — a write landing in the
/// bucket at a chosen point of an ongoing multi-read flow.
struct InjectKeyAfterListsBlob {
    inner: MemoryBlobStore,
    injection: Mutex<Option<Injection>>,
}

/// One armed injection: after `after_lists` more matching `list` calls,
/// `key` appears in listings and `bytes` answer its `get`.
struct Injection {
    after_lists: usize,
    key: String,
    bytes: Vec<u8>,
}

impl InjectKeyAfterListsBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            injection: Mutex::new(None),
        }
    }

    /// Make `key` (served as `bytes`) appear in every `list` of its prefix
    /// after `after_lists` more such calls.
    fn inject_after_lists(&self, after_lists: usize, key: String, bytes: Vec<u8>) {
        *self
            .injection
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Injection {
            after_lists,
            key,
            bytes,
        });
    }
}

#[async_trait::async_trait]
impl BlobStore for InjectKeyAfterListsBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        // Decide under the lock, release it before any `.await`.
        let injected = {
            let injection = self
                .injection
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match injection.as_ref() {
                Some(inj) if inj.after_lists == 0 && inj.key == key => Some(inj.bytes.clone()),
                Some(_) | None => None,
            }
        };
        if let Some(bytes) = injected {
            return Ok(bytes);
        }
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let mut keys = self.inner.list(prefix).await?;
        let mut injection = self
            .injection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(inj) = injection.as_mut()
            && inj.key.starts_with(prefix)
        {
            if inj.after_lists > 0 {
                inj.after_lists -= 1;
            } else {
                keys.push(inj.key.clone());
                keys.sort();
            }
        }
        Ok(keys)
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// The pre-delete freshness rail: a successor of the candidate appearing
/// between the second verification read's LIST and the delete must refuse
/// the removal — deleting the candidate then would strand that successor
/// as a gap orphan the gap rail refuses forever. The fake injects the
/// child key into the third op-log LIST after arming: the two
/// verification reads (one LIST each) see the old world, and the
/// freshness LIST taken immediately before the delete sees the child.
#[tokio::test]
async fn quarantine_removal_refuses_when_the_log_moves_between_inspection_and_delete() -> TestResult
{
    let blob = Arc::new(InjectKeyAfterListsBlob::new());
    let store = store_over(blob.clone() as Arc<dyn BlobStore>, SOLO_SEED)?;
    remember_three(&store).await?;

    let ops = store.oplog.read_all(TEAM).await?;
    let sibling = signed_op_with_prev(SOLO_SEED, ops[0].hash(), 8)?;
    let sibling_key = {
        let blob_dyn: Arc<dyn BlobStore> = blob.clone();
        append_returning_key(&store, &blob_dyn, &sibling).await?
    };

    // An honest same-identity append naming the candidate as predecessor,
    // under its canonical key (which carries the author-key suffix the
    // freshness rail scopes on).
    let child = signed_op_with_prev(SOLO_SEED, sibling.hash(), 9)?;
    let child_key = format!(
        "{TEAM}/_oplog/{:020}_{}_{}",
        child.lamport,
        child.op_id,
        child.author_key.to_hex()
    );
    blob.inject_after_lists(2, child_key, serde_json::to_vec(&child)?);

    let refused = store.remove_quarantined_op(&sibling_key).await;
    match refused {
        Err(MemError::Storage(msg)) => assert!(
            msg.contains("moved since inspection"),
            "a post-inspection append must trip the freshness rail, got: {msg}"
        ),
        other => {
            return Err(format!(
                "a child appearing between inspection and delete must refuse the \
                 removal, got {other:?}"
            )
            .into());
        }
    }
    let blob_dyn: Arc<dyn BlobStore> = blob.clone();
    assert!(
        blob_dyn
            .list(&format!("{TEAM}/_oplog/"))
            .await?
            .contains(&sibling_key),
        "the candidate must survive a refused removal — deleting it would strand \
         the just-appeared child as a forever-refused gap orphan"
    );
    Ok(())
}

/// A [`BlobStore`] decorator whose `_oplog/` prefix listings return empty while
/// team-wide and `_heads/` listings still return the underlying keys — simulating
/// a gateway prefix-listing glitch that hides the op-log while note blobs and
/// signed author head pointers remain visible.
struct EmptyOplogListingBlob {
    inner: MemoryBlobStore,
    hide_oplog: AtomicBool,
}

impl EmptyOplogListingBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            hide_oplog: AtomicBool::new(false),
        }
    }

    fn arm(&self) {
        self.hide_oplog.store(true, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl BlobStore for EmptyOplogListingBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        if self.hide_oplog.load(Ordering::SeqCst) && prefix.ends_with("/_oplog/") {
            return Ok(Vec::new());
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

#[tokio::test]
async fn sweep_refuses_empty_oplog_when_note_blobs_and_heads_exist() -> TestResult {
    let fake = Arc::new(EmptyOplogListingBlob::new());
    let blob: Arc<dyn BlobStore> = fake.clone();
    let store = store_over(blob.clone(), SOLO_SEED)?;

    let id = store.remember(sample_input()).await?;
    let live_key = store
        .index
        .locate(id)?
        .ok_or("live note must be indexed")?
        .object_key;

    // Arm the gateway glitch so `_oplog/` lists as empty even though a signed
    // head pointer under `{team}/_heads/` and the live 4-segment note blob exist.
    fake.arm();

    let res = store
        .sweep_orphan_blobs_unchecked(Duration::ZERO, false)
        .await;
    assert!(
        matches!(res, Err(MemError::Storage(ref msg)) if msg.contains("zero referenced")),
        "sweep must refuse deletion when _oplog/ is empty while note blobs and _heads/ exist, got {res:?}"
    );
    assert!(
        blob.get(&live_key).await.is_ok(),
        "the live note blob must survive untouched when the empty-oplog guard fires"
    );
    Ok(())
}

#[tokio::test]
async fn unverified_junk_under_heads_does_not_wedge_orphan_sweep() -> TestResult {
    let store = test_store()?;
    let orphan = orphan_key(&store)?;
    store
        .blob
        .put(&orphan, b"first-write crash orphan".to_vec())
        .await?;

    // Plant unverified garbage at `{team}/_heads/junk`: `read_heads` skips
    // malformed/unverified objects, so a genuine first-write crash orphan is
    // still swept rather than wedging GC forever.
    let junk_head_key = format!("{}/_heads/junk", store.team());
    store
        .blob
        .put(&junk_head_key, b"not a signed HeadPointer".to_vec())
        .await?;

    let report = store
        .sweep_orphan_blobs_unchecked(Duration::ZERO, false)
        .await?;
    assert_eq!(report.orphans_found, 1);
    assert_eq!(report.orphans_reclaimed, 1);
    assert!(
        store.blob.get(&orphan).await.is_err(),
        "orphan blob must be reclaimed despite unverified junk under _heads/"
    );
    assert!(
        store.blob.get(&junk_head_key).await.is_ok(),
        "_heads/ namespace object itself is never touched by the note-blob sweep"
    );
    Ok(())
}

#[tokio::test]
async fn verified_authorized_head_missing_from_oplog_refuses_sweep_while_evicted_member_cannot_dos()
-> TestResult {
    let blob = Arc::new(OplogListHidingBlob::new());
    let store = store_over(blob.clone() as Arc<dyn BlobStore>, SOLO_SEED)?;

    // Two writes by the team founder: op1 <- op2. Hiding the TAIL op (op2) from
    // `_oplog/` LIST causes ZERO chain-break quarantine (op1 is genesis-rooted
    // with no gap), so only the verified `_heads/` tail check protects op2's
    // live ciphertext blob!
    let mut live_keys = Vec::new();
    for n in 0..2 {
        let mut input = sample_input();
        input.summary = format!("tail-protected note {n}");
        input.body = format!("tail-protected body {n}");
        let id = store.remember(input).await?;
        live_keys.push(
            store
                .index
                .locate(id)?
                .ok_or("each note must be indexed")?
                .object_key,
        );
    }

    let mut op_keys = blob.list(&format!("{}/_oplog/", store.team())).await?;
    op_keys.sort();
    assert_eq!(op_keys.len(), 2);
    // Hide the tail op (`op_keys[1]`): `referenced` is NON-EMPTY (`op1` is
    // still visible) and `quarantined` is EMPTY, isolating the verified head
    // check on `op2`.
    blob.hide(op_keys[1].clone());

    let res = store
        .sweep_orphan_blobs_unchecked(Duration::ZERO, false)
        .await;
    assert!(
        matches!(res, Err(MemError::Storage(ref msg)) if msg.contains("verified head pointer")),
        "verified authorized head whose tip_hash is absent from _oplog/ must refuse sweep, got {res:?}"
    );
    for key in &live_keys {
        assert!(
            store.blob.get(key).await.is_ok(),
            "live note blob must survive when tail op is missing from _oplog/: {key}"
        );
    }

    // Restore the honest op-log listing, lock membership to the founder alone,
    // and have an evicted/non-member identity publish a validly-signed
    // `HeadPointer` naming a nonexistent `tip_hash`: GC must NOT be wedged.
    *blob.hidden.lock().unwrap_or_else(PoisonError::into_inner) = None;
    store
        .publish_membership(std::collections::BTreeSet::from([store.author.clone()]))
        .await?;

    let outsider = Sr25519Signer::from_seed_with_prefix(&[0xEE; 32], NetworkPrefix::HIPPIUS)?;
    let bogus_head = crate::HeadPointer::create_signed(
        &outsider,
        store.team(),
        99,
        content_hash(b"nonexistent-evicted-tip"),
    );
    let blob_dyn: Arc<dyn BlobStore> = blob.clone();
    crate::publish_head(&blob_dyn, store.team(), &bogus_head).await?;

    let orphan = orphan_key(&store)?;
    store.blob.put(&orphan, b"reapable orphan".to_vec()).await?;

    let report = store
        .sweep_orphan_blobs_unchecked(Duration::ZERO, false)
        .await?;
    assert_eq!(
        report.orphans_reclaimed, 1,
        "an unauthorized/evicted member's HeadPointer must not DoS sweep_orphan_blobs"
    );
    Ok(())
}

#[tokio::test]
async fn a_real_sweep_below_the_minimum_grace_is_refused_in_the_store() -> TestResult {
    // The floor used to live only in the CLI, so any other caller of the
    // store could delete a blob whose op was still being appended.
    let store = test_store()?;
    store.remember(sample_input()).await?;
    let short = MIN_GC_GRACE.saturating_sub(Duration::from_secs(1));
    let refused = store.sweep_orphan_blobs(short, false).await;
    assert!(
        matches!(refused, Err(MemError::Malformed(_))),
        "got {refused:?}"
    );
    assert!(
        store.sweep_orphan_blobs(Duration::ZERO, true).await.is_ok(),
        "a dry run deletes nothing, so it may preview at any window"
    );
    assert!(store.sweep_orphan_blobs(MIN_GC_GRACE, false).await.is_ok());
    Ok(())
}
