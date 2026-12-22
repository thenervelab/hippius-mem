use super::*;

/// An [`AuditAnchor`] whose FIRST `anchor` call never resolves (so a caller's
/// timeout cancels it mid-commit) and whose subsequent calls behave like a
/// [`RecordingAnchor`] — proving a leaf cancelled mid-commit is not lost.
struct BlockOnceThenRecord {
    tripped: AtomicBool,
    inner: RecordingAnchor,
}

impl BlockOnceThenRecord {
    fn new() -> Self {
        Self {
            tripped: AtomicBool::new(false),
            inner: RecordingAnchor::new(),
        }
    }
}

#[async_trait::async_trait]
impl AuditAnchor for BlockOnceThenRecord {
    async fn anchor(&self, root: Blake3Hash, meta: BatchMeta) -> Result<AnchorReceipt, MemError> {
        if !self.tripped.swap(true, Ordering::SeqCst) {
            // Never resolves: the caller's timeout drops this future mid-commit.
            std::future::pending::<()>().await;
        }
        self.inner.anchor(root, meta).await
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[tokio::test]
async fn cancelled_anchor_commit_returns_its_leaves_to_pending() -> TestResult {
    // [17] A commit cancelled between `drain_batch` and completion must not lose
    // the drained batch: without the drop guard those ops would get no anchor
    // proof, ever. Threshold 16 so the write does not auto-anchor; `flush`
    // triggers the commit, and a timeout cancels it mid-anchor.
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_with(
        blob.clone(),
        SOLO_SEED,
        Arc::new(BlockOnceThenRecord::new()),
        16,
    )?;
    store.remember(sample_input()).await?;

    let cancelled =
        tokio::time::timeout(std::time::Duration::from_millis(50), store.flush_anchors()).await;
    assert!(
        cancelled.is_err(),
        "the commit future is cancelled by the timeout while the anchor sink blocks"
    );

    // The leaf was returned to pending, so a second flush (the anchor now
    // succeeds) still finds it and seals a record. Without the guard the leaf is
    // gone and this flush anchors nothing.
    let receipt = store.flush_anchors().await?;
    assert!(
        receipt.is_some(),
        "the leaf cancelled mid-commit was returned to pending and re-anchored"
    );
    let records = read_anchor_records(&blob, TEAM).await?;
    assert_eq!(records.len(), 1, "the retained leaf's batch is persisted");
    assert_eq!(records[0].leaves.len(), 1, "exactly the one retained leaf");
    Ok(())
}

#[test]
fn anchor_proof_for_skips_a_forged_record() -> TestResult {
    // M3: a record that COVERS the op but whose stored `root` does not commit its
    // leaves must not yield a proof — `history` would otherwise return an
    // `AnchorProof` that only looks authoritative. A well-formed record does.
    let op_hash = content_hash(b"the-op");
    let leaves = vec![op_hash, content_hash(b"sibling")];
    let honest_root = merkle_root(&leaves);
    let forged_root = content_hash(b"not-the-merkle-root");

    let forged = AnchorRecord {
        seq: 0,
        author_key: VerifyingKey::new([0xAA; 32]),
        root: forged_root,
        meta: BatchMeta {
            team: TEAM.to_string(),
            first_lamport: 0,
            last_lamport: 0,
            op_count: leaves.len(),
        },
        leaves: leaves.clone(),
        receipt: AnchorReceipt {
            root: forged_root,
            reference: AnchorRef::Local { seq: 0 },
        },
        sig: None,
    };
    let forged_records = [forged];
    let forged_roots: Vec<Blake3Hash> = forged_records
        .iter()
        .map(|r| merkle_root(&r.leaves))
        .collect();
    assert!(
        anchor_proof_for(&forged_records, &forged_roots, op_hash)?.is_none(),
        "a forged record (root != merkle_root(leaves)) must not yield a proof"
    );

    let honest = AnchorRecord {
        seq: 1,
        author_key: VerifyingKey::new([0xBB; 32]),
        root: honest_root,
        meta: BatchMeta {
            team: TEAM.to_string(),
            first_lamport: 0,
            last_lamport: 0,
            op_count: leaves.len(),
        },
        leaves,
        receipt: AnchorReceipt {
            root: honest_root,
            reference: AnchorRef::Local { seq: 1 },
        },
        sig: None,
    };
    let honest_records = [honest];
    let honest_roots: Vec<Blake3Hash> = honest_records
        .iter()
        .map(|r| merkle_root(&r.leaves))
        .collect();
    assert!(
        anchor_proof_for(&honest_records, &honest_roots, op_hash)?.is_some(),
        "a well-formed record must yield a proof"
    );
    Ok(())
}

/// Ops an earlier process left below the batch threshold, and did not flush
/// (it crashed), are anchored by the next process's flush. Pending leaves
/// lived only in memory, so the flush anchored only the two ops of its own
/// process.
#[tokio::test]
async fn ops_an_earlier_process_left_unanchored_are_anchored_later() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let earlier = store_with(Arc::clone(&blob), SOLO_SEED, Arc::new(NoopAnchor), 16)?;
    for n in 0..3 {
        earlier.remember(numbered_input(n)).await?;
    }
    drop(earlier);

    let later = store_with(Arc::clone(&blob), SOLO_SEED, Arc::new(NoopAnchor), 16)?;
    for n in 3..5 {
        later.remember(numbered_input(n)).await?;
    }
    later.flush_anchors().await?;

    let leaves: usize = read_anchor_records(&blob, TEAM)
        .await?
        .iter()
        .map(|record| record.leaves.len())
        .sum();
    assert_eq!(
        leaves, 5,
        "the earlier process's three ops are in the batch too"
    );
    Ok(())
}

/// A record under this author's anchor prefix at seq `u64::MAX` that this
/// author never signed (here a copy of its real record with the seq and
/// Lamport range raised) does not stop its anchoring: the next batch lands
/// at seq 1 and holds the new op. The seq used to be one past the highest
/// key, so that one object failed every later batch of the author.
#[tokio::test]
async fn a_planted_anchor_record_at_the_last_seq_does_not_stop_anchoring() -> TestResult {
    // Yielding, so the timeout below can fire on a loop that never ends; the
    // in-memory store alone completes every call without returning to the
    // runtime.
    let blob: Arc<dyn BlobStore> = Arc::new(YieldingBlob(MemoryBlobStore::default()));
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?;
    store.remember(numbered_input(0)).await?;
    store.flush_anchors().await?;
    let mut planted = read_anchor_records(&blob, TEAM)
        .await?
        .pop()
        .ok_or("the first batch was anchored")?;
    planted.seq = u64::MAX;
    planted.meta.last_lamport = u64::MAX;
    let key = format!(
        "{TEAM}/_anchors/{}/{:020}",
        store.author_key().to_hex(),
        u64::MAX
    );
    blob.put(&key, serde_json::to_vec(&planted)?).await?;

    let later = store_over(Arc::clone(&blob), SOLO_SEED)?;
    later.remember(numbered_input(1)).await?;
    let flushed = tokio::time::timeout(Duration::from_mins(1), later.flush_anchors()).await??;

    assert!(flushed.is_some(), "the new op was anchored");
    let seqs: Vec<u64> = read_anchor_records(&blob, TEAM)
        .await?
        .iter()
        .map(|record| record.seq)
        .collect();
    assert_eq!(seqs, [0, 1]);
    Ok(())
}

/// A byte-for-byte copy of this author's real signed record, put at the
/// seq `u64::MAX` key, does not count either: its signature is valid, but
/// it names another seq than its key. Taken as the newest record it would
/// leave no seq above it, failing every later batch.
#[tokio::test]
async fn a_signed_anchor_record_copied_to_another_seq_does_not_count() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?;
    store.remember(numbered_input(0)).await?;
    store.flush_anchors().await?;
    let prefix = format!("{TEAM}/_anchors/{}/", store.author_key().to_hex());
    let real = blob.get(&format!("{prefix}{:020}", 0)).await?;
    blob.put(&format!("{prefix}{:020}", u64::MAX), real).await?;

    let later = store_over(Arc::clone(&blob), SOLO_SEED)?;
    later.remember(numbered_input(1)).await?;
    let flushed = later.flush_anchors().await?;

    assert!(flushed.is_some(), "the new op was anchored");
    assert!(
        blob.get(&format!("{prefix}{:020}", 1)).await.is_ok(),
        "the batch landed at seq 1"
    );
    Ok(())
}

/// A key under this author's prefix that is not of the minted
/// `{seq:020}` shape (here `.../0`) occupies no seq, so the first batch
/// still lands at seq 0.
#[tokio::test]
async fn an_anchor_key_not_of_the_minted_shape_occupies_no_seq() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let planted = format!("{TEAM}/_anchors/{}/0", store.author_key().to_hex());
    blob.put(&planted, b"{}".to_vec()).await?;
    store.remember(sample_input()).await?;

    store.flush_anchors().await?;

    let records = read_anchor_records(&blob, TEAM).await?;
    assert_eq!(
        records.iter().map(|record| record.seq).collect::<Vec<_>>(),
        [0]
    );
    Ok(())
}

/// A session's exit flush costs the same reads whether this author anchored
/// one batch before or forty: coverage comes from the newest signed record,
/// not from a GET of every record and a read of the whole team's log. The
/// bucket's GETs yield before they answer, as a gateway's do, so GETs
/// started ahead of the one that is used show in the count.
#[tokio::test]
async fn the_exit_requeue_does_not_grow_with_anchored_history() -> TestResult {
    let gets_to_flush = |earlier_batches: usize| async move {
        let bucket: Arc<dyn BlobStore> = Arc::new(PeakGetsBlob::default());
        let earlier = store_with(Arc::clone(&bucket), SOLO_SEED, Arc::new(NoopAnchor), 1)?;
        for n in 0..earlier_batches {
            earlier.remember(numbered_input(n)).await?;
        }
        drop(earlier);
        let meter = Arc::new(InstrumentedBlobStore::new(Arc::clone(&bucket)));
        let later = store_with(
            Arc::clone(&meter) as Arc<dyn BlobStore>,
            SOLO_SEED,
            Arc::new(NoopAnchor),
            16,
        )?;
        later.remember(numbered_input(1000)).await?;
        let before = meter.stats().get.calls;
        later.flush_anchors().await?;
        let leaves = read_anchor_records(&bucket, TEAM)
            .await?
            .last()
            .map(|record| record.leaves.len());
        Ok::<_, Box<dyn std::error::Error>>((meter.stats().get.calls - before, leaves))
    };

    let (one, one_leaves) = gets_to_flush(1).await?;
    let (forty, forty_leaves) = gets_to_flush(40).await?;
    assert_eq!(one, forty, "GETs per exit flush");
    assert_eq!(one_leaves, Some(1), "only the new op is anchored");
    assert_eq!(forty_leaves, Some(1), "only the new op is anchored");
    Ok(())
}

/// Ops a session left below the batch threshold when it ended without a
/// flush (a crash) are anchored by the next session's first full batch.
/// That batch's record raises the watermark past them, so a requeue only
/// at the next session's exit no longer saw them.
#[tokio::test]
async fn a_crashed_sessions_ops_join_the_next_sessions_first_batch() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let crashed = store_with(Arc::clone(&bucket), SOLO_SEED, Arc::new(NoopAnchor), 16)?;
    for n in 0..3 {
        crashed.remember(numbered_input(n)).await?;
    }
    drop(crashed);

    let next = store_with(Arc::clone(&bucket), SOLO_SEED, Arc::new(NoopAnchor), 16)?;
    for n in 100..116 {
        next.remember(numbered_input(n)).await?;
    }

    let anchored: usize = read_anchor_records(&bucket, TEAM)
        .await?
        .iter()
        .map(|record| record.leaves.len())
        .sum();
    assert_eq!(bucket.list(&format!("{TEAM}/_oplog/")).await?.len(), 19);
    assert_eq!(anchored, 19, "every op of both sessions is anchored");
    Ok(())
}

/// A store like [`store_over`] in `team` instead of [`TEAM`].
fn store_in_team(
    blob: &Arc<dyn BlobStore>,
    seed: [u8; 32],
    team: &str,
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
        BTreeMap::from([(0, SecretKey::from_bytes(TEST_KEY))]),
        0,
        team.to_string(),
        NO_ANCHOR_THRESHOLD,
    ))
}

/// The leaves of every anchor record under [`TEAM`] that names [`TEAM`].
async fn team_anchored_leaves(blob: &Arc<dyn BlobStore>) -> Result<usize, MemError> {
    Ok(read_anchor_records(blob, TEAM)
        .await?
        .iter()
        .filter(|record| record.meta.team == TEAM)
        .map(|record| record.leaves.len())
        .sum())
}

/// An op this author signed in another team's log, copied into this
/// team's log at a well-formed key, is not anchored here: it names an
/// object of the other team, and a record listing it would report a
/// missing op on every reconcile of this team.
#[tokio::test]
async fn an_own_op_copied_from_another_team_is_not_anchored() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let elsewhere = store_in_team(&bucket, SOLO_SEED, "elsewhere")?;
    elsewhere.remember(sample_input()).await?;
    let foreign = bucket
        .list("elsewhere/_oplog/")
        .await?
        .pop()
        .ok_or("the other team's op was written")?;
    let copy = foreign.replacen("elsewhere/", &format!("{TEAM}/"), 1);
    bucket.put(&copy, bucket.get(&foreign).await?).await?;

    let crashed = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    crashed.remember(numbered_input(0)).await?;
    drop(crashed);
    let next = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    next.flush_anchors().await?;

    assert_eq!(
        team_anchored_leaves(&bucket).await?,
        1,
        "only this team's op"
    );
    Ok(())
}

/// A signed anchor record of this author from another team, copied to a
/// free seq of this author's prefix here, does not set the watermark. Its
/// Lamport value is that team's, so taking it hid every op of this team
/// below it from the next exit flush.
#[tokio::test]
async fn an_own_anchor_record_copied_from_another_team_sets_no_watermark() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let elsewhere = store_in_team(&bucket, SOLO_SEED, "elsewhere")?;
    for batch in 0..2 {
        for n in 0..4 {
            elsewhere.remember(numbered_input(batch * 10 + n)).await?;
        }
        elsewhere.flush_anchors().await?;
    }
    let author = elsewhere.author_key().to_hex();
    let foreign = bucket
        .get(&format!("elsewhere/_anchors/{author}/{:020}", 1))
        .await?;

    let crashed = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    crashed.remember(numbered_input(100)).await?;
    crashed.flush_anchors().await?;
    crashed.remember(numbered_input(101)).await?;
    crashed.remember(numbered_input(102)).await?;
    drop(crashed);
    bucket
        .put(&format!("{TEAM}/_anchors/{author}/{:020}", 1), foreign)
        .await?;
    let next = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let flushed = next.flush_anchors().await?;

    assert!(flushed.is_some(), "the crashed session's ops were anchored");
    assert_eq!(
        team_anchored_leaves(&bucket).await?,
        3,
        "every op of this team"
    );
    Ok(())
}

/// A blob store that records the most GETs it had in flight at once, and
/// how many GETs named an op-log key. Each GET yields once before it
/// answers, so GETs a caller issues together are all in flight together.
#[derive(Default)]
pub(super) struct PeakGetsBlob {
    inner: MemoryBlobStore,
    in_flight: AtomicUsize,
    pub(super) peak: AtomicUsize,
    pub(super) oplog_gets: AtomicUsize,
}

impl PeakGetsBlob {
    pub(super) fn reset(&self) {
        self.peak.store(0, Ordering::SeqCst);
        self.oplog_gets.store(0, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl BlobStore for PeakGetsBlob {
    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }

    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        if key.contains("/_oplog/") {
            self.oplog_gets.fetch_add(1, Ordering::SeqCst);
        }
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        tokio::task::yield_now().await;
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        self.inner.get(key).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// Objects under this author's anchor prefix above its newest signed
/// record are fetched several at a time on the way down to that record,
/// not one round trip each: forty of them used to cost forty round trips
/// in each exit flush.
#[tokio::test]
async fn the_walk_to_the_newest_own_anchor_record_fetches_concurrently() -> TestResult {
    let bucket = Arc::new(PeakGetsBlob::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&bucket) as Arc<dyn BlobStore>;
    let first = store_over(Arc::clone(&blob), SOLO_SEED)?;
    first.remember(numbered_input(0)).await?;
    first.flush_anchors().await?;
    let prefix = format!("{TEAM}/_anchors/{}/", first.author_key().to_hex());
    for seq in 1..=40_u64 {
        blob.put(&format!("{prefix}{seq:020}"), b"{}".to_vec())
            .await?;
    }

    let next = store_over(Arc::clone(&blob), SOLO_SEED)?;
    next.remember(numbered_input(1)).await?;
    bucket.reset();
    next.flush_anchors().await?;

    assert!(bucket.peak.load(Ordering::SeqCst) > 1, "GETs overlap");
    assert!(
        blob.get(&format!("{prefix}{:020}", 41)).await.is_ok(),
        "the batch landed above the planted keys"
    );
    Ok(())
}

/// The ops a crashed session left unanchored are fetched several at a
/// time, not one round trip each, and not at all when this process's own
/// sync already verified them.
#[tokio::test]
async fn a_crashed_sessions_ops_are_fetched_concurrently_or_from_the_cache() -> TestResult {
    let bucket = Arc::new(PeakGetsBlob::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&bucket) as Arc<dyn BlobStore>;
    let crashed = store_over(Arc::clone(&blob), SOLO_SEED)?;
    for n in 0..20 {
        crashed.remember(numbered_input(n)).await?;
    }
    drop(crashed);

    let cold = store_over(Arc::clone(&blob), SOLO_SEED)?;
    bucket.reset();
    cold.flush_anchors().await?;
    assert!(bucket.peak.load(Ordering::SeqCst) > 1, "GETs overlap");
    assert_eq!(bucket.oplog_gets.load(Ordering::SeqCst), 20);

    for record in blob.list(&format!("{TEAM}/_anchors/")).await? {
        blob.delete(&record).await?;
    }
    let synced = store_over(Arc::clone(&blob), SOLO_SEED)?;
    synced.sync().await?;
    bucket.reset();
    synced.flush_anchors().await?;
    assert_eq!(
        team_anchored_leaves(&blob).await?,
        20,
        "every op is anchored"
    );
    assert_eq!(
        bucket.oplog_gets.load(Ordering::SeqCst),
        0,
        "the sync verified every op already"
    );
    Ok(())
}

/// Committing an anchor batch reads no anchor record: the next seq comes
/// from the keys of this author's own prefix. It used to GET every record
/// of every teammate, under the writer lock, on each batch.
#[tokio::test]
async fn an_anchor_batch_reads_no_teammate_record() -> TestResult {
    let gets_to_flush = |teammate_records: u64| async move {
        let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let teammate = store_over(Arc::clone(&bucket), OTHER_SEED)?;
        for seq in 0..teammate_records {
            let key = format!(
                "{TEAM}/_anchors/{}/{seq:020}",
                teammate.author_key().to_hex()
            );
            bucket.put(&key, b"{}".to_vec()).await?;
        }
        let meter = Arc::new(InstrumentedBlobStore::new(Arc::clone(&bucket)));
        let store = store_over(Arc::clone(&meter) as Arc<dyn BlobStore>, SOLO_SEED)?;
        store.remember(sample_input()).await?;
        let before = meter.stats().get.calls;
        store.flush_anchors().await?;
        Ok::<u64, Box<dyn std::error::Error>>(meter.stats().get.calls - before)
    };

    assert_eq!(gets_to_flush(50).await?, gets_to_flush(0).await?);
    Ok(())
}

/// An op completed from a pending record joins the next anchor batch.
#[tokio::test]
async fn a_completed_pending_op_is_anchored() -> TestResult {
    let fake = Arc::new(OplogPutFailingBlob::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let store = store_with(
        Arc::clone(&blob),
        SOLO_SEED,
        Arc::new(RecordingAnchor::new()),
        NO_ANCHOR_THRESHOLD,
    )?
    .with_writer_lock(Some(lock));

    fake.arm();
    assert!(store.remember(numbered_input(0)).await.is_err());
    fake.disarm();
    store.remember(numbered_input(1)).await?;
    store.flush_anchors().await?;

    let leaves: usize = read_anchor_records(&blob, TEAM)
        .await?
        .iter()
        .map(|record| record.leaves.len())
        .sum();
    assert_eq!(leaves, 2, "the completed op and the new one");
    Ok(())
}

/// A store whose anchor is not the on-chain one does not report anchoring
/// on chain, so the binary keeps its exit flush bounded in time; reported
/// for every store, a stalled gateway would hold a closed session's
/// process. (The on-chain case needs a `SubxtAnchor`, which only a
/// connection to a live node builds.)
#[test]
fn only_the_chain_anchor_anchors_on_chain() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    for anchor in [
        Arc::new(NoopAnchor) as Arc<dyn AuditAnchor>,
        Arc::new(RecordingAnchor::new()),
    ] {
        let store = store_with(Arc::clone(&blob), SOLO_SEED, anchor, 16)?;
        assert!(!store.anchors_on_chain());
    }
    Ok(())
}

/// An edit that completes another author's pending op (two seeds sharing
/// one state directory) keeps that op out of its own anchor batch. It used
/// to queue it, so this author signed a record covering an op it did not
/// write, and its batch's Lamport range took the other author's.
#[tokio::test]
async fn another_authors_completed_op_stays_out_of_this_authors_batch() -> TestResult {
    let fake = Arc::new(OplogPutFailingBlob::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let other =
        store_over(Arc::clone(&blob), OTHER_SEED)?.with_writer_lock(Some(Arc::clone(&lock)));
    let this = store_with(
        Arc::clone(&blob),
        SOLO_SEED,
        Arc::new(RecordingAnchor::new()),
        NO_ANCHOR_THRESHOLD,
    )?
    .with_writer_lock(Some(lock));
    fake.arm();
    assert!(other.remember(numbered_input(0)).await.is_err());
    fake.disarm();
    let id = this.remember(numbered_input(1)).await?;
    let version = this.current_version(id)?;

    this.edit_with_precondition(id, numbered_input(2), Some(version))
        .await?;
    this.flush_anchors().await?;

    assert_eq!(
        other.oplog.read_all(TEAM).await?.len(),
        3,
        "the op was completed"
    );
    let leaves: usize = read_anchor_records(&blob, TEAM)
        .await?
        .iter()
        .map(|record| record.leaves.len())
        .sum();
    assert_eq!(leaves, 2, "this author's remember and edit only");
    other.flush_anchors().await?;
    let leaves: usize = read_anchor_records(&blob, TEAM)
        .await?
        .iter()
        .map(|record| record.leaves.len())
        .sum();
    assert_eq!(leaves, 3, "the other author's own flush anchors its op");
    Ok(())
}

/// An anchor that landed while the writer lock stayed busy is persisted by
/// the next flush, not anchored again.
///
/// Regression test: the busy lock failed the persist, the leaves went back
/// to pending, and the next flush anchored the same root a second time,
/// which on chain costs a second fee and orphans the first anchor.
#[tokio::test]
async fn an_anchor_whose_record_could_not_be_persisted_is_not_anchored_again() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let anchor = Arc::new(RecordingAnchor::new());
    let dir = tempfile::tempdir()?;
    let lock = WriterLock::new(
        dir.path().join("writer.lock"),
        dir.path().join("writer-tip-v3.json"),
        dir.path().join("writer-tip.json"),
        "test-endpoint".to_owned(),
    )
    .with_acquire_timeout(Duration::from_millis(100));
    let store = store_with(
        Arc::clone(&blob),
        SOLO_SEED,
        Arc::clone(&anchor) as Arc<dyn AuditAnchor>,
        NO_ANCHOR_THRESHOLD,
    )?
    .with_writer_lock(Some(Arc::new(lock)));
    store.remember(sample_input()).await?;

    let peer = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.path().join("writer.lock"))?;
    peer.lock()?;
    let busy = store.flush_anchors().await;
    assert!(
        matches!(busy, Err(MemError::WriterLockBusy { .. })),
        "got {busy:?}"
    );
    assert_eq!(anchor.anchored().len(), 1, "the root was anchored once");
    drop(peer);

    store.flush_anchors().await?;
    assert_eq!(anchor.anchored().len(), 1, "and not anchored again");
    assert_eq!(
        read_anchor_records(&blob, TEAM).await?.len(),
        1,
        "its record persisted"
    );
    Ok(())
}

/// A flush dropped while its anchored record is being persisted keeps the
/// record, and the next flush persists it without anchoring again.
#[tokio::test]
async fn a_flush_dropped_mid_persist_keeps_its_anchor() -> TestResult {
    let gate = Arc::new(GatedAnchorPut::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&gate) as Arc<dyn BlobStore>;
    let anchor = Arc::new(RecordingAnchor::new());
    let store = store_with(
        Arc::clone(&blob),
        SOLO_SEED,
        Arc::clone(&anchor) as Arc<dyn AuditAnchor>,
        NO_ANCHOR_THRESHOLD,
    )?;
    store.remember(sample_input()).await?;

    tokio::select! {
        result = store.flush_anchors() => {
            return Err(format!("the gated record PUT never returns, got {result:?}").into());
        }
        () = gate.entered.notified() => {}
    }
    assert_eq!(anchor.anchored().len(), 1);

    store.flush_anchors().await?;
    assert_eq!(anchor.anchored().len(), 1, "not anchored again");
    assert_eq!(
        read_anchor_records(&blob, TEAM).await?.len(),
        1,
        "its record persisted"
    );
    Ok(())
}

#[tokio::test]
async fn anchors_when_threshold_reached() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let anchor = Arc::new(RecordingAnchor::new());
    let store = store_with(blob.clone(), SOLO_SEED, anchor.clone(), 2)?;

    store.remember(sample_input()).await?;
    assert!(
        anchor.anchored().is_empty(),
        "one write is below the threshold of 2"
    );

    store
        .remember(RememberInput {
            force: true,
            repo: RepoScope::Global,
            ..sample_input()
        })
        .await?;

    let anchored = anchor.anchored();
    assert_eq!(
        anchored.len(),
        1,
        "the second write seals one batch of two ops"
    );
    assert_eq!(anchored[0].1.op_count, 2, "the batch covers both ops");

    // The sealed batch is persisted as an AnchorRecord under `{team}/_anchors/`.
    let records = read_anchor_records(&blob, TEAM).await?;
    assert_eq!(records.len(), 1, "exactly one batch record is persisted");
    assert_eq!(records[0].leaves.len(), 2);
    Ok(())
}

#[tokio::test]
async fn every_persisted_anchor_record_is_signed_by_its_author() -> TestResult {
    use crate::audit::AnchorSignatureState;

    // Two writes at threshold 2 seal and persist one batch; a third plus
    // `flush_anchors` persists a second through the other commit path. Every
    // record the store writes must carry a VALID signature by the store's own
    // key — the attribution the record's internal-consistency checks cannot
    // provide (an unsigned self-consistent record can be planted by any bucket
    // writer under a victim's author_key).
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_with(blob.clone(), SOLO_SEED, Arc::new(NoopAnchor), 2)?;

    store.remember(sample_input()).await?;
    store
        .remember(RememberInput {
            force: true,
            repo: RepoScope::Global,
            ..sample_input()
        })
        .await?;
    store
        .remember(RememberInput {
            force: true,
            summary: "a third write left below the threshold".to_owned(),
            ..sample_input()
        })
        .await?;
    store.flush_anchors().await?;

    let records = read_anchor_records(&blob, TEAM).await?;
    assert_eq!(records.len(), 2, "one threshold batch + one flushed batch");
    for record in &records {
        assert_eq!(
            record.signature_state(),
            AnchorSignatureState::Valid,
            "every store-persisted record is signed and verifies (seq {})",
            record.seq
        );
        assert_eq!(
            record.author_key,
            store.author_key(),
            "the signature is the store's own author's"
        );
    }
    Ok(())
}

#[tokio::test]
async fn flush_anchors_anchors_remainder() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let anchor = Arc::new(RecordingAnchor::new());
    // Threshold 16 the single write never reaches, so only `flush` can seal it.
    let store = store_with(blob.clone(), SOLO_SEED, anchor.clone(), 16)?;

    store.remember(sample_input()).await?;
    assert!(
        anchor.anchored().is_empty(),
        "below threshold: nothing anchored until flush"
    );

    let receipt = store.flush_anchors().await?;
    assert!(receipt.is_some(), "flush seals the pending remainder");
    assert_eq!(anchor.anchored().len(), 1);

    let records = read_anchor_records(&blob, TEAM).await?;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].leaves.len(), 1, "the single below-threshold op");

    // A second flush with nothing pending anchors nothing.
    assert!(store.flush_anchors().await?.is_none());
    Ok(())
}

#[tokio::test]
async fn anchor_record_leaves_match_op_hashes() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let anchor = Arc::new(RecordingAnchor::new());
    let store = store_with(blob.clone(), SOLO_SEED, anchor, 16)?;

    store.remember(sample_input()).await?;
    store
        .remember(RememberInput {
            force: true,
            repo: RepoScope::Global,
            ..sample_input()
        })
        .await?;
    store.flush_anchors().await?;

    let records = read_anchor_records(&blob, TEAM).await?;
    assert_eq!(records.len(), 1);
    // The persisted leaves are exactly the op hashes, in op-log order — what
    // `history` rebuilds an inclusion proof for each individual op.
    let ops = store.oplog.read_all(TEAM).await?;
    let expected: Vec<Blake3Hash> = ops.iter().map(Op::hash).collect();
    assert_eq!(records[0].leaves, expected);
    Ok(())
}

#[tokio::test]
async fn failed_anchor_keeps_pending() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    // Threshold 1: the write triggers an anchor immediately, and it fails.
    let store = store_with(blob.clone(), SOLO_SEED, Arc::new(FailingAnchor), 1)?;

    // The op-log keeps the op; the failed anchor must persist no record and
    // must not fail the write (anchoring is a separate, best-effort layer).
    store.remember(sample_input()).await?;

    assert!(
        read_anchor_records(&blob, TEAM).await?.is_empty(),
        "a failed anchor persists no record"
    );
    assert_eq!(
        store.oplog.read_all(TEAM).await?.len(),
        1,
        "the op-log (source of truth) is intact"
    );

    // The leaf was RETAINED: a later flush still finds it to anchor (so it
    // hits the failing anchor again and propagates) — proving it was not lost.
    assert!(
        matches!(store.flush_anchors().await, Err(MemError::Storage(_))),
        "the retained leaf is re-offered to the (still failing) anchor on flush"
    );
    Ok(())
}

#[tokio::test]
async fn two_machines_both_anchor_no_collision() -> TestResult {
    // The C1b regression: two machines (distinct authors) sharing one bucket
    // both started anchor seq at 0, so the second overwrote the first's record.
    // Per-author key namespacing keeps both.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let anchor: Arc<dyn AuditAnchor> = Arc::new(RecordingAnchor::new());
    // Threshold 1: each write anchors immediately.
    let machine_a = store_with(bucket.clone(), SOLO_SEED, anchor.clone(), 1)?;
    let machine_b = store_with(bucket.clone(), [6_u8; 32], anchor.clone(), 1)?;

    let id_a = machine_a.remember(sample_input()).await?;
    let id_b = machine_b
        .remember(RememberInput {
            force: true,
            repo: RepoScope::Global,
            ..sample_input()
        })
        .await?;

    // Both records persist under distinct `{author_key}/` namespaces.
    let records = read_anchor_records(&bucket, TEAM).await?;
    assert_eq!(records.len(), 2, "both authors' anchor records persist");

    // Both ops' history proofs verify — `history` aggregates records across
    // every author, so either machine can prove either op.
    for id in [id_a, id_b] {
        let history = machine_a.history(id).await?;
        let entry = history.entries.first().ok_or("missing history entry")?;
        let proof = entry
            .anchor
            .as_ref()
            .ok_or("an op anchored at threshold 1 must carry a proof")?;
        assert!(
            verify_proof(proof.root, entry.op_hash, &proof.proof),
            "the inclusion proof must verify against the anchored root"
        );
    }
    Ok(())
}

#[tokio::test]
async fn restart_seeds_next_seq() -> TestResult {
    // The C1b restart case: a fresh process over the same bucket+author must
    // seed `next_seq` from existing records, not restart at 0 and overwrite.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let anchor: Arc<dyn AuditAnchor> = Arc::new(RecordingAnchor::new());

    // First process: one store anchors its single op as seq 0, then is dropped.
    {
        let store = store_with(bucket.clone(), SOLO_SEED, anchor.clone(), 1)?;
        store.remember(sample_input()).await?;
    }
    assert_eq!(read_anchor_records(&bucket, TEAM).await?.len(), 1);

    // Fresh store, SAME bucket + author: its first anchor seeds next_seq to 1.
    let restarted = store_with(bucket.clone(), SOLO_SEED, anchor.clone(), 1)?;
    restarted
        .remember(RememberInput {
            force: true,
            repo: RepoScope::Global,
            ..sample_input()
        })
        .await?;

    let records = read_anchor_records(&bucket, TEAM).await?;
    assert_eq!(
        records.len(),
        2,
        "the restart's record does not overwrite the first"
    );
    let seqs: Vec<u64> = records.iter().map(|record| record.seq).collect();
    assert_eq!(
        seqs,
        vec![0, 1],
        "next_seq is seeded from existing records, not restarted at 0"
    );
    Ok(())
}

/// A [`BlobStore`] whose FIRST create-only write under `_anchors/` blocks until the test
/// releases it, having first signalled that it is waiting.
///
/// This is what forces the two-process anchor race in
/// [`two_same_identity_writers_keep_both_anchor_records`] to actually
/// interleave: `MemoryBlobStore` never yields internally, so without an
/// explicit block point two `remember` calls joined together would simply run
/// to completion one after the other — proving nothing about concurrent
/// processes. Only the FIRST anchors-prefix write blocks (`gated_once` latches
/// after it fires), so the second process's own persist is never gated and
/// the test cannot deadlock on itself.
struct GatedAnchorPut {
    inner: MemoryBlobStore,
    /// Fires once, the instant the gated `put` starts waiting — the test's
    /// signal that it is now safe to let the second process run.
    entered: tokio::sync::Notify,
    /// The gated `put` waits here until the test releases it.
    release: tokio::sync::Notify,
    gated_once: AtomicBool,
}

impl GatedAnchorPut {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            gated_once: AtomicBool::new(false),
        }
    }
}

#[async_trait::async_trait]
impl BlobStore for GatedAnchorPut {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        if key.contains("_anchors/") && !self.gated_once.swap(true, Ordering::SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
        }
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

/// Cross-process anchor serialization: two same-identity processes — the
/// routine case, since MCP registration is user-global and every concurrent
/// agent session boots its own server under the same author key — must both
/// keep their anchor proof when their anchor flushes race.
///
/// Before the fix, `ensure_seq_seeded` and `persist_anchor_record` never take
/// the cross-process [`WriterLock`] the op-append path already uses, and the
/// persist is a blind overwrite `put`. [`GatedAnchorPut`] forces `second`'s
/// flush to run its own seq reservation while `first`'s flush is paused mid-
/// persist, so both processes compute the SAME next seq and the later `put`
/// clobbers the earlier one's record — exactly the loss the bug report
/// describes: the op survives (ULID key) but its `AnchorRecord` is destroyed.
///
/// After the fix, both flushes take the same `WriterLock`, `next_seq` is
/// re-seeded from durable records under it, and the persist refuses to
/// overwrite an existing key — so `second`'s flush, once it can finally take
/// the lock, reserves seq 1 instead of colliding on seq 0.
#[tokio::test]
async fn two_same_identity_writers_keep_both_anchor_records() -> TestResult {
    let gate = Arc::new(GatedAnchorPut::new());
    let blob: Arc<dyn BlobStore> = gate.clone();
    let anchor: Arc<dyn AuditAnchor> = Arc::new(RecordingAnchor::new());
    let (lock, _dir) = writer_lock_in_temp()?;

    // Threshold 1: each store's single `remember` seals its own anchor batch
    // immediately, so no second write is needed to reach the race.
    let first = store_with(blob.clone(), SOLO_SEED, anchor.clone(), 1)?
        .with_writer_lock(Some(Arc::clone(&lock)));
    let second = store_with(blob.clone(), SOLO_SEED, anchor.clone(), 1)?
        .with_writer_lock(Some(Arc::clone(&lock)));

    // Three concurrent branches on one task: `first`'s write (which will
    // block mid-anchor-persist), `second`'s write (which must run WHILE
    // `first` is blocked to reproduce two overlapping processes), and a
    // release trigger kept independent of `second` completing — nesting the
    // release inside `second`'s continuation would deadlock once the fix
    // makes `second` wait on the very lock `first` is holding. Writes that
    // both end before reaching the persist never trip the gate; they fail
    // the test here instead of leaving it waiting for the gate.
    let writes = async {
        tokio::join!(
            first.remember(sample_input()),
            second.remember(sample_input())
        )
    };
    tokio::pin!(writes);
    let (first_result, second_result) = tokio::select! {
        ended = &mut writes => {
            return Err(format!("both writes ended before the anchor persist: {ended:?}").into());
        }
        () = gate.entered.notified() => {
            gate.release.notify_one();
            writes.await
        }
    };
    let id_first = first_result?;
    let id_second = second_result?;

    let records = read_anchor_records(&blob, TEAM).await?;
    assert_eq!(
        records.len(),
        2,
        "both processes' anchor records must survive: seqs {:?}",
        records.iter().map(|record| record.seq).collect::<Vec<_>>()
    );
    let seqs: Vec<u64> = records.iter().map(|record| record.seq).collect();
    assert_eq!(
        seqs,
        vec![0, 1],
        "the second process's seq must not collide with the first's"
    );

    for id in [id_first, id_second] {
        let history = second.history(id).await?;
        let entry = history.entries.first().ok_or("missing history entry")?;
        let proof = entry
            .anchor
            .as_ref()
            .ok_or("an op anchored at threshold 1 must carry a proof")?;
        assert!(
            verify_proof(proof.root, entry.op_hash, &proof.proof),
            "the inclusion proof must verify against the anchored root"
        );
    }
    Ok(())
}

#[tokio::test]
async fn history_lists_ops_in_order() -> TestResult {
    let store = test_store()?;
    let id = store.remember(sample_input()).await?;
    store.forget(id).await?;

    let history = store.history(id).await?;
    assert_eq!(history.note_id, id);
    assert!(history.tombstoned, "a forgotten note is tombstoned");
    assert_eq!(history.entries.len(), 2, "one Remember + one Forget");
    assert_eq!(history.entries[0].kind, OpKindLabel::Remember);
    assert_eq!(history.entries[1].kind, OpKindLabel::Forget);
    assert!(
        history.entries[0].lamport < history.entries[1].lamport,
        "entries are in ascending Lamport order"
    );

    // I3: every entry surfaces the verifying key the signature checks against
    // — the cryptographic "who", matching this store's signing identity.
    let expected_key =
        Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?.verifying_key();
    for entry in &history.entries {
        assert_eq!(
            entry.author_key, expected_key,
            "history must surface the op's signing key"
        );
    }
    Ok(())
}

#[tokio::test]
async fn history_includes_verifiable_anchor_proof() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    // Threshold 1: every op anchors immediately, so the single op has a proof.
    let store = store_with(blob, SOLO_SEED, Arc::new(RecordingAnchor::new()), 1)?;
    let id = store.remember(sample_input()).await?;

    let history = store.history(id).await?;
    assert_eq!(history.entries.len(), 1);
    let entry = &history.entries[0];
    let anchor = entry
        .anchor
        .as_ref()
        .ok_or("an op anchored at threshold 1 must carry a proof")?;
    // THE accountability check: the op's inclusion in the anchored root is
    // cryptographically provable with no trust in this store.
    assert!(
        verify_proof(anchor.root, entry.op_hash, &anchor.proof),
        "the inclusion proof must verify against the anchored root"
    );
    Ok(())
}

#[tokio::test]
async fn history_unanchored_op_has_no_proof() -> TestResult {
    // The default store never reaches its anchor threshold, so the op stays
    // pending and its history entry carries no proof.
    let store = test_store()?;
    let id = store.remember(sample_input()).await?;

    let history = store.history(id).await?;
    assert_eq!(history.entries.len(), 1);
    assert!(
        history.entries[0].anchor.is_none(),
        "a below-threshold op is pending and has no anchor proof"
    );
    Ok(())
}

#[tokio::test]
async fn history_under_strict_policy_ignores_an_unsigned_records_proof() -> TestResult {
    use crate::audit::{UnsignedAnchorPolicy, persist_anchor_record};

    // A planted UNSIGNED self-consistent record covering a REAL op attaches a
    // forged "author X anchored this" proof to that op's audit trail — the
    // history-side face of the phase-1 residual. Strict mode drops the record
    // at the read, so the op honestly reads as unanchored; the default keeps
    // the phase-1 behavior byte-for-byte.
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    // The inert threshold: the store itself never anchors, so the ONLY record
    // in the bucket is the planted one.
    let store = store_over(blob.clone(), SOLO_SEED)?;
    let id = store.remember(sample_input()).await?;

    let ops = OpLogStore::new(blob.clone()).read_all(TEAM).await?;
    let op_hash = ops.last().ok_or("the remember appended one op")?.hash();
    let root = merkle_root(&[op_hash]);
    let planted = AnchorRecord {
        seq: 0,
        author_key: Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?
            .verifying_key(),
        root,
        meta: BatchMeta {
            team: TEAM.to_owned(),
            first_lamport: 1,
            last_lamport: 1,
            op_count: 1,
        },
        leaves: vec![op_hash],
        receipt: AnchorReceipt {
            root,
            reference: AnchorRef::Local { seq: 0 },
        },
        sig: None,
    };
    persist_anchor_record(&blob, TEAM, &planted).await?;

    let history = store.history(id).await?;
    assert!(
        history.entries[0].anchor.is_some(),
        "default Accept: the unsigned record still backs a proof"
    );

    let strict = store_over(blob.clone(), SOLO_SEED)?
        .with_unsigned_anchor_policy(UnsignedAnchorPolicy::Reject);
    let history = strict.history(id).await?;
    assert!(
        history.entries[0].anchor.is_none(),
        "strict mode: an unsigned record is not proof material, so the op \
         reads as unanchored"
    );
    Ok(())
}

#[tokio::test]
async fn history_includes_links() -> TestResult {
    // link(a, b) records a Link op convergence folds into a's link set;
    // history makes that grow-only graph readable.
    let store = test_store()?;
    let a = store.remember(sample_input()).await?;
    let b = store
        .remember(RememberInput {
            force: true,
            repo: RepoScope::Global,
            ..sample_input()
        })
        .await?;
    store.link(a, b).await?;

    let a_history = store.history(a).await?;
    assert!(
        a_history.links.contains(&b),
        "a's history surfaces the link to b: {:?}",
        a_history.links
    );
    let b_history = store.history(b).await?;
    assert!(
        b_history.links.is_empty(),
        "b has no outgoing links: {:?}",
        b_history.links
    );
    Ok(())
}

#[tokio::test]
async fn unknown_note_history_is_empty() -> TestResult {
    // Documented choice: an id with no ops yields an empty history, not an
    // error — `history` reads the op-log, not the index.
    let store = test_store()?;
    let history = store.history(NoteId::new()).await?;
    assert!(history.entries.is_empty(), "no ops -> no entries");
    assert!(!history.tombstoned, "an absent note is not tombstoned");
    Ok(())
}

#[tokio::test]
async fn a_non_members_forget_op_does_not_flip_history_flags() -> TestResult {
    // Two distinct authors share one bucket (hence one op-log) — mirrors
    // `non_member_ops_do_not_converge`'s setup.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let outsider = store_over(bucket.clone(), [6_u8; 32])?;

    // The founder publishes a manifest naming only themselves as a member.
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    let id = founder.remember(sample_input()).await?;

    // The outsider is not a member, but still has bucket write access (removing
    // a member does not revoke that) and needs the note's current object_key/cid
    // to target a Forget, so it syncs first — the founder's own op still
    // converges into the outsider's index too, since the founder IS a member.
    outsider.sync().await?;
    outsider.forget(id).await?;

    // `history` is read from the FOUNDER's side (a legitimate member), the same
    // side `recall`/`get` would be queried from.
    let history = founder.history(id).await?;
    assert!(
        !history.tombstoned,
        "a non-member's Forget must not flip tombstoned team-wide: {:?}",
        history.entries
    );
    assert_eq!(
        history.entries.len(),
        2,
        "the audit trail stays complete: Remember + the non-member's Forget"
    );
    assert_eq!(history.entries[0].kind, OpKindLabel::Remember);
    assert_eq!(
        history.entries[1].kind,
        OpKindLabel::Forget,
        "the non-member's Forget is still listed as an audit entry"
    );
    assert_eq!(
        history.entries[1].author, outsider.author,
        "the audit entry correctly attributes the op to the non-member"
    );
    Ok(())
}

#[tokio::test]
async fn a_non_members_redact_op_does_not_flip_history_flags() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let outsider = store_over(bucket.clone(), [6_u8; 32])?;

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    let id = founder.remember(sample_input()).await?;

    outsider.sync().await?;
    outsider.redact(id).await?;

    let history = founder.history(id).await?;
    assert!(
        !history.redacted,
        "a non-member's Redact must not flip redacted team-wide: {:?}",
        history.entries
    );
    assert_eq!(
        history.entries.len(),
        2,
        "the audit trail stays complete: Remember + the non-member's Redact"
    );
    assert_eq!(
        history.entries[1].kind,
        OpKindLabel::Redact,
        "the non-member's Redact is still listed as an audit entry"
    );
    Ok(())
}

/// A blob store that plants an object at the first anchor record key a
/// caller looks for and finds missing, as a second machine under the same
/// identity taking that seq between the seed and the check would.
#[derive(Default)]
struct SeqTakenOnceBlob {
    inner: MemoryBlobStore,
    planted: Mutex<Option<String>>,
}

#[async_trait::async_trait]
impl BlobStore for SeqTakenOnceBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        let found = self.inner.get(key).await;
        if matches!(found, Err(MemError::NotFound { .. })) && key.contains("/_anchors/") {
            let first = {
                let mut planted = self.planted.lock().unwrap_or_else(PoisonError::into_inner);
                let first = planted.is_none();
                if first {
                    *planted = Some(key.to_owned());
                }
                first
            };
            if first {
                self.inner.put(key, b"{}".to_vec()).await?;
                return self.inner.get(key).await;
            }
        }
        found
    }
    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// An anchor whose seq another writer took after the seed moves to the
/// next free seq instead of failing: one collision is the case the retry
/// exists for.
#[tokio::test]
async fn an_anchor_seq_taken_once_moves_to_the_next_seq() -> TestResult {
    let bucket = Arc::new(SeqTakenOnceBlob::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&bucket) as Arc<dyn BlobStore>;
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?;
    store.remember(numbered_input(0)).await?;
    store.flush_anchors().await?;

    let planted = bucket
        .planted
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .ok_or("the flush looked for a free anchor seq")?;
    let records = read_anchor_records(&blob, TEAM).await?;
    let [record] = records.as_slice() else {
        return Err(format!("one valid record expected: {records:?}").into());
    };
    assert_eq!(
        format!(
            "{TEAM}/_anchors/{}/{:020}",
            record.author_key.to_hex(),
            record.seq - 1
        ),
        planted,
        "the record took the seq after the one found taken"
    );
    Ok(())
}

/// What happens to the first create-only write of an anchor record.
#[derive(Clone, Copy)]
enum FirstCreate {
    /// Another machine writes that key just before it.
    Overtaken,
    /// It lands, the response is lost, and the retry finds the key taken.
    Retried,
    /// The store has no such write.
    Unsupported,
}

struct RacedCreateBlob {
    inner: MemoryBlobStore,
    first: Mutex<Option<FirstCreate>>,
}

#[async_trait::async_trait]
impl BlobStore for RacedCreateBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }
    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        let first = if key.contains("/_anchors/") {
            self.first
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        } else {
            None
        };
        match first {
            Some(FirstCreate::Overtaken) => self.inner.put(key, b"theirs".to_vec()).await?,
            Some(FirstCreate::Retried) => self.inner.put(key, bytes.clone()).await?,
            Some(FirstCreate::Unsupported) => {
                return Err(MemError::CreateOnlyUnsupported(key.to_owned()));
            }
            None => {}
        }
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

/// A second machine that takes the seq between the look and the write keeps its
/// record, and this one moves on. A retry that finds its own record does not, and
/// a store with no create-only write still gets its record.
#[tokio::test]
async fn an_anchor_record_is_never_overwritten_nor_written_twice() -> TestResult {
    for (first, seq, objects) in [
        (FirstCreate::Overtaken, 1, 2),
        (FirstCreate::Retried, 0, 1),
        (FirstCreate::Unsupported, 0, 1),
    ] {
        let blob: Arc<dyn BlobStore> = Arc::new(RacedCreateBlob {
            inner: MemoryBlobStore::default(),
            first: Mutex::new(Some(first)),
        });
        let store = store_over(Arc::clone(&blob), SOLO_SEED)?;
        store.remember(numbered_input(0)).await?;
        store.flush_anchors().await?;

        let keys = blob.list(&format!("{TEAM}/_anchors/")).await?;
        assert_eq!(keys.len(), objects, "{keys:?}");
        if matches!(first, FirstCreate::Overtaken) {
            assert_eq!(blob.get(&keys[0]).await?, b"theirs");
        }
        let records = read_anchor_records(&blob, TEAM).await?;
        assert_eq!(records.iter().map(|r| r.seq).collect::<Vec<_>>(), [seq]);
    }
    Ok(())
}

/// A self-signed anchor record by `signer` whose one leaf is a hash no op
/// produces: the record any key holder can plant under its own namespace.
fn fabricated_record_by(signer: &Sr25519Signer, seq: u64) -> AnchorRecord {
    let fabricated = content_hash(format!("leaf produced by no op {seq}").as_bytes());
    let root = merkle_root(&[fabricated]);
    let mut record = AnchorRecord {
        seq,
        author_key: signer.verifying_key(),
        root,
        meta: BatchMeta {
            team: TEAM.to_owned(),
            first_lamport: 1,
            last_lamport: 1,
            op_count: 1,
        },
        leaves: vec![fabricated],
        receipt: AnchorReceipt {
            root,
            reference: AnchorRef::Local { seq },
        },
        sig: None,
    };
    record.sign_with(signer);
    record
}

/// A key the team manifest never listed signs evidence (a record with a
/// fabricated leaf, a head naming a tip nobody wrote) that reconcile used to
/// fold into `ok`, so anyone with bucket write access could pin `ok: false`
/// for every member. The evidence is still reported, apart from `ok`.
#[tokio::test]
async fn a_never_listed_keys_evidence_does_not_fail_reconcile() -> TestResult {
    use crate::audit::persist_anchor_record;
    use crate::oplog::{HeadPointer, publish_head};

    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_with(bucket.clone(), SOLO_SEED, Arc::new(NoopAnchor), 1)?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder.remember(sample_input()).await?;

    let outsider = Sr25519Signer::from_seed_with_prefix(&[6_u8; 32], NetworkPrefix::HIPPIUS)?;
    persist_anchor_record(&bucket, TEAM, &fabricated_record_by(&outsider, 0)).await?;
    let head = HeadPointer::create_signed(&outsider, TEAM, 42, content_hash(b"no such tip"));
    publish_head(&bucket, TEAM, &head).await?;

    let report = founder.reconcile().await?;
    assert!(
        report.ok,
        "a never-listed key's evidence must not fail ok: {report:?}"
    );
    assert!(report.missing_ops.is_empty() && report.suppressed_tails.is_empty());
    assert_eq!(
        report.non_member_evidence.missing_ops.len(),
        1,
        "{report:?}"
    );
    assert_eq!(
        report.non_member_evidence.suppressed_tails.len(),
        1,
        "{report:?}"
    );
    assert!(report.former_member_evidence.is_empty(), "{report:?}");
    Ok(())
}

/// A member removed from the roster keeps bucket write access, and their
/// ops no longer converge for anyone: a record they plant after removal is
/// reported as a former member's evidence and leaves `ok` alone.
#[tokio::test]
async fn a_removed_members_evidence_is_reported_apart_from_ok() -> TestResult {
    use crate::audit::persist_anchor_record;

    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_with(bucket.clone(), SOLO_SEED, Arc::new(NoopAnchor), 1)?;
    let leaver = Sr25519Signer::from_seed_with_prefix(&[6_u8; 32], NetworkPrefix::HIPPIUS)?;
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            leaver.author_ss58(),
        ]))
        .await?;
    founder.remember(sample_input()).await?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    persist_anchor_record(&bucket, TEAM, &fabricated_record_by(&leaver, 0)).await?;

    let report = founder.reconcile().await?;
    assert!(
        report.ok,
        "a removed member's evidence must not fail ok: {report:?}"
    );
    assert_eq!(
        report.former_member_evidence.missing_ops.len(),
        1,
        "{report:?}"
    );
    assert!(report.non_member_evidence.is_empty(), "{report:?}");
    Ok(())
}

/// A key the team never listed can publish a validly signed head, but through
/// `reconcile` it must neither set a watermark nor move or report one this
/// machine already holds, while a member's regression is still reported.
#[tokio::test]
async fn a_non_members_head_neither_sets_nor_moves_a_watermark_through_reconcile() -> TestResult {
    use crate::oplog::{HeadPointer, HeadWatermarks, publish_head, read_heads};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("head-watermarks.json");
    let founder_signer = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let planted = Sr25519Signer::from_seed_with_prefix(&[6_u8; 32], NetworkPrefix::HIPPIUS)?;
    let newcomer = Sr25519Signer::from_seed_with_prefix(&[7_u8; 32], NetworkPrefix::HIPPIUS)?;

    // An earlier process on this machine recorded high marks for the founder
    // and for the planted key, as an unfiltered observe did.
    let earlier: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    for head in [
        HeadPointer::create_signed(&founder_signer, TEAM, 100, content_hash(b"f100")),
        HeadPointer::create_signed(&planted, TEAM, 42, content_hash(b"p42")),
    ] {
        publish_head(&earlier, TEAM, &head).await?;
    }
    let recorded = HeadWatermarks::load(path.clone()).observe(&read_heads(&earlier, TEAM).await?);
    assert!(recorded.is_empty(), "{recorded:?}");

    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_with(bucket.clone(), SOLO_SEED, Arc::new(NoopAnchor), 1)?
        .with_head_watermarks(Some(Arc::new(HeadWatermarks::load(path.clone()))));
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder.remember(sample_input()).await?;
    publish_head(
        &bucket,
        TEAM,
        &HeadPointer::create_signed(&planted, TEAM, 1, content_hash(b"p1")),
    )
    .await?;
    publish_head(
        &bucket,
        TEAM,
        &HeadPointer::create_signed(&newcomer, TEAM, 50, content_hash(b"n50")),
    )
    .await?;

    let report = founder.reconcile().await?;
    let accused = |regressions: &[crate::oplog::HeadRegression]| {
        regressions
            .iter()
            .map(|regression| regression.author_key)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        accused(&report.head_regressions),
        vec![founder_signer.verifying_key()],
        "the member's rolled-back head is still reported: {report:?}"
    );
    assert!(
        report.non_member_evidence.head_regressions.is_empty()
            && report.former_member_evidence.head_regressions.is_empty(),
        "a non-member's lower head is not compared against its old mark: {report:?}"
    );

    // What the reconcile left on disk: no mark for either outside key, so a
    // lower head of either is no regression; the founder's mark still is.
    let later: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    for head in [
        HeadPointer::create_signed(&founder_signer, TEAM, 1, content_hash(b"f1")),
        HeadPointer::create_signed(&planted, TEAM, 1, content_hash(b"p1")),
        HeadPointer::create_signed(&newcomer, TEAM, 1, content_hash(b"n1")),
    ] {
        publish_head(&later, TEAM, &head).await?;
    }
    let remaining = HeadWatermarks::load(path).observe(&read_heads(&later, TEAM).await?);
    assert_eq!(
        accused(&remaining),
        vec![founder_signer.verifying_key()],
        "only the member's mark is kept: {remaining:?}"
    );
    Ok(())
}

/// The same planted record signed by a CURRENT member still fails `ok`, and
/// on an open team (no manifest) any key's evidence still does: there is no
/// membership boundary to apply there.
#[tokio::test]
async fn a_current_members_or_open_teams_evidence_still_fails_reconcile() -> TestResult {
    use crate::audit::persist_anchor_record;

    let open_bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let open = store_with(open_bucket.clone(), SOLO_SEED, Arc::new(NoopAnchor), 1)?;
    open.remember(sample_input()).await?;
    let outsider = Sr25519Signer::from_seed_with_prefix(&[6_u8; 32], NetworkPrefix::HIPPIUS)?;
    persist_anchor_record(&open_bucket, TEAM, &fabricated_record_by(&outsider, 0)).await?;
    let report = open.reconcile().await?;
    assert!(!report.ok, "an open team has no boundary: {report:?}");
    assert_eq!(report.missing_ops.len(), 1, "{report:?}");

    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_with(bucket.clone(), SOLO_SEED, Arc::new(NoopAnchor), 1)?;
    let member = Sr25519Signer::from_seed_with_prefix(&[6_u8; 32], NetworkPrefix::HIPPIUS)?;
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            member.author_ss58(),
        ]))
        .await?;
    founder.remember(sample_input()).await?;
    persist_anchor_record(&bucket, TEAM, &fabricated_record_by(&member, 0)).await?;
    let report = founder.reconcile().await?;
    assert!(!report.ok, "a current member's evidence counts: {report:?}");
    assert_eq!(report.missing_ops.len(), 1, "{report:?}");
    Ok(())
}

/// A seed whose sr25519 key sorts below `than`'s, so its anchor records are
/// listed first: the order `history` used to take the first covering record
/// from.
fn seed_sorting_below(than: &VerifyingKey) -> Result<[u8; 32], MemError> {
    for byte in 1..=u8::MAX {
        let seed = [byte; 32];
        let key =
            Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)?.verifying_key();
        if key.as_bytes() < than.as_bytes() {
            return Ok(seed);
        }
    }
    Err(MemError::Malformed(
        "no seed sorts below the key".to_owned(),
    ))
}

/// Another key's signed record that also covers the author's op, under a key
/// that lists first, must not replace the author's own anchor proof.
#[tokio::test]
async fn history_prefers_the_ops_own_authors_anchor_record() -> TestResult {
    use crate::audit::persist_anchor_record;

    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let author = store_with(bucket.clone(), SOLO_SEED, Arc::new(NoopAnchor), 1)?;
    let id = author.remember(sample_input()).await?;
    let own = read_anchor_records(&bucket, TEAM).await?;
    let [own] = own.as_slice() else {
        return Err(format!("one own record expected: {own:?}").into());
    };

    let grinder = Sr25519Signer::from_seed_with_prefix(
        &seed_sorting_below(&author.author_key())?,
        NetworkPrefix::HIPPIUS,
    )?;
    let op_hash = own.leaves[0];
    let decoy = content_hash(b"a sibling only the grinder lists");
    let leaves = vec![decoy, op_hash];
    let root = merkle_root(&leaves);
    let mut foreign = AnchorRecord {
        seq: 0,
        author_key: grinder.verifying_key(),
        root,
        meta: BatchMeta {
            team: TEAM.to_owned(),
            first_lamport: 1,
            last_lamport: 1,
            op_count: 2,
        },
        leaves,
        receipt: AnchorReceipt {
            root,
            reference: AnchorRef::Local { seq: 0 },
        },
        sig: None,
    };
    foreign.sign_with(&grinder);
    persist_anchor_record(&bucket, TEAM, &foreign).await?;

    let history = author.history(id).await?;
    let anchor = history.entries[0]
        .anchor
        .as_ref()
        .ok_or("the op is anchored")?;
    assert_eq!(
        anchor.root, own.root,
        "the author's own record backs the proof, not the first one listed"
    );
    assert_eq!(anchor.anchored_by, author.author_key());
    Ok(())
}

/// A blob store whose first LIST under `_anchors/` fails, then behaves.
struct FirstAnchorListFails {
    inner: MemoryBlobStore,
    failed: AtomicBool,
}

#[async_trait::async_trait]
impl BlobStore for FirstAnchorListFails {
    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }

    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        if prefix.contains("/_anchors/") && !self.failed.swap(true, Ordering::SeqCst) {
            return Err(MemError::Storage(
                "anchor list failed (injected)".to_owned(),
            ));
        }
        self.inner.list(prefix).await
    }
    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// A requeue that fails must be retried before a batch is committed: the
/// committed record raises the author's anchor watermark past the earlier
/// session's unanchored ops, so committing first loses them for good.
#[tokio::test]
async fn a_failed_requeue_is_retried_before_the_watermark_moves() -> TestResult {
    let bucket = Arc::new(FirstAnchorListFails {
        inner: MemoryBlobStore::default(),
        failed: AtomicBool::new(false),
    });
    let blob: Arc<dyn BlobStore> = Arc::clone(&bucket) as Arc<dyn BlobStore>;
    // Mark the injection as spent while the earlier session writes, so only
    // the later session's first requeue meets it.
    bucket.failed.store(true, Ordering::SeqCst);
    let earlier = store_with(Arc::clone(&blob), SOLO_SEED, Arc::new(NoopAnchor), 16)?;
    for n in 0..3 {
        earlier.remember(numbered_input(n)).await?;
    }
    drop(earlier);

    let later = store_with(Arc::clone(&blob), SOLO_SEED, Arc::new(NoopAnchor), 16)?;
    for n in 3..5 {
        later.remember(numbered_input(n)).await?;
    }
    bucket.failed.store(false, Ordering::SeqCst);
    // The first flush meets the failed LIST; whatever it reports, the next
    // one must still anchor the earlier session's ops.
    let _ = later.flush_anchors().await;
    later.flush_anchors().await?;

    let leaves: usize = read_anchor_records(&blob, TEAM)
        .await?
        .iter()
        .map(|record| record.leaves.len())
        .sum();
    assert_eq!(
        leaves, 5,
        "the earlier session's three ops are anchored too"
    );
    Ok(())
}

/// The default-mode residual of the membership boundary: under
/// [`crate::audit::UnsignedAnchorPolicy::Accept`] an UNSIGNED record may claim
/// any `author_key`, so one claiming a current member's key with fabricated
/// leaves is attributed to that member and fails `ok`. Strict mode drops it.
#[tokio::test]
async fn an_unsigned_record_naming_a_member_fails_ok_until_strict_mode() -> TestResult {
    use crate::audit::{UnsignedAnchorPolicy, persist_anchor_record};

    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_with(bucket.clone(), SOLO_SEED, Arc::new(NoopAnchor), 1)?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder.remember(sample_input()).await?;

    // Planted by a key that never was a member, claiming the founder's key.
    let outsider = Sr25519Signer::from_seed_with_prefix(&[6_u8; 32], NetworkPrefix::HIPPIUS)?;
    let mut planted = fabricated_record_by(&outsider, 7);
    planted.author_key = founder.author_key();
    planted.sig = None;
    persist_anchor_record(&bucket, TEAM, &planted).await?;

    let report = founder.reconcile().await?;
    assert!(
        !report.ok,
        "default mode: an unsigned record naming a member still counts: {report:?}"
    );
    assert_eq!(report.missing_ops.len(), 1, "{report:?}");
    assert_eq!(report.missing_ops[0].author_key, founder.author_key());

    let strict = store_with(bucket.clone(), SOLO_SEED, Arc::new(NoopAnchor), 1)?
        .with_unsigned_anchor_policy(UnsignedAnchorPolicy::Reject);
    let report = strict.reconcile().await?;
    assert!(
        report.ok,
        "strict mode drops the unsigned record: {report:?}"
    );
    Ok(())
}

/// A key whose `Reseal` ops converge for this reader (a founder or recovery
/// key of its verified manifest chain) is counted as current even when no
/// manifest lists it as a member: evidence against its ops fails `ok`. A
/// reader re-pinned to the new founder has no such grant for the predecessor
/// founder, whose re-seals do not converge there, and reports it apart.
#[tokio::test]
async fn a_delegate_keys_evidence_fails_reconcile() -> TestResult {
    use crate::identity::Identity;
    use crate::oplog::{HeadPointer, publish_head};

    const MEMBER_SEED: [u8; 32] = [21_u8; 32];
    const RECOVERY_1_SEED: [u8; 32] = [51_u8; 32];
    const RECOVERY_2_SEED: [u8; 32] = [52_u8; 32];

    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let member = store_over(bucket.clone(), MEMBER_SEED)?;
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            member.author.clone(),
        ]))
        .await?;
    let rec1 = Sr25519Signer::from_seed_with_prefix(&RECOVERY_1_SEED, NetworkPrefix::HIPPIUS)?;
    let rec2 = Sr25519Signer::from_seed_with_prefix(&RECOVERY_2_SEED, NetworkPrefix::HIPPIUS)?;
    founder.publish_recovery_key(rec1.verifying_key()).await?;
    let rec1_id = Identity::from_seed(
        zeroize::Zeroizing::new(RECOVERY_1_SEED),
        NetworkPrefix::HIPPIUS,
    )?;
    let recovered = founder
        .recover_founder(
            &rec1,
            rec2.verifying_key(),
            crate::RecoverFounderOptions {
                recovery_identity: &rec1_id,
                author_identities: &[],
                known_max_epoch: 0,
                force: false,
            },
        )
        .await?
        .manifest;
    // The new founder drops the predecessor from the roster.
    let new_founder = store_over(bucket.clone(), RECOVERY_1_SEED)?;
    new_founder
        .publish_membership(BTreeSet::from([
            recovered.founder.clone(),
            member.author.clone(),
        ]))
        .await?;
    member.remember(sample_input()).await?;

    // What deleting the predecessor founder's tip `Reseal` op leaves behind:
    // its signed head names a tip the visible log does not contain.
    let old_founder = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let head = HeadPointer::create_signed(&old_founder, TEAM, 42, content_hash(b"deleted reseal"));
    publish_head(&bucket, TEAM, &head).await?;

    let report = member.reconcile().await?;
    assert!(
        !report.ok,
        "the predecessor founder's re-seals converge here, so its evidence counts: {report:?}"
    );
    assert_eq!(report.suppressed_tails.len(), 1, "{report:?}");
    assert_eq!(report.suppressed_tails[0].author_key, founder.author_key());

    // A reader pinned to the new founder: its verified chain starts at the
    // pin, the predecessor is not a delegate there, and its evidence is
    // reported apart without failing `ok` (as a former member, since the
    // manifest the recovery published still listed it).
    let repinned = store_over(bucket.clone(), MEMBER_SEED)?
        .with_pinned_founder(Some(recovered.founder.clone()));
    let report = repinned.reconcile().await?;
    assert!(report.ok, "{report:?}");
    assert_eq!(
        report.former_member_evidence.suppressed_tails.len(),
        1,
        "{report:?}"
    );

    // The live manifest's recovery key is a delegate on every reader.
    let head = HeadPointer::create_signed(&rec2, TEAM, 9, content_hash(b"deleted reseal 2"));
    publish_head(&bucket, TEAM, &head).await?;
    let report = repinned.reconcile().await?;
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.suppressed_tails.len(), 1, "{report:?}");
    assert_eq!(report.suppressed_tails[0].author_key, rec2.verifying_key());
    Ok(())
}

/// A blob store whose GETs under `_manifest/` fail while `failing` is set.
struct ManifestGetsFail {
    inner: MemoryBlobStore,
    failing: AtomicBool,
}

#[async_trait::async_trait]
impl BlobStore for ManifestGetsFail {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        if key.contains("/_manifest/") && self.failing.load(Ordering::SeqCst) {
            return Err(MemError::Storage(
                "manifest get failed (injected)".to_owned(),
            ));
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

/// The list of former members only decides which uncounted bucket a
/// non-current key's evidence lands in, so failing to read it must not fail
/// `reconcile`: the report says the list was unavailable and files a removed
/// member's evidence under `non_member_evidence`.
#[tokio::test]
async fn reconcile_survives_an_unreadable_former_member_list() -> TestResult {
    use crate::audit::persist_anchor_record;

    let bucket = Arc::new(ManifestGetsFail {
        inner: MemoryBlobStore::default(),
        failing: AtomicBool::new(false),
    });
    let blob: Arc<dyn BlobStore> = Arc::clone(&bucket) as Arc<dyn BlobStore>;
    let founder = store_with(blob.clone(), SOLO_SEED, Arc::new(NoopAnchor), 1)?;
    let leaver = Sr25519Signer::from_seed_with_prefix(&[6_u8; 32], NetworkPrefix::HIPPIUS)?;
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            leaver.author_ss58(),
        ]))
        .await?;
    founder.remember(sample_input()).await?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    persist_anchor_record(&blob, TEAM, &fabricated_record_by(&leaver, 0)).await?;

    let report = founder.reconcile().await?;
    assert!(!report.former_members_unknown, "{report:?}");
    assert_eq!(report.former_member_evidence.len(), 1, "{report:?}");

    bucket.failing.store(true, Ordering::SeqCst);
    let report = founder.reconcile().await?;
    assert!(report.ok, "{report:?}");
    assert!(report.former_members_unknown, "{report:?}");
    assert!(report.former_member_evidence.is_empty(), "{report:?}");
    assert_eq!(
        report.non_member_evidence.missing_ops.len(),
        1,
        "{report:?}"
    );
    Ok(())
}

/// Under the default policy anyone can plant an unsigned record claiming the
/// op author's key. It must not outrank a current member's signed on-chain
/// record covering the same op.
#[tokio::test]
async fn history_prefers_a_members_signed_on_chain_record_to_an_unsigned_own_one() -> TestResult {
    use crate::audit::persist_anchor_record;

    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let author = store_over(bucket.clone(), SOLO_SEED)?;
    let witness = Sr25519Signer::from_seed_with_prefix(&[6_u8; 32], NetworkPrefix::HIPPIUS)?;
    author
        .publish_membership(BTreeSet::from([
            author.author.clone(),
            witness.author_ss58(),
        ]))
        .await?;
    let id = author.remember(sample_input()).await?;
    let ops = OpLogStore::new(bucket.clone()).read_all(TEAM).await?;
    let op_hash = ops.last().ok_or("the remember appended one op")?.hash();

    let record = |author_key: VerifyingKey, leaves: Vec<Blake3Hash>, reference: AnchorRef| {
        let root = merkle_root(&leaves);
        AnchorRecord {
            seq: 0,
            author_key,
            root,
            meta: BatchMeta {
                team: TEAM.to_owned(),
                first_lamport: 1,
                last_lamport: 1,
                op_count: leaves.len(),
            },
            leaves,
            receipt: AnchorReceipt { root, reference },
            sig: None,
        }
    };
    let mut on_chain = record(
        witness.verifying_key(),
        vec![content_hash(b"the witness's own op"), op_hash],
        AnchorRef::OnChain {
            block_hash: "0x01".to_owned(),
            extrinsic_hash: "0x02".to_owned(),
        },
    );
    on_chain.sign_with(&witness);
    persist_anchor_record(&bucket, TEAM, &on_chain).await?;
    let forged = record(
        author.author_key(),
        vec![op_hash],
        AnchorRef::Local { seq: 0 },
    );
    persist_anchor_record(&bucket, TEAM, &forged).await?;

    let history = author.history(id).await?;
    let anchor = history.entries[0]
        .anchor
        .as_ref()
        .ok_or("the op is anchored")?;
    assert_eq!(anchor.anchored_by, witness.verifying_key(), "{anchor:?}");
    Ok(())
}
