use super::*;

/// A store whose index keeps vectors, as a model build's does, so the
/// checkpoints it writes carry them: a lexical index keeps none.
fn vector_store_over(blob: Arc<dyn BlobStore>, seed: [u8; 32]) -> Result<MemoryStore, MemError> {
    store_with_embedder(blob, seed, Arc::new(CountingEmbedder::new()))
}

/// A checkpoint that did not open is downloaded once per process, not on
/// every load. Three such objects above the honest checkpoints used to cost
/// three large GETs on every sync.
#[tokio::test]
async fn an_unopenable_checkpoint_is_not_downloaded_again() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    for lamport in [900_u64, 901, 902] {
        let key = format!("{}{lamport:020}", snapshot_prefix(TEAM));
        bucket.put(&key, b"not a sealed snapshot".to_vec()).await?;
    }
    let meter = Arc::new(InstrumentedBlobStore::read_only(Arc::clone(&bucket)));
    let store = store_over(Arc::clone(&meter) as Arc<dyn BlobStore>, SOLO_SEED)?;

    assert!(store.load_checkpoint().await?.is_none());
    assert_eq!(meter.stats().get.calls, 3, "each object is tried once");
    assert!(store.load_checkpoint().await?.is_none());
    assert_eq!(meter.stats().get.calls, 3, "and not downloaded again");
    Ok(())
}

/// Counts GETs of checkpoint objects, the multi-MiB reads the checkpoint
/// cache exists to avoid.
struct CheckpointGets {
    inner: Arc<dyn BlobStore>,
    gets: AtomicUsize,
}

impl CheckpointGets {
    fn over(inner: Arc<dyn BlobStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            gets: AtomicUsize::new(0),
        })
    }

    fn count(&self) -> usize {
        self.gets.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl BlobStore for CheckpointGets {
    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }

    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        if key.contains("/_snapshots/") {
            self.gets.fetch_add(1, Ordering::SeqCst);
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

/// A bucket with a few anchored notes and a checkpoint covering them.
async fn checkpointed_bucket() -> Result<Arc<dyn BlobStore>, MemError> {
    let shared: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = store_over(shared.clone(), SOLO_SEED)?;
    for _ in 0..3 {
        writer.remember(sample_input()).await?;
    }
    writer.flush_anchors().await?;
    store_over(shared.clone(), SOLO_SEED)?.sync().await?;
    let listed = shared.list(&snapshot_prefix(TEAM)).await?;
    assert!(!listed.is_empty(), "fixture must leave a checkpoint");
    Ok(shared)
}

#[tokio::test]
async fn a_resync_reuses_the_checkpoint_it_already_loaded() -> TestResult {
    let counting = CheckpointGets::over(checkpointed_bucket().await?);
    let store = store_over(counting.clone(), [6_u8; 32])?;

    store.sync().await?;
    store.sync().await?;

    assert_eq!(
        counting.count(),
        1,
        "the second sync must not re-download it"
    );
    Ok(())
}

#[tokio::test]
async fn a_new_process_reuses_the_checkpoint_on_disk() -> TestResult {
    let dir = tempfile::tempdir().map_err(|err| MemError::Storage(err.to_string()))?;
    let file = dir.path().join("checkpoint");
    let counting = CheckpointGets::over(checkpointed_bucket().await?);

    let first =
        store_over(counting.clone(), [6_u8; 32])?.with_checkpoint_cache_file(Some(file.clone()));
    let indexed_first = first.sync().await?;
    let second = store_over(counting.clone(), [6_u8; 32])?.with_checkpoint_cache_file(Some(file));
    let indexed_second = second.sync().await?;

    assert_eq!(
        counting.count(),
        1,
        "the second process must read it from disk"
    );
    assert_eq!(indexed_second, indexed_first);
    Ok(())
}

#[tokio::test]
async fn a_checkpoint_this_store_wrote_is_not_downloaded_back() -> TestResult {
    let counting = CheckpointGets::over(Arc::new(MemoryBlobStore::default()));
    let writer = store_over(counting.clone(), SOLO_SEED)?;
    for _ in 0..3 {
        writer.remember(sample_input()).await?;
    }
    writer.flush_anchors().await?;

    writer.sync().await?; // no checkpoint yet: full replay, then writes one
    let written = counting.list(&snapshot_prefix(TEAM)).await?;
    writer.sync().await?; // the bucket now lists the one it wrote

    assert!(
        !written.is_empty(),
        "the first sync must write a checkpoint"
    );
    assert_eq!(
        counting.count(),
        0,
        "its own checkpoint must come from the cache"
    );
    Ok(())
}

#[tokio::test]
async fn a_checkpoint_carrying_a_redacted_note_never_reaches_local_disk() -> TestResult {
    // The bucket's checkpoint predates the redact, so it still holds the
    // redacted note's sealed summary and tags. A new process must not leave
    // that copy on disk, where no redaction path would ever clean it up.
    let dir = tempfile::tempdir().map_err(|err| MemError::Storage(err.to_string()))?;
    let file = dir.path().join("checkpoint");
    let shared = checkpointed_bucket().await?;
    let writer = store_over(shared.clone(), SOLO_SEED)?;
    writer.sync().await?;
    let redacted = writer
        .list_records()?
        .first()
        .map(|record| record.note_id)
        .ok_or_else(|| MemError::Storage("fixture has no notes".to_owned()))?;
    writer.redact(redacted).await?;
    let listed = shared.list(&snapshot_prefix(TEAM)).await?;
    let newest = load_latest_snapshot(shared.as_ref(), &SecretKey::from_bytes(TEST_KEY), TEAM)
        .await?
        .ok_or_else(|| MemError::Storage("fixture checkpoint missing".to_owned()))?;
    assert!(
        newest
            .records
            .iter()
            .any(|record| record.note_id == redacted),
        "fixture: the newest checkpoint must predate the redact ({listed:?})"
    );

    let reader = store_over(shared, [6_u8; 32])?.with_checkpoint_cache_file(Some(file.clone()));
    reader.sync().await?;

    assert!(!file.exists(), "the checkpoint must stay in memory only");
    assert!(
        reader
            .list_records()?
            .iter()
            .all(|record| record.note_id != redacted),
        "the redacted note must not be indexed"
    );
    Ok(())
}

#[tokio::test]
async fn a_stale_cached_checkpoint_is_evicted_and_the_sync_stays_correct() -> TestResult {
    // The bucket's checkpoint under key K was replaced after this machine
    // cached it: the cached copy is authentic (same team key, same key) but
    // no longer matches the log. It must cost one full rebuild, not a wrong
    // index, and must not stay cached to force that rebuild every time.
    let dir = tempfile::tempdir().map_err(|err| MemError::Storage(err.to_string()))?;
    let file = dir.path().join("checkpoint");
    let shared = checkpointed_bucket().await?;
    let key = SecretKey::from_bytes(TEST_KEY);
    let listed = shared.list(&snapshot_prefix(TEAM)).await?;
    let object_key = listed.last().cloned().unwrap_or_default();
    let mut stale = load_latest_snapshot(shared.as_ref(), &key, TEAM)
        .await?
        .ok_or_else(|| MemError::Storage("fixture checkpoint missing".to_owned()))?;
    for record in &mut stale.records {
        record.lamport += 1_000;
    }
    let sealed = seal(&key, &serde_json::to_vec(&stale)?, object_key.as_bytes())?;
    let stale = FetchedSnapshot {
        object_key,
        sealed,
        snapshot: stale,
    };
    CheckpointCache::new(Some(file.clone()))
        .keep(stale, 0, Persist::MemoryAndDisk, |_| false)
        .await;

    // Read-only, like a member whose sub-token cannot write: the rebuild's
    // own checkpoint write is refused, so nothing overwrites the stale copy
    // and only the eviction can remove it.
    let read_only: Arc<dyn BlobStore> = Arc::new(InstrumentedBlobStore::read_only(shared.clone()));
    let store = store_over(read_only, [6_u8; 32])?.with_checkpoint_cache_file(Some(file.clone()));
    store.sync().await?;
    let reference = store_over(shared, [7_u8; 32])?;
    reference.sync().await?;

    let notes = |store: &MemoryStore| -> Result<Vec<(NoteId, u64)>, MemError> {
        Ok(store
            .list_records()?
            .into_iter()
            .map(|record| (record.note_id, record.lamport))
            .collect())
    };
    assert_eq!(
        notes(&store)?,
        notes(&reference)?,
        "a stale cached checkpoint must not skew the index"
    );
    assert_eq!(notes(&store)?.len(), 3);
    assert!(!file.exists(), "the stale copy must be evicted");
    Ok(())
}

/// Counts LISTs of the op-log prefix (the expensive listing the heads probe
/// avoids) and can fail every GET of a head object.
struct ProbeBlob {
    inner: MemoryBlobStore,
    oplog_lists: AtomicUsize,
    fail_head_gets: AtomicBool,
}

impl ProbeBlob {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryBlobStore::default(),
            oplog_lists: AtomicUsize::new(0),
            fail_head_gets: AtomicBool::new(false),
        })
    }

    fn oplog_lists(&self) -> usize {
        self.oplog_lists.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl BlobStore for ProbeBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        if key.contains("/_heads/") && self.fail_head_gets.load(Ordering::SeqCst) {
            return Err(MemError::Storage("head GET refused".to_owned()));
        }
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        if prefix.ends_with("/_oplog/") {
            self.oplog_lists.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// A reader warmed like a server boot, and a teammate writing to the same
/// bucket.
async fn warmed_reader_and_teammate(
    blob: &Arc<ProbeBlob>,
) -> Result<(MemoryStore, MemoryStore), MemError> {
    let teammate = store_over(blob.clone(), [8_u8; 32])?;
    teammate.remember(sample_input()).await?;
    let reader = store_over(blob.clone(), [6_u8; 32])?;
    reader.sync_recording_watermark().await?;
    Ok((reader, teammate))
}

#[tokio::test]
async fn a_quiet_probe_reads_the_heads_without_listing_the_op_log() -> TestResult {
    let blob = ProbeBlob::new();
    let (reader, _teammate) = warmed_reader_and_teammate(&blob).await?;
    let lists_before = blob.oplog_lists();

    let synced = reader.refresh_if_stale().await?;

    assert!(!synced, "nothing was written");
    assert_eq!(
        blob.oplog_lists(),
        lists_before,
        "a quiet probe must not LIST every op key"
    );
    Ok(())
}

#[tokio::test]
async fn a_teammate_write_is_seen_through_the_heads() -> TestResult {
    let blob = ProbeBlob::new();
    let (reader, teammate) = warmed_reader_and_teammate(&blob).await?;

    let fresh = teammate.remember(sample_input()).await?;
    let synced = reader.refresh_if_stale().await?;

    assert!(synced, "the teammate's head moved");
    assert!(reader.get(fresh).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn a_heads_triggered_sync_also_records_the_count() -> TestResult {
    // When the heads move, the count is taken too, so the recorded count
    // matches what that sync converged. Otherwise the next backstop count
    // would see a "change" the heads already handled and resync for nothing.
    let blob = ProbeBlob::new();
    let (reader, teammate) = warmed_reader_and_teammate(&blob).await?;
    teammate.remember(sample_input()).await?;
    assert!(reader.refresh_if_stale().await?, "fixture: the heads moved");

    reader.reset_auto_refresh_window();
    reader.expire_full_count();
    let resynced = reader.refresh_if_stale().await?;

    assert!(
        !resynced,
        "the backstop must find the count already current"
    );
    Ok(())
}

#[tokio::test]
async fn a_write_whose_head_failed_to_publish_is_caught_by_the_backstop() -> TestResult {
    let blob = ProbeBlob::new();
    let (reader, teammate) = warmed_reader_and_teammate(&blob).await?;
    let head_keys = blob.inner.list(&format!("{TEAM}/_heads/")).await?;
    let mut old_heads = Vec::new();
    for key in &head_keys {
        old_heads.push((key.clone(), blob.inner.get(key).await?));
    }

    // The op lands; its head publish "fails", leaving the old head in place.
    let fresh = teammate.remember(sample_input()).await?;
    for (key, bytes) in old_heads {
        blob.inner.put(&key, bytes).await?;
    }
    let missed_while_count_fresh = reader.refresh_if_stale().await?;
    reader.reset_auto_refresh_window();
    reader.expire_full_count();
    let caught = reader.refresh_if_stale().await?;

    assert!(!missed_while_count_fresh, "the heads alone cannot see it");
    assert!(caught, "the backstop count must");
    assert!(reader.get(fresh).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn unreadable_heads_fall_back_to_the_op_count() -> TestResult {
    let blob = ProbeBlob::new();
    let (reader, teammate) = warmed_reader_and_teammate(&blob).await?;
    blob.fail_head_gets.store(true, Ordering::SeqCst);

    let fresh = teammate.remember(sample_input()).await?;
    let synced = reader.refresh_if_stale().await?;

    assert!(
        synced,
        "the count must notice what the heads could not show"
    );
    assert!(reader.get(fresh).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn refresh_if_stale_skips_within_the_window() -> TestResult {
    // A burst of reads must not each hit the bucket: after one probe, a second
    // within the window is a no-op even when the op-log has since grown.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let machine_a = store_over(bucket.clone(), SOLO_SEED)?;
    let machine_b = store_over(bucket, [6_u8; 32])?;

    assert!(
        machine_b.refresh_if_stale().await?,
        "the first probe opens the window",
    );
    // A writes AFTER B's probe; with the window still open, B does not re-probe.
    machine_a.remember(sample_input()).await?;
    assert!(
        !machine_b.refresh_if_stale().await?,
        "within the window the check is skipped, even with a new op",
    );
    Ok(())
}

#[tokio::test]
async fn refresh_now_probes_inside_the_window() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let machine_a = store_over(bucket.clone(), SOLO_SEED)?;
    let machine_b = store_over(bucket, [6_u8; 32])?;

    assert!(machine_b.refresh_if_stale().await?, "opens the window");
    let id = machine_a.remember(sample_input()).await?;
    assert!(
        !machine_b.refresh_if_stale().await?,
        "inside the window the lazy path does not look",
    );
    assert!(
        machine_b.refresh_now().await?,
        "an explicit check looks even inside the window",
    );
    assert!(machine_b.list_records()?.iter().any(|r| r.note_id == id));
    assert!(
        !machine_b.refresh_now().await?,
        "nothing new since the last check, so no sync",
    );
    Ok(())
}

#[tokio::test]
async fn refresh_if_stale_skips_sync_when_the_log_is_unchanged() -> TestResult {
    // When the window has elapsed but the op-log has not grown, the cheap probe
    // short-circuits — no full sync, no wasted blob fetches.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let machine_a = store_over(bucket.clone(), SOLO_SEED)?;
    let machine_b = store_over(bucket, [6_u8; 32])?;

    machine_a.remember(sample_input()).await?;
    assert!(
        machine_b.refresh_if_stale().await?,
        "first probe syncs the new op",
    );
    machine_b.reset_auto_refresh_window();
    assert!(
        !machine_b.refresh_if_stale().await?,
        "an unchanged op-log must not trigger a redundant sync",
    );
    Ok(())
}

fn note_input(summary: &str, repo: &str) -> RememberInput {
    RememberInput {
        force: true,
        note_type: NoteType::Gotcha,
        repo: RepoScope::Repo(repo.to_string()),
        tags: BTreeSet::new(),
        summary: summary.to_string(),
        body: format!("body for {summary}"),
    }
}

fn recall_all(store: &MemoryStore, repo: &str) -> Result<Vec<NoteId>, MemError> {
    let mut ids: Vec<NoteId> = store
        .recall(RecallInput {
            text: "summary note".to_string(),
            repo: RepoScope::Repo(repo.to_string()),
            k: 100,
            token_budget: None,
        })?
        .pointers
        .iter()
        .map(|pointer| pointer.note_id)
        .collect();
    // Sort by id so the comparison is over the surfaced *set*, independent of
    // the recency-decay tie ordering (which depends on the wall-clock `now` at
    // recall time and so can differ between two stores recalling moments apart).
    ids.sort_unstable();
    Ok(ids)
}

#[tokio::test]
async fn sync_with_snapshot_equals_full_replay() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;

    let mut base_ids = Vec::new();
    for i in 0..4 {
        base_ids.push(
            writer
                .remember(note_input(&format!("base summary note {i}"), "repo-a"))
                .await?,
        );
    }
    let baseline = writer.snapshot().await?;
    assert!(
        baseline > 0,
        "the snapshot covers a non-trivial Lamport tip"
    );

    for i in 0..3 {
        writer
            .remember(note_input(&format!("tail summary note {i}"), "repo-a"))
            .await?;
    }
    // Forget a base note in the tail: exercises a tombstone that lands strictly
    // after the snapshot, which must drop the restored record.
    writer.forget(base_ids[0]).await?;

    // B restores the snapshot then tails the newer ops.
    let incremental = store_over(bucket.clone(), [21_u8; 32])?;
    let b_indexed = incremental.sync().await?;

    // C does a full replay over the SAME bucket, bypassing the snapshot.
    let full = store_over(bucket.clone(), [22_u8; 32])?;
    let (members, members_tip) = full.read_and_filter().await?;
    let c_indexed = full.replay_full(members, members_tip).await?;

    assert_eq!(
        b_indexed, c_indexed,
        "incremental indexes the same live count as full replay"
    );
    assert_eq!(
        recall_all(&incremental, "repo-a")?,
        recall_all(&full, "repo-a")?,
        "incremental restore + tail surfaces the exact same notes as a full replay"
    );
    assert!(
        !recall_all(&incremental, "repo-a")?.contains(&base_ids[0]),
        "the note forgotten in the tail is dropped from the restored snapshot"
    );
    Ok(())
}

#[tokio::test]
async fn incremental_sync_preserves_ranking_signals_after_a_tail_edit() -> TestResult {
    // The regression this pins: a plain Edit in the tail re-points a note, the
    // incremental path re-decodes it from the blob (which carries no ranking
    // signals), and without restamping from converged state the note's
    // outgoing relations and reinforcers silently vanish. The shape is
    // relate+reinforce in the base, edit in the tail.
    // `all_records` is also exactly what checkpoint-on-sync persists, so these
    // assertions cover the durable half too.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;

    let old = writer
        .remember(note_input("old summary note retry", "repo-a"))
        .await?;
    let new = writer
        .remember(note_input("new summary note retry", "repo-a"))
        .await?;
    writer.relate(new, old, LinkRel::Supersedes).await?;
    // Reinforce NEW: a recall that surfaces it, then a get inside the window.
    writer.recall(RecallInput {
        text: "retry".to_string(),
        repo: RepoScope::Repo("repo-a".to_string()),
        k: 10,
        token_budget: None,
    })?;
    writer.get(new).await?;

    // Checkpoint AFTER the relate + reinforce (both land in the base) …
    let baseline = writer.snapshot().await?;
    assert!(
        baseline > 0,
        "the snapshot covers a non-trivial Lamport tip"
    );
    // … and the tail holds ONLY a plain Edit of the related+reinforced note.
    writer
        .edit(new, note_input("new summary note retry v2", "repo-a"))
        .await?;

    let reader = store_over(bucket.clone(), [23_u8; 32])?;
    reader.sync().await?;

    let record = reader
        .index
        .all_records()?
        .into_iter()
        .find(|record| record.note_id == new)
        .ok_or("the edited note is missing from the incremental index")?;
    assert!(
        record
            .relations
            .iter()
            .any(|link| link.rel == LinkRel::Supersedes && link.to == old),
        "the outgoing Supersedes relation survives a tail edit: {:?}",
        record.relations
    );
    assert_eq!(
        record.reinforcers.len(),
        1,
        "the reinforcement survives a tail edit"
    );
    assert!(
        record.last_reinforced.is_some(),
        "last_reinforced survives a tail edit"
    );

    // Pin that the INCREMENTAL path is what the assertions above exercised:
    // with the same bucket state, the classifier must take the tail shortcut
    // (Relate/Reinforce sit in the BASE; the tail holds only the Edit).
    // Without this, a future guard change could silently reroute the scenario
    // through replay_full — which also stamps — and the incremental stamp
    // could regress unseen behind a still-green test.
    let verifier = store_over(bucket.clone(), [24_u8; 32])?;
    let (members, members_tip) = verifier.read_and_filter().await?;
    let key = verifier.key_for_epoch(verifier.current_epoch())?;
    let checkpoint = load_latest_snapshot(verifier.blob.as_ref(), &key, TEAM)
        .await?
        .ok_or("a checkpoint must exist for the incremental path")?;
    let outcome = verifier
        .sync_incremental(&checkpoint, members, members_tip, IndexApply::Monotonic)
        .await?;
    assert!(
        matches!(outcome, IncrementalOutcome::Incremental(_)),
        "the tail-Edit shape must take the incremental path, not fall back to full"
    );
    Ok(())
}

#[tokio::test]
async fn incremental_sync_applies_a_tail_relate_and_reinforce_without_embedding() -> TestResult {
    // Issue #125: a Relate or Reinforce in the tail used to force a full
    // rebuild, which re-embedded the whole corpus. A `get` after a `recall`
    // emits a Reinforce, so that was most syncs. The tail here holds ONLY a
    // relate and a reinforce; both must reach the checkpoint-restored record
    // on the incremental path, and the model must not run.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;

    let old = writer
        .remember(note_input("old summary note retry", "repo-a"))
        .await?;
    let new = writer
        .remember(note_input("new summary note retry", "repo-a"))
        .await?;
    // Checkpoint through `sync`, so the snapshot carries the vectors.
    writer.sync().await?;

    // A WARM reader, as a long-running `serve` is: it already indexes both
    // notes at the versions the tail leaves untouched, so the new signals
    // must overwrite a same-version record rather than fill an empty slot.
    let embedder = Arc::new(CountingEmbedder::new());
    let reader = store_with_embedder(bucket.clone(), [25_u8; 32], embedder.clone())?;
    reader.sync().await?;

    writer.relate(new, old, LinkRel::Supersedes).await?;
    writer.recall(RecallInput {
        text: "retry".to_string(),
        repo: RepoScope::Repo("repo-a".to_string()),
        k: 10,
        token_budget: None,
    })?;
    writer.get(new).await?;

    let (members, members_tip) = reader.read_and_filter().await?;
    let key = reader.key_for_epoch(reader.current_epoch())?;
    let checkpoint = load_latest_snapshot(reader.blob.as_ref(), &key, TEAM)
        .await?
        .ok_or("a checkpoint must exist for the incremental path")?;
    let outcome = reader
        .sync_incremental(&checkpoint, members, members_tip, IndexApply::Monotonic)
        .await?;
    assert!(
        matches!(outcome, IncrementalOutcome::Incremental(_)),
        "a relate/reinforce tail must stay incremental, not fall back to full"
    );

    let record = reader
        .index
        .all_records()?
        .into_iter()
        .find(|record| record.note_id == new)
        .ok_or("the related note is missing from the incremental index")?;
    assert!(
        record
            .relations
            .iter()
            .any(|link| link.rel == LinkRel::Supersedes && link.to == old),
        "the tail Relate reaches the restored record: {:?}",
        record.relations
    );
    assert_eq!(
        record.reinforcers.len(),
        1,
        "the tail Reinforce reaches the restored record"
    );
    assert_eq!(
        embedder.texts(),
        0,
        "no summary changed, so the model must not run"
    );

    // The property the removed fallback protected: the incremental index is
    // the one a full rebuild of the same view produces, signals included.
    let rebuilt = store_over(bucket.clone(), [27_u8; 32])?;
    let (members, members_tip) = rebuilt.read_and_filter().await?;
    rebuilt.replay_full(members, members_tip).await?;
    let by_id = |store: &MemoryStore| -> Result<BTreeMap<NoteId, IndexRecord>, MemError> {
        Ok(store
            .index
            .all_records()?
            .into_iter()
            .map(|mut record| {
                record.embedding = None;
                (record.note_id, record)
            })
            .collect())
    };
    assert_eq!(
        by_id(&reader)?,
        by_id(&rebuilt)?,
        "incremental and full rebuild must index identical records"
    );
    Ok(())
}

#[tokio::test]
async fn full_rebuild_embeds_only_summaries_the_index_lacks() -> TestResult {
    // Issue #125: a full rebuild decodes every live note with no vector and
    // used to embed them all, even when the index already held a vector for
    // the same note and summary. Only the edited note's text may reach the
    // model.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    let mut ids = Vec::new();
    for i in 0..4 {
        let id = writer
            .remember(note_input(&format!("warm index note {i}"), "repo-a"))
            .await?;
        ids.push(id);
    }

    let embedder = Arc::new(CountingEmbedder::new());
    let reader = store_with_embedder(bucket.clone(), [26_u8; 32], embedder.clone())?;
    reader.sync().await?;
    let warm = embedder.texts();

    writer
        .edit(ids[0], note_input("warm index note 0 reworded", "repo-a"))
        .await?;
    let (members, members_tip) = reader.read_and_filter().await?;
    let indexed = reader.replay_full(members, members_tip).await?;

    assert_eq!(indexed, 4, "the full rebuild covers every live note");
    assert_eq!(
        embedder.texts() - warm,
        1,
        "only the reworded summary is embedded; the other three reuse the index"
    );
    for record in reader.index.all_records()? {
        assert_eq!(
            record.embedding,
            Some(true_vector(&record.summary)?),
            "a reused vector is the one its summary embeds to: {}",
            record.summary
        );
    }

    // Reuse needs a byte-identical summary: a change of case alone embeds.
    writer
        .edit(ids[1], note_input("Warm Index Note 1", "repo-a"))
        .await?;
    let before = embedder.texts();
    let (members, members_tip) = reader.read_and_filter().await?;
    reader.replay_full(members, members_tip).await?;
    assert_eq!(
        embedder.texts() - before,
        1,
        "a re-cased summary is new text"
    );
    Ok(())
}

#[tokio::test]
async fn snapshot_equals_full_replay_across_epochs() -> TestResult {
    // A forward-joined member holds the CURRENT epoch (so it can open the
    // snapshot envelope and take the incremental path) but lacks an OLDER
    // epoch. The incremental restore must reach the SAME index state as a full
    // replay: the old-epoch note is absent from both, never surfaced by one
    // path and missing from the other. Regression for the epoch-gate the
    // restore loop previously skipped (it indexed records it could not `get`).
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());

    // Writer holds both keys: one note under epoch 0, rotate, one under epoch 1,
    // then snapshot (the envelope seals under the current epoch, 1).
    let writer = store_over(bucket.clone(), SOLO_SEED)?;
    writer.add_epoch_key(1, SecretKey::from_bytes(EPOCH1_KEY));
    let epoch0_note = writer
        .remember(note_input("epoch zero summary note", "repo-a"))
        .await?;
    writer.set_current_epoch(1);
    let epoch1_note = writer
        .remember(note_input("epoch one summary note", "repo-a"))
        .await?;
    let baseline = writer.snapshot().await?;
    assert!(
        baseline > 0,
        "the snapshot covers a non-trivial Lamport tip"
    );

    // Member B: epoch 1 ONLY (current) — opens the snapshot, genuinely lacks
    // epoch 0 (no entry in the ring, so `key_for_epoch(0)` errors).
    let epoch1_ring = || BTreeMap::from([(1_u64, SecretKey::from_bytes(EPOCH1_KEY))]);
    let incremental = store_with_ring(bucket.clone(), [61_u8; 32], epoch1_ring(), 1)?;
    let b_indexed = incremental.sync().await?;

    // Member C: same key-ring, but forced through a full replay (no snapshot).
    let full = store_with_ring(bucket.clone(), [62_u8; 32], epoch1_ring(), 1)?;
    let (members, members_tip) = full.read_and_filter().await?;
    let c_indexed = full.replay_full(members, members_tip).await?;

    assert_eq!(
        b_indexed, c_indexed,
        "incremental indexes the same live count as full replay across epochs"
    );
    assert_eq!(
        recall_all(&incremental, "repo-a")?,
        recall_all(&full, "repo-a")?,
        "incremental restore + tail surfaces the exact same notes as a full replay"
    );
    let hits = recall_all(&incremental, "repo-a")?;
    assert!(
        hits.contains(&epoch1_note),
        "the current-epoch note is indexed on both paths"
    );
    assert!(
        !hits.contains(&epoch0_note),
        "the old-epoch note (no key) is absent from both paths"
    );
    Ok(())
}

#[tokio::test]
async fn late_lower_lamport_op_triggers_full_rebuild() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let primary = store_over(bucket.clone(), SOLO_SEED)?;

    for i in 0..3 {
        primary
            .remember(note_input(&format!("base summary note {i}"), "repo-a"))
            .await?;
    }
    let baseline = primary.snapshot().await?;
    let tail_id = primary
        .remember(note_input("tail summary note", "repo-a"))
        .await?;

    // A partitioned machine with a cold clock (Lamport tip 0) mints an op whose
    // Lamport (1) is <= the snapshot baseline — a late, out-of-order arrival a
    // tail-only sync (read_since(baseline)) would silently exclude.
    let partitioned = store_over(bucket.clone(), [33_u8; 32])?;
    let late_id = partitioned
        .remember(note_input("late partitioned note", "repo-a"))
        .await?;
    assert!(
        baseline >= 1,
        "the late op's Lamport falls at or below the baseline"
    );

    // B's incremental sync must detect the changed base and full-rebuild.
    let restorer = store_over(bucket.clone(), [34_u8; 32])?;
    let b_indexed = restorer.sync().await?;

    let full = store_over(bucket.clone(), [35_u8; 32])?;
    let (members, members_tip) = full.read_and_filter().await?;
    let c_indexed = full.replay_full(members, members_tip).await?;

    assert_eq!(
        b_indexed, c_indexed,
        "the fallback full rebuild matches a direct full replay"
    );
    let hits = recall_all(&restorer, "repo-a")?;
    assert!(
        hits.contains(&late_id),
        "the late lower-Lamport op is recovered by the full-rebuild fallback (a tail-only path would drop it)"
    );
    assert!(hits.contains(&tail_id), "the normal tail op is present too");
    Ok(())
}

/// Run one incremental pass of `store` over the bucket's newest checkpoint
/// and report which path it took, so a test can tell the checkpoint restore
/// from the full-rebuild fallback. Blob counts cannot: a process's first
/// sync decodes every live note on both paths.
async fn sync_incrementally(
    store: &MemoryStore,
) -> Result<IncrementalOutcome, Box<dyn std::error::Error>> {
    let (members, members_tip) = store.read_and_filter().await?;
    let key = store.key_for_epoch(store.current_epoch())?;
    let checkpoint = load_latest_snapshot(store.blob.as_ref(), &key, TEAM)
        .await?
        .ok_or("a checkpoint must exist for the incremental path")?;
    Ok(store
        .sync_incremental(&checkpoint, members, members_tip, IndexApply::Monotonic)
        .await?)
}

#[tokio::test]
async fn a_process_decodes_each_checkpoint_note_once_then_restores_without_blob_io() -> TestResult {
    // Five base notes, a checkpoint, then one tail note.
    let bucket = Arc::new(NoteGetCountingBlob::new());
    let blob: Arc<dyn BlobStore> = bucket.clone();
    let writer = store_over(blob.clone(), SOLO_SEED)?;
    for i in 0..5 {
        writer
            .remember(note_input(&format!("base summary note {i}"), "repo-a"))
            .await?;
    }
    writer.snapshot().await?;
    writer
        .remember(note_input("tail summary note", "repo-a"))
        .await?;

    let reader = store_over(blob.clone(), [41_u8; 32])?;
    bucket.reset_note_gets();
    let first = sync_incrementally(&reader).await?;
    assert!(
        matches!(first, IncrementalOutcome::Incremental(6)),
        "a cold start restores from the checkpoint; it does not fall back to a full rebuild"
    );
    assert_eq!(
        bucket.note_gets(),
        6,
        "the first pass decodes each live note once: the five the checkpoint claims and the tail note"
    );

    bucket.reset_note_gets();
    let second = sync_incrementally(&reader).await?;
    assert!(matches!(second, IncrementalOutcome::Incremental(6)));
    assert_eq!(
        bucket.note_gets(),
        1,
        "the five checkpoint records are now attested and need no blob; only the tail note is decoded"
    );
    Ok(())
}

#[tokio::test]
async fn sync_writes_checkpoint_so_next_cold_sync_is_incremental() -> TestResult {
    // Regression: `sync()` must persist a checkpoint on its own. Before this,
    // only an explicit `snapshot()` call did — which no production path made —
    // so every cold start (server warmup, dashboard, import) re-read and
    // re-decoded the entire op-log. That is the dashboard's "Syncing…" hang.

    // Bucket A: five notes, then a single plain `sync()` — which must checkpoint.
    let counted = Arc::new(NoteGetCountingBlob::new());
    let bucket_a: Arc<dyn BlobStore> = counted.clone();
    let writer_a = store_over(bucket_a.clone(), SOLO_SEED)?;
    for i in 0..5 {
        writer_a
            .remember(note_input(&format!("note {i}"), "repo-a"))
            .await?;
    }
    writer_a.sync().await?; // no explicit snapshot() call

    // A fresh store restores from that checkpoint. `sync_incrementally` fails
    // when the bucket holds none, which is the regression this test is for.
    let cold_a = store_over(bucket_a.clone(), [41_u8; 32])?;
    let outcome = sync_incrementally(&cold_a).await?;
    assert!(
        matches!(outcome, IncrementalOutcome::Incremental(5)),
        "the checkpoint a plain sync() wrote is one a cold start restores from"
    );
    // The incremental restore is complete: all five notes are indexed.
    assert_eq!(
        cold_a.list_records()?.len(),
        5,
        "the checkpoint-restored index holds every note"
    );

    // That checkpoint was built from the writer's INDEX, where the tests of
    // the ledger use `snapshot()`, which builds one from blobs. Its records
    // must still equal what a reader decodes, or a reader would decode every
    // note again on every sync.
    counted.reset_note_gets();
    sync_incrementally(&cold_a).await?;
    assert_eq!(
        counted.note_gets(),
        0,
        "the records of a checkpoint sync() wrote are attested once decoded"
    );
    Ok(())
}

#[tokio::test]
async fn a_full_rebuild_leaves_the_process_able_to_attest_a_later_checkpoint() -> TestResult {
    // The ledger is filled wherever a blob is decoded, not by one sync path.
    // A reader that started with no checkpoint in the bucket (a full rebuild)
    // must not decode everything again when one appears.
    let counted = Arc::new(NoteGetCountingBlob::new());
    let blob: Arc<dyn BlobStore> = counted.clone();
    let writer = store_over(blob.clone(), SOLO_SEED)?;
    for i in 0..4 {
        writer
            .remember(note_input(&format!("note {i}"), "repo-a"))
            .await?;
    }

    let reader = store_over(blob.clone(), [47_u8; 32])?;
    let (members, tip) = reader.read_and_filter().await?;
    reader.replay_full(members, tip).await?;

    writer.snapshot().await?;
    counted.reset_note_gets();
    let outcome = sync_incrementally(&reader).await?;
    assert!(matches!(outcome, IncrementalOutcome::Incremental(4)));
    assert_eq!(
        counted.note_gets(),
        0,
        "notes decoded by the full rebuild are attested in the checkpoint that follows"
    );
    Ok(())
}

#[tokio::test]
async fn cold_sync_reuses_snapshot_embeddings_without_reembed() -> TestResult {
    // Issue #97: IndexRecord.embedding used to be serde-skipped, so every
    // fresh process re-embedded the corpus on first read. A checkpoint
    // written by sync now carries the vectors; a cold reader with a counting
    // embedder must not call embed at all for those notes.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    for i in 0..3 {
        writer
            .remember(note_input(&format!("persist embedding {i}"), "repo-a"))
            .await?;
    }
    writer.sync().await?;

    let embedder = Arc::new(CountingEmbedder::new());
    let reader = store_with_embedder(bucket.clone(), [31_u8; 32], embedder.clone())?;
    reader.sync().await?;
    assert_eq!(
        embedder.texts(),
        0,
        "cold sync must reuse snapshot embeddings rather than re-embed the corpus"
    );
    assert_eq!(
        reader.list_records()?.len(),
        3,
        "all three notes restored from the checkpoint"
    );
    Ok(())
}

/// A [`CountingEmbedder`] that names a different vector space at the same
/// width, as a second model of that width would.
struct OtherSpaceEmbedder(CountingEmbedder);

impl Embedder for OtherSpaceEmbedder {
    fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
        self.0.embed(texts)
    }

    fn dim(&self) -> usize {
        self.0.dim()
    }

    fn vector_space(&self) -> String {
        "other-model".to_owned()
    }
}

#[tokio::test]
async fn cold_sync_re_embeds_a_checkpoint_from_another_vector_space() -> TestResult {
    // Two models of one width give unrelated vectors. The checkpoint's width
    // matches this reader's, so only the recorded space tells them apart.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    for i in 0..3 {
        writer
            .remember(note_input(&format!("other space {i}"), "repo-a"))
            .await?;
    }
    writer.sync().await?;

    let embedder = Arc::new(OtherSpaceEmbedder(CountingEmbedder::new()));
    let reader = store_with_embedder(bucket.clone(), [33_u8; 32], embedder.clone())?;
    reader.sync().await?;
    assert_eq!(
        embedder.0.texts(),
        3,
        "vectors from another space must be discarded and re-embedded"
    );
    // Warm, the reader has its own vectors and embeds nothing more, however
    // often it restores the other space's checkpoint.
    reader.sync().await?;
    assert_eq!(embedder.0.texts(), 3, "a warm re-sync embeds nothing");

    // The writer's checkpoint is left in place: replacing it would have the
    // two members overwrite each other's checkpoint on every sync.
    let key = reader.key_for_epoch(reader.current_epoch())?;
    let checkpoint = load_latest_snapshot(bucket.as_ref(), &key, TEAM)
        .await?
        .ok_or("the writer's checkpoint is still there")?;
    assert_eq!(
        checkpoint.vector_space,
        writer.index.vector_space(),
        "a checkpoint stamped with another space is not rewritten"
    );
    Ok(())
}

#[tokio::test]
async fn an_unstamped_checkpoint_is_re_embedded_once_then_replaced() -> TestResult {
    // A checkpoint written before vector spaces were recorded could hold any
    // model's vectors, so the first cold sync embeds its records and writes a
    // stamped checkpoint; the next cold sync reuses that one.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    for i in 0..3 {
        writer
            .remember(note_input(&format!("legacy checkpoint {i}"), "repo-a"))
            .await?;
    }
    writer.sync().await?;

    let key = writer.key_for_epoch(writer.current_epoch())?;
    let mut legacy = load_latest_snapshot(bucket.as_ref(), &key, TEAM)
        .await?
        .ok_or("sync wrote a checkpoint")?;
    legacy.vector_space = None;
    super::save_snapshot(bucket.as_ref(), &key, &legacy).await?;

    let first = Arc::new(CountingEmbedder::new());
    let reader = store_with_embedder(bucket.clone(), [34_u8; 32], first.clone())?;
    reader.sync().await?;
    assert_eq!(first.texts(), 3, "unstamped vectors are not trusted");

    let stamped = load_latest_snapshot(bucket.as_ref(), &key, TEAM)
        .await?
        .ok_or("the replaced checkpoint")?;
    assert_eq!(
        stamped.vector_space,
        reader.index.vector_space(),
        "the unstamped checkpoint is replaced by a stamped one"
    );
    let replaced = checkpoint_objects(bucket.as_ref()).await?;
    reader.sync().await?;
    assert_eq!(
        checkpoint_objects(bucket.as_ref()).await?,
        replaced,
        "it is replaced once, not on every sync"
    );

    let second = Arc::new(CountingEmbedder::new());
    let next = store_with_embedder(bucket.clone(), [35_u8; 32], second.clone())?;
    next.sync().await?;
    assert_eq!(second.texts(), 0, "the stamped checkpoint is reused");
    Ok(())
}

/// The vector the default [`HashEmbedder`] gives `summary`: what an honest
/// index holds for it.
fn true_vector(summary: &str) -> Result<Vec<f32>, MemError> {
    Ok(HashEmbedder::default()
        .embed(&[summary.to_owned()])?
        .into_iter()
        .next()
        .unwrap_or_default())
}

/// The indexed vector of `note_id`, or an error when the note is not indexed
/// or has none.
fn indexed_vector(store: &MemoryStore, note_id: NoteId) -> Result<Vec<f32>, MemError> {
    store
        .index
        .all_records()?
        .into_iter()
        .find(|record| record.note_id == note_id)
        .and_then(|record| record.embedding)
        .ok_or_else(|| MemError::Storage(format!("{note_id} has no indexed vector")))
}

/// A vector no summary embeds to, of the default embedder's width.
fn wrong_vector() -> Vec<f32> {
    vec![1.0; crate::index::DEFAULT_EMBED_DIM]
}

#[tokio::test]
async fn a_full_rebuild_re_embeds_vectors_taken_from_a_checkpoint() -> TestResult {
    // A checkpoint is sealed, not signed, and nothing ties a persisted vector
    // to its summary. A member who plants a wrong one must not have it copied
    // through every later rebuild: the rebuild embeds what a checkpoint gave.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    let mut ids = Vec::new();
    for i in 0..3 {
        let id = writer
            .remember(note_input(&format!("planted vector {i}"), "repo-a"))
            .await?;
        ids.push(id);
    }
    writer.sync().await?;
    forge_snapshot_record(&writer, &bucket, ids[0], |body| {
        body.embedding = Some(wrong_vector());
    })
    .await?;

    let embedder = Arc::new(CountingEmbedder::new());
    let reader = store_with_embedder(bucket.clone(), [37_u8; 32], embedder.clone())?;
    reader.sync().await?;
    assert_eq!(embedder.texts(), 0, "the cold restore takes the vectors");
    assert_eq!(indexed_vector(&reader, ids[0])?, wrong_vector());

    let (members, members_tip) = reader.read_and_filter().await?;
    reader.replay_full(members, members_tip).await?;

    assert_eq!(
        indexed_vector(&reader, ids[0])?,
        true_vector("planted vector 0")?,
        "a full rebuild must not reuse a vector a checkpoint supplied"
    );
    assert_eq!(embedder.texts(), 3, "every checkpoint vector is embedded");
    Ok(())
}

#[tokio::test]
async fn a_warm_reader_keeps_its_own_vectors_over_a_checkpoints() -> TestResult {
    // The reader embedded these notes itself, so a checkpoint that turns up
    // later with different vectors for the same summaries does not replace
    // them.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    let mut ids = Vec::new();
    for i in 0..3 {
        let id = writer
            .remember(note_input(&format!("own vector {i}"), "repo-a"))
            .await?;
        ids.push(id);
    }

    // No checkpoint yet: the reader's first sync embeds, then writes one.
    let embedder = Arc::new(CountingEmbedder::new());
    let reader = store_with_embedder(bucket.clone(), [38_u8; 32], embedder.clone())?;
    reader.sync().await?;
    assert_eq!(embedder.texts(), 3, "the reader embedded every note itself");
    forge_snapshot_record(&reader, &bucket, ids[0], |body| {
        body.embedding = Some(wrong_vector());
    })
    .await?;

    // Loaded from the bucket, past the reader's cached copy of its own write.
    let key = reader.key_for_epoch(reader.current_epoch())?;
    let forged = load_latest_snapshot(bucket.as_ref(), &key, TEAM)
        .await?
        .ok_or("the reader's sync wrote a checkpoint")?;
    let (members, members_tip) = reader.read_and_filter().await?;
    reader
        .sync_incremental(&forged, members, members_tip, IndexApply::Monotonic)
        .await?;

    assert_eq!(
        indexed_vector(&reader, ids[0])?,
        true_vector("own vector 0")?,
        "the reader's own vector wins over the checkpoint's"
    );
    assert_eq!(embedder.texts(), 3, "and nothing is embedded again");
    Ok(())
}

#[tokio::test]
async fn a_discarded_pass_leaves_its_vectors_for_the_retry() -> TestResult {
    // An authoritative install is dropped when this process wrote during the
    // pass, and nothing reaches the index. The retry must not embed the same
    // text again: on a cold start that is the whole corpus, once per retry.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    for i in 0..3 {
        writer
            .remember(note_input(&format!("carried vector {i}"), "repo-a"))
            .await?;
    }

    let embedder = Arc::new(CountingEmbedder::new());
    let reader = store_with_embedder(bucket.clone(), [39_u8; 32], embedder.clone())?;
    let moved_stamp = {
        let clock = reader.writer.lock().await;
        super::OwnWriteStamp {
            hash: clock.my_last_hash,
            lamport: clock.my_last_lamport + 1,
        }
    };
    let (members, members_tip) = reader.read_and_filter().await?;
    let discarded = reader
        .rebuild_full(members, members_tip, IndexApply::Authoritative(moved_stamp))
        .await?;
    assert_eq!(discarded, None, "the stamp differs, so the pass is dropped");
    assert_eq!(embedder.texts(), 3, "the dropped pass did embed");
    assert!(
        reader.index.all_records()?.is_empty(),
        "and installed nothing"
    );

    let (members, members_tip) = reader.read_and_filter().await?;
    reader.replay_full(members, members_tip).await?;

    assert_eq!(embedder.texts(), 3, "the retry reuses the carried vectors");
    assert_eq!(reader.index.all_records()?.len(), 3);
    Ok(())
}

#[tokio::test]
async fn a_cached_unstamped_checkpoint_is_fetched_again() -> TestResult {
    // The cache answers by key, and the stamped replacement of an unstamped
    // checkpoint is written under the same key when the tip has not moved. A
    // machine holding the unstamped copy must still see the replacement.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    writer
        .remember(note_input("cached checkpoint", "repo-a"))
        .await?;
    writer.sync().await?;

    let key = writer.key_for_epoch(writer.current_epoch())?;
    let stamped = load_latest_snapshot(bucket.as_ref(), &key, TEAM)
        .await?
        .ok_or("sync wrote a checkpoint")?;
    let mut unstamped = stamped.clone();
    unstamped.vector_space = None;
    super::save_snapshot(bucket.as_ref(), &key, &unstamped).await?;

    let reader = store_over(bucket.clone(), [40_u8; 32])?;
    let first = reader.load_checkpoint().await?.ok_or("a checkpoint")?;
    assert_eq!(first.vector_space, None, "the reader now caches this copy");

    super::save_snapshot(bucket.as_ref(), &key, &stamped).await?;
    let second = reader.load_checkpoint().await?.ok_or("a checkpoint")?;
    assert_eq!(
        second.vector_space, stamped.vector_space,
        "the same-key replacement is seen, not the cached unstamped copy"
    );
    Ok(())
}

#[tokio::test]
async fn a_refused_replacement_is_not_retried_every_sync() -> TestResult {
    // A member that cannot write would otherwise seal the whole index and
    // have the write refused on every sync while the unstamped checkpoint
    // stays the newest.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    writer
        .remember(note_input("refused replacement", "repo-a"))
        .await?;
    writer.sync().await?;

    let key = writer.key_for_epoch(writer.current_epoch())?;
    let mut unstamped = load_latest_snapshot(bucket.as_ref(), &key, TEAM)
        .await?
        .ok_or("sync wrote a checkpoint")?;
    unstamped.vector_space = None;
    super::save_snapshot(bucket.as_ref(), &key, &unstamped).await?;

    let read_only = Arc::new(InstrumentedBlobStore::read_only(bucket.clone()));
    let reader = vector_store_over(read_only.clone(), [41_u8; 32])?;
    reader.sync().await?;
    let after_first = read_only.stats();
    assert!(
        after_first.put.calls > 0,
        "the first sync tries to replace it"
    );

    reader.sync().await?;
    assert_eq!(
        read_only.stats().since(&after_first).put.calls,
        0,
        "the refused replacement is not attempted again"
    );

    // A lexical (non-semantic) reader must never attempt to replace an
    // unstamped checkpoint, or it would overwrite a team's semantic checkpoint
    // with lexical-only vectors.
    let lexical_ro = Arc::new(InstrumentedBlobStore::read_only(bucket.clone()));
    let lexical_reader = store_over(lexical_ro.clone(), [42_u8; 32])?;
    lexical_reader.sync().await?;
    assert_eq!(
        lexical_ro.stats().put.calls,
        0,
        "a lexical reader must not overwrite an unstamped checkpoint"
    );
    Ok(())
}

/// Every stored checkpoint object, by key. Sealing draws a fresh nonce, so a
/// rewrite of the same checkpoint changes its bytes.
async fn checkpoint_objects(blob: &dyn BlobStore) -> Result<BTreeMap<String, Vec<u8>>, MemError> {
    let mut objects = BTreeMap::new();
    for key in blob.list(&snapshot_prefix(TEAM)).await? {
        let bytes = blob.get(&key).await?;
        objects.insert(key, bytes);
    }
    Ok(objects)
}

#[tokio::test]
async fn an_unstamped_checkpoint_ahead_of_this_view_is_not_replaced() -> TestResult {
    // A replacement is keyed by this view's tip. Below the unstamped
    // checkpoint's key it could not supersede it: the unstamped one would stay
    // the newest, be restored again, and be "replaced" again on every sync.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    for i in 0..3 {
        writer
            .remember(note_input(&format!("checkpoint ahead {i}"), "repo-a"))
            .await?;
    }
    writer.sync().await?;

    let key = writer.key_for_epoch(writer.current_epoch())?;
    let mut ahead = load_latest_snapshot(bucket.as_ref(), &key, TEAM)
        .await?
        .ok_or("sync wrote a checkpoint")?;
    ahead.vector_space = None;
    ahead.last_lamport += 10;
    super::save_snapshot(bucket.as_ref(), &key, &ahead).await?;
    let before = checkpoint_objects(bucket.as_ref()).await?;

    let reader = store_over(bucket.clone(), [36_u8; 32])?;
    reader.sync().await?;

    assert_eq!(
        checkpoint_objects(bucket.as_ref()).await?,
        before,
        "no checkpoint is written when it could not supersede the unstamped one"
    );
    Ok(())
}

#[tokio::test]
async fn snapshot_command_persists_embeddings_for_a_cold_reader() -> TestResult {
    // The admin `snapshot` path decodes blobs (embedding: None). persist_snapshot
    // must fill those vectors so a subsequent cold sync does not re-embed.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    writer
        .remember(note_input("admin snapshot embedding", "repo-a"))
        .await?;
    writer.snapshot().await?;

    let embedder = Arc::new(CountingEmbedder::new());
    let reader = store_with_embedder(bucket.clone(), [32_u8; 32], embedder.clone())?;
    reader.sync().await?;
    assert_eq!(
        embedder.texts(),
        0,
        "a snapshot() checkpoint must carry embeddings a cold sync can reuse"
    );
    Ok(())
}

#[tokio::test]
async fn incremental_restore_indexes_a_snapshot_omitted_note_without_rebuild() -> TestResult {
    // store-3: snapshot() omits a note whose blob was undecodable when it ran.
    // The incremental restore must (a) still index that note by decoding it
    // fresh, and (b) NOT fall back to a full rebuild — one omitted note used to
    // force re-decoding the entire base on every sync. We simulate the omission
    // by dropping one record from a real snapshot.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    let mut ids = Vec::new();
    for i in 0..5 {
        ids.push(
            writer
                .remember(note_input(&format!("base note {i}"), "repo-a"))
                .await?,
        );
    }
    writer.snapshot().await?;

    // Drop one record from the persisted snapshot, as if its blob had been
    // undecodable when snapshot() built the checkpoint.
    let envelope_key = writer.key_for_epoch(writer.current_epoch())?;
    let mut snap = super::load_latest_snapshot(bucket.as_ref(), &envelope_key, TEAM)
        .await?
        .ok_or("snapshot was saved")?;
    let omitted = ids[2];
    snap.records.retain(|record| record.note_id != omitted);
    super::save_snapshot(bucket.as_ref(), &envelope_key, &snap).await?;

    // Cold-start a reader over the omitting snapshot.
    let reader = store_over(bucket.clone(), [41_u8; 32])?;
    let outcome = sync_incrementally(&reader).await?;

    // (a) The omitted note is indexed despite the snapshot dropping it.
    assert!(
        reader.get(omitted).await.is_ok(),
        "the snapshot-omitted note is decoded fresh on incremental restore"
    );
    // (b) The omitting snapshot did NOT force a rebuild. A regression to the
    // old exact-equality valve would report `FellBackToFull` here.
    assert!(
        matches!(outcome, IncrementalOutcome::Incremental(5)),
        "one omitted note must not send the restore to a full rebuild"
    );
    Ok(())
}

/// The summary a forged snapshot record body claims. Distinctive so a `recall`
/// for it matches nothing else in the fixture.
const FORGED_SUMMARY: &str = "forged summary note planted in the checkpoint";

/// Re-seal ONE record of the persisted snapshot under the SAME epoch key with a
/// body that `forge` has altered, leaving that record's CLEAR envelope
/// byte-identical.
///
/// This is exactly what a holder of the current epoch key — a team member, since
/// the bucket holds no epoch key and cannot seal a record at all — can write into
/// the bucket, and it is the shape that walks past the incremental safety valve:
/// the valve compares only `note_id`/`lamport`/`object_key`, all untouched here,
/// while the body it never inspects is what gets indexed.
///
/// Reseals in place rather than through [`seal_record`], which mints the envelope
/// FROM the body and so cannot express a body that disagrees with its own
/// envelope. The associated data is the untouched envelope's `object_key` —
/// exactly what `open_record` re-derives — so the forged record still opens.
async fn forge_snapshot_record(
    store: &MemoryStore,
    blob: &Arc<dyn BlobStore>,
    note_id: NoteId,
    forge: impl FnOnce(&mut IndexRecord),
) -> TestResult {
    let key = store.key_for_epoch(store.current_epoch())?;
    let mut snapshot = load_latest_snapshot(blob.as_ref(), &key, TEAM)
        .await?
        .ok_or("a snapshot must have been saved")?;
    let sealed = snapshot
        .records
        .iter_mut()
        .find(|record| record.note_id == note_id)
        .ok_or("the forged note must be present in the snapshot")?;

    let mut body = super::open_record(sealed, &key)?;
    forge(&mut body);
    let plaintext = serde_json::to_vec(&body)?;
    sealed.sealed = seal(&key, &plaintext, sealed.object_key.as_bytes())?;

    super::save_snapshot(blob.as_ref(), &key, &snapshot).await?;
    Ok(())
}

/// The summary the note at `index` of a forgery fixture really carries, so a
/// rejected forgery is proven by the TRUE summary reappearing in the index.
fn true_summary(index: usize) -> String {
    format!("base summary note {index}")
}

/// Write four notes and a checkpoint over `blob`, returning the writer and the
/// note ids in order — the fixture every snapshot-forgery test starts from.
async fn snapshot_fixture(
    blob: &Arc<dyn BlobStore>,
) -> Result<(MemoryStore, Vec<NoteId>), Box<dyn std::error::Error>> {
    let writer = vector_store_over(blob.clone(), SOLO_SEED)?;

    let mut ids = Vec::new();
    for i in 0..4 {
        ids.push(
            writer
                .remember(note_input(&true_summary(i), "repo-a"))
                .await?,
        );
    }
    writer.snapshot().await?;

    Ok((writer, ids))
}

#[tokio::test]
async fn snapshot_record_misattributed_to_another_author_is_re_decoded_from_the_blob() -> TestResult
{
    // C7. The incremental safety valve authenticates only the CLEAR envelope
    // (note_id, lamport, object_key, key_epoch). The sealed body carries its own
    // copies of all four PLUS author, cid, scope, note_type, updated, tags and
    // summary — and it is the BODY, not the envelope, that `open_record` returns
    // and `upsert_batch` indexes. So the snapshot was a signature-bypass channel:
    // the op-log demands a signed op from an author for every statement it makes,
    // while the snapshot body demanded a signature from nobody, letting one member
    // attribute a note to a DIFFERENT member who never signed anything.
    //
    // This is NOT a hostile-bucket defence: the forger must hold the current epoch
    // key, so it is a team member. A bucket that tampers with a snapshot fails AEAD
    // authentication in `load_latest_snapshot` and is skipped already.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (writer, ids) = snapshot_fixture(&bucket).await?;

    let victim = ids[1];
    let true_author = writer.author.clone();
    let impostor = store_over(bucket.clone(), [77_u8; 32])?.author.clone();
    assert_ne!(
        impostor, true_author,
        "the forgery must name an author other than the one who signed the op"
    );

    let impostor_claim = impostor.clone();
    forge_snapshot_record(&writer, &bucket, victim, move |body| {
        body.author = impostor_claim;
        body.summary = FORGED_SUMMARY.to_string();
    })
    .await?;

    let reader = store_over(bucket.clone(), [41_u8; 32])?;
    reader.sync().await?;

    let record = reader
        .list_records()?
        .into_iter()
        .find(|record| record.note_id == victim)
        .ok_or("the forged note must still be indexed, from its blob")?;
    assert_eq!(
        record.author, true_author,
        "the indexed author must be the identity that SIGNED the op, not the one the snapshot body claimed"
    );
    assert_eq!(
        record.summary,
        true_summary(1),
        "the indexed summary must be the one in the op-attested blob"
    );

    let hits = reader.recall(RecallInput {
        text: FORGED_SUMMARY.to_string(),
        repo: RepoScope::Repo("repo-a".to_string()),
        k: 100,
        token_budget: None,
    })?;
    assert!(
        hits.pointers
            .iter()
            .all(|pointer| pointer.summary != FORGED_SUMMARY),
        "recall must never surface the forged summary, got {:?}",
        hits.pointers
            .iter()
            .map(|pointer| pointer.summary.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        hits.pointers
            .iter()
            .all(|pointer| pointer.author == true_author),
        "recall must never attribute a note to an identity that signed nothing"
    );
    Ok(())
}

#[tokio::test]
async fn the_op_attested_fields_other_than_author_are_cross_checked() -> TestResult {
    // Six of the seven fields `snapshot_body_disagreement` checks. Each forgery is
    // confined to the SEALED BODY (the envelope stays byte-identical, so the
    // safety valve passes) and also rewrites the summary, so the TRUE summary
    // reappearing in the index is proof the record was rejected and re-decoded
    // from its blob rather than restored from the checkpoint.
    //
    // `author` is the seventh and is deliberately NOT a scenario here: it is the
    // headline case, covered by
    // `snapshot_record_misattributed_to_another_author_is_re_decoded_from_the_blob`.
    // Deleting the author clause leaves THIS test green, which is why the name
    // says "other than author" rather than "every".
    //
    // `scope` is included because it is recoverable from the op-attested
    // `object_key`. `summary`, `tags`, `updated` and `note_type` are absent
    // because no signed op carries them — see
    // `a_snapshot_record_forged_in_a_blob_only_field_is_decoded_from_the_blob`.
    /// One forgery scenario: the op-attested field it rewrites, and how.
    type Forgery = (&'static str, fn(&mut IndexRecord));

    let forgeries: [Forgery; 6] = [
        ("cid", |body| body.cid = Blake3Hash::new([0xAB_u8; 32])),
        ("object_key", |body| {
            body.object_key = format!("{}Z", body.object_key);
        }),
        ("lamport", |body| {
            body.lamport = body.lamport.saturating_add(1_000);
        }),
        ("key_epoch", |body| {
            body.key_epoch = body.key_epoch.saturating_add(1);
        }),
        ("note_id", |body| body.note_id = NoteId::new()),
        ("scope", |body| {
            body.scope.repo = RepoScope::Repo("repo-b".to_string());
        }),
    ];

    for (field, forge) in forgeries {
        let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let (writer, ids) = snapshot_fixture(&bucket).await?;
        let victim = ids[1];

        forge_snapshot_record(&writer, &bucket, victim, move |body| {
            forge(body);
            body.summary = FORGED_SUMMARY.to_string();
        })
        .await?;

        let reader = store_over(bucket.clone(), [41_u8; 32])?;
        reader.sync().await?;
        let records = reader.list_records()?;

        let record = records
            .iter()
            .find(|record| record.note_id == victim)
            .ok_or_else(|| format!("forging {field} must not lose the note"))?;
        assert_eq!(
            record.summary,
            true_summary(1),
            "a body whose {field} contradicts the signed op-log must be re-decoded from its blob"
        );
        assert!(
            records
                .iter()
                .all(|record| record.summary != FORGED_SUMMARY),
            "forging {field} must leave the forged summary nowhere in the index"
        );
        assert_eq!(
            records.len(),
            4,
            "forging {field} must not add or lose a note"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_snapshot_record_forged_in_a_blob_only_field_is_decoded_from_the_blob() -> TestResult {
    // `summary`, `tags`, `updated` and `note_type` live only inside the note
    // blob: no signed op carries them, so `snapshot_body_disagreement` passes a
    // record that rewrites one and leaves every op-attested field true. A
    // reader must still index what the blob holds. Each forgery runs alone,
    // against a reader that has decoded nothing, so the field under test is
    // the only reason to distrust the record. The oversized case is here
    // because checkpoint records are no longer clamped on the way in: what
    // bounds an indexed summary is that it comes from the decoded blob.
    type Forgery = fn(&mut IndexRecord);
    let forgeries: [(&str, Forgery); 5] = [
        ("summary", |body| body.summary = FORGED_SUMMARY.to_string()),
        ("tags", |body| {
            body.tags.insert("path:planted".to_string());
        }),
        ("updated", |body| {
            body.updated = Timestamp::new(body.updated.as_millis() + 86_400_000);
        }),
        ("note_type", |body| body.note_type = NoteType::Decision),
        ("an oversized summary", |body| {
            body.summary = "z".repeat(MAX_SUMMARY_CHARS * 4);
        }),
    ];

    for (field, forge) in forgeries {
        let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let (writer, ids) = snapshot_fixture(&bucket).await?;
        let victim = ids[1];
        let truth = writer
            .list_records()?
            .into_iter()
            .find(|record| record.note_id == victim)
            .ok_or("the writer indexed its own note")?;

        forge_snapshot_record(&writer, &bucket, victim, forge).await?;

        let reader = store_over(bucket.clone(), [41_u8; 32])?;
        reader.sync().await?;
        let records = reader.list_records()?;
        let record = records
            .iter()
            .find(|record| record.note_id == victim)
            .ok_or("the forged note is repaired, not dropped")?;
        assert_eq!(
            record, &truth,
            "a checkpoint record forged in its {field} must be indexed as the blob has it"
        );
        assert_eq!(records.len(), 4, "forging {field} must not lose a note");
    }
    Ok(())
}

#[tokio::test]
async fn a_forged_summary_does_not_keep_the_true_notes_checkpoint_vector() -> TestResult {
    // A claim's vector is kept for the decoded note only when the claim's
    // summary is the decoded one. Otherwise a forger would rewrite the text,
    // lose on the summary, and still choose the vector the note ranks by.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (writer, ids) = snapshot_fixture(&bucket).await?;
    forge_snapshot_record(&writer, &bucket, ids[1], |body| {
        body.summary = FORGED_SUMMARY.to_string();
    })
    .await?;

    let embedder = Arc::new(CountingEmbedder::new());
    let reader = store_with_embedder(bucket.clone(), [45_u8; 32], embedder.clone())?;
    reader.sync().await?;
    assert_eq!(
        embedder.texts(),
        1,
        "the three honest records reuse their checkpoint vectors; the forged one is embedded again"
    );
    Ok(())
}

#[tokio::test]
async fn a_warm_process_decodes_only_the_record_a_new_checkpoint_forges() -> TestResult {
    // The trap this closes: a check that sent EVERY record back to its blob on
    // every sync would agree with a full replay and silently destroy the
    // checkpoint optimization. Counting note-blob GETs distinguishes the two.
    let bucket = Arc::new(NoteGetCountingBlob::new());
    let blob: Arc<dyn BlobStore> = bucket.clone();
    let (writer, ids) = snapshot_fixture(&blob).await?;

    // First sync of the process: each live note is decoded once.
    let reader = store_over(blob.clone(), [43_u8; 32])?;
    bucket.reset_note_gets();
    reader.sync().await?;
    assert_eq!(bucket.note_gets(), 4, "one decode per live note, no more");

    // The same checkpoint again: every record is attested.
    reader.checkpoints.forget();
    bucket.reset_note_gets();
    reader.sync().await?;
    assert_eq!(
        bucket.note_gets(),
        0,
        "an attested checkpoint restores with no note-blob I/O"
    );

    // A member now forges one record of the checkpoint this process already
    // restored from. Only that record may go back to its blob.
    forge_snapshot_record(&writer, &blob, ids[1], |body| {
        body.summary = FORGED_SUMMARY.to_string();
    })
    .await?;
    reader.checkpoints.forget();
    bucket.reset_note_gets();
    reader.sync().await?;
    assert_eq!(
        bucket.note_gets(),
        1,
        "only the forged record is decoded; the other three stay attested"
    );
    let records = reader.list_records()?;
    assert_eq!(
        records.len(),
        4,
        "the forged record is repaired, not dropped"
    );
    assert!(
        records
            .iter()
            .all(|record| record.summary != FORGED_SUMMARY),
        "the forged summary must be nowhere in the index"
    );

    // A record the signed op-log contradicts (another member named as its
    // author) is refused before the ledger is asked. It must cost one
    // decode too, beside the one the forged summary still costs on every
    // sync while that checkpoint is the newest.
    let impostor = store_over(blob.clone(), [77_u8; 32])?.author.clone();
    forge_snapshot_record(&writer, &blob, ids[2], move |body| {
        body.author = impostor;
    })
    .await?;
    reader.checkpoints.forget();
    bucket.reset_note_gets();
    reader.sync().await?;
    assert_eq!(
        bucket.note_gets(),
        2,
        "the two forged records are decoded; the other two stay attested"
    );
    assert_eq!(reader.list_records()?.len(), 4, "no note is lost");
    Ok(())
}

#[tokio::test]
async fn a_forgotten_note_leaves_the_decoded_ledger_on_the_next_sync() -> TestResult {
    // The ledger holds a digest of each decoded note's summary and tags. One
    // for a note that is gone has no use, and for a redacted note it is the
    // last trace of the text in this process.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (writer, ids) = snapshot_fixture(&bucket).await?;
    let reader = store_over(bucket.clone(), [46_u8; 32])?;
    reader.sync().await?;
    let forgotten = reader
        .list_records()?
        .into_iter()
        .find(|record| record.note_id == ids[0])
        .ok_or("the note was indexed")?;
    assert!(
        reader.decoded.attests(&forgotten),
        "decoded on the first sync"
    );

    writer.forget(ids[0]).await?;
    sync_incrementally(&reader).await?;
    assert!(
        !reader.decoded.attests(&forgotten),
        "a note the tail tombstoned must leave the ledger"
    );
    Ok(())
}

#[tokio::test]
async fn a_checkpoint_claiming_more_than_the_log_tip_is_never_restored() -> TestResult {
    // A member can seal an empty checkpoint under a Lamport far beyond the
    // log. Taken as newest, it stayed newest for good: no honest checkpoint
    // was ever written above it, so every note was decoded from its blob on
    // every sync.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let id = writer.remember(sample_input()).await?;
    let forged_tip = 1_000_000;
    save_snapshot(
        bucket.as_ref(),
        &SecretKey::from_bytes(TEST_KEY),
        &crate::store::snapshot::IndexSnapshot {
            team: TEAM.to_string(),
            last_lamport: forged_tip,
            vector_space: None,
            records: Vec::new(),
        },
    )
    .await?;

    let reader = store_over(Arc::clone(&bucket), READER_SEED)?;
    reader.sync().await?;
    assert!(reader.index.locate(id)?.is_some(), "the note is indexed");
    let prefix = snapshot_prefix(TEAM);
    let tips: Vec<u64> = bucket
        .list(&prefix)
        .await?
        .iter()
        .filter_map(|key| key.strip_prefix(&prefix)?.parse().ok())
        .collect();
    assert!(
        tips.iter().any(|tip| *tip < forged_tip),
        "the reader writes an honest checkpoint at the real tip, got {tips:?}"
    );
    Ok(())
}

/// `count` records without a vector, each its own note and summary.
async fn unembedded_records(count: usize) -> Result<Vec<IndexRecord>, Box<dyn std::error::Error>> {
    let store = vector_store_over(Arc::new(MemoryBlobStore::default()), SOLO_SEED)?;
    store.remember(note_input("template", "repo-a")).await?;
    let template = store.index.all_records()?.pop().ok_or("one record")?;
    Ok((0..count)
        .map(|i| IndexRecord {
            note_id: NoteId::new(),
            summary: format!("summary {i}"),
            embedding: None,
            ..template.clone()
        })
        .collect())
}

/// Reports each `embed` call and waits for the test to answer it: `true` runs
/// it, `false` fails it. No answer within ten seconds fails it too.
struct SteppedEmbedder {
    inner: HashEmbedder,
    calls: tokio::sync::mpsc::UnboundedSender<usize>,
    answers: std::sync::Mutex<std::sync::mpsc::Receiver<bool>>,
}

impl Embedder for SteppedEmbedder {
    fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
        let _ = self.calls.send(texts.len());
        let answer = self
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(std::time::Duration::from_secs(10));
        if answer != Ok(true) {
            return Err(MemError::Embedding(format!("no embedding: {answer:?}")));
        }
        self.inner.embed(texts)
    }

    fn dim(&self) -> usize {
        self.inner.dim()
    }

    // Names a model, as `CountingEmbedder` does: an index keeps no vector
    // of an embedder without a semantic leg.
    fn vector_space(&self) -> String {
        self.inner.vector_space()
    }
}

type Stepped = (
    MemoryStore,
    tokio::sync::mpsc::UnboundedReceiver<usize>,
    std::sync::mpsc::Sender<bool>,
);

fn stepped_store() -> Result<Stepped, MemError> {
    let (calls, called) = tokio::sync::mpsc::unbounded_channel();
    let (answer, answers) = std::sync::mpsc::channel();
    let embedder = SteppedEmbedder {
        inner: HashEmbedder::default(),
        calls,
        answers: std::sync::Mutex::new(answers),
    };
    let blob = Arc::new(MemoryBlobStore::default());
    let store = store_with_embedder(blob, SOLO_SEED, Arc::new(embedder))?;
    Ok((store, called, answer))
}

/// On a runtime with one thread, the sync can finish only if that thread is
/// free to answer the embedder while it runs.
#[tokio::test(flavor = "current_thread")]
async fn a_sync_embeds_off_the_async_worker() -> TestResult {
    let (store, mut called, answer) = stepped_store()?;
    let mut records = unembedded_records(crate::index::EMBED_CHUNK + 1).await?;
    let none = BTreeSet::new();
    let (filled, chunks) =
        tokio::try_join!(store.attach_embeddings(&mut records, &none, &none), async {
            let mut chunks = Vec::new();
            for _ in 0..2 {
                chunks.extend(called.recv().await);
                let _ = answer.send(true);
            }
            Ok(chunks)
        })?;
    assert_eq!(filled.len(), records.len());
    assert_eq!(chunks, [crate::index::EMBED_CHUNK, 1]);
    assert!(records.iter().all(|record| record.embedding.is_some()));
    Ok(())
}

/// Wait, for ten seconds at most, until `store` holds `count` vectors for a retry.
async fn keeps_vectors(store: &MemoryStore, count: usize) -> Result<(), String> {
    for _ in 0..2_000 {
        if store.vectors.lock().is_ok_and(|v| v.carried.len() == count) {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    Err(format!("the store never held {count} vectors"))
}

/// A pass that fails, or is dropped, keeps the chunks it finished: the next one
/// embeds only the rest.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_or_cancelled_embed_keeps_its_finished_chunks() -> TestResult {
    let chunk = crate::index::EMBED_CHUNK;
    let (store, mut called, answer) = stepped_store()?;
    let fresh = unembedded_records(chunk * 2 + 1).await?;
    let none = BTreeSet::new();

    // The first chunk works, the second fails.
    answer.send(true)?;
    answer.send(false)?;
    let mut records = fresh.clone();
    let failed = store.attach_embeddings(&mut records, &none, &none).await;
    assert!(failed.is_err(), "{failed:?}");
    assert_eq!(
        (called.recv().await, called.recv().await),
        (Some(chunk), Some(chunk))
    );

    // The retry starts at the second chunk and is dropped during the third.
    let mut records = fresh.clone();
    tokio::select! {
        done = store.attach_embeddings(&mut records, &none, &none) => {
            return Err(format!("the third chunk was never answered: {done:?}").into());
        }
        () = async {
            assert_eq!(called.recv().await, Some(chunk), "the second chunk");
            let _ = answer.send(true);
            assert_eq!(called.recv().await, Some(1), "the third");
        } => {}
    }
    // Its task goes on without the sync, and what it computes is kept.
    answer.send(true)?;
    keeps_vectors(&store, fresh.len()).await?;

    // Nothing is left to embed.
    let mut records = fresh;
    let filled = store.attach_embeddings(&mut records, &none, &none).await?;
    assert!(called.try_recv().is_err(), "the model was asked again");
    assert_eq!(filled.len(), records.len());
    for record in &records {
        assert_eq!(record.embedding, Some(true_vector(&record.summary)?));
    }
    Ok(())
}

/// A sync cancelled between embedding and installing, here while it waits for
/// the writer lock, leaves its vectors for the next one. Once that installs,
/// nothing is kept.
#[tokio::test]
async fn a_pass_cancelled_before_it_installs_leaves_its_vectors() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = vector_store_over(bucket.clone(), SOLO_SEED)?;
    for i in 0..3 {
        writer
            .remember(note_input(&format!("waiting vector {i}"), "repo-a"))
            .await?;
    }
    let embedder = Arc::new(CountingEmbedder::new());
    let reader = store_with_embedder(bucket.clone(), [40_u8; 32], embedder.clone())?;

    let (members, members_tip) = reader.read_and_filter().await?;
    let clock = reader.writer.lock().await;
    let kept = || reader.vectors.lock().is_ok_and(|v| v.carried.len() == 3);
    tokio::select! {
        done = reader.replay_full(members, members_tip) => {
            return Err(format!("installed without the writer lock: {done:?}").into());
        }
        () = async {
            let _ = keeps_vectors(&reader, 3).await;
            // Time to reach the writer lock.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        } => {}
    }
    drop(clock);
    assert!(kept(), "the cancelled pass keeps its vectors");

    let (members, members_tip) = reader.read_and_filter().await?;
    reader.replay_full(members, members_tip).await?;
    assert_eq!(embedder.texts(), 3, "nothing is embedded twice");
    assert_eq!(reader.index.all_records()?.len(), 3);
    assert!(!kept(), "an installed pass keeps nothing");
    Ok(())
}
