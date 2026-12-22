use super::*;

#[tokio::test]
async fn failed_append_does_not_corrupt_chain() -> TestResult {
    // The C1a regression: before advancing the clock only after a durable
    // append, a failed `oplog.append` left the cached `prev`/`lamport` ahead of
    // the log, so the NEXT op chained to a phantom predecessor and `read_all`
    // (hence `sync`) broke for the whole team.
    let blob = Arc::new(OplogPutFailingBlob::new());
    let store = store_over(blob.clone() as Arc<dyn BlobStore>, SOLO_SEED)?;

    // Arm the op-log put: the first remember's append fails. The clock must NOT
    // advance — its head stays at genesis/lamport 0.
    blob.arm();
    assert!(
        store.remember(sample_input()).await.is_err(),
        "the injected op-log put failure must surface as an error"
    );

    // Heal the fault and retry: the op re-mints against the SAME genesis prev,
    // so the durable log is a clean single-op chain, not one chained to a
    // phantom op the aborted append never persisted.
    blob.disarm();
    let id = store.remember(sample_input()).await?;

    // A clean `read_all` (it verifies signatures + per-author chain) proves no
    // corruption; lamport 1 (not 2) proves the failed append did not advance.
    let ops = store.oplog.read_all(TEAM).await?;
    assert_eq!(ops.len(), 1, "only the retried op is durable");
    assert_eq!(ops[0].note_id, id);
    assert_eq!(
        ops[0].lamport, 1,
        "the retry re-mints at lamport 1, so the failed append did not advance the clock"
    );

    // And `sync` (which calls `read_all` first) heals and indexes the note.
    assert_eq!(store.sync().await?, 1, "sync indexes the one live note");
    Ok(())
}

/// A cancelled-but-durable append must not permanently fork the chain.
///
/// The writer guard drops with the tip unchanged on append failure, so the
/// next write re-mints against the same `prev_op_hash`. If the "failed"
/// append's PUT actually landed, both ops are durable and share that
/// predecessor — a self-fork on ONE honest machine, no attacker. The op-log
/// is append-only and `sweep` deliberately never touches `_oplog`, so before
/// this fix the orphan was permanent: `quarantined_authors` stayed non-empty
/// and `reconcile`'s `ok` stayed FALSE FOREVER, with no remediation path.
#[tokio::test]
async fn a_durable_but_failed_append_does_not_permanently_fork_the_chain() -> TestResult {
    let blob = Arc::new(DurableThenFailingOplogPut::new());
    let store = store_over(blob.clone() as Arc<dyn BlobStore>, SOLO_SEED)?;

    // First write lands cleanly, so the author's chain has a genesis-rooted
    // head before the injected fault.
    store.remember(sample_input()).await?;

    // Arm the fake: this write's op-log PUT commits (durable) but the call
    // still reports `Err`, exactly the gateway window `reclaim_failed_append`
    // exists for. `mint_and_append` must reclaim the orphan before returning.
    blob.arm();
    assert!(
        store.remember(sample_input()).await.is_err(),
        "the injected op-log put failure must surface as an error"
    );

    // Heal the fault and retry: the re-mint chains against the same
    // `prev_op_hash` the first write left behind.
    blob.disarm();
    store.remember(sample_input()).await?;

    // The discriminating assertion: `quarantined_authors` must be EMPTY. A
    // surviving-op count is not a substitute — `longest_rooted_chain` would
    // still report 2 survivors even with the fork sibling quarantined, so
    // only checking the evidence vector itself proves the orphan is gone.
    let report = store.reconcile().await?;
    assert!(
        report.quarantined_authors.is_empty(),
        "the reclaimed orphan must leave no fork for quarantine_broken_chains \
         to report: {:?}",
        report.quarantined_authors
    );
    assert!(
        report.ok,
        "with no quarantined authors and no anchoring configured, reconcile must report ok"
    );
    Ok(())
}

/// Build a [`WriterLock`] over a fresh directory, returning it with the
/// `TempDir` the caller must keep alive for the lock's lifetime.
pub(super) fn writer_lock_in_temp() -> Result<(Arc<WriterLock>, tempfile::TempDir), MemError> {
    let dir = tempfile::tempdir().map_err(MemError::Io)?;
    let lock = WriterLock::new(
        dir.path().join("writer.lock"),
        dir.path().join("writer-tip-v3.json"),
        dir.path().join("writer-tip.json"),
        "test-endpoint".to_owned(),
    );

    Ok((Arc::new(lock), dir))
}

/// Two `MemoryStore`s over one blob store under ONE signer seed are two agent
/// sessions on one machine: the product registers its MCP server user-globally,
/// so a second Claude Code session boots a second process from the same config
/// under the same author key. Neither syncs before writing.
///
/// This is the pairing test for
/// [`without_the_writer_lock_two_processes_fork_the_chain`]. The two differ in
/// exactly one line — whether the lock is wired — and assert opposite outcomes,
/// so the control IS the mutation: neither can pass for a reason unrelated to
/// the lock, and a change that silently disabled the mechanism turns this one
/// red rather than leaving both green.
#[tokio::test]
async fn two_processes_under_one_identity_do_not_fork_the_chain() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (lock, _dir) = writer_lock_in_temp()?;

    let first = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(Arc::clone(&lock)));
    let second =
        store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(Arc::clone(&lock)));

    first.remember(sample_input()).await?;
    // `second`'s clock still points at GENESIS_PREV: it has never read the log
    // and knows nothing of the write above. Only the shared tip, re-read under
    // the cross-process lock, can tell it where the chain actually is.
    second.remember(sample_input()).await?;

    let report = second.reconcile().await?;
    assert!(
        report.quarantined_authors.is_empty(),
        "two processes under one identity must chain, not fork: {:?}",
        report.quarantined_authors
    );
    Ok(())
}

/// The control leg: identical to
/// [`two_processes_under_one_identity_do_not_fork_the_chain`] except that no
/// [`WriterLock`] is wired, which is the crate default and was the only
/// behaviour before it existed.
///
/// It asserts the FORK — that the second process's op is quarantined — because
/// a test proving the fix must show the defect is reachable. Asserting the
/// dropped-op count and not merely a non-empty vector pins which branch was
/// lost: `quarantine_broken_chains` keeps the taller genesis-rooted branch, so
/// exactly one of the two same-`prev_op_hash` ops survives and the other is
/// gone from convergence for good.
#[tokio::test]
async fn without_the_writer_lock_two_processes_fork_the_chain() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());

    let first = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let second = store_over(Arc::clone(&blob), SOLO_SEED)?;

    first.remember(sample_input()).await?;
    second.remember(sample_input()).await?;

    let report = second.reconcile().await?;
    assert_eq!(
        report.quarantined_authors.len(),
        1,
        "without the lock the two writes share a prev_op_hash and one branch is \
         quarantined: {:?}",
        report.quarantined_authors
    );
    assert_eq!(
        report.quarantined_authors[0].dropped_ops, 1,
        "exactly one of the two forked ops is dropped from convergence"
    );
    Ok(())
}

/// A distinct note per call, so the six writes below are six notes a reader
/// can look up one by one.
pub(super) fn numbered_input(n: usize) -> RememberInput {
    RememberInput {
        summary: format!("numbered note {n}"),
        ..sample_input()
    }
}

/// Assert that a fresh reader (its own store, never written) sees every note
/// in `ids` and that `reconcile` finds no quarantined author.
async fn assert_fresh_reader_sees_all(blob: &Arc<dyn BlobStore>, ids: &[NoteId]) -> TestResult {
    let reader = store_over(Arc::clone(blob), READER_SEED)?;
    reader.sync().await?;

    for id in ids {
        assert!(
            reader.get(*id).await.is_ok(),
            "a fresh reader must see every acknowledged write, {id} is missing"
        );
    }

    let report = reader.reconcile().await?;
    assert!(
        report.quarantined_authors.is_empty(),
        "no author chain may fork: {:?}",
        report.quarantined_authors
    );
    Ok(())
}

/// Seed for a store that only reads, distinct from every writing seed.
pub(super) const READER_SEED: [u8; 32] = [9_u8; 32];
/// A second author, distinct from [`SOLO_SEED`].
pub(super) const OTHER_SEED: [u8; 32] = [6_u8; 32];

/// Two author seeds sharing ONE writer lock and tip file, writing in turn.
///
/// Regression test for the shared writer tip carrying no author: the second
/// author adopted the first author's op as its own `prev_op_hash`, so every
/// op after the first chained to the other author's chain and was quarantined.
#[tokio::test]
async fn two_authors_on_one_writer_lock_keep_their_own_chains() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (lock, _dir) = writer_lock_in_temp()?;
    let first = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(Arc::clone(&lock)));
    let second =
        store_over(Arc::clone(&blob), OTHER_SEED)?.with_writer_lock(Some(Arc::clone(&lock)));

    let mut ids = Vec::new();
    for round in 0..3 {
        ids.push(first.remember(numbered_input(2 * round)).await?);
        ids.push(second.remember(numbered_input(2 * round + 1)).await?);
    }

    assert_fresh_reader_sees_all(&blob, &ids).await
}

/// [`WriterLock`]s for one bucket's tip file in `dir`, one per endpoint id
/// in `endpoints`, as the binary builds them for sessions that reach one
/// bucket through different URLs.
fn writer_locks_via(dir: &std::path::Path, endpoints: [&str; 2]) -> [Arc<WriterLock>; 2] {
    endpoints.map(|endpoint| {
        Arc::new(WriterLock::new(
            dir.join("writer.lock"),
            dir.join("writer-tip-v3.json"),
            dir.join("writer-tip.json"),
            endpoint.to_owned(),
        ))
    })
}

/// A bucket that refuses every head pointer PUT, so a write's published
/// head never moves and only the tip file can say where a chain is, and
/// whose LIST of the op-log shows nothing while `list_lags` is set, as an
/// eventually consistent gateway's LIST can right after a PUT.
struct LaggingBucket {
    inner: MemoryBlobStore,
    list_lags: AtomicBool,
}

#[async_trait::async_trait]
impl BlobStore for LaggingBucket {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        if key.contains("/_heads/") {
            return Err(MemError::Storage("head PUT refused by the test".to_owned()));
        }
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        if prefix.contains("/_oplog/") && self.list_lags.load(Ordering::SeqCst) {
            return Ok(Vec::new());
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// Two live sessions under one seed reach one bucket through two endpoint
/// URLs and write in turn. Their tip entries carry different endpoint ids,
/// so each session must find the other's op in the bucket and chain to it.
/// Head PUTs are refused, so the published head cannot stand in for the
/// tip file, and the op-log LIST lags throughout the writes, so the check
/// must not depend on it.
///
/// Regression test: each session chained to its own stale tip and the
/// author's chain forked, dropping acknowledged writes; then the check
/// found the other endpoint's op through a LIST, which a lagging gateway
/// answers without it.
#[test]
fn newest_lamport_is_the_committed_lamport_when_nothing_is_pending() {
    let entry = tip_without_op_id(SharedTip {
        lamport: 7,
        tip_hash: crate::domain::Blake3Hash::new([7; 32]),
    });
    assert_eq!(newest_lamport(&entry), 7);
}

#[test]
fn recorded_committed_op_id_is_kept_only_when_the_clock_still_names_that_tip() {
    let op_id = Ulid::new();
    let committed = SharedTip {
        lamport: 3,
        tip_hash: crate::domain::Blake3Hash::new([3; 32]),
    };
    let tip = AuthorTip {
        committed,
        committed_op_id: Some(op_id),
        pending: None,
    };
    assert_eq!(recorded_committed_op_id(Some(&tip), committed), Some(op_id));
    assert_eq!(
        recorded_committed_op_id(
            Some(&tip),
            SharedTip {
                lamport: 4,
                tip_hash: crate::domain::Blake3Hash::new([4; 32]),
            }
        ),
        None,
        "a clock that has moved on must not reuse the previous op id"
    );
    assert_eq!(recorded_committed_op_id(None, committed), None);
}

#[tokio::test]
async fn one_bucket_through_two_endpoints_keeps_one_chain() -> TestResult {
    let bucket = Arc::new(LaggingBucket {
        inner: MemoryBlobStore::default(),
        list_lags: AtomicBool::new(true),
    });
    let blob: Arc<dyn BlobStore> = Arc::clone(&bucket) as Arc<dyn BlobStore>;
    let dir = tempfile::tempdir()?;
    let [via_a, via_b] = writer_locks_via(dir.path(), ["endpoint-a", "endpoint-b"]);
    let first =
        store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(Arc::clone(&via_a)));
    let second =
        store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(Arc::clone(&via_b)));

    let mut ids = Vec::new();
    for round in 0..3 {
        ids.push(first.remember(numbered_input(2 * round)).await?);
        ids.push(second.remember(numbered_input(2 * round + 1)).await?);
    }

    // The last write was through endpoint-b and should have absorbed
    // endpoint-a's entry, so the next write through b pays no extra GET.
    let guard = via_b
        .acquire()
        .await?
        .ok_or("the writer lock must be free after the writes")?;
    let leftover = guard
        .snapshot()
        .via_other_endpoint
        .values()
        .map(Vec::len)
        .sum::<usize>();
    assert_eq!(
        leftover, 0,
        "the last write should have dropped the other endpoint's absorbed entry"
    );
    drop(guard);

    bucket.list_lags.store(false, Ordering::SeqCst);
    assert_fresh_reader_sees_all(&blob, &ids).await
}

/// Two gateways each hold a bucket of the same name, so one tip file serves
/// both, and one seed writes to each in turn. An entry recorded through the
/// other endpoint names an op this bucket does not hold, so neither bucket's
/// chain may continue from it.
///
/// Regression test for the shared tip file trusting every entry: the
/// second bucket's op chained to the first bucket's op and was quarantined,
/// and the first bucket's next op chained to the second bucket's. Also for
/// a bucket check that a cached copy of the first bucket's op answered.
#[tokio::test]
async fn two_buckets_of_one_name_through_two_endpoints_keep_their_chains() -> TestResult {
    // The local op cache is keyed by team, so both buckets share it, as
    // the binary's do.
    let cache = tempfile::tempdir()?;
    let cached = || -> Arc<dyn BlobStore> {
        Arc::new(crate::CachingBlobStore::new(
            Arc::new(MemoryBlobStore::default()),
            cache.path().to_path_buf(),
            SecretKey::from_bytes([3; 32]),
        ))
    };
    let (here, there) = (cached(), cached());
    let dir = tempfile::tempdir()?;
    let [via_a, via_b] = writer_locks_via(dir.path(), ["endpoint-a", "endpoint-b"]);
    let first = store_over(Arc::clone(&here), SOLO_SEED)?.with_writer_lock(Some(via_a));
    let second = store_over(Arc::clone(&there), SOLO_SEED)?.with_writer_lock(Some(via_b));

    let mut first_bucket_ids = vec![
        first.remember(numbered_input(0)).await?,
        first.remember(numbered_input(1)).await?,
    ];
    let second_bucket_ids = [second.remember(numbered_input(2)).await?];
    first_bucket_ids.push(first.remember(numbered_input(3)).await?);

    assert_fresh_reader_sees_all(&here, &first_bucket_ids).await?;
    assert_fresh_reader_sees_all(&there, &second_bucket_ids).await
}

/// Two gateways each hold a bucket of the same name. A session on the first
/// dies after its op is durable and before it records the outcome, so its
/// head is never published; a session on the second writes; a new session
/// on the first then writes. It must still find and complete the pending
/// op, so the first bucket's chain does not fork.
///
/// Regression test: the tip file held one entry per author, so the write
/// through the second gateway replaced the first gateway's entry and its
/// pending op, and the next session on the first chained to the older
/// published head and forked against the durable op.
#[tokio::test]
async fn a_pending_op_survives_a_write_to_another_bucket_of_the_same_name() -> TestResult {
    let fake = Arc::new(HangAfterOplogPut {
        inner: MemoryBlobStore::default(),
        armed: AtomicBool::new(false),
        landed: tokio::sync::Notify::new(),
    });
    let here: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let there: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let dir = tempfile::tempdir()?;
    let [via_a, via_b] = writer_locks_via(dir.path(), ["endpoint-a", "endpoint-b"]);
    let session_here = || {
        store_over(Arc::clone(&here), SOLO_SEED)
            .map(|s| s.with_writer_lock(Some(Arc::clone(&via_a))))
    };

    let base = session_here()?.remember(numbered_input(0)).await?;
    let doomed = session_here()?;
    fake.armed.store(true, Ordering::SeqCst);
    tokio::select! {
        result = doomed.remember(numbered_input(1)) => {
            return Err(format!("the armed put never returns, got {result:?}").into());
        }
        () = fake.landed.notified() => {}
    }
    drop(doomed);

    let elsewhere = store_over(Arc::clone(&there), SOLO_SEED)?.with_writer_lock(Some(via_b));
    let there_id = elsewhere.remember(numbered_input(2)).await?;
    let acked = session_here()?.remember(numbered_input(3)).await?;

    assert_fresh_reader_sees_all(&here, &[base, acked]).await?;
    assert_fresh_reader_sees_all(&there, &[there_id]).await
}

/// A session dies after its first op under this seed is durable, before it
/// records the outcome, so its entry holds only that pending op. A second
/// session reaching the same bucket through another endpoint then writes:
/// it must find the pending op in the bucket and chain to it.
///
/// Regression test for checking an entry from another endpoint only by its
/// committed tip: with no committed op yet the entry was ignored, the second
/// session minted from genesis, and the chain forked against the durable op.
#[tokio::test]
async fn a_first_op_left_pending_through_another_endpoint_is_completed() -> TestResult {
    let fake = Arc::new(HangAfterOplogPut {
        inner: MemoryBlobStore::default(),
        armed: AtomicBool::new(true),
        landed: tokio::sync::Notify::new(),
    });
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let dir = tempfile::tempdir()?;
    let [via_a, via_b] = writer_locks_via(dir.path(), ["endpoint-a", "endpoint-b"]);

    let doomed = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(via_a));
    tokio::select! {
        result = doomed.remember(numbered_input(0)) => {
            return Err(format!("the armed put never returns, got {result:?}").into());
        }
        () = fake.landed.notified() => {}
    }
    drop(doomed);

    let survivor = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(via_b));
    let acked = survivor.remember(numbered_input(1)).await?;

    assert_fresh_reader_sees_all(&blob, &[acked]).await
}

/// A blob store whose op-log `put`, once armed, lands the object and then never
/// returns: the shape of a writer killed after its op reached the bucket but
/// before it recorded the outcome. `landed` fires once the object is stored.
struct HangAfterOplogPut {
    inner: MemoryBlobStore,
    armed: AtomicBool,
    landed: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl BlobStore for HangAfterOplogPut {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await?;
        if key.contains("/_oplog/") && self.armed.swap(false, Ordering::SeqCst) {
            self.landed.notify_one();
            std::future::pending::<()>().await;
        }
        Ok(())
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

/// A writer dies after its op is durable but before it records the tip; a
/// second session under the same seed, already running, then writes.
///
/// Regression test: the second session chained to the older tip and forked
/// against the durable op, and the fork's tie-break kept the older op, so the
/// second session's acknowledged write vanished. Dropping the first write's
/// future mid-`put` stands in for the kill: it releases both locks exactly as
/// process exit does, and skips everything after the `put`.
#[tokio::test]
async fn a_write_after_a_writer_died_mid_append_is_not_lost() -> TestResult {
    let fake = Arc::new(HangAfterOplogPut {
        inner: MemoryBlobStore::default(),
        armed: AtomicBool::new(false),
        landed: tokio::sync::Notify::new(),
    });
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let session = |seed| -> Result<MemoryStore, MemError> {
        Ok(store_over(Arc::clone(&blob), seed)?.with_writer_lock(Some(Arc::clone(&lock))))
    };

    let base = session(SOLO_SEED)?.remember(numbered_input(0)).await?;
    let survivor = session(SOLO_SEED)?;
    survivor.sync().await?;

    let doomed = session(SOLO_SEED)?;
    fake.armed.store(true, Ordering::SeqCst);
    tokio::select! {
        result = doomed.remember(numbered_input(1)) => {
            return Err(format!("the armed put never returns, got {result:?}").into());
        }
        () = fake.landed.notified() => {}
    }
    drop(doomed);

    let acked = survivor.remember(numbered_input(2)).await?;

    assert_fresh_reader_sees_all(&blob, &[base, acked]).await
}

/// A 0.7.1 process under the same seed writes between two writes of this
/// build on one machine. 0.7.1 updates only the legacy tip file, so this
/// build's own entry is stale afterwards.
///
/// Regression test for mixed-version rollouts: this build read its stale
/// entry, chained to the older op, and forked against the 0.7.1 write. Now
/// it sees the legacy file moved and takes its newer published head. The
/// 0.7.1 writer is modelled by a lockless store that syncs, writes and
/// publishes its head, plus the legacy file write 0.7.1 makes.
#[tokio::test]
async fn a_write_by_an_older_build_in_between_is_not_forked_against() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (lock, dir) = writer_lock_in_temp()?;
    let current = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(lock));
    let older = store_over(Arc::clone(&blob), SOLO_SEED)?;

    let first = current.remember(numbered_input(0)).await?;
    older.sync().await?;
    let between = older.remember(numbered_input(1)).await?;
    let older_tip = {
        let clock = older.writer.lock().await;
        crate::oplog::SharedTip {
            lamport: clock.my_last_lamport,
            tip_hash: clock.my_last_hash,
        }
    };
    std::fs::write(
        dir.path().join("writer-tip.json"),
        serde_json::to_vec(&serde_json::json!({ "version": 1, "tip": older_tip }))?,
    )?;

    let last = current.remember(numbered_input(2)).await?;

    assert_fresh_reader_sees_all(&blob, &[first, between, last]).await
}

/// A gateway that holds the first armed op PUT without storing it or
/// answering, until the test lands it: a request still in a send buffer when
/// its writer died, delivered later.
struct LateOplogPut {
    inner: MemoryBlobStore,
    armed: AtomicBool,
    held: std::sync::Mutex<Option<(String, Vec<u8>)>>,
    captured: tokio::sync::Notify,
}

impl LateOplogPut {
    /// Deliver the held PUT now.
    async fn land_held(&self) -> TestResult {
        let (key, bytes) = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or("a PUT must have been held")?;
        self.inner.put(&key, bytes).await?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl BlobStore for LateOplogPut {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        if key.contains("/_oplog/") && self.armed.swap(false, Ordering::SeqCst) {
            *self.held.lock().unwrap_or_else(PoisonError::into_inner) =
                Some((key.to_owned(), bytes));
            self.captured.notify_one();
            return std::future::pending().await;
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

/// A writer dies while its op PUT is still in flight; a second session
/// under the same seed writes; then the old PUT lands.
///
/// Regression test: the second session found the pending op absent, chained
/// to the older tip, and the late PUT then forked the chain, dropping the
/// second session's acknowledged write. Now the second session completes the
/// pending op first, so the late PUT only rewrites identical bytes.
#[tokio::test]
async fn a_put_that_lands_after_its_writer_died_does_not_fork_the_chain() -> TestResult {
    let fake = Arc::new(LateOplogPut {
        inner: MemoryBlobStore::default(),
        armed: AtomicBool::new(false),
        held: std::sync::Mutex::new(None),
        captured: tokio::sync::Notify::new(),
    });
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let session = |seed| -> Result<MemoryStore, MemError> {
        Ok(store_over(Arc::clone(&blob), seed)?.with_writer_lock(Some(Arc::clone(&lock))))
    };

    let base = session(SOLO_SEED)?.remember(numbered_input(0)).await?;
    let survivor = session(SOLO_SEED)?;
    survivor.sync().await?;

    let doomed = session(SOLO_SEED)?;
    fake.armed.store(true, Ordering::SeqCst);
    tokio::select! {
        result = doomed.remember(numbered_input(1)) => {
            return Err(format!("the armed put never returns, got {result:?}").into());
        }
        () = fake.captured.notified() => {}
    }
    drop(doomed);

    let acked = survivor.remember(numbered_input(2)).await?;
    fake.land_held().await?;

    assert_fresh_reader_sees_all(&blob, &[base, acked]).await?;
    let reader = store_over(Arc::clone(&blob), READER_SEED)?;
    assert_eq!(
        reader.sync().await?,
        3,
        "the dead writer's op was completed"
    );
    Ok(())
}

/// An append that landed but reported an error, whose op delete would also
/// fail, followed by the next write in the same session.
///
/// Regression test: the failed write cleared its pending record, so the next
/// write chained to the older tip, forked against the landed op, and the
/// fork's tie-break dropped the next acknowledged write. Now the caller hears
/// the outcome is unknown, the op and its blob stay, and the next write
/// chains to it.
#[tokio::test]
async fn a_failed_append_that_landed_is_kept_and_chained_to() -> TestResult {
    let fake = Arc::new(DurableThenFailingOplogPut::new());
    fake.also_fail_deletes();
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(lock));

    let base = store.remember(numbered_input(0)).await?;
    fake.arm();
    let err = store
        .remember(numbered_input(1))
        .await
        .err()
        .ok_or("the injected failure must surface")?;
    assert!(
        matches!(err, MemError::WriteOutcomeUnknown { .. }),
        "got {err:?}"
    );
    fake.disarm();
    let acked = store.remember(numbered_input(2)).await?;

    assert_fresh_reader_sees_all(&blob, &[base, acked]).await?;
    let reader = store_over(Arc::clone(&blob), READER_SEED)?;
    assert_eq!(
        reader.sync().await?,
        3,
        "the unconfirmed note stays readable: its blob was kept"
    );
    Ok(())
}

/// An append that never landed is completed by the next write: the caller
/// was told its outcome is unknown, never that it failed, and it lands.
#[tokio::test]
async fn an_append_that_never_landed_is_completed_by_the_next_write() -> TestResult {
    let fake = Arc::new(OplogPutFailingBlob::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(lock));

    fake.arm();
    let err = store
        .remember(numbered_input(0))
        .await
        .err()
        .ok_or("the injected failure must surface")?;
    assert!(
        matches!(err, MemError::WriteOutcomeUnknown { .. }),
        "got {err:?}"
    );
    assert_eq!(store.oplog.read_all(TEAM).await?.len(), 0);

    fake.disarm();
    let acked = store.remember(numbered_input(1)).await?;

    assert_fresh_reader_sees_all(&blob, &[acked]).await?;
    assert_eq!(store.oplog.read_all(TEAM).await?.len(), 2);
    Ok(())
}

/// Orders one failed op append against a concurrent sync: the sync's op-log
/// LIST waits until the op lands, the append then reports failure only
/// after the sync has read the op, so the sync's view holds an op the
/// writer is about to reclaim.
struct ReclaimRaceBlob {
    inner: MemoryBlobStore,
    armed: AtomicBool,
    list_hooked: AtomicBool,
    put_hooked: AtomicBool,
    landed: Mutex<Option<String>>,
    stage: tokio::sync::watch::Sender<u8>,
}

impl ReclaimRaceBlob {
    async fn wait_for(&self, at_least: u8) {
        let mut stage = self.stage.subscribe();
        while *stage.borrow_and_update() < at_least {
            if stage.changed().await.is_err() {
                return;
            }
        }
    }

    fn advance(&self, to: u8) {
        self.stage.send_if_modified(|stage| {
            let moved = *stage < to;
            *stage = (*stage).max(to);
            moved
        });
    }
}

#[async_trait::async_trait]
impl BlobStore for ReclaimRaceBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        if self.armed.load(Ordering::SeqCst)
            && key.contains("/_oplog/")
            && !self.put_hooked.swap(true, Ordering::SeqCst)
        {
            self.inner.put(key, bytes).await?;
            *self.landed.lock().map_err(|_| MemError::Crypto)? = Some(key.to_owned());
            self.advance(2);
            self.wait_for(3).await;
            return Err(MemError::Storage("response lost (injected)".to_owned()));
        }
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        let got = self.inner.get(key).await;
        if self.landed.lock().map_err(|_| MemError::Crypto)?.as_deref() == Some(key) {
            self.advance(3);
        }
        got
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        if self.armed.load(Ordering::SeqCst)
            && prefix.ends_with("/_oplog/")
            && !self.list_hooked.swap(true, Ordering::SeqCst)
        {
            self.advance(1);
            self.wait_for(2).await;
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// Without a writer lock, a sync whose read listed an op that its failed
/// append then reclaimed does not make that op the head. It did, so the
/// next acknowledged write chained to a deleted op and a fresh reader
/// dropped it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sync_does_not_adopt_an_op_a_failed_append_reclaimed() -> TestResult {
    let (stage, _keep) = tokio::sync::watch::channel(0_u8);
    let race = Arc::new(ReclaimRaceBlob {
        inner: MemoryBlobStore::default(),
        armed: AtomicBool::new(false),
        list_hooked: AtomicBool::new(false),
        put_hooked: AtomicBool::new(false),
        landed: Mutex::new(None),
        stage,
    });
    let blob: Arc<dyn BlobStore> = Arc::clone(&race) as Arc<dyn BlobStore>;
    let store = Arc::new(store_over(Arc::clone(&blob), SOLO_SEED)?);
    let first = store.remember(numbered_input(0)).await?;
    store.sync().await?;

    race.armed.store(true, Ordering::SeqCst);
    let syncing = {
        let store = Arc::clone(&store);
        tokio::spawn(async move { store.sync().await })
    };
    race.wait_for(1).await;
    assert!(
        store.remember(numbered_input(1)).await.is_err(),
        "the append fails"
    );
    syncing.await??;
    race.armed.store(false, Ordering::SeqCst);

    let third = store.remember(numbered_input(2)).await?;
    assert_fresh_reader_sees_all(&blob, &[first, third]).await?;
    Ok(())
}

/// A pending edit whose blob `gc` reclaimed before the next write is
/// dropped, not completed. Completing it published an op naming a deleted
/// blob, and every reader then failed `get` on the note that edit changed,
/// although its first version was still in the bucket.
#[tokio::test]
async fn a_pending_edit_whose_blob_gc_reclaimed_is_dropped() -> TestResult {
    let fake = Arc::new(OplogPutFailingBlob::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(lock));
    let id = store.remember(numbered_input(0)).await?;

    fake.arm();
    let edit = RememberInput {
        body: "the edited body".to_owned(),
        ..numbered_input(0)
    };
    let err = store
        .edit(id, edit)
        .await
        .err()
        .ok_or("the injected failure must surface")?;
    assert!(
        matches!(err, MemError::WriteOutcomeUnknown { .. }),
        "got {err:?}"
    );
    fake.disarm();

    let gc = store_over(Arc::clone(&blob), READER_SEED)?;
    let swept = gc
        .sweep_orphan_blobs_unchecked(Duration::ZERO, false)
        .await?;
    assert_eq!(
        swept.orphans_reclaimed, 1,
        "the edit's blob was unreferenced"
    );

    let later = store.remember(numbered_input(1)).await?;

    assert_fresh_reader_sees_all(&blob, &[id, later]).await?;
    let reader = store_over(Arc::clone(&blob), READER_SEED)?;
    reader.sync().await?;
    assert_eq!(reader.get(id).await?.body, sample_input().body);
    Ok(())
}

/// A pending edit older than the age bound is dropped even though its blob
/// is still in the bucket: `gc` on another machine may delete that blob
/// between the check and the op's PUT, and the op would then name a
/// missing blob.
#[tokio::test]
async fn a_pending_edit_past_the_age_bound_is_dropped() -> TestResult {
    let fake = Arc::new(OplogPutFailingBlob::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?
        .with_writer_lock(Some(lock))
        .with_pending_op_max_age(Duration::ZERO);
    let id = store.remember(numbered_input(0)).await?;

    fake.arm();
    let edit = RememberInput {
        body: "the edited body".to_owned(),
        ..numbered_input(0)
    };
    let err = store
        .edit(id, edit)
        .await
        .err()
        .ok_or("the injected failure must surface")?;
    assert!(
        matches!(err, MemError::WriteOutcomeUnknown { .. }),
        "got {err:?}"
    );
    fake.disarm();

    let later = store.remember(numbered_input(1)).await?;

    assert_fresh_reader_sees_all(&blob, &[id, later]).await?;
    let reader = store_over(Arc::clone(&blob), READER_SEED)?;
    reader.sync().await?;
    assert_eq!(reader.get(id).await?.body, sample_input().body);
    Ok(())
}

/// A writer tip file that names an op the bucket no longer holds (the team
/// re-created under the same name, the state directory kept) does not
/// orphan the next writes. The writer adopted the file's tip without a
/// check, chained every new op to the missing one, and a fresh reader
/// dropped them all as a gap, a restart included.
#[tokio::test]
async fn a_tip_file_naming_an_op_the_bucket_lost_is_not_chained_to() -> TestResult {
    let (lock, _dir) = writer_lock_in_temp()?;
    let first_bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let first = store_over(first_bucket, SOLO_SEED)?.with_writer_lock(Some(Arc::clone(&lock)));
    first.remember(numbered_input(0)).await?;
    first.remember(numbered_input(1)).await?;
    drop(first);

    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let second = store_over(Arc::clone(&bucket), SOLO_SEED)?.with_writer_lock(Some(lock));
    second.sync().await?;
    let later = [
        second.remember(numbered_input(2)).await?,
        second.remember(numbered_input(3)).await?,
    ];

    assert_fresh_reader_sees_all(&bucket, &later).await?;
    Ok(())
}

/// Two processes edit one note in turn with the same `expected_version`: the
/// second edit must conflict. Each `MemoryStore` here is all the state one
/// server process holds, and they share only the bucket.
///
/// Regression test: the second process checked the version against its own
/// index, which had not seen the first edit, so the stale edit was accepted
/// and the first edit was lost.
#[tokio::test]
async fn a_sequential_stale_edit_from_another_process_conflicts() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let first = store_over(Arc::clone(&blob), SOLO_SEED)?;
    let id = first.remember(numbered_input(0)).await?;

    let second = store_over(Arc::clone(&blob), OTHER_SEED)?;
    second.sync().await?;
    // Record a probe baseline, as a running server has, so the conflict below
    // depends on seeing the first store's head move, not on a first probe
    // that syncs because it has nothing to compare against.
    second.refresh_now().await?;
    let read_version = second.current_version(id)?;

    first.sync().await?;
    first
        .edit_with_precondition(id, numbered_input(1), Some(read_version))
        .await?;

    let result = second
        .edit_with_precondition(id, numbered_input(2), Some(read_version))
        .await;
    assert!(
        matches!(result, Err(MemError::Conflict { .. })),
        "a stale expected_version must conflict, got {result:?}"
    );
    Ok(())
}

/// A gateway whose op and head PUTs fail on demand without storing.
struct DroppedOpAndHeadPuts {
    inner: MemoryBlobStore,
    fail_ops: AtomicBool,
    fail_heads: AtomicBool,
}

#[async_trait::async_trait]
impl BlobStore for DroppedOpAndHeadPuts {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        let fail = (key.contains("/_oplog/") && self.fail_ops.load(Ordering::SeqCst))
            || (key.contains("/_heads/") && self.fail_heads.load(Ordering::SeqCst));
        if fail {
            return Err(MemError::Storage("put failed (injected)".to_owned()));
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

/// A session completes another session's unconfirmed edit while writing
/// something else, with its head publish failing so the head probe sees
/// nothing. Its index lacks that edit, so a later precondition edit from the
/// old version must still conflict.
///
/// Regression test: the session counted its own write as the only change
/// since its sync and skipped the sync, so the stale edit was accepted.
#[tokio::test]
async fn completing_a_pending_edit_does_not_mark_the_index_current() -> TestResult {
    let fake = Arc::new(DroppedOpAndHeadPuts {
        inner: MemoryBlobStore::default(),
        fail_ops: AtomicBool::new(false),
        fail_heads: AtomicBool::new(false),
    });
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let session = || -> Result<MemoryStore, MemError> {
        Ok(store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(Arc::clone(&lock))))
    };
    let first = session()?;
    let id = first.remember(numbered_input(0)).await?;
    let version = first.current_version(id)?;

    fake.fail_ops.store(true, Ordering::SeqCst);
    let unconfirmed = first.edit(id, numbered_input(1)).await;
    assert!(
        matches!(unconfirmed, Err(MemError::WriteOutcomeUnknown { .. })),
        "got {unconfirmed:?}"
    );
    fake.fail_ops.store(false, Ordering::SeqCst);

    let second = session()?;
    second.sync().await?;
    second.refresh_now().await?;
    fake.fail_heads.store(true, Ordering::SeqCst);
    second.remember(numbered_input(2)).await?;

    let stale = second
        .edit_with_precondition(id, numbered_input(3), Some(version))
        .await;
    assert!(
        matches!(stale, Err(MemError::Conflict { .. })),
        "the completed edit moved the note past {version:?}, got {stale:?}"
    );
    Ok(())
}

/// An edit without a precondition does not wait for this machine to settle:
/// only a precondition needs the index current.
#[tokio::test]
async fn a_plain_edit_does_not_wait_for_this_machine_to_settle() -> TestResult {
    let fake = Arc::new(ChurningTipOnList {
        inner: MemoryBlobStore::default(),
        churn: std::sync::Mutex::new(None),
    });
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(Arc::clone(&lock)));
    let id = store.remember(numbered_input(0)).await?;
    *fake.churn.lock().unwrap_or_else(PoisonError::into_inner) = Some(lock);
    // Leaves the remembered revision behind the file's.
    store.sync().await?;

    store.edit(id, numbered_input(1)).await?;
    Ok(())
}

/// A pending op in the tip file that is not a valid op of this author
/// extending its committed tip is ignored, never completed.
#[tokio::test]
async fn an_invalid_pending_op_is_never_completed() -> TestResult {
    use crate::oplog::{AuthorTip, GENESIS_PREV, OpContent, SharedTip};

    let own = Sr25519Signer::from_seed_with_prefix(&SOLO_SEED, NetworkPrefix::HIPPIUS)?;
    let not_newer = Op::create_signed(
        &own,
        OpContent {
            op_id: Ulid::new(),
            lamport: 0,
            key_epoch: 0,
            kind: OpKind::Remember,
            note_id: NoteId::new(),
            object_key: format!("{TEAM}/global/note/op"),
            cid: content_hash(b"ciphertext"),
            prev_op_hash: GENESIS_PREV,
        },
    );
    for (case, pending) in [
        (
            "another author's op",
            crate::oplog::test_support::signed_op(1),
        ),
        ("an op no newer than the committed tip", not_newer),
    ] {
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let (lock, _dir) = writer_lock_in_temp()?;
        {
            let guard = lock.acquire().await?.ok_or("lock must be available")?;
            guard
                .record(
                    own.verifying_key(),
                    AuthorTip {
                        committed: SharedTip {
                            lamport: 0,
                            tip_hash: GENESIS_PREV,
                        },
                        committed_op_id: None,
                        pending: Some(pending),
                    },
                    &[],
                )
                .await?;
        }
        let store = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(lock));
        let id = store.remember(numbered_input(0)).await?;

        assert_eq!(op_count(&blob).await?, 1, "{case} was not written");
        assert_fresh_reader_sees_all(&blob, &[id]).await?;
    }
    Ok(())
}

/// A configured lock whose file cannot be opened makes the write
/// unserialized, which the write reports, even where no lock is required.
#[tokio::test]
async fn a_lock_that_cannot_be_opened_reports_an_unserialized_write() -> TestResult {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("state"), b"")?;
    let lock = WriterLock::new(
        dir.path().join("state/writer.lock"),
        dir.path().join("state/writer-tip-v3.json"),
        dir.path().join("state/writer-tip.json"),
        "test-endpoint".to_owned(),
    );
    let store = store_over(Arc::new(MemoryBlobStore::default()), SOLO_SEED)?
        .with_writer_lock(Some(Arc::new(lock)));

    let written = store.remember_impl(numbered_input(0), None).await?;
    assert_eq!(written.degraded, [super::Degradation::Unserialized]);
    Ok(())
}

/// A clean write reports nothing, and a clean index leaves nothing out.
#[tokio::test]
async fn a_clean_write_reports_no_degradation() -> TestResult {
    let store = store_over(Arc::new(MemoryBlobStore::default()), SOLO_SEED)?;
    store.check_team_key().await?;
    let written = store.remember_impl(numbered_input(0), None).await?;
    assert!(written.degraded.is_empty(), "{:?}", written.degraded);
    assert_eq!(store.undecodable_notes(), 0);
    Ok(())
}

/// A gateway that pauses the first armed note-blob PUT until resumed, so a
/// test can run another session's whole edit inside one edit's window.
struct PausingNotePut {
    inner: MemoryBlobStore,
    armed: AtomicBool,
    paused: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl BlobStore for PausingNotePut {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        if !key.contains("/_") && self.armed.swap(false, Ordering::SeqCst) {
            self.paused.notify_one();
            self.resume.notified().await;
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

/// Two sessions on one machine edit one note concurrently from the same
/// version: exactly one succeeds. The first is held inside its call (after
/// its head probe, before its append) while the second edits.
///
/// Regression test: the first session compared against its own index, which
/// had not seen the second edit, so both edits were accepted and one was
/// lost.
#[tokio::test]
async fn concurrent_same_version_edits_on_one_machine_conflict() -> TestResult {
    let fake = Arc::new(PausingNotePut {
        inner: MemoryBlobStore::default(),
        armed: AtomicBool::new(false),
        paused: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let session = || -> Result<MemoryStore, MemError> {
        Ok(store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(Arc::clone(&lock))))
    };
    let first = session()?;
    let second = session()?;

    let id = first.remember(numbered_input(0)).await?;
    first.sync().await?;
    second.sync().await?;
    let version = first.current_version(id)?;

    fake.armed.store(true, Ordering::SeqCst);
    let held_edit = first.edit_with_precondition(id, numbered_input(1), Some(version));
    tokio::pin!(held_edit);
    // An edit that ends before its note PUT never pauses; it fails the test
    // here instead of leaving it waiting for the pause.
    tokio::select! {
        ended = &mut held_edit => {
            return Err(format!("the first edit ended before its note PUT: {ended:?}").into());
        }
        () = fake.paused.notified() => {}
    }
    let other = second
        .edit_with_precondition(id, numbered_input(2), Some(version))
        .await;
    fake.resume.notify_one();
    let held = held_edit.await;

    other?;
    assert!(
        matches!(held, Err(MemError::Conflict { .. })),
        "the held edit read the same version and must conflict, got {held:?}"
    );
    Ok(())
}

/// A gateway whose every op-log listing comes with another process on this
/// machine recording in the tip file: the revision moves during every sync.
struct ChurningTipOnList {
    inner: MemoryBlobStore,
    churn: std::sync::Mutex<Option<Arc<WriterLock>>>,
}

#[async_trait::async_trait]
impl BlobStore for ChurningTipOnList {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let churn = self
            .churn
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if prefix.contains("_oplog")
            && let Some(lock) = churn
        {
            let guard = lock.acquire().await?.ok_or_else(|| {
                MemError::Storage("the churning writer could not take the lock".to_owned())
            })?;
            guard
                .record(
                    VerifyingKey::new([5; 32]),
                    crate::oplog::AuthorTip {
                        committed: crate::oplog::SharedTip {
                            lamport: 1,
                            tip_hash: crate::oplog::GENESIS_PREV,
                        },
                        committed_op_id: None,
                        pending: None,
                    },
                    &[],
                )
                .await?;
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// An edit with a precondition that never sees the tip file settle gives up
/// with a typed error after `EDIT_SYNC_ATTEMPTS` syncs and appends nothing.
/// It used to run one more sync, whose result it then discarded.
#[tokio::test]
async fn an_edit_that_never_sees_this_machine_settle_is_refused() -> TestResult {
    let fake = Arc::new(ChurningTipOnList {
        inner: MemoryBlobStore::default(),
        churn: std::sync::Mutex::new(None),
    });
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(Arc::clone(&lock)));
    let id = store.remember(numbered_input(0)).await?;
    let version = store.current_version(id)?;

    *fake.churn.lock().unwrap_or_else(PoisonError::into_inner) = Some(lock);
    let syncs_before = store.syncs.load(Ordering::Relaxed);
    let result = store
        .edit_with_precondition(id, numbered_input(1), Some(version))
        .await;

    assert!(
        matches!(result, Err(MemError::EditPreconditionBusy)),
        "got {result:?}"
    );
    *fake.churn.lock().unwrap_or_else(PoisonError::into_inner) = None;
    // The precondition's refresh syncs once (this store never probed the
    // heads), and the retry loop syncs `EDIT_SYNC_ATTEMPTS` times.
    assert_eq!(
        store.syncs.load(Ordering::Relaxed) - syncs_before,
        1 + super::EDIT_SYNC_ATTEMPTS
    );
    assert_eq!(
        store.oplog.read_all(TEAM).await?.len(),
        1,
        "nothing appended"
    );
    Ok(())
}

/// A write whose pending record cannot be stored fails with a typed error
/// before its op is appended.
#[tokio::test]
async fn a_write_whose_tip_cannot_be_recorded_appends_nothing() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let dir = tempfile::tempdir()?;
    // A regular file where the tip file's directory should be.
    std::fs::write(dir.path().join("state"), b"")?;
    let lock = WriterLock::new(
        dir.path().join("writer.lock"),
        dir.path().join("state/writer-tip-v3.json"),
        dir.path().join("writer-tip.json"),
        "test-endpoint".to_owned(),
    );
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(Arc::new(lock)));

    let result = store.remember(sample_input()).await;
    assert!(
        matches!(result, Err(MemError::WriterTip { .. })),
        "got {result:?}"
    );
    assert_eq!(op_count(&blob).await?, 0, "nothing appended");
    assert_eq!(
        note_blob_count(&blob).await?,
        0,
        "the note's blob was reclaimed"
    );
    Ok(())
}

/// A peer process holds the writer lock longer than the wait: the write must
/// fail with [`MemError::WriterLockBusy`], append nothing, and leave the chain
/// unforked for the writes that follow.
///
/// Regression test: the write used to proceed unserialized after the timeout
/// and mint from its own stale clock, forking the chain against a write the
/// peer completed meanwhile.
#[tokio::test]
async fn a_write_fails_when_another_process_holds_the_writer_lock() -> TestResult {
    use std::io::BufRead as _;

    let dir = tempfile::tempdir()?;
    let blob: Arc<dyn BlobStore> = Arc::new(crate::FsBlobStore::new(dir.path().join("bucket")));
    let lock = WriterLock::new(
        dir.path().join("state/writer.lock"),
        dir.path().join("state/writer-tip-v3.json"),
        dir.path().join("state/writer-tip.json"),
        "test-endpoint".to_owned(),
    )
    .with_acquire_timeout(Duration::from_millis(200));
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(Arc::new(lock)));
    let base = store.remember(numbered_input(0)).await?;

    let mut holder = std::process::Command::new(std::env::current_exe()?)
        .args([
            "store::tests::lock_holder_child_process",
            "--ignored",
            "--exact",
            "--quiet",
        ])
        .env("HIPPIUS_MEM_TEST_LOCK_HOLDER_DIR", dir.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()?;
    let stdout = holder.stdout.take().ok_or("child stdout is piped")?;
    // Kept open until the child exits: its test harness still writes to stdout
    // after the lock is released, and a closed pipe would fail it.
    let mut lines = std::io::BufReader::new(stdout).lines();
    let held = lines
        .by_ref()
        .any(|line| line.is_ok_and(|line| line == "lock-held"));
    assert!(held, "the lock-holder child must report it holds the lock");

    let ops_before = blob.list(&format!("{TEAM}/_oplog/")).await?.len();
    let result = store.remember(numbered_input(1)).await;
    let ops_after = blob.list(&format!("{TEAM}/_oplog/")).await?.len();

    drop(holder.stdin.take());
    lines.for_each(drop);
    let status = holder.wait()?;
    assert!(status.success(), "lock-holder child exited with {status}");

    assert!(
        matches!(result, Err(MemError::WriterLockBusy { .. })),
        "a write behind a held lock must fail with WriterLockBusy, got {result:?}"
    );
    assert_eq!(ops_before, ops_after, "the refused write must append no op");

    let after = store.remember(numbered_input(2)).await?;
    assert_fresh_reader_sees_all(&blob, &[base, after]).await
}

/// [`two_authors_on_one_writer_lock_keep_their_own_chains`] across real
/// processes: each write is a fresh process that boots, syncs and writes,
/// alternating two seeds over one bucket and one state directory.
#[tokio::test]
async fn two_authors_writing_from_separate_processes_keep_their_own_chains() -> TestResult {
    let dir = tempfile::tempdir()?;

    let mut ids = Vec::new();
    for round in 0..3 {
        ids.push(write_in_child_process(dir.path(), SOLO_SEED[0], 2 * round)?);
        ids.push(write_in_child_process(
            dir.path(),
            OTHER_SEED[0],
            2 * round + 1,
        )?);
    }

    let blob: Arc<dyn BlobStore> = Arc::new(crate::FsBlobStore::new(dir.path().join("bucket")));
    assert_fresh_reader_sees_all(&blob, &ids).await
}

/// Minimal [`tracing::Subscriber`] that records the message text of every
/// WARN-level event, so the `writer_lock_required` tests below can assert
/// the new diagnostic actually fired. This crate otherwise deliberately
/// avoids asserting on `tracing` output — see `oplog::store::tests::
/// reclaim_failed_append_does_not_panic_or_propagate_on_a_delete_failure`'s
/// own note on why a capture harness is usually out of proportion — but
/// here the WARN itself is the change under test: with
/// `writer_lock_required` set, the write still returns `Ok` exactly as
/// before, so no other observable difference exists to assert on instead.
/// No new dependency: `tracing::Subscriber` is part of the `tracing` crate
/// already in this crate's manifest.
struct WarnCapture {
    messages: Arc<Mutex<Vec<String>>>,
}

/// Pulls one event's `message` field out via
/// [`tracing::field::Visit::record_debug`] — the trait's single required
/// method; every other field kind's default implementation in
/// `tracing-core` forwards to it, so this alone is enough to capture a
/// `tracing::warn!("...")` call's formatted text.
struct MessageVisitor<'a>(&'a mut Option<String>);

impl tracing::field::Visit for MessageVisitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            *self.0 = Some(format!("{value:?}"));
        }
    }
}

impl tracing::Subscriber for WarnCapture {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() != tracing::Level::WARN {
            return;
        }
        let mut message = None;
        event.record(&mut MessageVisitor(&mut message));
        if let Some(message) = message {
            self.messages
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(message);
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// True once some captured message names the missing cross-process writer
/// lock — matched loosely (substring) rather than pinning the exact
/// wording, so a copy-edit of the WARN's text does not spuriously break
/// these tests.
fn any_message_names_the_missing_writer_lock(messages: &Mutex<Vec<String>>) -> bool {
    messages
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|message| message.contains("WriterLock") || message.contains("writer lock"))
}

/// How many captured messages name the missing cross-process writer lock —
/// used by the once-per-store dedup test below, where `any_...` above is not
/// enough: that predicate is satisfied by one occurrence just as much as by
/// ten, so proving the WARN does NOT repeat needs the count, not just its
/// presence.
fn count_messages_naming_the_missing_writer_lock(messages: &Mutex<Vec<String>>) -> usize {
    messages
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|message| message.contains("WriterLock") || message.contains("writer lock"))
        .count()
}

/// A store built with [`MemoryStore::with_writer_lock_required`] but
/// WITHOUT [`MemoryStore::with_writer_lock`] models exactly the gap this
/// task closes: a shared/concurrent-capable deployment (a team S3 bucket in
/// production) whose state directory did not resolve, so `build_store`
/// never attached a lock. Before the fix this was completely silent; the
/// write still succeeds — a missing local lock must never fail a user's
/// write, see `WriterLock`'s own module doc — but now it must also WARN.
#[tokio::test]
async fn writer_lock_required_but_missing_warns_on_a_write() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(blob, SOLO_SEED)?.with_writer_lock_required(true);

    let messages = Arc::new(Mutex::new(Vec::new()));
    let subscriber = WarnCapture {
        messages: Arc::clone(&messages),
    };
    let _guard = tracing::subscriber::set_default(subscriber);

    store.remember(sample_input()).await?;

    assert!(
        any_message_names_the_missing_writer_lock(&messages),
        "a store that requires cross-process serialization but has no WriterLock must WARN \
         on write, not stay silent: {:?}",
        messages.lock().unwrap_or_else(PoisonError::into_inner)
    );
    Ok(())
}

/// `lock_across_processes` sits on the hot path of every write and anchor
/// flush, so if the WARN above fired on every call, a busy shared team store
/// stuck in this misconfiguration would flood its log at write frequency —
/// the review's objection this test locks in a fix for. The SAME store
/// instance takes the missing-lock branch twice, via two independent
/// `remember` calls (each its own `mint_and_append` ->
/// `lock_across_processes`), and the WARN must appear exactly once: the
/// first call diagnoses the gap, the second stays quiet because this store
/// already warned. This does not change what the branch returns —
/// `remember` still returns `Ok` and `lock_across_processes` still returns
/// `None` both before and after the dedup; only the log frequency changes.
#[tokio::test]
async fn writer_lock_required_but_missing_warns_only_once_per_store() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(blob, SOLO_SEED)?.with_writer_lock_required(true);

    let messages = Arc::new(Mutex::new(Vec::new()));
    let subscriber = WarnCapture {
        messages: Arc::clone(&messages),
    };
    let _guard = tracing::subscriber::set_default(subscriber);

    store.remember(sample_input()).await?;
    store.remember(sample_input()).await?;

    assert_eq!(
        count_messages_naming_the_missing_writer_lock(&messages),
        1,
        "the missing-lock WARN must fire exactly once per store instance, not once per \
         write, or a busy shared store stuck in this misconfiguration floods its log: {:?}",
        messages.lock().unwrap_or_else(PoisonError::into_inner)
    );
    Ok(())
}

/// The anchor path ([`MemoryStore::flush_anchors`] ->
/// `reserve_seq_and_persist`) takes the SAME cross-process lock as the
/// write path, through a separate call site — proven independently rather
/// than assumed, matching this file's convention for the write/edit
/// pairing above.
#[tokio::test]
async fn writer_lock_required_but_missing_warns_on_an_anchor_flush() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    // Threshold 16 so the single write below never auto-anchors; only the
    // explicit `flush_anchors` call exercises `reserve_seq_and_persist`.
    //
    // `with_writer_lock_required(true)` is applied AFTER the write, not at
    // construction: the missing-lock WARN now dedups per store instance (see
    // `missing_lock_warned`), so if the write below ran under
    // `writer_lock_required = true` it would consume this store's one-time
    // warn itself, leaving nothing for the assertion below to independently
    // attribute to the anchor path's own `lock_across_processes` call site.
    // Writing first under `required = false` (which never touches the dedup
    // flag) and only then opting in keeps this test proving what it always
    // proved: the anchor path warns through its OWN call site, not borrowed
    // from the write path's.
    let store = store_with(blob, SOLO_SEED, Arc::new(NoopAnchor), 16)?;
    store.remember(sample_input()).await?;
    let store = store.with_writer_lock_required(true);

    let messages = Arc::new(Mutex::new(Vec::new()));
    let subscriber = WarnCapture {
        messages: Arc::clone(&messages),
    };
    let _guard = tracing::subscriber::set_default(subscriber);

    store.flush_anchors().await?;

    assert!(
        any_message_names_the_missing_writer_lock(&messages),
        "the anchor path must WARN too, through the same lock_across_processes choke point \
         as the write path: {:?}",
        messages.lock().unwrap_or_else(PoisonError::into_inner)
    );
    Ok(())
}

/// The control: a store that never opted into
/// [`MemoryStore::with_writer_lock_required`] — the local trial vault and
/// every pre-existing embedder/test in this crate — must NOT warn just
/// because it also has no [`WriterLock`] attached. This is the trap the
/// task brief calls out explicitly: a fix that cannot tell "solo, needs no
/// lock" apart from "shared, needs one and lacks it" would make the local
/// trial vault spuriously noisy, which is worse than the silent omission
/// being fixed. This test was already green before the fix existed (there
/// was no WARN to fire at all) and must stay green after it.
#[tokio::test]
async fn writer_lock_not_required_stays_silent_without_a_lock() -> TestResult {
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(blob, SOLO_SEED)?; // writer_lock_required defaults to false

    let messages = Arc::new(Mutex::new(Vec::new()));
    let subscriber = WarnCapture {
        messages: Arc::clone(&messages),
    };
    let _guard = tracing::subscriber::set_default(subscriber);

    store.remember(sample_input()).await?;

    assert!(
        !any_message_names_the_missing_writer_lock(&messages),
        "a solo/local store that never required cross-process serialization must stay \
         silent about a missing WriterLock: {:?}",
        messages.lock().unwrap_or_else(PoisonError::into_inner)
    );
    Ok(())
}

/// The `edit` write path (`commit_edit`) has the identical exposure as
/// `remember`'s (`mint_and_append`) — a separate, independent bare
/// `oplog.append` under its own writer-guard critical section — and must be
/// proven independently rather than by assumed symmetry with the test above.
///
/// Kept as its own test rather than parameterizing the one above over both
/// paths: `remember` and `edit` set up differently (edit needs a note to edit
/// first) and a shared helper would make it harder to see, from a failure
/// alone, which write path regressed.
#[tokio::test]
async fn a_durable_but_failed_edit_append_does_not_permanently_fork_the_chain() -> TestResult {
    let blob = Arc::new(DurableThenFailingOplogPut::new());
    let store = store_over(blob.clone() as Arc<dyn BlobStore>, SOLO_SEED)?;

    // A note to edit, written cleanly before the fault is injected.
    let id = store.remember(sample_input()).await?;

    // Arm the fake: the edit's op-log PUT commits (durable) but the call still
    // reports `Err`. `commit_edit` must reclaim the orphaned op object (and
    // then its ciphertext blob) before returning.
    blob.arm();
    assert!(
        store
            .edit(
                id,
                RememberInput {
                    force: true,
                    ..sample_input()
                },
            )
            .await
            .is_err(),
        "the injected op-log put failure must surface as an error"
    );

    // Heal the fault and edit again: the re-mint chains against the same
    // `prev_op_hash` the first (failed) edit attempt left behind.
    blob.disarm();
    store
        .edit(
            id,
            RememberInput {
                force: true,
                summary: "healed after the injected fault".to_string(),
                ..sample_input()
            },
        )
        .await?;

    // Same discriminating assertion as the `remember`-path test: the evidence
    // vector itself, not a surviving-op count.
    let report = store.reconcile().await?;
    assert!(
        report.quarantined_authors.is_empty(),
        "the reclaimed orphan must leave no fork for quarantine_broken_chains \
         to report: {:?}",
        report.quarantined_authors
    );
    assert!(
        report.ok,
        "with no quarantined authors and no anchoring configured, reconcile must report ok"
    );
    Ok(())
}

/// `reclaim_failed_append`'s own doc promises its cleanup failure is "logged
/// ... and nothing else, so it can never mask the original append error the
/// caller is about to return". This is the test for that promise: the
/// append's `put` commits then fails, AND the reclaim's `delete` also fails
/// — the caller must still see the ORIGINAL append error, not one about the
/// failed delete.
#[tokio::test]
async fn a_failed_reclaim_never_masks_the_original_append_error() -> TestResult {
    let blob = Arc::new(DurableThenFailingOplogPut::new());
    blob.arm();
    blob.also_fail_deletes();
    let store = store_over(blob as Arc<dyn BlobStore>, SOLO_SEED)?;

    let message = match store.remember(sample_input()).await {
        Ok(_) => {
            return Err("the injected op-log put failure must surface as an error".into());
        }
        Err(err) => err.to_string(),
    };
    assert!(
        message.contains("op-log put committed but the response was lost"),
        "the caller must see the ORIGINAL append error even though the reclaim's \
         own delete also failed: {message}"
    );
    assert!(
        !message.contains("delete failed"),
        "the reclaim's delete failure must never leak into the error the caller \
         sees: {message}"
    );
    Ok(())
}

/// A [`BlobStore`] that can be armed to fail head-pointer `put`s, so a test
/// can drive the best-effort head publish's FAILURE arm — the one arm on which
/// this machine's local watermark must not move.
struct HeadPutFailingBlob {
    inner: MemoryBlobStore,
    fail_head_puts: AtomicBool,
}

impl HeadPutFailingBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            fail_head_puts: AtomicBool::new(false),
        }
    }

    fn arm(&self) {
        self.fail_head_puts.store(true, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl BlobStore for HeadPutFailingBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        if key.contains("/_heads/") && self.fail_head_puts.load(Ordering::SeqCst) {
            return Err(MemError::Storage(
                "head pointer put failed (injected)".to_owned(),
            ));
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
async fn a_failed_head_publish_does_not_advance_our_own_watermark()
-> Result<(), Box<dyn std::error::Error>> {
    // The one false-positive trap in the high-water-mark design, pinned.
    //
    // Publishing the head is best-effort: the op is already durable, so a
    // failed PUT is warned and swallowed. If this machine recorded the head it
    // MEANT to publish, its local mark would name a head the bucket never
    // received — and the very next `reconcile` would report a head regression
    // against this machine's own honest author, over a network blip.
    //
    // `publish_head_for_tip` records only after the publish returns `Ok`, which
    // keeps the mark at or below the served head for our own identity by
    // construction. The second write below lands its OP (so the log advances)
    // while its HEAD publish fails, which is exactly that state.
    let dir = tempfile::tempdir()?;
    let faulty = Arc::new(HeadPutFailingBlob::new());
    let blob: Arc<dyn BlobStore> = faulty.clone();
    let watermarks = Arc::new(crate::oplog::HeadWatermarks::load(
        dir.path().join("state").join("head-watermarks.json"),
    ));
    let store =
        store_over(blob.clone(), SOLO_SEED)?.with_head_watermarks(Some(Arc::clone(&watermarks)));

    store.remember(sample_input()).await?;
    let published_lamport = crate::oplog::read_heads(&blob, TEAM)
        .await?
        .first()
        .ok_or("the first write must publish a head")?
        .lamport;

    faulty.arm();
    store.remember(sample_input()).await?;

    // The premise: the bucket still serves the FIRST head, because the second
    // publish failed. Without this the assertion below could pass simply
    // because the injection never fired.
    assert_eq!(
        crate::oplog::read_heads(&blob, TEAM)
            .await?
            .first()
            .map(|head| head.lamport),
        Some(published_lamport),
        "the injected failure must leave the previously published head in place"
    );

    let report = store.reconcile().await?;

    assert!(
        report.head_regressions.is_empty(),
        "a head publish that failed must never be reported as a rollback against our \
         own author: {report:?}"
    );
    assert!(
        report.ok,
        "a lagging head is the safe direction and the whole report must stay clean: \
         {report:?}"
    );
    Ok(())
}

/// An edit with a version precondition, the first write after this
/// machine dropped an unconfirmed op, goes through. The settle step must
/// record the dropped op as gone: while the tip file still named it as
/// pending, every settle found it again and the edit gave up as busy.
#[tokio::test]
async fn an_edit_with_a_precondition_after_a_dropped_pending_op_goes_through() -> TestResult {
    let fake = Arc::new(OplogPutFailingBlob::new());
    let blob: Arc<dyn BlobStore> = Arc::clone(&fake) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?
        .with_writer_lock(Some(lock))
        .with_pending_op_max_age(Duration::ZERO);
    let id = store.remember(numbered_input(0)).await?;

    fake.arm();
    let unconfirmed = store.remember(numbered_input(1)).await;
    assert!(
        matches!(unconfirmed, Err(MemError::WriteOutcomeUnknown { .. })),
        "got {unconfirmed:?}"
    );
    fake.disarm();

    let version = store.current_version(id)?;
    let edit = RememberInput {
        body: "the edited body".to_owned(),
        ..numbered_input(0)
    };
    store
        .edit_with_precondition(id, edit, Some(version))
        .await?;
    assert_eq!(store.hydrate(id).await?.body, "the edited body");
    Ok(())
}

/// A steady writer's next write reads no op object back: the tip file
/// names the op this process wrote itself, which needs no check against
/// the bucket. Catches the check running on every write, one GET each.
#[tokio::test]
async fn a_steady_writers_next_write_reads_no_op_back() -> TestResult {
    let bucket = Arc::new(PeakGetsBlob::default());
    let blob: Arc<dyn BlobStore> = Arc::clone(&bucket) as Arc<dyn BlobStore>;
    let (lock, _dir) = writer_lock_in_temp()?;
    let store = store_over(Arc::clone(&blob), SOLO_SEED)?.with_writer_lock(Some(lock));
    store.remember(numbered_input(0)).await?;
    store.remember(numbered_input(1)).await?;

    bucket.reset();
    store.remember(numbered_input(2)).await?;
    assert_eq!(bucket.oplog_gets.load(Ordering::SeqCst), 0);
    Ok(())
}
