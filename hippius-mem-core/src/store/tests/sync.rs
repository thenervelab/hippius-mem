use super::*;
use crate::domain::Ss58;
use crate::store::LifecycleCarry;

#[tokio::test]
async fn sync_purges_a_redacted_notes_body_from_a_teammates_cache() -> TestResult {
    // [5] The privacy contract of `redact`: after a teammate applies the Redact
    // op via `sync`, the note's sealed body — decryptable by any team-key
    // holder — must not survive in that teammate's local read-through cache.
    // The shared bucket is one backend; machine B additionally caches over it.
    let shared: Arc<MemoryBlobStore> = Arc::new(MemoryBlobStore::default());
    let machine_a = store_over(shared.clone() as Arc<dyn BlobStore>, SOLO_SEED)?;

    let cache_dir = tempfile::tempdir()?;
    let b_blob: Arc<dyn BlobStore> = Arc::new(CachingBlobStore::new(
        shared.clone() as Arc<dyn BlobStore>,
        cache_dir.path().to_path_buf(),
        SecretKey::from_bytes(TEST_KEY),
    ));
    let machine_b = store_over(b_blob.clone(), [6_u8; 32])?;

    // A writes a note (two versions, so more than one blob must be purged).
    let id = machine_a.remember(sample_input()).await?;
    machine_a.edit(id, sample_input()).await?;

    // The note's version blobs, captured from the shared bucket before redaction.
    let id_seg = format!("/{id}/");
    let version_keys: Vec<String> = shared
        .list("")
        .await?
        .into_iter()
        .filter(|key| key.contains(&id_seg))
        .collect();
    assert_eq!(version_keys.len(), 2, "two ciphertext versions exist");

    // B syncs (indexing the note) and caches each version blob.
    machine_b.sync().await?;
    for key in &version_keys {
        assert!(
            b_blob.get(key).await.is_ok(),
            "B caches the note's ciphertext"
        );
    }

    // A redacts: the shared-bucket ciphertext is scrubbed, but B's cache still
    // holds it — proven by reading it back from B's cache while the bucket copy
    // is already gone.
    machine_a.redact(id).await?;
    for key in &version_keys {
        assert!(
            b_blob.get(key).await.is_ok(),
            "before B syncs the redaction, the body still survives in B's cache"
        );
    }

    // B syncs, applying the Redact: its cache must be purged.
    machine_b.sync().await?;
    for key in &version_keys {
        assert!(
            matches!(b_blob.get(key).await, Err(MemError::NotFound { .. })),
            "a redacted note's body must not survive in a teammate's cache after sync"
        );
    }
    Ok(())
}

#[tokio::test]
async fn sync_purges_a_forgotten_then_redacted_notes_body_from_cache() -> TestResult {
    // [5] regression: the purge must NOT gate on the local index. A note that is
    // FORGOTTEN here (dropped from the index, cache retained) before its Redact
    // is synced would be skipped by an index-gated purge, leaving its sealed,
    // team-key-decryptable body on disk forever — the exact leak redact closes.
    // B caches the note, forgets it (unindexing it locally), then a teammate that
    // still holds it redacts it; B's next sync must still evict the cached body.
    let shared: Arc<MemoryBlobStore> = Arc::new(MemoryBlobStore::default());

    let cache_dir = tempfile::tempdir()?;
    let b_blob: Arc<dyn BlobStore> = Arc::new(CachingBlobStore::new(
        shared.clone() as Arc<dyn BlobStore>,
        cache_dir.path().to_path_buf(),
        SecretKey::from_bytes(TEST_KEY),
    ));
    let machine_b = store_over(b_blob.clone(), [6_u8; 32])?;
    let machine_a = store_over(shared.clone() as Arc<dyn BlobStore>, SOLO_SEED)?;

    // B writes the note (caching its version blob on `put`); A syncs it in so A
    // still holds it after B later forgets it.
    let id = machine_b.remember(sample_input()).await?;
    let id_seg = format!("/{id}/");
    let version_keys: Vec<String> = shared
        .list("")
        .await?
        .into_iter()
        .filter(|key| key.contains(&id_seg))
        .collect();
    assert_eq!(version_keys.len(), 1, "one ciphertext version exists");
    machine_a.sync().await?;

    // B forgets the note: it leaves B's index but its body stays in B's cache
    // (only redact scrubs a body; forget just tombstones the pointer).
    machine_b.forget(id).await?;
    for key in &version_keys {
        assert!(
            b_blob.get(key).await.is_ok(),
            "forget leaves the body in B's cache"
        );
    }

    // A — which never synced the forget, so still has the note indexed — redacts
    // it, appending the Redact op and scrubbing the shared-bucket copy.
    machine_a.redact(id).await?;

    // B syncs the Redact. Even though the note is no longer in B's index, the
    // purge must still evict the cached body.
    machine_b.sync().await?;
    for key in &version_keys {
        assert!(
            matches!(b_blob.get(key).await, Err(MemError::NotFound { .. })),
            "a forgotten-then-redacted note's body must not survive in the cache"
        );
    }
    Ok(())
}

/// A [`BlobStore`] counting note-version-blob `get`s (keys with no `/_`-prefixed
/// reserved segment), so a test can tell an incremental snapshot restore (zero
/// note decodes) from a full rebuild (one decode per live note).
pub(super) struct NoteGetCountingBlob {
    inner: MemoryBlobStore,
    note_gets: std::sync::atomic::AtomicUsize,
}

impl NoteGetCountingBlob {
    pub(super) fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            note_gets: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    pub(super) fn reset_note_gets(&self) {
        self.note_gets.store(0, Ordering::SeqCst);
    }
    pub(super) fn note_gets(&self) -> usize {
        self.note_gets.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl BlobStore for NoteGetCountingBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        // Reserved objects (op-log, snapshots, anchors, manifest) carry a
        // `/_`-prefixed segment; a note version blob never does.
        if !key.contains("/_") {
            self.note_gets.fetch_add(1, Ordering::SeqCst);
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

/// A [`MemoryIndex`] decorator that, on the FIRST `all_records()` call, appends
/// a synthetic record at a lamport far above any real tip — modelling a
/// `remember` that landed in the index AFTER `sync` pruned to the members-view
/// but BEFORE the checkpoint read. Everything else delegates unchanged.
struct PoisonAllRecordsIndex {
    inner: Arc<dyn MemoryIndex>,
    poisoned: AtomicBool,
}

impl PoisonAllRecordsIndex {
    fn new(inner: Arc<dyn MemoryIndex>) -> Self {
        Self {
            inner,
            poisoned: AtomicBool::new(false),
        }
    }
}

impl MemoryIndex for PoisonAllRecordsIndex {
    fn upsert(&self, record: IndexRecord) -> Result<(), MemError> {
        self.inner.upsert(record)
    }
    fn upsert_batch(&self, records: Vec<IndexRecord>) -> Result<(), MemError> {
        self.inner.upsert_batch(records)
    }
    fn search(&self, query: &Query) -> Result<SearchResult, MemError> {
        self.inner.search(query)
    }
    fn remove(&self, id: NoteId) -> Result<(), MemError> {
        self.inner.remove(id)
    }
    fn remove_at(&self, id: NoteId, lamport: u64, object_key: &str) -> Result<(), MemError> {
        self.inner.remove_at(id, lamport, object_key)
    }
    fn redact_at(&self, id: NoteId, lamport: u64, object_key: &str) -> Result<(), MemError> {
        self.inner.redact_at(id, lamport, object_key)
    }
    fn mark_redacted(&self, id: NoteId) -> Result<(), MemError> {
        self.inner.mark_redacted(id)
    }
    fn is_redacted(&self, id: NoteId) -> Result<bool, MemError> {
        self.inner.is_redacted(id)
    }
    fn locate(&self, id: NoteId) -> Result<Option<Located>, MemError> {
        self.inner.locate(id)
    }
    fn set_relation(&self, from: NoteId, link: TypedLink) -> Result<(), MemError> {
        self.inner.set_relation(from, link)
    }
    fn retain(&self, keep: &BTreeSet<NoteId>, baseline_lamport: u64) -> Result<(), MemError> {
        self.inner.retain(keep, baseline_lamport)
    }
    fn all_records(&self) -> Result<Vec<IndexRecord>, MemError> {
        let mut records = self.inner.all_records()?;
        if !self.poisoned.swap(true, Ordering::SeqCst)
            && let Some(template) = records.first()
        {
            let mut poison = template.clone();
            // A note the members-view never named, at a lamport above any tip.
            poison.note_id = NoteId::new();
            poison.lamport = poison.lamport.saturating_add(1_000_000);
            records.push(poison);
        }
        Ok(records)
    }
}

#[tokio::test]
async fn sync_does_not_poison_checkpoint_with_a_post_baseline_record() -> TestResult {
    // [11] A write racing sync can leave the index holding a note at a lamport
    // ABOVE the tip the checkpoint claims. Sealing it poisons the fast path: a
    // later `sync_incremental` re-converges the base (lamport <= baseline),
    // cannot find that note, and full-rebuilds on EVERY sync. The checkpoint
    // filter drops it, so the next sync stays incremental — restoring the real
    // note from the snapshot without decoding its blob.
    let bucket = Arc::new(NoteGetCountingBlob::new());
    let blob: Arc<dyn BlobStore> = bucket.clone();
    let inner_index: Arc<dyn MemoryIndex> =
        Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default())));
    let index = Arc::new(PoisonAllRecordsIndex::new(inner_index));
    let signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
        &SOLO_SEED,
        NetworkPrefix::HIPPIUS,
    )?);
    let oplog = OpLogStore::new(blob.clone());
    let store = MemoryStore::new(
        blob.clone(),
        index,
        oplog,
        Arc::new(NoopAnchor),
        signer,
        BTreeMap::from([(0, SecretKey::from_bytes(TEST_KEY))]),
        0,
        TEAM.to_string(),
        NO_ANCHOR_THRESHOLD,
    );

    store.remember(sample_input()).await?;
    // Cold sync: rebuilds and writes the checkpoint; the poison record surfaces
    // during the checkpoint's `all_records()` read.
    store.sync().await?;

    // The next sync must restore incrementally from a CLEAN checkpoint, decoding
    // no note blob. A poisoned checkpoint would fail the safety valve and force a
    // full rebuild — which decodes the live note's blob.
    bucket.reset_note_gets();
    store.sync().await?;
    assert_eq!(
        bucket.note_gets(),
        0,
        "the second sync restores from a clean checkpoint (incremental); a post-baseline record would have poisoned it into a full rebuild"
    );
    Ok(())
}

/// A [`BlobStore`] that gates the FIRST `list` call: it runs the inner listing
/// (capturing the pre-write snapshot), signals that the snapshot is in hand,
/// then blocks until released. This lets a test pin the exact
/// `sync`-reads-the-log / concurrent-write interleaving that the C2 fix closes.
/// All later lists pass straight through.
struct GatedListBlob {
    inner: MemoryBlobStore,
    /// Armed for exactly one op-log list; the first consumes it via swap.
    /// Other prefixes pass: the write path lists `_keys/` too.
    armed: AtomicBool,
    /// Fired by the gated list once it has captured its (pre-write) snapshot.
    captured: tokio::sync::Notify,
    /// Awaited by the gated list; the test fires it to let `sync` proceed.
    release: tokio::sync::Notify,
}

impl GatedListBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            armed: AtomicBool::new(true),
            captured: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        }
    }
}

#[async_trait::async_trait]
impl BlobStore for GatedListBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        // Capture the listing BEFORE gating, so the held snapshot reflects the
        // log as it was when `sync` began reading — exactly the stale view the
        // bug re-seeds the clock from.
        let result = self.inner.list(prefix).await;
        if prefix.ends_with("/_oplog/") && self.armed.swap(false, Ordering::SeqCst) {
            self.captured.notify_one();
            self.release.notified().await;
        }
        result
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// C2 regression: a `sync` reading the log concurrently with a local write must
/// not fork this author's chain. Under the ORIGINAL bug, `sync` read `read_all`
/// outside the writer lock with a naive (non-monotonic) re-seed, so the write
/// landed in the gap and the stale re-seed regressed the cached clock; the next
/// write then re-minted a duplicate `(lamport, prev_op_hash)` and the verified
/// read rejected the whole log forever.
///
/// Moving the durable op-log read outside the writer lock (for
/// throughput — see `read_and_filter`'s doc), so this is no longer guarded by
/// the write blocking on the guard `sync` holds across the read; it is guarded
/// by the monotonic max-merge + head-visibility check `read_and_filter`
/// performs when it re-acquires the guard AFTER the read returns (see that
/// function's doc): the concurrent write below now lands DURING the gate,
/// concurrent with unlocked reads, while the monotonic re-seed never blindly
/// trusts the (now provably stale) fetched view — it merges against the LIVE
/// clock state, which already reflects the write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_sync_and_write_does_not_fork_chain() -> TestResult {
    let blob = Arc::new(GatedListBlob::new());
    let store = Arc::new(store_over(blob.clone(), SOLO_SEED)?);

    // One durable op so this author has a chain head a stale re-seed can regress.
    store.remember(sample_input()).await?;

    // sync(): its read_all → list captures the {op1}-only snapshot, then parks.
    let sync_store = store.clone();
    let sync_task = tokio::spawn(async move { sync_store.sync().await });
    blob.captured.notified().await;

    // A concurrent write on the same author while sync holds the gate. The
    // writer lock is free at this point (the durable read runs outside the writer lock),
    // so this lands and durably advances the clock WHILE the read is still
    // parked — the monotonic merge + head-visibility check in
    // `read_and_filter`'s post-read guard hold is what must absorb this
    // without forking, not lock exclusivity.
    let write_store = store.clone();
    let write_task = tokio::spawn(async move { write_store.remember(sample_input()).await });

    // Let the write land before releasing the gate — the inherent timing seam
    // of a read/write race test.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    blob.release.notify_one();

    sync_task.await??;
    write_task.await??;

    // A third write re-uses op2's slot only if the clock regressed. The proof is
    // that a final verified read still succeeds: a forked chain makes `sync`
    // reject the whole log with `MemError::Storage`.
    store.remember(sample_input()).await?;
    store.sync().await?;
    Ok(())
}

/// A [`BlobStore`] that gates the FIRST `list` call whose `prefix`
/// contains `gate_substr`, letting a test park `sync` at a SPECIFIC point
/// in its pipeline (whichever listing prefix `gate_substr` names) rather
/// than at the very first (op-log) listing [`GatedListBlob`] targets. Two
/// distinct gate points are used below: the snapshot/checkpoint lookup
/// (`_snapshots/`, reached AFTER `read_and_filter` has fully returned) and
/// `load_manifest`'s own listing (`_manifest/`, reached INSIDE
/// `read_and_filter`'s tail, after its writer lock releases but before it
/// returns to `sync`) — both are, and always were, lock-free by the time
/// they gate (unlike `GatedListBlob`'s op-log listing, which is lock-free
/// too, though it formerly ran under the writer guard),
/// so a concurrent `remember` parked at either can be driven to completion
/// with a plain, un-raced `.await`.
struct GatedPrefixListBlob {
    inner: MemoryBlobStore,
    gate_substr: &'static str,
    /// Armed for exactly one matching-prefix list; consumed via swap.
    armed: AtomicBool,
    /// Fired by the gated list once it has captured its (pre-write)
    /// listing.
    captured: tokio::sync::Notify,
    /// Awaited by the gated list; the test fires it to let `sync` proceed.
    release: tokio::sync::Notify,
}

impl GatedPrefixListBlob {
    fn new(gate_substr: &'static str) -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            gate_substr,
            armed: AtomicBool::new(true),
            captured: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        }
    }
}

#[async_trait::async_trait]
impl BlobStore for GatedPrefixListBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let result = self.inner.list(prefix).await;
        if prefix.contains(self.gate_substr) && self.armed.swap(false, Ordering::SeqCst) {
            self.captured.notify_one();
            self.release.notified().await;
        }
        result
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// Regression guard: a `sync`'s live set is computed from the op-log VIEW
/// its `read_and_filter` captured, which a concurrent `remember` on the SAME
/// store can outrun -- the write's op-log append AND its own index upsert
/// can both land after that view was read but before `retain` (built from
/// it) runs, since `read_and_filter`'s in-process writer lock is released
/// well before `retain` -- there is a real, lock-free gap between the two.
/// Without a baseline guard, `retain` would prune the freshly-remembered
/// note purely because the stale live set does not name it: `remember`
/// already reported success, so the very next `get` -- no further sync --
/// would 404 until the following sync healed it.
///
/// Pinning this deterministically (not via a `tokio::spawn` race against
/// `sync`'s own remaining work) matters: an in-memory backend does no real
/// I/O, so `sync`'s synchronous continuation from the writer-lock release
/// through `retain` reliably outruns a woken-but-not-yet-scheduled
/// concurrent task, making a plain spawn-and-release race pass on BOTH the
/// buggy and the fixed code -- verified empirically before landing this
/// test. `GatedPrefixListBlob` instead parks `sync` at its OWN later,
/// lock-free checkpoint-lookup call, so the concurrent `remember` below
/// needs no `tokio::spawn` at all: it runs to completion on a plain
/// `.await` while `sync` is parked, with no scheduling ambiguity.
///
/// This test alone does NOT prove the baseline is captured at the right
/// POINT within `read_and_filter` — it parks well after `read_and_filter`
/// has already returned, so it passes whether the baseline is captured
/// atomically under the writer-lock guard or via a separate re-read taken
/// right after `read_and_filter` returns. See
/// `a_remember_landing_during_manifest_load_survives_retain` below for the
/// test that pins the atomic-capture requirement specifically.
#[tokio::test]
async fn a_planted_max_lamport_op_does_not_disable_retains_racing_write_shield() -> TestResult {
    // The `entry.lamport > baseline` escape in `retain` is what keeps a
    // remember racing a concurrent sync alive (the sibling test below). That
    // shield dies if the baseline can be inflated: `read_verified` checks no
    // membership, so a hostile bucket writer can plant a validly-self-signed
    // NON-member op at `lamport: u64::MAX` — a baseline that includes it makes
    // the escape unsatisfiable forever, and every racing write gets pruned
    // from the index until a later sync re-converges it. The baseline must
    // therefore be drawn only from ops that can actually need pruning (current
    // members, this author, authors present in the index) — never from an
    // arbitrary planted chain.
    let blob = Arc::new(GatedPrefixListBlob::new("_snapshots/"));
    let store = Arc::new(store_over(blob.clone(), SOLO_SEED)?);
    // CLOSED team: the attacker below is a genuine NON-member. (On an OPEN
    // team — no manifest — every verified op converges by design, so an
    // arbitrary writer is already a full participant and this poisoning is
    // subsumed by that larger, documented open-mode exposure.)
    store
        .publish_membership(BTreeSet::from([store.author.clone()]))
        .await?;

    // The planted op: validly self-signed by a key that is neither this
    // author, a manifest member, nor an author present in the index. Only its
    // lamport matters.
    let outsider = Sr25519Signer::from_seed_with_prefix(&[9_u8; 32], NetworkPrefix::HIPPIUS)?;
    let scope = Scope {
        team: TEAM.to_owned(),
        repo: RepoScope::Global,
    };
    let planted = Op::create_signed(
        &outsider,
        crate::oplog::OpContent {
            op_id: Ulid::new(),
            lamport: u64::MAX,
            key_epoch: 0,
            kind: OpKind::Remember,
            note_id: NoteId::new(),
            object_key: object_key(&scope, NoteId::new(), Ulid::new())?,
            cid: content_hash(b"planted ciphertext never written"),
            prev_op_hash: crate::oplog::GENESIS_PREV,
        },
    );
    store.oplog.append(TEAM, &planted).await?;

    // Same race as the sibling test: sync parks at the gated snapshot
    // listing with the writer lock free; a remember lands mid-sync.
    let sync_store = store.clone();
    let sync_task = tokio::spawn(async move { sync_store.sync().await });
    blob.captured.notified().await;
    let fresh_id = store.remember(sample_input()).await?;
    blob.release.notify_one();
    sync_task.await??;

    // The racing write must survive retain even with the planted op in the
    // raw view — under a poisoned baseline this fails with NotFound.
    let got = store.get(fresh_id).await?;
    assert_eq!(
        got.summary,
        sample_input().summary,
        "a planted u64::MAX non-member op must not disable the racing-write shield"
    );
    Ok(())
}

#[tokio::test]
async fn a_remember_racing_a_concurrent_sync_survives_retain() -> TestResult {
    let blob = Arc::new(GatedPrefixListBlob::new("_snapshots/"));
    let store = Arc::new(store_over(blob.clone(), SOLO_SEED)?);

    // sync(): `read_and_filter` captures the (empty) op-log view and
    // releases the writer lock; `sync` then reaches its checkpoint lookup,
    // whose snapshot-prefix `list` is gated, and parks there -- with the
    // writer lock already free.
    let sync_store = store.clone();
    let sync_task = tokio::spawn(async move { sync_store.sync().await });
    blob.captured.notified().await;

    // A concurrent remember on the SAME store while sync is parked here
    // hits no lock contention (the writer lock is free), so it runs to
    // completion on this plain await -- landing its op-log append AND its
    // own index upsert -- before the gate is released and sync's `retain`
    // (built from the pre-write view captured above) finally runs.
    let fresh_id = store.remember(sample_input()).await?;

    blob.release.notify_one();
    sync_task.await??;

    // The store already confirmed the write; the very next `get` -- no
    // further sync -- must see it. Under the bug, sync's `retain` (built
    // from the pre-write, empty-view live set) deleted it unconditionally
    // the instant it ran, and this would fail with `MemError::NotFound`.
    let got = store.get(fresh_id).await?;
    assert_eq!(
        got.summary,
        sample_input().summary,
        "a remember racing a concurrent sync must survive that sync's retain"
    );
    Ok(())
}

/// Regression guard: `retain`'s baseline must be captured
/// ATOMICALLY, under the SAME writer-lock guard as `read_and_filter`'s
/// clock re-seed -- not via a separate re-read of `self.writer.lock().
/// await.lamport_tip` taken AFTER `read_and_filter` already returned.
///
/// `read_and_filter` releases the writer lock as soon as the durable read
/// + clock re-seed finish, then runs several MORE `.await`s against the
/// blob store (`load_manifest`, `load_verified_marker`, the marker
/// `store`) before it actually returns to its caller. A `remember`
/// landing in THAT window -- after the writer lock releases but before
/// `read_and_filter` returns -- is excluded from `members_view` (the
/// durable read already happened) but DOES advance the writer clock to
/// its own lamport. A caller that re-read the clock only AFTER
/// `read_and_filter` returned would see that ALREADY-ADVANCED value as
/// the baseline, so `retain`'s `lamport <= baseline` guard would read
/// true for the freshly-remembered note and prune it anyway -- exactly
/// the race this task exists to close, just moved one step later and
/// therefore still reachable. `GatedPrefixListBlob("_manifest/")` parks
/// `sync` at `load_manifest`'s own listing, reached AFTER the writer lock
/// releases but BEFORE `read_and_filter` itself returns, pinning that
/// specific window.
#[tokio::test]
async fn a_remember_landing_during_manifest_load_survives_retain() -> TestResult {
    let blob = Arc::new(GatedPrefixListBlob::new("_manifest/"));
    let store = Arc::new(store_over(blob.clone(), SOLO_SEED)?);

    // sync(): `read_and_filter`'s durable read + clock re-seed finish and
    // release the writer lock; `read_and_filter` then reaches
    // `load_manifest`'s listing, which is gated, and parks there --
    // still INSIDE `read_and_filter`, before `sync` (or `read_and_filter`
    // itself) has produced a `members_view`/baseline pair at all.
    let sync_store = store.clone();
    let sync_task = tokio::spawn(async move { sync_store.sync().await });
    blob.captured.notified().await;

    // A concurrent remember on the SAME store while `read_and_filter` is
    // parked here hits no lock contention (the writer lock is already
    // free), so it runs to completion on this plain await: it mints a
    // fresh op -- advancing the writer clock past the tip
    // `read_and_filter`'s re-seed already captured -- appends it, and
    // upserts into the index, all before `read_and_filter` returns.
    let fresh_id = store.remember(sample_input()).await?;

    blob.release.notify_one();
    sync_task.await??;

    // The store already confirmed the write; the very next `get` -- no
    // further sync -- must see it. A baseline captured by re-reading the
    // writer clock AFTER `read_and_filter` returns would already include
    // this write's lamport (`lamport <= baseline` reads true, so `retain`
    // would prune it anyway); the baseline `read_and_filter` returns
    // atomically, captured before this window, must NOT.
    let got = store.get(fresh_id).await?;
    assert_eq!(
        got.summary,
        sample_input().summary,
        "a remember landing during read_and_filter's manifest-load tail must survive that sync's retain"
    );
    Ok(())
}

/// Regression guard: `read_and_filter`'s op-log LIST + fetch + verify now
/// runs WITHOUT `self.writer` held (see the function's own doc), so a
/// concurrent `remember` can land WHILE that read is still in flight -- a
/// window that used to be impossible in-process, because the old code held
/// the writer guard across the entire durable read, so a same-process write
/// could only block on it, never actually land, until the read finished.
///
/// Two properties must both hold now that the window is open:
///
/// 1. The write must proceed PROMPTLY -- it must not block behind the slow
///    gateway read at all. That is the whole point of this task.
/// 2. The write's note must still SURVIVE that sync's `retain`. A naive
///    implementation that captures `retain`'s baseline from the writer
///    clock's state AFTER the read (the same instant the mint re-seed
///    reads it) rather than from BEFORE the read started would let this
///    write's lamport -- already folded into the post-read clock, since
///    the write's own `mint_and_append` completed and advanced
///    `clock.lamport_tip` while the read was still parked -- land AT the
///    baseline. `ops` (captured before the write landed) never named the
///    write's note, so `keep` would not contain it either; with the
///    baseline at or above its lamport, `retain`'s `keep.contains(id) ||
///    lamport > baseline` guard would read false on BOTH arms and the
///    just-written, just-indexed note would be pruned the instant this
///    sync's rebuild ran -- silently reopening the exact class of race
///    atomic pre-fetch baseline capture exists to close.
///
/// `GatedListBlob` gates the FIRST `list` call `read_and_filter` makes --
/// the op-log's own listing -- now reached with the writer lock already
/// free, so the concurrent `remember` below runs to completion on a plain,
/// un-raced `.await` while `sync` is parked there: under the pre-Task-13
/// code this same `.await` would hang until the gate released (the write
/// blocks on the writer lock `sync` still holds across the whole read).
#[tokio::test]
async fn a_remember_landing_during_the_oplog_fetch_survives_retain() -> TestResult {
    let blob = Arc::new(GatedListBlob::new());
    let store = Arc::new(store_over(blob.clone(), SOLO_SEED)?);

    // One durable op so this author has a chain head, and so `sync` has a
    // non-empty log to list before parking.
    store.remember(sample_input()).await?;

    // sync(): `read_and_filter`'s `read_all` -> `list` captures the
    // {op1}-only snapshot, then parks -- with the writer lock already free
    // (the durable read runs outside the writer lock).
    let sync_store = store.clone();
    let sync_task = tokio::spawn(async move { sync_store.sync().await });
    blob.captured.notified().await;

    // A concurrent remember while sync's op-log read is parked here. This
    // plain `.await` is the promptness assertion: under the fix it hits no
    // lock contention and runs to completion -- landing its op-log append
    // AND its own index upsert -- before the gate is released.
    let fresh_id = store.remember(sample_input()).await?;

    blob.release.notify_one();
    sync_task.await??;

    // The store already confirmed the write; the very next `get` -- no
    // further sync -- must see it. Under a naive (unsafe) implementation
    // this fails with `MemError::NotFound`: the sync's `retain`, built
    // from the pre-write view but a post-write baseline, prunes it.
    let got = store.get(fresh_id).await?;
    assert_eq!(
        got.summary,
        sample_input().summary,
        "a remember landing during read_and_filter's op-log fetch must survive that sync's retain"
    );
    Ok(())
}

/// The other half of the install-stamp rule (see `read_filtered`'s doc): an
/// edit that lands WHILE the op-log fetch is in flight moves this author's
/// head, so the pass must NOT treat its view as authoritative. The view
/// predates the edit; installing it authoritatively skips the stale-rollback
/// gate and silently reverts a write `edit` already reported as done. The
/// install must see the stamp move and retry, and the retry reads a view
/// that contains the edit.
#[tokio::test]
async fn an_edit_landing_during_the_oplog_fetch_is_not_rolled_back() -> TestResult {
    let blob = Arc::new(GatedListBlob::new());
    let store = Arc::new(store_over(blob.clone(), SOLO_SEED)?);
    let id = store.remember(sample_input()).await?;

    let sync_store = store.clone();
    let sync_task = tokio::spawn(async move { sync_store.sync().await });
    blob.captured.notified().await;

    let edited = RememberInput {
        summary: "edited while the sync's op-log read was parked".to_owned(),
        ..sample_input()
    };
    store.edit(id, edited.clone()).await?;

    blob.release.notify_one();
    sync_task.await??;

    assert_eq!(
        store.get(id).await?.summary,
        edited.summary,
        "a sync whose view predates an edit must not install over it"
    );
    Ok(())
}

/// A [`BlobStore`] that gates two specific points in a single store's rebuild
/// pipeline, so a test can pin the exact interleaving between two concurrent
/// [`MemoryStore::sync`] calls racing a `redact` — the residual documented on
/// [`crate::index::MemoryIndex::retain`] ("Residual:") and on `sync`'s own
/// doc, closed by single-flighting `sync`.
///
/// Both gates start DISARMED, so setup work before the race (remembering a
/// note and taking its first checkpoint) is never accidentally gated; a test
/// arms each one on demand, right before the interleaving it needs to pin:
///
/// - The snapshot gate fires on the FIRST `list` of the checkpoint prefix
///   AFTER [`Self::arm_snapshot_gate`]. `load_latest_snapshot` is reached
///   only AFTER `read_and_filter` has fully returned (see `sync`'s body), so
///   a sync parked here has already fixed its op-log view — stale, if a
///   redact lands while it is parked — but has not yet run `retain` or
///   `upsert_batch`.
/// - The get gate fires on the FIRST `get` AFTER [`Self::arm_get_gate`]
///   whose key contains the armed substring (a note id). Used to park a
///   decode; with `sync_gate` single-flight the overlapping-retain race this
///   originally probed cannot start until the parked sync finishes.
struct GatedRedactRaceBlob {
    inner: MemoryBlobStore,
    snapshot_gate_armed: AtomicBool,
    snapshot_captured: tokio::sync::Notify,
    snapshot_release: tokio::sync::Notify,
    get_gate_key: Mutex<Option<String>>,
    get_captured: tokio::sync::Notify,
    get_release: tokio::sync::Notify,
}

impl GatedRedactRaceBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            snapshot_gate_armed: AtomicBool::new(false),
            snapshot_captured: tokio::sync::Notify::new(),
            snapshot_release: tokio::sync::Notify::new(),
            get_gate_key: Mutex::new(None),
            get_captured: tokio::sync::Notify::new(),
            get_release: tokio::sync::Notify::new(),
        }
    }

    fn arm_snapshot_gate(&self) {
        self.snapshot_gate_armed.store(true, Ordering::SeqCst);
    }

    fn arm_get_gate(&self, note_id_substring: String) {
        *self
            .get_gate_key
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(note_id_substring);
    }
}

#[async_trait::async_trait]
impl BlobStore for GatedRedactRaceBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        let result = self.inner.get(key).await;
        let matched = {
            let mut guard = self
                .get_gate_key
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.as_deref().is_some_and(|substr| key.contains(substr)) {
                *guard = None;
                true
            } else {
                false
            }
        };
        if matched {
            self.get_captured.notify_one();
            self.get_release.notified().await;
        }
        result
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let result = self.inner.list(prefix).await;
        if prefix.contains("_snapshots/") && self.snapshot_gate_armed.swap(false, Ordering::SeqCst)
        {
            self.snapshot_captured.notify_one();
            self.snapshot_release.notified().await;
        }
        result
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// Single-flight `sync()` regression: the same-process CONCURRENT-sync
/// removal-watermark-drop residual documented on
/// [`crate::index::MemoryIndex::retain`] (its "Residual:" paragraph) and on
/// [`MemoryStore::sync`]'s own doc.
///
/// Two `sync()` calls race a `redact`, over this store's ONE in-memory index:
///
/// - Sync #1 ("stale"): its `read_and_filter` captures the op-log BEFORE the
///   redact below lands, so its own converged view still shows the note as
///   live at its pre-redact content pointer. It parks at the checkpoint
///   lookup — after `read_and_filter`, before `retain`/`upsert_batch`.
/// - Sync #2 ("fresh"): started only after the redact (and a filler note)
///   have landed, so its own view correctly tombstones the note. Its
///   `retain` call — built from a `keep` that excludes the note — prunes the
///   removal watermark `redact` set: a pruning rule that is sound ONLY for
///   this sync's own paired `upsert_batch` (see `retain`'s doc), not for
///   sync #1's still-pending one. It then parks decoding the filler note's
///   blob — forced into its tail purely so there is a gate point strictly
///   AFTER its own `retain` call — proving the watermark is gone before sync
///   #1 is ever released.
///
/// Sync #1 resumes last. Its own view never saw the redact, so its `retain`
/// is a no-op for the note either way; its `upsert_batch` reuses the note's
/// record straight from the checkpoint envelope taken BEFORE the redact
/// (sealed bytes, decrypted locally — no blob fetch, so this does not depend
/// on the now-scrubbed ciphertext still existing). With the watermark
/// already gone, nothing refuses that stale record: the note's SUMMARY
/// resurrects in the index, even though its sealed body was permanently
/// scrubbed and never comes back — exactly the residual's documented shape.
///
/// The wait for sync #2 to reach its own gate is BOUNDED, not bare: under
/// single-flight `sync`, sync #2 cannot even start its own `read_and_filter`
/// until sync #1 (still parked, holding the gate) releases it — so it may
/// legitimately never reach this point before sync #1 is released, and that
/// IS the fix working, not a flake. Without single-flight, sync #2 runs
/// unimpeded and reaches it within microseconds, so the bound is never
/// actually exercised on that path. Either way this wait is deterministic:
/// it fires immediately (unfixed) or times out predictably every run
/// (fixed), never a coin flip.
///
/// WITHOUT single-flighting `sync`, this test fails (the summary resurfaces
/// in `recall`). WITH it, sync #1's `upsert_batch` — still guarded by the
/// still-present watermark, since sync #2 cannot have run its own `retain`
/// yet — refuses the stale record, and sync #2's later, properly-ordered
/// pass never resurrects it either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_sync_does_not_resurrect_a_redacted_summary() -> TestResult {
    let blob = Arc::new(GatedRedactRaceBlob::new());
    let store = Arc::new(store_over(blob.clone(), SOLO_SEED)?);

    let secret_id = store.remember(sample_input()).await?; // lamport 1
    assert_eq!(
        store.sync().await?,
        1,
        "the checkpoint-building sync indexes the one live note"
    );
    let mut query = recall_for(&sample_input().summary);
    query.repo = RepoScope::Repo("thebrain".to_string());
    assert!(
        store
            .recall(query.clone())?
            .pointers
            .iter()
            .any(|p| p.note_id == secret_id),
        "precondition: the note is recallable before it is redacted"
    );

    blob.arm_snapshot_gate();

    // Sync #1 ("stale"): read_and_filter captures {remember} only — the
    // redact below has not happened yet — then parks at the checkpoint
    // lookup, its own view already fixed.
    let stale_store = Arc::clone(&store);
    let stale_task = tokio::spawn(async move { stale_store.sync().await });
    blob.snapshot_captured.notified().await;

    // Redact while sync #1 is parked: durable in the log, the ciphertext
    // scrubbed, and the removal watermark set — all before sync #1's own
    // retain/upsert ever run.
    store.redact(secret_id).await?; // lamport 2
    // A brand-new note, landing in the SAME window, purely to force sync
    // #2's tail to decode something — a gate point strictly AFTER sync #2's
    // own `retain` call and strictly before it finishes.
    let filler_id = store.remember(sample_input()).await?; // lamport 3
    blob.arm_get_gate(format!("/{filler_id}/"));

    // Sync #2 ("fresh"): its view includes both the redact and the filler
    // note. Its `retain` call — built from a `keep` that correctly excludes
    // the redacted note — prunes the (for sync #1, still-needed) removal
    // watermark, then parks decoding the filler note.
    let fresh_store = Arc::clone(&store);
    let fresh_task = tokio::spawn(async move { fresh_store.sync().await });
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        blob.get_captured.notified(),
    )
    .await;

    // Release sync #1. Unfixed, sync #2's retain already ran (confirmed
    // above) and the watermark is gone. Fixed, sync #2 never got past the
    // gate at all — it is still queued behind sync #1's own outstanding
    // sync-gate hold — so sync #1's watermark is untouched.
    //
    // Also release the get gate BEFORE joining sync #1: a concurrent
    // remember while it was parked moves the writer stamp, so sync #1
    // retries from a fresh read and may decode the filler note — the same
    // get the gate was armed for. Leaving that permit until after
    // `stale_task` joins deadlocks the retry.
    blob.snapshot_release.notify_one();
    blob.get_release.notify_one();
    stale_task.await??;
    fresh_task.await??;

    // The residual: the redacted note's SUMMARY must NOT be back in the
    // index...
    assert!(
        store
            .recall(query)?
            .pointers
            .iter()
            .all(|p| p.note_id != secret_id),
        "single-flight sync() must prevent a redacted note's summary from \
         resurfacing via a concurrent stale sync's stale upsert"
    );
    // ...and its sealed body was never coming back either way: the
    // ciphertext was scrubbed the instant `redact` ran.
    assert!(
        matches!(store.get(secret_id).await, Err(MemError::NotFound { .. })),
        "a redacted note's body must stay unreadable regardless of the race"
    );
    Ok(())
}

/// A [`BlobStore`] combining `DurableThenFailingOplogPut`'s put behavior (the
/// op-log PUT commits, then reports failure) with a GATED delete: the delete
/// `reclaim_failed_append` issues for the resulting orphan signals `captured`
/// the instant it is entered, then blocks on `release` before actually
/// removing the object. This pins the exact interleaving C1 closes — whether
/// a concurrent `read_and_filter` can observe (and adopt) the orphan while
/// its delete is in flight.
struct GatedDeleteOplogPut {
    inner: MemoryBlobStore,
    fail_oplog_puts: AtomicBool,
    /// Armed for exactly one op-log delete; consumed via swap.
    gate_armed: AtomicBool,
    /// Fired the instant the gated delete is entered.
    captured: tokio::sync::Notify,
    /// Awaited by the gated delete; the test fires it to let the delete proceed.
    release: tokio::sync::Notify,
}

impl GatedDeleteOplogPut {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            fail_oplog_puts: AtomicBool::new(false),
            gate_armed: AtomicBool::new(true),
            captured: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        }
    }

    fn arm_put_failure(&self) {
        self.fail_oplog_puts.store(true, Ordering::SeqCst);
    }

    fn disarm_put_failure(&self) {
        self.fail_oplog_puts.store(false, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl BlobStore for GatedDeleteOplogPut {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await?;
        if key.contains("/_oplog/") && self.fail_oplog_puts.load(Ordering::SeqCst) {
            return Err(MemError::Storage(
                "op-log put committed but the response was lost (injected)".to_owned(),
            ));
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
        if key.contains("/_oplog/") && self.gate_armed.swap(false, Ordering::SeqCst) {
            self.captured.notify_one();
            self.release.notified().await;
        }
        self.inner.delete(key).await
    }
}

/// C1 regression: `commit_edit` must reclaim the failed append's op object
/// WHILE STILL HOLDING the writer guard, not after dropping it.
/// `read_and_filter` (the `sync` path) takes that same guard and adopts this
/// author's latest VISIBLE op as the cached chain head; a durable-but-"failed"
/// op is a valid, signed, genesis-reachable, newest op of its author — exactly
/// what gets adopted. If the guard is released before the delete, a
/// concurrent sync can win the race, adopt the about-to-be-deleted orphan,
/// and have it vanish out from under its own cached head: every later write
/// of that author then chains onto a hash nothing durable holds, an
/// unbounded, non-self-healing fork strictly worse than the bounded one-op
/// fork this reclaim exists to prevent (see
/// `OpLogStore::reclaim_failed_append`'s doc for the full argument).
///
/// The delete is GATED with a `Notify`, not a sleep, so the test knows
/// exactly when the reclaim path is reached; the one timing-dependent seam —
/// giving the concurrent sync a fair window to reach its terminal (bug) or
/// lock-blocked (fix) state before the gate releases — is the same accepted
/// seam `concurrent_sync_and_write_does_not_fork_chain` already uses for this
/// bug class. Both the immediate `is_finished` check and the final
/// `reconcile` assertion below independently catch a reintroduced defect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_edit_reclaims_the_op_before_releasing_the_writer_guard() -> TestResult {
    let blob = Arc::new(GatedDeleteOplogPut::new());
    let store = Arc::new(store_over(blob.clone(), SOLO_SEED)?);

    let id = store.remember(sample_input()).await?;
    blob.arm_put_failure();

    // The edit's op-log PUT commits then fails; commit_edit's append-failure
    // arm calls reclaim_failed_append, whose delete is gated: it signals
    // `captured`, then parks on `release`.
    let edit_store = Arc::clone(&store);
    let edit_task = tokio::spawn(async move {
        edit_store
            .edit(
                id,
                RememberInput {
                    force: true,
                    ..sample_input()
                },
            )
            .await
    });
    // Bounded, not bare: if the mutation this test guards against is removing
    // the `reclaim_failed_append` call entirely, `captured` never fires and a
    // bare `.await` here would hang this task forever. `cargo test` has no
    // per-test timeout, so an unbounded wait turns "the fix regressed" into a
    // stalled suite blamed on CI rather than a failing test. A generous 5s
    // bound is plenty for in-memory work and turns that mutation into a clean,
    // fast failure instead.
    tokio::time::timeout(std::time::Duration::from_secs(5), blob.captured.notified())
        .await
        .map_err(|_| {
            "commit_edit never reached the reclaim's delete within 5s -- \
             reclaim_failed_append was likely removed from the append-failure arm"
        })?;

    // Race a concurrent sync while the delete is parked. Under the bug (guard
    // dropped before the reclaim) this acquires the writer lock immediately,
    // reads the still-present orphan, and adopts it as the cached head. Under
    // the fix it blocks on the writer lock commit_edit still holds.
    let sync_store = Arc::clone(&store);
    let sync_task = tokio::spawn(async move { sync_store.sync().await });

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        !sync_task.is_finished(),
        "the concurrent sync must still be blocked on the writer guard while \
         the reclaim's delete is in flight; if it already finished, it read \
         the durable-but-doomed op and is about to adopt it as this author's \
         chain head"
    );

    blob.release.notify_one();

    let edit_result = edit_task.await?;
    assert!(
        edit_result.is_err(),
        "the injected op-log put failure must surface as an error"
    );
    sync_task.await??;

    // A further write proves the cached head was never corrupted: it chains
    // cleanly, and a verified read (reconcile) sees no fork. Disarm the
    // injected put failure first — it stays armed since this test only
    // needed the one edit to fail.
    blob.disarm_put_failure();
    store.remember(sample_input()).await?;
    let report = store.reconcile().await?;
    assert!(
        report.quarantined_authors.is_empty(),
        "no fork should have been possible: {:?}",
        report.quarantined_authors
    );
    Ok(())
}

/// A blob store whose `list` can be armed to omit the latest op-log object
/// exactly once — emulating an eventually-consistent backend whose LIST lags a
/// PUT that already committed (and that the writer clock already advanced to).
struct LaggingListBlob {
    inner: MemoryBlobStore,
    drop_latest_oplog: AtomicBool,
}

impl LaggingListBlob {
    fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            drop_latest_oplog: AtomicBool::new(false),
        }
    }
}

#[async_trait::async_trait]
impl BlobStore for LaggingListBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let mut keys = self.inner.list(prefix).await?;
        // Op-log keys sort in logical order, so the greatest key is the latest
        // op; drop it once to model a listing that has not yet caught up.
        if prefix.contains("_oplog")
            && self.drop_latest_oplog.swap(false, Ordering::SeqCst)
            && let Some(latest) = keys.iter().cloned().max()
        {
            keys.retain(|key| *key != latest);
        }
        Ok(keys)
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// Regression: the clock re-seed must be a monotonic merge, never a regression.
/// When a sync's LIST lags and omits this author's own just-appended durable op,
/// re-seeding the head from that stale view would drop it below a durable op and
/// the next mint would re-mint the same `(lamport, prev_op_hash)` — a self-fork.
/// The fix advances the head only when the read CONTAINS the cached head.
#[tokio::test]
async fn stale_listing_does_not_regress_the_writer_clock() -> TestResult {
    let blob = Arc::new(LaggingListBlob::new());
    let store = store_over(blob.clone(), SOLO_SEED)?;

    // Two durable ops: the cached head now points at op2.
    store.remember(sample_input()).await?;
    store.remember(sample_input()).await?;
    let (head_before, tip_before) = {
        let clock = store.writer.lock().await;
        (clock.my_last_hash, clock.lamport_tip)
    };

    // Arm the lag, then sync: read_and_filter reads a view missing op2.
    blob.drop_latest_oplog.store(true, Ordering::SeqCst);
    store.read_and_filter().await?;

    let (head_after, tip_after) = {
        let clock = store.writer.lock().await;
        (clock.my_last_hash, clock.lamport_tip)
    };
    assert_eq!(
        head_after, head_before,
        "a lagging listing must not regress the cached chain head below a durable op"
    );
    assert_eq!(tip_after, tip_before, "the lamport tip must not regress");
    Ok(())
}

#[tokio::test]
async fn sync_converges_two_machines() -> TestResult {
    // Two machines share one bucket (hence one op-log) but keep independent
    // indexes + identities.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let machine_a = store_over(bucket.clone(), SOLO_SEED)?;
    let machine_b = store_over(bucket, [6_u8; 32])?;

    let id = machine_a.remember(sample_input()).await?;
    let query = RecallInput {
        text: "select losing branch".to_string(),
        repo: RepoScope::Repo("thebrain".to_string()),
        k: 5,
        token_budget: None,
    };

    // B learns A's note only by syncing the shared op-log.
    let indexed = machine_b.sync().await?;
    assert_eq!(indexed, 1, "B indexes A's one live note");
    assert!(
        machine_b
            .recall(query.clone())?
            .pointers
            .iter()
            .any(|p| p.note_id == id),
        "B recalls A's note after sync"
    );

    // A forgets the note; the tombstone converges to B on its next sync.
    machine_a.forget(id).await?;
    let after_forget = machine_b.sync().await?;
    assert_eq!(after_forget, 0, "the tombstoned note is no longer live");
    assert!(
        machine_b.recall(query)?.pointers.is_empty(),
        "B drops A's note after the forget converges"
    );
    Ok(())
}

#[tokio::test]
async fn refresh_if_stale_picks_up_a_teammates_note() -> TestResult {
    // The reason the read tools call it: a long session on B does not see A's
    // just-written note until the shared op-log is replayed. `refresh_if_stale`
    // does that automatically once the log has grown, so a recall need not wait
    // for a manual `refresh`.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let machine_a = store_over(bucket.clone(), SOLO_SEED)?;
    let machine_b = store_over(bucket, [6_u8; 32])?;
    let query = RecallInput {
        text: "select losing branch".to_string(),
        repo: RepoScope::Repo("thebrain".to_string()),
        k: 5,
        token_budget: None,
    };

    assert!(
        machine_b.refresh_if_stale().await?,
        "the first probe of a session always syncs",
    );
    assert!(machine_b.recall(query.clone())?.pointers.is_empty());

    // A writes; B's next probe sees the op-log grew and syncs it in.
    let id = machine_a.remember(sample_input()).await?;
    machine_b.reset_auto_refresh_window(); // bypass the wall-clock window in-test
    assert!(
        machine_b.refresh_if_stale().await?,
        "a grown op-log must trigger a sync",
    );
    assert!(
        machine_b
            .recall(query)?
            .pointers
            .iter()
            .any(|p| p.note_id == id),
        "B recalls A's note after the auto-refresh",
    );
    Ok(())
}

#[tokio::test]
async fn an_authors_cold_sync_runs_a_single_pass() -> TestResult {
    // A fresh process holds GENESIS_PREV until its first read adopts the
    // durable head. That adoption is not a concurrent write, but the install
    // stamp used to be taken before it, so every author's first sync
    // discarded a whole pass (op-log read, checkpoint download, rebuild) and
    // ran it again. A reader that never wrote is the one-pass yardstick.
    // Read-only meters, so neither sync writes a checkpoint that would put
    // the other on a different path.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let writer = store_over(bucket.clone(), SOLO_SEED)?;
    writer.remember(sample_input()).await?;
    writer.flush_anchors().await?;

    let reader_meter = Arc::new(InstrumentedBlobStore::read_only(bucket.clone()));
    let reader = store_over(reader_meter.clone(), [6_u8; 32])?;
    reader.sync().await?;
    let author_meter = Arc::new(InstrumentedBlobStore::read_only(bucket));
    let author = store_over(author_meter.clone(), SOLO_SEED)?;
    author.sync().await?;

    let ids = |store: &MemoryStore| -> Result<Vec<NoteId>, MemError> {
        Ok(store
            .list_records()?
            .into_iter()
            .map(|record| record.note_id)
            .collect())
    };
    assert_eq!(
        ids(&author)?,
        ids(&reader)?,
        "one pass must index the same notes"
    );

    assert_eq!(
        (
            author_meter.stats().list.calls,
            author_meter.stats().list_page.calls
        ),
        (
            reader_meter.stats().list.calls,
            reader_meter.stats().list_page.calls
        ),
        "an author's cold sync must not re-run its pass",
    );
    Ok(())
}

/// An eventually-consistent gateway: objects added to `hidden` are durable
/// and readable, but missing from LIST — the lag that made a sync's view
/// omit this author's own acknowledged write.
struct HidingListBlob {
    inner: MemoryBlobStore,
    hidden: Mutex<BTreeSet<String>>,
}

impl HidingListBlob {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryBlobStore::default(),
            hidden: Mutex::new(BTreeSet::new()),
        })
    }

    /// Hide from LIST every op object written since `before` was listed.
    async fn hide_ops_since(&self, before: &[String]) -> Result<(), MemError> {
        let now = self.inner.list(&format!("{TEAM}/_oplog/")).await?;
        let mut hidden = self.hidden.lock().unwrap_or_else(PoisonError::into_inner);
        hidden.extend(now.into_iter().filter(|key| !before.contains(key)));
        Ok(())
    }
}

#[async_trait::async_trait]
impl BlobStore for HidingListBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        self.inner.put(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        self.inner.get(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        let listed = self.inner.list(prefix).await?;
        let hidden = self
            .hidden
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Ok(listed
            .into_iter()
            .filter(|key| !hidden.contains(key))
            .collect())
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        self.inner.delete(key).await
    }
}

/// Op objects currently listed for `TEAM` (what a hide is diffed against).
async fn listed_ops(blob: &HidingListBlob) -> Result<Vec<String>, MemError> {
    blob.inner.list(&format!("{TEAM}/_oplog/")).await
}

#[tokio::test]
async fn a_remember_the_listing_lags_behind_survives_the_sync() -> TestResult {
    let blob = HidingListBlob::new();
    let store = store_over(blob.clone(), SOLO_SEED)?;
    store.remember(sample_input()).await?;
    store.sync().await?;

    let before = listed_ops(&blob).await?;
    let fresh = store.remember(sample_input()).await?;
    blob.hide_ops_since(&before).await?;
    store.sync().await?;

    assert!(
        store.get(fresh).await.is_ok(),
        "an acknowledged remember must stay indexed while the listing lags"
    );
    Ok(())
}

#[tokio::test]
async fn an_edit_the_listing_lags_behind_is_not_rolled_back() -> TestResult {
    let blob = HidingListBlob::new();
    let store = store_over(blob.clone(), SOLO_SEED)?;
    let id = store.remember(sample_input()).await?;
    store.sync().await?;

    let before = listed_ops(&blob).await?;
    let edited = RememberInput {
        summary: "edited just before a lagging listing".to_owned(),
        ..sample_input()
    };
    store.edit(id, edited.clone()).await?;
    blob.hide_ops_since(&before).await?;
    store.sync().await?;

    assert_eq!(
        store.get(id).await?.summary,
        edited.summary,
        "an acknowledged edit must not be rolled back while the listing lags"
    );
    Ok(())
}

#[tokio::test]
async fn a_lagging_sync_writes_no_checkpoint_and_the_next_one_catches_up() -> TestResult {
    let blob = HidingListBlob::new();
    let store = store_over(blob.clone(), SOLO_SEED)?;
    let first = store.remember(sample_input()).await?;
    let before = listed_ops(&blob).await?;
    let hidden = store.remember(sample_input()).await?;
    blob.hide_ops_since(&before).await?;

    store.sync().await?;
    let checkpoints_while_lagging = blob.list(&snapshot_prefix(TEAM)).await?;
    blob.hidden
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    store.sync().await?;

    assert!(
        checkpoints_while_lagging.is_empty(),
        "an incomplete view must not become a checkpoint"
    );
    assert!(!blob.list(&snapshot_prefix(TEAM)).await?.is_empty());
    let fresh = store_over(blob, [6_u8; 32])?;
    fresh.sync().await?;
    assert!(fresh.get(first).await.is_ok() && fresh.get(hidden).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn an_own_forget_and_redact_the_listing_lags_behind_stay_applied() -> TestResult {
    // The widened keep must not bring back what this author removed: the
    // view still lists both notes as live, and only the removal watermark
    // and redaction's absorbing rule keep them out.
    let blob = HidingListBlob::new();
    let store = store_over(blob.clone(), SOLO_SEED)?;
    let forgotten = store.remember(sample_input()).await?;
    let redacted = store.remember(sample_input()).await?;
    store.sync().await?;

    let before = listed_ops(&blob).await?;
    store.forget(forgotten).await?;
    store.redact(redacted).await?;
    blob.hide_ops_since(&before).await?;
    store.sync().await?;

    assert!(
        store.get(forgotten).await.is_err(),
        "forget must stay applied"
    );
    assert!(
        store.get(redacted).await.is_err(),
        "redact must stay applied"
    );
    Ok(())
}

#[tokio::test]
async fn a_quarantined_own_chain_is_not_mistaken_for_listing_lag() -> TestResult {
    // A lost mid-chain op orphans every later op of this author: the head
    // is then missing from every view, for good. That is not lag, so the
    // notes on the orphaned tail must converge away like teammates see
    // them, not be shielded as "unseen" on every sync forever.
    let blob = HidingListBlob::new();
    let store = store_over(blob.clone(), SOLO_SEED)?;
    store.remember(sample_input()).await?;
    let before_lost = listed_ops(&blob).await?;
    store.remember(sample_input()).await?;
    let after_lost = listed_ops(&blob).await?;
    let orphaned = store.remember(sample_input()).await?;
    for lost in after_lost.iter().filter(|key| !before_lost.contains(key)) {
        blob.inner.delete(lost).await?;
    }

    store.sync().await?;
    store.sync().await?;

    assert!(
        store.get(orphaned).await.is_err(),
        "a note on a quarantined own tail must not stay indexed"
    );
    Ok(())
}

#[tokio::test]
async fn a_lagging_sync_still_applies_a_teammates_forget() -> TestResult {
    // The lagging install only shields THIS author's unseen notes; a
    // teammate's note forgotten in the view is removed as usual.
    // The teammate writes AFTER this author's last visible op, so their note
    // sits above `my_view_tip`: only the author filter keeps it prunable.
    let blob = HidingListBlob::new();
    let store = store_over(blob.clone(), SOLO_SEED)?;
    store.remember(sample_input()).await?;
    let teammate = store_over(blob.clone(), [8_u8; 32])?;
    teammate.sync().await?;
    let theirs = teammate.remember(sample_input()).await?;
    store.sync().await?;
    assert!(store.get(theirs).await.is_ok(), "fixture: indexed before");

    teammate.forget(theirs).await?;
    let before = listed_ops(&blob).await?;
    let mine = store.remember(sample_input()).await?;
    blob.hide_ops_since(&before).await?;
    store.sync().await?;

    assert!(store.get(mine).await.is_ok(), "own unseen note kept");
    assert!(
        store.get(theirs).await.is_err(),
        "a teammate's forget in the view must still remove their note"
    );
    Ok(())
}

#[tokio::test]
async fn non_member_ops_do_not_converge() -> TestResult {
    // Two distinct authors share one bucket (hence one op-log).
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let outsider = store_over(bucket.clone(), [6_u8; 32])?;

    // The founder publishes a manifest naming only themselves as a member.
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    let member_note = founder.remember(sample_input()).await?;
    // The non-member writes a perfectly well-formed, signed op into the
    // SAME bucket — read_all accepts it (its signature + chain are valid),
    // so only the membership filter can keep it out of converged state.
    let outsider_note = outsider
        .remember(RememberInput {
            force: true,
            repo: RepoScope::Global,
            ..sample_input()
        })
        .await?;

    // Sync replays the shared op-log THROUGH the membership filter and
    // rebuilds the index from the converged result.
    founder.sync().await?;
    assert!(
        founder.index.locate(member_note)?.is_some(),
        "a member's note converges into the index"
    );
    assert!(
        founder.index.locate(outsider_note)?.is_none(),
        "a non-member's note is filtered out before convergence"
    );
    Ok(())
}

#[tokio::test]
async fn sync_prunes_removed_member_note_without_rebuild() -> TestResult {
    // Two authors share one bucket; the founder holds a long-lived (warm)
    // index across both syncs — there is no fresh `InMemoryIndex` rebuild.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let alice = store_over(bucket.clone(), [6_u8; 32])?;

    // The founder opens the team to {F, A}; A remembers a note. After the
    // founder syncs, the warm index holds A's note.
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            alice.author.clone(),
        ]))
        .await?;
    let alice_note = alice.remember(sample_input()).await?;
    founder.sync().await?;
    assert!(
        founder.index.locate(alice_note)?.is_some(),
        "F sees A's note while A is a member"
    );

    // The founder removes A, then re-syncs the SAME store. Authoritative sync
    // must prune A's now-non-member note from the warm index — the regression
    // the old incremental sync could only fix with a cold rebuild.
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder.sync().await?;
    assert!(
        founder.index.locate(alice_note)?.is_none(),
        "a removed member's note is pruned from the warm index on resync, no rebuild"
    );
    Ok(())
}

#[tokio::test]
async fn sync_reverts_a_removed_members_edit_on_a_still_live_note() -> TestResult {
    // Founder remembers a note; Alice edits it to a higher version; founder
    // removes Alice. Converge reverts to the founder's original, which is
    // OLDER than the indexed Alice version. `is_stale_rollback` would keep
    // Alice's text in a warm index; the authoritative install must not.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let alice = store_over(bucket.clone(), [6_u8; 32])?;

    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            alice.author.clone(),
        ]))
        .await?;

    let id = founder
        .remember(RememberInput {
            force: true,
            note_type: NoteType::Gotcha,
            repo: RepoScope::Repo("thebrain".to_string()),
            tags: BTreeSet::new(),
            summary: "founder original lamport clock note".to_string(),
            body: "the body the founder wrote".to_string(),
        })
        .await?;
    alice.sync().await?;
    alice
        .edit(
            id,
            RememberInput {
                force: true,
                note_type: NoteType::Gotcha,
                repo: RepoScope::Repo("thebrain".to_string()),
                tags: BTreeSet::new(),
                summary: "alice hijacked this still-live note".to_string(),
                body: "alice's replacement body".to_string(),
            },
        )
        .await?;
    founder.sync().await?;
    let after_alice = indexed_summary(&founder, id)?;
    assert_eq!(
        after_alice, "alice hijacked this still-live note",
        "warm index holds alice's higher version while she is a member"
    );

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder.sync().await?;
    let after_remove = indexed_summary(&founder, id)?;
    assert_eq!(
        after_remove, "founder original lamport clock note",
        "authoritative sync must revert a removed member's edit on a still-live note"
    );
    Ok(())
}

#[tokio::test]
async fn a_stale_full_rebuild_does_not_roll_back_a_committed_edit() -> TestResult {
    // Direct `replay_full` is monotonic: a view captured before an edit must
    // not clobber the committed version (the commit_edit CAS race).
    let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let store = store_over(blob, SOLO_SEED)?;
    let id = store.remember(sample_input()).await?;
    let (stale_view, stale_tip) = store.read_and_filter().await?;
    store
        .edit(
            id,
            RememberInput {
                force: true,
                note_type: NoteType::Gotcha,
                repo: RepoScope::Repo("thebrain".to_string()),
                tags: BTreeSet::from(["async".to_string(), "tokio".to_string()]),
                summary: "edited after the stale view was captured".to_string(),
                body: sample_input().body,
            },
        )
        .await?;
    store.replay_full(stale_view, stale_tip).await?;
    assert_eq!(
        indexed_summary(&store, id)?,
        "edited after the stale view was captured",
        "a stale monotonic rebuild must not roll back a committed edit"
    );
    Ok(())
}

#[tokio::test]
async fn sync_survives_non_founder_higher_version_manifest() -> TestResult {
    // The DoS fix (I1b): a planted, validly-signed higher-version manifest by
    // a non-founder must not break a member's sync.
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(bucket.clone(), SOLO_SEED)?;
    let member_note = founder.remember(sample_input()).await?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    // An attacker self-signs a v1 manifest naming themselves founder and plants
    // it in the shared bucket. Pre-fix this made `load_manifest` ERROR, which
    // propagated through `sync` and broke EVERYONE.
    let attacker = Sr25519Signer::from_seed_with_prefix(&[9_u8; 32], NetworkPrefix::HIPPIUS)?;
    let v1 = TeamManifest::create_signed(&attacker, TEAM.to_owned(), BTreeSet::new(), 1);
    publish_manifest(bucket.as_ref(), &v1).await?;

    // Sync still succeeds (availability) and the genuine founder's note still
    // converges (the seizure is ignored, not honored).
    founder.sync().await?;
    assert!(
        founder.index.locate(member_note)?.is_some(),
        "the genuine founder's note survives a planted non-founder manifest"
    );
    Ok(())
}

/// A founder and one member on a published manifest, with one of the
/// founder's notes forgotten and another redacted by the member.
async fn member_hides_two_founder_notes(
    bucket: &Arc<dyn BlobStore>,
) -> Result<(MemoryStore, MemoryStore, NoteId, NoteId), Box<dyn std::error::Error>> {
    let founder = store_over(Arc::clone(bucket), SOLO_SEED)?;
    let member = store_over(Arc::clone(bucket), OTHER_SEED)?;
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            member.author.clone(),
        ]))
        .await?;
    let forgotten = founder.remember(numbered_input(1)).await?;
    let redacted = founder.remember(numbered_input(2)).await?;
    member.sync().await?;
    member.forget(forgotten).await?;
    member.redact(redacted).await?;
    founder.sync().await?;
    Ok((founder, member, forgotten, redacted))
}

/// The hash of `author`'s newest verified op.
async fn chain_tip_of(store: &MemoryStore, author: &Ss58) -> Result<Blake3Hash, MemError> {
    store
        .oplog
        .read_all(TEAM)
        .await?
        .iter()
        .rfind(|op| op.author == *author)
        .map(Op::hash)
        .ok_or_else(|| MemError::Malformed("the author has no op".to_owned()))
}

/// Append `kind` for `id` signed by `store`, as a client that skips the
/// scrub `redact` runs would.
async fn append_lifecycle_op(store: &MemoryStore, id: NoteId, kind: OpKind) -> TestResult {
    let located = store.index.locate(id)?.ok_or("the note is indexed")?;
    store
        .mint_and_append(
            Ulid::new(),
            kind,
            OpTarget {
                note_id: id,
                object_key: located.object_key,
                cid: located.cid,
                key_epoch: located.key_epoch,
            },
        )
        .await?;
    Ok(())
}

/// Whether any ciphertext version of `id` is left in `bucket`.
async fn has_ciphertext(bucket: &Arc<dyn BlobStore>, id: NoteId) -> Result<bool, MemError> {
    let segment = format!("/{id}/");
    Ok(bucket
        .list(&format!("{TEAM}/"))
        .await?
        .iter()
        .any(|key| key.contains(&segment) && !key.contains("/_")))
}

/// Delete every ciphertext version of `id` from `bucket`, as a removed
/// member who still holds bucket write can.
async fn delete_ciphertext(bucket: &Arc<dyn BlobStore>, id: NoteId) -> TestResult {
    let segment = format!("/{id}/");
    for key in bucket.list(&format!("{TEAM}/")).await? {
        if key.contains(&segment) && !key.contains("/_") {
            bucket.delete(&key).await?;
        }
    }
    Ok(())
}

/// The note ids of `plan`.
fn planned(plan: &[LifecycleCarry]) -> BTreeSet<NoteId> {
    plan.iter().map(|entry| entry.note_id).collect()
}

#[tokio::test]
async fn removing_a_member_brings_back_what_they_hid_unless_carried_forward() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member, forgotten, redacted) = member_hides_two_founder_notes(&bucket).await?;
    let departing = BTreeSet::from([member.author.clone()]);
    let member_tip = chain_tip_of(&founder, &member.author).await?;

    let plan: BTreeMap<NoteId, LifecycleCarry> = founder
        .lifecycle_before_removal(&departing)
        .await?
        .into_iter()
        .map(|entry| (entry.note_id, entry))
        .collect();
    assert_eq!(
        plan.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([forgotten, redacted]),
        "both hidden notes depend on the departing member's ops alone"
    );
    let redaction = plan.get(&redacted).ok_or("planned")?;
    assert_eq!(redaction.kind, OpKind::Redact);
    assert_eq!(redaction.origin_author, member.author);
    assert_eq!(redaction.origin_op, member_tip, "names the op it re-issues");
    assert!(
        !redaction.ciphertext_present,
        "the member's own redact scrubbed"
    );
    assert_eq!(
        redaction.summary, None,
        "a redacted note's text is not shown"
    );
    let forget = plan.get(&forgotten).ok_or("planned")?;
    assert_eq!(forget.kind, OpKind::Forget);
    assert_eq!(
        forget.summary.as_deref(),
        Some(numbered_input(1).summary.as_str()),
        "the plan shows what a forgotten note would come back as"
    );

    let both = BTreeSet::from([forgotten, redacted]);
    let outcome = founder
        .carry_lifecycle_before_removal(&departing, &both)
        .await?;
    assert_eq!(outcome.carried.len(), 2);
    assert!(outcome.failed.is_empty() && outcome.no_longer_planned.is_empty());
    let again = founder
        .carry_lifecycle_before_removal(&departing, &both)
        .await?;
    assert!(again.carried.is_empty(), "a second carry appends nothing");
    assert_eq!(
        again.no_longer_planned.len(),
        2,
        "and says the notes no longer need it"
    );

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    let fresh = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    fresh.sync().await?;
    assert!(
        fresh.index.locate(forgotten)?.is_none(),
        "the forgotten note stays forgotten after the removal"
    );
    assert!(
        fresh.index.locate(redacted)?.is_none(),
        "the redacted note stays out of the index after the removal"
    );
    assert!(fresh.history(redacted).await?.redacted);

    let after = founder.lifecycle_before_removal(&departing).await;
    assert!(
        matches!(after, Err(MemError::Malformed(_))),
        "once removed, the before-removal path refuses: got {after:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_carry_before_removal_takes_only_the_named_notes() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member, forgotten, redacted) = member_hides_two_founder_notes(&bucket).await?;
    let departing = BTreeSet::from([member.author.clone()]);
    let outcome = founder
        .carry_lifecycle_before_removal(&departing, &BTreeSet::from([redacted]))
        .await?;
    assert_eq!(planned(&outcome.carried), BTreeSet::from([redacted]));

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder.sync().await?;
    assert!(
        founder.index.locate(forgotten)?.is_some(),
        "the note left out of the carry comes back"
    );
    assert!(founder.index.locate(redacted)?.is_none());
    Ok(())
}

#[tokio::test]
async fn a_member_removed_before_the_carry_is_repaired_on_request() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member, forgotten, redacted) = member_hides_two_founder_notes(&bucket).await?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder.sync().await?;
    assert!(
        founder.index.locate(forgotten)?.is_some(),
        "without a carry the removal resurrects the forgotten note"
    );

    let plan = founder.lifecycle_repair_plan(&member.author).await?;
    assert_eq!(planned(&plan), BTreeSet::from([forgotten, redacted]));
    let outcome = founder
        .carry_lifecycle_repair(&member.author, &BTreeSet::from([forgotten, redacted]))
        .await?;
    assert_eq!(outcome.carried.len(), 2);
    assert!(outcome.failed.is_empty());
    founder.sync().await?;
    assert!(founder.index.locate(forgotten)?.is_none());
    assert!(founder.index.locate(redacted)?.is_none());
    assert!(founder.history(redacted).await?.redacted);
    assert!(
        founder
            .lifecycle_repair_plan(&member.author)
            .await?
            .is_empty(),
        "repairing twice carries nothing new"
    );
    Ok(())
}

#[tokio::test]
async fn a_repair_never_carries_a_note_nobody_named() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member, forgotten, _) = member_hides_two_founder_notes(&bucket).await?;
    let later_forgotten = founder.remember(numbered_input(3)).await?;
    let later_redacted = founder.remember(numbered_input(4)).await?;
    member.sync().await?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    // Removed, the member keeps their key and bucket access, and appends.
    append_lifecycle_op(&member, later_forgotten, OpKind::Forget).await?;
    append_lifecycle_op(&member, later_redacted, OpKind::Redact).await?;

    let plan = planned(&founder.lifecycle_repair_plan(&member.author).await?);
    assert!(
        plan.contains(&later_forgotten) && plan.contains(&later_redacted),
        "ops appended after the removal are indistinguishable, so they are listed: {plan:?}"
    );
    let nothing = founder
        .carry_lifecycle_repair(&member.author, &BTreeSet::new())
        .await?;
    assert!(nothing.carried.is_empty(), "no note named, nothing carried");
    let outcome = founder
        .carry_lifecycle_repair(&member.author, &BTreeSet::from([forgotten]))
        .await?;
    assert_eq!(planned(&outcome.carried), BTreeSet::from([forgotten]));
    founder.sync().await?;
    assert!(
        founder.index.locate(later_forgotten)?.is_some()
            && founder.index.locate(later_redacted)?.is_some(),
        "nothing the caller did not name is carried"
    );
    assert!(has_ciphertext(&bucket, later_redacted).await?);

    let outside = founder.remember(numbered_input(5)).await?;
    let refused = founder
        .carry_lifecycle_repair(&member.author, &BTreeSet::from([later_forgotten, outside]))
        .await;
    assert!(
        matches!(&refused, Err(MemError::Malformed(msg)) if msg.contains("not in the plan")),
        "got {refused:?}"
    );
    founder.sync().await?;
    assert!(
        founder.index.locate(later_forgotten)?.is_some(),
        "a refused selection carries none of it"
    );
    Ok(())
}

#[tokio::test]
async fn a_note_named_for_repair_outside_an_empty_plan_is_refused() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let member = store_over(Arc::clone(&bucket), OTHER_SEED)?;
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            member.author.clone(),
        ]))
        .await?;
    let id = founder.remember(numbered_input(1)).await?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    assert!(
        founder
            .lifecycle_repair_plan(&member.author)
            .await?
            .is_empty()
    );
    let refused = founder
        .carry_lifecycle_repair(&member.author, &BTreeSet::from([id]))
        .await;
    assert!(
        matches!(&refused, Err(MemError::Malformed(msg)) if msg.contains("not in the plan")),
        "got {refused:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_named_redaction_scrubs_the_ciphertext_left_in_the_bucket() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let member = store_over(Arc::clone(&bucket), OTHER_SEED)?;
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            member.author.clone(),
        ]))
        .await?;
    let id = founder.remember(numbered_input(1)).await?;
    member.sync().await?;
    // A client that skips the scrub: the hide is durable, the bytes stay.
    append_lifecycle_op(&member, id, OpKind::Redact).await?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;

    let plan = founder.lifecycle_repair_plan(&member.author).await?;
    let entry = plan.first().ok_or("the redaction is planned")?;
    assert!(entry.ciphertext_present);
    founder
        .carry_lifecycle_repair(&member.author, &BTreeSet::new())
        .await?;
    assert!(
        has_ciphertext(&bucket, id).await?,
        "nothing is scrubbed without naming the note"
    );

    founder
        .carry_lifecycle_repair(&member.author, &BTreeSet::from([id]))
        .await?;
    assert!(
        !has_ciphertext(&bucket, id).await?,
        "naming the note is the decision"
    );
    founder.sync().await?;
    assert!(founder.index.locate(id)?.is_none());
    Ok(())
}

#[tokio::test]
async fn a_key_never_listed_or_still_listed_is_refused() -> TestResult {
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let (founder, member, _, _) = member_hides_two_founder_notes(&bucket).await?;
    let stranger = store_over(Arc::clone(&bucket), [11_u8; 32])?;
    let never = founder.lifecycle_repair_plan(&stranger.author).await;
    assert!(
        matches!(&never, Err(MemError::Malformed(msg)) if msg.contains("current founder key")),
        "got {never:?}"
    );
    let not_member = founder
        .lifecycle_before_removal(&BTreeSet::from([stranger.author.clone()]))
        .await;
    assert!(matches!(not_member, Err(MemError::Malformed(_))));
    let still = founder.lifecycle_repair_plan(&member.author).await;
    assert!(
        matches!(&still, Err(MemError::Malformed(msg)) if msg.contains("still a member")),
        "got {still:?}"
    );
    let own = member
        .carry_lifecycle_before_removal(&BTreeSet::from([member.author.clone()]), &BTreeSet::new())
        .await;
    assert!(matches!(own, Err(MemError::Malformed(_))), "got {own:?}");
    Ok(())
}

#[tokio::test]
async fn a_removed_member_cannot_erase_a_note_by_deleting_its_blobs_and_redacting_it() -> TestResult
{
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let member = store_over(Arc::clone(&bucket), OTHER_SEED)?;
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            member.author.clone(),
        ]))
        .await?;
    let id = founder.remember(numbered_input(1)).await?;

    // An honest machine syncs and caches the note.
    let cache_dir = tempfile::tempdir()?;
    let caching = || -> Arc<dyn BlobStore> {
        Arc::new(CachingBlobStore::new(
            Arc::clone(&bucket),
            cache_dir.path().to_path_buf(),
            SecretKey::from_bytes(TEST_KEY),
        ))
    };
    let reader_blob = caching();
    let reader = store_over(Arc::clone(&reader_blob), READER_SEED)?;
    reader.sync().await?;
    let version = reader
        .index
        .locate(id)?
        .ok_or("indexed on the reader")?
        .object_key;

    // The member is removed, then deletes the note's blobs and signs a
    // `Redact` with the key they still hold.
    member.sync().await?;
    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    delete_ciphertext(&bucket, id).await?;
    append_lifecycle_op(&member, id, OpKind::Redact).await?;
    assert!(!has_ciphertext(&bucket, id).await?);

    reader.sync().await?;
    assert!(
        reader.index.locate(id)?.is_some(),
        "the honest machine keeps the note in its index"
    );
    assert!(
        reader_blob.get(&version).await.is_ok(),
        "and keeps its cached copy"
    );
    let cold = store_over(caching(), READER_SEED)?;
    cold.sync().await?;
    assert!(
        cold.index.locate(id)?.is_some(),
        "a new process on that machine still has the note"
    );
    assert_eq!(cold.get(id).await?.summary, numbered_input(1).summary);
    Ok(())
}

#[tokio::test]
async fn a_redaction_purges_a_version_written_by_a_member_since_removed() -> TestResult {
    // The purge used to walk only the member view, so the version a removed
    // member wrote, cached here while it was the winner, outlived the
    // redaction on this machine's disk.
    let shared: Arc<MemoryBlobStore> = Arc::new(MemoryBlobStore::default());
    let bucket = shared.clone() as Arc<dyn BlobStore>;
    let founder = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let member = store_over(Arc::clone(&bucket), OTHER_SEED)?;
    founder
        .publish_membership(BTreeSet::from([
            founder.author.clone(),
            member.author.clone(),
        ]))
        .await?;
    let id = founder.remember(sample_input()).await?;
    member.sync().await?;
    member.edit(id, numbered_input(7)).await?;
    let members_version = member
        .index
        .locate(id)?
        .ok_or("the member's edit is indexed")?
        .object_key;

    let cache_dir = tempfile::tempdir()?;
    let reader_blob: Arc<dyn BlobStore> = Arc::new(CachingBlobStore::new(
        Arc::clone(&bucket),
        cache_dir.path().to_path_buf(),
        SecretKey::from_bytes(TEST_KEY),
    ));
    let reader = store_over(Arc::clone(&reader_blob), READER_SEED)?;
    reader.sync().await?;
    assert!(
        reader_blob.get(&members_version).await.is_ok(),
        "the reader decoded, and so cached, the member's version"
    );

    founder
        .publish_membership(BTreeSet::from([founder.author.clone()]))
        .await?;
    founder.sync().await?;
    founder.redact(id).await?;

    reader.sync().await?;
    assert!(
        matches!(
            reader_blob.get(&members_version).await,
            Err(MemError::NotFound { .. })
        ),
        "the removed member's version must not survive in the reader's cache"
    );
    Ok(())
}

#[tokio::test]
async fn unsynced_founder_carrying_forget_outranks_staying_members_high_lamport_note() -> TestResult
{
    let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
    let founder_setup = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let staying = store_over(Arc::clone(&bucket), [19_u8; 32])?;
    let departing = store_over(Arc::clone(&bucket), [21_u8; 32])?;
    founder_setup
        .publish_membership(BTreeSet::from([
            founder_setup.author.clone(),
            staying.author.clone(),
            departing.author.clone(),
        ]))
        .await?;

    // Staying member advances the team Lamport clock far ahead of the founder.
    for i in 0..10 {
        let mut input = sample_input();
        input.summary = format!("filler {i}");
        staying.remember(input).await?;
    }
    let mut target_input = sample_input();
    target_input.summary = "staying member note at high lamport".to_owned();
    let target = staying.remember(target_input).await?;
    departing.sync().await?;
    departing.forget(target).await?;

    // Fresh, UNSYNCED founder store (as in CLI `remove --carry-lifecycle`).
    let unsynced_founder = store_over(Arc::clone(&bucket), SOLO_SEED)?;
    let departing_set = BTreeSet::from([departing.author.clone()]);
    let outcome = unsynced_founder
        .carry_lifecycle_before_removal(&departing_set, &BTreeSet::from([target]))
        .await?;
    assert_eq!(planned(&outcome.carried), BTreeSet::from([target]));
    assert!(outcome.failed.is_empty());

    unsynced_founder
        .publish_membership(BTreeSet::from([
            unsynced_founder.author.clone(),
            staying.author.clone(),
        ]))
        .await?;

    let fresh_reader = store_over(Arc::clone(&bucket), READER_SEED)?;
    fresh_reader.sync().await?;
    assert!(
        fresh_reader.index.locate(target)?.is_none(),
        "carried forget from an unsynced founder must outrank the staying member's content op"
    );
    Ok(())
}
