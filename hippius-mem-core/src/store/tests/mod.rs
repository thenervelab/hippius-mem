#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test, not a crash to avoid"
)]

mod anchoring;
mod checkpoints;
mod confirmed_roster;
mod crud;
mod edits;
mod gc;
mod key_commitments;
mod lamport_bounds;
mod membership;
mod rotation;
mod serialization;
mod sync;
mod taste_authority;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use proptest::prelude::*;

use crate::NetworkPrefix;
use crate::WriterLock;
use crate::audit::{
    AnchorReceipt, AnchorRecord, AnchorRef, AuditAnchor, BatchMeta, NoopAnchor, RecordingAnchor,
    merkle_root, read_anchor_records, verify_proof,
};
use crate::crypto::{SecretKey, content_hash, open, seal};
use crate::domain::{Blake3Hash, Note, NoteId, NoteType, RepoScope, Scope, Timestamp};
use crate::error::{IntegrityFailure, MemError};
use crate::identity::{ManifestMarker, MemberKey, TeamManifest, load_manifest, publish_manifest};
use crate::index::{
    Embedder, HashEmbedder, InMemoryIndex, IndexRecord, Located, MemoryIndex, Query, SearchResult,
};
use crate::objkey::object_key;
use crate::oplog::{
    AuthorTip, LinkRel, NotePointer, Op, OpKind, OpLogStore, SharedTip, Signature, Signer,
    Sr25519Signer, TypedLink, VerifyingKey, converge,
};
use crate::store::InstrumentedBlobStore;
use crate::store::anchoring::anchor_proof_for;
use crate::store::checkpoint_cache::{CheckpointCache, Persist};
use crate::store::crud::{
    DEDUP_THRESHOLD, EDIT_SYNC_ATTEMPTS, MAX_BODY_CHARS, MAX_SUMMARY_CHARS, MAX_TAG_CHARS,
    MAX_TAGS, bound_index_fields, current_millis, validate_body, validate_summary, validate_tags,
    within_index_bounds,
};
use crate::store::keycheck::{self, PublishedCheck, WriteMode, key_check_key, read_key_check};
use crate::store::membership::KEY_PROBE_NOTES;
use crate::store::snapshot::{
    FetchedSnapshot, load_latest_snapshot, open_record, save_snapshot, snapshot_prefix,
};
use crate::store::sync::{IncrementalOutcome, IndexApply, OwnWriteStamp, drop_redacted};
use crate::store::{
    BlobStore, CachingBlobStore, CreateOnly, CreateOutcome, Degradation, KeyCheckPublished,
    KeyProbe, MemoryBlobStore, MemoryStore, NoteHistory, OpKindLabel, OpTarget, PublishKeyCheck,
    RecallInput, RememberInput, TeamKeyCheck, breaks_a_line, newest_lamport,
    recorded_committed_op_id, tip_without_op_id,
};
use crate::ulid::Ulid;

use self::anchoring::PeakGetsBlob;
use self::crud::recall_for;
use self::membership::garble_manifest;
use self::rotation::{WRONG_KEY, YieldingBlob, note_blob_count, op_count, store_with_team_key};
use self::serialization::{OTHER_SEED, READER_SEED, numbered_input, writer_lock_in_temp};
use self::sync::NoteGetCountingBlob;

/// A founder-signed manifest of `members` at `version` that carries the
/// encryption-key commitments and the `/v2` retire marker of the manifest
/// stored at `prev_version` (WS-C): what a genuine successor built by this
/// release looks like, so a test's hand-made rival or conflict still chains
/// (a successor dropping them is refused as a rollback).
pub(super) async fn successor_carrying(
    blob: &dyn BlobStore,
    team: &str,
    prev_version: u64,
    signer: &dyn crate::oplog::Signer,
    members: BTreeSet<crate::Ss58>,
    version: u64,
    recovery_key: Option<crate::oplog::VerifyingKey>,
) -> Result<TeamManifest, MemError> {
    let prev: TeamManifest = serde_json::from_slice(
        &blob
            .get(&crate::identity::manifest_key(team, prev_version))
            .await?,
    )?;
    Ok(TeamManifest::create_signed_hybrid(
        signer,
        team.to_owned(),
        members,
        version,
        recovery_key,
        prev.pq_fields(),
    ))
}

/// Threshold for store helpers that do not exercise anchoring: large enough
/// that no single/double-write test ever reaches it, so anchoring stays inert.
pub(super) const NO_ANCHOR_THRESHOLD: usize = usize::MAX;

/// A [`BlobStore`] that can be armed to fail op-log `put`s — drives the
/// failed-append path so a test can prove a failed append never advances the
/// clock or corrupts the chain (C1a). Only puts whose key is under `_oplog/`
/// are gated, and only while armed; everything else delegates to a real
/// in-memory store.
pub(super) struct OplogPutFailingBlob {
    inner: MemoryBlobStore,
    fail_oplog_puts: AtomicBool,
}

impl OplogPutFailingBlob {
    pub(super) fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            fail_oplog_puts: AtomicBool::new(false),
        }
    }

    /// Make the next (and subsequent) op-log `put`s fail until disarmed.
    pub(super) fn arm(&self) {
        self.fail_oplog_puts.store(true, Ordering::SeqCst);
    }

    /// Let op-log `put`s succeed again.
    pub(super) fn disarm(&self) {
        self.fail_oplog_puts.store(false, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl BlobStore for OplogPutFailingBlob {
    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        self.inner.put_if_absent(key, bytes).await
    }

    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        if key.contains("/_oplog/") && self.fail_oplog_puts.load(Ordering::SeqCst) {
            return Err(MemError::Storage("op-log put failed (injected)".to_owned()));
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

/// A [`BlobStore`] whose op-log `put` COMMITS and then reports failure — the
/// gateway window where the object lands but the response is lost. This
/// differs from [`OplogPutFailingBlob`] in exactly that one respect: that
/// fake fails BEFORE writing through, which models a pre-commit failure and
/// leaves nothing durable (the case that was never broken). Only the
/// commit-then-fail shape here produces the durable orphan that forks an
/// honest author's chain — the defect `reclaim_failed_append` closes.
///
/// `fail_oplog_deletes` is a second, independent fault the reclaim path
/// itself can hit: with it set, the `reclaim_failed_append` call the failed
/// `put` above triggers ALSO fails, so a test can prove that failure never
/// masks the original append error the caller sees.
pub(super) struct DurableThenFailingOplogPut {
    inner: MemoryBlobStore,
    fail_oplog_puts: AtomicBool,
    fail_oplog_deletes: AtomicBool,
}

impl DurableThenFailingOplogPut {
    pub(super) fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            fail_oplog_puts: AtomicBool::new(false),
            fail_oplog_deletes: AtomicBool::new(false),
        }
    }

    /// Make the next (and subsequent) op-log `put`s commit, then fail.
    pub(super) fn arm(&self) {
        self.fail_oplog_puts.store(true, Ordering::SeqCst);
    }

    /// Let op-log `put`s succeed (and report success) again.
    pub(super) fn disarm(&self) {
        self.fail_oplog_puts.store(false, Ordering::SeqCst);
    }

    /// Make op-log `delete`s fail too (permanently — no disarm needed by any
    /// current caller). Used together with `arm` to model a failed append
    /// whose reclaim ALSO fails.
    fn also_fail_deletes(&self) {
        self.fail_oplog_deletes.store(true, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl BlobStore for DurableThenFailingOplogPut {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        // Forward to the inner store FIRST so the object is durable, then
        // report the injected failure — the opposite order from
        // `OplogPutFailingBlob`, and the whole point of this fake.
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
        if key.contains("/_oplog/") && self.fail_oplog_deletes.load(Ordering::SeqCst) {
            return Err(MemError::Storage(
                "op-log delete failed (injected)".to_owned(),
            ));
        }
        self.inner.delete(key).await
    }
}

/// A [`BlobStore`] that captures every payload handed to `put` before
/// forwarding it to a real in-memory backend. It exists to pin the
/// encryption boundary: the store must hand this layer sealed ciphertext
/// only, so a test can assert no recorded payload carries a plaintext
/// sentinel.
///
/// `puts` is behind a [`Mutex`] because [`BlobStore`] methods take `&self`
/// and the trait is `Send + Sync` (the recorder is shared as
/// `Arc<dyn BlobStore>`); the guard is dropped before the inner `.await`, so
/// the put future stays `Send` (see exemplar `concurrency/mutex_guard_no_await`).
pub(super) struct RecordingBlobStore {
    inner: MemoryBlobStore,
    puts: Mutex<Vec<Vec<u8>>>,
}

impl RecordingBlobStore {
    pub(super) fn new() -> Self {
        Self {
            inner: MemoryBlobStore::default(),
            puts: Mutex::new(Vec::new()),
        }
    }

    /// Snapshot of every payload seen by `put`, in call order. Poison
    /// (a panic while another holder had the lock) surfaces as a storage
    /// error rather than an `unwrap`, keeping the test lint-clean.
    pub(super) fn recorded_puts(&self) -> Result<Vec<Vec<u8>>, MemError> {
        Ok(self
            .puts
            .lock()
            .map_err(|_| MemError::Storage("recorder mutex poisoned".to_owned()))?
            .clone())
    }
}

#[async_trait::async_trait]
impl BlobStore for RecordingBlobStore {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        // Record BEFORE forwarding so the assertion sees exactly the bytes
        // the store chose to persist, independent of the inner outcome. The
        // guard drops at the `;`, before the `.await` below.
        self.puts
            .lock()
            .map_err(|_| MemError::Storage("recorder mutex poisoned".to_owned()))?
            .push(bytes.clone());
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

/// An [`AuditAnchor`] whose `anchor` always fails — drives the retain-on-failure
/// path so a test can prove a failed anchor never loses the pending leaves.
pub(super) struct FailingAnchor;

#[async_trait::async_trait]
impl AuditAnchor for FailingAnchor {
    async fn anchor(&self, _root: Blake3Hash, _meta: BatchMeta) -> Result<AnchorReceipt, MemError> {
        Err(MemError::Storage("anchor sink unavailable".to_owned()))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

pub(super) type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(super) const TEST_KEY: [u8; 32] = [7_u8; 32];
/// A distinct epoch-1 key, so a note sealed under it cannot accidentally open
/// under the epoch-0 [`TEST_KEY`] and mask an epoch-selection bug.
pub(super) const EPOCH1_KEY: [u8; 32] = [8_u8; 32];
pub(super) const TEAM: &str = "team";
/// The default signing seed for single-machine tests; the author SS58 is
/// derived from it inside [`MemoryStore::new`].
pub(super) const SOLO_SEED: [u8; 32] = [5_u8; 32];
// A distinctive phrase that lives only in the note body, so the
// ciphertext-leakage test can search the at-rest bytes for it.
pub(super) const BODY_MARKER: &str = "half-read frame is lost";

/// Build a store over `blob` (the op-log shares the same backend) with an
/// explicit `anchor` + `threshold`, signing from `seed`. The author identity is
/// derived from the seed inside [`MemoryStore::new`], so a distinct `seed` is a
/// distinct author — there is no separate, mismatchable address to supply.
pub(super) fn store_with(
    blob: Arc<dyn BlobStore>,
    seed: [u8; 32],
    anchor: Arc<dyn AuditAnchor>,
    anchor_threshold: usize,
) -> Result<MemoryStore, MemError> {
    let signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
        &seed,
        NetworkPrefix::HIPPIUS,
    )?);
    let oplog = OpLogStore::new(blob.clone());
    let index = Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default())));
    Ok(MemoryStore::new(
        blob,
        index,
        oplog,
        anchor,
        signer,
        BTreeMap::from([(0, SecretKey::from_bytes(TEST_KEY))]),
        0,
        TEAM.to_string(),
        anchor_threshold,
    ))
}

pub(super) fn store_over(
    blob: Arc<dyn BlobStore>,
    seed: [u8; 32],
) -> Result<MemoryStore, MemError> {
    store_with(blob, seed, Arc::new(NoopAnchor), NO_ANCHOR_THRESHOLD)
}

pub(super) fn store_with_embedder(
    blob: Arc<dyn BlobStore>,
    seed: [u8; 32],
    embedder: Arc<dyn Embedder>,
) -> Result<MemoryStore, MemError> {
    let signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
        &seed,
        NetworkPrefix::HIPPIUS,
    )?);
    let oplog = OpLogStore::new(blob.clone());
    let index = Arc::new(InMemoryIndex::new(embedder));
    Ok(MemoryStore::new(
        blob,
        index,
        oplog,
        Arc::new(NoopAnchor),
        signer,
        BTreeMap::from([(0, SecretKey::from_bytes(TEST_KEY))]),
        0,
        TEAM.to_string(),
        NO_ANCHOR_THRESHOLD,
    ))
}

/// Counts texts passed to [`Embedder::embed`] so a test can prove a snapshot
/// restore skipped the model.
pub(super) struct CountingEmbedder {
    inner: HashEmbedder,
    texts: AtomicUsize,
}

impl CountingEmbedder {
    pub(super) fn new() -> Self {
        Self {
            inner: HashEmbedder::default(),
            texts: AtomicUsize::new(0),
        }
    }

    fn texts(&self) -> usize {
        self.texts.load(Ordering::SeqCst)
    }
}

impl Embedder for CountingEmbedder {
    fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
        self.texts.fetch_add(texts.len(), Ordering::SeqCst);
        self.inner.embed(texts)
    }

    fn dim(&self) -> usize {
        self.inner.dim()
    }

    // Runs the semantic leg, as a model does: an index keeps no vector of an
    // embedder that does not, so a test of vector reuse needs one that does.
    fn vector_space(&self) -> String {
        self.inner.vector_space()
    }
}

/// Like [`store_over`] but with an explicit key-ring and active epoch, so a
/// test can model a member who genuinely LACKS an epoch (the default
/// `store_over` always seeds epoch 0 with [`TEST_KEY`]).
pub(super) fn store_with_ring(
    blob: Arc<dyn BlobStore>,
    seed: [u8; 32],
    keys: BTreeMap<u64, SecretKey>,
    current_epoch: u64,
) -> Result<MemoryStore, MemError> {
    let signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
        &seed,
        NetworkPrefix::HIPPIUS,
    )?);
    let oplog = OpLogStore::new(blob.clone());
    let index = Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default())));
    Ok(MemoryStore::new(
        blob,
        index,
        oplog,
        Arc::new(NoopAnchor),
        signer,
        keys,
        current_epoch,
        TEAM.to_string(),
        NO_ANCHOR_THRESHOLD,
    ))
}

pub(super) fn build_store() -> Result<MemoryStore, MemError> {
    store_over(Arc::new(MemoryBlobStore::default()), SOLO_SEED)
}

pub(super) fn test_store() -> Result<MemoryStore, Box<dyn std::error::Error>> {
    Ok(build_store()?)
}

pub(super) fn sample_input() -> RememberInput {
    RememberInput {
        force: true,
        note_type: NoteType::Gotcha,
        repo: RepoScope::Repo("thebrain".to_string()),
        tags: BTreeSet::from(["async".to_string(), "tokio".to_string()]),
        summary: "select drops the losing branch future".to_string(),
        body: format!(
            "Under tokio::select! the unpicked branch is dropped, so a {BODY_MARKER} unless partial state lives in the receiver."
        ),
    }
}

pub(super) fn indexed_summary(
    store: &MemoryStore,
    id: NoteId,
) -> Result<String, Box<dyn std::error::Error>> {
    store
        .index
        .all_records()?
        .into_iter()
        .find(|record| record.note_id == id)
        .map(|record| record.summary)
        .ok_or_else(|| "note must be indexed".into())
}

/// Environment variable naming the directory a child writer process shares
/// with its parent: the blob store root, the state directory and the file the
/// child writes its note id to. [`writer_child_process`] does nothing without
/// it, so a run that includes ignored tests passes it harmlessly.
const CHILD_DIR_ENV: &str = "HIPPIUS_MEM_TEST_CHILD_DIR";

/// The child half of the multi-process writer tests: boot a store the way a
/// server process does (sync first) over the shared directories, write one
/// note and record its id. Runs only when the parent sets [`CHILD_DIR_ENV`].
///
/// Ignored so a normal run does not count it as a passing test; the parent
/// runs it with `--ignored --exact`.
#[tokio::test]
#[ignore = "a child-process role, run by its parent test"]
async fn writer_child_process() -> TestResult {
    let Some(dir) = std::env::var_os(CHILD_DIR_ENV).map(std::path::PathBuf::from) else {
        return Ok(());
    };
    let seed: u8 = std::env::var("HIPPIUS_MEM_TEST_CHILD_SEED")?.parse()?;
    let note: usize = std::env::var("HIPPIUS_MEM_TEST_CHILD_NOTE")?.parse()?;

    let blob: Arc<dyn BlobStore> = Arc::new(crate::FsBlobStore::new(dir.join("bucket")));
    let lock = WriterLock::new(
        dir.join("state/writer.lock"),
        dir.join("state/writer-tip-v3.json"),
        dir.join("state/writer-tip.json"),
        "test-endpoint".to_owned(),
    );
    let store = store_over(blob, [seed; 32])?.with_writer_lock(Some(Arc::new(lock)));
    store.sync().await?;

    let id = store.remember(numbered_input(note)).await?;
    std::fs::write(dir.join("written-id"), id.to_string())?;
    Ok(())
}

/// Run [`writer_child_process`] in a new process of this test binary and
/// return the id of the note it wrote.
pub(super) fn write_in_child_process(
    dir: &std::path::Path,
    seed: u8,
    note: usize,
) -> Result<NoteId, Box<dyn std::error::Error>> {
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([
            "store::tests::writer_child_process",
            "--ignored",
            "--exact",
            "--quiet",
        ])
        .env(CHILD_DIR_ENV, dir)
        .env("HIPPIUS_MEM_TEST_CHILD_SEED", seed.to_string())
        .env("HIPPIUS_MEM_TEST_CHILD_NOTE", note.to_string())
        .stdout(std::process::Stdio::null())
        .status()?;
    if !status.success() {
        return Err(format!("child writer for seed {seed} exited with {status}").into());
    }

    Ok(std::fs::read_to_string(dir.join("written-id"))?.parse()?)
}

/// The other child role: take the writer lock in `dir/state`, say so on
/// stdout, and hold it until the parent closes stdin. Runs only when the parent
/// sets `HIPPIUS_MEM_TEST_LOCK_HOLDER_DIR`. Ignored for the reason
/// [`writer_child_process`] is.
#[tokio::test]
#[ignore = "a child-process role, run by its parent test"]
async fn lock_holder_child_process() -> TestResult {
    use std::io::{Read as _, Write as _};

    let Some(dir) =
        std::env::var_os("HIPPIUS_MEM_TEST_LOCK_HOLDER_DIR").map(std::path::PathBuf::from)
    else {
        return Ok(());
    };
    std::fs::create_dir_all(dir.join("state"))?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("state/writer.lock"))?;
    file.lock()?;

    let mut stdout = std::io::stdout();
    writeln!(stdout, "lock-held")?;
    stdout.flush()?;
    std::io::stdin().read_to_end(&mut Vec::new())?;
    drop(file);
    Ok(())
}
