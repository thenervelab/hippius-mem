//! A local, encrypted read-through cache for immutable blob objects.
//!
//! Wraps any [`BlobStore`] and keeps a copy of every *immutable* object it fetches
//! (or writes) on local disk, so a later `get` of the same key is served from disk
//! rather than a remote round-trip. On the Hippius gateway a `get` costs hundreds
//! of milliseconds, and a cold sync `get`s the whole op-log and (on a full replay)
//! every note blob — so a relaunched process, the dashboard's usual pattern, pays
//! that latency again for data that never changed. This cache turns the second and
//! later launches into local-disk reads for everything already seen.
//!
//! # What is cached — and why only that
//!
//! Only **write-once, content-addressed** objects: op-log entries
//! (`{team}/_oplog/...`) and note version blobs (`{team}/{repo}/{mem_id}/ver_...`).
//! Both are keyed so a given key's bytes never change. Mutable objects — snapshots,
//! anchor records, manifests, markers — pass straight through and are never cached:
//! serving a stale one would be a correctness bug. [`is_cacheable`] is the single
//! gate, and it answers `false` when in doubt. (The index checkpoint has its own
//! cache one layer up, in `MemoryStore`: it is consulted only after a fresh LIST
//! names it newest, and a stale copy can only force a full rebuild, never a wrong
//! index — see `store::checkpoint_cache`.)
//!
//! # Encrypted at rest
//!
//! Every cache file is sealed with XChaCha20-Poly1305 under a key derived from the
//! team key ([`crate::derive_cache_key`]), the object key bound as AAD. So even op
//! metadata (cleartext in the bucket by design) is ciphertext on local disk, a
//! relocated or swapped cache file fails authentication, and the cache is
//! meaningless without the team key. A cache entry that fails to open (corruption,
//! a stale key, a foreign file) is discarded and the object is re-fetched — the
//! cache is a pure optimization, never a source of truth.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use crate::atomic_file::{ensure_private_dir, write_atomically};
use crate::objkey::ESCAPED_REPO_PREFIX;
use crate::store::{CreateOutcome, ListPage};
use crate::{BlobStore, MemError, SecretKey, open, seal};

/// Prefix of temp files written by [`CachingBlobStore::write_cache`], matched by
/// the sweeps so co-located temp files belonging
/// to other subsystems (notably `checkpoint-*.tmp`) are never clobbered.
const CACHE_TMP_PREFIX: &str = "cache-";

/// Suffix of temp files written by [`CachingBlobStore::write_cache`].
const CACHE_TMP_SUFFIX: &str = ".tmp";

/// The most bytes of sealed cache files [`CachingBlobStore::new`] leaves in
/// its directory. Every op and note version a process ever reads is cached
/// and none is ever rewritten, so without a bound the directory grows with
/// the team's whole history; past this, the oldest-written files go first.
/// A dropped file costs one re-fetch.
const MAX_CACHE_BYTES: u64 = 2 << 30;

/// How often a [`CachingBlobStore`] walks its directory, when it is built and
/// when it writes. The walk stats
/// every entry, up to [`MAX_CACHE_BYTES`] of small files, on the caller's
/// thread, and hook processes construct a store on every tool call; a
/// stranded temp or a few hours of growth past the bound costs nothing in
/// the meantime.
const SWEEP_INTERVAL: Duration = Duration::from_hours(1);

/// The file whose modification time records the last walk. It has an
/// extension, so the walk never counts or removes it.
const SWEEP_STAMP: &str = "last-sweep.stamp";

/// A [`BlobStore`] decorator that caches immutable objects on local disk,
/// encrypted at rest.
///
/// Cheap to share behind an `Arc`; holds the wrapped store, the cache directory,
/// and the cache key. See the module docs for what it caches and the encryption.
pub struct CachingBlobStore {
    /// The wrapped store — the source of truth; the cache only ever mirrors it.
    inner: Arc<dyn BlobStore>,
    /// Directory holding one sealed file per cached object.
    dir: PathBuf,
    /// Key sealing every cache file (derived from the team key, never the team key
    /// itself — see [`crate::derive_cache_key`]).
    key: SecretKey,
    /// Keys this process evicted and has not cached again since, each with the
    /// time of its last eviction on `Evictions`' own clock. A sync purges every
    /// version of every redacted note each time it runs, so without this each of
    /// those keys cost one blocking unlink per sync for the life of the team. The
    /// times keep a read that was in flight across an eviction from caching what
    /// it read (see [`write_cache`](Self::write_cache)).
    ///
    /// Per process, while the directory is shared: if another process (or an
    /// older binary) caches one of these keys again after this process
    /// evicted it, this process does not unlink it again until it restarts
    /// or caches the key itself. The exposure is small, since a redacted note
    /// is never decoded, and each process's own purge still evicts it once.
    evicted: Arc<Mutex<Evictions>>,
    /// When this store last looked whether a sweep is due. In memory as well as
    /// in the stamp file: on a directory the stamp can't be written to, every
    /// write would walk it.
    sweep_checked: Mutex<SystemTime>,
}

/// The evictions one [`CachingBlobStore`] made (see its `evicted`).
#[derive(Default)]
struct Evictions {
    /// Counts every eviction, so a read can tell whether one came after it began.
    clock: u64,
    /// The clock at each key's last eviction, until the key is cached again.
    keys: HashMap<String, u64>,
}

impl Evictions {
    fn lock(this: &Mutex<Self>) -> std::sync::MutexGuard<'_, Self> {
        this.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record an eviction of `key`. Returns whether the key may have a file: it
    /// was not evicted before, or was cached since.
    fn evict(&mut self, key: &str) -> bool {
        self.clock += 1;
        self.keys.insert(key.to_owned(), self.clock).is_none()
    }

    /// Whether `key` was evicted after the clock read `since`.
    fn evicted_after(&self, key: &str, since: u64) -> bool {
        self.keys.get(key).is_some_and(|at| *at > since)
    }
}

impl std::fmt::Debug for CachingBlobStore {
    // `dyn BlobStore` is not `Debug` and `key` must never render; name the type and
    // the directory only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachingBlobStore")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl CachingBlobStore {
    /// Wrap `inner`, caching immutable objects under `dir`, sealed with `key`.
    ///
    /// Creates `dir` best-effort; if that fails, every cache write simply no-ops and
    /// reads fall through to `inner`, so the store still works — just without the
    /// cache. `key` must be a cache-specific key (see [`crate::derive_cache_key`]),
    /// not the team key directly.
    #[must_use]
    pub fn new(inner: Arc<dyn BlobStore>, dir: PathBuf, key: SecretKey) -> Self {
        // Best-effort: a missing directory only disables caching, never the store.
        // Owner-only: the files are sealed, but their names and sizes still
        // say which objects this user read.
        let _ = ensure_private_dir(&dir);
        sweep_if_due(&dir);
        Self {
            inner,
            dir,
            key,
            evicted: Arc::default(),
            sweep_checked: Mutex::new(SystemTime::now()),
        }
    }

    /// Absolute path of the cache file for `object_key`.
    ///
    /// The object key is BLAKE3-hashed to a flat hex filename: object keys contain
    /// `/` (they are S3 paths) and vary in length, so hashing sidesteps directory
    /// nesting and path-length limits while staying collision-free in practice.
    fn cache_path(&self, object_key: &str) -> PathBuf {
        self.dir
            .join(blake3::hash(object_key.as_bytes()).to_hex().as_str())
    }

    /// Return the cached plaintext for `key`, or `None` on a miss.
    ///
    /// A file that exists but fails to open — corruption, a stale key after a team
    /// rotation, or a foreign file — is deleted and treated as a miss, so a bad
    /// cache entry can never poison a read.
    ///
    /// Disk reads and corrupt-entry unlinks run on `tokio::task::spawn_blocking` so
    /// 64-way concurrent sync fan-outs never stall Tokio async worker threads on
    /// filesystem syscalls; AEAD opening stays inline with `self.key`.
    async fn read_cache(&self, key: &str) -> Option<Vec<u8>> {
        match self.read_cache_capped(key, None).await {
            CacheRead::Hit(plaintext) => Some(plaintext),
            CacheRead::Miss | CacheRead::TooLarge => None,
        }
    }

    /// [`read_cache`](Self::read_cache) for a read capped at `cap` plaintext
    /// bytes (`None`: uncapped).
    ///
    /// The file's length is checked against `cap` plus the seal overhead
    /// BEFORE any of it is read: an entry an earlier build cached before reads
    /// were capped can be as large as the uncapped ceiling, and reading and
    /// decrypting it whole is the memory cost the cap exists to bound. Such an
    /// entry is evicted, so it is not refused again on every later read, and
    /// reported as [`CacheRead::TooLarge`]. The read itself is bounded too, so
    /// a file that grows after the length check cannot get past the cap.
    async fn read_cache_capped(&self, key: &str, cap: Option<usize>) -> CacheRead {
        let path = self.cache_path(key);
        let read_path = path.clone();
        let limit = cap.map(|cap| cap.saturating_add(SEAL_OVERHEAD));
        let read = tokio::task::spawn_blocking(move || read_at_most(&read_path, limit)).await;
        let sealed = match read {
            Ok(Ok(Some(sealed))) => sealed,
            Ok(Ok(None)) => {
                let _ = tokio::task::spawn_blocking(move || std::fs::remove_file(path)).await;
                return CacheRead::TooLarge;
            }
            Ok(Err(_)) | Err(_) => return CacheRead::Miss,
        };
        if let Ok(plaintext) = open(&self.key, &sealed, key.as_bytes()) {
            CacheRead::Hit(plaintext)
        } else {
            // Corrupt, stale-key, or foreign entry: drop it and report a miss so the
            // caller re-fetches from the source of truth.
            let _ = tokio::task::spawn_blocking(move || std::fs::remove_file(path)).await;
            CacheRead::Miss
        }
    }

    /// Seal `bytes` for `key` and write them to the cache on the blocking pool,
    /// best-effort.
    ///
    /// Goes through [`write_atomically`] — an `O_EXCL`, randomly named, `0600`
    /// temp then an `fsync` and rename — offloaded onto
    /// `tokio::task::spawn_blocking` so concurrent S3 syncs never run blocking
    /// `fsync` syscalls on Tokio async worker threads. Any failure is swallowed:
    /// the cache is an optimization, and the value was already returned to the
    /// caller from `inner`.
    ///
    /// `since` is [`eviction_clock`](Self::eviction_clock) from before the bytes
    /// were read or written. If `key` was evicted after that, the bytes may be
    /// those of a note redacted meanwhile, and are not kept.
    async fn write_cache(&self, key: &str, bytes: &[u8], since: u64) {
        let Ok(sealed) = seal(&self.key, bytes, key.as_bytes()) else {
            return;
        };
        {
            let mut evicted = self.evictions();
            if evicted.evicted_after(key, since) {
                return;
            }
            evicted.keys.remove(key);
        }
        let path = self.cache_path(key);
        let sweep = self.sweep_check_due().then(|| self.dir.clone());
        let evicted = Arc::clone(&self.evicted);
        let key = key.to_owned();
        let _ = tokio::task::spawn_blocking(move || {
            // A daemon lives far longer than the sweep interval, so sweeping only
            // when a store is built would let its cache outgrow the bound.
            if let Some(dir) = sweep {
                sweep_if_due(&dir);
            }
            let _ = write_atomically(&path, CACHE_TMP_PREFIX, CACHE_TMP_SUFFIX, &sealed);
            // An eviction during the write may have run its unlink before the
            // rename. Checked here, not after the await: a caller that is dropped
            // meanwhile does not stop this closure.
            if Evictions::lock(&evicted).evicted_after(&key, since) {
                let _ = std::fs::remove_file(&path);
            }
        })
        .await;
    }

    /// Whether [`SWEEP_INTERVAL`] has passed since this last returned `true` (or
    /// the store was built).
    fn sweep_check_due(&self) -> bool {
        let mut checked = self
            .sweep_checked
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = SystemTime::now();
        let due = now
            .duration_since(*checked)
            .is_ok_and(|age| age >= SWEEP_INTERVAL);
        if due {
            *checked = now;
        }
        due
    }

    fn evictions(&self) -> std::sync::MutexGuard<'_, Evictions> {
        Evictions::lock(&self.evicted)
    }

    /// The eviction clock now, to pass to [`write_cache`](Self::write_cache).
    fn eviction_clock(&self) -> u64 {
        self.evictions().clock
    }

    /// Best-effort removal of `key`'s cached file on the blocking pool.
    async fn remove_cached(&self, key: &str) {
        let path = self.cache_path(key);
        let _ = tokio::task::spawn_blocking(move || std::fs::remove_file(path)).await;
    }
}

/// Bytes a sealed cache entry holds beyond its plaintext: the 24-byte
/// `XChaCha20` nonce and the 16-byte `Poly1305` tag [`seal`] adds.
const SEAL_OVERHEAD: usize = 24 + 16;

/// What a cache lookup found.
enum CacheRead {
    /// The entry, opened.
    Hit(Vec<u8>),
    /// No usable entry (absent, unreadable, or failing to open; the last is
    /// evicted).
    Miss,
    /// An entry larger than the read's cap allows; evicted unread.
    TooLarge,
}

/// The bytes of the file at `path`, or `Ok(None)` when it holds more than
/// `limit` bytes (`None`: no limit), in which case none of it is read.
pub(super) fn read_at_most(
    path: &std::path::Path,
    limit: Option<usize>,
) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read;

    let file = std::fs::File::open(path)?;
    let Some(limit) = limit else {
        let mut bytes = Vec::new();
        (&file).read_to_end(&mut bytes)?;
        return Ok(Some(bytes));
    };
    let len = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX);
    if len > limit {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(len);
    file.take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// Whether `key` names a write-once, content-addressed object safe to cache.
///
/// True for op-log entries (`{team}/_oplog/...`) and note version blobs
/// (`{team}/{repo}/{mem_id}/ver_...`); false for everything else, notably the
/// mutable `{team}/_snapshots/...` and `{team}/_anchors/...` records, the
/// `{team}/_heads/{author_key}` head pointers, and any manifest/marker. The
/// reserved-prefix guard on the four-segment arm keeps a mutable key that happens
/// to have four segments out of the cache; an escaped repo segment is the one
/// `_` segment that holds note blobs.
///
/// `_heads` is worth naming explicitly because it is the most mutable key in the
/// store — rewritten on EVERY write, unlike the append-at-a-fresh-key snapshots and
/// anchors. Caching one would be a correctness bug, not just a staleness one: a
/// stale head names an older tip that IS still visible, so
/// [`crate::audit::reconcile`]'s tail check would go quiet exactly when it should
/// fire. It is excluded for free rather than by a rule of its own —
/// `{team}/_heads/{hex}` has three segments, so it matches neither arm below and
/// falls through to `false`. That is load-bearing: adding a three-segment arm here
/// would silently start caching it.
fn is_cacheable(key: &str) -> bool {
    let mut parts = key.split('/');
    let Some(_team) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    if second == "_oplog" {
        return true;
    }
    let Some(_mem) = parts.next() else {
        return false;
    };
    let Some(_ver) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    !second.starts_with('_') || second.starts_with(ESCAPED_REPO_PREFIX)
}

#[async_trait]
impl BlobStore for CachingBlobStore {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
        if is_cacheable(key) {
            // Write-through: the bucket is the source of truth, so it must land first.
            let since = self.eviction_clock();
            self.inner.put(key, bytes.clone()).await?;
            // Populate the cache with our own write so this machine never re-fetches an
            // object it just created (safe: cacheable keys are write-once).
            self.write_cache(key, &bytes, since).await;
        } else {
            // Uncacheable (e.g. multi-MiB snapshots): move without cloning.
            self.inner.put(key, bytes).await?;
        }
        Ok(())
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<CreateOutcome, MemError> {
        // Never cached: the caller of a create-only write reads the object back
        // to learn whose bytes landed, and a cached copy of our own bytes would
        // answer that question wrongly.
        self.inner.put_if_absent(key, bytes).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
        if !is_cacheable(key) {
            return self.inner.get(key).await;
        }
        if let Some(bytes) = self.read_cache(key).await {
            return Ok(bytes);
        }
        let since = self.eviction_clock();
        let bytes = self.inner.get(key).await?;
        self.write_cache(key, &bytes, since).await;
        Ok(bytes)
    }

    async fn get_capped(&self, key: &str, cap: usize) -> Result<Vec<u8>, MemError> {
        if !is_cacheable(key) {
            return self.inner.get_capped(key, cap).await;
        }
        match self.read_cache_capped(key, Some(cap)).await {
            CacheRead::Hit(bytes) if bytes.len() <= cap => return Ok(bytes),
            CacheRead::Hit(_) => {
                // Over-cap plaintext that somehow slipped under the sealed-length
                // check: evict and fall through to `inner.get_capped` below.
                self.remove_cached(key).await;
            }
            // `read_cache_capped` already evicted the oversized local file;
            // fall through to `inner.get_capped` in case the bucket object was
            // replaced with a valid, in-cap object since it was cached.
            CacheRead::TooLarge | CacheRead::Miss => {}
        }
        let since = self.eviction_clock();
        let bytes = self.inner.get_capped(key, cap).await?;
        self.write_cache(key, &bytes, since).await;
        Ok(bytes)
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
        // Listings are never cached: the set of keys under a prefix grows as
        // teammates write, and a stale listing would hide new work.
        self.inner.list(prefix).await
    }

    async fn list_page(&self, prefix: &str, after: Option<&str>) -> Result<ListPage, MemError> {
        self.inner.list_page(prefix, after).await
    }

    async fn delete(&self, key: &str) -> Result<(), MemError> {
        // Evict the local copy BEFORE the backend delete, and unconditionally: a
        // redacted/removed object's sealed body — decryptable by any team-key
        // holder — must not survive on local disk. Ordering the eviction first
        // closes the crash window where a process dying between the backend delete
        // and the eviction would leave the ciphertext readable from cache after
        // the bucket copy is already gone; making it independent of the backend
        // outcome keeps the body from lingering even when the remote delete fails
        // (a read-only member, a transient fault).
        if !is_cacheable(key) {
            return self.inner.delete(key).await;
        }
        self.evictions().evict(key);
        self.remove_cached(key).await;
        let deleted = self.inner.delete(key).await;
        // Again, for a read that began after the first eviction and got the bytes
        // before the backend dropped them.
        self.evict_cache(key).await;
        deleted
    }

    async fn evict_cache(&self, key: &str) {
        // Local-only sibling of `delete`: reclaim the sealed body from disk with no
        // backend round-trip, so a redact-purge can run on every sync without
        // spamming the backend. Idempotent — `remove_file` on an absent path (a key
        // never cached, or already evicted) is ignored, and a key this process
        // already evicted and has not cached since is skipped without a syscall.
        if is_cacheable(key) && self.evictions().evict(key) {
            self.remove_cached(key).await;
        }
    }
}

/// Sweep `dir` when [`sweep_due`] says so, and record that it was.
fn sweep_if_due(dir: &Path) {
    if !sweep_due(dir) {
        return;
    }
    // Stamped first, so of several writes at once only one or two walk.
    // Best-effort: without the stamp the next caller walks again.
    let _ = write_atomically(
        &dir.join(SWEEP_STAMP),
        CACHE_TMP_PREFIX,
        CACHE_TMP_SUFFIX,
        b"",
    );
    sweep_cache_dir(dir, MAX_CACHE_BYTES);
}

/// Whether [`SWEEP_INTERVAL`] has passed since the last walk of `dir`, or
/// the time of that walk is unknown or in the future.
fn sweep_due(dir: &Path) -> bool {
    std::fs::metadata(dir.join(SWEEP_STAMP))
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|swept| SystemTime::now().duration_since(swept).ok())
        .is_none_or(|age| age >= SWEEP_INTERVAL)
}

/// Whether `name` is a sealed cache entry's: the 64 hex digits of a BLAKE3
/// hash (see `CachingBlobStore::cache_path`). Anything else in the directory
/// belongs to someone else, such as the binary's `checkpoint` file.
fn is_entry_name(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Remove the `cache-*.tmp` files a crash stranded between `write_cache`'s
/// write and its rename (those older than [`SWEEP_INTERVAL`], so never one
/// being written now), then, while the sealed entries hold more than
/// `max_bytes`, the oldest-written of them.
///
/// Only `cache-*.tmp` temps and entries named like one ([`is_entry_name`])
/// are touched, so the `checkpoint` file and the `checkpoint-*.tmp` files
/// `CheckpointCache` writes into the same directory from another live
/// process are never counted or removed. Racing a live write costs at
/// most that one entry, never correctness: the value was already returned
/// from the wrapped store.
fn sweep_cache_dir(dir: &Path, max_bytes: u64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut kept: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
    let mut total: u64 = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.starts_with(CACHE_TMP_PREFIX) && name.ends_with(CACHE_TMP_SUFFIX) {
            let stranded = entry
                .metadata()
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|written| SystemTime::now().duration_since(written).ok())
                .is_some_and(|age| age >= SWEEP_INTERVAL);
            if stranded {
                let _ = std::fs::remove_file(&path);
            }
            continue;
        }
        if !is_entry_name(name) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        total = total.saturating_add(meta.len());
        let written = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        kept.push((written, meta.len(), path));
    }
    if total <= max_bytes {
        return;
    }
    kept.sort();
    for (_, len, path) in kept {
        if total <= max_bytes {
            break;
        }
        if std::fs::remove_file(&path).is_ok() {
            total = total.saturating_sub(len);
        }
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert success/failure of Result-returning steps"
    )]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{CachingBlobStore, is_cacheable, is_entry_name, sweep_cache_dir};
    use crate::{BlobStore, MemError, MemoryBlobStore, SecretKey};

    const OP_KEY: &str = "team/_oplog/00000000000000000001_abc_def";
    const NOTE_KEY: &str = "team/repo/01ARZ3NDEKTSV4RRFFQ69G5FAV/ver_01ARZ3";
    const SNAP_KEY: &str = "team/_snapshots/00000000000000000042";

    /// A [`BlobStore`] wrapper counting `get` calls, so a test can prove a read was
    /// served from cache (no inner `get`) versus fetched (an inner `get`).
    struct CountingBlob {
        inner: MemoryBlobStore,
        gets: AtomicUsize,
    }

    impl CountingBlob {
        fn new() -> Self {
            Self {
                inner: MemoryBlobStore::default(),
                gets: AtomicUsize::new(0),
            }
        }
        fn gets(&self) -> usize {
            self.gets.load(Ordering::Relaxed)
        }
    }

    #[async_trait::async_trait]
    impl BlobStore for CountingBlob {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }
        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.gets.fetch_add(1, Ordering::Relaxed);
            self.inner.get(key).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.inner.list(prefix).await
        }
        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    /// A cache over a fresh counting inner, in a throwaway temp directory.
    fn setup() -> (Arc<CountingBlob>, CachingBlobStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("temp dir");
        let inner = Arc::new(CountingBlob::new());
        let cache = CachingBlobStore::new(
            inner.clone() as Arc<dyn BlobStore>,
            dir.path().to_path_buf(),
            SecretKey::from_bytes([7u8; 32]),
        );
        (inner, cache, dir)
    }

    #[test]
    fn classifies_only_immutable_keys() {
        assert!(is_cacheable(OP_KEY), "op-log entry is immutable");
        assert!(is_cacheable(NOTE_KEY), "note version blob is immutable");
        assert!(
            is_cacheable("team/_repo-next_2Ejs/mem_1/ver_1"),
            "a note blob under an escaped repo name is immutable"
        );
        assert!(!is_cacheable(SNAP_KEY), "snapshots are rewritten");
        assert!(
            !is_cacheable("team/_anchors/0001"),
            "anchors are not cached"
        );
        assert!(!is_cacheable("team/_manifest"), "manifest is mutable");
        assert!(!is_cacheable("team"), "a bare prefix is not cacheable");
        // The head pointer is the most mutable key in the store — rewritten on every
        // write. Caching one would silence `reconcile`'s tail check exactly when it
        // should fire, because a stale head names an older tip that IS still visible.
        // It is excluded by falling through both arms rather than by a rule of its
        // own, so this pins the outcome against a future arm that would catch it.
        assert!(
            !is_cacheable("team/_heads/aabbccdd"),
            "head pointers are rewritten on every write"
        );
    }

    #[tokio::test]
    async fn second_get_of_immutable_key_is_served_from_cache() {
        let (inner, cache, _dir) = setup();
        cache.put(OP_KEY, b"an op".to_vec()).await.expect("put");

        // put() populated the cache, so the first get needs no inner fetch.
        assert_eq!(cache.get(OP_KEY).await.expect("get"), b"an op");
        assert_eq!(inner.gets(), 0, "served from the cache put() wrote");

        // A fresh cache (cold disk) over the same inner must fetch once, then serve
        // the second get from disk.
        let dir2 = tempfile::tempdir().expect("dir");
        let cache2 = CachingBlobStore::new(
            inner.clone() as Arc<dyn BlobStore>,
            dir2.path().to_path_buf(),
            SecretKey::from_bytes([7u8; 32]),
        );
        assert_eq!(cache2.get(OP_KEY).await.expect("get"), b"an op");
        assert_eq!(cache2.get(OP_KEY).await.expect("get"), b"an op");
        assert_eq!(inner.gets(), 1, "one fetch, then cache");
    }

    #[tokio::test]
    async fn construction_sweeps_stranded_temp_files_but_not_cache_entries() {
        // A crash between write_cache's write and its rename strands a `cache-*.tmp`
        // temp; nothing else reclaims it, so construction must —
        // without touching real (extension-less, hex-named) cache entries.
        let dir = tempfile::tempdir().expect("temp dir");
        let stranded = dir.path().join("cache-0123456789abcdef.tmp");
        std::fs::write(&stranded, b"half-written seal").expect("strand a tmp");
        age(&stranded);

        let inner = Arc::new(CountingBlob::new());
        let cache = CachingBlobStore::new(
            inner.clone() as Arc<dyn BlobStore>,
            dir.path().to_path_buf(),
            SecretKey::from_bytes([7u8; 32]),
        );
        assert!(!stranded.exists(), "the stranded temp file is swept");

        // A real cache entry written after construction survives a SECOND
        // construction over the same dir (only cache-*.tmp files are swept).
        cache.put(OP_KEY, b"an op".to_vec()).await.expect("put");
        let entry = cache.cache_path(OP_KEY);
        assert!(entry.exists(), "cached after put");
        let _cache2 = CachingBlobStore::new(
            inner as Arc<dyn BlobStore>,
            dir.path().to_path_buf(),
            SecretKey::from_bytes([7u8; 32]),
        );
        assert!(entry.exists(), "sealed cache entries are never swept");
    }

    #[test]
    fn construction_leaves_checkpoint_temp_files_untouched() {
        // `CachingBlobStore` and `CheckpointCache` share the per-team cache
        // directory; constructing a blob cache must never clobber an in-flight
        // `checkpoint-*.tmp` file belonging to another process.
        let dir = tempfile::tempdir().expect("temp dir");
        let cache_tmp = dir.path().join("cache-deadbeef01234567.tmp");
        let checkpoint_tmp = dir.path().join("checkpoint-deadbeef01234567.tmp");
        std::fs::write(&cache_tmp, b"stale cache write").expect("write cache tmp");
        age(&cache_tmp);
        std::fs::write(&checkpoint_tmp, b"in-flight checkpoint write")
            .expect("write checkpoint tmp");

        let inner = Arc::new(CountingBlob::new());
        let _cache = CachingBlobStore::new(
            inner as Arc<dyn BlobStore>,
            dir.path().to_path_buf(),
            SecretKey::from_bytes([7u8; 32]),
        );

        assert!(
            !cache_tmp.exists(),
            "stale cache-*.tmp must be removed on construction"
        );
        assert!(
            checkpoint_tmp.exists(),
            "checkpoint-*.tmp must never be deleted by CachingBlobStore::new"
        );
    }

    #[tokio::test]
    async fn mutable_keys_are_never_cached() {
        let (inner, cache, _dir) = setup();
        cache.put(SNAP_KEY, b"snap".to_vec()).await.expect("put");
        cache.get(SNAP_KEY).await.expect("get");
        cache.get(SNAP_KEY).await.expect("get");
        assert_eq!(inner.gets(), 2, "every get of a mutable key fetches");
    }

    #[tokio::test]
    async fn cache_file_is_ciphertext_at_rest() {
        let (_inner, cache, dir) = setup();
        let secret = b"top secret note body";
        cache.put(NOTE_KEY, secret.to_vec()).await.expect("put");

        let files: Vec<_> = std::fs::read_dir(dir.path())
            .expect("readdir")
            .filter_map(std::result::Result::ok)
            .filter(|e| e.file_name().to_str().is_some_and(is_entry_name))
            .collect();
        assert_eq!(files.len(), 1, "one cache file written");
        let on_disk = std::fs::read(files[0].path()).expect("read cache file");
        assert!(
            !on_disk.windows(secret.len()).any(|w| w == secret),
            "the plaintext must not appear on disk"
        );
        assert!(on_disk.len() > secret.len(), "sealed: nonce + tag overhead");
    }

    #[tokio::test]
    async fn corrupt_cache_entry_is_discarded_and_refetched() {
        let (inner, cache, dir) = setup();
        cache.put(OP_KEY, b"an op".to_vec()).await.expect("put");
        cache.get(OP_KEY).await.expect("get"); // 0 inner gets so far

        // Corrupt the single cache file.
        for entry in std::fs::read_dir(dir.path()).expect("readdir") {
            let p = entry.expect("entry").path();
            std::fs::write(&p, b"garbage not ciphertext").expect("clobber");
        }
        // The corrupt entry fails to open, so the value is refetched (and re-cached).
        assert_eq!(cache.get(OP_KEY).await.expect("get"), b"an op");
        assert_eq!(inner.gets(), 1, "one refetch after corruption");
        assert_eq!(cache.get(OP_KEY).await.expect("get"), b"an op");
        assert_eq!(inner.gets(), 1, "re-cached, so no further fetch");
    }

    /// What [`HookedBlob`] does to the cache in the middle of a request.
    #[derive(Clone, Copy, PartialEq)]
    enum During {
        /// Evict the key once a `get` holds its bytes.
        GetEvict,
        /// Delete the key once a `get` holds its bytes.
        GetDelete,
        /// Read the key through the cache as its `delete` starts.
        DeleteGet,
    }

    /// Runs one other cache call inside a backend request, so each race happens
    /// in one fixed order.
    struct HookedBlob {
        inner: MemoryBlobStore,
        during: During,
        cache: std::sync::OnceLock<std::sync::Weak<CachingBlobStore>>,
    }

    impl HookedBlob {
        fn cache(&self) -> Arc<CachingBlobStore> {
            self.cache
                .get()
                .and_then(std::sync::Weak::upgrade)
                .expect("the cache is alive")
        }
    }

    #[async_trait::async_trait]
    impl BlobStore for HookedBlob {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }
        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            let bytes = self.inner.get(key).await?;
            match self.during {
                During::GetEvict => self.cache().evict_cache(key).await,
                During::GetDelete => self.cache().delete(key).await?,
                During::DeleteGet => {}
            }
            Ok(bytes)
        }
        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.inner.list(prefix).await
        }
        async fn delete(&self, key: &str) -> Result<(), MemError> {
            if self.during == During::DeleteGet {
                self.cache().get(key).await?;
                assert!(self.cache().cache_path(key).exists(), "the read cached it");
            }
            self.inner.delete(key).await
        }
    }

    async fn hooked(during: During) -> (Arc<CachingBlobStore>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("temp dir");
        let inner = Arc::new(HookedBlob {
            inner: MemoryBlobStore::default(),
            during,
            cache: std::sync::OnceLock::new(),
        });
        inner
            .put(NOTE_KEY, b"a body".to_vec())
            .await
            .expect("seed the backend");
        let cache = Arc::new(CachingBlobStore::new(
            Arc::clone(&inner) as Arc<dyn BlobStore>,
            dir.path().to_path_buf(),
            SecretKey::from_bytes([7u8; 32]),
        ));
        inner
            .cache
            .set(Arc::downgrade(&cache))
            .expect("the cache is set once");
        (cache, dir)
    }

    #[tokio::test]
    async fn a_read_overtaken_by_an_eviction_is_not_cached() {
        for during in [During::GetEvict, During::GetDelete] {
            let (cache, _dir) = hooked(during).await;
            assert_eq!(cache.get(NOTE_KEY).await.expect("get"), b"a body");
            assert!(!cache.cache_path(NOTE_KEY).exists(), "get");

            let (cache, _dir) = hooked(during).await;
            assert_eq!(
                cache.get_capped(NOTE_KEY, 100).await.expect("get_capped"),
                b"a body"
            );
            assert!(!cache.cache_path(NOTE_KEY).exists(), "get_capped");
        }
    }

    #[tokio::test]
    async fn a_read_that_starts_during_a_delete_leaves_nothing_cached() {
        let (cache, _dir) = hooked(During::DeleteGet).await;
        cache.delete(NOTE_KEY).await.expect("delete");
        assert!(!cache.cache_path(NOTE_KEY).exists());
    }

    #[tokio::test]
    async fn a_read_that_starts_after_an_eviction_is_cached_again() {
        let (_inner, cache, _dir) = setup();
        cache.put(NOTE_KEY, b"a body".to_vec()).await.expect("put");
        cache.evict_cache(NOTE_KEY).await;
        cache.get(NOTE_KEY).await.expect("get");
        assert!(cache.cache_path(NOTE_KEY).exists());
    }

    /// Set `path`'s modification time to well past the sweep interval.
    fn age(path: &std::path::Path) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .and_then(|file| {
                file.set_modified(std::time::SystemTime::now() - 2 * super::SWEEP_INTERVAL)
            })
            .expect("set the modification time");
    }

    #[tokio::test]
    async fn a_long_lived_store_sweeps_when_it_writes() {
        let (_inner, cache, dir) = setup();
        let stranded = dir.path().join("cache-0123456789abcdef.tmp");
        std::fs::write(&stranded, b"half").expect("write");
        age(&stranded);
        cache.put(OP_KEY, b"an op".to_vec()).await.expect("put");
        assert!(stranded.exists(), "swept less than an interval ago");

        age(&dir.path().join(super::SWEEP_STAMP));
        let long_ago = std::time::SystemTime::UNIX_EPOCH;
        *cache.sweep_checked.lock().expect("lock") = long_ago;
        let in_flight = dir.path().join("cache-fedcba9876543210.tmp");
        std::fs::write(&in_flight, b"being written").expect("write");
        cache.put(NOTE_KEY, b"a body".to_vec()).await.expect("put");
        assert!(!stranded.exists(), "swept by the write");
        assert!(in_flight.exists(), "a temp in use is left alone");
        assert!(cache.cache_path(NOTE_KEY).exists());
        assert!(!cache.sweep_check_due(), "one check per interval");
    }

    #[tokio::test]
    async fn delete_evicts_the_cache_entry() {
        let (_inner, cache, _dir) = setup();
        cache.put(OP_KEY, b"an op".to_vec()).await.expect("put");
        cache.get(OP_KEY).await.expect("get"); // cached, 0 inner gets

        cache.delete(OP_KEY).await.expect("delete");
        // After eviction the object is gone from inner too, so a get misses.
        assert!(
            matches!(cache.get(OP_KEY).await, Err(MemError::NotFound { .. })),
            "deleted object is neither cached nor in the store"
        );
    }

    #[tokio::test]
    async fn delete_evicts_the_cache_even_when_the_backend_delete_fails() {
        // A read-only member (or a transient fault) can make the backend delete
        // fail, but a redacted note's sealed body must still leave the local cache:
        // eviction is unconditional and happens before the backend call.
        struct FailingDeleteBlob(MemoryBlobStore);
        #[async_trait::async_trait]
        impl BlobStore for FailingDeleteBlob {
            async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
                self.0.put(key, bytes).await
            }
            async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
                self.0.get(key).await
            }
            async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
                self.0.list(prefix).await
            }
            async fn delete(&self, _key: &str) -> Result<(), MemError> {
                Err(MemError::Storage("delete refused (injected)".to_owned()))
            }
        }

        let dir = tempfile::tempdir().expect("temp dir");
        let cache = CachingBlobStore::new(
            Arc::new(FailingDeleteBlob(MemoryBlobStore::default())) as Arc<dyn BlobStore>,
            dir.path().to_path_buf(),
            SecretKey::from_bytes([7u8; 32]),
        );
        cache.put(OP_KEY, b"an op".to_vec()).await.expect("put");
        assert!(cache.cache_path(OP_KEY).exists(), "cached after put");

        // The backend delete fails, but the cache file is gone regardless.
        assert!(
            cache.delete(OP_KEY).await.is_err(),
            "the backend delete failure propagates"
        );
        assert!(
            !cache.cache_path(OP_KEY).exists(),
            "the cache entry is evicted even though the backend delete failed"
        );
    }

    #[tokio::test]
    async fn a_cache_file_cannot_be_opened_under_a_different_key() {
        // AAD binding: the object key is authenticated, so a file cached for one key
        // cannot be served for another even if an attacker swaps files on disk.
        let (_inner, cache, _dir) = setup();
        cache.put(OP_KEY, b"an op".to_vec()).await.expect("put");
        let other = "team/_oplog/99999999999999999999_zzz_www";
        // Copy the first key's cache file to the second key's filename.
        std::fs::copy(cache.cache_path(OP_KEY), cache.cache_path(other)).expect("copy");
        // Opening the swapped file under `other`'s AAD must fail, so read_cache
        // discards it and the get misses (the object is not in inner).
        assert!(
            matches!(cache.get(other).await, Err(MemError::NotFound { .. })),
            "a file bound to a different object key must not be served"
        );
    }

    #[test]
    fn the_sweep_trims_the_oldest_entries_down_to_the_byte_bound() {
        use std::time::{Duration, SystemTime};

        let dir = tempfile::tempdir().expect("temp dir");
        let now = SystemTime::now();
        let entry = |digit: char| digit.to_string().repeat(64);
        for (name, age) in [(entry('a'), 30), (entry('b'), 20), (entry('c'), 10)] {
            let path = dir.path().join(name);
            std::fs::write(&path, [0_u8; 100]).expect("entry");
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .expect("open")
                .set_modified(now - Duration::from_secs(age))
                .expect("backdate");
        }
        let checkpoint_tmp = dir.path().join("checkpoint-0123.tmp");
        std::fs::write(&checkpoint_tmp, [0_u8; 500]).expect("checkpoint tmp");
        // The checkpoint cache's own file has no extension either, and is the
        // oldest file here.
        let checkpoint = dir.path().join("checkpoint");
        std::fs::write(&checkpoint, [0_u8; 500]).expect("checkpoint");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&checkpoint)
            .expect("open")
            .set_modified(now - Duration::from_secs(60))
            .expect("backdate");

        sweep_cache_dir(dir.path(), 200);

        assert!(
            !dir.path().join(entry('a')).exists(),
            "the oldest entry goes"
        );
        assert!(dir.path().join(entry('b')).exists());
        assert!(dir.path().join(entry('c')).exists());
        assert!(
            checkpoint_tmp.exists(),
            "another subsystem's temp is neither counted nor removed"
        );
        assert!(
            checkpoint.exists(),
            "the checkpoint file is neither counted nor removed"
        );
    }

    #[test]
    fn the_construction_sweep_runs_at_most_once_per_interval() {
        let dir = tempfile::tempdir().expect("temp dir");
        let construct = || {
            CachingBlobStore::new(
                Arc::new(CountingBlob::new()) as Arc<dyn BlobStore>,
                dir.path().to_path_buf(),
                SecretKey::from_bytes([7u8; 32]),
            )
        };
        let _first = construct();
        let stranded = dir.path().join("cache-0123456789abcdef.tmp");
        std::fs::write(&stranded, b"half-written seal").expect("strand a tmp");
        age(&stranded);
        let _second = construct();
        assert!(
            stranded.exists(),
            "a process started right after another does not walk the directory again"
        );
    }

    #[tokio::test]
    async fn a_key_evicted_once_is_not_unlinked_again_until_recached() {
        let (_inner, cache, _dir) = setup();
        cache.put(NOTE_KEY, b"body".to_vec()).await.expect("put");
        cache.evict_cache(NOTE_KEY).await;
        assert!(!cache.cache_path(NOTE_KEY).exists(), "evicted");
        assert!(
            cache.evictions().keys.contains_key(NOTE_KEY),
            "remembered as evicted"
        );

        // Caching it again makes the next eviction real.
        cache.put(NOTE_KEY, b"body".to_vec()).await.expect("put");
        assert!(!cache.evictions().keys.contains_key(NOTE_KEY));
        cache.evict_cache(NOTE_KEY).await;
        assert!(!cache.cache_path(NOTE_KEY).exists(), "evicted again");
    }

    #[cfg(unix)]
    #[test]
    fn the_cache_directory_is_created_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = tempfile::tempdir().expect("temp dir");
        let dir = parent.path().join("cache");
        let _cache = CachingBlobStore::new(
            Arc::new(CountingBlob::new()) as Arc<dyn BlobStore>,
            dir.clone(),
            SecretKey::from_bytes([7u8; 32]),
        );
        let mode = std::fs::metadata(&dir).expect("dir").permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "got {mode:o}");
    }
}

#[cfg(test)]
mod size_cap_tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for fixtures and assert on outcomes"
    )]

    use std::sync::Arc;

    use super::CachingBlobStore;
    use crate::{BlobStore, MemError, MemoryBlobStore, SecretKey, seal};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const KEY: &str = "team/_oplog/00000000000000000001_01ARZ3NDEKTSV4RRFFQ69G5FAV_00";

    #[tokio::test]
    async fn an_oversized_cache_entry_is_refused_unread_and_evicted() -> TestResult {
        // An entry an earlier build cached before reads were capped (or a
        // poisoned local cache file): far over the cap, under a cacheable key.
        // It must not be read whole (and decrypted) before the cap is checked,
        // it must be evicted immediately, and the read must fall through to the
        // bucket so an honest bucket copy succeeds on the very first read while
        // an oversized bucket copy is still rejected.
        let dir = tempfile::tempdir()?;
        let cache_key = SecretKey::from_bytes([0x66; 32]);
        let backing = Arc::new(MemoryBlobStore::default());
        backing.put(KEY, b"small honest bytes".to_vec()).await?;
        let cached = CachingBlobStore::new(
            Arc::clone(&backing) as Arc<dyn BlobStore>,
            dir.path().to_path_buf(),
            SecretKey::from_bytes([0x66; 32]),
        );
        let planted = seal(&cache_key, &vec![b'x'; 256 * 1024], KEY.as_bytes())?;
        let path = cached.cache_path(KEY);
        std::fs::write(&path, &planted)?;

        assert_eq!(
            cached.get_capped(KEY, 1024).await?,
            b"small honest bytes".to_vec(),
            "an oversized local cache entry is evicted and falls through to the honest bucket copy"
        );
        assert!(
            std::fs::metadata(&path)?.len() < 1024,
            "the oversized cache entry was replaced by the honest small copy"
        );

        let key2 = "team/_oplog/00000000000000000002_01ARZ3NDEKTSV4RRFFQ69G5FAV_00";
        backing.put(key2, vec![b'z'; 4096]).await?;
        let path2 = cached.cache_path(key2);
        std::fs::write(&path2, &planted)?;
        let refused = cached.get_capped(key2, 1024).await;
        assert!(
            matches!(refused, Err(MemError::BlobTooLarge { cap: 1024, .. })),
            "when the bucket copy is also over the cap, it is reported too large: {refused:?}"
        );
        assert!(!path2.exists(), "the oversized cache entry is evicted");
        Ok(())
    }

    #[tokio::test]
    async fn a_cache_entry_within_the_cap_plus_seal_overhead_is_served() -> TestResult {
        let dir = tempfile::tempdir()?;
        let backing = Arc::new(MemoryBlobStore::default());
        let cached = CachingBlobStore::new(
            Arc::clone(&backing) as Arc<dyn BlobStore>,
            dir.path().to_path_buf(),
            SecretKey::from_bytes([0x67; 32]),
        );
        let exact = vec![b'y'; 1024];
        cached.put(KEY, exact.clone()).await?;
        backing.delete(KEY).await?;
        assert_eq!(
            cached.get_capped(KEY, 1024).await?,
            exact,
            "a plaintext of exactly the cap is served from the cache"
        );
        Ok(())
    }
}
