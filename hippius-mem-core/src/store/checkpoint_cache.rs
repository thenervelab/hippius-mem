//! A local cache of the newest index checkpoint, so a sync does not re-download
//! it while the bucket still lists the same one.
//!
//! The checkpoint (`{team}/_snapshots/{lamport}`) is the largest object a sync
//! reads — tens of MiB for a team of a few thousand notes — and `sync` used to
//! GET it on every pass: on a cold start, and again on every re-sync a
//! teammate's write triggers. [`crate::CachingBlobStore`] deliberately never
//! caches it, because the object is mutable. This cache can, for two reasons:
//!
//! - **It is consulted by key, after a fresh LIST.** A cached copy is used only
//!   when its object key is the newest one the bucket currently lists, so a
//!   newer checkpoint is always noticed and fetched.
//! - **A stale copy can cost time, never correctness.** `sync_incremental`
//!   never trusts a checkpoint: it re-converges the current op-log base and
//!   falls back to a full rebuild if any snapshotted note moved. So the one way
//!   a stale copy under the same key could matter is by forcing that fallback
//!   on every sync; the store evicts the cache exactly there
//!   ([`CheckpointCache::forget`]), and the next sync downloads the bucket's
//!   copy.
//!
//! Two layers. The in-memory layer holds the decoded snapshot, so a re-sync in
//! a live session skips decryption and decoding too. The on-disk layer holds
//! the sealed bytes exactly as the bucket served them, so a NEW session skips
//! the download: they are already encrypted under the team key with the object
//! key bound as AAD, and opening them runs the same checks a download does
//! ([`open_snapshot`]), so a swapped, renamed or tampered file is rejected.
//! There is one file per team, overwritten in place, so old checkpoints never
//! accumulate.

//!
//! # Redaction
//!
//! A checkpoint written before a `Redact` still carries that note's sealed
//! record (summary, tags). The bucket's copy is the issuer's concern; a LOCAL
//! copy must not outlive the redaction the way the blob cache's copies do not.
//! So a checkpoint that still holds a redacted note is kept in memory only —
//! never written to disk, and any disk copy is deleted
//! ([`CheckpointCache::drop_disk_copy`]). Evicting it outright instead would
//! re-download it on every sync until a newer checkpoint replaces it.
//!
//! # Blocking I/O
//!
//! The file is tens of MiB and the write is fsynced, so both run on tokio's
//! blocking pool rather than an async worker.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use crate::atomic_file::write_atomically;
use crate::crypto::SecretKey;
use crate::store::blob::MAX_BLOB_BYTES;
use crate::store::cache::read_at_most;
use crate::store::snapshot::{FetchedSnapshot, IndexSnapshot, open_snapshot};

/// Bytes of the big-endian length prefix before the object key in the file.
const KEY_LEN_BYTES: usize = 4;

/// The most of a cache file that is read: the largest checkpoint a download
/// accepts, and room for its object key.
const MAX_FILE_BYTES: usize = MAX_BLOB_BYTES + 64 * 1024;

/// Prefix of temp files written by [`CheckpointCache::write_file`].
const CHECKPOINT_TMP_PREFIX: &str = "checkpoint-";

/// Suffix of temp files written by [`CheckpointCache::write_file`].
const CHECKPOINT_TMP_SUFFIX: &str = ".tmp";

/// Minimum age before a stranded `checkpoint-*.tmp` file is swept on startup,
/// leaving any fresh in-flight write in a concurrent process untouched.
const STALE_TMP_MAX_AGE: Duration = Duration::from_hours(1);

/// Whether [`CheckpointCache::keep`] may write the checkpoint to disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Persist {
    MemoryAndDisk,
    /// It holds a redacted note (see the module docs): memory only, and any disk
    /// copy is removed.
    MemoryOnly,
}

/// The decoded checkpoint held in memory, keyed by what it was opened with.
struct Cached {
    object_key: String,
    /// The epoch whose key opened it. A hit requires the same epoch, so the
    /// memory layer never serves a checkpoint the current key could not open.
    epoch: u64,
    snapshot: Arc<IndexSnapshot>,
}

/// The newest checkpoint this store has seen, in memory and optionally on disk.
pub(crate) struct CheckpointCache {
    memory: Mutex<Option<Cached>>,
    file: Option<PathBuf>,
    /// Counts [`drop_disk_copy`](Self::drop_disk_copy) calls, so a write that a
    /// redaction overtook removes what it wrote.
    drops: Arc<AtomicU64>,
    /// Checkpoint keys this process downloaded and could not open, with the
    /// epoch whose key it tried. A sync skips them rather than download them on
    /// every pass. In memory only, so a restart tries each once more; keyed by
    /// epoch, so a key learned later gets its own try.
    unopenable: Mutex<BTreeSet<(String, u64)>>,
}

impl CheckpointCache {
    /// A cache persisting to `file` when `Some`; memory-only when `None`.
    ///
    /// When `file` is `Some`, best-effort sweeps stranded `checkpoint-*.tmp`
    /// files in its parent directory whose modification time is older than one
    /// hour, leaving any fresh in-flight `checkpoint-*.tmp` (and any non-checkpoint
    /// temp files) untouched.
    pub(crate) fn new(file: Option<PathBuf>) -> Self {
        if let Some(ref path) = file {
            let dir = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            sweep_stale_checkpoint_temps(dir, SystemTime::now(), STALE_TMP_MAX_AGE);
        }
        Self {
            memory: Mutex::new(None),
            file,
            drops: Arc::default(),
            unopenable: Mutex::new(BTreeSet::new()),
        }
    }

    /// `keys` without those already found unopenable under `epoch`'s key.
    pub(crate) fn without_unopenable(&self, keys: Vec<String>, epoch: u64) -> Vec<String> {
        let unopenable = self
            .unopenable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        keys.into_iter()
            .filter(|key| !unopenable.contains(&(key.clone(), epoch)))
            .collect()
    }

    /// Record `keys` as downloaded and not opening under `epoch`'s key.
    pub(crate) fn mark_unopenable(&self, keys: Vec<String>, epoch: u64) {
        let mut unopenable = self
            .unopenable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        unopenable.extend(keys.into_iter().map(|key| (key, epoch)));
    }

    /// The cached checkpoint for `object_key` opened under `epoch`'s `key`, from
    /// memory or else from disk (which then fills memory).
    pub(crate) async fn get(
        &self,
        object_key: &str,
        epoch: u64,
        key: &SecretKey,
        team: &str,
    ) -> Option<Arc<IndexSnapshot>> {
        if let Some(snapshot) = self.memory_hit(object_key, epoch) {
            return Some(snapshot);
        }
        let bytes = self.read_file().await?;
        let (cached_key, sealed) = split_file(&bytes)?;
        if cached_key != object_key.as_bytes() {
            return None;
        }
        let snapshot = Arc::new(open_snapshot(key, team, object_key, sealed)?);
        self.remember(object_key, epoch, &snapshot);
        Some(snapshot)
    }

    /// Keep `fetched` (opened under `epoch`) and return it shared. Best-effort on
    /// disk: a failed write only costs the next session its download.
    ///
    /// `holds_redacted` asks the live index whether the checkpoint carries a
    /// redacted note, which keeps it off disk whatever `persist` says. A redact
    /// marks the index and then calls [`drop_disk_copy`](Self::drop_disk_copy),
    /// so one that this question comes too early to see is caught by the count of
    /// drops, read before asking and again after the write.
    pub(crate) async fn keep(
        &self,
        fetched: FetchedSnapshot,
        epoch: u64,
        persist: Persist,
        holds_redacted: impl FnOnce(&IndexSnapshot) -> bool,
    ) -> Arc<IndexSnapshot> {
        let FetchedSnapshot {
            object_key,
            sealed,
            snapshot,
        } = fetched;
        let snapshot = Arc::new(snapshot);
        self.unopenable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(object_key.clone(), epoch));
        self.remember(&object_key, epoch, &snapshot);
        let drops = self.drops.load(Ordering::SeqCst);
        match persist {
            Persist::MemoryAndDisk if !holds_redacted(&snapshot) => {
                self.write_file(&object_key, sealed, drops).await;
            }
            Persist::MemoryAndDisk | Persist::MemoryOnly => self.drop_disk_copy().await,
        }
        snapshot
    }

    /// Delete the disk copy, keeping memory. See the module docs' "Redaction".
    pub(crate) async fn drop_disk_copy(&self) {
        let Some(file) = self.file.clone() else {
            return;
        };
        // Before the unlink: see `keep`.
        self.drops.fetch_add(1, Ordering::SeqCst);
        let _ = tokio::task::spawn_blocking(move || std::fs::remove_file(file)).await;
    }

    /// Drop both layers, so the next sync fetches the bucket's copy. Sync (a
    /// single unlink) because its caller is a plain branch inside a rebuild.
    pub(crate) fn forget(&self) {
        *self.memory.lock().unwrap_or_else(PoisonError::into_inner) = None;
        if let Some(file) = &self.file {
            let _ = std::fs::remove_file(file);
        }
    }

    fn memory_hit(&self, object_key: &str, epoch: u64) -> Option<Arc<IndexSnapshot>> {
        let memory = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        match memory.as_ref() {
            Some(cached) if cached.object_key == object_key && cached.epoch == epoch => {
                Some(Arc::clone(&cached.snapshot))
            }
            Some(_) | None => None,
        }
    }

    fn remember(&self, object_key: &str, epoch: u64, snapshot: &Arc<IndexSnapshot>) {
        *self.memory.lock().unwrap_or_else(PoisonError::into_inner) = Some(Cached {
            object_key: object_key.to_owned(),
            epoch,
            snapshot: Arc::clone(snapshot),
        });
    }

    async fn read_file(&self) -> Option<Vec<u8>> {
        let file = self.file.clone()?;
        tokio::task::spawn_blocking(move || read_at_most(&file, Some(MAX_FILE_BYTES)))
            .await
            .ok()?
            .ok()?
    }

    /// Write the disk copy, unless [`drop_disk_copy`](Self::drop_disk_copy) has
    /// been called since `drops` was read.
    async fn write_file(&self, object_key: &str, sealed: Vec<u8>, drops: u64) {
        let Some(file) = self.file.clone() else {
            return;
        };
        let Ok(key_len) = u32::try_from(object_key.len()) else {
            return;
        };
        let mut bytes = Vec::with_capacity(KEY_LEN_BYTES + object_key.len() + sealed.len());
        bytes.extend_from_slice(&key_len.to_be_bytes());
        bytes.extend_from_slice(object_key.as_bytes());
        bytes.extend_from_slice(&sealed);
        let dropped = Arc::clone(&self.drops);
        let written = tokio::task::spawn_blocking(move || {
            let written =
                write_atomically(&file, CHECKPOINT_TMP_PREFIX, CHECKPOINT_TMP_SUFFIX, &bytes);
            if dropped.load(Ordering::SeqCst) != drops {
                let _ = std::fs::remove_file(&file);
            }
            written
        })
        .await;
        if !matches!(written, Ok(Ok(()))) {
            tracing::debug!(
                "could not cache the index checkpoint locally; the next session downloads it"
            );
        }
    }
}

/// Best-effort sweep of `checkpoint-*.tmp` files in `dir` older than `max_age`.
fn sweep_stale_checkpoint_temps(dir: &Path, now: SystemTime, max_age: Duration) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let is_checkpoint_tmp = entry.file_name().to_str().is_some_and(|name| {
            name.starts_with(CHECKPOINT_TMP_PREFIX) && name.ends_with(CHECKPOINT_TMP_SUFFIX)
        });
        if !is_checkpoint_tmp {
            continue;
        }
        let is_stale = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > max_age);
        if is_stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Split a cache file into its object key and sealed bytes, or `None` for a
/// truncated or malformed file.
fn split_file(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len_prefix, rest) = bytes.split_at_checked(KEY_LEN_BYTES)?;
    let key_len = usize::try_from(u32::from_be_bytes(len_prefix.try_into().ok()?)).ok()?;
    rest.split_at_checked(key_len)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes"
    )]

    use super::*;
    use crate::crypto::seal;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const TEAM: &str = "cache-team";
    const OBJECT_KEY: &str = "cache-team/_snapshots/00000000000000000007";
    const NEWER_KEY: &str = "cache-team/_snapshots/00000000000000000008";
    const EPOCH: u64 = 0;

    fn team_key() -> SecretKey {
        SecretKey::from_bytes([9; 32])
    }

    fn fetched(
        object_key: &str,
        lamport: u64,
    ) -> Result<FetchedSnapshot, Box<dyn std::error::Error>> {
        let snapshot = IndexSnapshot {
            team: TEAM.to_owned(),
            last_lamport: lamport,
            vector_space: None,
            records: Vec::new(),
        };
        let plaintext = serde_json::to_vec(&snapshot)?;
        let sealed = seal(&team_key(), &plaintext, object_key.as_bytes())?;
        Ok(FetchedSnapshot {
            object_key: object_key.to_owned(),
            sealed,
            snapshot,
        })
    }

    fn cache_file() -> std::io::Result<(tempfile::TempDir, PathBuf)> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("checkpoint");
        Ok((dir, file))
    }

    /// A cache that wrote `OBJECT_KEY` to `file`, dropped so only disk remains.
    async fn written_to(file: &std::path::Path) -> TestResult {
        CheckpointCache::new(Some(file.to_path_buf()))
            .keep(
                fetched(OBJECT_KEY, 7)?,
                EPOCH,
                Persist::MemoryAndDisk,
                |_| false,
            )
            .await;
        Ok(())
    }

    async fn lamport_of(cache: &CheckpointCache, object_key: &str, epoch: u64) -> Option<u64> {
        cache
            .get(object_key, epoch, &team_key(), TEAM)
            .await
            .map(|snapshot| snapshot.last_lamport)
    }

    #[tokio::test]
    async fn serves_the_same_key_and_epoch_from_memory() -> TestResult {
        let cache = CheckpointCache::new(None);
        cache
            .keep(
                fetched(OBJECT_KEY, 7)?,
                EPOCH,
                Persist::MemoryAndDisk,
                |_| false,
            )
            .await;

        assert_eq!(lamport_of(&cache, OBJECT_KEY, EPOCH).await, Some(7));
        assert_eq!(lamport_of(&cache, NEWER_KEY, EPOCH).await, None);
        assert_eq!(
            lamport_of(&cache, OBJECT_KEY, EPOCH + 1).await,
            None,
            "a checkpoint opened under another epoch's key is not served"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_new_process_reads_the_disk_copy() -> TestResult {
        let (_dir, file) = cache_file()?;
        written_to(&file).await?;

        let fresh = CheckpointCache::new(Some(file));

        assert_eq!(lamport_of(&fresh, OBJECT_KEY, EPOCH).await, Some(7));
        Ok(())
    }

    #[tokio::test]
    async fn a_disk_copy_under_another_team_key_is_a_miss() -> TestResult {
        let (_dir, file) = cache_file()?;
        written_to(&file).await?;

        let fresh = CheckpointCache::new(Some(file));
        let other_key = SecretKey::from_bytes([1; 32]);

        assert!(
            fresh
                .get(OBJECT_KEY, EPOCH, &other_key, TEAM)
                .await
                .is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_tampered_disk_copy_is_a_miss() -> TestResult {
        let (_dir, file) = cache_file()?;
        written_to(&file).await?;
        let mut bytes = std::fs::read(&file)?;
        if let Some(last) = bytes.last_mut() {
            *last ^= 0xff;
        }
        std::fs::write(&file, bytes)?;

        let fresh = CheckpointCache::new(Some(file));

        assert_eq!(lamport_of(&fresh, OBJECT_KEY, EPOCH).await, None);
        Ok(())
    }

    #[tokio::test]
    async fn truncated_or_mis_prefixed_disk_copies_are_misses() -> TestResult {
        let (_dir, file) = cache_file()?;
        written_to(&file).await?;
        let whole = std::fs::read(&file)?;
        let mut oversized = whole.clone();
        oversized[..KEY_LEN_BYTES].copy_from_slice(&u32::MAX.to_be_bytes());

        for broken in [&whole[..2], &whole[..KEY_LEN_BYTES + 3], &oversized[..]] {
            std::fs::write(&file, broken)?;
            let fresh = CheckpointCache::new(Some(file.clone()));
            assert_eq!(lamport_of(&fresh, OBJECT_KEY, EPOCH).await, None);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_disk_copy_relabelled_to_another_key_is_a_miss() -> TestResult {
        // The sealed bytes are bound to their own object key as AAD, so a file
        // whose key prefix is rewritten to the newest listed key fails to open.
        let (_dir, file) = cache_file()?;
        let relabelled = FetchedSnapshot {
            object_key: NEWER_KEY.to_owned(),
            ..fetched(OBJECT_KEY, 7)?
        };
        CheckpointCache::new(Some(file.clone()))
            .keep(relabelled, EPOCH, Persist::MemoryAndDisk, |_| false)
            .await;

        let fresh = CheckpointCache::new(Some(file));

        assert_eq!(lamport_of(&fresh, NEWER_KEY, EPOCH).await, None);
        Ok(())
    }

    #[tokio::test]
    async fn memory_only_keeps_nothing_on_disk_and_removes_an_old_copy() -> TestResult {
        let (_dir, file) = cache_file()?;
        written_to(&file).await?;
        let cache = CheckpointCache::new(Some(file.clone()));

        cache
            .keep(fetched(NEWER_KEY, 8)?, EPOCH, Persist::MemoryOnly, |_| {
                false
            })
            .await;

        assert!(
            !file.exists(),
            "a redaction-bearing checkpoint must not stay on disk"
        );
        assert_eq!(lamport_of(&cache, NEWER_KEY, EPOCH).await, Some(8));
        Ok(())
    }

    #[tokio::test]
    async fn a_checkpoint_that_holds_a_redacted_note_never_reaches_disk() -> TestResult {
        let (_dir, file) = cache_file()?;
        let cache = CheckpointCache::new(Some(file.clone()));

        cache
            .keep(
                fetched(OBJECT_KEY, 7)?,
                EPOCH,
                Persist::MemoryAndDisk,
                |_| true,
            )
            .await;

        assert!(!file.exists());
        assert_eq!(lamport_of(&cache, OBJECT_KEY, EPOCH).await, Some(7));
        Ok(())
    }

    #[tokio::test]
    async fn a_redaction_during_the_write_removes_the_disk_copy() -> TestResult {
        let (_dir, file) = cache_file()?;
        let cache = CheckpointCache::new(Some(file.clone()));

        // A redact that lands right after the index was asked. Polled once, which
        // runs it up to its unlink (or, had it none, to its end).
        let redact = std::sync::Mutex::new(Box::pin(cache.drop_disk_copy()));
        cache
            .keep(
                fetched(OBJECT_KEY, 7)?,
                EPOCH,
                Persist::MemoryAndDisk,
                |_| {
                    let mut redact = redact.lock().unwrap_or_else(PoisonError::into_inner);
                    let _ = std::future::Future::poll(
                        redact.as_mut(),
                        &mut std::task::Context::from_waker(std::task::Waker::noop()),
                    );
                    false
                },
            )
            .await;

        assert!(!file.exists(), "the overtaken write must not stay on disk");
        Ok(())
    }

    #[tokio::test]
    async fn forget_clears_both_layers() -> TestResult {
        let (_dir, file) = cache_file()?;
        let cache = CheckpointCache::new(Some(file.clone()));
        cache
            .keep(
                fetched(OBJECT_KEY, 7)?,
                EPOCH,
                Persist::MemoryAndDisk,
                |_| false,
            )
            .await;

        cache.forget();

        assert_eq!(lamport_of(&cache, OBJECT_KEY, EPOCH).await, None);
        assert!(!file.exists());
        Ok(())
    }

    #[test]
    fn new_sweeps_only_stale_checkpoint_temps_and_spares_fresh_ones() -> TestResult {
        let (dir, file) = cache_file()?;
        let stale_checkpoint_tmp = dir.path().join("checkpoint-0011223344556677.tmp");
        let fresh_checkpoint_tmp = dir.path().join("checkpoint-8899aabbccddeeff.tmp");
        let stale_cache_tmp = dir.path().join("cache-0011223344556677.tmp");

        std::fs::write(&stale_checkpoint_tmp, b"abandoned two hours ago")?;
        std::fs::write(&fresh_checkpoint_tmp, b"in-flight right now")?;
        std::fs::write(&stale_cache_tmp, b"belongs to CachingBlobStore")?;

        let two_hours_ago = SystemTime::now() - Duration::from_hours(2);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&stale_checkpoint_tmp)?
            .set_modified(two_hours_ago)?;
        std::fs::OpenOptions::new()
            .write(true)
            .open(&stale_cache_tmp)?
            .set_modified(two_hours_ago)?;

        let _cache = CheckpointCache::new(Some(file));

        assert!(
            !stale_checkpoint_tmp.exists(),
            "checkpoint-*.tmp older than 1 hour must be swept"
        );
        assert!(
            fresh_checkpoint_tmp.exists(),
            "fresh in-flight checkpoint-*.tmp must be left untouched"
        );
        assert!(
            stale_cache_tmp.exists(),
            "non-checkpoint temp files must be left untouched"
        );
        Ok(())
    }
}
