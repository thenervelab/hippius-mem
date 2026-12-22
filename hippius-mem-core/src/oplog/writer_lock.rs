//! Cross-process serialization of one machine's op-log writes, plus the shared
//! chain tip that makes serializing them worth anything.
//!
//! # The defect this closes
//!
//! [`MemoryStore::writer`](crate::MemoryStore) is a per-INSTANCE `tokio::Mutex`,
//! and this product registers its MCP server USER-GLOBALLY (`hippius-mem install`
//! writes one entry; see `docs/REFERENCE.md`), so every concurrent agent session
//! boots its own server process from the same config under the SAME author key.
//! Two of those processes minting before either syncs produce two ops with the
//! same `prev_op_hash` — a self-fork. `quarantine_broken_chains` then keeps the
//! taller genesis-rooted branch and orphans the other, so the losing branch's ops
//! are dropped from convergence FOR GOOD and must be re-issued. Unlike a racing
//! head PUT, it does not self-clear.
//!
//! Concurrent same-identity writers are therefore the ordinary consequence of
//! running two sessions, not a misconfiguration anyone opted into, which is why
//! "run one identity per process" was never advice a user could act on.
//!
//! # Why a lock alone would have fixed nothing
//!
//! This is the part worth reading twice. Serializing the two critical sections is
//! necessary and NOT sufficient: each process mints from its own in-memory
//! `OpClock`, so the second one to take the lock still holds the pre-race
//! `my_last_hash` and still chains to it. It forks exactly as before, only more
//! politely. A lock closes the interleaving; it does nothing about the staleness,
//! and the staleness is what forks the chain.
//!
//! So this module ships two things that are only useful together: an advisory
//! lock, and a tip file recording each author's chain tip on this machine
//! ([`SharedTip`]) that every process re-reads under that lock before it mints.
//! The tip is written after a successful APPEND, not after the head publish, because the op is
//! durable at that point and it is the durable op the next writer must chain to.
//! That distinction is why this cannot reuse
//! [`HeadWatermarks`](super::HeadWatermarks), whose marks deliberately advance
//! only after a successful head PUT, so a write whose best-effort head publish
//! failed would leave the next process chaining to a stale tip. It is also a
//! different trust domain: a watermark mark is evidence in an audit that names an
//! identity, so laundering an unverified value into it manufactures an accusation.
//! This file is chaining bookkeeping about our OWN durable ops and is never
//! evidence about anyone.
//!
//! # One entry per author and endpoint, one file per bucket
//!
//! The lock file lives in the team's state directory, keyed on the team name, so
//! two author seeds writing the same team from one machine (a second agent seed,
//! a CI runner with a shared `HOME`, `import` under another identity) share it.
//! The 0.7.1 tip file stored a single tip with no author, and the second author
//! adopted the first author's op as its own `prev_op_hash`, so both chains broke.
//! This build stores [`AuthorTip`]s per author key, and a reader can only look
//! up its own key, so it never chains to another author's op.
//!
//! The same team name can also name two different buckets (a staging bucket and
//! the production one, under one seed). A tip recorded for one bucket names an op
//! the other bucket does not hold, so chaining to it breaks the chain there. The
//! binary therefore gives each bucket its own tip file
//! (`TeamProfile::writer_lock` derives the name from the bucket name, or a local
//! vault's root); the lock file stays shared, which only orders the writes.
//!
//! The file is named after the bucket and not after the endpoint URL, because
//! one bucket reached through two URLs (a trailing slash, a host alias, a proxy
//! on another port) is still one chain per author. Keyed on the URL, two live
//! sessions on such URLs serialized on the lock, each read its own file, each
//! chained to its own stale tip, and the author's chain forked, so acknowledged
//! writes were dropped.
//!
//! A bucket name alone does not identify a bucket, though: two gateways can each
//! hold a bucket of that name (a local test gateway and the production one). So
//! an author has one entry per endpoint ([`WriterLock::new`]'s `endpoint`), and
//! a record replaces only this endpoint's entry: a write through one gateway
//! never erases another gateway's committed tip or pending op. Entries recorded
//! through other endpoints are reported apart
//! ([`TipSnapshot::via_other_endpoint`]), and the store uses one only after it
//! finds an op the entry names in the bucket it is writing to: a GET of the op's
//! key, compared by hash, after evicting any local cached copy (the local op cache
//! is keyed by team, so it could answer for another bucket of the same name). An
//! entry that fails the check is left in place and ignored for this write. One
//! that passes names this bucket's chain, so the next record drops it
//! (`absorbed`) and this endpoint's entry carries the chain on.
//!
//! What this guarantees: on a gateway whose GET is read-after-write consistent
//! (S3, `MinIO` and versitygw are; the Hippius gateway is not measured), a session
//! sees every op another endpoint recorded for this bucket, and never chains to
//! an op of another bucket of the same name. What it does not: an entry from
//! another endpoint is checked by its pending op and by its committed op when the
//! entry knows that op's id (`AuthorTip::committed_op_id`); an entry whose pending
//! op has not landed and whose committed op id is unknown is ignored, so a late
//! PUT of that op can still fork. Writing through one endpoint costs nothing
//! extra; a write whose entry is older than another endpoint's costs one or two
//! GETs.
//!
//! # Running beside 0.7.1
//!
//! A 0.7.1 process on the same machine reads and writes `writer-tip.json`
//! (version 1, one tip, no author) and knows nothing of this build's file. 0.7.1
//! adopts whatever tip that file holds when it is newer than its own, whoever's
//! op it names. So this build writes its committed tip there only while the file
//! is absent or names this author's previous committed tip in this bucket,
//! and then only above the Lamport there (0.7.1's own rule): a 0.7.1
//! process under the same seed then chains to this build's ops, and one under
//! another seed, or for another bucket, is never handed an op that is not its
//! own. (An absent file is the one exception: a 0.7.1 process of another seed
//! that has not written yet adopts the first tip it finds there, as it would
//! one written by a 0.7.1 process.) What this build writes carries a `format`
//! field 0.7.1 ignores and drops when it rewrites the file.
//!
//! In the other direction this build cannot tell whose op a version-1 tip
//! names, so it never adopts one. It remembers what the file held at its own
//! last record; when the file has changed since and lacks the `format` field, an
//! older process wrote here, and this build also reads its own published head
//! and takes whichever tip is newer. That covers every 0.7.1 write whose head
//! publish succeeded; a 0.7.1 write whose head publish failed can still fork,
//! exactly as it could between two 0.7.1 processes. 0.7.1 never touches this
//! build's file, so the per-author entries and their pending ops survive a
//! mixed-version rollout.
//!
//! # The pending op: a write that may have landed
//!
//! A process killed after its op PUT reached the bucket but before it recorded
//! the tip leaves a durable op that no local file names. A PUT still in flight
//! when the writer died can also land later, after any check the next writer
//! makes. Either way, the next writer on this machine would mint from the older
//! tip and fork the chain against that op, and the fork's tie-break keeps the
//! older op, so the next writer's ACKNOWLEDGED op was the one dropped.
//!
//! So the writer records the whole signed op it is about to append as
//! [`AuthorTip::pending`] before the append, and the next writer under that
//! author that finds a pending op completes it: it PUTs the same signed bytes
//! (an op key is immutable and the bytes are identical, so this is idempotent
//! against the original PUT, whenever that lands) and chains to it. The chain
//! then holds that op on every path, so no late PUT can fork it. The cost is
//! that an op whose append was reported as failed, or whose writer died, still
//! lands; the failed write's caller is told its outcome is unknown, not that it
//! failed.
//!
//! # The revision
//!
//! Every record also replaces the file's [`TipSnapshot::revision`] with a fresh
//! random id. A process that read the revision before a sync and still sees it
//! under the lock knows nothing was recorded on this machine since that sync
//! began, so its index holds every op this machine's processes committed; that
//! is what makes an edit's `expected_version` check exact against this
//! machine's processes (`MemoryStore::commit_edit`). A random id rather than a
//! counter, so a file that is set aside and restarted can never repeat a value
//! a process remembers.
//!
//! # What is closed, and what is emphatically not
//!
//! Closed: two or more processes of this build on ONE machine sharing one state
//! directory, under one author key or several: the routine case this product's
//! own registration model produces.
//!
//! Not closed: the same identity writing from two MACHINES. Nothing local can see
//! the other machine, and closing it needs a compare-and-swap the store does not
//! use. The console sub-key onboarding is the answer there, because it gives
//! each machine a distinct author key and so removes the shared chain entirely.
//!
//! A machine whose state directory does not resolve, or whose lock file cannot be
//! opened or locked at all, degrades to the previous behaviour (unserialized, fork
//! possible) with a warning the caller reports. A peer holding the lock past
//! [`ACQUIRE_TIMEOUT`] does NOT degrade: the write fails with
//! [`MemError::WriterLockBusy`] before anything is appended. Minting without the
//! lock while a live peer holds it forks the chain against that peer's write,
//! and the fork can drop either side, so an acknowledged write could vanish. A
//! retryable error the caller sees is the better product.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::domain::Blake3Hash;
use crate::error::MemError;
use crate::oplog::{Op, VerifyingKey};
use crate::ulid::Ulid;

/// Version tag written into this build's tip file. A file with another version
/// is read as holding no entries (warned) and set aside before it is replaced,
/// as an undecodable one is: a local file must never be able to brick the write
/// path, and the copy keeps what it held.
///
/// Version 2 was an unreleased 0.8.0 build's file, named after the endpoint URL
/// (`writer-tip-v2-{location}.json`) and with no endpoint per entry. This build
/// does not read those files and never writes them: its own file has another
/// name (`writer-tip-v3-{bucket}.json`), so a version 2 file only goes stale and
/// can be deleted. A process starting fresh reads its chain tip from the op-log
/// when it syncs, so nothing in a version 2 file is needed.
const TIP_FILE_VERSION: u32 = 3;

/// The version 0.7.1 and earlier read and write in the legacy tip file.
const LEGACY_TIP_FILE_VERSION: u32 = 1;

/// How long [`WriterLock::acquire`] waits for a peer to finish before failing the
/// write with [`MemError::WriterLockBusy`].
///
/// The critical section it waits on holds an op-log append and a head publish:
/// two gateway round trips, each hundreds of milliseconds on the Hippius gateway,
/// plus small local file writes. So one peer normally holds the lock for well
/// under 2 s, and queueing behind a handful of concurrent agent sessions stays
/// under 10 s. 30 s is three times that queue (the 0.7.1 value, 10 s, failed a
/// writer behind a gateway at about 5 s per PUT), and stays well below the
/// minutes an MCP client waits for a tool call. Chosen by that arithmetic, not
/// measured.
///
/// Deliberately not derived from the S3 timeouts: a peer stuck on a hung gateway
/// can hold the lock for about a minute per request (`S3_FIRST_BYTE_TIMEOUT`
/// times three attempts, plus backoff), and a waiter that outlasted it would only
/// hang on the same gateway next. Failing the waiter at 30 s with an error that
/// names the slow-gateway case is the more useful answer.
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(30);

/// Gap between `try_lock` attempts while waiting.
///
/// Polling rather than a blocking `File::lock` because the caller is inside an
/// async write path: a blocking lock would park a runtime worker thread for the
/// length of another process's gateway round-trips. At this interval the wait
/// costs at most a few hundred wakeups, against I/O measured in hundreds of
/// milliseconds.
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// One author's most recent durable op on its chain, as recorded on this machine.
///
/// `lamport` is the op's own Lamport value (what its head pointer would carry),
/// NOT the highest Lamport observed across the team: the two differ whenever a
/// teammate is ahead, and comparing against the wrong one would either adopt a
/// stale tip or refuse a fresh one.
///
/// Also the shape of the legacy (version 1) file's single tip, so the bytes this
/// build writes there are the ones 0.7.1 parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SharedTip {
    /// Lamport value of the op this tip names.
    pub(crate) lamport: u64,
    /// [`Op::hash`] of that op: the next op's `prev_op_hash`.
    pub(crate) tip_hash: Blake3Hash,
}

/// One author's entry in the tip file, for one endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AuthorTip {
    /// The newest op this machine knows is durable. `lamport: 0` with
    /// [`GENESIS_PREV`](super::GENESIS_PREV) means "no op yet".
    pub(crate) committed: SharedTip,
    /// The [`Op::op_id`] of the committed op, when the entry was recorded from
    /// that op; `None` when the tip came from a head pointer or a sync, or there
    /// is no op yet. With it, the op's object key is known, so another endpoint
    /// can check that its bucket holds the op.
    pub(crate) committed_op_id: Option<Ulid>,
    /// The signed op being appended when the entry was last written, if its
    /// outcome was never recorded. See the module docs.
    pub(crate) pending: Option<Op>,
}

/// This build's tip file: a version tag, the revision, what the legacy file
/// held after this build's last write, and one entry per author key and
/// endpoint.
#[derive(Debug, Serialize, Deserialize)]
struct TipFile {
    /// Always [`TIP_FILE_VERSION`] when written by this build.
    version: u32,
    /// Replaced on every write; see the module docs.
    revision: Ulid,
    /// The legacy file's tip as this build last left it, `None` when it had
    /// none. A different value now means an older process wrote it since.
    legacy_tip: Option<SharedTip>,
    /// Each author's entries, keyed by the author's public key (hex on disk),
    /// then by the endpoint id that recorded them ([`WriterLock::new`]).
    authors: HashMap<VerifyingKey, HashMap<String, AuthorTip>>,
}

/// Just the version tag, read first so another version is recognised instead
/// of reported as undecodable.
#[derive(Debug, Deserialize)]
struct TipFileVersion {
    version: u32,
}

/// The legacy file's shape: what 0.7.1 reads and writes, plus a field it
/// ignores (it has no `deny_unknown_fields`) and drops when it rewrites the file.
#[derive(Debug, Serialize, Deserialize)]
struct LegacyTipFile {
    version: u32,
    tip: SharedTip,
    /// [`TIP_FILE_VERSION`] when this build wrote the file; absent when 0.7.1
    /// or earlier did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    format: Option<u32>,
}

/// What the legacy file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LegacyTip {
    tip: SharedTip,
    /// Whether this build wrote it (the `format` field is present).
    by_this_build: bool,
}

/// Why this build's tip file could not be used.
#[derive(Debug)]
enum TipFileError {
    /// Reading it failed: possibly transient, and the bytes may be fine.
    Unreadable(std::io::Error),
    /// It was read and is not a file of this version.
    Unusable(String),
}

impl std::fmt::Display for TipFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(err) => write!(f, "cannot read it: {err}"),
            Self::Unusable(reason) => f.write_str(reason),
        }
    }
}

/// An author's entry recorded through another endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OtherEndpointTip {
    /// The id of the endpoint that recorded it.
    pub(crate) endpoint: String,
    /// The entry.
    pub(crate) tip: AuthorTip,
}

/// What the tip files held when read under the lock.
#[derive(Debug, Default)]
pub(crate) struct TipSnapshot {
    /// Each author's entry recorded through this lock's endpoint.
    pub(crate) authors: HashMap<VerifyingKey, AuthorTip>,
    /// Each author's entries recorded through other endpoints. One names ops
    /// in this bucket only if its endpoint reaches this bucket, so it must be
    /// checked against the bucket before use; see the module docs.
    pub(crate) via_other_endpoint: HashMap<VerifyingKey, Vec<OtherEndpointTip>>,
    /// The file's revision, `None` before this build first wrote it.
    pub(crate) revision: Option<Ulid>,
    /// Whether a process that does not write this build's file (0.7.1 or
    /// earlier) wrote the legacy file since this build last did.
    pub(crate) legacy_written_by_older_build: bool,
}

/// The advisory write lock for one team profile on one machine, and the tip
/// files it guards.
///
/// Constructed by the binary, which owns every path decision; this crate performs
/// no environment or XDG lookup of its own, the same division
/// [`HeadWatermarks`](super::HeadWatermarks) uses.
#[derive(Debug, Clone)]
pub struct WriterLock {
    /// The `flock` target. Its CONTENT is never read or written: only the inode
    /// matters. Deliberately a different file from the tip files, because those
    /// are replaced by an atomic temp+rename, which swaps the inode and would
    /// leave every waiter holding a lock on a file nobody else can see.
    lock_path: PathBuf,
    /// Where this build's [`TipFile`] for one bucket is persisted.
    tip_path: PathBuf,
    /// The version-1 file 0.7.1 reads and writes; kept current for it.
    legacy_tip_path: PathBuf,
    /// The id of the endpoint this process reaches the bucket through, stored
    /// with every entry it records.
    endpoint: String,
    /// How long `acquire` waits for a peer. [`ACQUIRE_TIMEOUT`] outside tests.
    acquire_timeout: Duration,
}

/// Proof that the caller holds the cross-process write lock.
///
/// The tip accessors live here rather than on [`WriterLock`] so "only under the
/// lock" is a type-level fact instead of a doc-comment precondition. Reading the
/// tip outside the lock would race a peer's write of it, which is the whole
/// failure this module exists to remove.
///
/// The lock is released when this is dropped, or when a [`record`](Self::record)
/// that outlives it is done, and on a crash too, since the OS reclaims a `flock` the moment the holding descriptor closes, so a killed
/// process can never leave a stale lock a later run must break.
#[derive(Debug)]
pub(crate) struct WriterLockGuard<'a> {
    /// Held purely for the `flock` attached to its descriptor.
    /// Shared with a running [`record`](Self::record), so the lock outlives a
    /// caller that is cancelled while its files are being written.
    file: Arc<std::fs::File>,
    /// Where to read and write the guarded tip.
    lock: &'a WriterLock,
}

impl WriterLock {
    /// Build the lock over `lock_path`, with this build's tip file at `tip_path`
    /// and the file older builds use at `legacy_tip_path`.
    ///
    /// `tip_path` should be distinct per bucket and the same for every endpoint
    /// that reaches it; `endpoint` names the endpoint this process uses, in any
    /// stable form that is not secret. See the module docs.
    #[must_use]
    pub fn new(
        lock_path: PathBuf,
        tip_path: PathBuf,
        legacy_tip_path: PathBuf,
        endpoint: String,
    ) -> Self {
        Self {
            lock_path,
            tip_path,
            legacy_tip_path,
            endpoint,
            acquire_timeout: ACQUIRE_TIMEOUT,
        }
    }

    /// A lock that gives up after `timeout`, so a test of the busy path does not
    /// wait the production 30 s.
    #[cfg(test)]
    pub(crate) fn with_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    /// Take the lock, waiting up to [`ACQUIRE_TIMEOUT`] for a peer to release it.
    ///
    /// `Ok(None)` means "proceed unserialized": the lock file could not be
    /// created, opened or locked at all (no peer is known to hold it). That case
    /// is warned here, and the caller reports it with the write's result.
    ///
    /// # Errors
    ///
    /// [`MemError::WriterLockBusy`] when a peer held the lock for the whole wait.
    /// Nothing has been written at that point, so the caller can retry.
    pub(crate) async fn acquire(&self) -> Result<Option<WriterLockGuard<'_>>, MemError> {
        match crate::file_lock::acquire_exclusive(
            &self.lock_path,
            self.acquire_timeout,
            POLL_INTERVAL,
        )
        .await
        {
            Ok(file) => Ok(Some(WriterLockGuard {
                file: Arc::new(file),
                lock: self,
            })),
            Err(crate::file_lock::LockAcquireError::Open(err)) => {
                tracing::warn!(
                    path = %self.lock_path.display(),
                    error = %err,
                    "could not open the local writer lock; this write proceeds unserialized, so \
                     if another process on this machine is writing under the same identity the \
                     two can fork this author's chain"
                );
                Ok(None)
            }
            Err(crate::file_lock::LockAcquireError::Lock(err)) => {
                tracing::warn!(
                    path = %self.lock_path.display(),
                    error = %err,
                    "the local writer lock could not be taken; this write proceeds \
                     unserialized and may fork this author's chain against a concurrent \
                     process on this machine"
                );
                Ok(None)
            }
            Err(crate::file_lock::LockAcquireError::Busy) => Err(MemError::WriterLockBusy {
                path: self.lock_path.clone(),
                waited: self.acquire_timeout,
            }),
        }
    }

    /// The tip file's current revision, read WITHOUT the lock: `None` when the
    /// file is absent or unusable.
    ///
    /// Safe without the lock because the file is only ever replaced by an atomic
    /// rename, so this sees one whole version. A caller reads it before a sync
    /// and compares it under the lock later; see the module docs.
    pub(crate) fn revision(&self) -> Option<Ulid> {
        read_tip_file(&self.tip_path)
            .ok()
            .flatten()
            .map(|file| file.revision)
    }
}

impl WriterLockGuard<'_> {
    /// What the tip files hold now.
    ///
    /// An unusable file is warned and read as holding no entries rather than
    /// surfaced: the caller then falls back to the author's published head.
    /// Erroring instead would let anyone able to corrupt one local file stop the
    /// machine writing.
    pub(crate) fn snapshot(&self) -> TipSnapshot {
        let file = match read_tip_file(&self.lock.tip_path) {
            Ok(file) => file,
            Err(reason) => {
                tracing::warn!(
                    path = %self.lock.tip_path.display(),
                    %reason,
                    "ignoring the writer tip file for this write; this author's published head \
                     is used instead"
                );
                None
            }
        };
        let Some(file) = file else {
            return TipSnapshot::default();
        };

        let legacy_now = read_legacy_tip(&self.lock.legacy_tip_path);
        let mut snapshot = TipSnapshot {
            legacy_written_by_older_build: legacy_now
                .is_some_and(|legacy| !legacy.by_this_build && Some(legacy.tip) != file.legacy_tip),
            revision: Some(file.revision),
            ..TipSnapshot::default()
        };
        for (author, entries) in file.authors {
            for (endpoint, tip) in entries {
                if endpoint == self.lock.endpoint {
                    snapshot.authors.insert(author, tip);
                } else {
                    snapshot
                        .via_other_endpoint
                        .entry(author)
                        .or_default()
                        .push(OtherEndpointTip { endpoint, tip });
                }
            }
        }
        snapshot
    }

    /// Replace `author`'s entry for this lock's endpoint with `tip`, drop the
    /// author's entries for the `absorbed` endpoints (ones the caller found to
    /// name this bucket's ops, so `tip` carries their chain on), keep every
    /// other entry, and return the file's new revision.
    ///
    /// A committed entry (no pending op) is also written to the legacy file
    /// under the rule the module docs give (absent, or naming the committed tip
    /// this endpoint's entry held before, and only above its Lamport), so a
    /// 0.7.1 process under this seed chains to it. Only this endpoint's entry
    /// counts: another endpoint's may be another bucket's. In a write, the
    /// pending record before the append holds the tip the op chained from, so
    /// that is what the legacy file is compared with. A failure there is
    /// warned: the legacy file serves only older builds.
    ///
    /// Runs on the blocking pool, since it waits for the disk (`fsync`). The lock
    /// stays held until that is done, even when this future is dropped.
    ///
    /// The read-modify-write is safe because only a lock holder writes the
    /// files. Both are replaced atomically; this build's file is also fsynced
    /// with its directory, so a recorded pending op survives a power loss.
    ///
    /// # Errors
    ///
    /// [`MemError::WriterTip`] if this build's tip file cannot be read (other
    /// than absent) or written. A file that reads but is unusable is set aside
    /// and replaced instead.
    pub(crate) async fn record(
        &self,
        author: VerifyingKey,
        tip: AuthorTip,
        absorbed: &[String],
    ) -> Result<Ulid, MemError> {
        let held = Arc::clone(&self.file);
        let lock = self.lock.clone();
        let absorbed = absorbed.to_vec();
        let tip_path = lock.tip_path.clone();
        tokio::task::spawn_blocking(move || {
            let recorded = lock.write_tip(author, tip, &absorbed);
            drop(held);
            recorded
        })
        .await
        .unwrap_or_else(|err| {
            Err(MemError::WriterTip {
                path: tip_path,
                source: std::io::Error::other(err),
            })
        })
    }
}

impl WriterLock {
    /// The file work of [`WriterLockGuard::record`], for a holder of the lock.
    fn write_tip(
        &self,
        author: VerifyingKey,
        tip: AuthorTip,
        absorbed: &[String],
    ) -> Result<Ulid, MemError> {
        let lock = self;
        let mut authors = match read_tip_file(&lock.tip_path) {
            Ok(file) => file.map(|file| file.authors).unwrap_or_default(),
            Err(TipFileError::Unusable(reason)) => {
                crate::atomic_file::set_aside(&lock.tip_path, &reason);
                HashMap::new()
            }
            // Replacing a file that may be fine would drop every other author's
            // entry, their pending ops included.
            Err(TipFileError::Unreadable(source)) => {
                return Err(MemError::WriterTip {
                    path: lock.tip_path.clone(),
                    source,
                });
            }
        };

        let legacy_now = read_legacy_tip(&lock.legacy_tip_path);
        let entries = authors.entry(author).or_default();
        let previous = entries.get(&lock.endpoint).map(|entry| entry.committed);
        let names_this_author = legacy_now.is_none_or(|legacy| Some(legacy.tip) == previous);
        let legacy_tip = if tip.pending.is_none() && names_this_author {
            write_legacy_tip(&lock.legacy_tip_path, legacy_now, tip.committed)
        } else {
            legacy_now.map(|legacy| legacy.tip)
        };
        for endpoint in absorbed {
            entries.remove(endpoint);
        }
        entries.insert(lock.endpoint.clone(), tip);

        let file = TipFile {
            version: TIP_FILE_VERSION,
            revision: Ulid::new(),
            legacy_tip,
            authors,
        };
        let write = serde_json::to_vec(&file)
            .map_err(std::io::Error::other)
            .and_then(|bytes| {
                crate::atomic_file::write_durably(&lock.tip_path, ".writer-tip-", ".tmp", &bytes)
            });
        write.map_err(|source| MemError::WriterTip {
            path: lock.tip_path.clone(),
            source,
        })?;

        Ok(file.revision)
    }
}

/// This build's tip file at `path`: `Ok(None)` when it does not exist.
fn read_tip_file(path: &Path) -> Result<Option<TipFile>, TipFileError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        // Never written: the normal first-write state, and not a fault.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(TipFileError::Unreadable(err)),
    };

    match serde_json::from_slice::<TipFileVersion>(&bytes) {
        Ok(probe) if probe.version == TIP_FILE_VERSION => {}
        Ok(probe) => {
            return Err(TipFileError::Unusable(format!(
                "it carries version {}, and this build reads version {TIP_FILE_VERSION}",
                probe.version
            )));
        }
        Err(err) => return Err(TipFileError::Unusable(format!("it does not decode: {err}"))),
    }

    serde_json::from_slice::<TipFile>(&bytes)
        .map(Some)
        .map_err(|err| TipFileError::Unusable(format!("it does not decode: {err}")))
}

/// What the legacy file holds, or `None` when it is absent or unusable. Never
/// warned: the file belongs to older builds, and this one only compares it.
fn read_legacy_tip(path: &Path) -> Option<LegacyTip> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice::<LegacyTipFile>(&bytes)
        .ok()
        .filter(|file| file.version == LEGACY_TIP_FILE_VERSION)
        .map(|file| LegacyTip {
            tip: file.tip,
            by_this_build: file.format.is_some(),
        })
}

/// Write `tip` to the legacy file, which holds `current`, when its Lamport is
/// above the one there, and return the tip the file holds afterwards.
fn write_legacy_tip(path: &Path, current: Option<LegacyTip>, tip: SharedTip) -> Option<SharedTip> {
    let current = current.map(|legacy| legacy.tip);
    if current.is_some_and(|current| current.lamport >= tip.lamport) {
        return current;
    }

    let file = LegacyTipFile {
        version: LEGACY_TIP_FILE_VERSION,
        tip,
        format: Some(TIP_FILE_VERSION),
    };
    let write = serde_json::to_vec(&file)
        .map_err(std::io::Error::other)
        .and_then(|bytes| {
            crate::atomic_file::write_atomically(path, ".writer-tip-legacy-", ".tmp", &bytes)
        });
    match write {
        Ok(()) => Some(tip),
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "could not update the legacy writer tip file that hippius-mem 0.7.1 and earlier \
                 read; an older process on this machine may fork this author's chain"
            );
            current
        }
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test, not a crash to avoid"
    )]

    use super::*;
    use crate::oplog::GENESIS_PREV;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn lock_in(dir: &Path) -> WriterLock {
        lock_via(dir, "endpoint-a")
    }

    /// The lock for the test bucket, reached through `endpoint`.
    fn lock_via(dir: &Path, endpoint: &str) -> WriterLock {
        WriterLock::new(
            dir.join("writer.lock"),
            dir.join("writer-tip-v3-test.json"),
            dir.join("writer-tip.json"),
            endpoint.to_owned(),
        )
    }

    fn shared(lamport: u64) -> SharedTip {
        SharedTip {
            lamport,
            tip_hash: crate::crypto::content_hash(&lamport.to_le_bytes()),
        }
    }

    fn tip(lamport: u64) -> AuthorTip {
        AuthorTip {
            committed: shared(lamport),
            committed_op_id: None,
            pending: None,
        }
    }

    /// 0.7.1's reader, field for field: what it decodes from the legacy file.
    #[derive(Deserialize)]
    struct V071TipFile {
        version: u32,
        tip: SharedTip,
    }

    fn read_as_v071(dir: &Path) -> Result<V071TipFile, Box<dyn std::error::Error>> {
        Ok(serde_json::from_slice(&std::fs::read(
            dir.join("writer-tip.json"),
        )?)?)
    }

    #[tokio::test]
    async fn each_author_reads_back_only_its_own_entry() -> TestResult {
        let dir = tempfile::tempdir()?;
        let lock = lock_in(dir.path());
        let alice = VerifyingKey::new([1; 32]);
        let bob = VerifyingKey::new([2; 32]);

        let guard = lock.acquire().await?.ok_or("lock must be available")?;
        guard.record(alice, tip(3), &[]).await?;
        guard.record(bob, tip(7), &[]).await?;

        let authors = guard.snapshot().authors;
        assert_eq!(authors.get(&alice), Some(&tip(3)));
        assert_eq!(authors.get(&bob), Some(&tip(7)));
        assert_eq!(authors.get(&VerifyingKey::new([3; 32])), None);
        Ok(())
    }

    /// An entry recorded through another endpoint may be another bucket's, so
    /// it is never reported as this endpoint's, and a record through this
    /// endpoint keeps it unless the caller says it was absorbed. Other authors'
    /// entries are untouched either way.
    ///
    /// Regression test: the store chained to an entry without knowing which
    /// endpoint had written it, and then one entry per author meant a write
    /// through one gateway erased another gateway's pending op.
    #[tokio::test]
    async fn entries_from_other_endpoints_are_kept_apart_until_absorbed() -> TestResult {
        let dir = tempfile::tempdir()?;
        let alice = VerifyingKey::new([1; 32]);
        let bob = VerifyingKey::new([2; 32]);
        let other_a = |tip| OtherEndpointTip {
            endpoint: "endpoint-a".to_owned(),
            tip,
        };

        let via_a = lock_via(dir.path(), "endpoint-a");
        let guard = via_a.acquire().await?.ok_or("lock must be available")?;
        guard.record(alice, tip(3), &[]).await?;
        guard.record(bob, tip(5), &[]).await?;
        drop(guard);

        let via_b = lock_via(dir.path(), "endpoint-b");
        let guard = via_b.acquire().await?.ok_or("lock must be available")?;
        let seen = guard.snapshot();
        assert!(seen.authors.is_empty(), "{seen:?}");
        assert_eq!(seen.via_other_endpoint[&alice], [other_a(tip(3))]);
        assert_eq!(seen.via_other_endpoint[&bob], [other_a(tip(5))]);

        guard.record(alice, tip(4), &[]).await?;
        let seen = guard.snapshot();
        assert_eq!(seen.authors.get(&alice), Some(&tip(4)));
        assert_eq!(seen.via_other_endpoint[&alice], [other_a(tip(3))], "kept");

        guard
            .record(alice, tip(6), &["endpoint-a".to_owned()])
            .await?;
        let seen = guard.snapshot();
        assert_eq!(seen.authors.get(&alice), Some(&tip(6)));
        assert!(!seen.via_other_endpoint.contains_key(&alice), "absorbed");
        assert_eq!(seen.via_other_endpoint[&bob], [other_a(tip(5))]);
        Ok(())
    }

    /// 0.7.1 reads only the legacy file, so a committed tip must land there in
    /// the exact shape 0.7.1 decodes, and only when it is newer, as 0.7.1 itself
    /// writes it. A pending record must not touch it.
    #[tokio::test]
    async fn a_committed_tip_is_written_where_0_7_1_reads_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let lock = lock_in(dir.path());
        let alice = VerifyingKey::new([1; 32]);
        let guard = lock.acquire().await?.ok_or("lock must be available")?;

        guard.record(alice, tip(4), &[]).await?;
        let v071 = read_as_v071(dir.path())?;
        assert_eq!(v071.version, 1);
        assert_eq!(v071.tip, shared(4));

        guard.record(alice, tip(2), &[]).await?;
        assert_eq!(read_as_v071(dir.path())?.tip, shared(4), "never moved back");

        let pending = AuthorTip {
            committed: shared(4),
            committed_op_id: None,
            pending: Some(crate::oplog::test_support::signed_op(5)),
        };
        guard.record(alice, pending.clone(), &[]).await?;
        assert_eq!(
            read_as_v071(dir.path())?.tip,
            shared(4),
            "pending is not durable"
        );
        assert_eq!(guard.snapshot().authors.get(&alice), Some(&pending));
        Ok(())
    }

    /// 0.7.1 adopts whatever the legacy file names, so this build never puts
    /// one author's tip where the file names another author's op, or another
    /// bucket's: a 0.7.1 process of that author would chain to it.
    ///
    /// Regression test: every committed record of any author, for any bucket,
    /// went into the legacy file.
    #[tokio::test]
    async fn the_legacy_file_only_ever_advances_the_author_it_names() -> TestResult {
        let dir = tempfile::tempdir()?;
        let here = lock_in(dir.path());
        let elsewhere = WriterLock::new(
            dir.path().join("writer.lock"),
            dir.path().join("writer-tip-v3-other-bucket.json"),
            dir.path().join("writer-tip.json"),
            "endpoint-a".to_owned(),
        );
        let alice = VerifyingKey::new([1; 32]);
        let bob = VerifyingKey::new([2; 32]);

        let guard = here.acquire().await?.ok_or("lock must be available")?;
        guard.record(alice, tip(4), &[]).await?;
        guard.record(bob, tip(9), &[]).await?;
        assert_eq!(read_as_v071(dir.path())?.tip, shared(4), "not bob's");
        guard.record(alice, tip(5), &[]).await?;
        assert_eq!(
            read_as_v071(dir.path())?.tip,
            shared(5),
            "alice advances her own"
        );
        drop(guard);

        let other = elsewhere.acquire().await?.ok_or("lock must be available")?;
        other.record(alice, tip(7), &[]).await?;
        assert_eq!(
            read_as_v071(dir.path())?.tip,
            shared(5),
            "not another bucket's"
        );
        assert!(
            !other.snapshot().legacy_written_by_older_build,
            "a write by this build at another location is not an older build's"
        );
        Ok(())
    }

    /// A tip file that cannot be read right now may still hold other authors'
    /// pending ops, so it is neither replaced nor set aside.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unreadable_tip_file_is_left_alone() -> TestResult {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        let lock = lock_in(dir.path());
        let path = dir.path().join("writer-tip-v3-test.json");
        let guard = lock.acquire().await?.ok_or("lock must be available")?;
        guard
            .record(VerifyingKey::new([1; 32]), tip(1), &[])
            .await?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))?;
        if std::fs::read(&path).is_ok() {
            // Running as root: permissions do not stop the read, so there is
            // nothing to test here.
            return Ok(());
        }

        let err = guard
            .record(VerifyingKey::new([2; 32]), tip(2), &[])
            .await
            .err()
            .ok_or("an unreadable file must fail the record")?;
        assert!(matches!(err, MemError::WriterTip { .. }), "got {err:?}");
        assert!(path.exists(), "not set aside");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(guard.snapshot().authors.len(), 1, "the entry survived");
        Ok(())
    }

    /// A legacy file that changed after this build's last write was written by
    /// an older build; the flag clears once this build writes again.
    #[tokio::test]
    async fn a_legacy_write_by_an_older_build_is_noticed() -> TestResult {
        let dir = tempfile::tempdir()?;
        let lock = lock_in(dir.path());
        let alice = VerifyingKey::new([1; 32]);
        let guard = lock.acquire().await?.ok_or("lock must be available")?;

        guard.record(alice, tip(4), &[]).await?;
        assert!(!guard.snapshot().legacy_written_by_older_build);

        let hash = GENESIS_PREV.to_hex();
        std::fs::write(
            dir.path().join("writer-tip.json"),
            format!(r#"{{"version":1,"tip":{{"lamport":9,"tip_hash":"{hash}"}}}}"#),
        )?;
        let seen = guard.snapshot();
        assert!(seen.legacy_written_by_older_build);
        assert_eq!(seen.authors.get(&alice), Some(&tip(4)), "entries survive");

        guard.record(alice, tip(10), &[]).await?;
        assert!(!guard.snapshot().legacy_written_by_older_build);
        Ok(())
    }

    /// A version-1 file names no author, so this build never reads it as anyone's
    /// entry, before or after its own file exists.
    #[tokio::test]
    async fn a_legacy_tip_is_never_read_as_an_entry() -> TestResult {
        let dir = tempfile::tempdir()?;
        let lock = lock_in(dir.path());
        let hash = GENESIS_PREV.to_hex();
        std::fs::write(
            dir.path().join("writer-tip.json"),
            format!(r#"{{"version":1,"tip":{{"lamport":9,"tip_hash":"{hash}"}}}}"#),
        )?;

        let guard = lock.acquire().await?.ok_or("lock must be available")?;
        let seen = guard.snapshot();
        assert!(seen.authors.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn every_record_changes_the_revision() -> TestResult {
        let dir = tempfile::tempdir()?;
        let lock = lock_in(dir.path());
        let alice = VerifyingKey::new([1; 32]);
        assert_eq!(lock.revision(), None);

        let guard = lock.acquire().await?.ok_or("lock must be available")?;
        let first = guard.record(alice, tip(1), &[]).await?;
        assert_eq!(lock.revision(), Some(first));
        assert_eq!(guard.snapshot().revision, Some(first));

        let second = guard.record(alice, tip(1), &[]).await?;
        assert_ne!(first, second, "an identical entry still moves the revision");
        assert_eq!(lock.revision(), Some(second));
        Ok(())
    }

    /// A write cancelled while its tip is being recorded keeps the lock until the
    /// file is written, so the next writer reads that tip.
    #[tokio::test]
    async fn a_cancelled_record_finishes_before_the_lock_is_free() -> TestResult {
        use futures_util::FutureExt as _;

        let dir = tempfile::tempdir()?;
        let lock = lock_in(dir.path());
        for lamport in 1..=20 {
            let guard = lock.acquire().await?.ok_or("lock must be available")?;
            // Dropped at its first wait, so almost always before it is done.
            let started = guard
                .record(VerifyingKey::new([1; 32]), tip(lamport), &[])
                .now_or_never();
            started.transpose()?;
            drop(guard);

            let next = lock.acquire().await?.ok_or("lock must be available")?;
            let seen = next.snapshot().authors;
            let mine = seen.get(&VerifyingKey::new([1; 32])).ok_or("recorded")?;
            assert_eq!(mine.committed.lamport, lamport);
        }
        Ok(())
    }

    /// An unusable file reads as empty, and the next record sets it aside before
    /// replacing it, so its bytes are not lost.
    #[tokio::test]
    async fn a_corrupt_file_is_read_as_empty_and_set_aside() -> TestResult {
        let dir = tempfile::tempdir()?;
        let lock = lock_in(dir.path());
        let path = dir.path().join("writer-tip-v3-test.json");
        std::fs::write(&path, b"{not json")?;

        let guard = lock.acquire().await?.ok_or("lock must be available")?;
        assert!(guard.snapshot().authors.is_empty());

        guard
            .record(VerifyingKey::new([1; 32]), tip(1), &[])
            .await?;
        assert_eq!(
            std::fs::read(dir.path().join("writer-tip-v3-test.json.unusable"))?,
            b"{not json"
        );
        assert_eq!(guard.snapshot().authors.len(), 1);
        Ok(())
    }

    /// A file of another version is read as empty, never as this build's shape.
    #[tokio::test]
    async fn another_version_is_read_as_empty() -> TestResult {
        let dir = tempfile::tempdir()?;
        let lock = lock_in(dir.path());
        // This build's shape in every field but the version, so only the
        // version check can refuse it.
        let guard = lock.acquire().await?.ok_or("lock must be available")?;
        guard
            .record(VerifyingKey::new([1; 32]), tip(1), &[])
            .await?;
        let path = dir.path().join("writer-tip-v3-test.json");
        let mut file: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
        file["version"] = serde_json::json!(2);
        std::fs::write(&path, serde_json::to_vec(&file)?)?;

        assert!(guard.snapshot().authors.is_empty());
        Ok(())
    }

    /// The write that records a pending op fails loudly when the tip file cannot
    /// be replaced, which the store turns into a refused write.
    #[tokio::test]
    async fn an_unwritable_tip_file_is_a_typed_error() -> TestResult {
        let dir = tempfile::tempdir()?;
        // A regular file where the tip file's directory should be, so neither
        // the temp file nor the rename can be created.
        std::fs::write(dir.path().join("state"), b"")?;
        let lock = WriterLock::new(
            dir.path().join("writer.lock"),
            dir.path().join("state/writer-tip-v3-test.json"),
            dir.path().join("writer-tip.json"),
            "endpoint-a".to_owned(),
        );

        let guard = lock.acquire().await?.ok_or("lock must be available")?;
        let err = guard
            .record(VerifyingKey::new([1; 32]), tip(1), &[])
            .await
            .err()
            .ok_or("recording under a file must fail")?;
        assert!(
            matches!(&err, MemError::WriterTip { path, .. } if path.ends_with("writer-tip-v3-test.json")),
            "got {err:?}"
        );
        Ok(())
    }

    /// A peer holding the lock past the timeout fails the acquire with a typed
    /// error naming the lock file. `flock` locks belong to the open file
    /// description, so a second open in this same process contends like a peer.
    #[tokio::test]
    async fn a_held_lock_times_out_with_a_typed_error() -> TestResult {
        let dir = tempfile::tempdir()?;
        let lock = lock_in(dir.path()).with_acquire_timeout(Duration::from_millis(100));
        let peer = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.path().join("writer.lock"))?;
        peer.lock()?;

        let err = lock
            .acquire()
            .await
            .err()
            .ok_or("a held lock must not be granted")?;
        assert!(
            matches!(&err, MemError::WriterLockBusy { path, waited } if path == &dir.path().join("writer.lock") && *waited == Duration::from_millis(100)),
            "expected WriterLockBusy naming the lock file and the wait, got {err:?}"
        );
        assert!(err.to_string().contains("100ms"), "{err}");

        drop(peer);
        assert!(
            lock.acquire().await?.is_some(),
            "a released lock is granted"
        );
        Ok(())
    }
}
