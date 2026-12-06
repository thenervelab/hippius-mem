//! Local confirmed-roster history and per-team exclusive admin lock.
//!
//! Separate from [`ManifestMarker`](super::ManifestMarker): only founder
//! commands, `admin share-epoch-keys`, and `admin roster` subcommands may write
//! `confirmed-roster.json`, and every write happens under the per-team
//! `admin.lock` exclusive file lock.
//!
//! The file stores the team name, every verified [`TeamManifest`] of the
//! elected chain in ascending version order from anchor to tip (or an explicit
//! "no manifest" confirmation), and at most one `pending` manifest saved before
//! publishing to the bucket. The file never chooses the founder or the anchor.

use core::fmt;
use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::manifest::{TeamManifest, elect_chain};
use crate::atomic_file::{ensure_private_dir, write_durably};
use crate::error::{ConfirmedRosterFileError, MemError};
use crate::file_lock::{LOCK_POLL_INTERVAL, LockAcquireError, acquire_exclusive};
use crate::ulid::Ulid;

/// Format version written to and accepted from `confirmed-roster.json`.
pub const CONFIRMED_ROSTER_VERSION: u32 = 1;

/// Maximum byte size accepted when reading or writing `confirmed-roster.json`
/// (32 MiB).
pub const MAX_CONFIRMED_ROSTER_BYTES: usize = 32 * 1024 * 1024;

/// On-disk size of `confirmed-roster.json` relative to its configured byte cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmedRosterSize {
    /// Current on-disk size of `confirmed-roster.json` in bytes.
    pub bytes: usize,
    /// Configured maximum byte size for `confirmed-roster.json`.
    pub cap: usize,
}

impl ConfirmedRosterSize {
    /// Numerator of the warning threshold (`3 / 4` = 75%).
    pub const WARN_NUMERATOR: usize = 3;

    /// Denominator of the warning threshold (`3 / 4` = 75%).
    pub const WARN_DENOMINATOR: usize = 4;

    /// Whether `bytes` is at or above 75% of `cap`.
    #[must_use]
    pub const fn is_near_limit(&self) -> bool {
        self.cap > 0
            && self.bytes.saturating_mul(Self::WARN_DENOMINATOR)
                >= self.cap.saturating_mul(Self::WARN_NUMERATOR)
    }

    /// Whole-percent utilization (floored), or `100` when `cap == 0`.
    #[must_use]
    pub const fn percent(&self) -> usize {
        if self.cap == 0 {
            return 100;
        }
        self.bytes.saturating_mul(100) / self.cap
    }
}

/// File name of the local confirmed roster history inside the team's state
/// directory.
pub const CONFIRMED_ROSTER_FILE_NAME: &str = "confirmed-roster.json";

/// File name of the per-team exclusive admin lock inside the team's state
/// directory, separate from the op-log `writer.lock`.
pub const ADMIN_LOCK_FILE_NAME: &str = "admin.lock";

/// Default bounded wait when acquiring the per-team admin lock.
const DEFAULT_ADMIN_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum attempts to mint a non-colliding backup path during `reset`.
const BACKUP_ATTEMPTS: u32 = 16;

/// Which logical local write is being performed (used by tests to inject a
/// deterministic failure at any specific step).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfirmedWriteKind {
    /// Saving an initial confirmation or an extended chain before bucket writes.
    Confirm,
    /// Saving a newly signed manifest as `pending` before publishing to the bucket.
    Pending,
    /// Promoting a published `pending` manifest into the confirmed tip.
    FinishPending,
}

#[cfg(test)]
pub(crate) type WriteHook =
    std::sync::Arc<dyn Fn(ConfirmedWriteKind) -> io::Result<()> + Send + Sync>;

/// Where `confirmed-roster.json` and `admin.lock` live for a team.
#[derive(Clone)]
enum Backing {
    /// A resolved per-team state directory (`state_dir_for(team)`).
    StateDir(PathBuf),
    /// No state directory resolved; reads see no file, while founder/admin
    /// actions always refuse with [`MemError::StateDirUnavailable`].
    Unavailable,
}

/// Configuration for local confirmed-roster enforcement on
/// [`MemoryStore`](crate::MemoryStore).
///
/// Constructed from the team's resolved state directory (never the current
/// working directory or config directory). When no state directory resolves,
/// [`Self::unavailable`] produces a configured guard that always refuses
/// founder/admin actions instead of silently disabling enforcement.
#[derive(Clone)]
pub struct ConfirmedRosterConfig {
    backing: Backing,
    acquire_timeout: Duration,
    max_bytes: usize,
    #[cfg(test)]
    write_hook: Option<WriteHook>,
}

impl fmt::Debug for ConfirmedRosterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("ConfirmedRosterConfig");
        match &self.backing {
            Backing::StateDir(dir) => s.field("state_dir", dir),
            Backing::Unavailable => s.field("state_dir", &"<unavailable>"),
        };
        s.field("acquire_timeout", &self.acquire_timeout)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl ConfirmedRosterConfig {
    /// Configure confirmed-roster enforcement backed by `state_dir`.
    #[must_use]
    pub fn in_state_dir(state_dir: PathBuf) -> Self {
        Self {
            backing: Backing::StateDir(state_dir),
            acquire_timeout: DEFAULT_ADMIN_LOCK_TIMEOUT,
            max_bytes: MAX_CONFIRMED_ROSTER_BYTES,
            #[cfg(test)]
            write_hook: None,
        }
    }

    /// Configure confirmed-roster enforcement when no state directory resolves.
    ///
    /// Reads continue without a confirmed file; every founder or admin action
    /// refuses with [`MemError::StateDirUnavailable`] before any bucket write.
    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            backing: Backing::Unavailable,
            acquire_timeout: DEFAULT_ADMIN_LOCK_TIMEOUT,
            max_bytes: MAX_CONFIRMED_ROSTER_BYTES,
            #[cfg(test)]
            write_hook: None,
        }
    }

    /// Build from an optional resolved state directory, turning `None` into
    /// [`Self::unavailable`] so production wiring can never accidentally turn
    /// enforcement off.
    #[must_use]
    pub fn from_state_dir(state_dir: Option<PathBuf>) -> Self {
        match state_dir {
            Some(dir) => Self::in_state_dir(dir),
            None => Self::unavailable(),
        }
    }

    /// Override the bounded wait used when acquiring `admin.lock`.
    #[must_use]
    pub const fn with_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    /// Override the maximum byte size accepted when reading or writing
    /// `confirmed-roster.json`.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Install a test hook invoked immediately before each durable write to
    /// `confirmed-roster.json`.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_write_hook(mut self, hook: WriteHook) -> Self {
        self.write_hook = Some(hook);
        self
    }

    /// Path to `confirmed-roster.json`, or `None` when unavailable.
    #[must_use]
    pub fn confirmed_roster_path(&self) -> Option<PathBuf> {
        match &self.backing {
            Backing::StateDir(dir) => Some(dir.join(CONFIRMED_ROSTER_FILE_NAME)),
            Backing::Unavailable => None,
        }
    }

    /// Path to `admin.lock`, or `None` when unavailable.
    #[must_use]
    pub fn admin_lock_path(&self) -> Option<PathBuf> {
        match &self.backing {
            Backing::StateDir(dir) => Some(dir.join(ADMIN_LOCK_FILE_NAME)),
            Backing::Unavailable => None,
        }
    }

    /// Acquire the exclusive per-team admin lock, waiting up to
    /// `acquire_timeout`. Unlike [`WriterLock`](crate::WriterLock), this never
    /// proceeds without the lock.
    ///
    /// Lock ordering: always acquire `admin.lock` outermost, before any op-log
    /// `writer.lock` (admin commands do not take `writer.lock`, and op-log
    /// writers never take `admin.lock`).
    ///
    /// # Errors
    ///
    /// - [`MemError::StateDirUnavailable`] when no state directory is configured.
    /// - [`MemError::AdminLockBusy`] when another admin command holds the lock
    ///   for the entire wait budget.
    /// - [`MemError::AdminLockUnavailable`] when the lock file cannot be opened
    ///   or locked.
    pub(crate) async fn acquire_lock(&self, team: &str) -> Result<AdminLockGuard, MemError> {
        let Backing::StateDir(dir) = &self.backing else {
            return Err(MemError::StateDirUnavailable {
                team: team.to_owned(),
            });
        };
        let lock_path = dir.join(ADMIN_LOCK_FILE_NAME);
        let file = acquire_exclusive(&lock_path, self.acquire_timeout, LOCK_POLL_INTERVAL)
            .await
            .map_err(|err| match err {
                LockAcquireError::Busy => MemError::AdminLockBusy {
                    path: lock_path.clone(),
                    waited: self.acquire_timeout,
                },
                LockAcquireError::Open(source) | LockAcquireError::Lock(source) => {
                    MemError::AdminLockUnavailable {
                        path: lock_path.clone(),
                        source,
                    }
                }
            })?;
        Ok(AdminLockGuard {
            _file: file,
            state_dir: dir.clone(),
            max_bytes: self.max_bytes,
            #[cfg(test)]
            write_hook: self.write_hook.clone(),
        })
    }

    /// Load and verify `confirmed-roster.json` without taking `admin.lock`
    /// (for read-only consumers: `current_manifest`, `sync`, `admin roster show`,
    /// `doctor`). Never creates or modifies any file.
    ///
    /// # Errors
    ///
    /// [`MemError::StateDirUnavailable`] if no state directory resolves, or
    /// [`MemError::ConfirmedRosterInvalid`] if the file exists and fails read,
    /// size, schema, team, or chain verification.
    pub(crate) fn load_readonly(&self, team: &str) -> Result<Option<ConfirmedRoster>, MemError> {
        Ok(self
            .load_readonly_with_size(team)?
            .map(|(roster, _)| roster))
    }

    /// Like [`Self::load_readonly`], also returning the file's on-disk byte
    /// size relative to `self.max_bytes` when a valid file exists.
    pub(crate) fn load_readonly_with_size(
        &self,
        team: &str,
    ) -> Result<Option<(ConfirmedRoster, ConfirmedRosterSize)>, MemError> {
        let Backing::StateDir(dir) = &self.backing else {
            return Err(MemError::StateDirUnavailable {
                team: team.to_owned(),
            });
        };
        let loaded = load_confirmed_roster_with_size(
            &dir.join(CONFIRMED_ROSTER_FILE_NAME),
            team,
            self.max_bytes,
        )?;
        Ok(loaded.map(|(roster, bytes)| {
            (
                roster,
                ConfirmedRosterSize {
                    bytes,
                    cap: self.max_bytes,
                },
            )
        }))
    }
}

/// Proof that this process holds the exclusive per-team `admin.lock`.
///
/// Every write or reset of `confirmed-roster.json` requires `&AdminLockGuard`,
/// enforcing serialization at the type level. Dropping this guard closes the
/// underlying [`File`] and releases the OS lock.
pub(crate) struct AdminLockGuard {
    _file: File,
    state_dir: PathBuf,
    max_bytes: usize,
    #[cfg(test)]
    write_hook: Option<WriteHook>,
}

impl fmt::Debug for AdminLockGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminLockGuard")
            .field("state_dir", &self.state_dir)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl AdminLockGuard {
    /// Path to `confirmed-roster.json` guarded by this lock.
    #[must_use]
    pub(crate) fn file_path(&self) -> PathBuf {
        self.state_dir.join(CONFIRMED_ROSTER_FILE_NAME)
    }

    /// Load and verify `confirmed-roster.json` under the held admin lock.
    pub(crate) fn load(&self, team: &str) -> Result<Option<ConfirmedRoster>, MemError> {
        load_confirmed_roster(&self.file_path(), team, self.max_bytes)
    }

    /// Check that `roster` serializes within the byte limit before any write.
    pub(crate) fn check_size(&self, roster: &ConfirmedRoster) -> Result<(), MemError> {
        let _ = serialize_checked(roster, self.max_bytes)?;
        Ok(())
    }

    /// Durably write `roster` to `confirmed-roster.json` (`0600` on Unix,
    /// `O_EXCL` temp, fsync, close, atomic rename, directory fsync on Unix).
    pub(crate) fn save_durably(
        &self,
        roster: &ConfirmedRoster,
        kind: ConfirmedWriteKind,
    ) -> Result<(), MemError> {
        let bytes = serialize_checked(roster, self.max_bytes)?;
        let path = self.file_path();
        ensure_private_dir(&self.state_dir).map_err(MemError::Io)?;
        #[cfg(test)]
        if let Some(hook) = &self.write_hook {
            hook(kind).map_err(MemError::Io)?;
        }
        #[cfg(not(test))]
        let _ = kind;
        write_durably(&path, ".confirmed-roster-", ".tmp", &bytes).map_err(MemError::Io)
    }

    /// Atomically rename `confirmed-roster.json` to a unique backup file in the
    /// same state directory without reading or deleting it, and without ever
    /// overwriting an older backup.
    ///
    /// Works even when `confirmed-roster.json` is unreadable (for example,
    /// `0000` permissions on Unix). Returns `Ok(None)` when no file exists.
    pub(crate) fn backup_and_reset(&self) -> Result<Option<PathBuf>, MemError> {
        let path = self.file_path();
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(MemError::Io(err)),
        }

        let backup = unique_backup_path(&self.state_dir)?;
        std::fs::rename(&path, &backup).map_err(MemError::Io)?;
        #[cfg(unix)]
        {
            File::open(&self.state_dir)
                .and_then(|dir| dir.sync_all())
                .map_err(MemError::Io)?;
        }
        Ok(Some(backup))
    }
}

/// Validated contents of a local `confirmed-roster.json` file.
///
/// Every invariant (team binding, manifest signatures, identity-point screen,
/// strictly ascending versions, self-consistency under the manifest election
/// rules, and valid `pending` extension) is enforced at load and construction
/// time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedRoster {
    team: String,
    state: ConfirmedRosterState,
}

/// The validated confirmed roster state stored on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmedRosterState {
    /// Explicitly confirmed that no valid manifest was in force (code `none`).
    ///
    /// If a manifest appears later, founder actions require a new confirmation
    /// and never treat this state as the start of that chain.
    NoManifest,
    /// Confirmed chain of manifests from anchor to tip (always non-empty).
    Chain(Vec<TeamManifest>),
    /// An unfinished publish saved locally before writing `pending` to the
    /// bucket. `base` is the confirmed chain `pending` extends (empty when
    /// publishing the team's first manifest).
    Pending {
        /// Confirmed chain prior to `pending` (empty for genesis).
        base: Vec<TeamManifest>,
        /// The manifest whose publish was started.
        pending: Box<TeamManifest>,
    },
}

impl ConfirmedRoster {
    /// Construct an explicit "confirmed: no manifest" state for `team`.
    #[must_use]
    pub fn no_manifest(team: String) -> Self {
        Self {
            team,
            state: ConfirmedRosterState::NoManifest,
        }
    }

    /// Construct a confirmed chain state after verifying every entry and its
    /// election under the manifest chain rules.
    ///
    /// # Errors
    ///
    /// Returns [`ConfirmedRosterFileError::InvalidChain`] if `manifests` is
    /// empty or fails any verification or election check.
    pub fn from_chain(
        team: String,
        manifests: Vec<TeamManifest>,
    ) -> Result<Self, ConfirmedRosterFileError> {
        if manifests.is_empty() {
            return Err(ConfirmedRosterFileError::InvalidChain(
                "confirmed chain must not be empty".to_owned(),
            ));
        }
        verify_chain(&team, &manifests)?;
        Ok(Self {
            team,
            state: ConfirmedRosterState::Chain(manifests),
        })
    }

    /// Construct an unfinished-publish state (`base` plus `pending`) after
    /// verifying both `base` and `[base..., pending]` under the manifest chain
    /// rules.
    ///
    /// # Errors
    ///
    /// Returns [`ConfirmedRosterFileError::InvalidChain`] if `base` or the
    /// extended chain fails verification.
    pub fn with_pending(
        team: String,
        base: Vec<TeamManifest>,
        pending: TeamManifest,
    ) -> Result<Self, ConfirmedRosterFileError> {
        if !base.is_empty() {
            verify_chain(&team, &base)?;
        }
        let mut extended = base.clone();
        extended.push(pending.clone());
        verify_chain(&team, &extended)?;
        Ok(Self {
            team,
            state: ConfirmedRosterState::Pending {
                base,
                pending: Box::new(pending),
            },
        })
    }

    /// The team name this record belongs to.
    #[must_use]
    pub fn team(&self) -> &str {
        &self.team
    }

    /// The validated state held by this record.
    #[must_use]
    pub const fn state(&self) -> &ConfirmedRosterState {
        &self.state
    }

    /// The confirmed chain entries (never including `pending`).
    #[must_use]
    pub fn confirmed_entries(&self) -> &[TeamManifest] {
        match &self.state {
            ConfirmedRosterState::NoManifest => &[],
            ConfirmedRosterState::Chain(entries)
            | ConfirmedRosterState::Pending { base: entries, .. } => entries,
        }
    }
}

/// Version probe parsed before full deserialization so an unknown version
/// reports a clear version mismatch rather than a generic schema error.
#[derive(Debug, Deserialize)]
struct ConfirmedRosterVersionProbe {
    version: u32,
}

/// On-disk JSON representation of `confirmed-roster.json`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmedRosterFile {
    version: u32,
    team: String,
    state: ConfirmedStateDisk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<TeamManifest>,
}

/// On-disk representation of the confirmed state (`no_manifest` vs `chain`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ConfirmedStateDisk {
    NoManifest,
    Chain { manifests: Vec<TeamManifest> },
}

/// Read, strictly parse, and verify `confirmed-roster.json` at `path`.
pub(crate) fn load_confirmed_roster(
    path: &Path,
    expected_team: &str,
    max_bytes: usize,
) -> Result<Option<ConfirmedRoster>, MemError> {
    Ok(load_confirmed_roster_with_size(path, expected_team, max_bytes)?.map(|(roster, _)| roster))
}

/// Like [`load_confirmed_roster`], also returning the exact number of bytes
/// read from disk.
fn load_confirmed_roster_with_size(
    path: &Path,
    expected_team: &str,
    max_bytes: usize,
) -> Result<Option<(ConfirmedRoster, usize)>, MemError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(MemError::ConfirmedRosterInvalid {
                path: path.to_path_buf(),
                reason: ConfirmedRosterFileError::Unreadable(err.to_string()),
            });
        }
    };

    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|err| MemError::ConfirmedRosterInvalid {
            path: path.to_path_buf(),
            reason: ConfirmedRosterFileError::Unreadable(err.to_string()),
        })?;

    if bytes.len() > max_bytes {
        return Err(MemError::ConfirmedRosterInvalid {
            path: path.to_path_buf(),
            reason: ConfirmedRosterFileError::Oversized { cap: max_bytes },
        });
    }

    let size = bytes.len();
    parse_and_verify_bytes(&bytes, expected_team)
        .map(|roster| Some((roster, size)))
        .map_err(|reason| MemError::ConfirmedRosterInvalid {
            path: path.to_path_buf(),
            reason,
        })
}

fn parse_and_verify_bytes(
    bytes: &[u8],
    expected_team: &str,
) -> Result<ConfirmedRoster, ConfirmedRosterFileError> {
    let probe: ConfirmedRosterVersionProbe = serde_json::from_slice(bytes)
        .map_err(|err| ConfirmedRosterFileError::Malformed(err.to_string()))?;
    if probe.version != CONFIRMED_ROSTER_VERSION {
        return Err(ConfirmedRosterFileError::UnsupportedVersion {
            found: probe.version,
            supported: CONFIRMED_ROSTER_VERSION,
        });
    }

    let disk: ConfirmedRosterFile = serde_json::from_slice(bytes)
        .map_err(|err| ConfirmedRosterFileError::Malformed(err.to_string()))?;
    if disk.team != expected_team {
        return Err(ConfirmedRosterFileError::WrongTeam {
            expected: expected_team.to_owned(),
            found: disk.team,
        });
    }

    match (disk.state, disk.pending) {
        (ConfirmedStateDisk::NoManifest, None) => Ok(ConfirmedRoster::no_manifest(disk.team)),
        (ConfirmedStateDisk::NoManifest, Some(pending)) => {
            ConfirmedRoster::with_pending(disk.team, Vec::new(), pending)
        }
        (ConfirmedStateDisk::Chain { manifests }, None) => {
            ConfirmedRoster::from_chain(disk.team, manifests)
        }
        (ConfirmedStateDisk::Chain { manifests }, Some(pending)) => {
            if manifests.is_empty() {
                return Err(ConfirmedRosterFileError::InvalidChain(
                    "confirmed chain must not be empty".to_owned(),
                ));
            }
            ConfirmedRoster::with_pending(disk.team, manifests, pending)
        }
    }
}

/// Verify every entry in `entries` and check that [`elect_chain`] over
/// `entries` anchored at `entries[0].founder` elects `entries` verbatim.
pub(crate) fn verify_chain(
    team: &str,
    entries: &[TeamManifest],
) -> Result<(), ConfirmedRosterFileError> {
    if entries.is_empty() {
        return Err(ConfirmedRosterFileError::InvalidChain(
            "manifest chain must not be empty".to_owned(),
        ));
    }

    let mut prev_version: Option<u64> = None;
    for entry in entries {
        if entry.founder_key.is_identity_point() {
            return Err(ConfirmedRosterFileError::InvalidChain(format!(
                "manifest version {} names the identity point as founder_key",
                entry.version
            )));
        }
        if entry.team != team {
            return Err(ConfirmedRosterFileError::InvalidChain(format!(
                "manifest version {} is bound to team {:?}, expected {team:?}",
                entry.version, entry.team
            )));
        }
        if !entry.verify() {
            return Err(ConfirmedRosterFileError::InvalidChain(format!(
                "manifest version {} failed signature or identity verification",
                entry.version
            )));
        }
        if let Some(prev) = prev_version
            && entry.version <= prev
        {
            return Err(ConfirmedRosterFileError::InvalidChain(format!(
                "manifest versions are not strictly ascending ({prev} followed by {})",
                entry.version
            )));
        }
        prev_version = Some(entry.version);
    }

    let anchor = &entries[0].founder;
    let elected = elect_chain(entries.to_vec(), anchor);
    if elected != entries {
        return Err(ConfirmedRosterFileError::InvalidChain(
            "saved manifests are not elected verbatim by the chain-of-custody rules".to_owned(),
        ));
    }
    Ok(())
}

fn serialize_checked(roster: &ConfirmedRoster, max_bytes: usize) -> Result<Vec<u8>, MemError> {
    let (state, pending) = match &roster.state {
        ConfirmedRosterState::NoManifest => (ConfirmedStateDisk::NoManifest, None),
        ConfirmedRosterState::Chain(manifests) => (
            ConfirmedStateDisk::Chain {
                manifests: manifests.clone(),
            },
            None,
        ),
        ConfirmedRosterState::Pending { base, pending } => {
            let disk_state = if base.is_empty() {
                ConfirmedStateDisk::NoManifest
            } else {
                ConfirmedStateDisk::Chain {
                    manifests: base.clone(),
                }
            };
            (disk_state, Some(pending.as_ref().clone()))
        }
    };

    let disk = ConfirmedRosterFile {
        version: CONFIRMED_ROSTER_VERSION,
        team: roster.team.clone(),
        state,
        pending,
    };
    let bytes = serde_json::to_vec(&disk)?;
    if bytes.len() > max_bytes {
        return Err(MemError::ConfirmedRosterTooLarge {
            team: roster.team.clone(),
            size: bytes.len(),
            cap: max_bytes,
        });
    }
    Ok(bytes)
}

fn unique_backup_path(dir: &Path) -> Result<PathBuf, MemError> {
    for _ in 0..BACKUP_ATTEMPTS {
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|err| {
            MemError::Io(io::Error::other(format!("OS CSPRNG unavailable: {err}")))
        })?;
        let name = format!(
            "confirmed-roster.backup-{}-{}.json",
            Ulid::new(),
            crate::hex::encode(rand_bytes)
        );
        let candidate = dir.join(name);
        match std::fs::symlink_metadata(&candidate) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => {}
            Err(err) => return Err(MemError::Io(err)),
        }
    }

    Err(MemError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "could not allocate a unique backup path in {} after {BACKUP_ATTEMPTS} attempts",
            dir.display()
        ),
    )))
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup while asserting on outcomes"
    )]

    use std::collections::BTreeSet;
    use std::time::Duration;

    use super::{
        CONFIRMED_ROSTER_FILE_NAME, CONFIRMED_ROSTER_VERSION, ConfirmedRoster,
        ConfirmedRosterConfig, ConfirmedRosterSize, ConfirmedRosterState, ConfirmedWriteKind,
        MAX_CONFIRMED_ROSTER_BYTES,
    };
    use crate::domain::NetworkPrefix;
    use crate::error::{ConfirmedRosterFileError, MemError};
    use crate::identity::TeamManifest;
    use crate::oplog::{Signature, Signer, Sr25519Signer};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn signer(seed: u8) -> Result<Sr25519Signer, Box<dyn std::error::Error>> {
        Ok(Sr25519Signer::from_seed_with_prefix(
            &[seed; 32],
            NetworkPrefix::HIPPIUS,
        )?)
    }

    #[tokio::test]
    async fn round_trips_chain_and_enforces_owner_only_permissions() -> TestResult {
        let dir = tempfile::tempdir()?;
        let config = ConfirmedRosterConfig::in_state_dir(dir.path().join("team-state"));
        let founder = signer(1)?;
        let v0 = TeamManifest::create_signed(&founder, "alpha".to_owned(), BTreeSet::new(), 0);
        let v1 = TeamManifest::create_signed(
            &founder,
            "alpha".to_owned(),
            BTreeSet::from([signer(2)?.author_ss58()]),
            1,
        );

        let roster = ConfirmedRoster::from_chain("alpha".to_owned(), vec![v0, v1])?;
        let guard = config.acquire_lock("alpha").await?;
        guard.save_durably(&roster, ConfirmedWriteKind::Confirm)?;

        let loaded = guard.load("alpha")?;
        assert_eq!(loaded, Some(roster));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(guard.file_path())?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "confirmed-roster.json must be mode 0600");
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_malformed_unknown_version_oversized_and_wrong_team_files() -> TestResult {
        let dir = tempfile::tempdir()?;
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir)?;
        let path = state_dir.join(CONFIRMED_ROSTER_FILE_NAME);
        let config = ConfirmedRosterConfig::in_state_dir(state_dir).with_max_bytes(4096);

        // Malformed JSON.
        std::fs::write(&path, b"{not json")?;
        assert!(matches!(
            config.load_readonly("alpha"),
            Err(MemError::ConfirmedRosterInvalid {
                reason: ConfirmedRosterFileError::Malformed(_),
                ..
            })
        ));

        // Unknown version.
        std::fs::write(
            &path,
            format!(
                "{{\"version\":{},\"team\":\"alpha\",\"state\":{{\"kind\":\"no_manifest\"}}}}",
                CONFIRMED_ROSTER_VERSION + 1
            ),
        )?;
        assert!(matches!(
            config.load_readonly("alpha"),
            Err(MemError::ConfirmedRosterInvalid {
                reason: ConfirmedRosterFileError::UnsupportedVersion { .. },
                ..
            })
        ));

        // Unknown top-level field (strict parsing).
        std::fs::write(
            &path,
            "{\"version\":1,\"team\":\"alpha\",\"state\":{\"kind\":\"no_manifest\"},\"extra\":1}",
        )?;
        assert!(matches!(
            config.load_readonly("alpha"),
            Err(MemError::ConfirmedRosterInvalid {
                reason: ConfirmedRosterFileError::Malformed(_),
                ..
            })
        ));

        // Wrong team.
        std::fs::write(
            &path,
            "{\"version\":1,\"team\":\"other\",\"state\":{\"kind\":\"no_manifest\"}}",
        )?;
        assert!(matches!(
            config.load_readonly("alpha"),
            Err(MemError::ConfirmedRosterInvalid {
                reason: ConfirmedRosterFileError::WrongTeam { .. },
                ..
            })
        ));

        // Oversized file.
        std::fs::write(&path, vec![b' '; 5000])?;
        assert!(matches!(
            config.load_readonly("alpha"),
            Err(MemError::ConfirmedRosterInvalid {
                reason: ConfirmedRosterFileError::Oversized { cap: 4096 },
                ..
            })
        ));

        Ok(())
    }

    #[tokio::test]
    async fn rejects_files_with_a_changed_order_signature_or_unauthorized_entry() -> TestResult {
        let dir = tempfile::tempdir()?;
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir)?;
        let path = state_dir.join(CONFIRMED_ROSTER_FILE_NAME);
        let config = ConfirmedRosterConfig::in_state_dir(state_dir).with_max_bytes(1 << 20);

        // Changed order (descending versions).
        let founder = signer(1)?;
        let v0 = TeamManifest::create_signed(&founder, "alpha".to_owned(), BTreeSet::new(), 0);
        let v1 = TeamManifest::create_signed(&founder, "alpha".to_owned(), BTreeSet::new(), 1);
        let out_of_order = serde_json::json!({
            "version": 1,
            "team": "alpha",
            "state": { "kind": "chain", "manifests": [&v1, &v0] }
        });
        std::fs::write(&path, serde_json::to_vec(&out_of_order)?)?;
        assert!(matches!(
            config.load_readonly("alpha"),
            Err(MemError::ConfirmedRosterInvalid {
                reason: ConfirmedRosterFileError::InvalidChain(_),
                ..
            })
        ));

        // Tampered signature.
        let mut bad_sig = v0.clone();
        let mut sig_bytes = *bad_sig.sig.as_bytes();
        sig_bytes[0] ^= 0xff;
        bad_sig.sig = Signature::new(sig_bytes);
        let tampered = serde_json::json!({
            "version": 1,
            "team": "alpha",
            "state": { "kind": "chain", "manifests": [&bad_sig] }
        });
        std::fs::write(&path, serde_json::to_vec(&tampered)?)?;
        assert!(matches!(
            config.load_readonly("alpha"),
            Err(MemError::ConfirmedRosterInvalid {
                reason: ConfirmedRosterFileError::InvalidChain(_),
                ..
            })
        ));

        // Unauthorized entry in chain.
        let stranger = signer(9)?;
        let rogue_v1 =
            TeamManifest::create_signed(&stranger, "alpha".to_owned(), BTreeSet::new(), 1);
        let bad_chain = serde_json::json!({
            "version": 1,
            "team": "alpha",
            "state": { "kind": "chain", "manifests": [&v0, &rogue_v1] }
        });
        std::fs::write(&path, serde_json::to_vec(&bad_chain)?)?;
        assert!(matches!(
            config.load_readonly("alpha"),
            Err(MemError::ConfirmedRosterInvalid {
                reason: ConfirmedRosterFileError::InvalidChain(_),
                ..
            })
        ));

        Ok(())
    }

    #[tokio::test]
    async fn pending_state_is_excluded_from_confirmed_entries_and_backup_preserves_files()
    -> TestResult {
        let dir = tempfile::tempdir()?;
        let config = ConfirmedRosterConfig::in_state_dir(dir.path().join("state"))
            .with_acquire_timeout(Duration::from_millis(50));
        let founder = signer(1)?;
        let v0 = TeamManifest::create_signed(&founder, "alpha".to_owned(), BTreeSet::new(), 0);
        let v1 = TeamManifest::create_signed(&founder, "alpha".to_owned(), BTreeSet::new(), 1);

        let pending =
            ConfirmedRoster::with_pending("alpha".to_owned(), vec![v0.clone()], v1.clone())?;
        assert_eq!(pending.confirmed_entries(), std::slice::from_ref(&v0));
        assert!(matches!(
            pending.state(),
            ConfirmedRosterState::Pending { .. }
        ));

        let guard = config.acquire_lock("alpha").await?;
        guard.save_durably(&pending, ConfirmedWriteKind::Pending)?;

        // Contention while held times out cleanly.
        let busy = config.acquire_lock("alpha").await;
        assert!(matches!(busy, Err(MemError::AdminLockBusy { .. })));

        // Reset backs up to unique name without deleting.
        let backup1 = guard
            .backup_and_reset()?
            .ok_or("first reset should produce a backup")?;
        assert!(backup1.exists());
        assert!(!guard.file_path().exists());

        // Second save + reset produces a second distinct backup, keeping the first.
        guard.save_durably(&pending, ConfirmedWriteKind::Pending)?;
        let backup2 = guard
            .backup_and_reset()?
            .ok_or("second reset should produce a backup")?;
        assert_ne!(backup1, backup2);
        assert!(backup1.exists());
        assert!(backup2.exists());
        Ok(())
    }

    #[tokio::test]
    async fn confirmed_roster_size_threshold_and_exact_boundary() -> TestResult {
        assert_eq!(MAX_CONFIRMED_ROSTER_BYTES, 32 * 1024 * 1024);

        assert!(
            !ConfirmedRosterSize {
                bytes: 74,
                cap: 100
            }
            .is_near_limit()
        );
        assert!(
            ConfirmedRosterSize {
                bytes: 75,
                cap: 100
            }
            .is_near_limit()
        );
        assert!(
            ConfirmedRosterSize {
                bytes: 100,
                cap: 100
            }
            .is_near_limit()
        );
        assert!(!ConfirmedRosterSize { bytes: 0, cap: 0 }.is_near_limit());

        let dir = tempfile::tempdir()?;
        let founder = signer(1)?;
        let v0 = TeamManifest::create_signed(&founder, "alpha".to_owned(), BTreeSet::new(), 0);
        let roster = ConfirmedRoster::from_chain("alpha".to_owned(), vec![v0])?;

        let base_cfg = ConfirmedRosterConfig::in_state_dir(dir.path().join("state"));
        let guard = base_cfg.acquire_lock("alpha").await?;
        guard.save_durably(&roster, ConfirmedWriteKind::Confirm)?;
        let exact_len = std::fs::metadata(guard.file_path())?.len();
        let exact_bytes = usize::try_from(exact_len)?;
        drop(guard);

        // Exact cap succeeds on both read and write, and is >= 75%.
        let exact_cfg = base_cfg.clone().with_max_bytes(exact_bytes);
        let (_, size) = exact_cfg
            .load_readonly_with_size("alpha")?
            .ok_or("exact-cap file should load")?;
        assert_eq!(size.bytes, exact_bytes);
        assert_eq!(size.cap, exact_bytes);
        assert!(size.is_near_limit());
        let exact_guard = exact_cfg.acquire_lock("alpha").await?;
        exact_guard.check_size(&roster)?;
        drop(exact_guard);

        // 1 byte below exact size fails on both read and write.
        let small_cap = exact_bytes.saturating_sub(1);
        let small_cfg = base_cfg.clone().with_max_bytes(small_cap);
        assert!(matches!(
            small_cfg.load_readonly("alpha"),
            Err(MemError::ConfirmedRosterInvalid {
                reason: ConfirmedRosterFileError::Oversized { cap },
                ..
            }) if cap == small_cap
        ));
        let small_guard = small_cfg.acquire_lock("alpha").await?;
        assert!(matches!(
            small_guard.check_size(&roster),
            Err(MemError::ConfirmedRosterTooLarge { size, cap, .. })
                if size == exact_bytes && cap == small_cap
        ));
        drop(small_guard);

        // 75% boundary on loaded file: `cap` where `bytes * 4 == cap * 3` vs 1 byte above.
        let warn_cap = (exact_bytes * 4) / 3;
        let (_, warn_size) = base_cfg
            .clone()
            .with_max_bytes(warn_cap)
            .load_readonly_with_size("alpha")?
            .ok_or("warn-cap file should load")?;
        assert!(warn_size.is_near_limit());

        let quiet_cap = (exact_bytes * 4) / 3 + 2;
        let (_, quiet_size) = base_cfg
            .with_max_bytes(quiet_cap)
            .load_readonly_with_size("alpha")?
            .ok_or("quiet-cap file should load")?;
        assert!(!quiet_size.is_near_limit());
        Ok(())
    }
}
