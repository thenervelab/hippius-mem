//! Portable, non-blocking-poll exclusive file locking shared by
//! [`WriterLock`](crate::oplog::WriterLock) and the per-team admin lock.
//!
//! Uses [`std::fs::File::try_lock`] (`flock` on Unix, `LockFileEx` on Windows)
//! inside a bounded async polling loop so waiting for another process never
//! blocks a tokio worker thread, and the OS always releases the lock when the
//! returned [`std::fs::File`] handle drops or the holding process exits.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::time::Duration;

/// Gap between `try_lock` attempts while waiting for another process.
pub(crate) const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Why [`acquire_exclusive`] did not obtain the lock.
#[derive(Debug)]
pub(crate) enum LockAcquireError {
    /// Opening (or creating) the lock file failed.
    Open(io::Error),
    /// The OS lock syscall failed with an error other than contention.
    Lock(io::Error),
    /// Another holder kept the lock for the entire wait budget.
    Busy,
}

/// Open (creating if absent) the lock target at `path` without truncating it.
///
/// The lock file's contents are never read or written — only its inode matters.
/// Parent directories are created with owner-only permissions on Unix.
pub(crate) fn open_lock_file(path: &Path) -> io::Result<File> {
    if let Some(dir) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        crate::atomic_file::ensure_private_dir(dir)?;
    }

    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

/// Acquire an exclusive OS file lock on `path`, polling every `poll_interval`
/// until `timeout` elapses.
///
/// Returns the locked [`File`]; dropping it releases the lock.
pub(crate) async fn acquire_exclusive(
    path: &Path,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<File, LockAcquireError> {
    let file = open_lock_file(path).map_err(LockAcquireError::Open)?;
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(err)) => return Err(LockAcquireError::Lock(err)),
        }

        if tokio::time::Instant::now() >= deadline {
            return Err(LockAcquireError::Busy);
        }

        tokio::time::sleep(poll_interval).await;
    }
}
