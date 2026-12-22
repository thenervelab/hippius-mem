//! Exclusive, uniquely named temp files that land by atomic rename.
//!
//! First-party replacement for the `tempfile` crate's `NamedTempFile` in the
//! two production write paths that used it: [`FileManifestMarker::store`] here
//! and the binary's `setup::atomic`. Those paths need exactly three things a
//! bare `std::fs::write` cannot give, and all three are plain
//! [`std::fs::OpenOptions`] calls plus OS randomness:
//!
//! 1. the temp is created with `O_EXCL` (`create_new`), so a pre-planted symlink
//!    or file at the temp name is refused rather than followed (CWE-59);
//! 2. the temp name carries 64 random bits, so it cannot be pre-planted in the
//!    first place (CWE-377);
//! 3. the temp is owner-only `0600` from the instant it exists (unix).
//!
//! `tempfile` delivered the same result through `rustix` (plus its `errno` and
//! `getrandom 0.4` tail), a large crate for one `open` call. It stays a
//! dev-dependency for the throwaway `tempdir()` the test suites use.
//!
//! Callers pick the directory, and it must be the TARGET's own directory:
//! `rename` is only atomic within one filesystem (`EXDEV` across two).
//!
//! [`FileManifestMarker::store`]: crate::identity::FileManifestMarker

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Fresh random names to try before giving up on `AlreadyExists`. With 64
/// random bits per name a collision is not a realistic event; the bound only
/// keeps a broken `create_new` from looping forever.
const CREATE_ATTEMPTS: u32 = 16;

/// Path-only guard for a temp file whose OS [`File`] handle has already been
/// closed, unlinking `path` on drop unless [`ClosedTempFile::persist`] renamed
/// it into place.
#[derive(Debug)]
pub(crate) struct ClosedTempFile {
    path: PathBuf,
    persisted: bool,
}

impl ClosedTempFile {
    /// Where the closed temp file currently lives.
    #[must_use]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Rename the closed temp file over `target` as one filesystem operation.
    pub(crate) fn persist(mut self, target: &Path) -> io::Result<()> {
        fs::rename(&self.path, target)?;
        self.persisted = true;
        Ok(())
    }
}

impl Drop for ClosedTempFile {
    fn drop(&mut self) {
        if self.persisted {
            return;
        }
        // Best effort: a stray temp is litter, never a correctness problem.
        if let Err(err) = fs::remove_file(&self.path) {
            tracing::debug!(path = %self.path.display(), %err, "stray temp file not removed");
        }
    }
}

/// A temp file that is removed on drop unless [`AtomicFile::persist`] renames it
/// into place first.
#[derive(Debug)]
pub struct AtomicFile {
    // Declared BEFORE `temp` on purpose: Rust drops struct fields in
    // declaration order (RFC 1857), so dropping an unpersisted `AtomicFile`
    // closes the OS `File` handle BEFORE `ClosedTempFile::drop` calls
    // `fs::remove_file` (avoiding sharing violations on Windows).
    file: File,
    temp: ClosedTempFile,
}

impl AtomicFile {
    /// Create `{prefix}{16 random hex chars}{suffix}` in `dir`, exclusively and
    /// (on unix) owner-only.
    ///
    /// # Errors
    ///
    /// Any `create_new` failure other than a name collision (which is retried),
    /// or an unavailable OS CSPRNG. The temp never falls back to a predictable
    /// name: no temp is safer than a guessable one.
    pub fn create_in(dir: &Path, prefix: &str, suffix: &str) -> io::Result<Self> {
        Self::create_in_with(dir, prefix, suffix, random_stem)
    }

    /// [`create_in`](Self::create_in) with a caller-supplied stem source, so a
    /// name collision — unreachable in practice with 64 random bits — can be
    /// forced by a test.
    fn create_in_with(
        dir: &Path,
        prefix: &str,
        suffix: &str,
        mut next_stem: impl FnMut() -> io::Result<String>,
    ) -> io::Result<Self> {
        for _ in 0..CREATE_ATTEMPTS {
            let path = dir.join(format!("{prefix}{}{suffix}", next_stem()?));
            match open_exclusive(&path) {
                Ok(file) => {
                    return Ok(Self {
                        file,
                        temp: ClosedTempFile {
                            path,
                            persisted: false,
                        },
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }

        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "could not create a unique temp file in {} after {CREATE_ATTEMPTS} attempts",
                dir.display()
            ),
        ))
    }

    /// The open temp, for `sync_all` / `set_permissions` before persisting.
    #[must_use]
    pub const fn as_file(&self) -> &File {
        &self.file
    }

    /// Where the temp currently lives.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.temp.path()
    }

    /// Sync the temp file's data and metadata to disk and close its OS [`File`]
    /// handle, returning a [`ClosedTempFile`] guard that can be renamed or
    /// hard-linked without holding an open descriptor on Windows.
    pub(crate) fn sync_and_close(self) -> io::Result<ClosedTempFile> {
        let Self { file, temp } = self;
        file.sync_all()?;
        drop(file);
        Ok(temp)
    }

    /// Sync, close the OS [`File`] handle, and rename the temp over `target` as
    /// one filesystem operation.
    ///
    /// Closing the handle before `rename` avoids sharing violations on Windows.
    /// `rename` replaces the destination NAME: it never follows a symlink
    /// planted at `target`, and a reader sees either the old file or the new
    /// one, never a torn one.
    ///
    /// # Errors
    ///
    /// Any `sync_all` or `rename` failure; the closed temp is removed on drop
    /// as usual.
    pub fn persist(self, target: &Path) -> io::Result<()> {
        self.sync_and_close()?.persist(target)
    }
}

impl Write for AtomicFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Write `bytes` to `path` as one atomic replacement: an [`AtomicFile`] in
/// `path`'s own directory (created owner-only, `0700` on Unix, if missing),
/// fsynced, closed, and renamed into place. The shared shape of every small-state write in this crate — the
/// manifest marker, head watermarks, the writer tip, blob-cache entries — so
/// no site drifts back to a bare `std::fs::write` by omission.
///
/// The directory entry itself is not fsynced: a crash right after the rename
/// may still surface the previous file. Callers whose state is best-effort or
/// re-derivable tolerate that; a caller that does not uses
/// [`write_durably`].
///
/// # Errors
///
/// Any failure of the directory creation, temp creation, write, fsync, or
/// rename; the temp is removed on every error path.
pub fn write_atomically(path: &Path, prefix: &str, suffix: &str, bytes: &[u8]) -> io::Result<()> {
    // A bare filename (no parent) means the current directory; never chmod the
    // caller's working directory on a bare filename.
    let explicit_parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let dir = explicit_parent.unwrap_or_else(|| Path::new("."));
    if let Some(parent) = explicit_parent {
        // Every caller writes per-user state (markers, watermarks, the writer
        // tip, cache entries); a directory this creates must not be readable by
        // other local users.
        ensure_private_dir(parent)?;
    }

    let mut tmp = AtomicFile::create_in(dir, prefix, suffix)?;
    tmp.write_all(bytes)?;
    tmp.persist(path)
}

/// Whether a failed `hard_link` means the filesystem has no hard links (a FAT
/// volume, some network and FUSE filesystems), rather than a fault that writing
/// the file another way would not cure.
#[must_use]
pub fn hard_links_unsupported(err: &io::Error) -> bool {
    // EPERM on Unix ("the filesystem does not support hard links" for link(2)),
    // ERROR_INVALID_FUNCTION on Windows: both are 1.
    const NO_LINKS: i32 = 1;
    err.kind() == io::ErrorKind::Unsupported || err.raw_os_error() == Some(NO_LINKS)
}

/// Move a state file this build cannot use to `{path}.unusable` (replacing an
/// older copy) before it is rewritten, so what it holds is kept for inspection
/// and not silently overwritten.
pub(crate) fn set_aside(path: &Path, reason: &str) {
    let mut aside = path.as_os_str().to_owned();
    aside.push(".unusable");
    match std::fs::rename(path, &aside) {
        Ok(()) => tracing::warn!(
            path = %path.display(),
            moved_to = %Path::new(&aside).display(),
            reason,
            "a local state file was unusable and has been set aside; this write starts a new one"
        ),
        Err(err) => tracing::warn!(
            path = %path.display(),
            reason,
            error = %err,
            "a local state file was unusable and could not be set aside; this write replaces it"
        ),
    }
}

/// [`set_aside`] for a file that no lock guards. `read` is what the caller read
/// and found unusable: when the file holds something else by now, another process
/// has replaced it, so it is left alone and the answer is `false`.
pub(crate) fn set_aside_unless_replaced(path: &Path, read: &[u8], reason: &str) -> bool {
    if std::fs::read(path).is_ok_and(|now| now != read) {
        return false;
    }
    set_aside(path, reason);
    true
}

/// Create `dir` (and any missing ancestors) with owner-only `0700` permissions
/// on Unix.
///
/// `dir` itself, when it already exists with group or other bits set (one an
/// older release created `0755`), is tightened to `0700` if this user owns
/// it. One owned by someone else is left alone with a warning: changing
/// another user's directory is not this process's call. Its ancestors are
/// not touched; a private leaf is enough to keep other users out.
pub(crate) fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    #[cfg(unix)]
    tighten_open_dir(dir);
    Ok(())
}

/// What [`ensure_private_dir`] does with an existing directory.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenDirAction {
    /// No group or other permission bits: nothing to do.
    AlreadyPrivate,
    /// Open, and owned by this user: tighten to `0700`.
    Tighten,
    /// Open, and owned by someone else: leave it and warn.
    LeaveForeign,
}

/// Decide from `dir`'s `mode`, its owner and this process's uid.
#[cfg(unix)]
const fn open_dir_action(mode: u32, dir_uid: u32, my_uid: u32) -> OpenDirAction {
    if mode.trailing_zeros() >= 6 {
        OpenDirAction::AlreadyPrivate
    } else if dir_uid == my_uid {
        OpenDirAction::Tighten
    } else {
        OpenDirAction::LeaveForeign
    }
}

/// Tighten `dir` to `0700` when it is open and this user owns it. Best effort:
/// a failure leaves the directory as it was and is logged.
///
/// This process's uid is read from a probe file it creates in `dir` (removed
/// at once), since the standard library does not expose `getuid`. The probe
/// runs only while the directory is still open, so once tightened this costs
/// one `stat`.
#[cfg(unix)]
fn tighten_open_dir(dir: &Path) {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        tracing::warn!(
            dir = %dir.display(),
            "refusing to tighten permissions on a symbolic link or non-directory"
        );
        return;
    }
    if open_dir_action(meta.mode(), meta.uid(), meta.uid()) == OpenDirAction::AlreadyPrivate {
        return;
    }
    let my_uid = match AtomicFile::create_in(dir, ".owner-probe-", ".tmp")
        .and_then(|probe| probe.as_file().metadata())
    {
        Ok(probe) => probe.uid(),
        Err(err) => {
            tracing::warn!(
                dir = %dir.display(),
                error = %err,
                "this directory is readable by other local users and could not be checked; restrict it to its owner (chmod 700)"
            );
            return;
        }
    };
    match open_dir_action(meta.mode(), meta.uid(), my_uid) {
        OpenDirAction::AlreadyPrivate => {}
        OpenDirAction::Tighten => {
            if let Err(err) = fs::set_permissions(dir, fs::Permissions::from_mode(0o700)) {
                tracing::warn!(
                    dir = %dir.display(),
                    error = %err,
                    "could not restrict this directory to its owner (chmod 700)"
                );
            }
        }
        OpenDirAction::LeaveForeign => tracing::warn!(
            dir = %dir.display(),
            "this directory belongs to another user and is readable by other local users; it is left as it is"
        ),
    }
}

/// [`write_atomically`], then fsync `path`'s directory, so the rename itself
/// survives a power loss once this returns.
///
/// For state a later run relies on after a crash, such as the writer tip's
/// record of an op it is about to append. Costs one more fsync than
/// [`write_atomically`].
///
/// # Errors
///
/// Whatever [`write_atomically`] reports, or the failure to open or fsync the
/// directory. On unix only: elsewhere a directory cannot be opened for sync, so
/// the second step is skipped.
pub fn write_durably(path: &Path, prefix: &str, suffix: &str, bytes: &[u8]) -> io::Result<()> {
    write_atomically(path, prefix, suffix, bytes)?;

    #[cfg(unix)]
    {
        let dir = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::open(dir)?.sync_all()?;
    }

    Ok(())
}

/// 16 lowercase hex chars from 64 bits of OS entropy.
fn random_stem() -> io::Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|err| io::Error::other(format!("OS CSPRNG unavailable: {err}")))?;
    Ok(crate::hex::encode(bytes))
}

/// `O_CREAT | O_EXCL` (refuses an existing path, symlink included) with mode
/// `0600` at creation, so there is no window in which the file is wider.
#[cfg(unix)]
fn open_exclusive(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// `create_new` alone off unix: mode management is out of scope there, matching
/// the callers.
#[cfg(not(unix))]
fn open_exclusive(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
    )]

    use std::io::Write as _;

    use super::{
        AtomicFile, CREATE_ATTEMPTS, ensure_private_dir, open_exclusive, write_atomically,
    };
    #[cfg(unix)]
    use super::{OpenDirAction, open_dir_action};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn entries(dir: &std::path::Path) -> Result<Vec<String>, std::io::Error> {
        let mut names: Vec<String> = std::fs::read_dir(dir)?
            .map(|entry| entry.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()?;
        names.sort();
        Ok(names)
    }

    #[test]
    fn create_persist_leaves_only_the_target() -> TestResult {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("marker.json");

        let mut tmp = AtomicFile::create_in(dir.path(), ".m-", ".tmp")?;
        let temp_name = tmp
            .path()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        assert!(
            temp_name.as_deref().is_some_and(|n| n.starts_with(".m-")
                && std::path::Path::new(n)
                    .extension()
                    .is_some_and(|ext| ext == "tmp")),
            "temp name carries the prefix and suffix: {temp_name:?}"
        );
        tmp.write_all(b"hello")?;
        tmp.as_file().sync_all()?;
        tmp.persist(&target)?;

        assert_eq!(std::fs::read(&target)?, b"hello");
        assert_eq!(entries(dir.path())?, vec!["marker.json".to_owned()]);
        Ok(())
    }

    #[test]
    fn drop_without_persist_removes_the_temp() -> TestResult {
        let dir = tempfile::tempdir()?;
        {
            let mut tmp = AtomicFile::create_in(dir.path(), "t-", "")?;
            tmp.write_all(b"abandoned")?;
            assert_eq!(entries(dir.path())?.len(), 1, "the temp exists while held");
        }
        assert!(
            entries(dir.path())?.is_empty(),
            "the temp is gone once dropped"
        );
        Ok(())
    }

    #[test]
    fn a_failed_persist_still_cleans_up() -> TestResult {
        let dir = tempfile::tempdir()?;
        let tmp = AtomicFile::create_in(dir.path(), "t-", "")?;
        // Renaming onto a path inside a missing directory cannot succeed.
        let missing = dir.path().join("no-such-dir").join("target");
        assert!(
            tmp.persist(&missing).is_err(),
            "rename into a missing dir fails"
        );
        assert!(
            entries(dir.path())?.is_empty(),
            "the temp does not linger after a failed persist"
        );
        Ok(())
    }

    #[test]
    fn a_name_collision_is_retried_with_a_fresh_name() -> TestResult {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("t-taken"), b"do not touch")?;

        // Popped from the end: two collisions, then a free name.
        let mut stems = vec!["fresh", "taken", "taken"];
        let tmp = AtomicFile::create_in_with(dir.path(), "t-", "", || {
            Ok(stems.pop().unwrap_or("exhausted").to_owned())
        })?;

        assert_eq!(tmp.path(), dir.path().join("t-fresh"));
        assert!(
            stems.is_empty(),
            "every colliding stem was tried before the fresh one"
        );
        assert_eq!(
            std::fs::read(dir.path().join("t-taken"))?,
            b"do not touch",
            "the colliding file is never opened, let alone truncated"
        );
        Ok(())
    }

    #[test]
    fn gives_up_after_a_bounded_number_of_collisions() -> TestResult {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("t-taken"), b"x")?;

        let mut attempts = 0;
        let err = AtomicFile::create_in_with(dir.path(), "t-", "", || {
            attempts += 1;
            Ok("taken".to_owned())
        })
        .err();

        assert_eq!(
            err.map(|e| e.kind()),
            Some(std::io::ErrorKind::AlreadyExists)
        );
        assert_eq!(attempts, CREATE_ATTEMPTS, "bounded, never an infinite loop");
        assert_eq!(
            entries(dir.path())?,
            vec!["t-taken".to_owned()],
            "nothing else was created"
        );
        Ok(())
    }

    #[test]
    fn a_failing_name_source_is_surfaced_and_creates_nothing() -> TestResult {
        let dir = tempfile::tempdir()?;
        let err = AtomicFile::create_in_with(dir.path(), "t-", "", || {
            Err(std::io::Error::other("no entropy"))
        })
        .err();
        assert!(err.is_some_and(|e| e.to_string().contains("no entropy")));
        assert!(entries(dir.path())?.is_empty());
        Ok(())
    }

    #[test]
    fn write_atomically_creates_parents_replaces_and_leaves_no_litter() -> TestResult {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("state").join("nested").join("tip.json");

        write_atomically(&target, ".tip-", ".tmp", b"first")?;
        assert_eq!(std::fs::read(&target)?, b"first");
        write_atomically(&target, ".tip-", ".tmp", b"second")?;
        assert_eq!(std::fs::read(&target)?, b"second");

        let parent = target.parent().ok_or("target has a parent")?;
        assert_eq!(
            entries(parent)?,
            vec!["tip.json".to_owned()],
            "no temp survives"
        );
        Ok(())
    }

    #[test]
    fn two_temps_get_distinct_names() -> TestResult {
        let dir = tempfile::tempdir()?;
        let a = AtomicFile::create_in(dir.path(), "t-", "")?;
        let b = AtomicFile::create_in(dir.path(), "t-", "")?;
        assert_ne!(a.path(), b.path());
        Ok(())
    }

    #[test]
    fn open_exclusive_refuses_an_existing_path() -> TestResult {
        let dir = tempfile::tempdir()?;
        let planted = dir.path().join("planted");
        std::fs::write(&planted, b"x")?;
        let err = open_exclusive(&planted).err();
        assert_eq!(
            err.map(|e| e.kind()),
            Some(std::io::ErrorKind::AlreadyExists),
            "O_EXCL must refuse a pre-existing file rather than open it"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn open_exclusive_refuses_a_planted_symlink() -> TestResult {
        let dir = tempfile::tempdir()?;
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"ORIGINAL")?;
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&victim, &link)?;

        assert!(
            open_exclusive(&link).is_err(),
            "O_EXCL must not follow a symlink"
        );
        assert_eq!(
            std::fs::read(&victim)?,
            b"ORIGINAL",
            "the link target is untouched"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn temp_is_owner_only_from_creation() -> TestResult {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        let tmp = AtomicFile::create_in(dir.path(), "t-", "")?;
        let mode = tmp.as_file().metadata()?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn persist_replaces_a_symlink_at_the_target_without_following_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"ORIGINAL")?;
        let target = dir.path().join("target");
        std::os::unix::fs::symlink(&victim, &target)?;

        let mut tmp = AtomicFile::create_in(dir.path(), "t-", "")?;
        tmp.write_all(b"NEW")?;
        tmp.persist(&target)?;

        assert_eq!(std::fs::read(&victim)?, b"ORIGINAL");
        assert!(!std::fs::symlink_metadata(&target)?.file_type().is_symlink());
        assert_eq!(std::fs::read(&target)?, b"NEW");
        Ok(())
    }

    /// Only the errors that mean "no hard links here" allow another way: a
    /// permission or I/O fault does not.
    #[test]
    fn only_missing_hard_link_support_counts_as_unsupported() {
        use std::io::{Error, ErrorKind};
        assert!(super::hard_links_unsupported(&Error::from(
            ErrorKind::Unsupported
        )));
        assert!(super::hard_links_unsupported(&Error::from_raw_os_error(1)));
        for refused in [
            Error::from(ErrorKind::PermissionDenied),
            Error::from_raw_os_error(13),
            Error::from_raw_os_error(18),
            Error::from(ErrorKind::Other),
        ] {
            assert!(!super::hard_links_unsupported(&refused), "{refused:?}");
        }
    }

    /// A file that another process replaced since it was read is not moved over
    /// the copy that process kept.
    #[test]
    fn a_file_replaced_meanwhile_is_not_set_aside() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("state.json");
        std::fs::write(&path, "old")?;
        assert!(super::set_aside_unless_replaced(&path, b"old", "test"));
        std::fs::write(&path, "new")?;
        assert!(!super::set_aside_unless_replaced(&path, b"old", "test"));
        assert_eq!(std::fs::read(&path)?, b"new");
        assert_eq!(
            std::fs::read(dir.path().join("state.json.unusable"))?,
            b"old"
        );
        Ok(())
    }

    #[test]
    fn sync_and_close_permits_hard_link_and_cleans_up_temp_on_drop() -> TestResult {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("linked.bin");
        {
            let mut tmp = AtomicFile::create_in(dir.path(), "t-", ".tmp")?;
            tmp.write_all(b"immutable")?;
            let closed = tmp.sync_and_close()?;
            std::fs::hard_link(closed.path(), &target)?;
        }
        assert_eq!(std::fs::read(&target)?, b"immutable");
        assert_eq!(
            entries(dir.path())?,
            vec!["linked.bin".to_owned()],
            "closed temp path is unlinked on drop while hard link survives"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn write_atomically_creates_missing_directories_owner_only() -> TestResult {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir()?;
        let state = root.path().join("state");
        write_atomically(&state.join("team").join("tip.json"), ".t-", ".tmp", b"{}")?;
        for dir in [&state, &state.join("team")] {
            let mode = std::fs::metadata(dir)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{} is {mode:o}", dir.display());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_open_directory_of_this_user_is_tightened() -> TestResult {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir()?;
        let dir = root.path().join("cache");
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;
        ensure_private_dir(&dir)?;
        let mode = std::fs::metadata(&dir)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "got {mode:o}");
        let litter: Vec<_> = std::fs::read_dir(&dir)?.collect();
        assert!(
            litter.is_empty(),
            "the ownership probe leaves nothing behind"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn an_open_directory_is_tightened_only_when_this_user_owns_it() {
        assert_eq!(open_dir_action(0o755, 501, 501), OpenDirAction::Tighten);
        assert_eq!(open_dir_action(0o750, 501, 0), OpenDirAction::LeaveForeign);
        assert_eq!(
            open_dir_action(0o700, 0, 501),
            OpenDirAction::AlreadyPrivate
        );
    }
}
