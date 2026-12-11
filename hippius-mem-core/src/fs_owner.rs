//! Whether a file or directory belongs to the user this process runs as.
//!
//! A private file or cache directory that another user owns was not made by
//! this user, whatever its mode says: that user can rewrite it, or swap what
//! it holds. Readers of such paths (the embedding model cache, config files)
//! refuse one this check fails.

use std::fs::Metadata;

/// Whether `metadata` (from [`std::fs::symlink_metadata`] or
/// [`std::fs::metadata`]) names a file owned by this process's effective uid.
///
/// The effective uid, not the real one, because that is the uid files this
/// process creates are owned by. Always `true` off unix, where there is no
/// uid to compare.
#[must_use]
pub fn owned_by_this_user(metadata: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        metadata.uid() == rustix::process::geteuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        true
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert on fixtures whose construction cannot fail"
    )]

    use super::owned_by_this_user;

    #[test]
    fn a_file_this_process_creates_is_its_own() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let path = tmp.path().join("mine");
        std::fs::write(&path, b"x").expect("write");
        let metadata = std::fs::symlink_metadata(&path).expect("metadata");
        assert!(owned_by_this_user(&metadata));
    }

    /// Unix keeps the root directory owned by root, which a test run is not.
    #[cfg(unix)]
    #[test]
    fn the_root_directory_is_not_this_users_unless_running_as_root() {
        let metadata = std::fs::symlink_metadata("/").expect("metadata of /");
        let root = rustix::process::geteuid().is_root();
        assert_eq!(owned_by_this_user(&metadata), root);
    }
}
