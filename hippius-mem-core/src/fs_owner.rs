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

/// Whether `metadata` names a file owned by this process's effective uid or
/// by root (uid 0).
///
/// For files a user may legitimately hand over to a system owner: a config in
/// `/etc`, a container secret mount, a link into a root-owned package store, a
/// run under `sudo`. Root can already rewrite anything this user owns, so a
/// root-owned file adds no one who could change it. Every other uid is still
/// refused. The stricter [`owned_by_this_user`] stays the rule for paths this
/// process creates itself (the model cache). Always `true` off unix.
#[must_use]
pub fn owned_by_this_user_or_root(metadata: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        owner_is_user_or_root(metadata.uid(), rustix::process::geteuid().as_raw())
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        true
    }
}

/// The rule behind [`owned_by_this_user_or_root`], over plain uids so every
/// case is testable without a second account.
#[cfg(unix)]
const fn owner_is_user_or_root(owner: u32, euid: u32) -> bool {
    owner == euid || owner == 0
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert on fixtures whose construction cannot fail"
    )]

    use super::{owned_by_this_user, owned_by_this_user_or_root};

    #[test]
    fn a_file_this_process_creates_is_its_own() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let path = tmp.path().join("mine");
        std::fs::write(&path, b"x").expect("write");
        let metadata = std::fs::symlink_metadata(&path).expect("metadata");
        assert!(owned_by_this_user(&metadata));
        assert!(owned_by_this_user_or_root(&metadata));
    }

    /// Unix keeps the root directory owned by root, which a test run is not.
    #[cfg(unix)]
    #[test]
    fn the_root_directory_is_not_this_users_unless_running_as_root() {
        let metadata = std::fs::symlink_metadata("/").expect("metadata of /");
        let root = rustix::process::geteuid().is_root();
        assert_eq!(owned_by_this_user(&metadata), root);
    }

    /// Root's own files pass the relaxed rule whoever runs the test; the
    /// strict rule is unchanged.
    #[cfg(unix)]
    #[test]
    fn a_root_owned_file_passes_only_the_relaxed_rule() {
        let metadata = std::fs::symlink_metadata("/").expect("metadata of /");
        assert!(owned_by_this_user_or_root(&metadata));
        let root = rustix::process::geteuid().is_root();
        assert_eq!(owned_by_this_user(&metadata), root);
    }

    /// Another non-root uid fails the relaxed rule; root and this user pass.
    #[cfg(unix)]
    #[test]
    fn only_this_user_or_root_may_own_under_the_relaxed_rule() {
        use super::owner_is_user_or_root;
        assert!(owner_is_user_or_root(501, 501));
        assert!(owner_is_user_or_root(0, 501));
        assert!(owner_is_user_or_root(0, 0));
        assert!(!owner_is_user_or_root(502, 501));
        assert!(!owner_is_user_or_root(501, 0));
    }
}
