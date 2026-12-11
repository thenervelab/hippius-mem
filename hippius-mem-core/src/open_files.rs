//! The process's limit on open file descriptors.
//!
//! A long-running server shares one descriptor table between its sockets and
//! its files, and a launchd user agent starts with a soft limit of 256.
//! [`raise_limit`] lifts the soft limit toward the hard one at start, so the
//! server can size its connection caps from what it really has.

/// The soft limit is raised no higher than this: it is plenty for one user's
/// daemon, and macOS refuses a soft limit above its per-process maximum even
/// when the hard limit reads as unlimited.
pub const RAISE_TARGET: u64 = 8192;

/// Raise the soft open-file limit toward the hard limit, at most to
/// [`RAISE_TARGET`], and return the soft limit now in force. `None` where the
/// platform has no such limit (Windows) or it is unlimited.
///
/// A refused raise keeps the old limit: it is reported, not fatal.
#[must_use]
pub fn raise_limit() -> Option<u64> {
    imp::raise_limit()
}

#[cfg(unix)]
mod imp {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    use super::RAISE_TARGET;

    pub(super) fn raise_limit() -> Option<u64> {
        let limit = getrlimit(Resource::Nofile);
        let target = limit
            .maximum
            .map_or(RAISE_TARGET, |max| max.min(RAISE_TARGET));
        match limit.current {
            Some(current) if current < target => {
                let raised = Rlimit {
                    current: Some(target),
                    maximum: limit.maximum,
                };
                match setrlimit(Resource::Nofile, raised) {
                    Ok(()) => Some(target),
                    Err(err) => {
                        tracing::warn!(
                            current,
                            target,
                            error = %err,
                            "could not raise the open-file limit; keeping it"
                        );
                        Some(current)
                    }
                }
            }
            current => current,
        }
    }
}

#[cfg(not(unix))]
mod imp {
    pub(super) fn raise_limit() -> Option<u64> {
        None
    }
}

#[cfg(all(test, unix))]
mod tests {
    use rustix::process::{Resource, getrlimit};

    use super::{RAISE_TARGET, raise_limit};

    /// Raising never lowers the limit and never passes the hard limit.
    #[test]
    fn the_raised_limit_stays_within_the_hard_limit() {
        let before = getrlimit(Resource::Nofile);
        let now = raise_limit();
        let after = getrlimit(Resource::Nofile);
        assert_eq!(now, after.current);
        if let (Some(old), Some(new)) = (before.current, after.current) {
            assert!(new >= old.min(RAISE_TARGET));
        }
        if let (Some(new), Some(max)) = (after.current, after.maximum) {
            assert!(new <= max);
        }
    }
}
