//! The update notice: whether a newer hippius-mem release exists than the
//! running binary.
//!
//! The `serve` daemon looks up the latest release at most once a day and
//! records it in a small file in the user's cache directory. `status`,
//! `doctor`, `brief` and the dashboard only read that file, so none of them
//! waits on the network or fails offline. Each compares the recorded release
//! with its own version, so the notice disappears once the binary is updated.
//!
//! The lookup is one anonymous request for the latest release on GitHub: it
//! carries nothing about this machine, its team or its notes. The
//! `update_check` config switch turns it, and the notice, off.
//!
//! Nothing here installs anything. `hippius-mem self-update` does that, and
//! only when someone runs it.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long a recorded lookup stays fresh.
pub const CHECK_INTERVAL: Duration = Duration::from_hours(24);

/// The version of this binary.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The last lookup of the latest release.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LastCheck {
    /// When the lookup ran, in seconds since the Unix epoch.
    pub checked_at: u64,
    /// The latest release's version, without a leading `v`.
    pub latest: String,
}

/// The file the last lookup is kept in: `$XDG_CACHE_HOME/hippius-mem/` (else
/// `~/.cache/hippius-mem/`) `update-check.json`. A cache file: deleting it
/// only means the next lookup runs sooner.
#[must_use]
pub fn cache_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|home| home.join(".cache")))?;
    Some(base.join("hippius-mem").join("update-check.json"))
}

/// The lookup recorded at `path`, if it is there and readable.
#[must_use]
pub fn read(path: &Path) -> Option<LastCheck> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Record `check` at `path`, replacing the file in one rename.
///
/// # Errors
///
/// Returns an error if the directory cannot be created or the file written.
pub fn write(path: &Path, check: &LastCheck) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    std::fs::write(&tmp, serde_json::to_vec(check)?)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Whether a new lookup is due at `now` (seconds since the Unix epoch): none
/// was recorded, the last is a day old, or its time is in the future (a clock
/// that was wrong then).
#[must_use]
pub fn is_due(last: Option<&LastCheck>, now: u64) -> bool {
    last.is_none_or(|last| {
        last.checked_at > now || now - last.checked_at >= CHECK_INTERVAL.as_secs()
    })
}

/// Seconds since the Unix epoch.
#[must_use]
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The recorded latest release, if it is newer than `current`.
#[must_use]
pub fn newer_release(current: &str, last: &LastCheck) -> Option<Version> {
    let latest = Version::parse(&last.latest)?;
    (latest > Version::parse(current)?).then_some(latest)
}

/// The newer release recorded in the default cache file, if any.
#[must_use]
pub fn available() -> Option<Version> {
    newer_release(CURRENT_VERSION, &read(&cache_path()?)?)
}

/// The one-line notice for people.
#[must_use]
pub fn notice(latest: &Version) -> String {
    format!(
        "hippius-mem {latest} is available (this is {CURRENT_VERSION}); \
         `hippius-mem self-update --check` says how to update"
    )
}

/// The notice for agents, at the top of `brief`: relay it, do not act on it.
#[must_use]
pub fn agent_notice(latest: &Version) -> String {
    format!(
        "Update available: hippius-mem {latest} (this machine runs {CURRENT_VERSION}). \
         Tell the user once; do not run `hippius-mem self-update` unless they ask."
    )
}

/// `brief` with `notice` as its first paragraph.
#[must_use]
pub fn with_notice(notice: &str, brief: &str) -> String {
    if brief.is_empty() {
        format!("{notice}\n")
    } else {
        format!("{notice}\n\n{brief}")
    }
}

/// A release version: `major.minor.patch` with an optional `-prerelease`.
/// Build metadata (`+...`) is not accepted; releases do not use it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Version {
    core: (u64, u64, u64),
    pre: Option<String>,
}

impl Version {
    /// Parse `1.2.3` or `1.2.3-rc.1`, with or without a leading `v`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().trim_start_matches('v');
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) if !pre.is_empty() => (core, Some(pre.to_owned())),
            Some(_) => return None,
            None => (text, None),
        };
        let mut parts = core.split('.').map(|p| {
            (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .then(|| p.parse::<u64>().ok())
                .flatten()
        });
        let parsed = (parts.next()??, parts.next()??, parts.next()??);
        if parts.next().is_some() {
            return None;
        }
        Some(Self { core: parsed, pre })
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core
            .cmp(&other.core)
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (major, minor, patch) = self.core;
        write!(f, "{major}.{minor}.{patch}")?;
        if let Some(pre) = &self.pre {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

/// `SemVer` §11 prerelease order: dot-separated identifiers left to right,
/// numeric ones as numbers and below alphanumeric ones, a shorter list first
/// when one is a prefix of the other.
fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut left = a.split('.');
    let mut right = b.split('.');
    loop {
        let order = match (left.next(), right.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => match (x.parse::<u64>(), y.parse::<u64>()) {
                (Ok(x), Ok(y)) => x.cmp(&y),
                (Ok(_), Err(_)) => Ordering::Less,
                (Err(_), Ok(_)) => Ordering::Greater,
                (Err(_), Err(_)) => x.cmp(y),
            },
        };
        if order != Ordering::Equal {
            return order;
        }
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup and assert on outcomes"
    )]

    use super::*;

    fn check(latest: &str, checked_at: u64) -> LastCheck {
        LastCheck {
            checked_at,
            latest: latest.to_owned(),
        }
    }

    #[test]
    fn only_a_newer_release_is_a_notice() {
        assert_eq!(
            newer_release("0.11.0", &check("0.12.0", 0)).map(|v| v.to_string()),
            Some("0.12.0".to_owned())
        );
        assert_eq!(newer_release("0.12.0", &check("0.12.0", 0)), None);
        assert_eq!(newer_release("0.13.0", &check("0.12.0", 0)), None);
        assert_eq!(
            newer_release("0.12.0-rc.1", &check("0.12.0", 0)).map(|v| v.to_string()),
            Some("0.12.0".to_owned())
        );
        assert_eq!(newer_release("0.11.0", &check("not a version", 0)), None);
    }

    #[test]
    fn a_lookup_is_due_after_a_day_or_when_the_clock_went_back() {
        let day = CHECK_INTERVAL.as_secs();
        assert!(is_due(None, 1_000));
        assert!(!is_due(Some(&check("0.12.0", 1_000)), 1_000 + day - 1));
        assert!(is_due(Some(&check("0.12.0", 1_000)), 1_000 + day));
        assert!(is_due(Some(&check("0.12.0", 5_000)), 1_000));
    }

    #[test]
    fn the_cache_file_round_trips_and_a_bad_one_reads_as_none() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("nested").join("update-check.json");
        assert_eq!(read(&path), None);
        write(&path, &check("0.12.0", 42))?;
        assert_eq!(read(&path), Some(check("0.12.0", 42)));
        std::fs::write(&path, b"{not json")?;
        assert_eq!(read(&path), None);
        let names: Vec<_> = std::fs::read_dir(path.parent().unwrap_or(dir.path()))?
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("update-check.json")]);
        Ok(())
    }

    #[test]
    fn versions_parse_and_order_like_semver() {
        let v = |t: &str| Version::parse(t).unwrap_or_default();
        assert!(v("v0.12.0") > v("0.11.9"));
        assert!(v("0.12.0") > v("0.12.0-rc.2"));
        assert!(v("0.12.0-rc.10") > v("0.12.0-rc.9"));
        assert!(v("0.12.0-rc.1") > v("0.12.0-rc"));
        assert!(v("0.12.0-beta") > v("0.12.0-alpha.9"));
        assert!(v("0.12.0-alpha") > v("0.12.0-2"));
        for bad in ["", "1.2", "1.2.3.4", "1.2.x", "1.2.3-", "01a.2.3"] {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_agent_notice_says_not_to_update_unasked() {
        let text = agent_notice(&Version::parse("9.9.9").unwrap_or_default());
        assert!(
            text.contains("9.9.9") && text.contains("unless they ask"),
            "{text}"
        );
    }
}
