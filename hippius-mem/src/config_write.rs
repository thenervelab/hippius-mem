//! Serialized read-modify-write of the per-user config file.
//!
//! Every command that changes an existing config (`join --bundle`, `team
//! create`, `team route`, the dashboard's forms, `upgrade`) reads the whole
//! file, edits it in memory and renames a new one over it. Without a lock, two
//! of them running at once each start from the same text and the later rename
//! drops the earlier change: for a joined or founded team that is the only copy
//! of its author seed and S3 secret.
//!
//! [`ConfigLock`] is held from the read to the rename. It is never held across
//! network I/O: a command that must undo its change after a failed live probe
//! releases the lock first and goes through [`AddedProfile::roll_back`], which
//! re-reads the file and takes back only what that command added.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::join_bundle::open_private_new;

/// How long to wait for another command's change to finish. Holders only read,
/// edit and rename a small file, so waiting this long means one is stuck.
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// Gap between attempts to take the lock.
const LOCK_POLL: Duration = Duration::from_millis(10);

/// Exclusive right to change one config file, released on drop.
///
/// Advisory: it excludes other `hippius-mem` commands, not a text editor.
#[must_use]
pub(crate) struct ConfigLock {
    _file: File,
}

impl ConfigLock {
    /// Wait for the lock on the config at `path`, whose directory must exist.
    ///
    /// The lock is a separate empty file, because the config itself is replaced
    /// by rename and a lock on it would stay with the old file. It is left in
    /// place: removing it would let two commands lock different files.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock file cannot be opened or locked, or another
    /// command holds it for longer than [`LOCK_WAIT`].
    pub(crate) fn acquire(path: &Path) -> anyhow::Result<Self> {
        Self::acquire_within(path, LOCK_WAIT)
    }

    fn acquire_within(path: &Path, wait: Duration) -> anyhow::Result<Self> {
        let lock_path = lock_path(path)?;
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options
            .open(&lock_path)
            .with_context(|| format!("opening the config lock {} failed", lock_path.display()))?;

        let deadline = Instant::now() + wait;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(err)) => {
                    return Err(err).with_context(|| {
                        format!("locking the config lock {} failed", lock_path.display())
                    });
                }
            }
            if Instant::now() >= deadline {
                anyhow::bail!(
                    "another hippius-mem command is changing {}; nothing was written, try again \
                     when it has finished",
                    path.display()
                );
            }
            std::thread::sleep(LOCK_POLL);
        }
    }
}

/// The lock file for the config at `path`: a hidden sibling of the file the
/// path resolves to, so a symlinked config and its target share one lock.
fn lock_path(path: &Path) -> anyhow::Result<PathBuf> {
    let target = match std::fs::canonicalize(path) {
        Ok(target) => target,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let dir = path
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let dir = std::fs::canonicalize(dir).with_context(|| {
                format!("resolving the config directory {} failed", dir.display())
            })?;
            dir.join(
                path.file_name()
                    .context("the config path has no file name")?,
            )
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("resolving the config path {} failed", path.display()));
        }
    };
    let mut name = std::ffi::OsString::from(".");
    name.push(
        target
            .file_name()
            .context("the config path has no file name")?,
    );
    name.push(".lock");
    Ok(target.with_file_name(name))
}

/// Replace the config at `path` with `text`: written to a 0600 sibling first,
/// then renamed over it, so a failed write leaves the old file whole.
///
/// A config reached through a symlink (a dotfiles manager's) keeps the link:
/// the sibling is staged beside the file the link resolves to, and the rename
/// replaces that file. A leftover at the staging path (an earlier run that
/// stopped, or a planted symlink) is removed, and the staged file is created
/// new at 0600, so the secret is never written through a link or into a file
/// with a looser mode. The file ends at exactly 0600 whatever mode it had
/// before: keeping a looser one would keep a leak.
///
/// The staging name is fixed so that the next write removes what a killed one
/// left behind, which holds every team's secrets. `_lock` keeps two writers
/// off that name, and is the proof that no other command changed the config
/// since the caller read it.
///
/// # Errors
///
/// Returns an error if `path` cannot be resolved, a leftover cannot be removed,
/// or the write fails; the old file is then unchanged.
pub(crate) fn replace_config(_lock: &ConfigLock, path: &Path, text: &str) -> anyhow::Result<()> {
    let target = std::fs::canonicalize(path)
        .with_context(|| format!("resolving the config path {} failed", path.display()))?;
    let staged = target.with_extension("toml.joining");
    match std::fs::remove_file(&staged) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("removing the stale {} failed", staged.display()));
        }
    }
    let mut file = open_private_new(&staged)
        .with_context(|| format!("creating {} failed", staged.display()))?;
    let write_res: std::io::Result<()> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()
    })();
    if let Err(err) = write_res {
        drop(file);
        let _ = std::fs::remove_file(&staged);
        return Err(err).with_context(|| format!("writing {} failed", staged.display()));
    }
    drop(file);
    if let Err(err) = std::fs::rename(&staged, &target) {
        let _ = std::fs::remove_file(&staged);
        return Err(err).with_context(|| format!("replacing {} failed", target.display()));
    }
    Ok(())
}

/// The config's text, or `None` when there is no file.
///
/// # Errors
///
/// Returns an error if the file exists and cannot be read.
pub(crate) fn read_config(path: &Path) -> anyhow::Result<Option<Zeroizing<String>>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(Zeroizing::new(text))),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("reading the config at {} failed", path.display()))
        }
    }
}

/// A profile this process just wrote to a config, and how to take it back.
pub(crate) struct AddedProfile {
    path: PathBuf,
    team: String,
    author_seed_hex: Zeroizing<String>,
    /// The file before the profile was added; `None` when it did not exist.
    prior: Option<Zeroizing<String>>,
    /// The file with the profile added.
    written: Zeroizing<String>,
}

impl AddedProfile {
    pub(crate) fn new(
        path: &Path,
        team: &str,
        author_seed_hex: &str,
        prior: Option<Zeroizing<String>>,
        written: Zeroizing<String>,
    ) -> Self {
        Self {
            path: path.to_owned(),
            team: team.to_owned(),
            author_seed_hex: Zeroizing::new(author_seed_hex.to_owned()),
            prior,
            written,
        }
    }

    /// The config text right after the profile was added.
    pub(crate) fn written(&self) -> &str {
        &self.written
    }

    /// Take the profile back out of the config, keeping every change another
    /// command made since it was added.
    ///
    /// Returns what happened, worded for the caller's error message. It never
    /// fails: the caller is already reporting the error that made it undo.
    pub(crate) fn roll_back(&self) -> String {
        let path = self.path.display();
        match self.try_roll_back() {
            Ok(true) => format!("rolled back config at {path}"),
            Ok(false) => format!(
                "profile `{}` was left in {path}, because another command changed that file \
                 meanwhile and the profile is its primary one; remove it by hand",
                self.team
            ),
            Err(err) => format!(
                "rolling back the config at {path} failed: {err:#}; remove profile `{}` by hand",
                self.team
            ),
        }
    }

    /// `Ok(false)` when the profile cannot be separated from what was added
    /// since: it is the file's primary profile and the file now holds others.
    fn try_roll_back(&self) -> anyhow::Result<bool> {
        let lock = ConfigLock::acquire(&self.path)?;
        let Some(current) = read_config(&self.path)? else {
            return Ok(true);
        };
        let remove = || std::fs::remove_file(&self.path).context("removing the config failed");

        if *current == *self.written {
            match &self.prior {
                Some(prior) => replace_config(&lock, &self.path, prior)?,
                None => remove()?,
            }
            return Ok(true);
        }

        // Validated first, so a syntax error is reported without echoing the
        // line, which may hold a secret.
        let parsed = Config::from_toml_str(&current).context("the config no longer loads")?;
        let mut doc: toml_edit::DocumentMut =
            current.parse().map_err(|err: toml_edit::TomlError| {
                anyhow::anyhow!("{}", crate::config::scrub_value_payload(err.message()))
            })?;
        let is_added = |name: Option<&toml_edit::Item>, seed: Option<&toml_edit::Item>| {
            name.and_then(toml_edit::Item::as_str) == Some(self.team.as_str())
                && seed.and_then(toml_edit::Item::as_str) == Some(self.author_seed_hex.as_str())
        };
        if is_added(doc.get("team"), doc.get("author_seed_hex")) {
            // Only its own settings changed (a route edit, say), so the file
            // still holds nothing else.
            if self.prior.is_none() && parsed.teams.is_empty() {
                remove()?;
                return Ok(true);
            }
            return Ok(false);
        }
        if let Some(teams) = doc
            .get_mut("teams")
            .and_then(toml_edit::Item::as_array_of_tables_mut)
        {
            teams.retain(|table| !is_added(table.get("name"), table.get("author_seed_hex")));
        }
        let candidate = Zeroizing::new(doc.to_string());
        Config::from_toml_str(&candidate)
            .context("removing the profile would leave an invalid config")?;
        replace_config(&lock, &self.path, &candidate)?;
        Ok(true)
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]
mod tests {
    use super::*;

    fn profile(header: &str, name_key: &str, name: &str, orgs: &str, seed: &str) -> String {
        format!(
            "{header}{name_key} = \"{name}\"\norgs = [{orgs}]\nbucket = \"b\"\n\
             access_key_id = \"ak\"\nsecret = \"s\"\nauthor_seed_hex = \"{}\"\n",
            seed.repeat(32)
        )
    }

    fn primary() -> String {
        profile("", "team", "personal", "", "aa")
    }

    fn appended(name: &str, seed: &str) -> String {
        let orgs = format!("\"github.com/{name}\"");
        profile("\n[[teams]]\n", "name", name, &orgs, seed)
    }

    fn names(path: &Path) -> anyhow::Result<Vec<String>> {
        let cfg = Config::from_toml_str(&std::fs::read_to_string(path)?)?;
        Ok(cfg
            .all_profiles()
            .into_iter()
            .map(|p| p.name.clone())
            .collect())
    }

    fn added(path: &Path, prior: Option<String>, written: &str) -> AddedProfile {
        AddedProfile::new(
            path,
            "founded",
            &"bb".repeat(32),
            prior.map(Zeroizing::new),
            Zeroizing::new(written.to_owned()),
        )
    }

    #[test]
    fn a_held_lock_refuses_a_second_holder_and_is_free_after_drop() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let held = ConfigLock::acquire(&path)?;
        let err = ConfigLock::acquire_within(&path, Duration::from_millis(50))
            .err()
            .context("a second holder must be refused")?;
        assert!(err.to_string().contains("another hippius-mem command"));
        drop(held);
        let _again = ConfigLock::acquire(&path)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_config_shares_the_lock_of_its_target() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let managed = dir.path().join("dotfiles");
        std::fs::create_dir(&managed)?;
        let target = managed.join("mem.toml");
        std::fs::write(&target, primary())?;
        let link = dir.path().join("hippius-mem.toml");
        std::os::unix::fs::symlink(&target, &link)?;
        let _held = ConfigLock::acquire(&target)?;
        assert!(ConfigLock::acquire_within(&link, Duration::from_millis(50)).is_err());
        Ok(())
    }

    #[test]
    fn an_untouched_config_is_restored_byte_for_byte() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let prior = format!("# mine\n{}", primary());
        let written = format!("{prior}{}", appended("founded", "bb"));
        std::fs::write(&path, &written)?;
        let message = added(&path, Some(prior.clone()), &written).roll_back();
        assert!(message.starts_with("rolled back"), "{message}");
        assert_eq!(std::fs::read_to_string(&path)?, prior);
        Ok(())
    }

    #[test]
    fn a_config_that_did_not_exist_is_removed_again() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let written = profile("", "team", "founded", "", "bb");
        std::fs::write(&path, &written)?;
        added(&path, None, &written).roll_back();
        assert!(!path.exists());
        Ok(())
    }

    /// The data loss this module exists for: a team joined while `team create`
    /// was probing its bucket survives that command's rollback.
    #[test]
    fn a_profile_added_meanwhile_survives_the_rollback() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let prior = primary();
        let written = format!("{prior}{}", appended("founded", "bb"));
        let joined = format!("{written}{}", appended("joined", "cc"));
        std::fs::write(&path, joined)?;
        let message = added(&path, Some(prior), &written).roll_back();
        assert!(message.starts_with("rolled back"), "{message}");
        assert_eq!(names(&path)?, ["personal", "joined"]);
        assert!(std::fs::read_to_string(&path)?.contains(&"cc".repeat(32)));
        Ok(())
    }

    #[test]
    fn a_primary_profile_others_were_added_to_is_left_and_named() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let written = profile("", "team", "founded", "", "bb");
        std::fs::write(&path, format!("{written}{}", appended("joined", "cc")))?;
        let message = added(&path, None, &written).roll_back();
        assert!(message.contains("remove it by hand"), "{message}");
        assert_eq!(names(&path)?, ["founded", "joined"]);
        Ok(())
    }

    /// A route edit of the new team itself leaves nothing worth keeping, and a
    /// config left behind would refuse a retry under the same name.
    #[test]
    fn a_new_config_whose_only_team_was_rerouted_is_removed() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let written = profile("", "team", "founded", "", "bb");
        let rerouted = profile("", "team", "founded", "\"github.com/x\"", "bb");
        std::fs::write(&path, rerouted)?;
        let message = added(&path, None, &written).roll_back();
        assert!(message.starts_with("rolled back"), "{message}");
        assert!(!path.exists());
        Ok(())
    }

    /// Same name, other seed: someone replaced the profile, so it is not ours
    /// to remove.
    #[test]
    fn a_profile_of_the_same_name_with_another_seed_is_kept() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let prior = primary();
        let written = format!("{prior}{}", appended("founded", "bb"));
        std::fs::write(&path, format!("{prior}{}", appended("founded", "dd")))?;
        added(&path, Some(prior), &written).roll_back();
        assert_eq!(names(&path)?, ["personal", "founded"]);
        Ok(())
    }
}
