//! Atomic, symlink-safe writes for the provisioning config files.
//!
//! The `init`/self-heal paths rewrite files whose parent directory an
//! unprivileged co-resident process may control (`CLAUDE.md`, `AGENTS.md`,
//! `.claude/settings.json`, `.gitignore`, and the `.claude/hooks/*.sh` scripts).
//! A bare `std::fs::write(path, ...)` there is a TOCTOU/symlink hazard
//! (CWE-59/CWE-377): it FOLLOWS a symlink planted at `path` and truncates whatever
//! the link points at, so an attacker can redirect the operator's write onto
//! another operator-writable file.
//!
//! [`atomic_write`] closes that hole with the same discipline `hippius-mem-core`'s
//! `FileManifestMarker::store` already uses: write to an `O_EXCL`, uniquely-named
//! temp in the target's OWN directory, `fsync` it, then `rename` it over the
//! target. `rename` replaces the destination NAME as a single filesystem operation
//! and never follows a symlink at that name, and the `O_EXCL` temp cannot itself
//! follow a pre-planted symlink.

use std::io::Write;
use std::path::Path;

use anyhow::Context;
use hippius_mem_core::AtomicFile;

/// Atomically write `bytes` to `path`, replacing any existing file, preserving an
/// existing regular file's mode (see [`resolve_mode`] for the security-critical
/// mode rules).
///
/// # Errors
///
/// Returns an error if the temp file cannot be created in `path`'s directory,
/// written, or fsynced, or if the atomic rename over `path` fails.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    atomic_write_inner(path, bytes, None)
}

/// Atomically write `bytes` to `path`, replacing any existing file, ALWAYS
/// forcing owner-only `0600` regardless of the existing file's mode.
///
/// For a config file that holds live secrets — unlike [`atomic_write`],
/// which preserves a pre-existing regular file's mode for the non-secret
/// provisioning files it serves. A pre-existing looser mode is tightened,
/// not preserved, because the file provably holds a live secret once this
/// returns — mirrors `join_bundle::append_profile`'s post-append
/// `set_permissions(0600)` discipline, applied here as part of the same
/// fsync-then-rename this module already provides rather than as a separate
/// step after a plain write. `pub(crate)`: `upgrade` reuses this to rewrite
/// a trial config to `storage = "s3"`, the one config write in the crate
/// that REPLACES an existing file (`quickstart`/`join --bundle` only
/// create-fresh or append) — see `upgrade::rewrite_config_file`.
///
/// # Errors
///
/// Same as [`atomic_write`].
pub(crate) fn atomic_write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    atomic_write_inner(path, bytes, Some(0o600))
}

/// Owner-executable, group/other-readable mode for the hook scripts (`rwxr-xr-x`).
#[cfg(unix)]
const EXECUTABLE_MODE: u32 = 0o755;

/// Atomically write an EXECUTABLE file (mode `0755`), for the `.claude/hooks/*.sh`
/// scripts.
///
/// The `+x` bit is set on the temp file BEFORE the rename, so the script is never
/// briefly present as non-executable and — unlike a `write` then separate `chmod`
/// — there is no post-rename window in which a swapped symlink could redirect the
/// mode change onto another file. On non-unix this is just [`atomic_write`]
/// (executability is a Windows no-op, matching the rest of the module).
///
/// # Errors
///
/// Returns an error if the temp file cannot be created in `path`'s directory,
/// written, fsynced, or given mode `0755`, or if the atomic rename over `path`
/// fails.
pub(crate) fn atomic_write_executable(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        atomic_write_inner(path, bytes, Some(EXECUTABLE_MODE))
    }
    #[cfg(not(unix))]
    {
        atomic_write(path, bytes)
    }
}

/// Shared implementation. `forced_mode` (unix) is set verbatim on the result;
/// `None` preserves an existing regular file's mode (see [`resolve_mode`]).
fn atomic_write_inner(path: &Path, bytes: &[u8], forced_mode: Option<u32>) -> anyhow::Result<()> {
    // The temp MUST share the target's filesystem for `rename` to be atomic (a
    // cross-device rename fails with `EXDEV`), so it goes in the target's own
    // directory. A bare filename (no parent) means the current directory.
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = AtomicFile::create_in(dir, ".hippius-tmp-", "")
        .with_context(|| format!("creating a temp file in {} failed", dir.display()))?;
    tmp.write_all(bytes)
        .with_context(|| format!("writing the temp file for {} failed", path.display()))?;
    // fsync the bytes before the rename so a crash cannot leave a renamed but
    // empty/partial config file (parity with `FileManifestMarker::store`).
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("fsyncing the temp file for {} failed", path.display()))?;
    resolve_mode(tmp.as_file(), path, forced_mode)?;
    // `persist` renames the temp over `path`. `path` itself is only ever named by
    // this rename, so a crash mid-write leaves the disposable temp, never a torn
    // `path`; and rename replaces a symlink at `path` rather than following it.
    tmp.persist(path)
        .with_context(|| format!("replacing {} via atomic rename failed", path.display()))?;
    Ok(())
}

/// Set the temp file's final mode.
///
/// `forced` (e.g. `0755` for a hook script) is applied verbatim. Otherwise the
/// mode is PRESERVED from an existing regular file at `target`, read with
/// `symlink_metadata` — which does **not** follow a symlink. Not following is
/// security-critical: a co-resident attacker can plant a symlink at `target`
/// pointing at a world-writable (`0666`) file, and following it would copy that
/// permissive mode onto the config we are hardening, handing the attacker write
/// access. A fresh file, a symlink, or any non-regular target instead keeps
/// `AtomicFile`'s owner-only `0600` — which never *widens* permissions (so it is
/// safe under any umask), and which git carries the committed mode past anyway.
#[cfg(unix)]
fn resolve_mode(tmp: &std::fs::File, target: &Path, forced: Option<u32>) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = match forced {
        Some(explicit) => explicit,
        None => match std::fs::symlink_metadata(target) {
            // Only preserve a REGULAR file's mode; never a symlink target's.
            Ok(meta) if meta.file_type().is_file() => meta.permissions().mode() & 0o777,
            // Fresh / symlink / non-regular: keep AtomicFile's owner-only 0600.
            _ => return Ok(()),
        },
    };
    tmp.set_permissions(std::fs::Permissions::from_mode(mode))
        .with_context(|| {
            format!(
                "setting mode {mode:o} on the temp file for {} failed",
                target.display()
            )
        })
}

/// No mode management off unix: Windows provisioning is out of scope.
#[cfg(not(unix))]
fn resolve_mode(_tmp: &std::fs::File, _target: &Path, _forced: Option<u32>) -> anyhow::Result<()> {
    Ok(())
}

/// Create the directory `root/rel` (each missing component) and return it,
/// refusing when an existing component is not a directory, or is a symlink
/// that does not resolve to a directory inside `root`.
///
/// The repository-side writes (`.claude/hooks/`, `.claude/settings.json`,
/// `.agents/hooks.json`, `.hippius-mem/cache/`) go through this. A cloned
/// repository can ship `.claude` as a symlink to `../../.claude`: joined and
/// created blindly, the hook shims would land in the user's own
/// `~/.claude/hooks/` and the registrations in the user-scope
/// `~/.claude/settings.json`. A link that stays inside the repository (the
/// Grok `.claude/.claude/hooks` → `../hooks` shim is one) is followed.
///
/// # Errors
///
/// Returns an error naming the offending path, or if a component cannot be
/// inspected or created.
pub(crate) fn ensure_dir_within(root: &Path, rel: &str) -> anyhow::Result<std::path::PathBuf> {
    walk_dir_within(root, rel, true)
}

/// [`ensure_dir_within`] without creating anything: `Ok` when every existing
/// component of `root/rel` is safe (missing ones are fine).
///
/// # Errors
///
/// As [`ensure_dir_within`].
pub(crate) fn check_dir_within(root: &Path, rel: &str) -> anyhow::Result<()> {
    walk_dir_within(root, rel, false).map(|_| ())
}

/// Read `root/rel` as UTF-8 text without leaving `root`: `Ok(None)` when it
/// does not exist. See [`read_bytes_within`].
///
/// # Errors
///
/// As [`read_bytes_within`], or when the file is not UTF-8.
pub(crate) fn read_within(root: &Path, rel: &str) -> anyhow::Result<Option<String>> {
    read_bytes_within(root, rel)?
        .map(|bytes| {
            String::from_utf8(bytes)
                .with_context(|| format!("{} is not UTF-8", root.join(rel).display()))
        })
        .transpose()
}

/// Read `root/rel` without leaving `root`: `Ok(None)` when it does not exist.
///
/// A cloned repository can commit `AGENTS.md` or `.claude/settings.json` as a
/// link to a file outside it (`~/.claude/settings.json`, any `../..` path).
/// Read blindly, setup would copy that file's content (and any secret in it)
/// into the working tree on its next atomic rewrite. So every directory on the
/// way must pass [`check_dir_within`], and a linked final component must
/// resolve to a regular file inside `root` (the `AGENTS.md` -> `CLAUDE.md`
/// pair keeps working). The file read is checked to be the file inspected:
/// on Unix its device and inode must match, so a name swapped for a link
/// between the check and the open is refused rather than followed.
///
/// # Errors
///
/// Returns an error naming the path when a link leaves `root`, the path is
/// not a regular file, it changed while being opened, or it cannot be read.
pub(crate) fn read_bytes_within(root: &Path, rel: &str) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(checked) = inspect_file_within(root, rel)? else {
        return Ok(None);
    };
    let mut file = match std::fs::File::open(&checked.path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("reading {} failed", checked.path.display()));
        }
    };
    let opened = file
        .metadata()
        .with_context(|| format!("inspecting {} failed", checked.path.display()))?;
    if !same_file(&checked.meta, &opened) {
        anyhow::bail!(
            "refusing to read {}: it changed while it was being opened",
            root.join(rel).display()
        );
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes)
        .with_context(|| format!("reading {} failed", checked.path.display()))?;
    Ok(Some(bytes))
}

/// `Ok` unless `root/rel` (or a directory on the way) is a link that leaves
/// `root`, or exists and is not a regular file. A missing file is fine.
///
/// # Errors
///
/// As [`read_bytes_within`].
pub(crate) fn check_file_within(root: &Path, rel: &str) -> anyhow::Result<()> {
    inspect_file_within(root, rel).map(|_| ())
}

/// Whether `root/rel`'s final component is a symbolic link.
pub(crate) fn is_link(root: &Path, rel: &str) -> bool {
    std::fs::symlink_metadata(root.join(rel)).is_ok_and(|meta| meta.file_type().is_symlink())
}

/// The file [`read_bytes_within`] opens, and what it was when inspected.
struct CheckedFile {
    path: std::path::PathBuf,
    meta: std::fs::Metadata,
}

fn inspect_file_within(root: &Path, rel: &str) -> anyhow::Result<Option<CheckedFile>> {
    let rel_path = Path::new(rel);
    if let Some(parent) = rel_path.parent().and_then(Path::to_str)
        && !parent.is_empty()
    {
        check_dir_within(root, parent)?;
    }
    let path = root.join(rel);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("inspecting {} failed", path.display()));
        }
    };
    if meta.file_type().is_symlink() {
        let canonical_root = std::fs::canonicalize(root)
            .with_context(|| format!("resolving {} failed", root.display()))?;
        let target = std::fs::canonicalize(&path).ok();
        let Some(target) = target.filter(|t| t.starts_with(&canonical_root)) else {
            anyhow::bail!(
                "refusing to use {}: it is a symbolic link that does not lead to a file \
                 inside {}. Replace the link with a regular file (or remove it) and run \
                 the command again",
                path.display(),
                root.display()
            );
        };
        let meta = std::fs::symlink_metadata(&target)
            .with_context(|| format!("inspecting {} failed", target.display()))?;
        if !meta.is_file() {
            anyhow::bail!("{} does not lead to a regular file", path.display());
        }
        return Ok(Some(CheckedFile { path: target, meta }));
    }
    if !meta.is_file() {
        anyhow::bail!(
            "reading {} failed: it is not a regular file",
            path.display()
        );
    }
    Ok(Some(CheckedFile { path, meta }))
}

#[cfg(unix)]
fn same_file(checked: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    checked.dev() == opened.dev() && checked.ino() == opened.ino()
}

#[cfg(not(unix))]
fn same_file(_checked: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    opened.is_file()
}

fn walk_dir_within(root: &Path, rel: &str, create: bool) -> anyhow::Result<std::path::PathBuf> {
    let canonical_root = std::fs::canonicalize(root)
        .with_context(|| format!("resolving {} failed", root.display()))?;
    let mut path = root.to_path_buf();
    for component in Path::new(rel).components() {
        let std::path::Component::Normal(name) = component else {
            anyhow::bail!("{rel} is not a plain relative path");
        };
        path.push(name);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = std::fs::canonicalize(&path).ok();
                let inside = target
                    .as_deref()
                    .is_some_and(|t| t.starts_with(&canonical_root) && t.is_dir());
                if !inside {
                    anyhow::bail!(
                        "refusing to write through {}: it is a symbolic link that does not \
                         lead to a directory inside {}",
                        path.display(),
                        root.display()
                    );
                }
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => anyhow::bail!("{} exists and is not a directory", path.display()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    return Ok(path);
                }
                match std::fs::create_dir(&path) {
                    Ok(()) => {}
                    // A concurrent creator won the race: check what it made.
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = std::fs::symlink_metadata(&path)
                            .with_context(|| format!("inspecting {} failed", path.display()))?;
                        if !meta.is_dir() {
                            anyhow::bail!("{} appeared and is not a directory", path.display());
                        }
                    }
                    Err(err) => {
                        return Err(err)
                            .with_context(|| format!("creating {} failed", path.display()));
                    }
                }
            }
            Err(err) => {
                return Err(err).with_context(|| format!("inspecting {} failed", path.display()));
            }
        }
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert success of Result-returning filesystem steps"
    )]

    use tempfile::TempDir;

    use super::atomic_write;

    #[test]
    fn round_trips_and_leaves_no_stray_temp() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("CLAUDE.md");
        atomic_write(&path, b"hello\n").expect("write");
        assert_eq!(std::fs::read(&path).expect("read"), b"hello\n");
        // The temp is consumed by the rename — exactly one file remains.
        let entries: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("read dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(
            entries,
            vec![std::ffi::OsString::from("CLAUDE.md")],
            "no `.hippius-tmp-*` litter must remain: {entries:?}"
        );
    }

    #[test]
    fn overwrite_replaces_content() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("f");
        atomic_write(&path, b"first").expect("first");
        atomic_write(&path, b"second").expect("second");
        assert_eq!(std::fs::read(&path).expect("read"), b"second");
    }

    #[test]
    fn writes_an_empty_file() {
        // An empty body (e.g. a fully-stripped .gitignore) must produce a real,
        // empty file, not fail.
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("empty");
        atomic_write(&path, b"").expect("write empty");
        assert_eq!(std::fs::read(&path).expect("read"), b"");
    }

    /// The security property: a symlink planted at the destination is REPLACED,
    /// not followed. The old `std::fs::write` would have truncated the link's
    /// target (`victim`) instead — the TOCTOU/CWE-59 hole this write closes.
    #[cfg(unix)]
    #[test]
    fn does_not_follow_a_symlink_planted_at_the_destination() {
        let tmp = TempDir::new().expect("tempdir");
        // A file OUTSIDE the write target that an attacker points the symlink at.
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, b"ORIGINAL").expect("seed victim");
        // The destination is a symlink to the victim (the planted attack).
        let dest = tmp.path().join("CLAUDE.md");
        std::os::unix::fs::symlink(&victim, &dest).expect("plant symlink");

        atomic_write(&dest, b"NEW CONTENT").expect("write");

        assert_eq!(
            std::fs::read(&victim).expect("victim read"),
            b"ORIGINAL",
            "the symlink's target must be untouched — the write must not follow it"
        );
        assert!(
            !std::fs::symlink_metadata(&dest)
                .expect("dest stat")
                .file_type()
                .is_symlink(),
            "the destination must now be a regular file, not the planted symlink"
        );
        assert_eq!(
            std::fs::read(&dest).expect("dest read"),
            b"NEW CONTENT",
            "the new content lands at the destination name"
        );
    }

    /// Security regression guard: when the destination is a planted symlink to a
    /// world-writable file, the new file must NOT inherit the link target's
    /// permissive mode (that would hand the attacker write access to the config).
    #[cfg(unix)]
    #[test]
    fn does_not_copy_a_symlink_targets_permissive_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().expect("tempdir");
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, b"x").expect("seed victim");
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        let dest = tmp.path().join("settings.json");
        std::os::unix::fs::symlink(&victim, &dest).expect("plant symlink");

        atomic_write(&dest, b"{}").expect("write");

        let mode = std::fs::metadata(&dest).expect("stat").permissions().mode() & 0o777;
        assert_ne!(
            mode, 0o666,
            "must not copy the planted link target's world-writable mode onto the config"
        );
        // A symlink target's mode is not preserved, so the file keeps the safe
        // owner-only default.
        assert_eq!(
            mode, 0o600,
            "a symlink destination falls back to owner-only 0600"
        );
    }

    #[cfg(unix)]
    #[test]
    fn preserves_an_existing_regular_files_mode_but_never_widens_a_fresh_one() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().expect("tempdir");

        // A fresh file keeps AtomicFile's owner-only 0600 — never a widening (e.g.
        // to world-readable 0644 regardless of umask). Committed files carry their
        // git mode on other machines; this is only the local working copy.
        let fresh = tmp.path().join("fresh");
        atomic_write(&fresh, b"x").expect("write fresh");
        let fresh_mode = std::fs::metadata(&fresh)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            fresh_mode, 0o600,
            "a fresh file must not be widened past 0600"
        );

        // An existing regular file's mode is preserved across the atomic replace.
        let existing = tmp.path().join("existing");
        std::fs::write(&existing, b"a").expect("seed");
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        atomic_write(&existing, b"b").expect("rewrite");
        let mode = std::fs::metadata(&existing)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o640,
            "an existing regular file's mode must be preserved"
        );
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_executable_sets_the_exec_bit() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("hook.sh");
        super::atomic_write_executable(&path, b"#!/bin/sh\n").expect("write");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "a hook script must be installed as 0755");
    }
}
