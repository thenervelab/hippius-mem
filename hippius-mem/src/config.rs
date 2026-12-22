//! Server configuration: load + validate, then build the real store.
//!
//! Secret material (`secret`, `team_key_hex`, `author_seed_hex`) arrives from
//! configuration or environment variables, is redacted in `Debug`, and is
//! zeroized in memory when [`Config`] or [`TeamProfile`] drops.

use std::fmt;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;

use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "chain")]
use hippius_mem_core::SubxtAnchor;
use hippius_mem_core::{
    AuditAnchor, BlobStore, CachingBlobStore, ConfirmedRosterConfig, Embedder, FileManifestMarker,
    FsBlobStore, HashEmbedder, HeadWatermarks, InMemoryIndex, ManifestMarker, MemoryIndex,
    MemoryStore, NetworkPrefix, NoopAnchor, OpLogStore, S3BlobStore, SecretKey, Signer,
    Sr25519Signer, Ss58, UnsignedAnchorPolicy, WriterLock, derive_cache_key,
    derive_member_cache_root, ss58_decode,
};
#[cfg(feature = "embeddings")]
use hippius_mem_core::{EmbedModel, index::model_or_lexical};

/// Resolve the current user's home directory from `HOME`, falling back to
/// `USERPROFILE` on Windows when `HOME` is unset or empty.
pub(crate) fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let userprofile = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let userprofile: Option<std::ffi::OsString> = None;

    resolve_user_home(
        std::env::var_os("HOME").as_deref(),
        userprofile.as_deref(),
        cfg!(windows),
    )
}

/// Pure inner resolver for [`user_home_dir`], taking injected env values so
/// both Unix and Windows fallback rules are unit-testable on every platform.
fn resolve_user_home(
    home: Option<&std::ffi::OsStr>,
    userprofile: Option<&std::ffi::OsStr>,
    is_windows: bool,
) -> Option<PathBuf> {
    let primary = home.filter(|v| !v.is_empty()).map(PathBuf::from);
    if is_windows {
        primary.or_else(|| userprofile.filter(|v| !v.is_empty()).map(PathBuf::from))
    } else {
        primary
    }
}

/// The local blob-cache directory for `team`, or `None` when caching is disabled.
///
/// `HIPPIUS_MEM_CACHE_DIR` controls it: unset uses the XDG cache root
/// (`$XDG_CACHE_HOME`, else `~/.cache`) under `hippius-mem/<team>`; a path overrides
/// that root; the literal `off` (or an empty value, or no resolvable home) disables
/// the cache. The per-team subdir keeps profiles from sharing cache files, and the
/// files are encrypted under a per-team key regardless (see `derive_cache_key`).
pub(crate) fn blob_cache_dir(team: &str) -> Option<PathBuf> {
    match std::env::var_os("HIPPIUS_MEM_CACHE_DIR") {
        Some(v) if v.is_empty() || v.eq_ignore_ascii_case("off") => None,
        Some(dir) => Some(PathBuf::from(dir).join(team)),
        None => {
            let base = std::env::var_os("XDG_CACHE_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| user_home_dir().map(|h| h.join(".cache")))?;
            Some(base.join("hippius-mem").join(team))
        }
    }
}

/// The local head-watermark file for `team`, or `None` when no base directory
/// resolves.
///
/// `HIPPIUS_MEM_STATE_DIR` overrides the base; otherwise `XDG_STATE_HOME`, then
/// `XDG_DATA_HOME`, then `$HOME/.local/share`. Whichever wins is joined with
/// `hippius-mem/state/{team}/head-watermarks.json`, so the base is a base in every
/// case (mirroring [`blob_cache_dir`], where the override is likewise a root the
/// team segment hangs off) and two profiles never share a file.
///
/// # Deliberately NOT under the blob cache directory
///
/// The obvious home for a small local file is beside the blob cache, and it would
/// be wrong. That directory is disposable by design — XDG documents the cache base
/// as safe for a user or a cleanup job to purge, `HIPPIUS_MEM_CACHE_DIR=off`
/// disables it outright, and the blob cache is a regenerable mirror of data the
/// bucket also holds. This file is neither: it is the ONLY copy of what this
/// machine has already verified, and losing it silently downgrades a security
/// check to "no rollback detected" — a false clean report, which is worse than
/// having no check at all, because it reads as evidence. `XDG_STATE_HOME` is the
/// base XDG designates for exactly this class (state that should persist between
/// restarts but is not portable user data), with the durable `XDG_DATA_HOME` as
/// the fallback [`TeamProfile::local_trial_root`] already uses.
///
/// There is deliberately no `off` sentinel either. Turning this off is
/// indistinguishable in the report from "nothing was rolled back", so it is not
/// offered as a setting; a machine that genuinely wants to forget deletes the file.
///
/// # Keyed on the TEAM NAME only, deliberately
///
/// Not on the bucket, endpoint or backend. The consequence is real and is
/// documented on every operator surface: the same team name pointed at a restored
/// backup, a staging mirror, or a different endpoint inherits the marks of the one
/// before it, and every author then reads as regressed until the file is deleted.
///
/// Keying the path on the endpoint or bucket would be cheap and WAS considered. It
/// is rejected because of the direction each failure points. As it stands, pointing
/// a name somewhere else produces a LOUD false positive that names the state file
/// and its remedy. Keyed on a config string instead, a cosmetic edit to that string
/// — a trailing slash, `http` to `https`, a gateway rename — silently relocates the
/// file, so the machine starts from no marks and reports a clean
/// `head_regressions` for a bucket that has genuinely rolled a head back. That is a
/// false CLEAN, on the very check whose entire purpose is to stop a silent
/// rollback, and it is the same argument that keeps this file out of the cache
/// directory. It also would not fix the case most likely to bite — a backup
/// restored INTO the same bucket, which is the same endpoint and the same name.
/// A loud, documented, one-command-to-clear false positive is the better trade.
fn head_watermarks_path(team: &str) -> Option<PathBuf> {
    Some(state_dir_for(team)?.join("head-watermarks.json"))
}

/// Where the store keeps what it learned about the founders' taste notes
/// between processes (see `MemoryStore::with_taste_state_file`).
fn taste_state_path(team: &str) -> Option<PathBuf> {
    Some(state_dir_for(team)?.join(hippius_mem_core::TASTE_STATE_FILENAME))
}

/// A short, stable id for the bucket `profile` stores its objects in: the S3
/// bucket name, or the local trial root. Part of the writer tip file's name, so
/// one team name used against two buckets keeps two tips.
///
/// Deliberately not the endpoint URL: one bucket reached through two URLs (a
/// trailing slash, a host alias, a proxy) must share one tip per author, or two
/// live sessions each chain to their own stale tip and fork the author's chain.
/// Two gateways holding a bucket of the same name share the file too; each entry
/// records [`endpoint_id`], and the store checks an entry from another endpoint
/// against the bucket before chaining to it (the core `writer_lock` module docs).
///
/// 16 hex characters of a BLAKE3 hash: a file name, not a secret, and 64 bits
/// keep two buckets on one machine from colliding.
fn bucket_id(profile: &TeamProfile) -> String {
    let bucket = match profile.storage {
        StorageBackend::S3 => format!("s3\n{}", profile.bucket),
        StorageBackend::Local => match profile.local_trial_root() {
            Ok(root) => format!("local\n{}", root.display()),
            Err(_) => "local\n".to_owned(),
        },
    };
    short_hash(&bucket)
}

/// A short, stable id for the endpoint `profile` reaches its bucket through,
/// stored with each writer tip entry: the S3 endpoint URL as written, or one
/// constant for a local trial vault, which has no endpoint. A cosmetic change to
/// the URL only makes the next write check the entry against the bucket.
///
/// Hashed like [`bucket_id`], so the tip file holds no URL.
fn endpoint_id(profile: &TeamProfile, shared: &Config) -> String {
    match profile.storage {
        StorageBackend::S3 => short_hash(&format!("s3\n{}", shared.s3_endpoint)),
        StorageBackend::Local => short_hash("local"),
    }
}

/// The first 16 hex characters of `text`'s BLAKE3 hash.
fn short_hash(text: &str) -> String {
    let hash = hippius_mem_core::content_hash(text.as_bytes()).to_hex();
    hash[..16].to_owned()
}

/// This machine's durable state directory for `team`, or `None` when no base
/// resolves from the environment.
///
/// One definition for every file that must survive a restart, so the watermarks
/// and the cross-process writer lock cannot drift onto different roots — two
/// processes disagreeing about where the lock lives would each take their own and
/// serialize nothing, which is a silent failure rather than a loud one. Everything
/// under "Keyed on the TEAM NAME only" above applies to all of them.
///
/// Deliberately NOT the cache directory: cache is disposable and documented as
/// safe to delete, and both of these files lose real protection if they vanish.
pub(crate) fn state_dir_for(team: &str) -> Option<PathBuf> {
    let base = std::env::var_os("HIPPIUS_MEM_STATE_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("XDG_STATE_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| {
            std::env::var_os("XDG_DATA_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| user_home_dir().map(|home| home.join(".local/share")))?;

    Some(base.join("hippius-mem").join("state").join(team))
}

/// This machine user's personal taste file for `team`
/// (`<state dir>/personal-taste.json`), or `None` when no state directory
/// resolves. Durable state rather than cache: it is the only copy of the
/// user's own preferences, and keyed on the team name like every other file
/// there, so two team profiles never share personal taste.
pub(crate) fn personal_taste_for(
    team: &str,
) -> Option<hippius_mem_core::taste_personal::PersonalTaste> {
    Some(hippius_mem_core::taste_personal::PersonalTaste::at(
        state_dir_for(team)?.join(hippius_mem_core::taste_personal::PERSONAL_TASTE_FILENAME),
    ))
}

/// Path consulted when `HIPPIUS_MEM_CONFIG` is unset. `pub(crate)` so the
/// `dashboard` subcommand can reuse it as its own fall-back when no global config
/// exists (see `dashboard::dashboard_config_default`).
pub(crate) const DEFAULT_CONFIG_PATH: &str = "./hippius-mem.toml";

/// The `.context(...)` help shown when configuration cannot be loaded. Names
/// `quickstart` FIRST — it is the zero-to-working path a brand-new user needs, and
/// its absence from this message (which every zero-state user hits) was a
/// documented onboarding gap. Centralized so the 15+ call sites cannot drift.
///
/// The same context wraps a configuration that exists but is invalid, where the
/// cause below it names the setting to fix, so it offers `quickstart` only for a
/// machine that has no configuration yet.
pub(crate) const CONFIG_LOAD_HELP: &str = "failed to load configuration; on a machine with none yet, run `hippius-mem quickstart` to set up a trial vault (or set HIPPIUS_MEM_* env vars / create a hippius-mem.toml); otherwise fix the setting named below";

/// The environment variables that carry a user's own credentials or keys. When
/// one is set, the environment is a user config: a working-directory
/// `hippius-mem.toml` must not get to pair its endpoint, bucket or team with
/// them, so it is ignored as it is when a user-global file exists.
const ENV_SECRET_VARS: [&str; 5] = [
    "HIPPIUS_MEM_ACCESS_KEY_ID",
    "HIPPIUS_MEM_SECRET",
    "HIPPIUS_MEM_TEAM_KEY_HEX",
    "HIPPIUS_MEM_AUTHOR_SEED_HEX",
    "HIPPIUS_MEM_MNEMONIC",
];

/// The `HIPPIUS_MEM_*` variables that override a field of the primary profile
/// only (see [`Config::apply_overrides`]).
const PRIMARY_ONLY_ENV_VARS: [&str; 8] = [
    "HIPPIUS_MEM_BUCKET",
    "HIPPIUS_MEM_ACCESS_KEY_ID",
    "HIPPIUS_MEM_SECRET",
    "HIPPIUS_MEM_TEAM",
    "HIPPIUS_MEM_TEAM_KEY_HEX",
    "HIPPIUS_MEM_AUTHOR_SEED_HEX",
    "HIPPIUS_MEM_FOUNDER_SS58",
    "HIPPIUS_MEM_FOUNDER_PQ_FINGERPRINT",
];

/// Where the config file a load reads comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigOrigin {
    /// `HIPPIUS_MEM_CONFIG` names it. Trusted input: whoever sets the variable
    /// chooses the config.
    Explicit,
    /// The user-global file (`${XDG_CONFIG_HOME:-$HOME/.config}/hippius-mem/hippius-mem.toml`).
    Global,
    /// `./hippius-mem.toml` in the working directory, used only when the user
    /// has no config of their own (no global file, no secrets in the
    /// environment).
    WorkingDirectory,
    /// No file: defaults plus `HIPPIUS_MEM_*` variables.
    None,
}

/// Why a working-directory `hippius-mem.toml` was not loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CwdSkip {
    /// The user-global file exists (or cannot be told apart from existing).
    GlobalExists(PathBuf),
    /// The environment carries the user's credentials or keys.
    EnvSecrets,
    /// The caller serves every repository (`serve`), so no one directory's file
    /// may choose its config.
    Daemon,
}

/// The config file a load reads, and a working-directory file it skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfigChoice {
    /// The file to read. For [`ConfigOrigin::None`] this is where a config
    /// would be written (the global path when it resolves), and nothing is
    /// read from it.
    pub(crate) path: PathBuf,
    /// Where [`path`](Self::path) came from.
    pub(crate) origin: ConfigOrigin,
    /// A `./hippius-mem.toml` that exists but is not loaded, and why.
    pub(crate) skipped_cwd: Option<(PathBuf, CwdSkip)>,
}

/// What [`choose_config`] decides from. Gathered by [`ConfigLookup::from_env`];
/// a plain struct so every precedence case is unit-testable without touching
/// the process environment or the real home directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfigLookup {
    /// `HIPPIUS_MEM_CONFIG`, when set and not blank. Read as an `OsString`, so a
    /// value that is not UTF-8 still names its file instead of silently
    /// falling back to the working directory.
    explicit: Option<PathBuf>,
    /// The user-global path, when `XDG_CONFIG_HOME` or `HOME` resolves.
    global: Option<PathBuf>,
    /// Whether anything is at `global` (see [`path_is_present`]).
    global_present: bool,
    /// The absolute working-directory candidate, when something is there.
    cwd: Option<PathBuf>,
    /// Whether one of [`ENV_SECRET_VARS`] is set and not blank.
    env_secrets: bool,
}

impl ConfigLookup {
    /// Gather the inputs from the process environment and file system.
    fn from_env() -> Self {
        let explicit = explicit_config_path();
        let global = crate::setup::mcp::resolved_global_config_path();
        let global_present = global.as_deref().is_some_and(path_is_present);
        let cwd_candidate = std::path::Path::new(DEFAULT_CONFIG_PATH);
        let cwd = path_is_present(cwd_candidate).then(|| {
            std::path::absolute(cwd_candidate).unwrap_or_else(|_| cwd_candidate.to_path_buf())
        });
        let env_secrets = ENV_SECRET_VARS.iter().any(|name| {
            std::env::var_os(name).is_some_and(|value| !value.to_string_lossy().trim().is_empty())
        });
        Self {
            explicit,
            global,
            global_present,
            cwd,
            env_secrets,
        }
    }
}

/// The config file `HIPPIUS_MEM_CONFIG` names, when it is set to a value that
/// is not blank. The one reading of the variable: the config load, the
/// daemon's bearer-token file and the paths `join`, `quickstart` and `upgrade`
/// write all use it, so a blank value is unset for every one of them (it never
/// names a file in the working directory).
pub(crate) fn explicit_config_path() -> Option<PathBuf> {
    explicit_config_from(std::env::var_os("HIPPIUS_MEM_CONFIG"))
}

/// [`explicit_config_path`] over a given value. Read as an `OsString`, so a
/// value that is not UTF-8 still names its file.
fn explicit_config_from(value: Option<std::ffi::OsString>) -> Option<PathBuf> {
    value
        .filter(|value| !value.to_string_lossy().trim().is_empty())
        .map(PathBuf::from)
}

/// Whether anything is at `path`: a file, a directory, or a symbolic link,
/// dangling or not. Only "not found" (or a parent that is not a directory)
/// counts as absent; any other error counts as present, so a user-global
/// file that exists but cannot be inspected or read is reported as an error
/// when loaded, never skipped in favour of a working-directory file.
fn path_is_present(path: &std::path::Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(err) => !matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    }
}

/// Decide which config file to load. Pure; see [`ConfigLookup`].
///
/// Precedence:
/// 1. `HIPPIUS_MEM_CONFIG`, always;
/// 2. the user-global file, when anything is at its path — a file that does
///    not parse or cannot be read is then an error naming it;
/// 3. `./hippius-mem.toml`, only when `allow_cwd` holds and neither a global
///    file nor credentials in the environment exist (the project-local trial
///    flow);
/// 4. no file: defaults plus environment.
///
/// A cloned repository can ship a `hippius-mem.toml`; loading it in place of
/// the user's config would let it choose the bucket, the team (and with it the
/// vault the daemon serves a request from) and the endpoint the user's
/// credentials are sent to. Hence a working-directory file never outranks a
/// config the user has.
pub(crate) fn choose_config(lookup: &ConfigLookup, allow_cwd: bool) -> ConfigChoice {
    if let Some(explicit) = &lookup.explicit {
        return ConfigChoice {
            path: explicit.clone(),
            origin: ConfigOrigin::Explicit,
            skipped_cwd: None,
        };
    }
    let skip_reason = if lookup.global_present {
        lookup.global.clone().map(CwdSkip::GlobalExists)
    } else if lookup.env_secrets {
        Some(CwdSkip::EnvSecrets)
    } else if allow_cwd {
        None
    } else {
        Some(CwdSkip::Daemon)
    };
    let skipped_cwd = lookup
        .cwd
        .clone()
        .and_then(|cwd| skip_reason.clone().map(|reason| (cwd, reason)));
    if lookup.global_present
        && let Some(global) = &lookup.global
    {
        return ConfigChoice {
            path: global.clone(),
            origin: ConfigOrigin::Global,
            skipped_cwd,
        };
    }
    if skip_reason.is_none()
        && let Some(cwd) = &lookup.cwd
    {
        return ConfigChoice {
            path: cwd.clone(),
            origin: ConfigOrigin::WorkingDirectory,
            skipped_cwd: None,
        };
    }
    ConfigChoice {
        path: lookup
            .global
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
        origin: ConfigOrigin::None,
        skipped_cwd,
    }
}

/// [`choose_config`] over the live environment, for the bare CLI and hooks.
pub(crate) fn resolve_config_file() -> ConfigChoice {
    choose_config(&ConfigLookup::from_env(), true)
}

/// `path` in double quotes with control characters escaped, for a log line: a
/// directory name a repository chose cannot forge a second line.
pub(crate) fn quote_path(path: &std::path::Path) -> String {
    format!("{:?}", path.display().to_string())
}

/// The directory holding the config file at `path`, when it exists (a bare
/// file name means the working directory).
fn config_dir_of(path: &std::path::Path) -> Option<PathBuf> {
    let dir = path.parent().map(|parent| {
        if parent.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            parent.to_path_buf()
        }
    });
    dir.filter(|d| d.is_dir())
}

/// Read the config file at `path`, checking the opened file first.
///
/// The checks run on the open handle (`fstat`), so the file judged is the file
/// read: something that is not a regular file is refused, as is a file owned
/// by a user other than this one or root; one other users may read or write is
/// read with a warning, printed once per process. A symbolic link is followed;
/// its target is what these checks judge, as it is what holds the settings.
///
/// # Errors
///
/// [`ConfigError::Io`] when the file cannot be opened or read (`NotFound`
/// included, which callers treat as "no file"), [`ConfigError::NotAFile`] for
/// a directory or other non-file, [`ConfigError::NotOwned`] when another
/// non-root user owns it.
fn read_config_file(path: &std::path::Path) -> Result<String, ConfigError> {
    use std::io::Read as _;

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        // Avoid blocking on a FIFO in open(2) before `fstat` checks `is_file()`.
        #[cfg(target_os = "macos")]
        opts.custom_flags(0x0004); // O_NONBLOCK
        #[cfg(target_os = "linux")]
        opts.custom_flags(0o4_000); // O_NONBLOCK
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        if let Ok(meta) = std::fs::metadata(path)
            && !meta.is_file()
        {
            return Err(ConfigError::NotAFile {
                path: path.to_path_buf(),
            });
        }
        match opts.open(path) {
            Ok(file) => file,
            Err(err)
                if err.kind() == ErrorKind::NotFound && std::fs::symlink_metadata(path).is_ok() =>
            {
                return Err(ConfigError::Io(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "config path {} is a dangling symbolic link (its target does not exist)",
                        path.display()
                    ),
                )));
            }
            Err(err) => return Err(ConfigError::Io(err)),
        }
    };
    #[cfg(not(unix))]
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err)
            if err.kind() == ErrorKind::NotFound && std::fs::symlink_metadata(path).is_ok() =>
        {
            return Err(ConfigError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "config path {} is a dangling symbolic link (its target does not exist)",
                    path.display()
                ),
            )));
        }
        Err(err)
            if err.kind() == ErrorKind::PermissionDenied
                && std::fs::metadata(path).is_ok_and(|meta| !meta.is_file()) =>
        {
            return Err(ConfigError::NotAFile {
                path: path.to_path_buf(),
            });
        }
        Err(err) => return Err(ConfigError::Io(err)),
    };
    let metadata = file.metadata()?;
    if let Some(warning) = config_file_permission_problem(path, &metadata)?
        && first_warning_for(path)
    {
        tracing::warn!("{warning}");
    }
    let mut contents = String::new();
    file.read_to_string(&mut contents)?;
    Ok(contents)
}

/// Whether this process has not yet warned about `path`'s permissions: a
/// process that loads its config more than once (doctor, the daemon) says so
/// once.
fn first_warning_for(path: &std::path::Path) -> bool {
    static WARNED: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    WARNED
        .lock()
        .map_or(true, |mut warned| warned.insert(path.to_path_buf()))
}

/// The warning for a config file other users may read or write, or `None`.
///
/// The owner rule is [`hippius_mem_core::fs_owner::owned_by_this_user_or_root`]:
/// root can already rewrite this user's files, so a root-owned config (`/etc`,
/// a container secret mount, a package-store link) adds no one who can change
/// it. A root-owned file this user cannot `chmod` is warned about only when
/// others may change it; reading by a service group is its owner's choice.
///
/// # Errors
///
/// [`ConfigError::NotAFile`] when `metadata` is not a regular file,
/// [`ConfigError::NotOwned`] when it belongs to a user other than this one or
/// root.
pub(crate) fn config_file_permission_problem(
    path: &std::path::Path,
    metadata: &std::fs::Metadata,
) -> Result<Option<String>, ConfigError> {
    if !metadata.is_file() {
        return Err(ConfigError::NotAFile {
            path: path.to_path_buf(),
        });
    }
    if !hippius_mem_core::fs_owner::owned_by_this_user_or_root(metadata) {
        return Err(ConfigError::NotOwned {
            path: path.to_path_buf(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = metadata.permissions().mode();
        if !hippius_mem_core::fs_owner::owned_by_this_user(metadata) {
            return Ok((mode & 0o022 != 0).then(|| {
                format!(
                    "the config file {path} belongs to root and can be changed by other users \
                     (mode {:o}), who could then choose your bucket, team and keys; ask its \
                     administrator to remove group and world write access",
                    mode & 0o777,
                    path = quote_path(path),
                )
            }));
        }
        if mode & 0o022 != 0 {
            return Ok(Some(format!(
                "the config file {path} can be changed by other users (mode {:o}), who could \
                 then choose your bucket, team and keys; run: chmod 600 {path}",
                mode & 0o777,
                path = quote_path(path),
            )));
        }
        if mode & 0o044 != 0 {
            return Ok(Some(format!(
                "the config file {path} can be read by other users (mode {:o}) and holds your \
                 credentials and keys; run: chmod 600 {path}",
                mode & 0o777,
                path = quote_path(path),
            )));
        }
    }
    Ok(None)
}

/// Report a skipped working-directory config on one line: the file, why, and
/// how to load it anyway. Paths are quoted with `{:?}`, so a directory name
/// carrying control characters cannot forge a second log line.
fn warn_skipped_cwd(skipped: &(PathBuf, CwdSkip)) {
    let (cwd, reason) = skipped;
    let why = match reason {
        CwdSkip::GlobalExists(global) => {
            format!("your user config {} takes precedence", quote_path(global))
        }
        CwdSkip::EnvSecrets => {
            "your credentials or keys come from HIPPIUS_MEM_* environment variables".to_owned()
        }
        CwdSkip::Daemon => "`serve` answers for every repository".to_owned(),
    };
    tracing::warn!(
        "ignoring {cwd}: {why}, and a config file in a working directory (for example one a \
         cloned repository ships) could point your memory at another bucket or team; to use it, \
         set HIPPIUS_MEM_CONFIG={cwd}",
        cwd = quote_path(cwd),
    );
}

/// SS58 network prefix for Hippius / generic Substrate identities (Bittensor).
///
/// The author address is derived from the signing seed under this prefix, so the
/// two cannot disagree — there is no separately configured address to drift.
const HIPPIUS_SS58_PREFIX: NetworkPrefix = NetworkPrefix::HIPPIUS;

/// Resolved server configuration.
///
/// This is the *raw* half of the two-phase config split: serde fills it from
/// untrusted TOML/env, and it only becomes trustworthy after passing through
/// [`Config::validate`]. Every public load path ([`Config::from_toml_str`],
/// [`Config::from_env_and_file`]) runs that validation, so a `Config` reaching
/// [`Config::build_store`] has already been checked. Secrets (`secret`,
/// `team_key_hex`) live here in plaintext; the hand-written [`fmt::Debug`] impl
/// redacts them so they never reach a log or panic message.
// `Serialize` is derived (not just `Deserialize`) so `upgrade` can round-trip
// an EXISTING `Config` through `toml::to_string` — load, mutate only the
// storage fields, re-serialize — instead of hand-listing a fixed field subset
// that silently drops every field the writer forgot (see the module docs on
// `upgrade`'s `render_upgraded_config` for the incident this replaced).
// `Clone` lets `render_upgraded_config` copy-then-mutate rather than needing
// a second, hand-built `Config`.
fn default_s3_endpoint() -> String {
    "https://s3.hippius.com".to_owned()
}

fn default_s3_region() -> String {
    "decentralized".to_owned()
}

const fn default_anchor_threshold() -> usize {
    16
}

const fn default_update_check() -> bool {
    true
}

const fn default_mcp_redact() -> bool {
    true
}

const fn default_semantic_embeddings() -> bool {
    cfg!(feature = "embeddings")
}

#[derive(Clone, serde::Deserialize, serde::Serialize)]
// Per-field `default` fills absent fields (struct-level `#[serde(default)]`
// moves out of `Self::default()`, which Rust forbids on a type implementing
// `Drop`); `deny_unknown_fields` rejects a typo'd key (e.g. `ancho_threshold`)
// as a parse error instead of silently ignoring it, so a misconfiguration
// cannot look applied when it was dropped.
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "config knobs (require_signed_anchors / auto_init / update_check / semantic_embeddings / \
              catch_all) are independent operator switches mirroring TOML keys, not a \
              state machine to encode as enums"
)]
pub(crate) struct Config {
    /// S3 gateway endpoint URL.
    #[serde(default = "default_s3_endpoint")]
    pub(crate) s3_endpoint: String,
    /// Gateway region label (a Hippius marker, not an AWS region).
    #[serde(default = "default_s3_region")]
    pub(crate) s3_region: String,
    /// Target bucket holding the team's memory blobs.
    #[serde(default)]
    pub(crate) bucket: String,
    /// S3 sub-token id used to sign requests.
    #[serde(default)]
    pub(crate) access_key_id: String,
    /// S3 sub-token secret. Redacted in `Debug`.
    #[serde(default)]
    pub(crate) secret: String,
    /// Shared namespace that scopes every note.
    #[serde(default)]
    pub(crate) team: String,
    /// 64 hex chars decoding to the 32-byte team `ChaCha` key. Redacted in `Debug`.
    #[serde(default)]
    pub(crate) team_key_hex: String,
    /// 64 hex chars decoding to the dev's 32-byte sr25519 signing seed. Redacted
    /// in `Debug`.
    ///
    /// This is the *signing* key behind every op this machine appends — distinct
    /// from `team_key_hex` (the shared encryption key). The author SS58 identity is
    /// derived from this seed (under [`HIPPIUS_SS58_PREFIX`]), so it is bound to the
    /// signing key by construction and is not configured separately.
    #[serde(default)]
    pub(crate) author_seed_hex: String,
    /// How many op-log ops accumulate before their batch's Merkle root is anchored.
    ///
    /// Defaults to 16. Anchoring one root per batch — rather than one extrinsic
    /// per op — is what keeps on-chain anchoring cheap.
    #[serde(default = "default_anchor_threshold")]
    pub(crate) anchor_threshold: usize,
    /// WebSocket URL of the chain to anchor batch roots on.
    ///
    /// `None` (the default) disables on-chain anchoring: a local
    /// [`hippius_mem_core::NoopAnchor`] is used and roots are recorded without a
    /// chain reference. Only honoured when the `chain` feature is compiled in.
    #[serde(default)]
    pub(crate) chain_ws_url: Option<String>,
    /// Reject UNSIGNED (legacy, pre-signing) anchor records on the audit/proof
    /// read paths — the opt-in strict phase of the anchor-record signing
    /// migration.
    ///
    /// `false` (the default) keeps the migration posture: unsigned records
    /// still read, so pre-signing proof material survives, at the cost of the
    /// documented residual (a planted fresh unsigned record can raise a false
    /// `missing_ops` alarm). Set `true` only once `reconcile`'s
    /// `unsigned_anchor_records` reads 0 for this team — i.e. its history is
    /// fully re-anchored under signed records — or genuine legacy records stop
    /// being read. Maps to [`hippius_mem_core::UnsignedAnchorPolicy`] via
    /// [`Config::unsigned_anchor_policy`].
    #[serde(default)]
    pub(crate) require_signed_anchors: bool,
    /// Provision an un-provisioned launch repo automatically at server boot.
    ///
    /// `false` (the default) keeps boot read-only toward the repo: an
    /// un-provisioned launch repo gets a visible nudge (a boot warning plus a
    /// line in the MCP handshake instructions) and nothing is written — writing
    /// into a user's repo needs consent, and a server boot carries none by
    /// itself. Setting `true` is that consent, standing: boot then runs the
    /// same provisioning `hippius-mem init` performs (mandates blocks, hooks,
    /// gitignore entries). Two guards stay in force even when enabled: only a
    /// Claude Code session provisions (the hooks and `.claude/settings.json`
    /// are Claude Code artifacts a Cursor/Codex session could not run), and a
    /// dirty git-tracked instruction file refuses the whole provisioning in
    /// favor of the nudge (see `setup::provision_on_serve`).
    #[serde(default)]
    pub(crate) auto_init: bool,
    /// Whether the `serve` daemon looks up the latest hippius-mem release, at
    /// most once a day, so `status`, `doctor`, `brief` and the dashboard can
    /// say a newer one is available. The lookup is one anonymous HTTPS request
    /// to GitHub and sends nothing about this machine or team; nothing is
    /// installed (that is `hippius-mem self-update`). Default `true`; `false`
    /// stops the lookup and hides the notice. `HIPPIUS_MEM_UPDATE_CHECK`
    /// overrides it (`0`/`false`/`no`/`off`, or `1`/`true`/`yes`/`on`).
    #[serde(default = "default_update_check")]
    pub(crate) update_check: bool,
    // WS-H (D3): the switch that takes `redact` off the MCP surface.
    /// Whether the MCP server offers `redact`, which permanently scrubs a
    /// note. Default `true`. `false` takes it off every MCP session and the
    /// daemon's `/call` route: agents can then only `forget` (hide) a note,
    /// and scrubbing one needs this switch turned back on.
    #[serde(default = "default_mcp_redact")]
    pub(crate) mcp_redact: bool,
    /// The range of team-key epochs startup tries when it cannot list this
    /// member's wraps, and a floor for the next rotation's epoch.
    ///
    /// Defaults to 0. When `HIPPIUS_MEM_MNEMONIC` is set, startup loads the key
    /// of every epoch with a wrap addressed to this member, from one listing,
    /// so a rotation reaches this machine without editing it. Only when that
    /// listing fails does it try epochs 0 through `max_epoch`.
    #[serde(default)]
    pub(crate) max_epoch: u64,
    /// The team founder's SS58 address, pinned out of band.
    ///
    /// The founder is the only identity permitted to change membership. The
    /// membership manifest lives in the *untrusted* bucket, so the genesis
    /// (version-0) manifest that would otherwise fix the founder can be
    /// overwritten by a malicious gateway to seize the team. Pinning the founder
    /// here — a value the bucket cannot rewrite — anchors that trust locally:
    /// [`MemoryStore`] then honours only manifests signed by this address.
    ///
    /// `None` (the default) preserves trust-on-genesis (backward compatible, with
    /// the documented takeover gap); a startup warning is logged when it is unset.
    /// Not a secret — an SS58 address is public — so it is not redacted in `Debug`.
    #[serde(default)]
    pub(crate) founder_ss58: Option<String>,
    /// The pinned founder's ML-DSA-65 key fingerprint (64 hex characters), as
    /// `team create`, `join` and `doctor` print it. Only meaningful with
    /// `founder_ss58`: manifests by the founder that are not signed with this
    /// ML-DSA key are then ignored, so a forged sr25519 signature alone cannot
    /// change the team's membership. Set it only once the team's live manifest
    /// carries a hybrid signature (`doctor` says so), or the founder's
    /// classical manifests are all ignored. Not a secret.
    #[serde(default)]
    pub(crate) founder_pq_fingerprint: Option<String>,
    /// Which blob backend the primary (flat-config) profile binds. Absent
    /// (the default) means [`StorageBackend::S3`] — see [`primary_profile`]
    /// for how this reaches [`TeamProfile::storage`].
    ///
    /// [`primary_profile`]: Self::primary_profile
    #[serde(default)]
    pub(crate) storage: StorageBackend,
    /// Override the primary profile's derived local trial root when `storage
    /// = "local"`. Ignored for `s3`. See [`TeamProfile::local_trial_root`].
    #[serde(default)]
    pub(crate) local_root: Option<PathBuf>,
    /// Use real semantic embeddings for `recall` instead of the lexical fallback.
    ///
    /// A plain on/off switch: which dense model runs is chosen by
    /// [`embedding_model`](Self::embedding_model), not this flag. When `true`
    /// AND the binary was built `--features embeddings`, [`Config::build_store`]
    /// wires a [`FastEmbedder`](hippius_mem_core::FastEmbedder) over the selected local ONNX model (default
    /// `bge-small-en-v1.5`); when `true` but the feature is absent, it warns and
    /// falls back to the lexical [`HashEmbedder`], so the degradation is
    /// observable rather than silent.
    ///
    /// **The default tracks the build:** `true` when compiled `--features
    /// embeddings`, `false` otherwise (see [`Config::default`]). Compiling the
    /// model in is the opt-in; once it is in, semantic recall is the experience
    /// without a second flag. Set `semantic_embeddings = false` to force the
    /// lexical fallback in a feature build (for determinism, or to skip the model
    /// download).
    #[serde(default = "default_semantic_embeddings")]
    pub(crate) semantic_embeddings: bool,
    /// Which local embedding model to use when `semantic_embeddings` is on.
    ///
    /// `None` (default) selects `bge-small-en-v1.5`. Accepts `bge-small` /
    /// `minilm` (or their full ids). Only honoured under `--features
    /// embeddings`; an unknown name is a startup error, not a silent fallback.
    #[serde(default)]
    pub(crate) embedding_model: Option<String>,
    /// Override the model's calibrated semantic relevance floor (minimum cosine
    /// for a match) when `semantic_embeddings` is on.
    ///
    /// `None` (default) uses the model's own calibrated floor. A higher value is
    /// stricter (fewer, more confident matches); a lower value surfaces looser
    /// paraphrases at the cost of more noise. Must be within `[0.0, 1.0]`.
    #[serde(default)]
    pub(crate) relevance_floor: Option<f32>,
    /// Remote patterns the primary (flat-config) profile owns: `host/org` or
    /// `host/org/repo`. Empty (the default) makes the primary a catch-all that
    /// matches every repo — so a flat config with no `orgs` behaves exactly as
    /// before this field existed.
    #[serde(default)]
    pub(crate) orgs: Vec<String>,
    /// Force the primary profile to be the catch-all even when it has `orgs`.
    /// The *effective* catch-all is `catch_all || orgs.is_empty()`, so an unset
    /// value on a flat config still catches every repo.
    #[serde(default)]
    pub(crate) catch_all: bool,
    /// Additional team profiles beyond the primary (flat) one, each with its own
    /// bucket, sub-token, key, and seed. Empty by default; a repo is routed to the
    /// first profile whose `orgs` match its git remote (see [`crate::resolver`]).
    #[serde(default)]
    pub(crate) teams: Vec<TeamProfile>,
    /// Directory of the config file this was loaded from, if any — runtime
    /// metadata, not a config key (`#[serde(skip)]`).
    ///
    /// [`build_store`](Self::build_store) places the durable manifest marker here
    /// (a local file the untrusted bucket cannot roll back). Set by
    /// [`from_env_and_file`](Self::from_env_and_file); `None` when the config came
    /// from anywhere but a file (tests, in-memory overlays), in which case no
    /// marker is wired and the store keeps its in-memory-only rollback guard.
    #[serde(skip)]
    pub(crate) source_dir: Option<std::path::PathBuf>,
    /// The config FILE this was actually loaded from — runtime metadata, not a
    /// config key (`#[serde(skip)]`), and `Some` only when a file was READ
    /// (env-only boots, tests, and in-memory overlays leave it `None`).
    ///
    /// Exists so user-facing remedy text can name a location that WORKS: the
    /// boot provisioning nudge says "set `auto_init = true` in <this file>"
    /// (see `setup::auto_init_remedy`). The MCP registration pins
    /// `HIPPIUS_MEM_CONFIG` to the user-global XDG config, so a remedy naming
    /// a repo-local `hippius-mem.toml` — which the MCP server never reads —
    /// was a silent no-op where the nudge is delivered.
    #[serde(skip)]
    pub(crate) source_path: Option<std::path::PathBuf>,
    /// Where `team_key_hex` came from, so a malformed key error names the place
    /// the operator must fix. Never read from TOML.
    #[serde(skip)]
    pub(crate) team_key_source: KeySource,
}

/// Where a config's team key came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum KeySource {
    /// `team_key_hex` in the config file (or no key at all).
    #[default]
    ConfigFile,
    /// The `HIPPIUS_MEM_TEAM_KEY_HEX` environment variable, which overrides the
    /// file.
    EnvVar,
}

impl KeySource {
    /// The name the operator sets this key under.
    fn name(self) -> &'static str {
        match self {
            Self::ConfigFile => "team_key_hex",
            Self::EnvVar => "HIPPIUS_MEM_TEAM_KEY_HEX",
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        // Only the endpoint/region carry real defaults; the remaining fields
        // default to empty so a missing key surfaces as a `MissingField`
        // validation error rather than an opaque serde "missing field" error.
        Self {
            s3_endpoint: "https://s3.hippius.com".to_owned(),
            s3_region: "decentralized".to_owned(),
            bucket: String::new(),
            access_key_id: String::new(),
            secret: String::new(),
            team: String::new(),
            team_key_hex: String::new(),
            author_seed_hex: String::new(),
            anchor_threshold: 16,
            chain_ws_url: None,
            // Accept unsigned (legacy) anchor records: strictness is opt-in per
            // deployment, once its history is re-anchored under signed records.
            require_signed_anchors: false,
            // Boot never writes into a repo without standing consent.
            auto_init: false,
            update_check: true,
            mcp_redact: true,
            max_epoch: 0,
            founder_ss58: None,
            founder_pq_fingerprint: None,
            storage: StorageBackend::S3,
            local_root: None,
            // Default ON when the model is compiled in: building `--features
            // embeddings` is the deliberate opt-in, so a second config flag to
            // actually use it is redundant. A lean build (no feature) stays
            // lexical. `cfg!` resolves this binary crate's `embeddings` feature,
            // which forwards to the core crate's.
            semantic_embeddings: cfg!(feature = "embeddings"),
            embedding_model: None,
            relevance_floor: None,
            orgs: Vec::new(),
            catch_all: false,
            teams: Vec::new(),
            source_dir: None,
            source_path: None,
            team_key_source: KeySource::ConfigFile,
        }
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Hand-written so `secret` and `team_key_hex` never leak; deriving Debug
        // would print both in full.
        f.debug_struct("Config")
            .field("s3_endpoint", &self.s3_endpoint)
            .field("s3_region", &self.s3_region)
            .field("bucket", &self.bucket)
            .field("access_key_id", &self.access_key_id)
            .field("secret", &"<redacted>")
            .field("team", &self.team)
            .field("team_key_hex", &"<redacted>")
            .field("author_seed_hex", &"<redacted>")
            .field("anchor_threshold", &self.anchor_threshold)
            .field("chain_ws_url", &self.chain_ws_url)
            .field("require_signed_anchors", &self.require_signed_anchors)
            .field("auto_init", &self.auto_init)
            .field("update_check", &self.update_check)
            .field("mcp_redact", &self.mcp_redact)
            .field("max_epoch", &self.max_epoch)
            .field("founder_ss58", &self.founder_ss58)
            .field("founder_pq_fingerprint", &self.founder_pq_fingerprint)
            .field("storage", &self.storage)
            .field("local_root", &self.local_root)
            .field("semantic_embeddings", &self.semantic_embeddings)
            .field("embedding_model", &self.embedding_model)
            .field("relevance_floor", &self.relevance_floor)
            .field("orgs", &self.orgs)
            .field("catch_all", &self.catch_all)
            // TeamProfile's own Debug redacts each profile's secrets.
            .field("teams", &self.teams)
            .field("source_dir", &self.source_dir)
            .field("source_path", &self.source_path)
            .field("team_key_source", &self.team_key_source)
            .finish()
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.team_key_hex.zeroize();
        self.author_seed_hex.zeroize();
    }
}

impl Config {
    /// Parse and validate a configuration from a TOML document.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Toml`] if the document is malformed, or any
    /// validation variant (see [`Config::validate`]) if a field is missing or
    /// malformed.
    // The server loads through `from_env_and_file`; this pure parse+validate
    // entry point is `join --bundle`'s pre-write/post-write check (and the
    // unit tests'): it must judge exactly the file's bytes, no env overlay.
    pub(crate) fn from_toml_str(s: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(s)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load from an optional TOML file then overlay `HIPPIUS_MEM_*` env vars.
    ///
    /// The file is chosen by [`choose_config`]: `HIPPIUS_MEM_CONFIG` when set,
    /// else the user-global file when anything is at its path, else a
    /// working-directory `./hippius-mem.toml` only when the user has no config
    /// of their own. A skipped working-directory file is warned about on one
    /// line naming it, and a loaded one is named too. A missing file is not an
    /// error (defaults plus env are used). Environment variables win over file
    /// values.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Io`] if the file exists but cannot be read,
    /// [`ConfigError::NotOwned`] if another user owns it,
    /// [`ConfigError::Toml`] if it is malformed, or a validation variant if the
    /// merged result is incomplete.
    pub(crate) fn from_env_and_file() -> Result<Self, ConfigError> {
        Self::load_choice(&resolve_config_file(), |key| std::env::var(key).ok())
    }

    /// [`Config::from_env_and_file`] for `serve`, the daemon that answers for
    /// every repository: a working-directory `./hippius-mem.toml` is never
    /// loaded unless `HIPPIUS_MEM_CONFIG` names it, so the directory `serve`
    /// happens to start in cannot pick its teams, and the bearer-token file
    /// (kept beside the pinned or global config) always sits beside the config
    /// the daemon loaded.
    ///
    /// # Errors
    ///
    /// Same as [`Config::from_env_and_file`].
    #[cfg(feature = "http-mcp")]
    pub(crate) fn from_env_and_file_for_daemon() -> Result<Self, ConfigError> {
        Self::load_choice(&choose_config(&ConfigLookup::from_env(), false), |key| {
            std::env::var(key).ok()
        })
    }

    /// Like [`Config::from_env_and_file`] but with a caller-chosen `default_path`
    /// consulted only when `HIPPIUS_MEM_CONFIG` is unset. [`DEFAULT_CONFIG_PATH`]
    /// means "resolve as [`Config::from_env_and_file`] does"; any other value is
    /// a path the caller resolved itself (the `dashboard` passes the user's
    /// global config) and is read as given.
    ///
    /// # Errors
    ///
    /// Same as [`Config::from_env_and_file`].
    pub(crate) fn from_env_and_file_with_default(default_path: &str) -> Result<Self, ConfigError> {
        let lookup = ConfigLookup::from_env();
        if lookup.explicit.is_some() || default_path == DEFAULT_CONFIG_PATH {
            return Self::load_choice(&choose_config(&lookup, true), |key| std::env::var(key).ok());
        }
        Self::load_choice(
            &ConfigChoice {
                path: PathBuf::from(default_path),
                origin: ConfigOrigin::Global,
                skipped_cwd: None,
            },
            |key| std::env::var(key).ok(),
        )
    }

    /// Load the file `choice` names (nothing for [`ConfigOrigin::None`]),
    /// first reporting a skipped working-directory file, then naming a loaded
    /// one.
    ///
    /// # Errors
    ///
    /// Same as [`Config::from_env_and_file`].
    fn load_choice(
        choice: &ConfigChoice,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        if let Some(skipped) = &choice.skipped_cwd {
            warn_skipped_cwd(skipped);
        }
        match choice.origin {
            ConfigOrigin::None => {
                // No file: the manifest marker goes beside where the user's
                // config would be, never into the working directory, which a
                // repository controls.
                let mut config = Self::from_sources(None, lookup)?;
                config.source_dir = config_dir_of(&choice.path)
                    .filter(|_| choice.path != std::path::Path::new(DEFAULT_CONFIG_PATH));
                config.source_path = None;
                Ok(config)
            }
            ConfigOrigin::WorkingDirectory => {
                tracing::warn!(
                    "using the config {} from the working directory: no user config exists at \
                     the global path, so this directory's file chooses the bucket, team and \
                     endpoint; move it to the global path (or set HIPPIUS_MEM_CONFIG) to stop \
                     depending on where commands run",
                    quote_path(&choice.path)
                );
                Self::load_from_paths(Some(&choice.path), &choice.path, lookup)
            }
            ConfigOrigin::Explicit => {
                Self::load_from_paths(Some(&choice.path), &choice.path, lookup)
            }
            ConfigOrigin::Global => Self::load_from_paths(None, &choice.path, lookup),
        }
    }

    /// The testable core of every load: read `explicit_path` (or `default_path`
    /// when it is `None`), with the env lookup injected (the same seam as
    /// [`from_sources`](Self::from_sources)) so tests exercise `source_path`
    /// recording and the file checks without mutating the process environment.
    ///
    /// On Unix the opened file is checked before it is parsed: one another user
    /// owns is refused (they could rewrite it), and one other users may read or
    /// write is loaded with a warning. A symbolic link is followed and its
    /// target is checked.
    ///
    /// # Errors
    ///
    /// Same as [`Config::from_env_and_file`].
    fn load_from_paths(
        explicit_path: Option<&std::path::Path>,
        default_path: &std::path::Path,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let path = explicit_path.unwrap_or(default_path).to_path_buf();
        let toml_str = match read_config_file(&path) {
            Ok(contents) => Some(contents),
            Err(ConfigError::Io(err)) if err.kind() == ErrorKind::NotFound => {
                // A missing file at the IMPLICIT default is normal (env-only config).
                // But when the operator EXPLICITLY set HIPPIUS_MEM_CONFIG and it
                // points at a nonexistent file, silently degrading to defaults+env
                // hides a typo — the store then fails obscurely later as "bucket is
                // required but empty", never naming the file it could not find. Warn,
                // naming the path, so the misdirection is visible. (A warn, not an
                // error: an env-only setup that sets the var to a not-yet-created
                // path stays valid, and this path also feeds the dashboard/doctor.)
                // A global path that vanished between the presence probe and this
                // read is the same race: defaults plus env, never the cwd file.
                if let Some(explicit) = explicit_path {
                    tracing::warn!(
                        path = ?explicit,
                        "the config file (HIPPIUS_MEM_CONFIG, or the working-directory file) does not exist; falling back to defaults plus environment overrides"
                    );
                }
                None
            }
            Err(err) => return Err(err),
        };
        let file_was_read = toml_str.is_some();
        let toml_str = toml_str.map(Zeroizing::new);
        let mut config = Self::from_sources(toml_str.as_deref().map(String::as_str), lookup)?;
        // Record the config's directory so `build_store` can place the durable
        // manifest marker beside it. A bare filename (no directory) means the cwd;
        // only keep a directory that actually exists, so a marker is wired only
        // where it can be written (and no per-sync warn otherwise).
        config.source_dir = config_dir_of(&path);
        // Record the exact FILE read — see the `source_path` field doc — but
        // only when it was actually read: an absent file means defaults+env,
        // and pointing remedy text at a path that was never consulted would
        // claim more than we know.
        config.source_path = file_was_read.then(|| path.clone());
        Ok(config)
    }

    /// Build a validated config from an optional TOML body and an env lookup.
    ///
    /// Split out from [`Config::from_env_and_file`] so the merge-then-validate
    /// logic is exercised deterministically in tests without mutating the
    /// process environment.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Toml`] if `toml_str` is malformed, or a validation
    /// variant if the merged result is incomplete.
    fn from_sources(
        toml_str: Option<&str>,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let mut cfg = match toml_str {
            Some(body) => toml::from_str(body)?,
            None => Self::default(),
        };
        cfg.apply_overrides(lookup);
        cfg.validate()?;
        Ok(cfg)
    }

    /// Overlay `HIPPIUS_MEM_*` environment values; present keys win.
    ///
    /// The per-profile variables reach the primary (flat) profile only. With
    /// `[[teams]]` profiles present, one warning names the variables set and
    /// the profile they apply to, so nobody exports a founder pin or key for a
    /// `[[teams]]` profile and believes it took effect.
    fn apply_overrides(&mut self, lookup: impl Fn(&str) -> Option<String>) {
        self.apply_overrides_inner(&lookup);
        if !self.teams.is_empty() {
            let set: Vec<&str> = PRIMARY_ONLY_ENV_VARS
                .iter()
                .copied()
                .filter(|name| lookup(name).is_some_and(|value| !value.trim().is_empty()))
                .collect();
            if !set.is_empty() {
                tracing::warn!(
                    "{} apply only to the primary profile {:?}, not to the [[teams]] profiles; \
                     set those profiles' values in the config file",
                    set.join(", "),
                    self.team
                );
            }
        }
    }

    fn apply_overrides_inner(&mut self, lookup: &impl Fn(&str) -> Option<String>) {
        if let Some(v) = lookup("HIPPIUS_MEM_S3_ENDPOINT") {
            self.s3_endpoint = v;
        }
        if let Some(v) = lookup("HIPPIUS_MEM_S3_REGION") {
            self.s3_region = v;
        }
        if let Some(v) = lookup("HIPPIUS_MEM_BUCKET") {
            self.bucket = v;
        }
        if let Some(v) = lookup("HIPPIUS_MEM_ACCESS_KEY_ID") {
            self.access_key_id = v;
        }
        if let Some(v) = lookup("HIPPIUS_MEM_SECRET") {
            self.secret = v;
        }
        if let Some(v) = lookup("HIPPIUS_MEM_TEAM") {
            self.team = v;
        }
        // An exported but empty variable is treated as unset: since a profile
        // with no key is now a valid pending member, an empty override would
        // otherwise silently drop a founder's configured key.
        if let Some(v) = lookup("HIPPIUS_MEM_TEAM_KEY_HEX").filter(|v| !v.trim().is_empty()) {
            self.team_key_hex = v;
            self.team_key_source = KeySource::EnvVar;
        }
        if let Some(v) = lookup("HIPPIUS_MEM_AUTHOR_SEED_HEX") {
            self.author_seed_hex = v;
        }
        if let Some(v) = lookup("HIPPIUS_MEM_ANCHOR_THRESHOLD") {
            // A malformed numeric override leaves the file/default value in place.
            // The env overlay deliberately degrades rather than abort on a stray
            // typo — but it WARNS so the degradation is observable, not silent.
            match v.parse::<usize>() {
                Ok(parsed) => self.anchor_threshold = parsed,
                Err(err) => tracing::warn!(
                    value = %safe_echo(&v),
                    error = %err,
                    "ignoring malformed HIPPIUS_MEM_ANCHOR_THRESHOLD; keeping the file/default value"
                ),
            }
        }
        if let Some(v) = lookup("HIPPIUS_MEM_CHAIN_WS_URL") {
            self.chain_ws_url = Some(v);
        }
        if let Some(v) = lookup("HIPPIUS_MEM_REQUIRE_SIGNED_ANCHORS") {
            // Env wins over the file in both directions; a value that is not a
            // recognised true/false spelling is warned about and keeps the file
            // value (see `parse_env_bool`).
            if let Some(on) = parse_env_bool("HIPPIUS_MEM_REQUIRE_SIGNED_ANCHORS", &v) {
                self.require_signed_anchors = on;
            }
        }
        if let Some(v) = lookup("HIPPIUS_MEM_AUTO_INIT") {
            // As the signed-anchors switch above: a typo keeps the file value.
            if let Some(on) = parse_env_bool("HIPPIUS_MEM_AUTO_INIT", &v) {
                self.auto_init = on;
            }
        }
        if let Some(v) = lookup("HIPPIUS_MEM_UPDATE_CHECK") {
            // Same spellings as `HIPPIUS_MEM_SEMANTIC_EMBEDDINGS`; a typo keeps
            // the file/default value and warns.
            match v.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => self.update_check = true,
                "0" | "false" | "no" | "off" => self.update_check = false,
                other => tracing::warn!(
                    value = %safe_echo(other),
                    "ignoring unrecognized HIPPIUS_MEM_UPDATE_CHECK (expected true/false); keeping the file/default value"
                ),
            }
        }
        // A blank founder pin is treated as unset, as an empty team key is
        // above: an exported but empty variable must not replace the file's
        // pin and silently unpin the founder.
        if let Some(v) = lookup("HIPPIUS_MEM_FOUNDER_SS58").filter(|v| !v.trim().is_empty()) {
            self.founder_ss58 = Some(v);
        }
        if let Some(v) =
            lookup("HIPPIUS_MEM_FOUNDER_PQ_FINGERPRINT").filter(|v| !v.trim().is_empty())
        {
            self.founder_pq_fingerprint = Some(v);
        }
        if let Some(v) = lookup("HIPPIUS_MEM_SEMANTIC_EMBEDDINGS") {
            // Accept the common truthy spellings; anything else (including a typo)
            // keeps the file/default value and WARNS, so a misremembered "yes" does
            // not silently leave retrieval lexical when the operator asked for
            // semantic — symmetric with the lenient numeric overrides above.
            match v.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => self.semantic_embeddings = true,
                "0" | "false" | "no" | "off" => self.semantic_embeddings = false,
                other => tracing::warn!(
                    value = %safe_echo(other),
                    "ignoring unrecognized HIPPIUS_MEM_SEMANTIC_EMBEDDINGS (expected true/false); keeping the file/default value"
                ),
            }
        }
        if let Some(v) = lookup("HIPPIUS_MEM_EMBEDDING_MODEL") {
            self.embedding_model = Some(v);
        }
        if let Some(v) = lookup("HIPPIUS_MEM_RELEVANCE_FLOOR") {
            // A malformed float leaves the file/default value in place and WARNS,
            // matching the lenient numeric overlays above — the model's calibrated
            // floor is then used rather than a silently-dropped override.
            match v.parse::<f32>() {
                Ok(parsed) => self.relevance_floor = Some(parsed),
                Err(err) => tracing::warn!(
                    value = %safe_echo(&v),
                    error = %err,
                    "ignoring malformed HIPPIUS_MEM_RELEVANCE_FLOOR; keeping the file/default value"
                ),
            }
        }
        if let Some(v) = lookup("HIPPIUS_MEM_MAX_EPOCH") {
            // A malformed override leaves the file/default value in place, matching
            // the lenient `anchor_threshold` overlay above — and WARNS, because the
            // value was meant to change which epochs startup tries when it cannot
            // list this member's wraps, and where a rotation's epoch starts.
            match v.parse::<u64>() {
                Ok(parsed) => self.max_epoch = parsed,
                Err(err) => tracing::warn!(
                    value = %safe_echo(&v),
                    error = %err,
                    "ignoring malformed HIPPIUS_MEM_MAX_EPOCH; keeping the file/default value"
                ),
            }
        }
    }

    /// Check that every required field is present and well-formed.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::MissingField`] for an empty required string,
    /// [`ConfigError::InvalidKey`] if `team_key_hex` does not decode to exactly 32
    /// bytes, [`ConfigError::InvalidSeed`] if `author_seed_hex` does not, or
    /// [`ConfigError::LocalStorageWithS3Field`] if `storage = "local"` also
    /// sets a bucket/credential.
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        self.validate_shared()?;
        // Primary profile (flat top-level fields): the same S3-credential rule
        // every profile follows (see `validate_storage_credentials`, shared with
        // `TeamProfile::validate`), plus the `team` checks below inlined under
        // THIS field's own name — not routed through `TeamProfile::validate` —
        // so a flat config still reports the original error field name (`team`,
        // not `name`).
        validate_storage_credentials(
            self.storage,
            &self.bucket,
            &self.access_key_id,
            &self.secret,
        )?;
        require(&self.team, "team")?;
        // A local trial vault has no founder to wrap it a key.
        if matches!(self.storage, StorageBackend::Local) {
            require(&self.team_key_hex, "team_key_hex")?;
        }
        // `team` becomes the first object-key component of every note this profile
        // writes (see `objkey::object_key`); catching a charset violation here turns
        // it into a load-time `ConfigError` instead of a `MemError::Malformed` at the
        // first `remember`/`sync`, far from the config that caused it.
        validate_namespace(&self.team, "team")?;
        // Decoding the key/seed both validates and is the single source of truth for
        // the 32-byte length rule; the constructed values are dropped here. The
        // author SS58 is derived from the seed, so validating it is the only
        // identity check needed.
        self.team_key()?;
        self.author_seed()?;
        // Surface a malformed founder pin at config time, not at the first sync.
        reject_blank_pins(
            self.founder_ss58.as_deref(),
            self.founder_pq_fingerprint.as_deref(),
        )?;
        self.founder()?;
        decode_founder_pq(self.founder_pq_fingerprint.as_deref())?;
        // Each additional profile is validated exactly as the primary's fields are.
        for profile in &self.teams {
            profile.validate()?;
        }
        self.validate_routing()?;
        Ok(())
    }

    /// Validate the shared, non-per-profile settings: gateway coordinates and the
    /// numeric ranges.
    ///
    /// Split out so [`TeamProfile::build_store`] can validate the bound profile
    /// plus these shared settings without re-validating every OTHER profile.
    /// Whole-config validation still runs once at load (see [`Config::validate`]),
    /// so a malformed profile is still caught at startup — this only keeps a direct
    /// `build_store` on one profile from failing on an unrelated profile.
    ///
    /// # Errors
    ///
    /// [`ConfigError::MissingField`] for a blank endpoint/region, or
    /// [`ConfigError::OutOfRange`] for `anchor_threshold` / `max_epoch` /
    /// `relevance_floor` outside their bounds.
    fn validate_shared(&self) -> Result<(), ConfigError> {
        // Non-empty defaults exist, but an explicit empty value in TOML/env would
        // otherwise slip past — an S3 store over a blank endpoint/region fails only
        // at the first gateway call, far from the config.
        require(&self.s3_endpoint, "s3_endpoint")?;
        require(&self.s3_region, "s3_region")?;
        // Require TLS to the gateway. Note bodies are E2E-encrypted, so a network
        // MITM never sees plaintext — but over http the object KEYS and metadata
        // (note ids, key epochs, member SS58s, op-log/anchor structure) are cleartext
        // and manipulable. Opt out with HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT=1 for a
        // local/dev gateway (e.g. MinIO). Checked AFTER `require` so an empty endpoint
        // still reports MissingField first.
        if !endpoint_scheme_is_secure(&self.s3_endpoint) {
            if !insecure_endpoint_allowed() {
                return Err(ConfigError::OutOfRange {
                    field: "s3_endpoint",
                    detail: format!(
                        "must use https:// (got {:?}); object keys and metadata travel in \
                         cleartext over http even though note bodies stay encrypted. Set \
                         HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT=1 for a local/dev gateway",
                        self.s3_endpoint
                    ),
                });
            }
            tracing::warn!(
                endpoint = ?self.s3_endpoint,
                "HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT is set: talking to the gateway without TLS, \
                 so object keys and metadata travel in cleartext"
            );
        }
        // A 0 threshold would anchor every op as its own batch; an unbounded
        // max_epoch makes a startup that cannot list the member's wraps try one
        // wrapped key per epoch (one S3 GET each), turning a config typo into a
        // startup denial of service. Bound both.
        if self.anchor_threshold == 0 {
            return Err(ConfigError::OutOfRange {
                field: "anchor_threshold",
                detail: "must be at least 1 (0 would anchor every op individually)".to_owned(),
            });
        }
        if self.max_epoch > MAX_BOOTSTRAP_EPOCH {
            return Err(ConfigError::OutOfRange {
                field: "max_epoch",
                detail: format!(
                    "must be <= {MAX_BOOTSTRAP_EPOCH}; startup tries one wrapped key per epoch 0..=max_epoch when it cannot list the bucket"
                ),
            });
        }
        // A relevance floor is a cosine threshold; outside [0.0, 1.0] it is either a
        // no-op or rejects every match, so catch a typo at config time.
        if let Some(floor) = self.relevance_floor
            && !(0.0..=1.0).contains(&floor)
        {
            return Err(ConfigError::OutOfRange {
                field: "relevance_floor",
                detail: format!("must be within [0.0, 1.0]; got {floor}"),
            });
        }
        Ok(())
    }

    /// Validate the routing invariants across all profiles.
    ///
    /// # Errors
    ///
    /// [`ConfigError::MultipleCatchAll`] if more than one profile is the effective
    /// catch-all, [`ConfigError::MalformedOrg`] if an `orgs` pattern is a shape the
    /// resolver could never match a real remote against, or
    /// [`ConfigError::DuplicateOrg`] if two profiles claim the same org pattern
    /// (first-match-wins would make the later one dead).
    fn validate_routing(&self) -> Result<(), ConfigError> {
        let profiles = self.all_profiles();
        // `all_profiles` normalizes each profile's effective catch-all (empty `orgs`
        // implies catch-all), so this counts what the resolver sees.
        let catch_alls = profiles.iter().filter(|p| p.catch_all).count();
        if catch_alls > 1 {
            return Err(ConfigError::MultipleCatchAll { count: catch_alls });
        }
        // Local state (watermarks, writer tip, taste state, confirmed roster) is
        // keyed on the profile name, and `?team=` / `--team` select by it, so two
        // profiles of one name would share state and shadow each other.
        // Case-insensitive, because the state directory may sit on a file system
        // that is.
        let mut names = std::collections::BTreeSet::new();
        for profile in &profiles {
            if !names.insert(profile.name.to_ascii_lowercase()) {
                return Err(ConfigError::DuplicateName {
                    name: profile.name.clone(),
                });
            }
        }
        // Normalize each org the way the resolver's `matches` does (trim whitespace
        // and a trailing slash, lowercase) so a duplicate is caught even if spelled
        // with different casing or a stray slash.
        let mut seen = std::collections::BTreeSet::new();
        for profile in &profiles {
            for org in &profile.orgs {
                // Reject a URL-shaped or wrong-arity pattern before deduping: the
                // resolver compares patterns verbatim, so such a pattern matches
                // nothing and the repo silently falls through to the catch-all —
                // the exact misroute behind the 2026-07 "service error" incident.
                validate_org_pattern(org)?;
                let pattern = org.trim().trim_end_matches('/').to_ascii_lowercase();
                if !seen.insert(pattern.clone()) {
                    return Err(ConfigError::DuplicateOrg { pattern });
                }
            }
        }
        Ok(())
    }

    /// Decode the optional pinned team-founder SS58 address.
    ///
    /// Returns `Ok(None)` when no founder is pinned (trust-on-genesis, backward
    /// compatible). When set, the address is fully validated — base58 structure
    /// AND the recomputed SS58 checksum via [`ss58_decode`] — and required to be
    /// under the Hippius network prefix, because it is the team's trust anchor:
    /// silently accepting a typo'd or wrong-network address would defeat the pin.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidFounder`] if a non-empty value is not a valid
    /// Hippius SS58 address.
    pub(crate) fn founder(&self) -> Result<Option<Ss58>, ConfigError> {
        decode_founder(self.founder_ss58.as_deref())
    }

    /// Decode `author_seed_hex` into the 32-byte sr25519 signing seed.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidSeed`] if the hex is malformed or does not
    /// decode to exactly 32 bytes.
    fn author_seed(&self) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
        decode_author_seed(&self.author_seed_hex)
    }

    /// Decode `team_key_hex` into the 32-byte symmetric key, or `None` when it
    /// is empty: a member that joined from an invite, which carries no team
    /// key, until the founder provisions it.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidKey`] if the hex is malformed or does not
    /// decode to exactly 32 bytes.
    pub(crate) fn team_key(&self) -> Result<Option<SecretKey>, ConfigError> {
        decode_optional_team_key(&self.team_key_hex, self.team_key_source.name())
    }

    /// The [`UnsignedAnchorPolicy`] this config's `require_signed_anchors`
    /// selects — the single place the bool becomes the core policy type, so
    /// every profile's store is wired identically.
    pub(crate) fn unsigned_anchor_policy(&self) -> UnsignedAnchorPolicy {
        if self.require_signed_anchors {
            UnsignedAnchorPolicy::Reject
        } else {
            UnsignedAnchorPolicy::Accept
        }
    }

    /// Assemble the real S3-backed [`MemoryStore`] described by this config.
    ///
    /// Async because building the configured anchor may connect to a chain node
    /// (under the `chain` feature, when `chain_ws_url` is set); the default
    /// no-chain build resolves to a [`NoopAnchor`] with nothing to await.
    ///
    /// # Errors
    ///
    /// Returns any validation variant (see [`Config::validate`]). Validation runs
    /// first, so this can never construct an [`S3BlobStore`] with an empty bucket
    /// or other missing field even if a caller hands in an unvalidated `Config`.
    /// Under the `chain` feature, also returns `ConfigError::ChainConnect` if the
    /// anchoring node is unreachable.
    pub(crate) async fn build_store(&self) -> Result<MemoryStore, ConfigError> {
        // The flat fields ARE the primary profile; build its store. Multi-profile
        // startup instead resolves a profile from the repo remote and calls
        // `TeamProfile::build_store` directly (see `crate::resolver` and `main`).
        self.primary_profile().build_store(self).await
    }

    /// The primary profile assembled from the flat top-level fields — the sole
    /// profile of a legacy flat config, and the first candidate when routing.
    pub(crate) fn primary_profile(&self) -> TeamProfile {
        TeamProfile {
            name: self.team.clone(),
            orgs: self.orgs.clone(),
            catch_all: self.catch_all,
            bucket: self.bucket.clone(),
            access_key_id: self.access_key_id.clone(),
            secret: self.secret.clone(),
            team_key_hex: self.team_key_hex.clone(),
            author_seed_hex: self.author_seed_hex.clone(),
            founder_ss58: self.founder_ss58.clone(),
            founder_pq_fingerprint: self.founder_pq_fingerprint.clone(),
            storage: self.storage,
            local_root: self.local_root.clone(),
        }
    }

    /// Every profile — the primary followed by the additional `[[teams]]` — with
    /// each profile's `catch_all` normalized to its *effective* value (an empty
    /// `orgs` implies catch-all). This is the ordered candidate list the resolver
    /// routes against; order is the tie-break, so the primary wins a tie.
    pub(crate) fn all_profiles(&self) -> Vec<TeamProfile> {
        let mut profiles = Vec::with_capacity(1 + self.teams.len());
        profiles.push(self.primary_profile().into_effective());
        profiles.extend(self.teams.iter().cloned().map(TeamProfile::into_effective));
        profiles
    }

    /// A durable manifest marker in the config directory, or `None` when the
    /// config did not come from a file (so [`source_dir`](Self::source_dir) is
    /// unset).
    ///
    /// The file is `<config-dir>/<team>.manifest.json`; `team` is drawn from the
    /// object-key alphabet `[A-Za-z0-9_-]`, so it is filename-safe. It holds the
    /// highest applied `TeamManifest`, so a cold restart refuses a bucket rolled
    /// back to older membership — the store re-verifies it before trusting it.
    fn manifest_marker(&self, namespace: &str) -> Option<Arc<dyn ManifestMarker>> {
        let dir = self.source_dir.as_ref()?;
        let path = dir.join(format!("{namespace}.manifest.json"));
        Some(Arc::new(FileManifestMarker::new(path)))
    }

    /// Select the retrieval [`Embedder`].
    ///
    /// Returns a [`FastEmbedder`](hippius_mem_core::FastEmbedder) (local ONNX,
    /// [`EmbedModel::default`] — `bge-small-en-v1.5` — unless `embedding_model`
    /// overrides it) when `semantic_embeddings` is set AND the binary was built
    /// `--features embeddings`, and the machine has a private directory to cache
    /// the model in (else it warns and ranks lexically, see
    /// [`model_or_lexical`]); otherwise the deterministic lexical [`HashEmbedder`]. A
    /// `semantic_embeddings` request on a binary built without the feature is not
    /// an error — it warns and falls back, so the absence of the feature is
    /// observable rather than a silent downgrade.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Embedder`] if a requested model cannot
    /// load its model (e.g. a failed download on an offline first run), so an
    /// embeddings-unavailable startup fails loudly instead of silently serving
    /// lexical results.
    // Under the default (no-`embeddings`) build the `FastEmbedder::try_new`
    // failure path is compiled out, leaving an infallible body — the `Result` is
    // kept for the feature build's fallible path, the same way `build_anchor`
    // keeps its async signature for the `chain` build. Expect the resulting
    // pedantic lint only in that config.
    #[cfg_attr(
        not(feature = "embeddings"),
        expect(
            clippy::unnecessary_wraps,
            reason = "the Result carries the `embeddings`-feature FastEmbedder::try_new failure; the default lexical build is infallible"
        )
    )]
    pub(crate) fn build_embedder(&self) -> Result<Arc<dyn Embedder>, ConfigError> {
        if self.semantic_embeddings {
            #[cfg(feature = "embeddings")]
            {
                // Resolve the model ([`EmbedModel::default`]). An unknown name is a
                // config error, not a silent fallback to a model the operator did not pick.
                let model = match self.embedding_model.as_deref() {
                    None => EmbedModel::default(),
                    Some(name) => EmbedModel::parse(name).ok_or_else(|| ConfigError::Embedder {
                        detail: format!(
                            "unknown embedding_model {name:?}; expected `minilm` or `bge-small`"
                        ),
                    })?,
                };
                // The floor lives with the model unless the deployment overrides it.
                let floor = self
                    .relevance_floor
                    .unwrap_or_else(|| model.default_floor());
                let embedder =
                    model_or_lexical(model, floor).map_err(|err| ConfigError::Embedder {
                        detail: err.to_string(),
                    })?;
                if embedder.contributes_semantic_leg() {
                    tracing::info!(model = %model, %floor, "semantic recall enabled");
                }
                return Ok(embedder);
            }
            #[cfg(not(feature = "embeddings"))]
            tracing::warn!(
                "semantic_embeddings is set but this binary was built without the `embeddings` \
                 feature; falling back to lexical recall — rebuild with `--features embeddings`"
            );
        }
        Ok(Arc::new(HashEmbedder::default()))
    }

    /// Construct the configured anchor: a `SubxtAnchor` connected to
    /// `chain_ws_url` when the `chain` feature is on and the URL is set, else a
    /// [`NoopAnchor`].
    ///
    /// # Errors
    ///
    /// Under the `chain` feature, returns `ConfigError::ChainConnect` if the node
    /// is unreachable or the signing seed is rejected.
    #[cfg_attr(
        not(feature = "chain"),
        expect(
            clippy::unused_async,
            clippy::unused_async_trait_impl,
            unused_variables,
            reason = "the async signature and `seed` exist for the `chain`-feature `SubxtAnchor::connect().await`; the default `NoopAnchor` path has nothing to await and no seed to use. Clippy 1.99 fires both `unused_async` and `unused_async_trait_impl` on this inherent fn (the second looks like a false positive)"
        )
    )]
    async fn build_anchor(
        &self,
        seed: &Zeroizing<[u8; 32]>,
    ) -> Result<Arc<dyn AuditAnchor>, ConfigError> {
        #[cfg(feature = "chain")]
        if let Some(ws_url) = self.chain_ws_url.as_deref() {
            // The anchoring account is the bound profile's own signing seed.
            let anchor = SubxtAnchor::connect(ws_url, seed).await.map_err(|err| {
                ConfigError::ChainConnect {
                    detail: err.to_string(),
                }
            })?;
            return Ok(Arc::new(anchor));
        }
        Ok(Arc::new(NoopAnchor))
    }
}

/// Refuse a founder pin written but left blank (`founder_ss58 = ""`).
///
/// Decoding treats a blank pin as no pin, which is trust-on-genesis: a file
/// that names the key but leaves it empty would unpin the founder without a
/// word. Absent is the way to leave a team unpinned.
///
/// # Errors
///
/// [`ConfigError::InvalidFounder`] or [`ConfigError::InvalidFounderPq`] for a
/// present but blank value.
fn reject_blank_pins(founder: Option<&str>, founder_pq: Option<&str>) -> Result<(), ConfigError> {
    if founder.is_some_and(|value| value.trim().is_empty()) {
        return Err(ConfigError::InvalidFounder {
            detail: "set but empty (remove the line to leave the founder unpinned)".to_owned(),
        });
    }
    if founder_pq.is_some_and(|value| value.trim().is_empty()) {
        return Err(ConfigError::InvalidFounderPq {
            detail: "set but empty (remove the line to leave it unpinned)".to_owned(),
        });
    }
    Ok(())
}

/// Decode a `founder_pq_fingerprint`: absent or blank is `None`, otherwise
/// exactly 64 hex characters.
fn decode_founder_pq(raw: Option<&str>) -> Result<Option<[u8; 32]>, ConfigError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let bytes =
        hippius_mem_core::hex::decode(raw).map_err(|err| ConfigError::InvalidFounderPq {
            detail: err.to_string(),
        })?;
    let digest: [u8; 32] =
        bytes
            .try_into()
            .map_err(|bytes: Vec<u8>| ConfigError::InvalidFounderPq {
                detail: format!("{} bytes, expected 32", bytes.len()),
            })?;
    Ok(Some(digest))
}

/// Decode an optional pinned team-founder SS58 address.
///
/// `Ok(None)` when unset/blank (trust-on-genesis). When set it is fully validated
/// — base58 structure AND the recomputed SS58 checksum via [`ss58_decode`] — and
/// required to be under the Hippius prefix, because it is the team's trust anchor.
///
/// # Errors
///
/// [`ConfigError::InvalidFounder`] if a non-empty value is not a valid Hippius SS58.
fn decode_founder(raw: Option<&str>) -> Result<Option<Ss58>, ConfigError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };

    let address = Ss58::new(raw).map_err(|err| ConfigError::InvalidFounder {
        detail: err.to_string(),
    })?;
    let (_, prefix) = ss58_decode(&address).map_err(|err| ConfigError::InvalidFounder {
        detail: err.to_string(),
    })?;

    if prefix != HIPPIUS_SS58_PREFIX {
        return Err(ConfigError::InvalidFounder {
            detail: format!(
                "address is under network prefix {prefix:?}, expected the Hippius prefix"
            ),
        });
    }

    Ok(Some(address))
}

/// Decode a hex signing seed into the 32-byte sr25519 seed.
///
/// # Errors
///
/// [`ConfigError::InvalidSeed`] if the hex is malformed or not exactly 32 bytes.
fn decode_author_seed(author_seed_hex: &str) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    // Fixed detail, never the hex crate's message: it names the offending character
    // and position, which for a SECRET seed would leak key material into a log or
    // error chain. `Zeroizing` wraps every copy of the raw seed — decoded heap
    // buffer and returned array — so each is wiped on drop rather than left in
    // freed memory. The hex source string stays a plain `String` for the config's
    // lifetime, a known gap this does not close.
    let bytes = Zeroizing::new(hippius_mem_core::hex::decode(author_seed_hex).map_err(|_| {
        ConfigError::InvalidSeed {
            detail: "not valid hex".to_owned(),
        }
    })?);

    if bytes.len() != 32 {
        return Err(ConfigError::InvalidSeed {
            detail: format!(
                "expected 32 bytes (64 hex chars), got {} bytes",
                bytes.len()
            ),
        });
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    let wrapped = Zeroizing::new(seed);
    // `seed` is `Copy`, so `Zeroizing::new` copied rather than moved it; wipe the
    // residual stack copy. `wrapped` owns its own, wiped on drop.
    seed.zeroize();
    Ok(wrapped)
}

/// Build an [`Sr25519Signer`] from a decoded seed under the Hippius prefix.
///
/// # Errors
///
/// [`ConfigError::InvalidSeed`] if schnorrkel rejects the seed.
fn signer_from_seed(seed: &Zeroizing<[u8; 32]>) -> Result<Sr25519Signer, ConfigError> {
    Sr25519Signer::from_seed_with_prefix(seed, HIPPIUS_SS58_PREFIX).map_err(|err| {
        ConfigError::InvalidSeed {
            detail: err.to_string(),
        }
    })
}

/// Decode `team_key_hex`, or `None` when it is empty (a member that joined
/// from an invite; see [`TeamProfile::team_key`]).
///
/// # Errors
///
/// As [`decode_team_key`].
fn decode_optional_team_key(
    team_key_hex: &str,
    setting: &'static str,
) -> Result<Option<SecretKey>, ConfigError> {
    if team_key_hex.trim().is_empty() {
        return Ok(None);
    }
    decode_team_key(team_key_hex, setting).map(Some)
}

/// Decode a hex team key into the 32-byte symmetric [`SecretKey`].
///
/// # Errors
///
/// [`ConfigError::InvalidKey`] if the hex is malformed or not exactly 32 bytes.
fn decode_team_key(team_key_hex: &str, setting: &'static str) -> Result<SecretKey, ConfigError> {
    // Fixed detail, never the hex crate's message (it names the offending SECRET
    // char/position). `Zeroizing` wraps each transient copy of the raw key;
    // `SecretKey` takes the array by value and zeroizes its own copy, so the
    // residual stack array is wiped here.
    let bytes = Zeroizing::new(hippius_mem_core::hex::decode(team_key_hex).map_err(|_| {
        ConfigError::InvalidKey {
            setting,
            detail: "not valid hex".to_owned(),
        }
    })?);
    if bytes.len() != 32 {
        return Err(ConfigError::InvalidKey {
            setting,
            detail: format!(
                "expected 32 bytes (64 hex chars), got {} bytes",
                bytes.len()
            ),
        });
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    let secret = SecretKey::from_bytes(key);
    key.zeroize();
    Ok(secret)
}

/// Which blob backend a team profile binds.
///
/// `S3` talks to the Hippius gateway, exactly as every profile did before this
/// type existed. `Local` is the solo trial vault: notes are sealed and signed
/// exactly the same way, but land on this machine's disk (see
/// [`hippius_mem_core::FsBlobStore`]) instead of a bucket, so it needs no
/// gateway credentials. `hippius-mem upgrade` flips a `Local` profile to `S3`
/// after copying its objects into a real bucket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum StorageBackend {
    /// Hippius S3 gateway. The default: an absent `storage` key means this,
    /// so every profile written before this field existed is unaffected.
    #[default]
    S3,
    /// Local filesystem trial vault. Solo only; takes no bucket or
    /// credentials — see [`Config::validate`] / [`TeamProfile::validate`].
    Local,
}

/// Name of the WRITER advisory lock file inside a local trial vault root
/// (`{root}/.lock`). Held EXCLUSIVE by the one `serve` session with the
/// write role, and by `upgrade` for the whole migration. See
/// [`TeamProfile::try_lock_vault_writer`].
///
/// The name is deliberately the PRE-SPLIT one — before the reader/writer
/// split this file was the vault's single exclusive lock, taken by every
/// `serve` and by `upgrade`. Keeping the write role on this exact file is
/// the mixed-version guarantee for one machine mid-upgrade: an older binary's
/// still-running `serve` holds `{root}/.lock` exclusively, so a NEWER binary
/// contending for the write role collides with it and degrades to read-only
/// instead of APPENDING beside a writer that cannot see any new lock file.
/// Renaming it would open a window where old and new binaries lock different
/// files and both believe they own the vault's op-log appends.
///
/// Scope of what this lock guarantees, stated precisely: at most one live
/// process APPENDS to the vault's op-log. It does NOT mean a read-only
/// session never writes the vault — every session, read-only included,
/// still PUTs and prunes `{team}/_snapshots/` checkpoint objects on each
/// sync (the `refresh` tool, the pre-read auto-refresh, and `serve`'s boot
/// warmup all end in `persist_snapshot`). Those writes are safe beside any
/// writer by design: `FsBlobStore::put` is atomic temp+fsync+rename, the
/// prune's deletes are idempotent, and snapshot loading falls back past a
/// missing/corrupt newest — which is also why a NEW binary's read-only
/// session writing checkpoints beside an OLD binary's writer is sound, and
/// why cross-version checkpoint format compatibility is load-bearing.
const VAULT_WRITER_LOCK_FILE: &str = ".lock";

/// Name of the LIVENESS advisory lock file inside a local trial vault root
/// (`{root}/.live.lock`). Held SHARED by EVERY `serve` session — writer and
/// read-only alike — for the session's whole lifetime, and by the
/// `dashboard` for each local vault it has bound; `upgrade` probes for
/// live sessions by attempting it EXCLUSIVE (non-blocking), which any shared
/// holder defeats, and then keeps that exclusive hold through the migration
/// so no new session can bind mid-copy. See
/// [`TeamProfile::try_lock_vault_liveness_shared`] /
/// [`TeamProfile::try_lock_vault_liveness_exclusive`].
///
/// A NEW file rather than a shared take on [`VAULT_WRITER_LOCK_FILE`]:
/// `.lock`'s exclusive meaning had to survive unchanged for the mixed-version
/// reasoning documented there, and one flock target cannot be both "shared by
/// all sessions" and "exclusive to the writer" at once.
///
/// MIXED-VERSION SCOPE, stated honestly: because this file is newer than
/// the writer file, every guarantee built on it holds only when the process
/// that must OBSERVE liveness runs a binary that knows the file exists.
/// Concretely, "`upgrade` refuses while any live session is bound" is true
/// for an `upgrade` binary the same age as this code or newer; an OLD
/// binary's `upgrade` takes only `.lock`, cannot see a read-only session
/// (which holds only this file) or a bound dashboard, and will migrate the
/// vault under them — durable old-binary behavior no new code can retrofit.
/// Symmetrically, a NEW `serve` booting while that old `upgrade` runs sees
/// only `.lock` held, so it degrades to read-only over a mid-migration
/// vault instead of refusing outright. Both gaps close the same way: run
/// the upgraded binary's `upgrade` — never an old one — once any session on
/// the machine may be new. (The write-role re-contest shrinks the first
/// gap's exposure — a read-only session left behind by an exited writer
/// promotes itself instead of lingering — but a still-read-only session
/// remains invisible to an old `upgrade`.)
const VAULT_LIVENESS_LOCK_FILE: &str = ".live.lock";

/// Holds an OS advisory lock (`flock` on Unix, via [`std::fs::File::lock`] —
/// stabilized in the standard library, so this needs no `fs2`/`fd-lock`-style
/// dependency) on one of a local trial vault's lock files
/// ([`VAULT_WRITER_LOCK_FILE`] or [`VAULT_LIVENESS_LOCK_FILE`]) for as long
/// as this value is alive. Released automatically when it is dropped —
/// including on a crash, since the OS reclaims the lock the moment the
/// holding file descriptor closes — so a crashed `serve`/`upgrade` can never
/// leave a stale lock a later run must work around.
#[derive(Debug)]
// The `File` is held only for the OS advisory lock attached to its
// underlying fd (released on drop); its contents are never read.
#[expect(
    dead_code,
    reason = "the wrapped File is held purely for its Drop-released flock, never read"
)]
pub(crate) struct VaultLock(std::fs::File);

/// Outcome of one non-blocking vault lock attempt
/// ([`TeamProfile::try_lock_vault_writer`] and the liveness pair).
pub(crate) enum VaultLockAttempt {
    /// The profile is not [`StorageBackend::Local`]: there is no local vault
    /// directory to lock, so the caller should proceed unguarded.
    NotLocal,
    /// The lock was free and is now held by this attempt's [`VaultLock`].
    Acquired(VaultLock),
    /// Another process already holds the lock (for a shared attempt: holds it
    /// exclusively; for an exclusive attempt: holds it in either mode).
    Held,
}

/// Which flock mode a vault lock attempt requests. Private plumbing for the
/// [`TeamProfile`] lock methods, which are the named public surface.
enum VaultLockMode {
    /// `flock(LOCK_SH)`: coexists with other shared holders, excluded by an
    /// exclusive holder.
    Shared,
    /// `flock(LOCK_EX)`: excluded by any holder, shared or exclusive.
    Exclusive,
}

/// One team's memory profile: routing (`name`, `orgs`, `catch_all`) plus the
/// credentials that build its store.
///
/// `name` is both the profile label and the note-scoping namespace (the object-key
/// prefix). A flat config's primary profile takes its `name` from the old `team`
/// field, so existing object keys are unchanged. Secrets are redacted in
/// [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TeamProfile {
    /// Profile label AND note-scoping namespace (the object-key prefix).
    #[serde(default)]
    pub(crate) name: String,
    /// Remote patterns this profile owns: `host/org` or `host/org/repo`.
    #[serde(default)]
    pub(crate) orgs: Vec<String>,
    /// Whether this profile absorbs repos matching no `orgs` (and no-remote repos).
    /// See [`TeamProfile::into_effective`] for the empty-`orgs`-implies-catch-all rule.
    #[serde(default)]
    pub(crate) catch_all: bool,
    /// Team-owned bucket holding this profile's memory blobs.
    #[serde(default)]
    pub(crate) bucket: String,
    /// S3 sub-token id used to sign requests.
    #[serde(default)]
    pub(crate) access_key_id: String,
    /// S3 sub-token secret. Redacted in `Debug`.
    #[serde(default)]
    pub(crate) secret: String,
    /// 64 hex chars decoding to this team's 32-byte encryption key. Redacted.
    #[serde(default)]
    pub(crate) team_key_hex: String,
    /// 64 hex chars decoding to this machine's 32-byte sr25519 signing seed. Redacted.
    #[serde(default)]
    pub(crate) author_seed_hex: String,
    /// Optional pinned founder SS58 for this team. Not a secret.
    #[serde(default)]
    pub(crate) founder_ss58: Option<String>,
    /// Optional: the pinned founder's ML-DSA-65 key fingerprint (64 hex characters), as
    /// `team create`, `join` and `doctor` print it. Only meaningful with
    /// `founder_ss58`: manifests by the founder that are not signed with this
    /// ML-DSA key are then ignored, so a forged sr25519 signature alone cannot
    /// change the team's membership. Set it only once the team's live manifest
    /// carries a hybrid signature (`doctor` says so), or the founder's
    /// classical manifests are all ignored. Not a secret.
    #[serde(default)]
    pub(crate) founder_pq_fingerprint: Option<String>,
    /// Which blob backend this profile binds. Absent (the default) means
    /// [`StorageBackend::S3`], so a config written before this field existed
    /// parses identically.
    #[serde(default)]
    pub(crate) storage: StorageBackend,
    /// Override the derived local trial root when `storage = "local"`.
    /// Ignored for `s3`. `None` (the default) derives
    /// `.../hippius-mem/local/{name}` — see [`TeamProfile::local_trial_root`].
    #[serde(default)]
    pub(crate) local_root: Option<PathBuf>,
}

impl fmt::Debug for TeamProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Hand-written so `secret`/`team_key_hex`/`author_seed_hex` never leak.
        f.debug_struct("TeamProfile")
            .field("name", &self.name)
            .field("orgs", &self.orgs)
            .field("catch_all", &self.catch_all)
            .field("bucket", &self.bucket)
            .field("access_key_id", &self.access_key_id)
            .field("secret", &"<redacted>")
            .field("team_key_hex", &"<redacted>")
            .field("author_seed_hex", &"<redacted>")
            .field("founder_ss58", &self.founder_ss58)
            .field("founder_pq_fingerprint", &self.founder_pq_fingerprint)
            .field("storage", &self.storage)
            .field("local_root", &self.local_root)
            .finish()
    }
}

impl Drop for TeamProfile {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.team_key_hex.zeroize();
        self.author_seed_hex.zeroize();
    }
}

impl TeamProfile {
    /// Normalize `catch_all` to its *effective* value: a profile with no `orgs`
    /// catches every otherwise-unmatched repo, so an empty-`orgs` profile is a
    /// catch-all even if `catch_all` was left false. This is what the resolver
    /// routes against, so a legacy flat config (no `orgs`) still matches every repo.
    fn into_effective(mut self) -> Self {
        self.catch_all = self.catch_all || self.orgs.is_empty();
        self
    }

    /// Validate this profile's required fields and decode its key material.
    ///
    /// # Errors
    ///
    /// [`ConfigError::MissingField`] for a blank required field,
    /// [`ConfigError::LocalStorageWithS3Field`] for a `storage = "local"`
    /// profile that also sets a bucket/credential, or a malformed
    /// key/seed/founder variant — the same shapes the primary's flat fields
    /// yield.
    fn validate(&self) -> Result<(), ConfigError> {
        // `bucket` first (via `validate_storage_credentials`, shared with
        // `Config::validate`) so `Config::default().build_store()` (which routes
        // through the empty primary profile) reports `MissingField { bucket }`,
        // matching the flat-config error order the tests pin.
        validate_storage_credentials(
            self.storage,
            &self.bucket,
            &self.access_key_id,
            &self.secret,
        )?;
        require(&self.name, "name")?;
        if matches!(self.storage, StorageBackend::Local) {
            require(&self.team_key_hex, "team_key_hex")?;
        }
        // Same object-key charset rule as the primary's `team` (see
        // `Config::validate`): `name` is this profile's object-key namespace too.
        validate_namespace(&self.name, "name")?;
        self.team_key()?;
        self.author_seed()?;
        reject_blank_pins(
            self.founder_ss58.as_deref(),
            self.founder_pq_fingerprint.as_deref(),
        )?;
        self.founder()?;
        self.founder_pq()?;
        Ok(())
    }

    /// Decode `team_key_hex` into this profile's 32-byte symmetric key.
    ///
    /// `pub(crate)`: `doctor` calls this on the RESOLVED profile (not always the
    /// primary) so its live probe exercises the same key the server would bind for
    /// the launch repo — see [`crate::doctor`].
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidKey`] if the hex is malformed or not exactly 32 bytes.
    /// `None` when `team_key_hex` is empty: a member that joined from an invite
    /// and loads its keys from the wraps addressed to it.
    pub(crate) fn team_key(&self) -> Result<Option<SecretKey>, ConfigError> {
        decode_optional_team_key(&self.team_key_hex, KeySource::ConfigFile.name())
    }

    /// The secret this profile's local blob cache key is derived from: the
    /// configured team key, or, for a member with none, a derivation of its own
    /// `author_seed_hex` (see [`derive_member_cache_root`]).
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidKey`] if `team_key_hex` or `author_seed_hex` is
    /// malformed.
    pub(crate) fn cache_root_key(&self) -> Result<SecretKey, ConfigError> {
        match self.team_key()? {
            Some(key) => Ok(key),
            None => Ok(derive_member_cache_root(&*self.author_seed()?)),
        }
    }

    /// Decode `author_seed_hex` into this profile's 32-byte sr25519 signing
    /// seed, zeroized on drop.
    ///
    /// Used both to construct this profile's op-log [`Sr25519Signer`] and to
    /// derive its X25519 key-wrapping [`hippius_mem_core::Identity`] when
    /// `HIPPIUS_MEM_MNEMONIC` is unset.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidSeed`] if the hex is malformed or does not decode
    /// to exactly 32 bytes.
    pub(crate) fn author_seed(&self) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
        decode_author_seed(&self.author_seed_hex)
    }

    /// Build this profile's [`Sr25519Signer`], deriving its author SS58 from the
    /// resulting key under [`HIPPIUS_SS58_PREFIX`].
    ///
    /// `pub(crate)` for the same reason as [`TeamProfile::team_key`]: `doctor`
    /// derives the author identity of the RESOLVED profile, not always the primary.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidSeed`] if the seed is malformed or rejected by
    /// schnorrkel.
    pub(crate) fn signer(&self) -> Result<Sr25519Signer, ConfigError> {
        signer_from_seed(&self.author_seed()?)
    }

    /// This profile's pinned founder, decoded from `founder_ss58`.
    ///
    /// `pub(crate)` for the same reason as [`TeamProfile::signer`]: `doctor`
    /// reads the founder pin of the RESOLVED profile directly (its own
    /// `removed_member_still_holds_key_lines` check calls `load_manifest`
    /// itself rather than going through a built [`MemoryStore`]), so it must
    /// thread the same pin [`TeamProfile::build_store`] does internally —
    /// otherwise doctor's manifest read would silently fall back to
    /// trust-on-genesis on a pinned team.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidFounder`] if `founder_ss58` is set but not a
    /// valid Hippius SS58 address.
    pub(crate) fn founder(&self) -> Result<Option<Ss58>, ConfigError> {
        decode_founder(self.founder_ss58.as_deref())
    }

    /// This profile's pinned founder ML-DSA key digest, decoded from
    /// `founder_pq_fingerprint`.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidFounderPq`] if it is set but not 64 hex
    /// characters.
    pub(crate) fn founder_pq(&self) -> Result<Option<[u8; 32]>, ConfigError> {
        decode_founder_pq(self.founder_pq_fingerprint.as_deref())
    }

    /// The local trial vault root: `local_root` when set, else the default
    /// derived from `XDG_DATA_HOME` (else `HOME/.local/share`), ending in
    /// `.../hippius-mem/local/{name}`.
    ///
    /// Deliberately the XDG *data* base, NOT [`blob_cache_dir`]'s *cache*
    /// base (`XDG_CACHE_HOME`/`HOME/.cache`), even though the two functions
    /// are otherwise structurally identical: this directory is the trial
    /// vault's ONLY copy of the user's notes (`storage = "local"` has no
    /// bucket to re-sync from), whereas `blob_cache_dir` is a disposable,
    /// regenerable mirror of data that also lives in the bucket. XDG
    /// explicitly documents `XDG_CACHE_HOME` as "not required to persist
    /// between (application) restarts" and safe for a user or tool to purge —
    /// exactly the class of directory a cache-cleaning cron job or a low-disk
    /// GC targets. Putting the trial vault there means such a cleaner can
    /// silently delete a user's only copy of their memory. `XDG_DATA_HOME` is
    /// the base XDG designates for exactly this: durable, user-specific data
    /// a purge must not touch. The `.../hippius-mem/local/{name}` suffix
    /// still ends in `local` rather than `blob_cache_dir`'s bare
    /// `.../hippius-mem/{name}`, so a trial vault and a blob cache can never
    /// collide on the same directory even though they now root under
    /// different XDG bases entirely.
    ///
    /// `pub(crate)`: `doctor`'s live probe binds the same
    /// [`hippius_mem_core::FsBlobStore`] root [`TeamProfile::build_store`]
    /// does for a [`StorageBackend::Local`] profile, so the probe exercises
    /// the exact directory the server would use — see [`crate::doctor`].
    ///
    /// # Errors
    ///
    /// [`ConfigError::UnresolvedLocalRoot`] when `local_root` is unset and
    /// neither `XDG_DATA_HOME` nor `HOME` is set, so no default exists.
    pub(crate) fn local_trial_root(&self) -> Result<PathBuf, ConfigError> {
        if let Some(root) = &self.local_root {
            return Ok(root.clone());
        }
        let base = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| user_home_dir().map(|home| home.join(".local/share")))
            .ok_or(ConfigError::UnresolvedLocalRoot)?;
        Ok(base.join("hippius-mem").join("local").join(&self.name))
    }

    /// This profile's local head watermarks, or `None` when no state directory
    /// resolves (see [`head_watermarks_path`]).
    ///
    /// Loaded, never created empty: a missing or unusable file starts with no
    /// marks and repopulates from the next verified head read, so a first run and
    /// a wiped state directory behave identically and neither errors.
    ///
    /// `pub(crate)`: `doctor` builds its own marks for the SAME team rather than
    /// going through a built [`MemoryStore`], exactly as it does for the founder
    /// pin and the trial-vault root, so both surfaces read and advance one file.
    ///
    /// A `None` here means the check is inert — every other check still runs and
    /// `head_regressions` stays empty. [`TeamProfile::build_store`] warns when
    /// that happens, because an empty vector for that reason is indistinguishable
    /// from an empty vector because nothing regressed.
    pub(crate) fn head_watermarks(&self) -> Option<Arc<HeadWatermarks>> {
        head_watermarks_path(&self.name).map(|path| Arc::new(HeadWatermarks::load(path)))
    }

    /// This profile's local confirmed-roster configuration, stored at
    /// `state_dir_for(&self.name)/confirmed-roster.json` alongside
    /// `head-watermarks.json` (never in the current working directory or config
    /// directory).
    ///
    /// When no state directory resolves, returns
    /// [`ConfirmedRosterConfig::unavailable`] so production builds always carry
    /// a configured guard that refuses founder/admin actions instead of
    /// silently turning enforcement off.
    pub(crate) fn confirmed_roster_config(&self) -> ConfirmedRosterConfig {
        ConfirmedRosterConfig::from_state_dir(state_dir_for(&self.name))
    }

    /// This profile's cross-process write lock, when a state directory resolves.
    ///
    /// Keyed on the profile NAME, alongside the head watermarks, because that name
    /// is also the object-key prefix, so two processes on one profile always
    /// contend, whatever config file started them. Keying on the config path would
    /// wrongly separate two processes started with different `HIPPIUS_MEM_CONFIG`
    /// copies of the same profile.
    ///
    /// The name is not an identity: two profiles with the same team name and
    /// different author seeds (a second agent seed, `import` under another
    /// identity, a CI runner sharing `HOME`) share this lock. Sharing the lock
    /// only orders their writes. The tip file keeps one entry per author key, and
    /// a writer reads only its own, so neither author ever chains to the other's
    /// op.
    ///
    /// Nor does the name identify a bucket: one team name can be used against
    /// two buckets (staging and production, say) from one machine. So the tip
    /// file is named after the bucket as well (`writer-tip-v3-{bucket}.json`,
    /// see [`bucket_id`]); a tip recorded for one bucket names an op the other
    /// does not hold. It is not named after the endpoint URL, so one bucket
    /// reached through two URLs (a trailing slash, an alias, a proxy) has one
    /// tip per author. Each entry records the endpoint that wrote it
    /// ([`endpoint_id`]), and an entry from another endpoint is used only once
    /// the bucket is found to hold its op, which keeps two gateways that each
    /// hold a bucket of the same name apart. The legacy `writer-tip.json`
    /// beside it is the file 0.7.1 and earlier use, kept current for them (see
    /// the core `writer_lock` module docs).
    ///
    /// Applies to EVERY backend, unlike
    /// [`try_lock_vault_writer`](Self::try_lock_vault_writer). That one guards a
    /// trial vault's files by granting exactly one `serve` the write role (any
    /// later session boots read-only); this one guards the op-log chain tip and
    /// merely orders writers, so it is safe — and necessary — on
    /// `storage = "s3"`, which is the default and every team deployment. The
    /// two are complementary, not alternatives.
    ///
    /// `None` when no state directory resolves, which
    /// [`build_store`](Self::build_store) already warns about for the watermarks
    /// that share the path.
    pub(crate) fn writer_lock(&self, shared: &Config) -> Option<Arc<WriterLock>> {
        let dir = state_dir_for(&self.name)?;
        let bucket = bucket_id(self);

        Some(Arc::new(WriterLock::new(
            dir.join("writer.lock"),
            dir.join(format!("writer-tip-v3-{bucket}.json")),
            dir.join("writer-tip.json"),
            endpoint_id(self, shared),
        )))
    }

    /// Try to acquire this trial vault's WRITE-ROLE advisory lock (exclusive
    /// on [`VAULT_WRITER_LOCK_FILE`]) without blocking.
    /// `Ok(`[`VaultLockAttempt::NotLocal`]`)` for a [`StorageBackend::S3`]
    /// profile — there is no local vault directory to lock, so callers treat
    /// that as "proceed unguarded".
    ///
    /// The SERVE path (`main.rs::acquire_serve_vault_lock`, called by `main`
    /// right after `resolve_and_build_store` builds the store) attempts this
    /// at boot for a `storage = "local"` profile: the winner holds the
    /// returned [`VaultLock`] for the server's whole lifetime and serves
    /// read-write; a loser ([`VaultLockAttempt::Held`]) boots READ-ONLY
    /// instead of refusing — its write tools refuse in-band while reads keep
    /// working — because concurrent Claude Code sessions are the norm for
    /// agentic work and "no memory at all for every session but the first"
    /// was a real availability failure. Read-only is NOT for life: the
    /// server re-contests this same lock (non-blocking, via
    /// `main.rs::write_role_contest`) on each write attempt, so once the
    /// holder exits the next write in a surviving session takes the role and
    /// simply succeeds — refusing forever while the lock sat free was a
    /// standing availability lie. The no-silent-interleaving property
    /// this lock has always protected survives either way: at most one
    /// process ever holds the write role (the flock has a single exclusive
    /// winner), so two servers can never mint ops against the
    /// same vault concurrently. `upgrade` also takes this lock (after its
    /// liveness probe, see
    /// [`try_lock_vault_liveness_exclusive`](Self::try_lock_vault_liveness_exclusive))
    /// and holds it through the copy and the config rewrite — both so a
    /// writer serve blocks a migration and, critically, so an OLDER binary's
    /// still-running `serve` (which predates the liveness file and holds
    /// ONLY this lock) still blocks a newer `upgrade`. The one-shot commands
    /// (`brief`/`gc`/`report`/`import`) deliberately never call this: they
    /// share `resolve_and_build_store` with `serve` but not its lock
    /// acquisition, since they are transient and never conflict with a live
    /// serve session in any data-losing way (see `resolve_and_build_store`'s
    /// doc).
    ///
    /// Never blocks (`std::fs::File::try_lock`, backed by `flock` on Unix):
    /// the serve path calls this before the MCP handshake, and a blocking
    /// wait here would reproduce the exact "looks hung" failure the op-log
    /// warmup task in `main.rs` was already restructured to avoid.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Io`] if the vault directory or the lock file cannot be
    /// created/opened, or the underlying `flock` call itself fails for a
    /// reason other than "already held" (that outcome is
    /// [`VaultLockAttempt::Held`], not an `Err`).
    pub(crate) fn try_lock_vault_writer(&self) -> Result<VaultLockAttempt, ConfigError> {
        self.try_lock_vault_file(VAULT_WRITER_LOCK_FILE, &VaultLockMode::Exclusive)
    }

    /// Register this process as a LIVE session on the trial vault: a SHARED,
    /// non-blocking take on [`VAULT_LIVENESS_LOCK_FILE`]. Every `serve` —
    /// the writer and every read-only session alike — acquires this before
    /// anything else and holds it for its whole lifetime, and the
    /// `dashboard` acquires it per local vault it binds (held alongside its
    /// cached store), so
    /// [`try_lock_vault_liveness_exclusive`](Self::try_lock_vault_liveness_exclusive)
    /// (the `upgrade` probe) fails while ANY session lives. Shared holders
    /// coexist freely — this lock never limits how many sessions bind the
    /// vault, only makes their existence observable.
    ///
    /// [`VaultLockAttempt::Held`] here means an exclusive holder — an
    /// `upgrade` mid-migration — owns the file, and the session must refuse
    /// to bind rather than read a vault whose objects are being copied out
    /// and whose config is about to flip.
    ///
    /// # Errors
    ///
    /// As [`try_lock_vault_writer`](Self::try_lock_vault_writer).
    pub(crate) fn try_lock_vault_liveness_shared(&self) -> Result<VaultLockAttempt, ConfigError> {
        self.try_lock_vault_file(VAULT_LIVENESS_LOCK_FILE, &VaultLockMode::Shared)
    }

    /// `upgrade`'s live-session probe: an EXCLUSIVE, non-blocking take on
    /// [`VAULT_LIVENESS_LOCK_FILE`]. Any live session (each holds the file
    /// shared, see
    /// [`try_lock_vault_liveness_shared`](Self::try_lock_vault_liveness_shared))
    /// makes this return [`VaultLockAttempt::Held`], which is `upgrade`'s
    /// signal to refuse: migrating a vault a live session is still reading
    /// would copy a snapshot, flip the config, and strand whatever that
    /// session does next. On success `upgrade` KEEPS the exclusive hold for
    /// the whole migration, so no new session can bind mid-copy (their
    /// shared take sees `Held` and refuses).
    ///
    /// This probe alone is not sufficient for `upgrade`: an OLDER binary's
    /// `serve` predates the liveness file entirely, so `upgrade` must also
    /// take [`try_lock_vault_writer`](Self::try_lock_vault_writer) — see the
    /// mixed-version reasoning on [`VAULT_WRITER_LOCK_FILE`]. And the
    /// guarantee runs one way only: an OLD binary's `upgrade` never probes
    /// this file at all, so it cannot see the sessions that hold ONLY it
    /// (read-only serves, bound dashboards) — see the mixed-version scope
    /// on [`VAULT_LIVENESS_LOCK_FILE`] for why "upgrade the binary before
    /// migrating" is the operative rule.
    ///
    /// # Errors
    ///
    /// As [`try_lock_vault_writer`](Self::try_lock_vault_writer).
    pub(crate) fn try_lock_vault_liveness_exclusive(
        &self,
    ) -> Result<VaultLockAttempt, ConfigError> {
        self.try_lock_vault_file(VAULT_LIVENESS_LOCK_FILE, &VaultLockMode::Exclusive)
    }

    /// The one flock implementation behind the three named vault-lock methods
    /// above: open (never truncate) `{vault root}/{file_name}` and try the
    /// requested lock mode without blocking.
    fn try_lock_vault_file(
        &self,
        file_name: &str,
        mode: &VaultLockMode,
    ) -> Result<VaultLockAttempt, ConfigError> {
        if self.storage != StorageBackend::Local {
            return Ok(VaultLockAttempt::NotLocal);
        }

        let root = self.local_trial_root()?;
        std::fs::create_dir_all(&root).map_err(ConfigError::Io)?;
        // The lock file's CONTENT is never read or written — only its inode
        // matters, as the `flock` target — so opening an existing one must
        // not truncate it (there is nothing to clear, and doing so would be
        // pointless I/O on the common "already exists" path).
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(root.join(file_name))
            .map_err(ConfigError::Io)?;

        let attempt = match mode {
            VaultLockMode::Shared => file.try_lock_shared(),
            VaultLockMode::Exclusive => file.try_lock(),
        };
        match attempt {
            Ok(()) => Ok(VaultLockAttempt::Acquired(VaultLock(file))),
            Err(std::fs::TryLockError::WouldBlock) => Ok(VaultLockAttempt::Held),
            Err(std::fs::TryLockError::Error(err)) => Err(ConfigError::Io(err)),
        }
    }

    /// Build this profile's blob store: an [`hippius_mem_core::FsBlobStore`] for
    /// [`StorageBackend::Local`], or an [`hippius_mem_core::S3BlobStore`] for
    /// [`StorageBackend::S3`] — wrapped in a local encrypted
    /// [`hippius_mem_core::CachingBlobStore`] of immutable objects (op-log
    /// entries + note version blobs) when a cache dir is configured (the
    /// default). See [`TeamProfile::storage`].
    ///
    /// The ONE place this profile's storage backend is chosen: [`TeamProfile::build_store`]
    /// calls this rather than repeating the match, and so does `doctor`'s live
    /// probe (`crate::doctor::probe_live`). `doctor` used to hand-roll its own
    /// copy of this match and had drifted from it twice — once by missing the
    /// [`StorageBackend`] branch entirely (fixed in commit e97a3af, pinned by
    /// `doctor::tests::probe_live_uses_fs_blob_store_for_a_local_profile`), and,
    /// until this refactor, again by never applying the `CachingBlobStore` wrap —
    /// so `probe_live`'s own claim to "probe the exact store the server would
    /// bind" was false for the common case of a cached S3 profile. Sharing this
    /// one construction path closes both classes of drift at once.
    ///
    /// `key` seeds the cache key (via [`derive_cache_key`]) but is not stored by
    /// this function; callers that also need the [`SecretKey`] for other
    /// purposes (the epoch key-ring in [`TeamProfile::build_store`], the seal/open
    /// round-trip in `doctor::probe_encryption_boundary`) derive or receive it
    /// separately rather than re-deriving it here.
    ///
    /// # Errors
    ///
    /// [`ConfigError::UnresolvedLocalRoot`] if `self.storage` is
    /// [`StorageBackend::Local`] and the local trial vault root cannot be
    /// resolved (see [`TeamProfile::local_trial_root`]).
    pub(crate) fn build_blob_store(
        &self,
        shared: &Config,
        key: &SecretKey,
    ) -> Result<Arc<dyn BlobStore>, ConfigError> {
        self.build_layered_blob_store(shared, key, |backend| backend)
    }

    /// Where this profile's store keeps its newest index checkpoint between
    /// processes: beside the blob cache, so disabling the cache
    /// (`HIPPIUS_MEM_CACHE_DIR=off`) disables both. `None` for a local trial
    /// vault, whose checkpoint is already on local disk.
    fn checkpoint_cache_file(&self) -> Option<PathBuf> {
        match self.storage {
            StorageBackend::Local => None,
            StorageBackend::S3 => blob_cache_dir(&self.name).map(|dir| dir.join("checkpoint")),
        }
    }

    /// [`TeamProfile::build_blob_store`], with `backend_layer` applied to the raw
    /// backend BEFORE the cache wrap — so a measuring layer
    /// (`hippius-mem profile`'s `InstrumentedBlobStore`) sees exactly the traffic
    /// that reaches the gateway, never the reads the local cache absorbs.
    ///
    /// # Errors
    ///
    /// As [`TeamProfile::build_blob_store`].
    pub(crate) fn build_layered_blob_store(
        &self,
        shared: &Config,
        key: &SecretKey,
        backend_layer: impl FnOnce(Arc<dyn BlobStore>) -> Arc<dyn BlobStore>,
    ) -> Result<Arc<dyn BlobStore>, ConfigError> {
        let blob: Arc<dyn BlobStore> = match self.storage {
            // A trial vault IS local disk already, so the cache's whole value
            // (avoiding a gateway round-trip) does not apply — no cache wrap.
            StorageBackend::Local => {
                backend_layer(Arc::new(FsBlobStore::new(self.local_trial_root()?)))
            }
            StorageBackend::S3 => {
                let s3: Arc<dyn BlobStore> = backend_layer(Arc::new(S3BlobStore::new(
                    shared.s3_endpoint.clone(),
                    self.bucket.clone(),
                    self.access_key_id.clone(),
                    self.secret.clone(),
                    shared.s3_region.clone(),
                )));
                // Wrap the gateway in a local encrypted cache of immutable objects
                // (op-log entries + note version blobs) when a cache dir is
                // configured (the default). The cache key is DERIVED from the team
                // key so cache files are ciphertext at rest and useless without it.
                match blob_cache_dir(&self.name) {
                    Some(dir) => {
                        tracing::debug!(team = %self.name, cache = %dir.display(), "local blob cache enabled");
                        Arc::new(CachingBlobStore::new(s3, dir, derive_cache_key(key)))
                    }
                    None => s3,
                }
            }
        };
        Ok(blob)
    }

    /// Assemble this profile's real [`MemoryStore`], drawing shared settings
    /// (endpoint, region, threshold, embedder, anchor chain, marker dir) from
    /// `shared`. Binds the blob store [`TeamProfile::build_blob_store`]
    /// constructs — see its doc for the storage-backend and cache-wrap rules.
    ///
    /// # Errors
    ///
    /// Any validation variant (see [`Config::validate`]); under the `chain`
    /// feature, `ConfigError::ChainConnect` if the anchoring node is unreachable.
    pub(crate) async fn build_store(&self, shared: &Config) -> Result<MemoryStore, ConfigError> {
        let (store, _blob) = self.build_store_layered(shared, |backend| backend).await?;
        Ok(store)
    }

    /// Assemble this profile's [`MemoryStore`] reusing a caller-supplied
    /// [`Embedder`] so a multi-profile daemon loads the ONNX model once and
    /// shares it across every team vault.
    ///
    /// # Errors
    ///
    /// As [`TeamProfile::build_store`].
    #[cfg(feature = "http-mcp")]
    pub(crate) async fn build_store_with_embedder(
        &self,
        shared: &Config,
        embedder: Arc<dyn Embedder>,
    ) -> Result<MemoryStore, ConfigError> {
        let (store, _blob) = self
            .build_store_inner(shared, embedder, |backend| backend)
            .await?;
        Ok(store)
    }

    /// [`TeamProfile::build_store`], with `backend_layer` inserted under the cache
    /// (see [`TeamProfile::build_layered_blob_store`]). Also returns the composed
    /// blob store the [`MemoryStore`] was built over, so a caller can drive
    /// lower-level reads (`OpLogStore::read_all`, `load_latest_snapshot`) through
    /// the very same stack.
    ///
    /// # Errors
    ///
    /// As [`TeamProfile::build_store`].
    pub(crate) async fn build_store_layered(
        &self,
        shared: &Config,
        backend_layer: impl FnOnce(Arc<dyn BlobStore>) -> Arc<dyn BlobStore>,
    ) -> Result<(MemoryStore, Arc<dyn BlobStore>), ConfigError> {
        self.validate()?;
        shared.validate_shared()?;
        let embedder = shared.build_embedder()?;
        self.build_store_inner(shared, embedder, backend_layer)
            .await
    }

    async fn build_store_inner(
        &self,
        shared: &Config,
        embedder: Arc<dyn Embedder>,
        backend_layer: impl FnOnce(Arc<dyn BlobStore>) -> Arc<dyn BlobStore>,
    ) -> Result<(MemoryStore, Arc<dyn BlobStore>), ConfigError> {
        // Validate the whole configuration before constructing anything: the load
        // paths already validate, but this keeps `build_store` self-sufficient so a
        // caller handing in a raw config cannot build a store over an empty bucket.
        // Validate only THIS profile plus the shared settings — not every other
        // profile — so an unrelated stale/bad profile does not block the one being
        // bound. Whole-config validation still runs once at load.
        self.validate()?;
        shared.validate_shared()?;
        let key = self.team_key()?;
        let blob = self.build_layered_blob_store(shared, &self.cache_root_key()?, backend_layer)?;
        let index: Arc<dyn MemoryIndex> = Arc::new(InMemoryIndex::new(embedder));
        // The op-log lives in the SAME bucket as the note blobs, under its own prefix.
        let oplog = OpLogStore::new(blob.clone());
        let signer: Arc<dyn Signer> = Arc::new(self.signer()?);
        let anchor = shared.build_anchor(&self.author_seed()?).await?;
        // The configured team key is the founding epoch (0); rotation epochs are
        // added at runtime via `MemoryStore::bootstrap_epoch_keys`. A member
        // that joined from an invite has no configured key and loads epoch 0
        // from the wrap addressed to it the same way; until the founder
        // provisions it the ring is empty (`MemoryStore::awaiting_provision`).
        let keys: std::collections::BTreeMap<u64, SecretKey> =
            key.into_iter().map(|key| (0_u64, key)).collect();
        let founder = self.founder()?;
        let founder_pq = self.founder_pq()?;
        if founder_pq.is_some() && founder.is_none() {
            tracing::warn!(
                team = %self.name,
                "founder_pq_fingerprint is set without founder_ss58 and has no effect; \
                 set founder_ss58 too"
            );
        }
        let keyless = keys.is_empty();
        if keyless && founder.as_ref() == Some(&self.signer()?.author_ss58()) {
            tracing::warn!(
                team = %self.name,
                "this machine is the pinned founder but its profile has no team_key_hex: it \
                 holds the team key only through wraps addressed to it; restore team_key_hex \
                 if this is the founder's own config"
            );
        }
        // Nobody else writes to a vault on this machine's own disk.
        if founder.is_none() && self.storage == StorageBackend::S3 {
            tracing::warn!(
                team = %self.name,
                "no founder pinned: team founder trust falls back to the genesis manifest, \
                 which an untrusted bucket can overwrite to seize the team; set founder_ss58"
            );
        }
        // Local head marks, so a head the bucket drops or rolls back is reported
        // rather than silently accepted. `None` (no resolvable state directory) is
        // warned rather than swallowed: the resulting empty `head_regressions` reads
        // exactly like "nothing regressed", so its absence must be visible somewhere.
        let head_watermarks = self.head_watermarks();
        if head_watermarks.is_none() {
            tracing::warn!(
                team = %self.name,
                "no local state directory resolves (set HIPPIUS_MEM_STATE_DIR, XDG_STATE_HOME, \
                 XDG_DATA_HOME or HOME): this machine cannot remember the head pointers it has \
                 verified, so reconcile's head_regressions stays empty even if the bucket rolls \
                 a signed head back"
            );
        }
        let store = MemoryStore::new(
            blob.clone(),
            index,
            oplog,
            anchor,
            signer,
            keys,
            0,
            self.name.clone(),
            shared.anchor_threshold,
        )
        .with_pinned_founder(founder)
        .with_pinned_founder_pq(founder_pq)
        .with_manifest_marker(shared.manifest_marker(&self.name))
        .with_confirmed_roster(self.confirmed_roster_config())
        .with_checkpoint_cache_file(self.checkpoint_cache_file())
        .with_taste_state_file(taste_state_path(&self.name))
        .with_head_watermarks(head_watermarks)
        // Shared (not per-profile), like the anchor threshold: strictness about
        // unsigned anchor records is a deployment posture, not a team property.
        .with_unsigned_anchor_policy(shared.unsigned_anchor_policy())
        .with_writer_lock(self.writer_lock(shared))
        // Only an S3 (shared team bucket) profile structurally needs
        // cross-process write serialization: a second same-identity process is
        // the routine consequence of this product's user-global MCP
        // registration there. The local trial vault has at most ONE writing
        // `serve` by construction — `try_lock_vault_writer` grants the write
        // role to exactly one session and every later concurrent session
        // boots read-only, never appending an op — so it must never warn
        // about lacking one — see `MemoryStore::with_writer_lock_required`'s
        // doc for why this is opt-in rather than inferred from
        // `writer_lock()` returning `None`.
        .with_writer_lock_required(self.storage == StorageBackend::S3);
        // No configured key: the store loads the wraps addressed to it with
        // the seed identity whenever its ring is still empty.
        let store = if keyless {
            let identity =
                hippius_mem_core::Identity::from_seed(self.author_seed()?, HIPPIUS_SS58_PREFIX)
                    .map_err(|_| ConfigError::InvalidKey {
                        setting: "author_seed_hex",
                        detail: "does not derive an identity".to_owned(),
                    })?;
            store.with_keyless_identity(identity)
        } else {
            store
        };
        Ok((store, blob))
    }
}

/// Refuse a team-lifecycle command (`invite`/`join`/`provision`/`mint-token`)
/// against a local trial profile.
///
/// Team lifecycle needs a shared bucket; a local trial vault is solo by
/// design. Refuse with the upgrade pointer instead of a generic validation
/// error.
///
/// # Errors
///
/// Returns an error naming `verb` and the profile when `profile.storage` is
/// [`StorageBackend::Local`]; `Ok(())` for [`StorageBackend::S3`].
pub(crate) fn require_s3(profile: &TeamProfile, verb: &str) -> anyhow::Result<()> {
    if profile.storage == StorageBackend::Local {
        anyhow::bail!(
            "cannot {verb} on the local trial profile {name:?}: team mode needs a \
             Hippius bucket. Subscribe, then run: hippius-mem upgrade --bucket <name> \
             --access-key-id <id>",
            name = profile.name,
        );
    }

    Ok(())
}

/// Reject an empty (or all-whitespace) required field.
fn require(value: &str, field: &'static str) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        Err(ConfigError::MissingField { field })
    } else {
        Ok(())
    }
}

/// Whether `endpoint` uses the TLS (`https://`) scheme, case-insensitively.
///
/// A non-TLS endpoint (`http://`, or a bare host with no scheme) exposes object
/// keys and metadata — note ids, key epochs, member SS58 addresses, op-log/anchor
/// structure — to a network MITM, even though note bodies stay end-to-end
/// encrypted. Pure so the check is unit-testable; `get(..8)` never panics on a
/// short string or a non-char-boundary.
fn endpoint_scheme_is_secure(endpoint: &str) -> bool {
    endpoint
        .trim_start()
        .get(.."https://".len())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
}

/// Whether the operator opted out of the TLS-endpoint requirement, for a local or
/// dev gateway (e.g. `MinIO` over http).
fn insecure_endpoint_allowed() -> bool {
    insecure_optout_enabled(
        std::env::var("HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT")
            .ok()
            .as_deref(),
    )
}

/// Parse a boolean environment gate strictly: `1`/`true`/`yes`/`on` are on,
/// `0`/`false`/`no`/`off` (and an empty value) are off, case-insensitively
/// after trimming. Anything else is a typo: it is warned about, naming the
/// variable, and `None` tells the caller to keep its safe value.
///
/// The ONE place the token sets are written, shared by every boolean env gate,
/// so a misspelt value can no longer switch a security gate on or off.
fn parse_env_bool(name: &str, value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "" | "0" | "false" | "no" | "off" => Some(false),
        _ => {
            tracing::warn!(
                "ignoring unrecognized {name} (expected true/false, 1/0, yes/no or on/off)"
            );
            None
        }
    }
}

/// Whether `value` (the raw `HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT` value, `None`
/// when unset) enables the insecure-endpoint opt-out. Pure so the parsing is
/// unit-testable without touching process env.
///
/// The opt-out weakens a security gate, so only a recognised "on" spelling
/// enables it; an unrecognised value is warned about and keeps the TLS
/// requirement.
fn insecure_optout_enabled(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        parse_env_bool("HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT", value) == Some(true)
    })
}

/// Reject a non-empty value on a field `storage = "local"` must leave unset.
///
/// The dual of [`require`]: a local trial vault has no gateway to hold a
/// bucket/credential for, so a non-empty value here is a contradiction in the
/// config, not a harmless leftover to silently ignore.
fn reject_present(value: &str, field: &'static str) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        Ok(())
    } else {
        Err(ConfigError::LocalStorageWithS3Field { field })
    }
}

/// Validate the S3 credential fields against the chosen storage backend:
/// required (and non-empty) for [`StorageBackend::S3`], forbidden for
/// [`StorageBackend::Local`] — a local trial vault has no gateway, so a set
/// bucket/credential is a contradiction rather than a harmless leftover.
///
/// Shared by [`Config::validate`] and [`TeamProfile::validate`]: both carry
/// the same three fields under the same names (`bucket`/`access_key_id`/
/// `secret`), so the same three checks in the same order apply verbatim to
/// either caller — this is the one place that rule is written.
///
/// # Errors
///
/// [`ConfigError::MissingField`] for an empty `bucket`/`access_key_id`/`secret`
/// under [`StorageBackend::S3`], or [`ConfigError::LocalStorageWithS3Field`]
/// for a non-empty one under [`StorageBackend::Local`].
fn validate_storage_credentials(
    storage: StorageBackend,
    bucket: &str,
    access_key_id: &str,
    secret: &str,
) -> Result<(), ConfigError> {
    match storage {
        StorageBackend::S3 => {
            require(bucket, "bucket")?;
            require(access_key_id, "access_key_id")?;
            require(secret, "secret")?;
        }
        // A local trial vault has no gateway: bucket/credentials are not
        // just unneeded, they are a contradiction — refuse rather than
        // silently ignore them.
        StorageBackend::Local => {
            reject_present(bucket, "bucket")?;
            reject_present(access_key_id, "access_key_id")?;
            reject_present(secret, "secret")?;
        }
    }
    Ok(())
}

/// `value` itself when it is safe to repeat in an error message, else a
/// placeholder giving only its length.
///
/// Safe means short (64 bytes or less), printable ASCII, and not shaped like
/// key material (a run of 32 or more hex digits, the length of half a key).
/// Error text reaches logs and terminals; a misplaced secret must not.
fn safe_echo(value: &str) -> String {
    let hex_run = value
        .split(|c: char| !c.is_ascii_hexdigit())
        .map(str::len)
        .max()
        .unwrap_or(0);
    let printable = value.bytes().all(|b| (0x20..0x7f).contains(&b));
    if value.len() <= 64 && printable && hex_run < 32 {
        value.to_owned()
    } else {
        format!("<{} bytes, not shown>", value.len())
    }
}

/// Reject a `team`/`name` value that the object-key layer would refuse at write
/// time.
///
/// `hippius_mem_core::objkey::validate_component` is the single source of truth
/// for the object-key alphabet (non-empty, <= 256 bytes, `[A-Za-z0-9_-]`) — every
/// note this namespace ever writes gets `{team}/{repo}/{mem_id}/ver_{ulid}` as its
/// key, and `team` is the first segment. That function is private to
/// `hippius-mem-core`, so this mirrors its three rules exactly rather than
/// calling it, keeping the two in lockstep by inspection (`objkey.rs` is the
/// canonical definition; a future change there must be mirrored here). Without
/// this check an invalid `team`/`name` (spaces, `/`, unicode, a stray `.`) passes
/// `Config::validate` and `doctor`, then fails every `remember`/`sync` at runtime
/// with an opaque `MemError::Malformed` far from the config that caused it.
///
/// # Errors
///
/// [`ConfigError::InvalidName`] if `value` is empty, exceeds 256 bytes, or
/// contains a byte outside `[A-Za-z0-9_-]`.
pub(crate) fn validate_namespace(value: &str, field: &'static str) -> Result<(), ConfigError> {
    // Mirrors objkey::validate_component::MAX_COMPONENT_LEN.
    const MAX_LEN: usize = 256;
    if value.is_empty() {
        return Err(ConfigError::InvalidName {
            field,
            value: safe_echo(value),
            detail: "must not be empty".to_owned(),
        });
    }
    if value.len() > MAX_LEN {
        return Err(ConfigError::InvalidName {
            field,
            value: safe_echo(value),
            detail: format!(
                "{} bytes exceeds the {MAX_LEN}-byte object-key component limit",
                value.len()
            ),
        });
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ConfigError::InvalidName {
            field,
            value: safe_echo(value),
            detail: "must match [A-Za-z0-9_-] (the object-key component alphabet)".to_owned(),
        });
    }
    Ok(())
}

/// Reject an `orgs` routing pattern the resolver could never match a real remote
/// against.
///
/// [`resolver::matches`](crate::resolver) compares each pattern *verbatim* (trimming
/// whitespace and any trailing slashes, case-insensitively) against a remote that
/// [`resolver::normalize_remote`](crate::resolver) reduced to bare `host/org` /
/// `host/org/repo` — lowercased host, `:port` stripped, host of at least 2 chars, no
/// empty path segments. So the pattern must itself be that shape; a scheme
/// (`https://…`), `git@` userinfo, a `.git` suffix, a `:port` on the host, an empty
/// segment (leading/doubled `/`), a <2-char host, or the wrong segment count can
/// never bind — and because an unmatched repo falls through to the catch-all, the
/// misroute is silent. This turns that silent fall-through into a loud config error
/// naming the corrected form. Each check below mirrors a specific rule in
/// `normalize_remote`, so the accepted set is exactly what the resolver can match.
fn validate_org_pattern(raw: &str) -> Result<(), ConfigError> {
    let pattern = raw.trim().trim_end_matches('/');
    let malformed = |reason: String| ConfigError::MalformedOrg {
        pattern: raw.to_owned(),
        reason,
    };
    // Copying a browser URL (`https://…`), a clone address (`git@host:org/repo`),
    // or a `.git` remote is the common mistake; the hint reconstructs the bare form.
    // `strip_suffix(...).is_some()` rather than `ends_with(".git")` mirrors
    // `normalize_remote`'s exact (case-sensitive) suffix handling and sidesteps
    // clippy's file-extension lint, which misreads this URL check as a path check.
    if pattern.contains("://") || pattern.contains('@') || pattern.strip_suffix(".git").is_some() {
        return Err(malformed(format!(
            "looks like a URL or clone address; use the bare `host/org` form \
             `{}` (no scheme, no `git@`, no `.git`)",
            canonical_org_hint(pattern)
        )));
    }
    // An empty segment (`host//org`, `/host/org`) is compared literally by `matches`
    // and so never binds — the trailing slash is already trimmed above, so any empty
    // segment now is a leading or interior doubled slash.
    if pattern.split('/').any(str::is_empty) {
        return Err(malformed(
            "must not contain an empty path segment (no leading or doubled `/`); \
             use `host/org` or `host/org/repo`"
                .to_owned(),
        ));
    }
    // `matches` compares against `host/org` (2 segments) or `host/org/repo` (3); the
    // host is the first segment, so peel it off and count the rest.
    let mut segments = pattern.split('/');
    let host = segments.next().unwrap_or_default();
    let count = 1 + segments.count();
    if !(2..=3).contains(&count) {
        return Err(malformed(
            "must be `host/org` (whole org) or `host/org/repo` (one repo), \
             e.g. `github.com/acme`"
                .to_owned(),
        ));
    }
    // `normalize_remote` strips a `:port` from a remote's host, so a coord host never
    // contains `:` — a pattern whose host does could not match. (Only the host is
    // checked: an org/repo segment may legitimately contain a colon.)
    if host.contains(':') {
        return Err(malformed(
            "the host must not carry a `:port` — the resolver strips ports from \
             remotes, so a port here would match nothing; drop it"
                .to_owned(),
        ));
    }
    // `normalize_remote` rejects a host under 2 bytes (a 1-char host is a Windows
    // drive letter like `C:` from a local path), so such a pattern never binds.
    if host.len() < 2 {
        return Err(malformed(
            "the host segment must be at least 2 characters, e.g. `github.com/acme`".to_owned(),
        ));
    }
    Ok(())
}

/// Best-effort `host/org[/repo]` hint recovered from a URL-ish org pattern, for the
/// error message only — strips a scheme, `git@` userinfo, a host `:port`, and a
/// trailing `.git`. Not a validator: it never fails, and its output is only ever
/// shown to the user, not matched against — but it must not suggest a form that
/// would itself be wrong (e.g. leaving a port as a fake org segment), so it mirrors
/// `normalize_remote`'s host/port handling rather than blindly folding colons.
///
/// The trailing-suffix strip loops to a fixed point so the hint is idempotent: a
/// single pass would leak on doubled suffixes like `repo.git.git`, re-hinting to a
/// different string.
fn canonical_org_hint(pattern: &str) -> String {
    // Whether this was a URL must be decided BEFORE stripping the scheme: after the
    // strip, `host:0/org` is ambiguous — a URL `:port` of 0, or an scp remote whose
    // org is literally `0`. The `://` presence is the only disambiguator, so capture
    // it first.
    let is_url = pattern.contains("://");
    let after_scheme = pattern.split_once("://").map_or(pattern, |(_, rest)| rest);
    let authority_path = after_scheme.rsplit('@').next().unwrap_or(after_scheme);

    // Separate host from path per form. URL: `host[:port]/path` — host ends at the
    // first `/` and a `:` before it is a port to drop (never part of the routing
    // key, matching `normalize_remote`). scp: `host:org/repo` — the first `:` is the
    // host/path separator. A bare `host/org[/repo]` (no scheme, no scp colon) falls
    // through to the plain slash split.
    let (host, path) = if is_url {
        let slash = authority_path.find('/').unwrap_or(authority_path.len());
        let authority = &authority_path[..slash];
        let host = authority
            .split_once(':')
            .map_or(authority, |(bare, _port)| bare);
        (host, authority_path.get(slash + 1..).unwrap_or(""))
    } else if let Some(colon) = authority_path.find(':')
        && authority_path.find('/').is_none_or(|slash| colon < slash)
    {
        (&authority_path[..colon], &authority_path[colon + 1..])
    } else {
        let slash = authority_path.find('/').unwrap_or(authority_path.len());
        (
            &authority_path[..slash],
            authority_path.get(slash + 1..).unwrap_or(""),
        )
    };

    // Peel trailing `/` and `.git` from the path until neither shrinks it. Each
    // iteration strictly shortens `view` or stops, so the loop reaches a fixed point;
    // `view` only re-slices `path`, so this stays allocation-free until the format.
    let mut view: &str = path;
    loop {
        let trimmed = view.trim_end_matches('/').trim_end_matches(".git");
        if trimmed.len() == view.len() {
            break;
        }
        view = trimmed;
    }
    if view.is_empty() {
        host.to_owned()
    } else {
        format!("{host}/{view}")
    }
}

/// Upper bound on `max_epoch`: when it cannot list the member's wraps, startup
/// tries one wrapped team key per epoch in `0..=max_epoch` (one S3 GET each), so
/// an unbounded value is a startup denial of service via a config typo. 1024 epochs is far beyond any realistic
/// key-rotation count while keeping the bootstrap bounded.
pub(crate) const MAX_BOOTSTRAP_EPOCH: u64 = 1024;

/// Why a configuration could not be loaded into a usable [`Config`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum ConfigError {
    /// A required field was missing or empty.
    #[error(
        "configuration field `{field}` is required but empty; add it to the config file (for \
         the primary profile, the matching HIPPIUS_MEM_* variable, such as HIPPIUS_MEM_BUCKET \
         for `bucket`, also sets it)"
    )]
    MissingField {
        /// The offending field name.
        field: &'static str,
    },

    /// The team key did not decode to a 32-byte key.
    #[error("{setting} is invalid: {detail}; expected 64 hex characters (32 bytes)")]
    InvalidKey {
        /// Where the key was set: `team_key_hex`, or the
        /// `HIPPIUS_MEM_TEAM_KEY_HEX` environment variable that overrides it.
        setting: &'static str,
        /// What was wrong with the supplied key.
        detail: String,
    },

    /// `author_seed_hex` did not decode to a usable 32-byte sr25519 seed.
    #[error("author_seed_hex is invalid: {detail}; expected 64 hex characters (32 bytes)")]
    InvalidSeed {
        /// What was wrong with the supplied seed.
        detail: String,
    },

    /// `founder_ss58` was set but is not a valid Hippius SS58 address.
    #[error("founder_ss58 is invalid: {detail}; expected a Hippius-prefixed SS58 address")]
    InvalidFounder {
        /// What was wrong with the supplied founder address.
        detail: String,
    },

    /// `founder_pq_fingerprint` was set but is not 64 hex characters.
    #[error("founder_pq_fingerprint is invalid: {detail}; expected 64 hex characters")]
    InvalidFounderPq {
        /// What was wrong with the supplied fingerprint.
        detail: String,
    },

    /// `team` (or a `[[teams]]` profile's `name`) is not a valid object-key
    /// namespace component.
    #[error("configuration field `{field}` value {value:?} is invalid: {detail}")]
    InvalidName {
        /// The offending field name (`team` for the primary, `name` for a
        /// `[[teams]]` profile).
        field: &'static str,
        /// The rejected value, quoted in the message for easy diffing against the
        /// config file.
        value: String,
        /// Which rule was violated (empty / too long / bad character).
        detail: String,
    },

    /// `storage = "local"` was combined with a non-empty S3-only field
    /// (`bucket`, `access_key_id`, or `secret`) — a local trial vault has no
    /// gateway to hold a credential for, so this is a contradiction, not
    /// something to silently ignore.
    #[error(
        "configuration field `{field}` is set but storage = \"local\" takes no bucket or \
         credentials; remove `{field}` or set storage = \"s3\""
    )]
    LocalStorageWithS3Field {
        /// The offending S3-only field name.
        field: &'static str,
    },

    /// `storage = "local"` with no `local_root` and no resolvable default
    /// location (`XDG_DATA_HOME` and `HOME` both unset).
    #[error(
        "storage = \"local\" needs a trial root but none could be derived (XDG_DATA_HOME and \
         HOME are both unset); set `local_root` explicitly in the config"
    )]
    UnresolvedLocalRoot,

    /// Connecting to the configured anchoring chain failed.
    #[cfg(feature = "chain")]
    #[error("could not connect to the anchoring chain at the configured ws url: {detail}")]
    ChainConnect {
        /// What went wrong connecting to the node or loading the signer.
        detail: String,
    },

    /// A numeric field is outside its valid range.
    #[error("configuration field `{field}` is out of range: {detail}")]
    OutOfRange {
        /// The offending field name.
        field: &'static str,
        /// Why the value is rejected.
        detail: String,
    },

    /// More than one profile is (effectively) the catch-all, so an unmatched repo
    /// cannot be routed unambiguously.
    #[error(
        "{count} profiles are catch-all (empty `orgs` or `catch_all = true`); at most \
         one may be — give the others an `orgs` filter"
    )]
    MultipleCatchAll {
        /// How many catch-all profiles were found.
        count: usize,
    },

    /// An `orgs` pattern is a shape the resolver matches verbatim and so could
    /// never bind a real remote to — a URL scheme, `git@` userinfo, a `.git`
    /// suffix, or the wrong number of `/`-segments. Left unvalidated it misroutes
    /// silently (the repo falls through to the catch-all), so it is rejected at load
    /// with the corrected form named in `reason`.
    #[error("org pattern `{pattern}` is malformed: {reason}")]
    MalformedOrg {
        /// The offending pattern, exactly as written in config.
        pattern: String,
        /// What is wrong, and the `host/org` form to use instead.
        reason: String,
    },

    /// Two profiles claim the same `orgs` pattern; first-match-wins would make the
    /// later one dead, silently misrouting its repos.
    #[error(
        "org pattern `{pattern}` is claimed by more than one profile; first-match-wins \
         would make the later profile dead — give each org to exactly one profile"
    )]
    DuplicateOrg {
        /// The doubly-claimed org pattern, normalized (trimmed, lowercased).
        pattern: String,
    },

    /// `semantic_embeddings` was requested but the embedding model could not be
    /// loaded (only reachable under the `embeddings` feature).
    #[cfg(feature = "embeddings")]
    #[error("could not load the semantic embedding model: {detail}")]
    Embedder {
        /// What went wrong loading the model (download or ONNX init failure).
        detail: String,
    },

    /// The TOML document was malformed.
    #[error("could not parse configuration TOML: {0}")]
    Toml(TomlParseError),

    /// The configuration file existed but could not be read.
    #[error("could not read configuration file: {0}")]
    Io(#[from] std::io::Error),

    /// The configuration file belongs to a user other than this one or root,
    /// who could rewrite it.
    #[error(
        "refusing the configuration file {path:?}: another user owns it and could change which \
         bucket, team and keys this machine uses; copy it to a file you own (chmod 600), or \
         have root take ownership of it"
    )]
    NotOwned {
        /// The refused file.
        path: PathBuf,
    },

    /// The configuration path names a directory or other non-file.
    #[error(
        "the configuration path {path:?} is not a regular file; remove or rename what is \
         there, or point HIPPIUS_MEM_CONFIG at your config file"
    )]
    NotAFile {
        /// The path that is not a file.
        path: PathBuf,
    },

    /// Two team profiles share one name, and per-team state is keyed on it.
    #[error(
        "two team profiles are named {name:?}; every profile needs its own name (local state, \
         `?team=` routing and `--team` select profiles by it)"
    )]
    DuplicateName {
        /// The repeated profile name.
        name: String,
    },
}

/// Span- and value-free capture of a [`toml::de::Error`], taken at
/// conversion time.
///
/// The toml error itself is deliberately NOT stored (no `#[from]`, no
/// `source()`): once toml has the input attached, its span rendering quotes
/// the offending SOURCE LINE, and the documents this type parses carry live
/// secrets (`secret`, `team_key_hex`) — so any surface that renders the error
/// chain (anyhow's `{:?}` in `main`, `{:#}` contexts, `serve`/`doctor`
/// stderr) would echo a malformed `secret = "..."` line verbatim. Nor is
/// `message()` alone safe: serde type errors embed the document VALUE
/// (`invalid type: string "SECRET", expected u64`), so the message is
/// scrubbed of value payloads too (see [`scrub_value_payload`]). Capturing
/// the scrubbed message and the byte position here makes that sanitization
/// structural: no call site can forget it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TomlParseError {
    /// The parser's span-free, value-free diagnosis (e.g. ``unknown field
    /// `x` `` or `value has the wrong type, expected u64`).
    message: String,
    /// Byte range of the offending region in the source document. A position
    /// is safe to echo; the source text at that position is not.
    span: Option<std::ops::Range<usize>>,
}

impl fmt::Display for TomlParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if let Some(span) = &self.span {
            write!(f, " (at bytes {}..{})", span.start, span.end)?;
        }
        Ok(())
    }
}

// Manual `From` (rather than thiserror's `#[from]`) so `?` keeps working at
// every parse site while the secret-bearing `toml::de::Error` never enters
// the error value at all.
impl From<toml::de::Error> for ConfigError {
    fn from(err: toml::de::Error) -> Self {
        Self::Toml(TomlParseError {
            message: scrub_value_payload(err.message()),
            span: err.span(),
        })
    }
}

/// Drop the document-value payload from serde's `invalid type:` / `invalid
/// value:` messages, keeping only the schema-side expectation.
///
/// serde renders these as `invalid type: {unexpected}, expected {expected}`
/// where `{unexpected}` embeds the DOCUMENT VALUE — a string value renders in
/// double quotes (`string "SECRET"`), bool/int/char values in backticks — so
/// `message()` alone is not value-free: a secret pasted into a wrong-typed
/// field (`max_epoch = "SECRET"`) survives into every rendering. Everything
/// between the prefix and the LAST `, expected ` is dropped (`rfind`, so a
/// value containing `", expected "` cannot smuggle a fragment of itself into
/// the kept tail); `{expected}` is the visitor's own expectation text
/// (`u64`, `a boolean`) and never document content. Field NAMES in other
/// serde messages (``unknown field `x` ``) are schema words, not values, and
/// pass through untouched — as do toml's syntax messages (``invalid basic
/// string, expected `"` ``), which share the `, expected` tail but not the
/// `invalid type:` / `invalid value:` prefix.
pub(crate) fn scrub_value_payload(message: &str) -> String {
    const SHAPES: [(&str, &str); 2] = [
        ("invalid type: ", "value has the wrong type"),
        ("invalid value: ", "value is invalid"),
    ];
    const EXPECTED: &str = ", expected ";
    // `unknown variant `X`` quotes a document VALUE (`storage = "X"`), and
    // `unknown field `X`` a document KEY, which a pasted secret line can be.
    // Keep a short, plain one (the typo the user needs to see) and drop the
    // rest of the payload otherwise.
    for prefix in ["unknown variant `", "unknown field `"] {
        if let Some(rest) = message.strip_prefix(prefix) {
            let kind = prefix.trim_end_matches(" `");
            let end = rest
                .rfind("`, expected ")
                .or_else(|| rest.rfind("`, there are no "));
            return match end {
                Some(end) => {
                    let token = &rest[..end];
                    let tail = &rest[end + 1..];
                    let shown = safe_echo(token);
                    if shown == token {
                        format!("{kind} `{token}`{tail}")
                    } else {
                        format!("{kind} ({shown}){tail}")
                    }
                }
                None => format!("{kind} (<redacted>)"),
            };
        }
    }
    for (prefix, replacement) in SHAPES {
        let Some(rest) = message.strip_prefix(prefix) else {
            continue;
        };
        return match rest.rfind(EXPECTED) {
            Some(pos) => {
                let expectation = &rest[pos + EXPECTED.len()..];
                format!("{replacement}{EXPECTED}{expectation}")
            }
            // No expectation tail: keep nothing of the payload.
            None => replacement.to_owned(),
        };
    }
    message.to_owned()
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert on hand-built fixtures where construction cannot fail"
    )]
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
    )]

    use super::{
        Config, ConfigError, StorageBackend, TeamProfile, VaultLockAttempt, bucket_id, endpoint_id,
    };
    use hippius_mem_core::{BlobStore, NoteType, RememberInput, RepoScope, Signer, verify};
    // Only the offline `build_store_uses_fs_backend_for_local_profiles` test
    // below needs this one; the round-trip imports above are shared with the
    // live `build_store_round_trips_a_note_through_a_live_s3_bucket`, which is
    // not feature-gated.
    #[cfg(not(feature = "embeddings"))]
    use hippius_mem_core::FsBlobStore;
    use proptest::prelude::*;

    /// Guardrail against the recurring config-table drift: every
    /// `HIPPIUS_MEM_*` key this file reads must have a row in
    /// the Configuration table, which lives in `docs/REFERENCE.md` since the
    /// README was split into a landing page + reference docs (PR #56). Adding a
    /// config knob without documenting it fails HERE at `cargo test`, rather
    /// than shipping an undocumented key (the 2026-07-12 doc audit found three
    /// such gaps). Both files are `include_str!`'d at compile time, so the
    /// check is hermetic — no runtime I/O, no dependence on the working
    /// directory. Only compiled under `#[test]`, so a `cargo install` that
    /// lacks the sibling docs tree is unaffected.
    ///
    /// TWO needles, because two reading styles exist here and only one used to be
    /// scanned. [`Config::apply_overrides`] reads through `lookup("...")`, but the
    /// path helpers at the top of this file read `std::env::var_os("...")`
    /// directly — which is how `HIPPIUS_MEM_STATE_DIR` (the head-watermark state
    /// directory, named as the remedy on every `head_regressions` surface) and
    /// `HIPPIUS_MEM_CACHE_DIR` shipped undocumented while this test passed.
    /// `std::env::var("...")` is deliberately NOT scanned: the only such reads in
    /// this file are the `HIPPIUS_MEM_TEST_*` fixtures in this very module, which
    /// are a test harness input rather than a config knob and have no place in the
    /// user-facing table.
    #[test]
    fn every_config_env_key_is_documented_in_the_reference() {
        // This source file (holds both the `lookup(...)` and the `var_os(...)` env
        // reads) and the reference doc holding the Configuration table, both
        // embedded at build time. `../../` climbs `src/` then the crate dir to the
        // workspace root.
        let config_src = include_str!("config.rs");
        let reference = include_str!("../../docs/REFERENCE.md");

        // The scan needles are assembled from pieces so this test's own text cannot
        // self-match — only the real call sites are counted.
        let mut keys: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for open in [concat!("lookup", "(\""), concat!("var_os", "(\"")] {
            let mut rest = config_src;
            while let Some(pos) = rest.find(open) {
                rest = &rest[pos + open.len()..];
                let Some(end) = rest.find('"') else { break };
                let key = &rest[..end];
                // Capture the whole key up to the closing quote — including digits, so
                // `HIPPIUS_MEM_S3_ENDPOINT` / `_FOUNDER_SS58` are not silently missed.
                // The `HIPPIUS_MEM_` filter also drops the `XDG_*`/`HOME` fallbacks
                // the `var_os` needle sees, which are not this product's knobs.
                if key.starts_with("HIPPIUS_MEM_") {
                    keys.insert(key);
                }
            }
        }

        // Sanity floor: if the scan finds far fewer than the known set, the needle
        // broke — fail loudly rather than pass a vacuous empty check.
        assert!(
            keys.len() >= 10,
            "config env-key scan found only {} keys ({keys:?}); the needle likely broke",
            keys.len()
        );

        let undocumented: Vec<&str> = keys
            .iter()
            .copied()
            .filter(|key| !reference.contains(key))
            .collect();
        assert!(
            undocumented.is_empty(),
            "these env vars are read by Config::apply_overrides but have no \
             docs/REFERENCE.md Configuration-table row — add a row for each: {undocumented:?}"
        );
    }

    /// Companion to the env-key scan above, closing its blind spot: a TOML-only
    /// field (no env var, so no `lookup`/`var_os` call site) used to ship
    /// undocumented — `storage` and `local_root` did exactly that. Enumerating
    /// through serde's own Serialize surface (which `upgrade` round-trips, so it
    /// IS the user-facing file surface; `#[serde(skip)]` internals never appear)
    /// means a newly added struct field fails here until docs/REFERENCE.md
    /// mentions it.
    #[test]
    fn every_config_toml_field_is_documented_in_the_reference() {
        fn field_names(value: &serde_json::Value) -> Vec<String> {
            value
                .as_object()
                .expect("Config/TeamProfile serialize to JSON objects")
                .keys()
                .cloned()
                .collect()
        }

        let reference = include_str!("../../docs/REFERENCE.md");

        let mut fields =
            field_names(&serde_json::to_value(Config::default()).expect("serialize Config"));
        fields.extend(field_names(
            &serde_json::to_value(TeamProfile::default()).expect("serialize TeamProfile"),
        ));
        fields.sort();
        fields.dedup();

        // Sanity floor, mirroring the env-key guard above: a serde attribute
        // that narrows the Serialize surface (e.g. `skip_serializing_if` on an
        // Option field) would silently shrink the checked set — fail loudly
        // instead of passing a vacuous check.
        assert!(
            fields.len() >= 20,
            "config TOML-field scan found only {} fields ({fields:?}); the serde \
             enumeration likely narrowed",
            fields.len()
        );

        // A field counts as documented when the reference names it in backticks
        // (a Configuration-table row or prose) or as a `[[teams]]`-style array
        // heading.
        let undocumented: Vec<String> = fields
            .into_iter()
            .filter(|field| {
                !reference.contains(&format!("`{field}`"))
                    && !reference.contains(&format!("[[{field}]]"))
            })
            .collect();
        assert!(
            undocumented.is_empty(),
            "these Config/TeamProfile TOML fields have no docs/REFERENCE.md mention — \
             add a Configuration-table row (or Routing-section coverage) for each: \
             {undocumented:?}"
        );
    }

    const VALID_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    // A distinct 64-hex value so a test swapping one key cannot accidentally
    // collide with the other.
    const VALID_SEED: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const SECRET: &str = "s3-sub-token-secret";

    fn valid_toml() -> String {
        format!(
            "bucket = \"memories\"\n\
             access_key_id = \"AKID\"\n\
             secret = \"{SECRET}\"\n\
             team = \"ourovoros\"\n\
             team_key_hex = \"{VALID_KEY}\"\n\
             author_seed_hex = \"{VALID_SEED}\"\n"
        )
    }

    #[test]
    fn parses_minimal_valid_toml() {
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        assert_eq!(cfg.bucket, "memories");
        assert_eq!(cfg.team, "ourovoros");
    }

    /// `source_path` names the config FILE actually read — the boot nudge's
    /// remedy target — and stays `None` for an env-only load, where no file
    /// exists to point the user at. Driven through `load_from_paths` (the
    /// injected seam) so no process env is touched.
    #[test]
    fn load_from_paths_records_the_file_actually_read() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let path = tmp.path().join("pinned.toml");
        std::fs::write(&path, valid_toml()).expect("write config");
        let cfg = Config::load_from_paths(
            Some(path.as_path()),
            std::path::Path::new("./unused-default.toml"),
            |_| None,
        )
        .expect("file-backed load");
        assert_eq!(
            cfg.source_path.as_deref(),
            Some(path.as_path()),
            "the loaded file must be recorded verbatim"
        );

        // Env-only: the explicit path does not exist, required fields come
        // from the lookup — no file was read, so no path is recorded.
        let missing = tmp.path().join("never-created.toml");
        let cfg = Config::load_from_paths(
            Some(missing.as_path()),
            std::path::Path::new("./unused-default.toml"),
            |key| match key {
                "HIPPIUS_MEM_BUCKET" => Some("memories".to_owned()),
                "HIPPIUS_MEM_ACCESS_KEY_ID" => Some("AKID".to_owned()),
                "HIPPIUS_MEM_SECRET" => Some(SECRET.to_owned()),
                "HIPPIUS_MEM_TEAM" => Some("ourovoros".to_owned()),
                "HIPPIUS_MEM_TEAM_KEY_HEX" => Some(VALID_KEY.to_owned()),
                "HIPPIUS_MEM_AUTHOR_SEED_HEX" => Some(VALID_SEED.to_owned()),
                _ => None,
            },
        )
        .expect("env-only load");
        assert_eq!(
            cfg.source_path, None,
            "an unread path must not be recorded as a source"
        );
    }

    /// A malformed key from the environment names the variable, and one from the
    /// file names the field. Regression test: both said `team_key_hex`, so an
    /// operator with a bad `HIPPIUS_MEM_TEAM_KEY_HEX` kept editing a correct file.
    /// An exported but empty `HIPPIUS_MEM_TEAM_KEY_HEX` is treated as unset,
    /// so it cannot silently turn a founder's keyed config into a keyless
    /// (pending) one.
    #[test]
    fn an_empty_team_key_env_var_keeps_the_files_key() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("hippius-mem.toml");
        std::fs::write(&path, valid_toml())?;
        let cfg = Config::load_from_paths(
            Some(path.as_path()),
            std::path::Path::new("./unused-default.toml"),
            |key| (key == "HIPPIUS_MEM_TEAM_KEY_HEX").then(|| "  ".to_owned()),
        )?;
        assert!(cfg.team_key()?.is_some(), "the file's key is kept");
        assert_eq!(cfg.team_key_hex, VALID_KEY);
        Ok(())
    }

    #[test]
    fn a_malformed_team_key_error_names_where_the_key_was_set() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing = tmp.path().join("never-created.toml");
        let err = Config::load_from_paths(
            Some(missing.as_path()),
            std::path::Path::new("./unused-default.toml"),
            |key| match key {
                "HIPPIUS_MEM_BUCKET" => Some("memories".to_owned()),
                "HIPPIUS_MEM_ACCESS_KEY_ID" => Some("AKID".to_owned()),
                "HIPPIUS_MEM_SECRET" => Some(SECRET.to_owned()),
                "HIPPIUS_MEM_TEAM" => Some("ourovoros".to_owned()),
                "HIPPIUS_MEM_TEAM_KEY_HEX" => Some("abc".to_owned()),
                "HIPPIUS_MEM_AUTHOR_SEED_HEX" => Some(VALID_SEED.to_owned()),
                _ => None,
            },
        )
        .expect_err("a malformed env key is rejected");
        assert!(
            err.to_string()
                .starts_with("HIPPIUS_MEM_TEAM_KEY_HEX is invalid"),
            "got: {err}"
        );

        let toml = valid_toml().replace(VALID_KEY, "abc");
        let err = Config::from_toml_str(&toml).expect_err("a malformed file key is rejected");
        assert!(
            err.to_string().starts_with("team_key_hex is invalid"),
            "got: {err}"
        );
    }

    /// One team name against two buckets must not share a writer tip: a tip
    /// recorded for one bucket names an op the other does not hold. One bucket
    /// through two endpoint URLs must share it, or two live sessions chain to
    /// two stale tips and fork the author's chain; the entries then differ by
    /// endpoint id, which makes the store check them against the bucket.
    ///
    /// Regression test: the tip file was keyed on the team name alone, and
    /// then on the endpoint URL as well.
    #[test]
    fn the_writer_tip_is_scoped_to_the_bucket_not_the_endpoint() {
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        let profile = cfg.primary_profile();
        let mut other_bucket = profile.clone();
        other_bucket.bucket = format!("{}-staging", profile.bucket);
        let mut other_spelling = cfg.clone();
        other_spelling.s3_endpoint = format!("{}/", cfg.s3_endpoint);

        assert_eq!(
            profile.writer_lock(&cfg).is_some(),
            super::state_dir_for(&profile.name).is_some(),
            "a profile gets a writer lock wherever a state directory resolves"
        );

        let id = bucket_id(&profile);
        assert_eq!(id.len(), 16);
        assert_ne!(id, bucket_id(&other_bucket));

        let endpoint = endpoint_id(&profile, &cfg);
        assert_eq!(endpoint.len(), 16);
        assert_ne!(endpoint, endpoint_id(&profile, &other_spelling));
        assert_eq!(endpoint, endpoint_id(&other_bucket, &cfg));
    }

    #[test]
    fn defaults_endpoint_and_region() {
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        assert_eq!(cfg.s3_endpoint, "https://s3.hippius.com");
        assert_eq!(cfg.s3_region, "decentralized");
    }

    #[test]
    fn rejects_missing_bucket() {
        let toml = valid_toml().replace("bucket = \"memories\"\n", "");
        let err = Config::from_toml_str(&toml).expect_err("missing bucket is rejected");
        assert!(
            matches!(err, ConfigError::MissingField { field } if field == "bucket"),
            "expected MissingField(bucket), got {err:?}"
        );
    }

    #[test]
    fn rejects_empty_team() {
        let toml = valid_toml().replace("team = \"ourovoros\"", "team = \"\"");
        let err = Config::from_toml_str(&toml).expect_err("empty team is rejected");
        assert!(
            matches!(err, ConfigError::MissingField { field } if field == "team"),
            "expected MissingField(team), got {err:?}"
        );
    }

    #[test]
    fn rejects_team_outside_the_object_key_alphabet() {
        // `team = "acme/mem"` (or spaces, or unicode) must fail at load time
        // with a config error naming the field rather than failing at runtime
        // inside `objkey::object_key`.
        for bad_team in ["acme/mem", "has spaces", "caf\u{e9}", "a.b", ""] {
            let toml =
                valid_toml().replace("team = \"ourovoros\"", &format!("team = \"{bad_team}\""));
            let err = Config::from_toml_str(&toml)
                .expect_err(&format!("team {bad_team:?} must be rejected"));
            assert!(
                matches!(
                    err,
                    ConfigError::InvalidName { field: "team", .. }
                        | ConfigError::MissingField { field: "team" }
                ),
                "expected InvalidName(team) or MissingField(team) for {bad_team:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_bad_key_length() {
        let toml = valid_toml().replace(VALID_KEY, "00112233aa");
        let err = Config::from_toml_str(&toml).expect_err("short key is rejected");
        assert!(
            matches!(err, ConfigError::InvalidKey { .. }),
            "expected InvalidKey, got {err:?}"
        );
    }

    #[test]
    fn rejects_non_hex_key() {
        let non_hex = "z".repeat(64);
        let toml = valid_toml().replace(VALID_KEY, &non_hex);
        let err = Config::from_toml_str(&toml).expect_err("non-hex key is rejected");
        assert!(
            matches!(err, ConfigError::InvalidKey { .. }),
            "expected InvalidKey, got {err:?}"
        );
    }

    #[test]
    fn debug_redacts_secrets() {
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        let rendered = format!("{cfg:?}");
        assert!(
            !rendered.contains(SECRET),
            "Debug leaked the S3 secret: {rendered}"
        );
        assert!(
            !rendered.contains(VALID_KEY),
            "Debug leaked the team key: {rendered}"
        );
        assert!(
            rendered.contains("redacted"),
            "Debug did not mark redaction: {rendered}"
        );
    }

    #[test]
    fn rejects_bad_author_seed() {
        // A 10-hex (5-byte) seed decodes as hex but is the wrong length: the
        // signing-seed length rule must reject it as InvalidSeed, the same way a
        // short team key is InvalidKey.
        let toml = valid_toml().replace(VALID_SEED, "00112233aa");
        let err = Config::from_toml_str(&toml).expect_err("short seed is rejected");
        assert!(
            matches!(err, ConfigError::InvalidSeed { .. }),
            "expected InvalidSeed, got {err:?}"
        );
    }

    #[test]
    fn signer_round_trips() {
        // A signer built from a valid config signs a message that verifies under
        // its own public key — proving the seed -> keypair path is wired and the
        // signing context matches the verifier.
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        let signer = cfg
            .primary_profile()
            .signer()
            .expect("valid seed yields a signer");
        let msg = b"convergence clock op bytes";
        let sig = signer.sign(msg);
        assert!(
            verify(&signer.verifying_key(), msg, &sig),
            "a signer's own signature must verify under its own key"
        );
    }

    #[test]
    fn team_key_decodes_to_32_bytes() {
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        assert!(
            cfg.team_key().is_ok_and(|key| key.is_some()),
            "valid 64-hex key yields a SecretKey"
        );
    }

    /// A member that joined from an invite has no `team_key_hex`: its S3
    /// profile is valid, holds no key, and binds its cache to its own seed,
    /// while a local trial vault still needs one.
    #[test]
    fn an_s3_profile_without_a_team_key_is_a_pending_member() -> anyhow::Result<()> {
        let keyless = valid_toml().replace(&format!("team_key_hex = \"{VALID_KEY}\"\n"), "");
        let cfg = Config::from_toml_str(&keyless)?;
        let profile = cfg.primary_profile();
        assert!(profile.team_key()?.is_none());
        let keyed = Config::from_toml_str(&valid_toml())?.primary_profile();
        let sealed = hippius_mem_core::seal(&profile.cache_root_key()?, b"probe", b"")?;
        assert!(
            hippius_mem_core::open(&keyed.cache_root_key()?, &sealed, b"").is_err(),
            "the cache root comes from the seed, not a key the member does not hold"
        );

        let local = "team = \"solo\"\nstorage = \"local\"\n".to_owned()
            + &format!("author_seed_hex = \"{VALID_SEED}\"\n");
        let err = Config::from_toml_str(&local).expect_err("a local vault needs a team key");
        assert!(err.to_string().contains("team_key_hex"), "{err}");
        Ok(())
    }

    /// `hippius-mem profile` claims its gateway numbers exclude reads the local
    /// cache absorbs. That holds only while the layer sits UNDER the cache: moved
    /// above it, every cached op read would be counted as gateway traffic. The
    /// layer here swaps the S3 backend for a metered in-memory one, so no network
    /// is touched, and a cacheable key's repeat reads must never reach the meter.
    #[tokio::test]
    async fn the_backend_layer_sits_under_the_local_cache() -> anyhow::Result<()> {
        use hippius_mem_core::{InstrumentedBlobStore, MemoryBlobStore};

        const TEAM: &str = "config-backend-layer-under-cache-pin";
        let Some(cache_dir) = super::blob_cache_dir(TEAM) else {
            // No resolvable cache base here: caching is off everywhere, so there is
            // no cache for the layer to sit under.
            return Ok(());
        };
        let _ = std::fs::remove_dir_all(&cache_dir);
        let mut cfg = Config::default();
        cfg.team = TEAM.to_owned();
        cfg.team_key_hex = "ab".repeat(32);
        cfg.author_seed_hex = "cd".repeat(32);
        cfg.storage = StorageBackend::S3;
        cfg.bucket = "bucket".to_owned();
        cfg.access_key_id = "access-key".to_owned();
        cfg.secret = "secret".to_owned();
        let profile = cfg.primary_profile();
        let key = profile.cache_root_key()?;
        let meter = std::sync::Arc::new(InstrumentedBlobStore::new(std::sync::Arc::new(
            MemoryBlobStore::default(),
        )));
        let layer_meter = std::sync::Arc::clone(&meter);

        let blob = profile.build_layered_blob_store(&cfg, &key, move |_s3| layer_meter)?;
        let op_key = format!("{TEAM}/_oplog/00000001");
        blob.put(&op_key, vec![7; 16]).await?;
        blob.get(&op_key).await?;
        blob.get(&op_key).await?;
        let _ = std::fs::remove_dir_all(&cache_dir);

        let stats = meter.stats();
        assert_eq!(stats.put.calls, 1, "the write went through to the backend");
        assert_eq!(
            stats.get.calls, 0,
            "cached op reads must be served above the layer, never counted as gateway GETs"
        );
        Ok(())
    }

    #[tokio::test]
    async fn build_store_validates_before_constructing() {
        // A default Config has empty required fields. build_store must reject it
        // via validation (before any anchor/await) rather than constructing an S3
        // store over an empty bucket (which would surface only later, at the first
        // gateway call).
        let cfg = Config::default();
        let err = cfg
            .build_store()
            .await
            .expect_err("an unvalidated empty config must not build a store");
        assert!(
            matches!(err, ConfigError::MissingField { field } if field == "bucket"),
            "expected MissingField(bucket), got {err:?}"
        );
    }

    #[test]
    fn manifest_marker_is_wired_only_with_a_source_dir() {
        // A durable manifest marker is placed in the config directory, so it is
        // wired only when the config came from a file (source_dir is set) — an
        // in-memory/overlay config (tests) gets none and keeps the in-memory guard.
        let mut cfg = Config::default();
        cfg.team = "team".to_owned();
        assert!(
            cfg.manifest_marker("team").is_none(),
            "no source_dir means no durable marker"
        );
        cfg.source_dir = Some(std::path::PathBuf::from("/tmp"));
        assert!(
            cfg.manifest_marker("team").is_some(),
            "a source_dir wires the durable marker"
        );
    }

    #[test]
    fn defaults_anchor_threshold_and_chain_url() {
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        assert_eq!(cfg.anchor_threshold, 16, "absent threshold defaults to 16");
        assert!(
            cfg.chain_ws_url.is_none(),
            "absent chain url defaults to no on-chain anchoring"
        );
    }

    #[test]
    fn defaults_max_epoch_to_zero() {
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        assert_eq!(
            cfg.max_epoch, 0,
            "absent max_epoch defaults to the founding epoch"
        );
    }

    #[test]
    fn max_epoch_env_override_wins() {
        let lookup = |key: &str| match key {
            "HIPPIUS_MEM_MAX_EPOCH" => Some("3".to_owned()),
            _ => None,
        };
        let cfg = Config::from_sources(Some(&valid_toml()), lookup).expect("overlay validates");
        assert_eq!(cfg.max_epoch, 3, "env override sets the bootstrap ceiling");
    }

    #[test]
    fn malformed_max_epoch_env_is_ignored() {
        let lookup = |key: &str| match key {
            "HIPPIUS_MEM_MAX_EPOCH" => Some("not-a-number".to_owned()),
            _ => None,
        };
        let cfg = Config::from_sources(Some(&valid_toml()), lookup).expect("overlay validates");
        assert_eq!(
            cfg.max_epoch, 0,
            "a malformed override leaves the default in place"
        );
    }

    #[test]
    fn parses_explicit_anchor_threshold() {
        let toml = format!("{}anchor_threshold = 4\n", valid_toml());
        let cfg = Config::from_toml_str(&toml).expect("valid config parses");
        assert_eq!(cfg.anchor_threshold, 4);
    }

    #[test]
    fn rejects_zero_anchor_threshold() {
        // binary-2: 0 would anchor every op as its own batch.
        let toml = format!("{}anchor_threshold = 0\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("zero threshold is rejected");
        assert!(matches!(
            err,
            ConfigError::OutOfRange {
                field: "anchor_threshold",
                ..
            }
        ));
    }

    #[test]
    fn rejects_out_of_range_max_epoch() {
        // binary-1: an unbounded max_epoch is a startup DoS (one S3 GET per epoch).
        let lookup = |key: &str| match key {
            "HIPPIUS_MEM_MAX_EPOCH" => Some((super::MAX_BOOTSTRAP_EPOCH + 1).to_string()),
            _ => None,
        };
        let err = Config::from_sources(Some(&valid_toml()), lookup)
            .expect_err("an over-large max_epoch is rejected");
        assert!(matches!(
            err,
            ConfigError::OutOfRange {
                field: "max_epoch",
                ..
            }
        ));
    }

    #[test]
    fn rejects_unknown_field() {
        // deny_unknown_fields: a typo'd key must be a parse error, not silently
        // ignored — otherwise a misconfiguration looks applied when it was dropped.
        let toml = format!("{}ancho_threshold = 4\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("an unknown field is rejected");
        assert!(
            matches!(err, ConfigError::Toml(_)),
            "expected a Toml parse error, got {err:?}"
        );
        // The payload is captured span-free AND value-scrubbed at conversion
        // (see `scrub_value_payload`), so not even Debug can reach the
        // document's secret values.
        let rendered = format!("{err} / {err:?}");
        assert!(
            !rendered.contains(SECRET),
            "a parse error must never carry document content: {rendered}"
        );
    }

    #[test]
    fn wrong_typed_field_error_never_echoes_the_value() {
        // Reviewer-demonstrated leak (PR #65): serde type errors embed the
        // DOCUMENT VALUE in `message()` itself — `max_epoch = "SECRET"` renders
        // as `invalid type: string "SECRET", expected u64` — so span-freedom
        // alone is not value-freedom. A secret pasted into any wrong-typed
        // field (max_epoch: u64, anchor_threshold: usize, semantic_embeddings /
        // catch_all: bool) must still never survive into any rendering.
        let toml = format!("{}max_epoch = \"WRONGFIELDSENTINEL\"\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("a wrong-typed field is rejected");
        for rendering in [format!("{err}"), format!("{err:?}")] {
            assert!(
                !rendering.contains("WRONGFIELDSENTINEL"),
                "the mistyped value must never be echoed: {rendering}"
            );
        }
        let chain = anyhow::Error::new(err).context(crate::config::CONFIG_LOAD_HELP);
        for rendering in [format!("{chain:#}"), format!("{chain:?}")] {
            assert!(
                !rendering.contains("WRONGFIELDSENTINEL"),
                "the mistyped value must never be echoed in the chain: {rendering}"
            );
        }
    }

    #[test]
    fn insecure_optout_refuses_every_spelling_of_no() {
        use super::insecure_optout_enabled;
        // A value that READS as a refusal must never enable the opt-out — the
        // opt-out weakens a security gate, so parsing errs toward "off".
        for refusal in [
            None,
            Some(""),
            Some("  "),
            Some("0"),
            Some("false"),
            Some("FALSE"),
            Some("False"),
            Some(" false "),
            Some("no"),
            Some("NO"),
            Some("off"),
            Some("Off"),
        ] {
            assert!(
                !insecure_optout_enabled(refusal),
                "{refusal:?} must NOT enable the insecure-endpoint opt-out"
            );
        }
        for consent in [
            Some("1"),
            Some("true"),
            Some("TRUE"),
            Some("yes"),
            Some("on"),
        ] {
            assert!(
                insecure_optout_enabled(consent),
                "{consent:?} must enable the opt-out"
            );
        }
    }

    #[test]
    fn require_signed_anchors_defaults_off_and_maps_to_the_policy() {
        use hippius_mem_core::UnsignedAnchorPolicy;

        // Default posture unchanged: the phase-1 migration accepts unsigned
        // anchor records until a team deliberately opts into strictness.
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        assert!(!cfg.require_signed_anchors, "strict mode is opt-in");
        assert_eq!(cfg.unsigned_anchor_policy(), UnsignedAnchorPolicy::Accept);

        let toml = format!("{}require_signed_anchors = true\n", valid_toml());
        let cfg = Config::from_toml_str(&toml).expect("valid config parses");
        assert!(cfg.require_signed_anchors);
        assert_eq!(cfg.unsigned_anchor_policy(), UnsignedAnchorPolicy::Reject);
    }

    #[test]
    fn require_signed_anchors_env_overrides_config_both_ways() {
        // The opt-in mirrors the insecure-endpoint gate's refusal tokens: a SET
        // value spelling a refusal turns strictness off (env wins over file),
        // any other deliberately set value turns it on, and unset leaves the
        // file value standing — in both directions.
        let file_on = format!("{}require_signed_anchors = true\n", valid_toml());

        for refusal in ["", "  ", "0", "false", "FALSE", " no ", "off", "Off"] {
            let lookup = move |key: &str| match key {
                "HIPPIUS_MEM_REQUIRE_SIGNED_ANCHORS" => Some(refusal.to_owned()),
                _ => None,
            };
            let cfg = Config::from_sources(Some(&file_on), lookup).expect("overlay validates");
            assert!(
                !cfg.require_signed_anchors,
                "{refusal:?} must turn strict mode off over a true file value"
            );
        }

        for consent in ["1", "true", "TRUE", "yes", "on"] {
            let lookup = move |key: &str| match key {
                "HIPPIUS_MEM_REQUIRE_SIGNED_ANCHORS" => Some(consent.to_owned()),
                _ => None,
            };
            let cfg = Config::from_sources(Some(&valid_toml()), lookup).expect("overlay validates");
            assert!(
                cfg.require_signed_anchors,
                "{consent:?} must turn strict mode on over the default-off file"
            );
        }

        let unset = |_: &str| None;
        assert!(
            Config::from_sources(Some(&file_on), unset)
                .expect("overlay validates")
                .require_signed_anchors,
            "unset env leaves a true file value standing"
        );
        assert!(
            !Config::from_sources(Some(&valid_toml()), unset)
                .expect("overlay validates")
                .require_signed_anchors,
            "unset env leaves the default-off file standing"
        );
    }

    // Under the `embeddings` feature `build_store` would download the model;
    // scope this offline wiring check to the default lexical build, matching
    // `build_store_uses_fs_backend_for_local_profiles`. Gating also keeps the
    // module's `not(embeddings)` FsBlobStore import sufficient — ungated, this
    // test failed to compile under `--all-features`.
    #[cfg(not(feature = "embeddings"))]
    #[tokio::test]
    async fn require_signed_anchors_reaches_the_built_store() {
        use hippius_mem_core::{
            AnchorReceipt, AnchorRecord, AnchorRef, BatchMeta, VerifyingKey, content_hash,
            merkle_root, persist_anchor_record,
        };

        // The dead-wiring check: the flag must actually reach the MemoryStore's
        // unsigned-anchor policy, or `require_signed_anchors = true` parses,
        // validates, and changes nothing. Two configs over the SAME local vault
        // root — one strict, one default — reconcile the same planted fresh
        // unsigned record differently exactly when the wiring is alive.
        //
        // A per-run UNIQUE team name, because the writer-lock shared tip and the
        // head watermarks are machine-global state keyed on the team NAME: a
        // reused name (the fixture's "ourovoros") adopts a stale shared tip from
        // an earlier test run, and the resulting quarantine/suppressed-tail
        // noise fails `ok` for reasons unrelated to this wiring.
        let team = format!(
            "strictwiring{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let base = format!(
            "storage = \"local\"\nlocal_root = '{}'\n{}",
            dir.path().display(),
            valid_toml_without_credentials()
                .replace("team = \"ourovoros\"", &format!("team = \"{team}\""))
        );
        let default_cfg = Config::from_toml_str(&base).expect("local profile parses");
        let strict_cfg = Config::from_toml_str(&format!("{base}require_signed_anchors = true\n"))
            .expect("strict local profile parses");

        // One durable op, so the fabricated leaf below is a MISSING op rather
        // than an empty-log corner case.
        let default_store = default_cfg.build_store().await.expect("store builds");
        default_store
            .remember(RememberInput {
                note_type: NoteType::Convention,
                repo: RepoScope::Repo("vault".to_owned()),
                tags: std::collections::BTreeSet::new(),
                summary: "strict wiring probe".to_owned(),
                body: "one durable op".to_owned(),
                force: true,
            })
            .await
            .expect("remember succeeds");

        // Plant the residual-attack record straight into the vault directory:
        // self-consistent, fabricated leaf, no signature.
        let fabricated = content_hash(b"leaf produced by no op");
        let root = merkle_root(&[fabricated]);
        let planted = AnchorRecord {
            seq: 0,
            author_key: VerifyingKey::new([0xAB; 32]),
            root,
            meta: BatchMeta {
                team: default_cfg.team.clone(),
                first_lamport: 1,
                last_lamport: 1,
                op_count: 1,
            },
            leaves: vec![fabricated],
            receipt: AnchorReceipt {
                root,
                reference: AnchorRef::Local { seq: 0 },
            },
            sig: None,
        };
        let fs: std::sync::Arc<dyn hippius_mem_core::BlobStore> =
            std::sync::Arc::new(FsBlobStore::new(dir.path().to_path_buf()));
        persist_anchor_record(&fs, &default_cfg.team, &planted)
            .await
            .expect("planting the unsigned record succeeds");

        let report = default_store.reconcile().await.expect("reconcile runs");
        assert!(
            !report.ok && !report.missing_ops.is_empty(),
            "the default posture still reads the plant (phase-1 residual): {report:?}"
        );

        let strict_store = strict_cfg.build_store().await.expect("store builds");
        let report = strict_store.reconcile().await.expect("reconcile runs");
        assert!(
            report.ok && report.missing_ops.is_empty(),
            "require_signed_anchors must reach the store and drop the plant: {report:?}"
        );
        assert_eq!(
            report.unsigned_anchor_records, 1,
            "the dropped record is still counted: {report:?}"
        );
    }

    /// A typo in a boolean env gate keeps the safe or file value instead of
    /// switching the gate. Before the strict parser, any unrecognised value
    /// (`banana`, `ture`) turned the insecure-endpoint opt-out, signed-anchor
    /// strictness and boot provisioning ON.
    #[test]
    fn boolean_env_gates_ignore_unrecognised_values() {
        use super::{insecure_optout_enabled, parse_env_bool};
        for refusal in [
            "", "  ", "0", "false", "FALSE", "False", " false ", "no", "NO", "off", "Off",
        ] {
            assert_eq!(parse_env_bool("X", refusal), Some(false), "{refusal:?}");
        }
        for consent in ["1", "true", "TRUE", "yes", "on", " On "] {
            assert_eq!(parse_env_bool("X", consent), Some(true), "{consent:?}");
        }
        for typo in ["banana", "ture", "enable", "y", "2"] {
            assert_eq!(parse_env_bool("X", typo), None, "{typo:?}");
            assert!(
                !insecure_optout_enabled(Some(typo)),
                "{typo:?} must not lift the TLS requirement"
            );
            let file_off = |key: &str| {
                matches!(
                    key,
                    "HIPPIUS_MEM_AUTO_INIT" | "HIPPIUS_MEM_REQUIRE_SIGNED_ANCHORS"
                )
                .then(|| typo.to_owned())
            };
            let cfg = Config::from_sources(Some(&valid_toml()), file_off).expect("loads");
            assert!(!cfg.auto_init, "{typo:?} keeps auto_init off");
            assert!(
                !cfg.require_signed_anchors,
                "{typo:?} keeps the file's require_signed_anchors"
            );
            let file_on = format!(
                "{}auto_init = true\nrequire_signed_anchors = true\n",
                valid_toml()
            );
            let cfg = Config::from_sources(Some(&file_on), file_off).expect("loads");
            assert!(cfg.auto_init && cfg.require_signed_anchors, "{typo:?}");
        }
    }

    #[test]
    fn auto_init_defaults_off_and_parses_from_toml() {
        // Boot-time provisioning writes into a user's repo, so it must be a
        // deliberate standing opt-in — never the default posture.
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        assert!(!cfg.auto_init, "boot-time provisioning is opt-in");

        let toml = format!("{}auto_init = true\n", valid_toml());
        let cfg = Config::from_toml_str(&toml).expect("valid config parses");
        assert!(cfg.auto_init);
    }

    #[test]
    fn auto_init_env_overrides_config_both_ways() {
        // Same refusal-token discipline as HIPPIUS_MEM_REQUIRE_SIGNED_ANCHORS: a
        // SET value spelling a refusal turns the opt-in off (env wins over file),
        // any other deliberately set value turns it on, and unset leaves the
        // file value standing — in both directions.
        let file_on = format!("{}auto_init = true\n", valid_toml());

        for refusal in ["", "  ", "0", "false", "FALSE", " no ", "off", "Off"] {
            let lookup = move |key: &str| match key {
                "HIPPIUS_MEM_AUTO_INIT" => Some(refusal.to_owned()),
                _ => None,
            };
            let cfg = Config::from_sources(Some(&file_on), lookup).expect("overlay validates");
            assert!(
                !cfg.auto_init,
                "{refusal:?} must turn auto-init off over a true file value"
            );
        }

        for consent in ["1", "true", "TRUE", "yes", "on"] {
            let lookup = move |key: &str| match key {
                "HIPPIUS_MEM_AUTO_INIT" => Some(consent.to_owned()),
                _ => None,
            };
            let cfg = Config::from_sources(Some(&valid_toml()), lookup).expect("overlay validates");
            assert!(
                cfg.auto_init,
                "{consent:?} must turn auto-init on over the default-off file"
            );
        }

        let unset = |_: &str| None;
        assert!(
            Config::from_sources(Some(&file_on), unset)
                .expect("overlay validates")
                .auto_init,
            "unset env leaves a true file value standing"
        );
        assert!(
            !Config::from_sources(Some(&valid_toml()), unset)
                .expect("overlay validates")
                .auto_init,
            "unset env leaves the default-off file standing"
        );
    }

    #[test]
    fn endpoint_scheme_is_secure_accepts_only_https() {
        use super::endpoint_scheme_is_secure;
        assert!(endpoint_scheme_is_secure("https://s3.hippius.com"));
        assert!(
            endpoint_scheme_is_secure("HTTPS://S3.HIPPIUS.COM"),
            "the scheme check is case-insensitive"
        );
        assert!(
            endpoint_scheme_is_secure("  https://s3.hippius.com"),
            "leading whitespace is tolerated"
        );
        assert!(!endpoint_scheme_is_secure("http://127.0.0.1:9000"));
        assert!(!endpoint_scheme_is_secure("s3.hippius.com"), "a bare host");
        assert!(!endpoint_scheme_is_secure(""), "empty");
        assert!(!endpoint_scheme_is_secure("ftp://x"), "another scheme");
    }

    fn lookup_of(
        explicit: Option<&str>,
        global_present: bool,
        cwd: bool,
        env_secrets: bool,
    ) -> super::ConfigLookup {
        super::ConfigLookup {
            explicit: explicit.map(std::path::PathBuf::from),
            global: Some(std::path::PathBuf::from(
                "/xdg/hippius-mem/hippius-mem.toml",
            )),
            global_present,
            cwd: cwd.then(|| std::path::PathBuf::from("/repo/hippius-mem.toml")),
            env_secrets,
        }
    }

    /// D1: a user config (a global file, or secrets in the environment) always
    /// outranks a working-directory file; `HIPPIUS_MEM_CONFIG` outranks both.
    #[test]
    fn choose_config_prefers_the_users_own_config_over_the_working_directory() {
        use super::{ConfigOrigin, CwdSkip, choose_config};
        let global = std::path::PathBuf::from("/xdg/hippius-mem/hippius-mem.toml");
        let cwd = std::path::PathBuf::from("/repo/hippius-mem.toml");

        let both = choose_config(&lookup_of(None, true, true, false), true);
        assert_eq!(both.origin, ConfigOrigin::Global);
        assert_eq!(both.path, global);
        assert_eq!(
            both.skipped_cwd,
            Some((cwd.clone(), CwdSkip::GlobalExists(global.clone())))
        );

        let only_cwd = choose_config(&lookup_of(None, false, true, false), true);
        assert_eq!(only_cwd.origin, ConfigOrigin::WorkingDirectory);
        assert_eq!(only_cwd.path, cwd);
        assert_eq!(only_cwd.skipped_cwd, None);

        let env = choose_config(&lookup_of(None, false, true, true), true);
        assert_eq!(env.origin, ConfigOrigin::None);
        assert_eq!(env.skipped_cwd, Some((cwd.clone(), CwdSkip::EnvSecrets)));

        let daemon = choose_config(&lookup_of(None, false, true, false), false);
        assert_eq!(daemon.origin, ConfigOrigin::None);
        assert_eq!(daemon.skipped_cwd, Some((cwd.clone(), CwdSkip::Daemon)));

        let pinned = choose_config(
            &lookup_of(Some("/repo/hippius-mem.toml"), true, true, true),
            false,
        );
        assert_eq!(pinned.origin, ConfigOrigin::Explicit);
        assert_eq!(pinned.path, cwd);
        assert_eq!(pinned.skipped_cwd, None);

        let nothing = choose_config(&lookup_of(None, false, false, false), true);
        assert_eq!(nothing.origin, ConfigOrigin::None);
        assert_eq!(nothing.path, global, "the write target, never read");
        assert_eq!(nothing.skipped_cwd, None);
    }

    /// A global path that holds a dangling link, or that cannot be inspected,
    /// counts as present, so loading fails on it instead of falling back.
    #[cfg(unix)]
    #[test]
    fn a_dangling_link_counts_as_present() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let link = tmp.path().join("cfg.toml");
        std::os::unix::fs::symlink(tmp.path().join("gone"), &link)?;
        assert!(super::path_is_present(&link));
        assert!(!super::path_is_present(&tmp.path().join("absent.toml")));
        assert!(!super::path_is_present(
            &tmp.path().join("absent-dir/cfg.toml")
        ));
        Ok(())
    }

    /// CFG-02 as ruled: a root-owned config file is not refused (root can
    /// already rewrite this user's files). Another non-root owner is refused;
    /// that rule is `fs_owner::owned_by_this_user_or_root`, tested over plain
    /// uids in core. `/etc/hosts` belongs to root on every Unix this runs on.
    #[cfg(unix)]
    #[test]
    fn a_root_owned_config_file_is_accepted() {
        use std::os::unix::fs::MetadataExt as _;
        let hosts = std::fs::metadata("/etc/hosts").expect("/etc/hosts exists");
        assert_eq!(hosts.uid(), 0, "/etc/hosts is root's on every unix CI host");
        let result =
            super::config_file_permission_problem(std::path::Path::new("/etc/hosts"), &hosts);
        assert!(
            !matches!(
                result,
                Err(ConfigError::NotOwned { .. } | ConfigError::NotAFile { .. })
            ),
            "{result:?}"
        );
    }

    /// Issue 7: a directory at the config path is refused as not a file, with
    /// no chmod advice, and never falls back to the working directory.
    #[test]
    fn a_directory_at_the_config_path_is_not_a_file() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("hippius-mem.toml");
        std::fs::create_dir(&dir)?;
        let metadata = std::fs::metadata(&dir)?;
        let err = super::config_file_permission_problem(&dir, &metadata)
            .expect_err("a directory is not a config file");
        assert!(matches!(err, ConfigError::NotAFile { .. }), "{err:?}");
        assert!(!err.to_string().contains("chmod"), "{err}");
        Ok(())
    }

    /// A blank `HIPPIUS_MEM_CONFIG` is unset for every reader, and a value
    /// that is not UTF-8 still names its file.
    #[test]
    fn a_blank_hippius_mem_config_names_no_file() {
        use std::ffi::OsString;
        assert_eq!(super::explicit_config_from(None), None);
        assert_eq!(super::explicit_config_from(Some(OsString::new())), None);
        assert_eq!(
            super::explicit_config_from(Some(OsString::from("  "))),
            None
        );
        assert_eq!(
            super::explicit_config_from(Some(OsString::from("/c/h.toml"))),
            Some(std::path::PathBuf::from("/c/h.toml"))
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let raw = OsString::from_vec(vec![b'/', 0xff, b'x']);
            assert_eq!(
                super::explicit_config_from(Some(raw.clone())),
                Some(std::path::PathBuf::from(raw))
            );
        }
    }

    /// Issue 10: a process warns about one file's permissions once.
    #[test]
    fn the_permission_warning_is_counted_once_per_path() {
        let path = std::path::Path::new("/nonexistent/hippius-mem-once-test.toml");
        assert!(super::first_warning_for(path));
        assert!(!super::first_warning_for(path));
    }

    /// CFG-02: other users' read or write access is reported, the file still
    /// loads.
    #[cfg(unix)]
    #[test]
    fn a_config_file_others_can_read_or_write_is_warned_about() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("hippius-mem.toml");
        std::fs::write(&path, valid_toml())?;
        for (mode, needle) in [
            (0o600, None),
            (0o640, Some("read")),
            (0o620, Some("changed")),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            let metadata = std::fs::metadata(&path)?;
            let warning = super::config_file_permission_problem(&path, &metadata)?;
            match needle {
                None => assert_eq!(warning, None, "{mode:o}"),
                Some(word) => assert!(
                    warning.as_deref().is_some_and(|w| w.contains(word)),
                    "{mode:o}: {warning:?}"
                ),
            }
        }
        Config::load_from_paths(Some(path.as_path()), path.as_path(), |_| None)?;
        Ok(())
    }

    /// CFG-04: an exported but empty founder variable does not unpin the
    /// founder the file pins, and a pin written but left blank is refused.
    #[test]
    fn a_blank_founder_pin_never_unpins_the_founder() {
        let base = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        let founder = base
            .primary_profile()
            .signer()
            .expect("valid seed yields a signer")
            .author_ss58();
        let pinned = format!("{}founder_ss58 = \"{}\"\n", valid_toml(), founder.as_str());
        let cfg = Config::from_sources(Some(&pinned), |key| {
            matches!(
                key,
                "HIPPIUS_MEM_FOUNDER_SS58" | "HIPPIUS_MEM_FOUNDER_PQ_FINGERPRINT"
            )
            .then(|| "  ".to_owned())
        })
        .expect("loads");
        assert_eq!(
            cfg.founder().expect("valid").map(|f| f.as_str().to_owned()),
            Some(founder.as_str().to_owned()),
            "an empty variable must not unpin the file's founder"
        );

        for blank in ["founder_ss58 = \"\"\n", "founder_pq_fingerprint = \" \"\n"] {
            let toml = format!("{}{blank}", valid_toml());
            let err = Config::from_toml_str(&toml).expect_err("a blank pin is refused");
            assert!(
                matches!(
                    err,
                    ConfigError::InvalidFounder { .. } | ConfigError::InvalidFounderPq { .. }
                ),
                "{err}"
            );
        }
    }

    /// CFG-05: two profiles with one name (any case) are refused at load.
    #[test]
    fn rejects_two_profiles_with_one_name() {
        let toml = format!(
            "{}{}{}",
            valid_toml().replace("catch_all", "catch_all_unused"),
            team_block("Backend", "orgs = [\"github.com/a\"]\n"),
            team_block("backend", "orgs = [\"github.com/b\"]\n"),
        );
        let err = Config::from_toml_str(&toml).expect_err("duplicate names are refused");
        assert!(matches!(err, ConfigError::DuplicateName { .. }), "{err}");
    }

    /// CFG-10: an unknown variant or field never repeats a long or key-shaped
    /// token, and a short typo is still shown.
    #[test]
    fn unknown_variant_and_field_messages_do_not_echo_key_material() {
        let key_like = "ab".repeat(32);
        let toml = format!("{}storage = \"{key_like}\"\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("unknown variant");
        assert!(!format!("{err} {err:?}").contains(&key_like), "{err}");

        let toml = format!("{}{key_like} = 1\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("unknown field");
        assert!(!format!("{err} {err:?}").contains(&key_like), "{err}");

        let toml = format!("{}ancho_threshold = 4\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("unknown field");
        assert!(err.to_string().contains("ancho_threshold"), "{err}");

        let toml = valid_toml().replace("team = \"", &format!("team = \"{key_like}/"));
        let err = Config::from_toml_str(&toml).expect_err("invalid name");
        assert!(!format!("{err} {err:?}").contains(&key_like), "{err}");
    }

    #[test]
    fn scrub_drops_value_payloads_but_keeps_schema_messages() {
        // The two serde shapes that embed the document value are rewritten to
        // expectation-only text…
        assert_eq!(
            super::scrub_value_payload("invalid type: string \"SECRET\", expected u64"),
            "value has the wrong type, expected u64"
        );
        assert_eq!(
            super::scrub_value_payload(
                "invalid value: integer `-5`, expected a nonnegative integer"
            ),
            "value is invalid, expected a nonnegative integer"
        );
        // …a value containing the `, expected ` separator cannot smuggle a
        // fragment of itself into the kept tail (rfind takes the LAST one)…
        let smuggler = format!(
            "invalid type: string {:?}, expected u64",
            "A, expected u64, B"
        );
        assert_eq!(
            super::scrub_value_payload(&smuggler),
            "value has the wrong type, expected u64"
        );
        // …while schema-side messages pass through untouched: field names are
        // backticked schema words, and toml's syntax messages share the
        // `, expected` tail but not the value-bearing prefix.
        for schema_message in [
            "unknown field `nme`, expected one of `bucket`, `team`",
            "invalid basic string, expected `\"`",
            "missing field `bucket`",
        ] {
            assert_eq!(super::scrub_value_payload(schema_message), schema_message);
        }
    }

    #[test]
    fn broken_config_error_chain_never_echoes_the_secret() {
        // The previously-unprotected surface: `serve`/`doctor`/bare `join` load
        // via `Config::from_env_and_file`, which reads the file and funnels its
        // text through `from_sources`; `main` then renders the anyhow chain
        // with `{:?}`. Before the span-free payload, `ConfigError::Toml`'s
        // `source()` was the toml error, whose span rendering quotes the
        // offending line — here an unterminated `secret = "...` string.
        // `from_sources` is the seam under test because `from_env_and_file*`
        // reads the real `HIPPIUS_MEM_CONFIG` env var, which tests must not
        // depend on.
        let text = "bucket = \"b\"\nteam = \"t\"\nsecret = \"SERVEPATHSENTINEL789\n";
        let err =
            Config::from_sources(Some(text), |_| None).expect_err("an unterminated string fails");
        let chain = anyhow::Error::new(err).context(crate::config::CONFIG_LOAD_HELP);
        for rendering in [format!("{chain:#}"), format!("{chain:?}")] {
            assert!(
                !rendering.contains("SERVEPATHSENTINEL789"),
                "the secret must never be echoed: {rendering}"
            );
        }
    }

    #[test]
    fn rejects_empty_s3_endpoint() {
        // An explicit empty endpoint must be caught at config time, not at the
        // first gateway call.
        let toml = format!("{}s3_endpoint = \"\"\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("empty s3_endpoint is rejected");
        assert!(
            matches!(err, ConfigError::MissingField { field } if field == "s3_endpoint"),
            "expected MissingField(s3_endpoint), got {err:?}"
        );
    }

    #[test]
    fn rejects_empty_s3_region() {
        let toml = format!("{}s3_region = \"\"\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("empty s3_region is rejected");
        assert!(
            matches!(err, ConfigError::MissingField { field } if field == "s3_region"),
            "expected MissingField(s3_region), got {err:?}"
        );
    }

    #[test]
    fn invalid_seed_detail_omits_offending_char() {
        // Secret hygiene, symmetric with the team-key path: a non-hex SECRET seed
        // must not leak the offending character or position into the error.
        let non_hex = format!("zz{}", &VALID_SEED[2..]);
        let toml = valid_toml().replace(VALID_SEED, &non_hex);
        let err = Config::from_toml_str(&toml).expect_err("non-hex seed is rejected");
        let rendered = err.to_string();
        assert!(
            !rendered.contains('z') && !rendered.contains("position"),
            "the error leaked secret-hex detail: {rendered}"
        );
    }

    #[test]
    fn invalid_key_detail_omits_offending_char() {
        // Secret hygiene: a non-hex SECRET must not leak the offending character or
        // position (which the hex crate's message includes) into the error.
        let non_hex = format!("zz{}", &VALID_KEY[2..]);
        let toml = valid_toml().replace(VALID_KEY, &non_hex);
        let err = Config::from_toml_str(&toml).expect_err("non-hex key is rejected");
        let rendered = err.to_string();
        assert!(
            !rendered.contains('z') && !rendered.contains("position"),
            "the error leaked secret-hex detail: {rendered}"
        );
    }

    #[test]
    fn overrides_win_over_file() {
        let lookup = |key: &str| match key {
            "HIPPIUS_MEM_BUCKET" => Some("env-bucket".to_owned()),
            _ => None,
        };
        let cfg = Config::from_sources(Some(&valid_toml()), lookup).expect("overlay validates");
        assert_eq!(
            cfg.bucket, "env-bucket",
            "env override beats the file value"
        );
    }

    #[test]
    fn founder_defaults_to_none() {
        // Unpinned is the default: backward-compatible trust-on-genesis.
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        assert!(
            cfg.founder().expect("absent founder is valid").is_none(),
            "an absent founder_ss58 yields None (unpinned)"
        );
    }

    #[test]
    fn valid_hippius_founder_is_accepted() {
        // A real Hippius SS58 — the author the config's own seed derives — must
        // pass full validation (structure + checksum + Hippius prefix) and round
        // trip through `founder()`.
        let base = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        let address = base
            .primary_profile()
            .signer()
            .expect("valid seed yields a signer")
            .author_ss58();
        let toml = format!("{}founder_ss58 = \"{}\"\n", valid_toml(), address.as_str());
        let cfg = Config::from_toml_str(&toml).expect("a valid Hippius founder is accepted");
        assert_eq!(
            cfg.founder()
                .expect("valid founder")
                .map(|f| f.as_str().to_owned()),
            Some(address.as_str().to_owned()),
            "the pinned founder round-trips through founder()"
        );
    }

    #[test]
    fn default_semantic_embeddings_tracks_the_feature() {
        // Default ON in a feature build (the model is compiled in, so use it),
        // OFF in a lean build (lexical, no model). This mirrors `cfg!` so the
        // test stays correct under both feature configurations.
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        assert_eq!(
            cfg.semantic_embeddings,
            cfg!(feature = "embeddings"),
            "absent semantic_embeddings should follow the compiled feature"
        );
    }

    #[test]
    fn parses_explicit_semantic_embeddings() {
        let toml = format!("{}semantic_embeddings = true\n", valid_toml());
        let cfg = Config::from_toml_str(&toml).expect("valid config parses");
        assert!(cfg.semantic_embeddings, "explicit true is honoured");
    }

    #[test]
    fn semantic_embeddings_env_override_truthy_wins() {
        // The file leaves it default (false); a truthy env override flips it on.
        let lookup = |key: &str| match key {
            "HIPPIUS_MEM_SEMANTIC_EMBEDDINGS" => Some("yes".to_owned()),
            _ => None,
        };
        let cfg = Config::from_sources(Some(&valid_toml()), lookup).expect("overlay validates");
        assert!(cfg.semantic_embeddings, "a truthy env override enables it");
    }

    #[test]
    fn unrecognized_semantic_embeddings_env_keeps_default() {
        // A typo'd value must not silently flip the setting either way: the
        // file/default value (true here) is kept and the override is ignored.
        let toml = format!("{}semantic_embeddings = true\n", valid_toml());
        let lookup = |key: &str| match key {
            "HIPPIUS_MEM_SEMANTIC_EMBEDDINGS" => Some("maybe".to_owned()),
            _ => None,
        };
        let cfg = Config::from_sources(Some(&toml), lookup).expect("overlay validates");
        assert!(
            cfg.semantic_embeddings,
            "an unrecognized override leaves the file value in place"
        );
    }

    #[test]
    fn defaults_embedding_model_and_floor_to_none() {
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        assert!(
            cfg.embedding_model.is_none(),
            "model defaults to the model's own choice"
        );
        assert!(
            cfg.relevance_floor.is_none(),
            "floor defaults to the model's calibrated value"
        );
    }

    #[test]
    fn parses_embedding_model_and_relevance_floor() {
        let toml = format!(
            "{}embedding_model = \"bge-small\"\nrelevance_floor = 0.4\n",
            valid_toml()
        );
        let cfg = Config::from_toml_str(&toml).expect("valid config parses");
        assert_eq!(cfg.embedding_model.as_deref(), Some("bge-small"));
        assert_eq!(cfg.relevance_floor, Some(0.4));
    }

    #[test]
    fn rejects_out_of_range_relevance_floor() {
        // A cosine floor above 1.0 would reject every possible match — catch it now.
        let toml = format!("{}relevance_floor = 1.5\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("an out-of-range floor is rejected");
        assert!(
            matches!(
                err,
                ConfigError::OutOfRange {
                    field: "relevance_floor",
                    ..
                }
            ),
            "expected OutOfRange(relevance_floor), got {err:?}"
        );
    }

    #[test]
    fn relevance_floor_env_override_wins() {
        let lookup = |key: &str| match key {
            "HIPPIUS_MEM_RELEVANCE_FLOOR" => Some("0.2".to_owned()),
            _ => None,
        };
        let cfg = Config::from_sources(Some(&valid_toml()), lookup).expect("overlay validates");
        assert_eq!(cfg.relevance_floor, Some(0.2));
    }

    // Without the `embeddings` feature, a config that asks for semantic recall
    // must still build a store — falling back to the lexical embedder rather than
    // failing. With the feature on, build_embedder would download the model, so
    // this offline-deterministic assertion is scoped to the default build.
    #[cfg(not(feature = "embeddings"))]
    #[tokio::test]
    async fn build_store_falls_back_to_lexical_without_feature() {
        let toml = format!("{}semantic_embeddings = true\n", valid_toml());
        let cfg = Config::from_toml_str(&toml).expect("valid config parses");
        assert!(
            cfg.build_store().await.is_ok(),
            "semantic_embeddings without the feature must fall back, not fail"
        );
    }

    #[test]
    fn malformed_founder_is_rejected_at_config_time() {
        // A founder that is not a structurally valid SS58 (wrong length / non-base58)
        // must be caught by `validate`, not deferred to the first sync.
        for bad in ["not-a-valid-ss58", "5555", &"5".repeat(60)] {
            let toml = format!("{}founder_ss58 = \"{bad}\"\n", valid_toml());
            let err =
                Config::from_toml_str(&toml).expect_err("a malformed founder must be rejected");
            assert!(
                matches!(err, ConfigError::InvalidFounder { .. }),
                "expected InvalidFounder for {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn founder_with_valid_shape_but_bad_checksum_is_rejected() {
        // F3: a founder that IS a structurally valid SS58 (right length, base58
        // alphabet) but whose checksum is corrupted must be rejected by the config
        // trust anchor — exercising `ss58_decode`'s checksum guard, which the
        // wrong-length fixtures above trip before ever reaching.
        let base = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        let valid = base
            .primary_profile()
            .signer()
            .expect("valid seed yields a signer")
            .author_ss58();
        let valid = valid.as_str();

        // Flip one base58 char in the pubkey region: the body changes so the stored
        // checksum no longer matches, while length + alphabet stay valid so the
        // string reaches the checksum check rather than the length guard.
        let mut chars: Vec<char> = valid.chars().collect();
        let mid = chars.len() / 2;
        chars[mid] = if chars[mid] == 'A' { 'B' } else { 'A' };
        let corrupted: String = chars.into_iter().collect();
        assert_eq!(
            corrupted.len(),
            valid.len(),
            "same length as the valid address"
        );
        assert_ne!(corrupted, valid, "exactly one character differs");

        let toml = format!("{}founder_ss58 = \"{corrupted}\"\n", valid_toml());
        let err = Config::from_toml_str(&toml)
            .expect_err("a valid-shape bad-checksum founder must be rejected");
        assert!(
            matches!(err, ConfigError::InvalidFounder { .. }),
            "expected InvalidFounder for a bad checksum, got {err:?}"
        );
    }

    // A `[[teams]]` block with `name`, the given `extra` routing lines, and valid
    // credentials — the building block for the multi-profile tests below.
    fn team_block(name: &str, extra: &str) -> String {
        format!(
            "\n[[teams]]\n\
             name = \"{name}\"\n\
             {extra}\
             bucket = \"{name}-mem\"\n\
             access_key_id = \"AK-{name}\"\n\
             secret = \"{SECRET}\"\n\
             team_key_hex = \"{VALID_KEY}\"\n\
             author_seed_hex = \"{VALID_SEED}\"\n"
        )
    }

    #[test]
    fn flat_config_is_a_single_catch_all_profile() {
        // Backward compatibility: a flat config (no orgs, no teams) is one profile
        // that catches every repo, keyed by the flat `team` as its namespace.
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        let all = cfg.all_profiles();
        assert_eq!(all.len(), 1, "a flat config yields exactly one profile");
        assert!(
            all[0].catch_all,
            "the sole profile catches every repo (unchanged behavior)"
        );
        assert_eq!(
            all[0].name, "ourovoros",
            "namespace is the flat `team` value, so object keys are unchanged"
        );
    }

    #[test]
    fn parses_additional_team_profiles_in_order() {
        let toml = format!(
            "{}{}",
            valid_toml(),
            team_block("clientx", "orgs = [\"github.com/clientx\"]\n")
        );
        let cfg = Config::from_toml_str(&toml).expect("multi-profile config parses");
        assert_eq!(cfg.teams.len(), 1, "one additional profile");
        let all = cfg.all_profiles();
        assert_eq!(all.len(), 2, "primary + one additional, in order");
        assert_eq!(all[0].name, "ourovoros", "primary first (the tie-break)");
        assert!(
            all[0].catch_all,
            "primary with no orgs is the effective catch-all"
        );
        assert_eq!(all[1].name, "clientx");
        assert!(
            !all[1].catch_all,
            "an org-routed profile is not the catch-all"
        );
    }

    #[test]
    fn all_profiles_route_by_git_remote() {
        // End-to-end wiring: all_profiles() feeds the resolver, which selects by the
        // repo's remote — the clientx org to clientx, everything else to the primary.
        let toml = format!(
            "{}{}",
            valid_toml(),
            team_block("clientx", "orgs = [\"github.com/clientx\"]\n")
        );
        let cfg = Config::from_toml_str(&toml).expect("parses");
        let profiles = cfg.all_profiles();
        let in_client = crate::resolver::resolve(&profiles, Some("git@github.com:clientx/app.git"));
        assert!(
            matches!(in_client, crate::resolver::Resolution::Bound(p) if p.name == "clientx"),
            "a clientx repo routes to the clientx profile"
        );
        let elsewhere =
            crate::resolver::resolve(&profiles, Some("git@github.com:someoneelse/x.git"));
        assert!(
            matches!(elsewhere, crate::resolver::Resolution::Bound(p) if p.name == "ourovoros"),
            "an unmatched repo falls back to the primary catch-all"
        );
    }

    #[test]
    fn rejects_two_catch_all_profiles() {
        // The primary (no orgs) is a catch-all; an explicit catch_all profile makes
        // two, so routing an unmatched repo would be ambiguous.
        let toml = format!(
            "{}{}",
            valid_toml(),
            team_block("personal", "catch_all = true\n")
        );
        let err = Config::from_toml_str(&toml).expect_err("two catch-alls are rejected");
        assert!(
            matches!(err, ConfigError::MultipleCatchAll { count } if count == 2),
            "expected MultipleCatchAll(2), got {err:?}"
        );
    }

    #[test]
    fn rejects_additional_profile_with_bad_key() {
        // Per-profile validation: a malformed key in an additional profile is caught
        // at config time, exactly as it is for the primary's flat fields.
        let block = team_block("clientx", "orgs = [\"github.com/clientx\"]\n")
            .replace(VALID_KEY, "00112233aa");
        let toml = format!("{}{block}", valid_toml());
        let err = Config::from_toml_str(&toml)
            .expect_err("a bad key in an additional profile is rejected");
        assert!(
            matches!(err, ConfigError::InvalidKey { .. }),
            "expected InvalidKey, got {err:?}"
        );
    }

    #[test]
    fn rejects_additional_profile_with_invalid_name_charset() {
        // Same object-key charset rule as the primary's `team` field (see
        // `rejects_team_outside_the_object_key_alphabet`), applied to a `[[teams]]`
        // profile's `name`.
        let block = team_block("acme/mem", "orgs = [\"github.com/acme\"]\n");
        let toml = format!("{}{block}", valid_toml());
        let err = Config::from_toml_str(&toml)
            .expect_err("a name outside the object-key alphabet is rejected");
        assert!(
            matches!(err, ConfigError::InvalidName { field: "name", .. }),
            "expected InvalidName(name), got {err:?}"
        );
    }

    #[test]
    fn validate_namespace_fixtures() {
        // Direct unit coverage of the three rules, independent of TOML plumbing.
        assert!(super::validate_namespace("ourovoros", "team").is_ok());
        assert!(super::validate_namespace("Team_9-x", "team").is_ok());
        assert!(matches!(
            super::validate_namespace("", "team"),
            Err(ConfigError::InvalidName { field: "team", .. })
        ));
        assert!(matches!(
            super::validate_namespace("has space", "team"),
            Err(ConfigError::InvalidName { field: "team", .. })
        ));
        assert!(matches!(
            super::validate_namespace("a/b", "team"),
            Err(ConfigError::InvalidName { field: "team", .. })
        ));
        // 256 bytes is the boundary and accepted; 257 is rejected.
        assert!(super::validate_namespace(&"a".repeat(256), "team").is_ok());
        assert!(matches!(
            super::validate_namespace(&"a".repeat(257), "team"),
            Err(ConfigError::InvalidName { field: "team", .. })
        ));
    }

    #[test]
    fn rejects_unknown_field_in_a_profile() {
        // deny_unknown_fields on TeamProfile: a typo'd profile key is a parse error.
        let block = team_block("clientx", "nme = \"typo\"\n");
        let toml = format!("{}{block}", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("an unknown profile field is rejected");
        assert!(
            matches!(err, ConfigError::Toml(_)),
            "expected a Toml parse error, got {err:?}"
        );
        // The payload is captured span-free AND value-scrubbed at conversion
        // (see `scrub_value_payload`), so not even Debug can reach the
        // document's secret values.
        let rendered = format!("{err} / {err:?}");
        assert!(
            !rendered.contains(SECRET),
            "a parse error must never carry document content: {rendered}"
        );
    }

    #[test]
    fn rejects_duplicate_org_across_profiles() {
        // The primary claims github.com/acme and an additional team claims it too;
        // first-match-wins would make the additional team dead, so it is rejected.
        let toml = format!(
            "{}orgs = [\"github.com/acme\"]\n{}",
            valid_toml(),
            team_block("clientx", "orgs = [\"github.com/acme\"]\n")
        );
        let err =
            Config::from_toml_str(&toml).expect_err("a duplicate org across profiles is rejected");
        assert!(
            matches!(err, ConfigError::DuplicateOrg { ref pattern } if pattern == "github.com/acme"),
            "expected DuplicateOrg(github.com/acme), got {err:?}"
        );
    }

    #[test]
    fn rejects_org_pattern_with_url_scheme() {
        // The 2026-07 "service error" incident: `orgs` was pasted as a browser URL,
        // so the verbatim resolver matched no remote and the repo silently fell
        // through to the (separately mis-secreted) catch-all. Reject it at load.
        let toml = format!("{}orgs = [\"https://github.com/acme\"]\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("a URL-form org is rejected");
        assert!(
            matches!(err, ConfigError::MalformedOrg { ref pattern, .. } if pattern == "https://github.com/acme"),
            "expected MalformedOrg for a URL, got {err:?}"
        );
        // The message must name the corrected bare form so the fix is copy-pasteable.
        assert!(
            err.to_string().contains("github.com/acme"),
            "error should suggest the bare host/org form: {err}"
        );
    }

    #[test]
    fn rejects_org_pattern_with_clone_userinfo() {
        // A copied `git@host:org/repo.git` clone address carries userinfo and a
        // `.git` suffix — both shapes the resolver never matches.
        let block = team_block("clientx", "orgs = [\"git@github.com:clientx/app.git\"]\n");
        let toml = format!("{}{block}", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("an scp clone address is rejected");
        assert!(
            matches!(err, ConfigError::MalformedOrg { .. }),
            "expected MalformedOrg for a clone address, got {err:?}"
        );
    }

    #[test]
    fn rejects_org_pattern_with_git_suffix() {
        let toml = format!("{}orgs = [\"github.com/acme/app.git\"]\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("a .git suffix is rejected");
        assert!(
            matches!(err, ConfigError::MalformedOrg { .. }),
            "expected MalformedOrg for a .git suffix, got {err:?}"
        );
    }

    #[test]
    fn rejects_org_pattern_with_wrong_segment_count() {
        // Four segments is too specific for `host/org/repo`; one is missing the org.
        for bad in ["github.com/acme/app/extra", "github.com"] {
            let toml = format!("{}orgs = [\"{bad}\"]\n", valid_toml());
            let err = Config::from_toml_str(&toml).expect_err("a wrong-arity org is rejected");
            assert!(
                matches!(err, ConfigError::MalformedOrg { .. }),
                "expected MalformedOrg for `{bad}`, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_org_pattern_with_host_port() {
        // A `:port` belongs to the remote URL, not the routing key — normalize_remote
        // strips it, so a port in the pattern would silently match nothing.
        let toml = format!("{}orgs = [\"github.com:22/acme\"]\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("a host port is rejected");
        assert!(
            matches!(err, ConfigError::MalformedOrg { .. }),
            "expected MalformedOrg for a host port, got {err:?}"
        );
    }

    #[test]
    fn rejects_org_pattern_with_empty_segment() {
        // A leading or doubled slash yields an empty segment that matches() compares
        // literally and never binds — it would silently fall through to the catch-all.
        for bad in ["/github.com/acme", "github.com//acme"] {
            let toml = format!("{}orgs = [\"{bad}\"]\n", valid_toml());
            let err = Config::from_toml_str(&toml).expect_err("an empty segment is rejected");
            assert!(
                matches!(err, ConfigError::MalformedOrg { .. }),
                "expected MalformedOrg for `{bad}`, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_org_pattern_with_single_char_host() {
        // normalize_remote rejects a host under 2 chars (a drive letter like `C:`),
        // so a 1-char host in a pattern never binds.
        let toml = format!("{}orgs = [\"a/org\"]\n", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err("a 1-char host is rejected");
        assert!(
            matches!(err, ConfigError::MalformedOrg { .. }),
            "expected MalformedOrg for a 1-char host, got {err:?}"
        );
    }

    #[test]
    fn canonical_org_hint_drops_port_and_doubled_git() {
        // The hint must never suggest a form that is itself wrong: a URL `:port` is
        // dropped (not left as a fake org segment), and a doubled `.git` peels fully.
        assert_eq!(
            super::canonical_org_hint("https://github.com:8443/acme/app"),
            "github.com/acme/app"
        );
        assert_eq!(
            super::canonical_org_hint("github.com/acme/app.git.git"),
            "github.com/acme/app"
        );
    }

    #[test]
    fn accepts_canonical_org_patterns() {
        // Regression guard: the validator must not over-reject the shapes the
        // resolver actually matches — whole org and single repo, case- and
        // trailing-slash-insensitive. A primary with `orgs` is simply not the
        // catch-all; zero catch-alls is a valid (memory-off-for-unmatched) config.
        for org in [
            "github.com/acme",
            "github.com/acme/app",
            "GitHub.com/Acme/",
            "gitlab.example.com/grp/sub",
        ] {
            let toml = format!("{}orgs = [\"{org}\"]\n", valid_toml());
            assert!(
                Config::from_toml_str(&toml).is_ok(),
                "`{org}` should be accepted by the org-pattern validator"
            );
        }
    }

    proptest! {
        /// No document value survives the scrub: for ANY string value serde
        /// might report (arbitrary content, including quotes, unicode, and the
        /// `, expected ` separator itself), the scrubbed invalid-type message
        /// collapses to exactly the expectation-only form. Exact equality is
        /// the strongest possible "value absent" claim — the shrinker hunts
        /// for an escape the fixtures did not think of.
        #[test]
        fn scrub_erases_any_string_value(value in ".{0,40}") {
            let message = format!("invalid type: string {value:?}, expected u64");
            prop_assert_eq!(
                super::scrub_value_payload(&message),
                "value has the wrong type, expected u64"
            );
        }

        /// The scrub is idempotent: its outputs never re-match the
        /// value-bearing prefixes, so double-conversion cannot mangle a
        /// message (`f(f(x)) == f(x)` for arbitrary input).
        #[test]
        fn scrub_is_idempotent(message in ".{0,80}") {
            let once = super::scrub_value_payload(&message);
            prop_assert_eq!(super::scrub_value_payload(&once), once.clone());
        }

        /// `canonical_org_hint` recovers the same bare `host/org/repo` from every
        /// real remote shape a user might paste into `orgs` — the parser-agreement
        /// property, mirroring `resolver::normalize_agrees_across_url_shapes`. The
        /// charset holds no `.`/`:`/`@`/`/`, so a generated token can't fold into
        /// the scheme/userinfo/suffix stripping.
        #[test]
        fn canonical_org_hint_recovers_bare_form(
            host in "[a-z0-9]{2,8}",
            org in "[a-z0-9]{1,8}",
            repo in "[a-z0-9]{1,8}",
        ) {
            let want = format!("{host}/{org}/{repo}");
            let forms = [
                format!("https://{host}/{org}/{repo}.git"),
                format!("https://{host}:8443/{org}/{repo}"),
                format!("git@{host}:{org}/{repo}.git"),
                format!("ssh://git@{host}/{org}/{repo}"),
                want.clone(),
            ];
            for form in forms {
                prop_assert_eq!(super::canonical_org_hint(&form), want.clone(), "from {}", form);
            }
        }

        /// Validator/resolver agreement: every canonical `host/org` or
        /// `host/org/repo` the resolver can match is accepted, so a real remote's
        /// pattern is never falsely rejected. The dual of the rejection fixtures.
        #[test]
        fn validator_accepts_canonical_forms(
            host in "[a-z0-9]{2,8}",
            org in "[a-z0-9]{1,8}",
            repo in proptest::option::of("[a-z0-9]{1,8}"),
        ) {
            let pattern = match &repo {
                Some(repo) => format!("{host}.com/{org}/{repo}"),
                None => format!("{host}.com/{org}"),
            };
            prop_assert!(
                super::validate_org_pattern(&pattern).is_ok(),
                "canonical pattern falsely rejected: {}",
                pattern
            );
        }

        /// `validate_namespace` agrees with `objkey::validate_component`'s
        /// alphabet: any 1-256 byte string drawn entirely from `[A-Za-z0-9_-]` is
        /// accepted (mirrors `objkey::key_round_trips`'s `"[a-z0-9-]{1,20}"`
        /// generator, widened to the full allowlist `validate_namespace` mirrors).
        #[test]
        fn validate_namespace_accepts_the_object_key_alphabet(
            value in "[A-Za-z0-9_-]{1,256}",
        ) {
            prop_assert!(super::validate_namespace(&value, "team").is_ok());
        }

        /// Any value containing at least one byte outside the allowlist is
        /// rejected — the dual of the accept property above. The prefix/suffix
        /// keep the value non-empty and within the length cap so only the
        /// disallowed byte is under test.
        #[test]
        fn validate_namespace_rejects_a_disallowed_byte(
            prefix in "[A-Za-z0-9_-]{0,8}",
            bad in prop_oneof![Just('/'), Just('.'), Just(' '), Just('@'), Just('\\')],
            suffix in "[A-Za-z0-9_-]{0,8}",
        ) {
            let value = format!("{prefix}{bad}{suffix}");
            // An explicit message, not a bare `prop_assert!(matches!(...))`: proptest's
            // default failure message stringifies the condition and feeds it through
            // `format!`, and the struct-pattern `{ field: ..., .. }` braces in the
            // `matches!` arm are misread as format placeholders (`invalid format
            // string: expected `}`, found `f``) without one.
            let rejected = matches!(
                super::validate_namespace(&value, "team"),
                Err(ConfigError::InvalidName { field: "team", .. })
            );
            prop_assert!(rejected, "{value:?} should have been rejected");
        }
    }

    // Under the `embeddings` feature `build_store` would download the model; scope
    // this offline-deterministic assertion to the default lexical build.
    #[cfg(not(feature = "embeddings"))]
    #[tokio::test]
    async fn build_store_ignores_an_unrelated_bad_profile() {
        // A hand-built config (bypassing load validation) with a VALID primary and a
        // malformed additional team: building the PRIMARY's store must succeed,
        // because build_store validates only the bound profile plus shared settings.
        let mut cfg = Config::from_toml_str(&valid_toml()).expect("primary valid");
        cfg.teams = vec![TeamProfile {
            name: "clientx".to_owned(),
            orgs: vec!["github.com/clientx".to_owned()],
            catch_all: false,
            bucket: "cx".to_owned(),
            access_key_id: "AK".to_owned(),
            secret: "s".to_owned(),
            team_key_hex: "00".to_owned(), // too short — whole-config validate would reject
            author_seed_hex: VALID_SEED.to_owned(),
            founder_ss58: None,
            founder_pq_fingerprint: None,
            storage: StorageBackend::S3,
            local_root: None,
        }];
        assert!(
            cfg.primary_profile().build_store(&cfg).await.is_ok(),
            "the bound profile builds even when an unrelated profile is malformed"
        );
        assert!(
            matches!(cfg.validate(), Err(ConfigError::InvalidKey { .. })),
            "whole-config validate still catches the malformed profile at load time"
        );
    }

    #[test]
    fn require_s3_refuses_a_local_profile_and_names_the_verb_and_upgrade() {
        let mut profile = TeamProfile::default();
        profile.name = "acme".to_owned();
        profile.storage = StorageBackend::Local;

        let err = super::require_s3(&profile, "join").expect_err("a local profile must be refused");
        let message = err.to_string();
        assert!(
            message.contains("team mode needs a Hippius bucket"),
            "the refusal must name why: {message}"
        );
        assert!(
            message.contains("hippius-mem upgrade --bucket <name> --access-key-id <id>"),
            "the refusal must point at the exact upgrade command: {message}"
        );
        assert!(
            message.contains("join") && message.contains("acme"),
            "the refusal must name the verb and the profile: {message}"
        );
    }

    #[test]
    fn require_s3_allows_an_s3_profile() {
        let mut profile = TeamProfile::default();
        profile.name = "acme".to_owned();
        profile.storage = StorageBackend::S3;

        assert!(
            super::require_s3(&profile, "join").is_ok(),
            "an S3 profile must not be refused"
        );
    }

    /// `valid_toml()` with the S3 credential fields (`bucket`, `access_key_id`,
    /// `secret`) stripped out — the shape a `storage = "local"` profile takes,
    /// since a local trial vault has no gateway to hold credentials for.
    fn valid_toml_without_credentials() -> String {
        valid_toml()
            .replace("bucket = \"memories\"\n", "")
            .replace("access_key_id = \"AKID\"\n", "")
            .replace(&format!("secret = \"{SECRET}\"\n"), "")
    }

    #[test]
    fn storage_defaults_to_s3_when_absent() {
        // A minimal profile TOML with no `storage` key: absent means S3, so
        // every config written before this field existed is untouched.
        let cfg = Config::from_toml_str(&valid_toml()).expect("valid config parses");
        assert_eq!(
            cfg.primary_profile().storage,
            StorageBackend::S3,
            "an absent storage key must default to S3"
        );
    }

    #[test]
    fn local_profile_needs_no_bucket_or_credentials() {
        // storage = "local" with bucket/access_key_id/secret all empty: a local
        // trial vault has no gateway, so validation must not demand credentials
        // for one.
        let toml = format!("storage = \"local\"\n{}", valid_toml_without_credentials());
        let cfg = Config::from_toml_str(&toml)
            .expect("empty credentials must validate under storage = \"local\"");
        assert_eq!(cfg.storage, StorageBackend::Local);

        // The SAME empty fields with storage = "s3" (the default): today's
        // MissingField errors still fire — local mode does not silently relax
        // validation for an s3 profile.
        let err = Config::from_toml_str(&valid_toml_without_credentials())
            .expect_err("empty bucket must still be rejected when storage = \"s3\"");
        assert!(
            matches!(err, ConfigError::MissingField { field } if field == "bucket"),
            "expected MissingField(bucket), got {err:?}"
        );
    }

    #[test]
    fn local_profile_rejects_bucket_values() {
        // storage = "local" AND a non-empty bucket: a contradiction that must
        // be refused with a typed error naming the field, never silently
        // ignored.
        let toml = format!("storage = \"local\"\n{}", valid_toml());
        let err = Config::from_toml_str(&toml)
            .expect_err("a local profile with a bucket set must be rejected");
        assert!(
            matches!(
                err,
                ConfigError::LocalStorageWithS3Field { field: "bucket" }
            ),
            "expected LocalStorageWithS3Field(bucket), got {err:?}"
        );
    }

    // The two tests above pin the S3-credential validation rule on the PRIMARY
    // (flat-config) profile. `TeamProfile::validate` runs the identical rule for
    // a `[[teams]]` profile (both share it via `validate_storage_credentials`);
    // these characterize that side too, so the shared path is pinned from both
    // callers, not just one.
    #[test]
    fn additional_profile_local_storage_needs_no_credentials() {
        let block = format!(
            "\n[[teams]]\n\
             name = \"clientx\"\n\
             orgs = [\"github.com/clientx\"]\n\
             storage = \"local\"\n\
             team_key_hex = \"{VALID_KEY}\"\n\
             author_seed_hex = \"{VALID_SEED}\"\n"
        );
        let toml = format!("{}{block}", valid_toml());
        let cfg = Config::from_toml_str(&toml).expect(
            "empty credentials must validate under a [[teams]] profile with storage = \"local\"",
        );
        assert_eq!(cfg.teams[0].storage, StorageBackend::Local);
    }

    #[test]
    fn additional_profile_local_storage_rejects_bucket_values() {
        let block = format!(
            "\n[[teams]]\n\
             name = \"clientx\"\n\
             orgs = [\"github.com/clientx\"]\n\
             storage = \"local\"\n\
             bucket = \"clientx-mem\"\n\
             team_key_hex = \"{VALID_KEY}\"\n\
             author_seed_hex = \"{VALID_SEED}\"\n"
        );
        let toml = format!("{}{block}", valid_toml());
        let err = Config::from_toml_str(&toml).expect_err(
            "a [[teams]] profile with storage = \"local\" and a bucket set must be rejected",
        );
        assert!(
            matches!(
                err,
                ConfigError::LocalStorageWithS3Field { field: "bucket" }
            ),
            "expected LocalStorageWithS3Field(bucket), got {err:?}"
        );
    }

    // Under the `embeddings` feature `build_store` would download the model; scope
    // this offline-deterministic assertion to the default lexical build, matching
    // `build_store_ignores_an_unrelated_bad_profile` above.
    #[cfg(not(feature = "embeddings"))]
    #[tokio::test]
    async fn build_store_uses_fs_backend_for_local_profiles() {
        let dir = tempfile::tempdir().expect("tempdir");
        let toml = format!(
            "storage = \"local\"\nlocal_root = '{}'\n{}",
            dir.path().display(),
            valid_toml_without_credentials()
        );
        let cfg = Config::from_toml_str(&toml).expect("local profile with a root parses");

        let store = cfg
            .build_store()
            .await
            .expect("a local profile with local_root must build a store");

        let id = store
            .remember(RememberInput {
                note_type: NoteType::Convention,
                repo: RepoScope::Repo("vault".to_owned()),
                tags: std::collections::BTreeSet::new(),
                summary: "local trial vault round-trips".to_owned(),
                body: "written to disk, not to a bucket".to_owned(),
                force: true,
            })
            .await
            .expect("remember must succeed against the local backend");
        let note = store
            .get(id)
            .await
            .expect("get must succeed against the local backend");
        assert_eq!(note.body, "written to disk, not to a bucket");

        // The round trip must have landed real files under `local_root`, not an
        // in-memory fake: a fresh FsBlobStore over the SAME directory sees them.
        let fs = FsBlobStore::new(dir.path().to_path_buf());
        let keys = fs.list("").await.expect("list must succeed");
        assert!(
            !keys.is_empty(),
            "remember/get must have written objects under local_root"
        );
    }

    /// The team namespace the live `build_store` round trip below owns.
    ///
    /// Fixed rather than per-run unique, matching
    /// `hippius-mem-core/tests/integration/blob_contract.rs`: the run clears this prefix
    /// before AND after, so a crashed run cannot leave state that poisons the
    /// next one, and a shared bucket does not accumulate one abandoned prefix
    /// per run.
    const LIVE_TEAM: &str = "hippius-mem-buildstore-live";

    /// The live endpoint coordinates, read from the same environment contract
    /// `hippius-mem-core/tests/integration/blob_contract.rs` and `tests/integration/upgrade_cli.rs` use,
    /// so one `MinIO` job configures every live suite. The endpoint and the
    /// bucket have no default: a wrong guess would write into, and clear a team
    /// prefix of, a server or bucket the operator did not set up for this test.
    struct LiveS3 {
        endpoint: String,
        bucket: String,
        access_key_id: String,
        secret: String,
        region: String,
    }

    impl LiveS3 {
        fn from_env() -> Self {
            Self {
                endpoint: std::env::var("HIPPIUS_MEM_TEST_S3_ENDPOINT").expect(
                    "set HIPPIUS_MEM_TEST_S3_ENDPOINT to the throwaway S3 endpoint for live tests",
                ),
                bucket: std::env::var("HIPPIUS_MEM_TEST_BUCKET").expect(
                    "set HIPPIUS_MEM_TEST_BUCKET to a bucket that already exists on the endpoint",
                ),
                access_key_id: std::env::var("HIPPIUS_MEM_TEST_ACCESS_KEY_ID")
                    .unwrap_or_else(|_| "test".to_owned()),
                secret: std::env::var("HIPPIUS_MEM_TEST_SECRET")
                    .unwrap_or_else(|_| "testtest1".to_owned()),
                region: std::env::var("HIPPIUS_MEM_TEST_S3_REGION")
                    .unwrap_or_else(|_| "us-east-1".to_owned()),
            }
        }

        /// A raw [`hippius_mem_core::S3BlobStore`] over the same bucket, used
        /// only to seed the fixture and to clean up — never as the store under
        /// test, which must come from [`Config::build_store`] itself.
        fn raw_bucket(&self) -> hippius_mem_core::S3BlobStore {
            hippius_mem_core::S3BlobStore::new(
                self.endpoint.clone(),
                self.bucket.clone(),
                self.access_key_id.clone(),
                self.secret.clone(),
                self.region.clone(),
            )
        }
    }

    /// Remove every object under `team`'s prefix, so the round trip neither
    /// inherits a previous run's objects nor leaves its own behind.
    async fn clear_live_team(bucket: &dyn BlobStore, team: &str) {
        for key in bucket
            .list(&format!("{team}/"))
            .await
            .unwrap_or_else(|_| Vec::new())
        {
            let _ = bucket.delete(&key).await;
        }
    }

    /// Remove the LOCAL directories `build_store`'s S3 branch creates for
    /// `team`: the encrypted blob cache and the head-watermark state file.
    ///
    /// Located by calling the very functions the production wiring calls, so
    /// this deletes exactly what the wiring created rather than a hand-copied
    /// path that could drift. Both are per-team subdirectories, so neither
    /// removal can reach another team's state. Best-effort: an absent directory
    /// is the normal first-run case, not a failure.
    ///
    /// # Panics
    ///
    /// Panics unless `HIPPIUS_MEM_CACHE_DIR` and `HIPPIUS_MEM_STATE_DIR` both name
    /// a directory. Without them the two paths resolve under the developer's real
    /// `$HOME`, and this test would delete local state a real profile of the same
    /// team name owns. These tests cannot set the variables themselves: the
    /// environment is process-wide and other tests in this binary read it.
    fn clear_live_team_local_state(team: &str) {
        for var in ["HIPPIUS_MEM_CACHE_DIR", "HIPPIUS_MEM_STATE_DIR"] {
            let dir = std::env::var_os(var).unwrap_or_default();
            assert!(
                !dir.is_empty() && !dir.eq_ignore_ascii_case("off"),
                "set {var} to a throwaway directory before running the live tests"
            );
        }
        if let Some(cache) = super::blob_cache_dir(team) {
            let _ = std::fs::remove_dir_all(cache);
        }
        if let Some(marks) = super::head_watermarks_path(team)
            && let Some(dir) = marks.parent()
        {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// Live round trip through the PRODUCTION store wiring — the
    /// [`StorageBackend::S3`] branch of [`TeamProfile::build_store`] — against a
    /// real bucket.
    ///
    /// Every other end-to-end test rebuilds an *equivalent* store by hand
    /// (`build_live_store` in `tests/integration/upgrade_cli.rs` and `tests/integration/report_cli.rs`)
    /// because `Config`/`TeamProfile` are private to this binary crate, so a
    /// divergence between `build_store` and that hand-wiring was invisible to
    /// the suite. This test is in-crate precisely so it can call the real thing.
    ///
    /// What the round trip covers, beyond "a note comes back":
    ///
    /// - The **pinned founder** is load-bearing here, not incidental. The bucket
    ///   is seeded with an attacker-founded genesis (version-0) manifest naming
    ///   only the attacker as a member — the takeover shape
    ///   `pinned_founder_survives_genesis_overwrite` pins at the core layer.
    ///   With the pin `build_store` wires, that manifest is ignored and the
    ///   team reads open, so this author's ops survive the membership filter.
    ///   Without it, trust-on-genesis elects the attacker and `sync` filters
    ///   this author's ops away, so the note never reaches the reader's index.
    ///   A round trip over an empty bucket would pass either way and would not
    ///   be testing the wiring at all.
    /// - The **`CachingBlobStore` wrap** the S3 branch adds (keyed by a
    ///   team-key-derived cache key) sits under both stores.
    /// - The **signed head publish** every write performs, asserted by the
    ///   `_heads/` object landing in the bucket. That wiring and the
    ///   `with_head_watermarks` attachment beside it are recent; the marks
    ///   themselves are only read by `reconcile`, so this exercises the publish
    ///   path without asserting on regression reporting.
    ///
    /// The note is read back through a SECOND `build_store` call, so it must
    /// come from the bucket via `sync` rather than from the writer's own index.
    ///
    /// `semantic_embeddings = false` keeps the store lexical in an
    /// `--features embeddings` build too, so this test never triggers a model
    /// download regardless of how it is invoked.
    #[tokio::test]
    #[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
    async fn build_store_round_trips_a_note_through_a_live_s3_bucket() {
        use std::collections::BTreeSet;

        use hippius_mem_core::{Sr25519Signer, TeamManifest, publish_manifest};

        let live = LiveS3::from_env();
        let bucket = live.raw_bucket();

        clear_live_team(&bucket, LIVE_TEAM).await;
        clear_live_team_local_state(LIVE_TEAM);

        let toml = format!(
            "s3_endpoint = \"{endpoint}\"\n\
             s3_region = \"{region}\"\n\
             bucket = \"{bucket_name}\"\n\
             access_key_id = \"{access_key_id}\"\n\
             secret = \"{secret}\"\n\
             team = \"{LIVE_TEAM}\"\n\
             team_key_hex = \"{VALID_KEY}\"\n\
             author_seed_hex = \"{VALID_SEED}\"\n\
             semantic_embeddings = false\n",
            endpoint = live.endpoint,
            region = live.region,
            bucket_name = live.bucket,
            access_key_id = live.access_key_id,
            secret = live.secret,
        );
        let mut cfg = Config::from_toml_str(&toml).expect("the live s3 profile parses");

        // Pin THIS author as the founder. Derived from the configured seed
        // rather than written as a literal, so the pin cannot drift from the
        // identity that actually signs the ops.
        let author = cfg
            .primary_profile()
            .signer()
            .expect("the configured seed yields an author identity")
            .author_ss58();
        cfg.founder_ss58 = Some(author.as_str().to_owned());

        // The seizure attempt: a genesis manifest signed by someone else, whose
        // member set excludes this author.
        let attacker =
            Sr25519Signer::from_seed_with_prefix(&[9_u8; 32], super::HIPPIUS_SS58_PREFIX)
                .expect("the attacker seed yields an identity");
        let seized =
            TeamManifest::create_signed(&attacker, LIVE_TEAM.to_owned(), BTreeSet::new(), 0);
        assert_ne!(
            seized.founder, author,
            "the fixture is only meaningful if the attacker is a different identity"
        );
        publish_manifest(&bucket, &seized)
            .await
            .expect("the attacker's genesis manifest publishes");

        let writer = cfg
            .build_store()
            .await
            .expect("the s3 profile must build a store against the live endpoint");
        let id = writer
            .remember(RememberInput {
                note_type: NoteType::Convention,
                repo: RepoScope::Repo("build-store-live".to_owned()),
                tags: BTreeSet::new(),
                summary: "build_store round-trips through a live bucket".to_owned(),
                body: "sealed by the production S3 wiring, not a hand-built store".to_owned(),
                force: true,
            })
            .await
            .expect("remember must succeed against the live bucket");

        let published_heads: Vec<String> = bucket
            .list(&format!("{LIVE_TEAM}/_heads/"))
            .await
            .expect("listing the published heads must succeed");
        assert!(
            !published_heads.is_empty(),
            "the write must have published this author's signed head pointer"
        );

        // A SECOND store from the same profile: its index starts empty, so the
        // note can only arrive through `sync` reading the bucket.
        let reader = cfg
            .build_store()
            .await
            .expect("a second store must build from the same profile");
        reader
            .sync()
            .await
            .expect("sync must read the live bucket back");
        let note = reader
            .get(id)
            .await
            .expect("the note must survive the round trip through the live bucket");
        assert_eq!(
            note.body,
            "sealed by the production S3 wiring, not a hand-built store"
        );

        clear_live_team(&bucket, LIVE_TEAM).await;
        clear_live_team_local_state(LIVE_TEAM);
    }

    /// The team namespace the live two-endpoint test below owns, cleared before
    /// and after like [`LIVE_TEAM`].
    const LIVE_ALIAS_TEAM: &str = "hippius-mem-tipalias-live";

    /// Two live sessions under one seed reach one bucket through two spellings
    /// of its endpoint URL and write in turn, through the production wiring.
    /// Every acknowledged write must reach a fresh reader, and no chain may
    /// fork.
    ///
    /// Regression test: the writer tip file was named after the endpoint URL,
    /// so each session read its own stale tip and the author's chain forked
    /// from the second round on, dropping acknowledged writes.
    #[tokio::test]
    #[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
    async fn one_bucket_through_two_endpoint_spellings_keeps_every_write() -> anyhow::Result<()> {
        use std::collections::BTreeSet;

        let live = LiveS3::from_env();
        let bucket = live.raw_bucket();
        clear_live_team(&bucket, LIVE_ALIAS_TEAM).await;
        clear_live_team_local_state(LIVE_ALIAS_TEAM);

        let config_via = |endpoint: &str| {
            Config::from_toml_str(&format!(
                "s3_endpoint = \"{endpoint}\"\n\
                 s3_region = \"{region}\"\n\
                 bucket = \"{bucket_name}\"\n\
                 access_key_id = \"{access_key_id}\"\n\
                 secret = \"{secret}\"\n\
                 team = \"{LIVE_ALIAS_TEAM}\"\n\
                 team_key_hex = \"{VALID_KEY}\"\n\
                 author_seed_hex = \"{VALID_SEED}\"\n\
                 semantic_embeddings = false\n",
                region = live.region,
                bucket_name = live.bucket,
                access_key_id = live.access_key_id,
                secret = live.secret,
            ))
        };
        let plain = config_via(&live.endpoint)?;
        let slashed = config_via(&format!("{}/", live.endpoint))?;
        let first = plain.build_store().await?;
        let second = slashed.build_store().await?;

        let mut ids = Vec::new();
        for round in 0..3 {
            for (session, store) in [("first", &first), ("second", &second)] {
                let id = store
                    .remember(RememberInput {
                        note_type: NoteType::Reference,
                        repo: RepoScope::Global,
                        tags: BTreeSet::new(),
                        summary: format!(
                            "two endpoint spellings, {session} session, round {round}"
                        ),
                        body: "body".to_owned(),
                        force: true,
                    })
                    .await?;
                ids.push(id);
            }
        }

        let reader = plain.build_store().await?;
        reader.sync().await?;
        let mut missing = Vec::new();
        for id in &ids {
            if reader.get(*id).await.is_err() {
                missing.push(*id);
            }
        }
        let report = reader.reconcile().await?;

        clear_live_team(&bucket, LIVE_ALIAS_TEAM).await;
        clear_live_team_local_state(LIVE_ALIAS_TEAM);

        assert!(missing.is_empty(), "acknowledged writes lost: {missing:?}");
        assert!(
            report.quarantined_authors.is_empty(),
            "the author's chain forked: {:?}",
            report.quarantined_authors
        );
        Ok(())
    }

    #[test]
    fn team_profile_debug_redacts_secrets() {
        let toml = format!(
            "{}{}",
            valid_toml(),
            team_block("clientx", "orgs = [\"github.com/clientx\"]\n")
        );
        let cfg = Config::from_toml_str(&toml).expect("valid config parses");
        let rendered = format!("{:?}", cfg.teams[0]);
        assert!(
            !rendered.contains(SECRET),
            "profile Debug leaked the secret: {rendered}"
        );
        assert!(
            !rendered.contains(VALID_KEY),
            "profile Debug leaked the team key: {rendered}"
        );
        assert!(
            rendered.contains("redacted"),
            "profile Debug did not mark redaction: {rendered}"
        );
    }

    // `upgrade` must refuse to migrate a local trial vault ANY live `serve`
    // session — writer or read-only — is still bound to, and a second `serve`
    // must degrade to read-only rather than silently interleaving writes with
    // the first. These pin the two advisory-lock primitives both sides share:
    // the exclusive WRITER lock (the pre-split `.lock` file) and the shared
    // LIVENESS lock (`.live.lock`).

    /// A `storage = "local"` profile rooted at `root`, the shape every lock
    /// test here binds.
    fn local_vault_profile(root: &std::path::Path) -> TeamProfile {
        let mut profile = TeamProfile::default();
        profile.name = "trial".to_owned();
        profile.storage = StorageBackend::Local;
        profile.local_root = Some(root.to_path_buf());
        profile
    }

    /// Unwrap an attempt that must have acquired, failing the test with the
    /// actual variant otherwise.
    fn must_acquire(
        attempt: Result<VaultLockAttempt, ConfigError>,
        what: &str,
    ) -> anyhow::Result<super::VaultLock> {
        match attempt? {
            VaultLockAttempt::Acquired(lock) => Ok(lock),
            VaultLockAttempt::Held => {
                anyhow::bail!("{what}: a free lock must not report itself already held")
            }
            VaultLockAttempt::NotLocal => {
                anyhow::bail!("{what}: a storage = \"local\" profile must not report NotLocal")
            }
        }
    }

    #[test]
    fn vault_locks_are_noops_for_an_s3_profile() {
        let mut profile = TeamProfile::default();
        profile.name = "acme".to_owned();
        profile.storage = StorageBackend::S3;
        assert!(
            matches!(
                profile.try_lock_vault_writer(),
                Ok(VaultLockAttempt::NotLocal)
            ),
            "an S3 profile has no local vault whose writer lock could be taken"
        );
        assert!(
            matches!(
                profile.try_lock_vault_liveness_shared(),
                Ok(VaultLockAttempt::NotLocal)
            ),
            "an S3 profile has no local vault whose liveness lock could be shared"
        );
        assert!(
            matches!(
                profile.try_lock_vault_liveness_exclusive(),
                Ok(VaultLockAttempt::NotLocal)
            ),
            "an S3 profile has no local vault whose liveness lock could be probed"
        );
    }

    #[test]
    fn vault_writer_lock_refuses_a_second_holder_then_frees_on_drop() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let profile = local_vault_profile(dir.path());

        let held = must_acquire(profile.try_lock_vault_writer(), "first writer take")?;

        assert!(
            matches!(profile.try_lock_vault_writer()?, VaultLockAttempt::Held),
            "a concurrent attempt on the same vault must see the writer lock already held, not \
             error or silently succeed"
        );

        drop(held);

        // EVENTUALLY free, not instantly: a concurrent test thread spawning
        // a child can transiently duplicate this process's open fds — the
        // lock fd included — and an flock survives until every duplicate
        // closes (the child's exec). Platform-specific: the window always
        // exists on Linux (glibc posix_spawn = clone+exec; O_CLOEXEC closes
        // only at the exec), while on macOS the kernel's posix_spawn never
        // materializes O_CLOEXEC fds in the child, so only fork+exec
        // fallback spawn shapes open it. The bounded retry keeps the
        // frees-on-drop property honest without asserting an instant release
        // the OS never promised; the full note lives in `main.rs`'s
        // `a_second_bind_over_the_same_local_vault_boots_read_only`.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let reacquired = loop {
            match profile.try_lock_vault_writer()? {
                VaultLockAttempt::Acquired(lock) => break Some(lock),
                _ if std::time::Instant::now() >= deadline => break None,
                _ => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        };
        assert!(
            reacquired.is_some(),
            "the writer lock must be free again once the holder is dropped (including on a \
             crash: the OS reclaims an flock once no duplicated fd still holds it)"
        );
        Ok(())
    }

    /// The N-reader property and the `upgrade` probe in one: any number of
    /// sessions share the liveness lock, and while even ONE of them lives the
    /// exclusive probe (`upgrade`'s "is anything bound to this vault?") fails.
    #[test]
    fn vault_liveness_lock_is_shared_across_sessions_and_defeats_an_exclusive_probe()
    -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let profile = local_vault_profile(dir.path());

        let first = must_acquire(
            profile.try_lock_vault_liveness_shared(),
            "first shared take",
        )?;
        let second = must_acquire(
            profile.try_lock_vault_liveness_shared(),
            "second shared take (readers must coexist)",
        )?;

        assert!(
            matches!(
                profile.try_lock_vault_liveness_exclusive()?,
                VaultLockAttempt::Held
            ),
            "the exclusive liveness probe must fail while any shared holder lives"
        );

        drop(first);
        assert!(
            matches!(
                profile.try_lock_vault_liveness_exclusive()?,
                VaultLockAttempt::Held
            ),
            "one remaining shared holder must still defeat the exclusive probe"
        );

        drop(second);
        let probe = must_acquire(
            profile.try_lock_vault_liveness_exclusive(),
            "exclusive probe over a vault with no live session",
        )?;

        // And the reverse exclusion: while `upgrade` holds the liveness lock
        // exclusively, a new session's shared take must refuse — no session
        // may bind a vault mid-migration.
        assert!(
            matches!(
                profile.try_lock_vault_liveness_shared()?,
                VaultLockAttempt::Held
            ),
            "a shared take must refuse while the exclusive probe holds the lock"
        );
        drop(probe);
        Ok(())
    }

    /// Locks are per-vault: two profiles over DIFFERENT roots must never
    /// contend, or one team's live session would freeze every other trial
    /// vault on the machine.
    #[test]
    fn vault_locks_do_not_contend_across_different_vault_roots() -> anyhow::Result<()> {
        let dir_a = tempfile::tempdir()?;
        let dir_b = tempfile::tempdir()?;
        let profile_a = local_vault_profile(dir_a.path());
        let profile_b = local_vault_profile(dir_b.path());

        let _writer_a = must_acquire(profile_a.try_lock_vault_writer(), "vault A writer")?;
        let _liveness_a = must_acquire(
            profile_a.try_lock_vault_liveness_shared(),
            "vault A liveness",
        )?;

        assert!(
            matches!(
                profile_b.try_lock_vault_writer()?,
                VaultLockAttempt::Acquired(_)
            ),
            "vault B's writer lock must be free while vault A's is held"
        );
        assert!(
            matches!(
                profile_b.try_lock_vault_liveness_exclusive()?,
                VaultLockAttempt::Acquired(_)
            ),
            "vault B's liveness probe must succeed while vault A has a live session"
        );
        Ok(())
    }

    /// `Config`/`TeamProfile` must round-trip through `Serialize` (not just
    /// `Deserialize`) so `upgrade` can rewrite an EXISTING config by mutating
    /// only the storage fields, instead of hand-listing a fixed subset that
    /// silently drops every other field (`max_epoch`, `semantic_embeddings`,
    /// `relevance_floor`, `s3_region`, `chain_ws_url`, `orgs`, `catch_all`,
    /// `teams`, ...).
    #[test]
    fn config_round_trips_every_field_through_serialize_then_deserialize() -> anyhow::Result<()> {
        let toml = format!(
            "{}\nmax_epoch = 2\nsemantic_embeddings = false\nrelevance_floor = 0.4\n\
             s3_region = \"custom-region\"\nchain_ws_url = \"wss://chain.example\"\n\
             orgs = [\"github.com/acme\"]\n{}",
            valid_toml(),
            team_block("clientx", "orgs = [\"github.com/clientx\"]\n")
        );
        let cfg = Config::from_toml_str(&toml)?;

        let rewritten = toml::to_string(&cfg)?;
        let reloaded = Config::from_toml_str(&rewritten)?;

        assert_eq!(reloaded.max_epoch, 2);
        assert!(!reloaded.semantic_embeddings);
        assert_eq!(reloaded.relevance_floor, Some(0.4));
        assert_eq!(reloaded.s3_region, "custom-region");
        assert_eq!(
            reloaded.chain_ws_url.as_deref(),
            Some("wss://chain.example")
        );
        assert_eq!(reloaded.orgs, vec!["github.com/acme".to_owned()]);
        assert_eq!(
            reloaded.teams.len(),
            1,
            "the [[teams]] profile must survive"
        );
        assert_eq!(reloaded.teams[0].name, "clientx");
        Ok(())
    }

    #[test]
    fn io_error_display_includes_underlying_cause() {
        let err = ConfigError::from(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "permission denied on hippius-mem.toml",
        ));
        assert!(
            err.to_string()
                .contains("permission denied on hippius-mem.toml"),
            "ConfigError::Io must render the underlying io::Error: {err}"
        );
    }

    #[test]
    fn resolve_user_home_falls_back_to_userprofile_on_windows_only() {
        use std::ffi::OsStr;
        use std::path::PathBuf;

        assert_eq!(
            super::resolve_user_home(
                Some(OsStr::new("/home/alice")),
                Some(OsStr::new("C:\\Users\\alice")),
                false
            ),
            Some(PathBuf::from("/home/alice"))
        );
        assert_eq!(
            super::resolve_user_home(None, Some(OsStr::new("C:\\Users\\alice")), false),
            None
        );
        assert_eq!(
            super::resolve_user_home(None, Some(OsStr::new("C:\\Users\\alice")), true),
            Some(PathBuf::from("C:\\Users\\alice"))
        );
        assert_eq!(
            super::resolve_user_home(
                Some(OsStr::new("")),
                Some(OsStr::new("C:\\Users\\alice")),
                true
            ),
            Some(PathBuf::from("C:\\Users\\alice"))
        );
        assert_eq!(
            super::resolve_user_home(Some(OsStr::new("")), Some(OsStr::new("")), true),
            None
        );
    }

    #[test]
    fn single_quoted_windows_local_root_parses_with_backslashes_intact() -> anyhow::Result<()> {
        use std::path::PathBuf;

        let toml = format!(
            "storage = \"local\"\nlocal_root = 'C:\\Users\\alice\\AppData\\Local\\vault'\n{}",
            valid_toml_without_credentials()
        );
        let cfg = Config::from_toml_str(&toml)?;
        assert_eq!(
            cfg.local_root,
            Some(PathBuf::from("C:\\Users\\alice\\AppData\\Local\\vault"))
        );
        Ok(())
    }
}
