//! The `quickstart` subcommand: a zero-decision solo trial vault.
//!
//! Refuses first if a storage-related `HIPPIUS_MEM_*` env var is set that
//! would collide with the config about to be written (see
//! [`refuse_conflicting_env_vars`]) — the wired MCP server loads via
//! `Config::from_env_and_file`, which overlays such env vars on top of the
//! file, and a conflict there would turn a valid local trial into a hard
//! error the instant the server actually starts. Then writes a fresh, flat,
//! single-profile `storage = "local"` config (no bucket, no S3 credentials —
//! [`hippius_mem_core::FsBlobStore`] lands notes on this machine's own disk)
//! whose `local_root` field PINS the resolved vault directory (see
//! [`resolve_default_trial_root`]) — so `upgrade`/`serve` always resolve to
//! this exact path later, regardless of what `XDG_DATA_HOME`/`HOME` are set
//! to when THEY run. Proves the encryption boundary holds against it via the
//! existing `doctor` probe, then — unless `--no-wire` — wires Claude Code
//! exactly the way `install`/`init` already do. `team_key_hex` and
//! `author_seed_hex` are both generated locally via the OS CSPRNG (the `join
//! --bundle` convention: a trial vault has no founder to mint the team key
//! elsewhere, so it is generated exactly like the signing seed). An existing
//! config is a refusal with guidance, never rewritten — the same join-bundle
//! conflict convention.
//!
//! Trial mode is solo-only: `invite`/`join` refuse on a `storage = "local"`
//! profile (a separate concern from this module). `hippius-mem upgrade`
//! flips a trial profile to `storage = "s3"` after copying its objects into
//! a real bucket. Because `Op.team`, `HeadPointer`, and `SealedRecord` AAD
//! bind the `team` name cryptographically, `upgrade` cannot rename `team` on
//! already-signed ops without re-signing — `--team` on `quickstart` sets the
//! permanent namespace for the vault's lifetime.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail};
use zeroize::Zeroizing;

use crate::cli::{is_help_flag, print_help, scrub_flag_value, split_flag_value};
use crate::config::{Config, StorageBackend, TeamProfile};
use crate::config_write::AddedProfile;
use crate::join_bundle::{
    generate_seed_hex, open_private_new, pin_private_permissions, resolve_target_path,
};

/// Default team/namespace name for a fresh trial: no decision required.
const DEFAULT_TEAM: &str = "trial";

/// Help text printed by `hippius-mem quickstart --help`.
const USAGE: &str = "\
hippius-mem quickstart — zero-decision solo local trial vault

Usage:
  hippius-mem quickstart [--team <name>] [--no-wire]

Options:
  --team <name>   Namespace for this vault's notes (default: trial). Sets the
                  permanent namespace — signed ops and ciphertext AAD bind `team`,
                  so pass `--team <your-name>` now if you plan to upgrade this
                  vault to a shared Hippius bucket later
  --no-wire       Skip automatic coding-agent / repo-hook provisioning
  -h, --help      Print this help message
";

/// Storage-related `HIPPIUS_MEM_*` env vars that would collide with the
/// `storage = "local"` config quickstart is about to write — see
/// [`refuse_conflicting_env_vars`].
const CONFLICTING_STORAGE_ENV_VARS: &[&str] = &[
    "HIPPIUS_MEM_STORAGE",
    "HIPPIUS_MEM_BUCKET",
    "HIPPIUS_MEM_ACCESS_KEY_ID",
    "HIPPIUS_MEM_SECRET",
];

/// Parsed `quickstart` arguments.
#[derive(Debug)]
struct Options {
    /// The namespace this trial's notes are scoped under (`--team <name>`);
    /// defaults to [`DEFAULT_TEAM`] so a first run needs no decision.
    team: String,
    /// Skip wiring Claude Code (`setup::install`/`setup::init`) — used by
    /// tests and by anyone driving hippius-mem outside Claude Code.
    no_wire: bool,
}

impl Options {
    /// Parse `[--team <name>] [--no-wire] [-h|--help]`.
    ///
    /// Returns `Ok(None)` when `-h` / `--help` was requested.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown flag or a `--team` with no value,
    /// BEFORE any file or network operation runs — the same loud-failure
    /// rule every other subcommand's argument parser follows.
    fn parse(args: &[String]) -> anyhow::Result<Option<Self>> {
        let mut team = DEFAULT_TEAM.to_owned();
        let mut no_wire = false;

        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if is_help_flag(arg) {
                return Ok(None);
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--team")? {
                if val.trim().is_empty() {
                    bail!("--team requires a non-empty value");
                }
                val.clone_into(&mut team);
                continue;
            }
            match arg.as_str() {
                "--no-wire" => no_wire = true,
                other => {
                    let flag = scrub_flag_value(other);
                    bail!(
                        "unknown quickstart argument `{flag}`; usage: quickstart [--team <name>] [--no-wire]"
                    );
                }
            }
        }

        Ok(Some(Self { team, no_wire }))
    }
}

/// Secret-free outcome of creating a fresh local trial vault.
pub(crate) struct TrialVaultSummary {
    /// Team namespace recorded in the config.
    pub(crate) team: String,
    /// Path to the newly written `0600` config file.
    pub(crate) config_path: PathBuf,
    /// Local filesystem directory storing the encrypted trial vault blobs.
    pub(crate) vault_root: PathBuf,
    /// Derived author SS58 identity for this machine.
    pub(crate) author_ss58: Option<String>,
}

/// Quiet core of `quickstart`: refuse conflicting env vars, create and probe a
/// fresh local trial vault config (rolling back on probe failure), and return
/// its secret-free summary without writing to stdout.
///
/// Shared by `quickstart::run`, `setup --solo`, and the dashboard's solo setup.
///
/// # Errors
///
/// Same failure modes as [`run`], excluding agent wiring.
pub(crate) async fn create_trial_vault(team: &str) -> anyhow::Result<TrialVaultSummary> {
    use hippius_mem_core::Signer as _;

    refuse_conflicting_env_vars()?;
    crate::config::validate_namespace(team, "team")?;
    let path = resolve_fresh_target_path()?;

    let vault_root = resolve_default_trial_root(team)?;
    let state_dir = crate::config::state_dir_for(team);
    // Held until this function returns, so no second quickstart for the same
    // vault can write between this run's check, probe and rollback.
    let _run_lock = lock_trial_run(&vault_root)?;
    refuse_stale_trial_state(&vault_root, state_dir.as_deref())?;
    let footprint = TrialFootprint::record(&vault_root, state_dir.as_deref())?;
    let (team_key_hex, author_seed_hex) = generate_trial_material()?;
    let body = render_trial_config(team, &team_key_hex, &author_seed_hex, &vault_root)?;
    let cfg = write_and_probe_trial(&path, &body, &footprint, || probe_fresh_trial(&path)).await?;

    let primary = cfg.primary_profile();
    let vault_root = primary
        .local_trial_root()
        .context("resolving the trial vault root failed")?;
    let author_ss58 = primary
        .signer()
        .ok()
        .map(|s| s.author_ss58().as_str().to_owned());

    Ok(TrialVaultSummary {
        team: team.to_owned(),
        config_path: path,
        vault_root,
        author_ss58,
    })
}

/// Run `quickstart`: write a zero-decision local trial vault config, probe
/// it, and (unless `--no-wire`) wire Claude Code.
///
/// # Errors
///
/// Returns an error if the arguments are malformed, a conflicting
/// storage-related `HIPPIUS_MEM_*` env var is set (see
/// [`refuse_conflicting_env_vars`]), a config already exists at the resolved
/// target path, the generated config fails to write or validate, the trial
/// store cannot be built, the doctor probe fails, or — when wiring runs —
/// `setup::install`/`setup::init` fails.
pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = Options::parse(args)? else {
        return print_help(USAGE);
    };
    let summary = create_trial_vault(&opts.team).await?;

    if !opts.no_wire {
        wire_claude_code()?;
    }

    print_next_steps(&summary.vault_root, &summary.team);
    Ok(())
}

/// Write `body` to `path` and run `probe`. When `probe` fails, roll back the
/// newly created config file and everything `footprint` says this run wrote
/// into the vault and state directories, so a failed first-run model
/// download leaves nothing that would refuse a retry.
///
/// A process that is killed mid-probe runs no rollback; its leftovers are
/// named file by file by [`refuse_stale_trial_state`] on the next attempt.
async fn write_and_probe_trial<T, F, Fut>(
    path: &Path,
    body: &str,
    footprint: &TrialFootprint,
    probe: F,
) -> anyhow::Result<T>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = anyhow::Result<T>>,
{
    write_trial_config(path, body)?;
    let trial = Config::from_toml_str(body)?;
    let added = AddedProfile::new(
        path,
        &trial.team,
        &trial.author_seed_hex,
        None,
        Zeroizing::new(body.to_owned()),
    );
    match probe().await {
        Ok(value) => Ok(value),
        Err(err) => {
            // Not a plain delete: a team joined while the probe ran is in this
            // file too.
            let config = added.roll_back();
            footprint.roll_back();
            Err(anyhow::anyhow!("{err:#}; {config}"))
        }
    }
}

/// Step 1: refuse before writing anything if a storage-related env var is
/// set that would collide with the `storage = "local"` config about to be
/// written.
///
/// Quickstart's own probe ([`probe_fresh_trial`]) validates the config FILE
/// only (`Config::from_toml_str` — no env overlay), but the wired MCP server
/// loads via `Config::from_env_and_file`, which overlays `HIPPIUS_MEM_*`
/// env vars on top of the file (env wins). A non-empty
/// `HIPPIUS_MEM_BUCKET`/`_ACCESS_KEY_ID`/`_SECRET` would turn this
/// `storage = "local"` config into a hard `LocalStorageWithS3Field`
/// validation error the moment the server actually starts — reporting
/// quickstart success for a config that cannot serve. Refusing up front
/// avoids that gap entirely.
///
/// # Errors
///
/// Returns an error naming every conflicting var that is set, with guidance
/// to unset them (or run `hippius-mem upgrade` directly if a bucket already
/// exists).
fn refuse_conflicting_env_vars() -> anyhow::Result<()> {
    refuse_conflicting_env_vars_with(|key| std::env::var(key).ok())
}

/// The testable core of [`refuse_conflicting_env_vars`]: env access goes
/// through an injected `lookup` (the same seam `Config::apply_overrides`
/// uses) so this is unit-tested deterministically, without mutating the
/// real process environment.
///
/// # Errors
///
/// Returns an error naming every `key` in [`CONFLICTING_STORAGE_ENV_VARS`]
/// for which `lookup` returns a non-blank value.
fn refuse_conflicting_env_vars_with(lookup: impl Fn(&str) -> Option<String>) -> anyhow::Result<()> {
    // Blank (set-but-empty) is not a real override: `Config::apply_overrides`
    // would set the field to an empty string, which `TeamProfile::validate`
    // still accepts for a local profile (`reject_present` also trims before
    // checking emptiness) — matching that tolerance here avoids a spurious
    // refusal.
    let set: Vec<&str> = CONFLICTING_STORAGE_ENV_VARS
        .iter()
        .copied()
        .filter(|key| lookup(key).is_some_and(|v| !v.trim().is_empty()))
        .collect();

    if set.is_empty() {
        return Ok(());
    }

    let them = if set.len() == 1 { "it" } else { "them" };
    bail!(
        "refusing to write a storage = \"local\" trial config: {vars} set in the environment. \
         hippius-mem overlays HIPPIUS_MEM_* environment variables on top of the config FILE at \
         serve time (env wins over the file), so this would turn a valid local trial into a \
         hard validation error the instant the MCP server actually starts — after quickstart \
         itself reported success. Unset {them} first; if you already have a Hippius bucket, run \
         `hippius-mem upgrade` directly (or hand-write a storage = \"s3\" config) instead of \
         quickstart.",
        vars = set.join(", "),
    );
}

/// Resolve the trial vault's default disk root for `team`, using
/// [`TeamProfile::local_trial_root`]'s own derivation (no `local_root`
/// override set) — the SAME path the written config's `local_root` field
/// then pins, so `upgrade`/`serve` resolve to this exact directory later
/// regardless of what `XDG_DATA_HOME`/`HOME` are set to when THEY run.
///
/// # Errors
///
/// Returns an error if no default root can be derived (see
/// [`TeamProfile::local_trial_root`]).
fn resolve_default_trial_root(team: &str) -> anyhow::Result<PathBuf> {
    let mut probe = TeamProfile::default();
    team.clone_into(&mut probe.name);
    probe.storage = StorageBackend::Local;
    probe
        .local_trial_root()
        .context("resolving the trial vault's default root failed")
}

/// Step 2: resolve the config target path, refusing if one already exists —
/// the join-bundle convention: a conflict refuses with guidance, it is
/// never rewritten.
///
/// # Errors
///
/// Returns an error if no config path can be resolved (see
/// [`resolve_target_path`]), or if a config already exists at the resolved
/// path.
fn resolve_fresh_target_path() -> anyhow::Result<PathBuf> {
    let path = resolve_target_path()?;
    refuse_if_exists(&path)?;
    Ok(path)
}

/// Refuse a config target that already exists, byte-untouched.
///
/// The existing file may hold the only copy of a team key, a founder's
/// signing seed or a recovery setup, so the refusal never suggests deleting
/// it: it points at a separate config file instead.
///
/// # Errors
///
/// Returns an error naming `path`, what it may hold, and how to start a
/// trial without touching it.
fn refuse_if_exists(path: &Path) -> anyhow::Result<()> {
    if path.symlink_metadata().is_ok() {
        bail!(
            "a config already exists at {path}. Do not delete it: it may hold the only copy of \
             a team key (`team_key_hex`) and this machine's signing seed (`author_seed_hex`), \
             without which notes it wrote cannot be read or its founder role used. Run \
             `hippius-mem doctor` to check it. To try a separate trial vault, point \
             HIPPIUS_MEM_CONFIG at a new file (HIPPIUS_MEM_CONFIG=<new file> hippius-mem \
             quickstart --team <new name>); to replace it, first copy it somewhere safe",
            path = path.display()
        );
    }
    Ok(())
}

/// Refuse to start a trial on top of an earlier vault's leftovers: a
/// non-empty vault directory, or vault-bound files in this machine's state
/// directory for the same team name.
///
/// A fresh trial generates a new team key and signing seed. Notes and op-log
/// entries left in the vault directory were sealed and signed by the old ones,
/// and the state directory holds the old vault's watermarks, confirmed roster,
/// labels and writer tips, all keyed by the team name only: reusing either
/// mixes two vaults' histories, and a watermark from the old vault can make
/// the new one look rolled back.
///
/// The state directory also holds this user's personal taste
/// (`personal-taste.json`), the only copy of their preferences and bound to no
/// vault, so it never causes a refusal and the message names the exact files
/// to move instead of the whole directory.
///
/// # Errors
///
/// When the vault directory is not empty, the state directory holds a
/// vault-bound file, or either cannot be read.
fn refuse_stale_trial_state(vault_root: &Path, state_dir: Option<&Path>) -> anyhow::Result<()> {
    if !entry_names(vault_root)?.is_empty() {
        bail!(
            "the trial vault directory {} is not empty: it belongs to an earlier vault named \
             the same. A new trial gets new keys and must not reuse it. Pick another \
             namespace (`hippius-mem quickstart --team <new name>`), or, if that earlier vault \
             is gone for good, move that vault directory aside first",
            vault_root.display()
        );
    }
    let Some(state_dir) = state_dir else {
        return Ok(());
    };
    let stale: Vec<String> = entry_names(state_dir)?
        .into_iter()
        .filter(|name| is_vault_bound_state_entry(name))
        .map(|name| state_dir.join(name).display().to_string())
        .collect();
    if !stale.is_empty() {
        bail!(
            "this machine's state for the team name holds files of an earlier vault named the \
             same: {}. A new trial gets new keys and must not reuse them. Pick another \
             namespace (`hippius-mem quickstart --team <new name>`), or, if that earlier vault \
             is gone for good, move exactly those files aside first. Keep the rest of {}: \
             personal-taste.json there is your personal taste, bound to no vault",
            stale.join(", "),
            state_dir.display()
        );
    }
    Ok(())
}

/// Whether an entry of a team's state directory belongs to one vault. Every
/// entry does except the personal taste file and its `.lock` sibling, so a
/// file this code does not know yet is treated as vault-bound.
fn is_vault_bound_state_entry(name: &OsStr) -> bool {
    let personal = hippius_mem_core::taste_personal::PERSONAL_TASTE_FILENAME;
    name != personal && name != format!("{personal}.lock").as_str()
}

/// Take the per-vault quickstart lock, `{vault_root}.quickstart.lock` next to
/// the vault directory (a team name holds no `.`, so it names no vault).
///
/// Two quickstarts for the same team name with different config files share
/// the vault and state directories. Without this lock, one run's rollback
/// after a failed probe would remove what the other run wrote, since both
/// count as "appeared after this run's check". The lock is never removed: a
/// lock file is only an inode to lock, and removing it would let a third run
/// lock a different inode.
///
/// # Errors
///
/// When another quickstart holds the lock, or the lock file cannot be opened.
fn lock_trial_run(vault_root: &Path) -> anyhow::Result<std::fs::File> {
    let mut name = vault_root.as_os_str().to_owned();
    name.push(".quickstart.lock");
    let lock_path = PathBuf::from(name);
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {} failed", parent.display()))?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("opening {} failed", lock_path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => bail!(
            "another `hippius-mem quickstart` for the vault {} is running; wait for it to \
             finish, or pick another namespace (`--team <new name>`)",
            vault_root.display()
        ),
        Err(std::fs::TryLockError::Error(err)) => {
            Err(err).with_context(|| format!("locking {} failed", lock_path.display()))
        }
    }
}

/// The names of `dir`'s entries; empty when `dir` does not exist.
///
/// # Errors
///
/// When `dir` exists and cannot be read.
fn entry_names(dir: &Path) -> anyhow::Result<BTreeSet<OsString>> {
    match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<_, _>>()
            .with_context(|| format!("reading {} failed", dir.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(err) => Err(err).with_context(|| format!("reading {} failed", dir.display())),
    }
}

/// What the vault and state directories held before a trial's first write,
/// so a failed probe can remove exactly what this run created. Only sound
/// while [`lock_trial_run`] is held: then no other quickstart writes there.
#[derive(Debug)]
struct TrialFootprint {
    vault_root: PathBuf,
    vault_existed: bool,
    state_dir: Option<PathBuf>,
    state_existed: bool,
    state_entries: BTreeSet<OsString>,
}

impl TrialFootprint {
    /// Record the two directories' state. [`refuse_stale_trial_state`] has
    /// already checked that the vault directory is empty, so everything in it
    /// after a failed probe was written by this run.
    ///
    /// # Errors
    ///
    /// When the state directory exists and cannot be read.
    fn record(vault_root: &Path, state_dir: Option<&Path>) -> anyhow::Result<Self> {
        let state_entries = match state_dir {
            Some(dir) => entry_names(dir)?,
            None => BTreeSet::new(),
        };
        Ok(Self {
            vault_root: vault_root.to_path_buf(),
            vault_existed: vault_root.symlink_metadata().is_ok(),
            state_dir: state_dir.map(Path::to_path_buf),
            state_existed: state_dir.is_some_and(|dir| dir.symlink_metadata().is_ok()),
            state_entries,
        })
    }

    /// Best-effort removal of what this run created: the vault directory's
    /// contents (and the directory, when it did not exist), and the new
    /// vault-bound entries of the state directory. Entries that existed before,
    /// and the personal taste file whenever it appeared, are kept.
    fn roll_back(&self) {
        if self.vault_existed {
            if let Ok(names) = entry_names(&self.vault_root) {
                for name in names {
                    remove_entry(&self.vault_root.join(name));
                }
            }
        } else {
            let _ = std::fs::remove_dir_all(&self.vault_root);
        }
        let Some(state_dir) = &self.state_dir else {
            return;
        };
        if let Ok(names) = entry_names(state_dir) {
            for name in names {
                if !self.state_entries.contains(&name) && is_vault_bound_state_entry(&name) {
                    remove_entry(&state_dir.join(name));
                }
            }
        }
        if !self.state_existed {
            // Only succeeds when nothing (such as personal taste) is left.
            let _ = std::fs::remove_dir(state_dir);
        }
    }
}

/// Remove a file, symlink or directory tree at `path`, ignoring failures.
fn remove_entry(path: &Path) {
    let is_dir = path
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_dir());
    let _ = if is_dir {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    };
}

/// Step 3: generate `(team_key_hex, author_seed_hex)` as two independent
/// CSPRNG draws via [`generate_seed_hex`] — the same mechanism `join
/// --bundle` uses for `author_seed_hex`. A trial vault has no founder to
/// mint the team key elsewhere, so it is generated locally exactly like the
/// signing seed.
///
/// # Errors
///
/// Returns an error if the OS CSPRNG is unavailable.
fn generate_trial_material() -> anyhow::Result<(Zeroizing<String>, Zeroizing<String>)> {
    let team_key_hex = generate_seed_hex()?;
    let author_seed_hex = generate_seed_hex()?;
    Ok((team_key_hex, author_seed_hex))
}

/// Serialization shape of the fresh trial config: the minimal fields a
/// `storage = "local"` primary profile needs. `bucket`/`access_key_id`/
/// `secret`/`s3_endpoint` are deliberately absent — `Config`'s
/// `#[serde(default)]` fills their defaults, which are exactly what
/// [`StorageBackend::Local`] validation requires (empty).
///
/// `local_root` IS written, unlike those absent fields: without it,
/// `upgrade`/`serve` re-derive the vault directory from
/// `TeamProfile::local_trial_root`'s `XDG_DATA_HOME`/`HOME` fallback, which
/// can resolve to a DIFFERENT directory than this process just wrote to if
/// those env vars differ at that later, possibly-different-environment call
/// site — silently pointing `upgrade` at an empty (or wrong) directory.
/// Pinning the RESOLVED path here makes it authoritative regardless of env.
#[derive(serde::Serialize)]
struct TrialDoc<'a> {
    team: &'a str,
    team_key_hex: &'a str,
    author_seed_hex: &'a str,
    storage: StorageBackend,
    local_root: &'a Path,
}

/// Step 4a: render the trial config document (pure — no I/O). Borrowing
/// `&str` avoids a second owned copy of the generated key material; `toml`
/// serialization escapes rather than string-templates, matching every other
/// config-writing site in this crate. `local_root` is the vault directory
/// already resolved by [`resolve_default_trial_root`] — see the module docs
/// on why this is persisted rather than left to be re-derived later.
///
/// # Errors
///
/// Returns an error if serialization fails (infallible in practice for this
/// fixed field set, kept fallible to match `toml::to_string`'s signature).
fn render_trial_config(
    team: &str,
    team_key_hex: &str,
    author_seed_hex: &str,
    local_root: &Path,
) -> anyhow::Result<Zeroizing<String>> {
    let doc = TrialDoc {
        team,
        team_key_hex,
        author_seed_hex,
        storage: StorageBackend::Local,
        local_root,
    };
    let fields =
        Zeroizing::new(toml::to_string(&doc).context("serializing the trial config as TOML")?);

    Ok(Zeroizing::new(format!(
        "# hippius-mem per-user config. Holds secrets — never commit. Mode 0600.\n\
         # Written by `hippius-mem quickstart`. A local trial vault: notes live on\n\
         # this disk only, never a Hippius bucket, until `hippius-mem upgrade`.\n\
         {}",
        fields.as_str()
    )))
}

/// Step 4b: write the validated document to `path` (owner-only `0600` on Unix).
/// `create_new` refuses a file that appeared since
/// [`resolve_fresh_target_path`] checked — a race, not the common case, which
/// already refused with guidance before any of this ran.
///
/// # Errors
///
/// Returns an error if the rendered document does not validate, the parent
/// directory cannot be created, or the file cannot be created/written.
fn write_trial_config(path: &Path, body: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!("creating the config directory {} failed", parent.display())
        })?;
    }

    // Validate BEFORE creating the file: a refusal must leave nothing behind.
    Config::from_toml_str(body).context(
        "the generated trial config failed validation (this is a `quickstart` bug, not \
         something to fix by hand)",
    )?;

    // 0600 at create time via `mode` on Unix (umask can only clear further
    // bits, so the file is never group/world readable even transiently), then
    // pinned to exactly 0600 after the write — the join-bundle writer's
    // discipline.
    let mut file = open_private_new(path)
        .with_context(|| format!("creating the config at {} failed", path.display()))?;
    if let Err(err) = file
        .write_all(body.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(err)
            .with_context(|| format!("writing the config at {} failed", path.display()));
    }
    pin_private_permissions(path)?;
    Ok(())
}

/// Step 5: load the just-written config straight from its bytes on disk —
/// `join --bundle`'s own round-trip-proof pattern, not
/// `Config::from_env_and_file`'s cwd-relative default — build its store, run
/// the profile epoch bootstrap exactly the way `brief.rs` does, then
/// run the doctor probe so the user sees seal-put-get-open pass against
/// their disk. Returns the loaded `Config` so [`run`] can derive the trial
/// vault root for the printed next steps without a third config load.
///
/// The doctor probe runs via [`crate::doctor::run_for_config`], NOT
/// [`crate::doctor::run`]: `doctor::run` re-resolves its own config from
/// `HIPPIUS_MEM_CONFIG`/cwd, which — on a brand-new machine with no env var
/// set and a cwd with no local `hippius-mem.toml` — would miss the file this
/// function just validated (it was written to the XDG global default, not
/// cwd) and silently probe an empty `Config::default()` instead. Handing the
/// already-loaded `cfg` in directly makes the probe examine EXACTLY the
/// bytes on disk, with no re-resolution step that could disagree.
///
/// # Errors
///
/// Returns an error if the just-written config fails to re-load or
/// validate, the store cannot be built, or the doctor probe fails.
async fn probe_fresh_trial(path: &Path) -> anyhow::Result<Config> {
    let written = Zeroizing::new(std::fs::read_to_string(path).with_context(|| {
        format!(
            "re-reading the just-written config at {} failed",
            path.display()
        )
    })?);
    let cfg = Config::from_toml_str(&written).with_context(|| {
        format!(
            "the just-written config at {} failed validation",
            path.display()
        )
    })?;
    drop(written);

    build_and_bootstrap(&cfg).await?;
    crate::doctor::run_for_config(&cfg, false).await?;
    Ok(cfg)
}

/// Build `cfg`'s store and run the profile epoch-key bootstrap — every entry
/// point that builds a store and reads full team memory wires this, even
/// though a fresh trial is epoch 0 only (a local vault has no rotation history
/// yet).
///
/// # Errors
///
/// Returns an error if the store cannot be built.
async fn build_and_bootstrap(cfg: &Config) -> anyhow::Result<()> {
    let store = cfg
        .build_store()
        .await
        .context("building the trial store failed")?;
    let profile = cfg.primary_profile();
    crate::admin::bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;
    Ok(())
}

/// Step 6: wire Claude Code unless `--no-wire` — `setup::install --all-detected`
/// (user-global registration), then `setup::init` only when the cwd is
/// inside a git repo, mirroring how `scripts/install.sh` step 4 decides
/// whether to provision the launch repo.
///
/// # Errors
///
/// Returns an error if either provisioning step fails.
fn wire_claude_code() -> anyhow::Result<()> {
    crate::setup::install(&["--all-detected".to_owned()])?;
    if cwd_is_git_repo() {
        crate::setup::init(&[])?;
    }
    Ok(())
}

/// Whether the current working directory is inside a git repository —
/// `git rev-parse --show-toplevel` succeeding, the same check
/// `scripts/install.sh` step 4 uses to decide whether `init` runs there.
fn cwd_is_git_repo() -> bool {
    Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .is_ok_and(|out| out.status.success())
}

/// Step 7: print the next steps.
///
/// `root` is the trial vault's blob-storage directory (`TeamProfile::
/// local_trial_root`), not the config file: `hippius-mem upgrade`'s parallel
/// "keep/delete the trial directory" text points at the directory notes
/// actually live in.
fn print_next_steps(root: &Path, team: &str) {
    let mut out = std::io::stdout();
    let _ = writeln!(
        out,
        "Trial vault ready at {root} (namespace `{team}`). Notes are encrypted and signed on your disk.\n\
           1. In Claude Code, ask it to remember something about this repo.\n\
           2. When you subscribe to Hippius storage, run:\n\
                hippius-mem upgrade --bucket <name> --access-key-id <id>\n\
         Trial mode is solo. Team memory (invite/join) needs a Hippius bucket.\n\
         Note: `{team}` is the permanent namespace bound into signed ops — if you plan to\n\
         upgrade to a shared team bucket under another name, start with `--team <your-name>`.",
        root = root.display()
    );
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
    )]
    #![expect(
        clippy::expect_used,
        reason = "tests assert on hand-built fixtures where construction cannot fail"
    )]

    use super::{
        DEFAULT_TEAM, Options, TrialFootprint, refuse_conflicting_env_vars_with, refuse_if_exists,
        render_trial_config, write_and_probe_trial,
    };
    use crate::config::{Config, StorageBackend};

    #[test]
    fn options_default_to_the_trial_team_with_wiring_enabled() -> anyhow::Result<()> {
        let opts = Options::parse(&[])?.expect("non-help parse");
        assert_eq!(opts.team, DEFAULT_TEAM);
        assert!(!opts.no_wire, "wiring must run unless --no-wire is passed");
        Ok(())
    }

    #[test]
    fn options_parse_team_and_no_wire_flags() -> anyhow::Result<()> {
        let args = vec![
            "--team".to_owned(),
            "acme".to_owned(),
            "--no-wire".to_owned(),
        ];
        let opts = Options::parse(&args)?.expect("non-help parse");
        assert_eq!(opts.team, "acme");
        assert!(opts.no_wire);

        let inline = Options::parse(&["--team=acme-labs".to_owned()])?.expect("non-help parse");
        assert_eq!(inline.team, "acme-labs");
        assert!(Options::parse(&["--help".to_owned()])?.is_none());
        assert!(Options::parse(&["-h".to_owned()])?.is_none());
        Ok(())
    }

    #[test]
    fn options_reject_unknown_flags_and_a_missing_team_value() {
        let bogus =
            Options::parse(&["--bogus=SECRET99".to_owned()]).expect_err("unknown flag rejected");
        assert!(!bogus.to_string().contains("SECRET99"), "{bogus}");
        assert!(
            Options::parse(&["--team".to_owned()]).is_err(),
            "--team with no value must be rejected"
        );
    }

    /// A team joined while the probe ran must outlive the probe's failure: its
    /// author seed and secret exist nowhere else.
    #[tokio::test]
    async fn a_failed_probe_keeps_a_team_joined_meanwhile() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let vault = dir.path().join("vault");
        let footprint = TrialFootprint::record(&vault, None)?;
        let body = render_trial_config("trial", &"ab".repeat(32), &"cd".repeat(32), &vault)?;
        let joined = format!(
            "\n[[teams]]\nname = \"joined\"\norgs = [\"github.com/joined\"]\nbucket = \"b\"\n\
             access_key_id = \"ak\"\nsecret = \"s\"\nauthor_seed_hex = \"{}\"\n",
            "ee".repeat(32)
        );
        let err = write_and_probe_trial(&path, &body, &footprint, || async {
            std::fs::write(&path, format!("{}{joined}", body.as_str()))?;
            Err::<(), _>(anyhow::anyhow!("the probe failed"))
        })
        .await
        .expect_err("the probe failed");

        let after = Config::from_toml_str(&std::fs::read_to_string(&path)?)?;
        assert_eq!(after.teams[0].name, "joined");
        let message = err.to_string();
        assert!(message.starts_with("the probe failed"), "{message}");
        assert!(message.contains("remove it by hand"), "{message}");
        Ok(())
    }

    #[tokio::test]
    async fn failed_probe_rolls_back_the_newly_written_config() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let vault = dir.path().join("vault");
        let state = dir.path().join("state");
        let body = render_trial_config("trial", &"ab".repeat(32), &"cd".repeat(32), &vault)?;
        let footprint = super::TrialFootprint::record(&vault, Some(&state))?;

        let err = write_and_probe_trial(&path, &body, &footprint, || async {
            assert!(
                path.is_file(),
                "config must exist on disk while probe is running"
            );
            Err::<(), _>(anyhow::anyhow!("simulated model download interruption"))
        })
        .await
        .expect_err("probe error must propagate");
        assert!(err.to_string().contains("simulated model download"));
        assert!(
            !path.exists(),
            "failed probe must remove the half-initialized config so quickstart can be re-run"
        );
        refuse_if_exists(&path)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_probe_removes_its_own_writes_so_a_retry_is_not_refused() -> anyhow::Result<()>
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let vault = dir.path().join("vault");
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state)?;
        std::fs::write(state.join("personal-taste.json"), b"{}")?;
        let body = render_trial_config("trial", &"ab".repeat(32), &"cd".repeat(32), &vault)?;
        let footprint = super::TrialFootprint::record(&vault, Some(&state))?;

        write_and_probe_trial(&path, &body, &footprint, || async {
            // What a store build and doctor probe write before failing.
            std::fs::create_dir_all(vault.join("trial/_keycheck"))?;
            std::fs::write(vault.join("trial/_keycheck/0"), b"check")?;
            std::fs::create_dir_all(vault.join("_doctor"))?;
            std::fs::write(state.join("head-watermarks.json"), b"{}")?;
            std::fs::write(state.join("writer.lock"), b"")?;
            Err::<(), _>(anyhow::anyhow!("simulated model download interruption"))
        })
        .await
        .expect_err("probe error must propagate");

        assert!(
            !vault.exists(),
            "the vault directory this run created is gone"
        );
        assert!(!state.join("head-watermarks.json").exists());
        assert!(!state.join("writer.lock").exists());
        assert_eq!(
            std::fs::read(state.join("personal-taste.json"))?,
            b"{}",
            "personal taste existed before and must survive"
        );
        super::refuse_stale_trial_state(&vault, Some(&state))?;
        Ok(())
    }

    #[test]
    fn refuse_if_exists_bails_with_guidance_pointing_at_doctor() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        std::fs::write(&path, "anything")?;

        let err = refuse_if_exists(&path).expect_err("an existing config must be refused");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("doctor"), "points at doctor: {rendered}");
        assert!(
            rendered.contains(&path.display().to_string()),
            "names the offending path: {rendered}"
        );
        // The file may hold the only copy of the team key and seed: the
        // refusal must point at a separate config, never at deleting it.
        assert!(
            !rendered.contains("delete it first"),
            "never advise deleting it: {rendered}"
        );
        assert!(rendered.contains("HIPPIUS_MEM_CONFIG"), "{rendered}");
        assert!(rendered.contains("team_key_hex"), "{rendered}");
        Ok(())
    }

    /// A vault directory or state directory left by an earlier trial of the
    /// same name holds objects and watermarks of other keys: refused.
    #[test]
    fn a_trial_on_top_of_an_earlier_vaults_leftovers_is_refused() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let vault = dir.path().join("vault");
        let state = dir.path().join("state");
        super::refuse_stale_trial_state(&vault, Some(&state))?;
        std::fs::create_dir_all(&vault)?;
        std::fs::create_dir_all(&state)?;
        super::refuse_stale_trial_state(&vault, Some(&state))?;

        std::fs::write(vault.join("old-object"), b"sealed by another key")?;
        let err = super::refuse_stale_trial_state(&vault, Some(&state))
            .expect_err("a non-empty vault directory must be refused");
        assert!(err.to_string().contains("--team"), "{err}");
        std::fs::remove_file(vault.join("old-object"))?;

        std::fs::write(state.join("personal-taste.json"), b"{}")?;
        super::refuse_stale_trial_state(&vault, Some(&state))?;

        std::fs::write(state.join("head-watermarks.json"), b"{}")?;
        std::fs::write(state.join("member-labels.json"), b"{}")?;
        let err = super::refuse_stale_trial_state(&vault, Some(&state))
            .expect_err("vault-bound state files must be refused");
        let rendered = err.to_string();
        for name in ["head-watermarks.json", "member-labels.json"] {
            assert!(
                rendered.contains(&state.join(name).display().to_string()),
                "names {name}: {rendered}"
            );
        }
        assert!(
            !rendered.contains(&state.join("personal-taste.json").display().to_string()),
            "personal taste is never one of the files to move: {rendered}"
        );
        assert!(rendered.contains("exactly those files"), "{rendered}");
        assert!(rendered.contains("personal taste"), "{rendered}");
        Ok(())
    }

    #[test]
    fn a_second_quickstart_for_the_same_vault_waits_its_turn() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let vault = dir.path().join("trials").join("acme");
        let held = super::lock_trial_run(&vault)?;
        let err = super::lock_trial_run(&vault).expect_err("a concurrent run must be refused");
        assert!(
            err.to_string().contains("another `hippius-mem quickstart`"),
            "{err}"
        );
        // Another team name is another vault and another lock.
        drop(super::lock_trial_run(
            &dir.path().join("trials").join("other"),
        )?);
        drop(held);
        drop(super::lock_trial_run(&vault)?);
        assert!(
            !vault.exists(),
            "the lock lives next to the vault, not in it"
        );
        Ok(())
    }

    #[test]
    fn the_personal_taste_lock_file_is_not_vault_state() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let vault = dir.path().join("vault");
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state)?;
        std::fs::write(state.join("personal-taste.json"), b"{}")?;
        std::fs::write(state.join("personal-taste.json.lock"), b"")?;
        super::refuse_stale_trial_state(&vault, Some(&state))?;
        Ok(())
    }

    #[test]
    fn refuse_if_exists_allows_a_fresh_path() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        refuse_if_exists(&path)?;
        Ok(())
    }

    #[test]
    fn render_trial_config_produces_a_valid_local_profile() -> anyhow::Result<()> {
        let team_key_hex = "ab".repeat(32);
        let author_seed_hex = "cd".repeat(32);
        let dir = tempfile::tempdir()?;
        let body = render_trial_config("trial", &team_key_hex, &author_seed_hex, dir.path())?;

        let cfg = Config::from_toml_str(&body)?;
        assert_eq!(cfg.team, "trial");
        assert_eq!(cfg.storage, StorageBackend::Local);
        assert_eq!(cfg.team_key_hex, team_key_hex);
        assert_eq!(cfg.author_seed_hex, author_seed_hex);
        assert!(cfg.bucket.is_empty(), "bucket must default empty");
        assert!(
            cfg.access_key_id.is_empty(),
            "access_key_id must default empty"
        );
        assert!(cfg.secret.is_empty(), "secret must default empty");
        Ok(())
    }

    /// Quickstart must persist the RESOLVED vault directory as `local_root`,
    /// so `upgrade`/`serve` always resolve the exact same path regardless of
    /// what `XDG_DATA_HOME`/`HOME` are set to when THEY run.
    #[test]
    fn render_trial_config_persists_the_resolved_local_root() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let body = render_trial_config("trial", &"ab".repeat(32), &"cd".repeat(32), dir.path())?;

        let cfg = Config::from_toml_str(&body)?;
        assert_eq!(
            cfg.local_root.as_deref(),
            Some(dir.path()),
            "the resolved vault root must be pinned into local_root, not left to be \
             re-derived from a possibly-different environment later"
        );
        Ok(())
    }

    // Quickstart's own probe validates the config FILE only
    // (`Config::from_toml_str`), but the wired MCP server loads via
    // `from_env_and_file`, which overlays `HIPPIUS_MEM_*` env vars — a
    // conflicting one must refuse quickstart up front, not report success for
    // a config the server cannot actually start.

    #[test]
    fn refuse_conflicting_env_vars_allows_a_clean_environment() -> anyhow::Result<()> {
        refuse_conflicting_env_vars_with(|_| None)?;
        Ok(())
    }

    #[test]
    fn refuse_conflicting_env_vars_ignores_an_empty_value() -> anyhow::Result<()> {
        // Mirrors `reject_present`'s own trim-then-empty tolerance: an env var
        // that is SET but blank does not actually override anything (`apply_overrides`
        // would set the field to an empty string, which validation still accepts
        // for a local profile), so it must not trip the refusal.
        refuse_conflicting_env_vars_with(|key| {
            (key == "HIPPIUS_MEM_BUCKET").then(|| "  ".to_owned())
        })?;
        Ok(())
    }

    #[test]
    fn refuse_conflicting_env_vars_refuses_when_bucket_is_set() {
        let err = refuse_conflicting_env_vars_with(|key| {
            (key == "HIPPIUS_MEM_BUCKET").then(|| "prod-bucket".to_owned())
        })
        .expect_err("a set HIPPIUS_MEM_BUCKET must refuse quickstart");
        let rendered = err.to_string();
        assert!(
            rendered.contains("HIPPIUS_MEM_BUCKET"),
            "the refusal must name the offending var: {rendered}"
        );
        assert!(
            rendered.contains("Unset"),
            "the refusal must say to unset it: {rendered}"
        );
    }

    #[test]
    fn refuse_conflicting_env_vars_names_every_offender_at_once() {
        let err = refuse_conflicting_env_vars_with(|key| {
            matches!(key, "HIPPIUS_MEM_BUCKET" | "HIPPIUS_MEM_SECRET").then(|| "x".to_owned())
        })
        .expect_err("multiple conflicting vars must still refuse");
        let rendered = err.to_string();
        assert!(rendered.contains("HIPPIUS_MEM_BUCKET"), "{rendered}");
        assert!(rendered.contains("HIPPIUS_MEM_SECRET"), "{rendered}");
    }
}
