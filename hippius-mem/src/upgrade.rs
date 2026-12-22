//! The `upgrade` subcommand: flip a `quickstart` trial vault
//! (`storage = "local"`) into a paid Hippius S3 bucket.
//!
//! The flow: require the persisted trial vault directory to actually exist
//! ([`require_vault_root_exists`] — a missing one aborts before anything
//! else runs, rather than silently copying 0 objects and still flipping the
//! config); acquire the vault's advisory locks ([`acquire_upgrade_lock`],
//! refusing if ANY live `serve` session — the writer or a read-only one —
//! is still bound to the vault: a running server must not keep using a
//! vault mid-migration); probe the destination
//! bucket/credentials with a canary put/get/delete BEFORE touching the
//! trial vault (bad credentials must fail loudly, not midway through
//! copying real notes); refuse a destination whose team prefix holds
//! anything but this vault's own objects, write-once ones byte-identical
//! ([`require_destination_holds_only_this_vault`]); `copy_store` every object
//! under the team prefix (put-overwrite, so re-running after a partial copy is
//! safe — see [`hippius_mem_core::copy_store`]); rewrite the config in place to
//! `storage = "s3"` with the new bucket/credentials, preserving every other
//! field ([`render_upgraded_config`]); then rebuild the store from the
//! rewritten config, bootstrap any rotated epoch keys, re-run the `doctor`
//! probe against that EXACT config, and sync the index from the bucket
//! before the command reports success. The probe proves the key and the
//! bucket work; the sync does not prove every copied note opens, because it
//! skips a note it cannot decode with a warning instead of failing.
//!
//! Config load/rewrite deliberately mirrors `quickstart.rs`/`join_bundle.rs`,
//! not [`Config::from_env_and_file`]: it resolves the SAME path
//! `quickstart`/`join --bundle` write to
//! ([`crate::join_bundle::resolve_target_path`] — `HIPPIUS_MEM_CONFIG`, else
//! the installer's global XDG path) and loads straight from its bytes on
//! disk. `Config::from_env_and_file`'s cwd-relative default can silently
//! resolve a DIFFERENT file than the one `quickstart` actually wrote — the
//! documented Critical this mirrors the fix for (see `doctor::run_for_config`'s
//! docs). For the same reason, the post-rewrite probe below calls
//! [`crate::doctor::run_for_profile`], never `doctor::run(&[])`.
//!
//! Trial mode is solo-only, so there is exactly one profile to upgrade: this
//! in-place rewrite only supports the single-profile flat shape `quickstart`
//! writes (a YAGNI boundary from the design) — a multi-profile config is
//! refused with guidance to edit it by hand. A team joined while the vault is
//! being copied is kept (see `switch_config_to_bucket`). `upgrade` also keeps the vault's
//! existing `team` namespace unchanged: `Op.team`, `HeadPointer`, and
//! `SealedRecord` AAD bind `team` cryptographically, so renaming `team` over
//! already-signed ops would invalidate every signature and ciphertext AAD.

use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use hippius_mem_core::{BlobStore, FsBlobStore, S3BlobStore, copy_store};
use zeroize::Zeroizing;

use crate::cli::{is_help_flag, print_help, scrub_flag_value, split_flag_value};
use crate::config::{Config, StorageBackend, TeamProfile, VaultLock, VaultLockAttempt};
use crate::config_write::{ConfigLock, read_config, replace_config};

/// Fixed, non-secret payload the destination probe puts/gets/deletes.
const PROBE_PAYLOAD: &[u8] = b"hippius-mem upgrade destination probe";

/// Help text printed by `hippius-mem upgrade --help`.
const USAGE: &str = "\
hippius-mem upgrade — migrate a local trial vault to a Hippius S3 bucket

Usage:
  hippius-mem upgrade --bucket <name> --access-key-id <id>
                      [--team <name>] [--endpoint <url>]

Options:
  --bucket <name>         Destination Hippius S3 bucket
  --access-key-id <id>    S3 access-key ID for the bucket (the S3 secret is
                          prompted on the terminal or read from stdin, never argv)
  --team <name>           Optional safety check confirming the trial profile's
                          existing namespace (cannot rename already-signed ops)
  --endpoint <url>        Override the S3 gateway URL for this bucket
  -h, --help              Print this help message
";

/// Parsed `upgrade` arguments.
#[derive(Debug)]
struct Options {
    /// The new bucket's name.
    bucket: String,
    /// The new bucket's S3 sub-token id.
    access_key_id: String,
    /// `--team <name>`: an optional safety check against the config's one
    /// profile (see [`confirm_team`]) — omitted, the resolved profile's own
    /// name is used unconditionally.
    team: Option<String>,
    /// `--endpoint <url>`: overrides the config's shared `s3_endpoint` for
    /// the destination bucket. `None` uses the config's value unchanged.
    endpoint: Option<String>,
}

impl Options {
    /// Parse `--bucket <name> --access-key-id <id> [--team <name>]
    /// [--endpoint <url>] [-h|--help]`, rejecting `--secret` explicitly.
    ///
    /// Returns `Ok(None)` when `-h` / `--help` was requested.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown flag, a flag with no value, a missing
    /// `--bucket`/`--access-key-id`, or a `--secret` flag — each BEFORE any
    /// file, terminal, or network operation runs, matching every other
    /// subcommand's loud-failure rule.
    fn parse(args: &[String]) -> anyhow::Result<Option<Self>> {
        let mut bucket = None;
        let mut access_key_id = None;
        let mut team = None;
        let mut endpoint = None;

        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if is_help_flag(arg) {
                return Ok(None);
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--bucket")? {
                ensure!(!val.trim().is_empty(), "--bucket requires a value");
                bucket = Some(val.to_owned());
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--access-key-id")? {
                ensure!(!val.trim().is_empty(), "--access-key-id requires a value");
                access_key_id = Some(val.to_owned());
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--team")? {
                ensure!(!val.trim().is_empty(), "--team requires a value");
                team = Some(val.to_owned());
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--endpoint")? {
                ensure!(!val.trim().is_empty(), "--endpoint requires a value");
                endpoint = Some(val.to_owned());
                continue;
            }
            match arg.as_str() {
                // Both the bare flag (`--secret shh`) and the `=`-joined form
                // (`--secret=shh`) must hit this SAME pointed refusal — neither
                // branch ever echoes the value to stderr.
                other if other == "--secret" || other.starts_with("--secret=") => bail!(
                    "the S3 secret must never be passed via --secret: it would be visible in \
                     argv (`ps`) to every user on this machine; hippius-mem upgrade prompts for \
                     it on the terminal, or reads one line from stdin when piped"
                ),
                other => {
                    // Defense in depth: even for a flag this parser does not
                    // otherwise recognize, print only the flag NAME — never
                    // anything after `=` — so no `--foo=<value>`-shaped
                    // argument can ever echo a secret into stderr.
                    let name = scrub_flag_value(other);
                    bail!(
                        "unknown upgrade argument `{name}`; usage: upgrade --bucket <name> \
                         --access-key-id <id> [--team <name>] [--endpoint <url>] (the secret is \
                         read from the terminal or stdin, never argv)"
                    )
                }
            }
        }

        let bucket = bucket.context("upgrade requires --bucket <name>")?;
        let access_key_id = access_key_id.context("upgrade requires --access-key-id <id>")?;
        Ok(Some(Self {
            bucket,
            access_key_id,
            team,
            endpoint,
        }))
    }
}

/// Run `upgrade`: copy a local trial vault into a Hippius S3 bucket, then
/// flip the config to point at it.
///
/// # Errors
///
/// Returns an error if the arguments are malformed, the secret cannot be
/// read, no config is found (or it is not the single `storage = "local"`
/// profile shape this rewrite supports), the persisted trial vault directory
/// does not exist, any live `serve` session (writer or read-only) is still
/// bound to the vault, the destination probe or the copy fails, the config
/// cannot be rewritten, or rebuilding/probing/syncing the upgraded store
/// fails.
pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = Options::parse(args)? else {
        return print_help(USAGE);
    };
    let secret = read_secret()?;
    let summary = upgrade_with_secret(
        &opts.bucket,
        &opts.access_key_id,
        &secret,
        opts.team.as_deref(),
        opts.endpoint.as_deref(),
    )
    .await?;
    print_summary(summary.copied, &summary.vault_root, &summary.bucket);
    Ok(())
}

/// Secret-free outcome of upgrading a local trial vault to S3.
pub(crate) struct UpgradeSummary {
    /// Number of blob objects copied into the destination bucket.
    pub(crate) copied: u64,
    /// Local trial vault directory (preserved as a backup).
    pub(crate) vault_root: PathBuf,
    /// Destination S3 bucket name.
    pub(crate) bucket: String,
    /// Team namespace (unchanged).
    #[cfg(feature = "dashboard")]
    pub(crate) team: String,
    /// Rewritten config file path.
    #[cfg(feature = "dashboard")]
    pub(crate) config_path: PathBuf,
}

/// Pre-check that a valid single-profile local trial config exists, its vault
/// directory exists, and no live session holds its locks — called BEFORE minting
/// a live S3 sub-token in the dashboard so invalid state never orphans a token.
///
/// # Errors
///
/// Returns an error if no valid trial vault is ready to upgrade.
#[cfg(feature = "dashboard")]
pub(crate) fn preflight_upgrade_target(team: Option<&str>) -> anyhow::Result<()> {
    let (_path, cfg) = load_trial_config()?;
    confirm_team(&cfg, team)?;
    let profile = cfg.primary_profile();
    let vault_root = profile
        .local_trial_root()
        .context("resolving the trial vault root failed")?;
    require_vault_root_exists(&vault_root)?;
    let _locks = acquire_upgrade_lock(&profile)?;
    Ok(())
}

/// Core `upgrade` flow parameterized by an already-read secret (used by both
/// `hippius-mem upgrade` and the loopback dashboard's Upgrade form).
///
/// # Errors
///
/// Same failure modes as [`run`].
pub(crate) async fn upgrade_with_secret(
    bucket: &str,
    access_key_id: &str,
    secret: &Zeroizing<String>,
    team: Option<&str>,
    endpoint_override: Option<&str>,
) -> anyhow::Result<UpgradeSummary> {
    let (path, cfg) = load_trial_config()?;
    confirm_team(&cfg, team)?;

    let profile = cfg.primary_profile();
    let vault_root = profile
        .local_trial_root()
        .context("resolving the trial vault root failed")?;
    require_vault_root_exists(&vault_root)?;
    let _vault_locks = acquire_upgrade_lock(&profile)?;

    let endpoint = endpoint_override.map_or_else(|| cfg.s3_endpoint.clone(), str::to_owned);

    let fs_store = FsBlobStore::new(vault_root.clone());
    let s3_store = S3BlobStore::new(
        endpoint.clone(),
        bucket.to_owned(),
        access_key_id.to_owned(),
        secret.as_str().to_owned(),
        cfg.s3_region.clone(),
    );

    probe_destination(&s3_store, &cfg.team).await?;
    require_destination_holds_only_this_vault(&fs_store, &s3_store, &cfg.team).await?;

    let prefix = format!("{}/", cfg.team);
    let copied = copy_store(&fs_store, &s3_store, &prefix)
        .await
        .context("copying the trial vault into the new bucket failed")?;

    switch_config_to_bucket(
        &path,
        &cfg,
        bucket,
        access_key_id,
        secret.as_str(),
        &endpoint,
    )?;

    let new_cfg = reload_config(&path)?;
    finish_upgrade(&new_cfg)
        .await
        .map_err(|err| describe_post_flip_failure(err, copied, bucket))?;

    Ok(UpgradeSummary {
        copied,
        vault_root,
        bucket: bucket.to_owned(),
        #[cfg(feature = "dashboard")]
        team: cfg.team.clone(),
        #[cfg(feature = "dashboard")]
        config_path: path,
    })
}

/// Require the trial vault directory to already exist on disk before
/// `upgrade` touches anything else.
///
/// A missing root at the PERSISTED `local_root` almost always means the
/// wrong environment (a different `XDG_DATA_HOME`/`HOME` than the one
/// `quickstart` ran under) resolved a directory nothing was ever written to,
/// not a genuinely empty trial. Copying 0 objects and flipping the config to
/// `s3` in that case would silently strand any real notes at whatever path
/// they actually live under. A vault that DOES exist but genuinely holds 0
/// objects (a fresh `quickstart` nobody has used yet) is allowed through —
/// once confirmed to exist, the persisted path is authoritative and
/// [`describe_post_flip_failure`]'s sibling, the printed copy count, reports
/// the true (possibly zero) number honestly.
///
/// # Errors
///
/// Returns an error naming `root` when it does not exist.
fn require_vault_root_exists(root: &Path) -> anyhow::Result<()> {
    ensure!(
        root.exists(),
        "the trial vault directory at {root} (this config's local_root) does not exist — \
         refusing to upgrade: proceeding would silently copy 0 objects and still flip the \
         config to point at the new bucket, stranding any real notes at whatever path they \
         actually live under (a different XDG_DATA_HOME/HOME than the one `quickstart` wrote \
         this config under?). If the vault really is empty and brand new, create the directory \
         first: mkdir -p {root}",
        root = root.display(),
    );
    Ok(())
}

/// Both advisory locks `upgrade` holds for the whole migration (through the
/// copy AND the config rewrite): the vault's liveness lock, taken EXCLUSIVE
/// so no new session can bind mid-copy, and its writer lock, so no writer —
/// including an older binary's `serve`, which holds only that file — can
/// append mid-copy either. Fields are flocks released on drop, so a crashed
/// `upgrade` leaves nothing stale.
#[derive(Debug)]
struct UpgradeVaultLocks {
    /// Exclusive hold on the liveness file: acquiring it PROVED no session
    /// (writer or read-only) was live, and keeping it makes any new
    /// session's shared take refuse for the rest of the migration.
    _liveness: VaultLock,
    /// Exclusive hold on the write-role file (the pre-split `.lock`).
    _writer: VaultLock,
}

/// Acquire `profile`'s local-vault advisory locks before copying anything,
/// or refuse with clear guidance if ANY live session is bound to the vault.
/// Split out so the refusal wording is unit-testable without driving the
/// whole `run` flow.
///
/// Two probes, both required:
///
/// 1. The LIVENESS lock, exclusive
///    ([`TeamProfile::try_lock_vault_liveness_exclusive`]): every current
///    `serve` — the writer and every READ-ONLY session — holds this file
///    shared, as does the `dashboard` for each local vault it has bound, so
///    a single live reader defeats the probe. Migrating under a
///    live reader would copy the objects out and flip the config beneath a
///    session that keeps reading the old path; refusing is the only honest
///    answer.
/// 2. The WRITER lock ([`TeamProfile::try_lock_vault_writer`]): catches what
///    the liveness probe cannot see — an OLDER binary's still-running
///    `serve`, which predates the liveness file and holds only the legacy
///    exclusive `.lock` (see `VAULT_WRITER_LOCK_FILE`'s mixed-version doc in
///    `config.rs`) — and reserves the write role so nothing can append
///    mid-copy.
///
/// Both attempts are non-blocking, in the same liveness-then-writer order
/// `serve` uses, so a race between the two commands ends in one of them
/// refusing — never a deadlock, and never both proceeding.
///
/// MIXED-VERSION SCOPE: the two probes above are what THIS binary's
/// `upgrade` runs — the "refuses while any live session is bound" guarantee
/// therefore holds for an `upgrade` binary the same age as this code or
/// newer, migrating under sessions of any age. It cannot be provided by an
/// OLD `upgrade` binary: one that predates the liveness file takes only the
/// legacy `.lock`, sees neither a NEW binary's read-only session nor a
/// bound dashboard (each holds only the liveness lock), and migrates the
/// vault under them — while a NEW `serve` booting during that old migration
/// degrades to read-only over the mid-copy vault instead of refusing (it
/// sees only `.lock` held). No new code can retrofit an already-shipped
/// binary, so the operative rule is procedural: upgrade the BINARY first
/// and always run `upgrade` from the newest installed one. See the
/// mixed-version scope note on `VAULT_LIVENESS_LOCK_FILE` in `config.rs`.
///
/// # Errors
///
/// Returns an error if either lock is already held by another process, or if
/// a lock file itself cannot be created/opened.
fn acquire_upgrade_lock(profile: &TeamProfile) -> anyhow::Result<UpgradeVaultLocks> {
    let liveness = match profile.try_lock_vault_liveness_exclusive()? {
        VaultLockAttempt::Acquired(lock) => lock,
        VaultLockAttempt::Held => bail!(
            "this trial vault has a live hippius-mem session bound to it (even a read-only \
             one blocks migration) — close any running Claude Code session using this trial \
             vault (and stop a hand-run `hippius-mem serve` daemon, which holds the vault \
             for as long as it runs), then re-run upgrade"
        ),
        VaultLockAttempt::NotLocal => bail!(
            "internal error: require_single_local_profile should have already guaranteed \
             storage = \"local\" before the lock was attempted"
        ),
    };
    match profile.try_lock_vault_writer()? {
        VaultLockAttempt::Acquired(writer) => Ok(UpgradeVaultLocks {
            _liveness: liveness,
            _writer: writer,
        }),
        VaultLockAttempt::Held => bail!(
            "this trial vault is in use by another process (its advisory write lock is \
             held; a session started by an older hippius-mem binary looks exactly like \
             this) — close any running Claude Code session using this trial vault (and \
             stop a hand-run `hippius-mem serve` daemon, which holds the vault for as long \
             as it runs), then re-run upgrade"
        ),
        VaultLockAttempt::NotLocal => bail!(
            "internal error: require_single_local_profile should have already guaranteed \
             storage = \"local\" before the lock was attempted"
        ),
    }
}

/// Wrap a [`finish_upgrade`] failure with context proving the migration
/// itself already succeeded: the copy and the config rewrite both ran
/// BEFORE `finish_upgrade` (rebuild the store, bootstrap epochs, the
/// `doctor` probe, the index sync — the most network-dependent step, run
/// LAST). Without this, a bare `doctor`/sync error here reads as data loss,
/// and the natural next move — re-running `upgrade` — is actively wrong:
/// [`require_single_local_profile`] will refuse it with "there is no local
/// trial vault to upgrade" (correctly — the config IS already `storage =
/// "s3"`), which without this context reads as the upgrade having silently
/// failed and lost the trial vault, when it in fact completed. Split out so
/// this exact wording is unit-testable without driving the whole `run` flow
/// (which needs a real store/network to reach this failure path for real).
fn describe_post_flip_failure(err: anyhow::Error, copied: u64, bucket: &str) -> anyhow::Error {
    err.context(format!(
        "the copy ({copied} object(s)) and the config rewrite both succeeded — this config \
         now points at bucket `{bucket}`; do NOT re-run `upgrade` (it will refuse: \"there is \
         no local trial vault to upgrade\", correctly, since the flip already happened) — run \
         `hippius-mem doctor` to diagnose and verify instead"
    ))
}

/// Read the new bucket's S3 secret: prompted with the input hidden on a
/// real terminal, or one line from stdin when piped — never from argv (see
/// [`Options::parse`]'s `--secret` rejection).
///
/// # Errors
///
/// Returns an error if the terminal/stdin read fails, or the input is empty.
fn read_secret() -> anyhow::Result<Zeroizing<String>> {
    let secret = if std::io::stdin().is_terminal() {
        Zeroizing::new(
            rpassword::prompt_password("S3 secret for the new bucket: ")
                .context("reading the S3 secret from the terminal failed")?,
        )
    } else {
        let mut line = Zeroizing::new(String::new());
        std::io::stdin()
            .read_line(&mut line)
            .context("reading the S3 secret from stdin failed")?;
        Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_owned())
    };

    ensure!(
        !secret.is_empty(),
        "no S3 secret was provided (empty terminal/stdin input)"
    );
    Ok(secret)
}

/// Resolve the SAME config path `quickstart`/`join --bundle` write to and
/// load it straight from its bytes on disk — never
/// [`Config::from_env_and_file`]'s cwd-relative default, which can silently
/// resolve a DIFFERENT file (see the module docs).
///
/// # Errors
///
/// Returns an error if no config exists at the resolved path, the config
/// cannot be read or fails validation, or [`require_single_local_profile`]
/// refuses it.
fn load_trial_config() -> anyhow::Result<(PathBuf, Config)> {
    let path = crate::join_bundle::resolve_target_path()?;
    let body = Zeroizing::new(std::fs::read_to_string(&path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            anyhow::anyhow!(
                "no config found at {}; run `hippius-mem quickstart` first to create a trial \
                 vault",
                path.display()
            )
        } else {
            anyhow::Error::new(err)
                .context(format!("reading the config at {} failed", path.display()))
        }
    })?);
    let cfg = Config::from_toml_str(&body)
        .with_context(|| format!("the config at {} failed validation", path.display()))?;
    require_single_local_profile(&cfg)?;
    Ok((path, cfg))
}

/// Require the config to hold exactly one profile, with `storage =
/// "local"` — the single-profile trial shape `quickstart` writes, and the
/// only shape this in-place rewrite supports (a YAGNI boundary from the
/// design: a multi-profile config is edited by hand).
///
/// # Errors
///
/// Returns an error naming the reason: more than one profile, or a profile
/// that is already `storage = "s3"` (nothing local left to upgrade).
fn require_single_local_profile(cfg: &Config) -> anyhow::Result<()> {
    let total_profiles = 1 + cfg.teams.len();
    if total_profiles > 1 {
        bail!(
            "this config holds {total_profiles} profiles (the primary plus [[teams]] entries); \
             `upgrade` only supports the single-profile shape `quickstart` writes — edit the \
             config file by hand to add S3 credentials to the profile you want to upgrade"
        );
    }
    if cfg.storage != StorageBackend::Local {
        bail!(
            "this config's storage is already \"s3\" — there is no local trial vault to \
             upgrade (upgrade only applies to a storage = \"local\" trial config; this is \
             also the expected state right after a completed `upgrade` — if you just ran \
             it, this config is healthy, run `hippius-mem doctor` to confirm)"
        );
    }
    Ok(())
}

/// If `--team <name>` was given, require it to match the config's one
/// profile — a safety check against upgrading the wrong config by mistake
/// (the single-profile precondition already fixed which profile this is,
/// so omitting the flag uses that profile's own name unconditionally).
///
/// # Errors
///
/// Returns an error naming both the requested and the actual team when they
/// differ.
fn confirm_team(cfg: &Config, requested: Option<&str>) -> anyhow::Result<()> {
    let Some(requested) = requested else {
        return Ok(());
    };
    if requested != cfg.team {
        bail!(
            "this config's only profile is `{actual}`, not `{requested}` — omit --team to use \
             `{actual}`, or point HIPPIUS_MEM_CONFIG at the config you meant",
            actual = cfg.team
        );
    }
    Ok(())
}

/// The canary object key the destination probe uses:
/// `{team}/_upgrade_probe`. Disjoint from any real object key by shape
/// (real note/op keys always nest at least one segment deeper than this),
/// so it cannot collide with team data.
fn probe_key(team: &str) -> String {
    format!("{team}/_upgrade_probe")
}

/// Refuse a destination whose `team` prefix holds any object the vault does
/// not hold at the same key, or a write-once object ([`is_write_once`]) whose
/// bytes differ from the vault's.
///
/// Every trial vault's team is named `trial`, so a second vault upgraded into
/// the same bucket would interleave two histories sealed under two team keys
/// in one prefix, and the config is already flipped when the post-copy check
/// fails. A subset of this vault is allowed so a re-run after a partial copy
/// still works. Objects rewritten in place (head pointers, checkpoints,
/// manifests) are compared by key only: the vault may have been written to
/// between the two runs, and the copy overwrites them. Another vault's op-log
/// entries and notes have keys this one never minted (each embeds a fresh
/// ULID), so they are still refused. The destination probe's canary
/// ([`probe_key`]) is not team data and is skipped: a run whose cleanup delete
/// failed leaves it behind, and counting it would refuse every later run as
/// "another vault". One LIST of each side, and a GET of each write-once object
/// on both sides of the overlap.
async fn require_destination_holds_only_this_vault(
    src: &dyn BlobStore,
    dst: &dyn BlobStore,
    team: &str,
) -> anyhow::Result<()> {
    // The slash keeps team `trial` from matching `trial2/`.
    let prefix = &format!("{team}/");
    let canary = probe_key(team);
    // A diagnostic probe object a `doctor` run left behind (its delete was
    // refused, or a run overlapped this one) holds nothing of a vault.
    let is_probe = |key: &str| {
        key.strip_prefix(prefix.as_str()).is_some_and(|relative| {
            crate::doctor::PROBE_DIRS
                .iter()
                .any(|dir| relative.starts_with(dir))
        })
    };
    let existing: Vec<String> = dst
        .list(prefix)
        .await
        .context("listing the destination bucket failed")?
        .into_iter()
        .filter(|key| *key != canary && !is_probe(key))
        .collect();
    if existing.is_empty() {
        return Ok(());
    }
    let vault: std::collections::BTreeSet<String> = src
        .list(prefix)
        .await
        .context("listing the trial vault failed")?
        .into_iter()
        .collect();
    for key in &existing {
        let same = vault.contains(key)
            && (!is_write_once(key)
                || src
                    .get(key)
                    .await
                    .context("reading the trial vault failed")?
                    == dst
                        .get(key)
                        .await
                        .context("reading the destination failed")?);
        ensure!(
            same,
            "the destination bucket already holds objects under `{prefix}` that this trial vault \
             did not write (first: {key}); upgrading here would mix two teams' histories. Use \
             an empty bucket, or remove that prefix first"
        );
    }
    Ok(())
}

/// Whether `key` names an object that is written once and never changed: an
/// op-log entry (`{team}/_oplog/...`) or a note version blob
/// (`{team}/{repo}/{mem_id}/ver_...`). Everything else under the team prefix
/// may be rewritten in place.
fn is_write_once(key: &str) -> bool {
    key.split('/').nth(1) == Some("_oplog") || hippius_mem_core::parse_object_key(key).is_ok()
}

/// Prove the destination bucket/credentials work BEFORE any copy runs: put
/// a small canary object, read it back, then delete it. Bad credentials or
/// a missing bucket fail here, not midway through copying real notes.
///
/// # Errors
///
/// Returns an error if the write, the read-back, or the byte comparison
/// fails. A failed cleanup delete is logged, not propagated — mirrors
/// `doctor::probe_encryption_boundary`'s cleanup discipline.
async fn probe_destination(dst: &dyn BlobStore, team: &str) -> anyhow::Result<()> {
    let key = probe_key(team);

    dst.put(&key, PROBE_PAYLOAD.to_vec()).await.context(
        "writing the destination probe object failed — check --bucket, --access-key-id, and \
         the secret",
    )?;

    let fetched = dst.get(&key).await;
    if let Err(err) = dst.delete(&key).await {
        tracing::debug!(%err, "destination probe cleanup delete failed; the canary object may remain");
    }
    let fetched = fetched.context("reading the destination probe object back failed")?;

    ensure!(
        fetched == PROBE_PAYLOAD,
        "the destination probe object did not round-trip byte-for-byte"
    );
    Ok(())
}

/// Render the upgraded config document (pure — no I/O) by round-tripping the
/// EXISTING, already-validated `cfg` through the real [`Config`] type: clone
/// it, mutate ONLY the storage fields (`storage`, `bucket`, `access_key_id`,
/// `secret`, `s3_endpoint`, and clear `local_root`), then re-serialize.
///
/// This replaces a previous `UpgradedDoc` shadow struct that serialized a
/// fixed 9-field subset — every OTHER field (`max_epoch`,
/// `semantic_embeddings`, `relevance_floor`, `s3_region`, `chain_ws_url`,
/// `anchor_threshold`, `orgs`, `catch_all`, `teams`) was silently dropped on
/// upgrade, and `s3_endpoint` was persisted only when `--endpoint` was
/// explicitly passed. Round-tripping through the real type instead means a
/// field this rewrite does not know about cannot be dropped: it was never
/// taken apart into a hand-picked list in the first place.
///
/// `endpoint` is the RESOLVED endpoint actually used for the copy that just
/// ran — `run`'s `opts.endpoint.clone().unwrap_or_else(|| cfg.s3_endpoint...)`
/// — so the persisted value always matches what the objects were actually
/// copied to, never a stale pre-upgrade value and never silently omitted.
///
/// # Errors
///
/// Returns an error if serialization fails (infallible in practice; kept
/// fallible to match `toml::to_string`'s signature — mirrors
/// `quickstart::render_trial_config`).
fn render_upgraded_config(
    cfg: &Config,
    bucket: &str,
    access_key_id: &str,
    secret: &str,
    endpoint: &str,
) -> anyhow::Result<Zeroizing<String>> {
    let mut upgraded = cfg.clone();
    upgraded.storage = StorageBackend::S3;
    bucket.clone_into(&mut upgraded.bucket);
    access_key_id.clone_into(&mut upgraded.access_key_id);
    secret.clone_into(&mut upgraded.secret);
    endpoint.clone_into(&mut upgraded.s3_endpoint);
    // An S3 profile never reads `local_root`; clearing it (rather than
    // leaving the trial path behind) keeps the rewritten config visibly
    // honest about which backend it now binds.
    upgraded.local_root = None;

    let fields = Zeroizing::new(
        toml::to_string(&upgraded).context("serializing the upgraded config as TOML")?,
    );

    Ok(Zeroizing::new(format!(
        "# hippius-mem per-user config. Holds secrets — never commit. Mode 0600.\n\
         # Rewritten by `hippius-mem upgrade`: this trial vault's objects were copied\n\
         # into the bucket below. The local trial directory still exists on disk\n\
         # until you delete it.\n\
         {}",
        fields.as_str()
    )))
}

/// Point the trial profile in the config at `path` at the bucket its vault was
/// just copied into.
///
/// The copy can take minutes, so the file is read again under the lock and the
/// change is made to what it holds now: a team joined meanwhile is kept.
/// `copied` is the config the copy ran from. If the trial profile itself was
/// changed since, the file is left alone, because the copy may not match it.
///
/// The new document is validated before anything is written, and written whole
/// or not at all at mode 0600 ([`replace_config`]). For a `quickstart` config
/// `team_key_hex` in this file is the ONLY persisted copy of the team's
/// encryption key, so losing it would leave nothing but undecryptable
/// ciphertext.
///
/// # Errors
///
/// Returns an error if the file cannot be read, its trial profile changed, a
/// team joined meanwhile uses another gateway than `endpoint`, or the write
/// fails.
fn switch_config_to_bucket(
    path: &Path,
    copied: &Config,
    bucket: &str,
    access_key_id: &str,
    secret: &str,
    endpoint: &str,
) -> anyhow::Result<()> {
    let lock = ConfigLock::acquire(path)?;
    let text =
        read_config(path)?.with_context(|| format!("the config at {} is gone", path.display()))?;
    let current = Config::from_toml_str(&text)
        .with_context(|| format!("the config at {} no longer loads", path.display()))?;

    let same_vault = current.team == copied.team
        && current.team_key_hex == copied.team_key_hex
        && current.author_seed_hex == copied.author_seed_hex
        && current.storage == copied.storage
        && current.local_root == copied.local_root;
    ensure!(
        same_vault,
        "the trial profile in {} was changed while its vault was being copied, so the file was \
         left as it is; check it, then run `hippius-mem upgrade` again (repeating the copy is \
         safe)",
        path.display()
    );
    // `s3_endpoint` is shared by every profile in the file.
    ensure!(
        current.teams.is_empty() || current.s3_endpoint == endpoint,
        "a team on the gateway `{}` was added to {} while the vault was being copied to \
         `{endpoint}`, and one config file cannot hold teams on two gateways; the file was left \
         as it is. Move that team to a config of its own, then run `hippius-mem upgrade` again",
        current.s3_endpoint,
        path.display()
    );

    let body = render_upgraded_config(&current, bucket, access_key_id, secret, endpoint)?;
    Config::from_toml_str(&body).context(
        "the rewritten config failed validation (this is an `upgrade` bug, not something to \
         fix by hand)",
    )?;
    replace_config(&lock, path, &body)
}

/// Round-trip the just-rewritten config from its bytes on disk — the same
/// discipline `quickstart`/`join --bundle` follow: what gets probed and
/// synced below is EXACTLY what is now on disk, not an in-process value
/// that could disagree with what was actually written.
///
/// # Errors
///
/// Returns an error if the file cannot be re-read or fails validation.
fn reload_config(path: &Path) -> anyhow::Result<Config> {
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
    Ok(cfg)
}

/// Rebuild the store from the just-rewritten config, bootstrap any rotated
/// epoch keys (mirrors `brief.rs`/`quickstart.rs`), run a
/// `refresh`-equivalent sync so the local index rebuilds from the bucket,
/// publish the team-key check where none exists, then re-run the `doctor`
/// probe against this EXACT profile — never `doctor::run(&[])`, which
/// re-resolves its own config from the environment/cwd (see the module
/// docs). The sync skips a note it cannot decode with a warning, so it is not
/// proof that every copied note opens.
///
/// # Errors
///
/// Returns an error if the store cannot be built, the doctor probe fails,
/// or the sync fails.
async fn finish_upgrade(cfg: &Config) -> anyhow::Result<()> {
    let store = cfg
        .build_store()
        .await
        .context("building the upgraded store failed")?;
    let profile = cfg.primary_profile();
    crate::admin::bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;
    store
        .sync()
        .await
        .context("syncing the index from the new bucket failed")?;
    // The trial vault had one user, whose key sealed every copied note, so the
    // upgrader is the team's founder and may publish both this machine's
    // `MemberKey` (from `author_seed_hex`) and the team-key check, as the
    // founder's `join`/`provision` do. Without the check no later client can
    // tell its key is the team's before it writes. Published before the doctor
    // run, which would otherwise warn that the team has no check.
    crate::admin::publish_founder_member_key(&store, &profile).await;
    crate::admin::publish_founder_key_checks(&store).await;
    // The upgraded profile by name: a team joined during the copy may be the one
    // this directory's repository routes to.
    crate::doctor::run_for_profile(cfg, &profile, false).await?;
    Ok(())
}

/// Print the upgrade summary: how many objects were copied, how to re-wire
/// coding agents onto the shared HTTP daemon (`hippius-mem install --all-detected`),
/// where the trial directory is kept (and how to delete it), and that the next
/// check is `doctor` — not a second `upgrade` (the config is already
/// `storage = "s3"`, so a re-run would refuse).
fn print_summary(copied: u64, vault_root: &Path, bucket: &str) {
    let mut out = std::io::stdout();
    let _ = writeln!(
        out,
        "Copied {copied} object(s) into bucket `{bucket}`.\n\
         Trial directory kept at {root}; delete it once you are satisfied: rm -rf {root}\n\
         Refresh your coding-agent wiring for the upgraded S3 profile: hippius-mem install --all-detected\n\
         Do not re-run `hippius-mem upgrade` — this config already points at the bucket. \
         Run `hippius-mem doctor` to verify.",
        root = vault_root.display()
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

    use hippius_mem_core::MemError;

    use super::{
        Options, acquire_upgrade_lock, confirm_team, describe_post_flip_failure, probe_destination,
        probe_key, render_upgraded_config, require_destination_holds_only_this_vault,
        require_single_local_profile, require_vault_root_exists, switch_config_to_bucket,
    };
    use crate::config::{Config, StorageBackend, TeamProfile};

    /// 64 hex chars decoding to 32 bytes — valid team-key/seed material.
    fn hex64(byte: &str) -> String {
        byte.repeat(32)
    }

    fn local_trial_toml(root: &std::path::Path) -> String {
        format!(
            "team = \"trial\"\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\n\
             storage = \"local\"\nlocal_root = '{root}'\n",
            key = hex64("ab"),
            seed = hex64("cd"),
            root = root.display(),
        )
    }

    fn s3_single_profile_toml() -> String {
        format!(
            "team = \"trial\"\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\n\
             bucket = \"b\"\naccess_key_id = \"ak\"\nsecret = \"s\"\n",
            key = hex64("ab"),
            seed = hex64("cd"),
        )
    }

    fn multi_profile_with_local_primary_toml() -> String {
        format!(
            "team = \"trial\"\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\n\
             storage = \"local\"\n\
             \n[[teams]]\nname = \"acme\"\norgs = [\"github.com/acme\"]\nbucket = \"b\"\n\
             access_key_id = \"ak\"\nsecret = \"s\"\nteam_key_hex = \"{key}\"\n\
             author_seed_hex = \"{seed}\"\n",
            key = hex64("ab"),
            seed = hex64("cd"),
        )
    }

    // A persisted `local_root` that does not exist on disk must abort BEFORE
    // any copy or config rewrite — never silently copy 0 objects and still
    // flip the config to point at the new bucket.

    fn local_profile(root: &std::path::Path) -> TeamProfile {
        let mut profile = TeamProfile::default();
        profile.name = "trial".to_owned();
        profile.storage = StorageBackend::Local;
        profile.local_root = Some(root.to_path_buf());
        profile
    }

    #[test]
    fn require_vault_root_exists_accepts_an_existing_directory() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        require_vault_root_exists(dir.path())?;
        Ok(())
    }

    #[test]
    fn require_vault_root_exists_rejects_a_missing_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("never-created");

        let err = require_vault_root_exists(&missing)
            .expect_err("a missing persisted root must be refused");
        let rendered = err.to_string();
        assert!(
            rendered.contains(&missing.display().to_string()),
            "the refusal must name the missing path: {rendered}"
        );
        assert!(
            rendered.contains("does not exist"),
            "the refusal must say the vault does not exist: {rendered}"
        );
    }

    // `upgrade` must refuse — not queue behind, not silently proceed — when a
    // live `serve` process already holds the vault's advisory lock.

    #[test]
    fn acquire_upgrade_lock_succeeds_over_a_free_vault() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let profile = local_profile(dir.path());

        acquire_upgrade_lock(&profile)?;
        Ok(())
    }

    #[test]
    fn acquire_upgrade_lock_refuses_when_a_live_server_holds_it() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let profile = local_profile(dir.path());

        // Simulate a live WRITER `serve` session bound to this vault: it
        // holds the shared liveness lock plus the exclusive write role,
        // exactly as `main.rs::acquire_serve_vault_lock` acquires them.
        let _live = profile.try_lock_vault_liveness_shared()?;
        let _writer = profile.try_lock_vault_writer()?;

        let err = acquire_upgrade_lock(&profile)
            .expect_err("upgrade must refuse when the vault lock is already held");
        let rendered = err.to_string();
        assert!(
            rendered.contains("close any running Claude Code session"),
            "the refusal must give the fix: {rendered}"
        );
        assert!(
            rendered.contains("re-run upgrade"),
            "the refusal must say to re-run upgrade once resolved: {rendered}"
        );
        Ok(())
    }

    /// A READ-ONLY session — one that lost the write role and therefore
    /// holds ONLY the shared liveness lock — must still block `upgrade`:
    /// migrating a vault a live reader is bound to would copy its objects
    /// out and flip the config underneath a session that keeps reading (and
    /// keeps its op-log watermarks) against the old path. This is the
    /// liveness probe's whole reason to exist; the writer lock alone cannot
    /// see a reader.
    #[test]
    fn acquire_upgrade_lock_refuses_when_a_read_only_session_is_live() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let profile = local_profile(dir.path());

        // Simulate a live read-only `serve` session: the shared liveness
        // lock WITHOUT the write role.
        let _reader = profile.try_lock_vault_liveness_shared()?;

        let err = acquire_upgrade_lock(&profile)
            .expect_err("upgrade must refuse while a read-only session is live");
        let rendered = err.to_string();
        assert!(
            rendered.contains("close any running Claude Code session"),
            "the refusal must give the fix: {rendered}"
        );
        Ok(())
    }

    /// Mixed-version pin: an OLDER binary's still-running `serve` predates
    /// the liveness file entirely — it holds only the legacy exclusive
    /// `.lock` (today's writer lock). `upgrade` must still refuse, which is
    /// why it takes the writer lock IN ADDITION to the liveness probe (see
    /// `VAULT_WRITER_LOCK_FILE`'s doc for the filename reasoning).
    #[test]
    fn acquire_upgrade_lock_refuses_when_an_old_binary_serve_holds_the_legacy_lock()
    -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let profile = local_profile(dir.path());

        // Simulate the old binary: exclusive on `{root}/.lock`, nothing on
        // the liveness file (which did not exist for it).
        let _old_serve = profile.try_lock_vault_writer()?;

        let err = acquire_upgrade_lock(&profile)
            .expect_err("upgrade must refuse while an old-binary serve holds the legacy lock");
        assert!(
            err.to_string()
                .contains("close any running Claude Code session"),
            "the refusal must give the fix: {err}"
        );
        Ok(())
    }

    #[test]
    fn options_parse_the_documented_flags() -> anyhow::Result<()> {
        let args = vec![
            "--bucket".to_owned(),
            "b".to_owned(),
            "--access-key-id".to_owned(),
            "ak".to_owned(),
            "--team".to_owned(),
            "trial".to_owned(),
            "--endpoint".to_owned(),
            "https://gw.example".to_owned(),
        ];
        let opts = Options::parse(&args)?.expect("non-help parse");
        assert_eq!(opts.bucket, "b");
        assert_eq!(opts.access_key_id, "ak");
        assert_eq!(opts.team.as_deref(), Some("trial"));
        assert_eq!(opts.endpoint.as_deref(), Some("https://gw.example"));

        let inline = Options::parse(&[
            "--bucket=b2".to_owned(),
            "--access-key-id=ak2".to_owned(),
            "--team=acme".to_owned(),
            "--endpoint=https://gw2.example".to_owned(),
        ])?
        .expect("non-help parse");
        assert_eq!(inline.bucket, "b2");
        assert_eq!(inline.access_key_id, "ak2");
        assert_eq!(inline.team.as_deref(), Some("acme"));
        assert_eq!(inline.endpoint.as_deref(), Some("https://gw2.example"));
        assert!(Options::parse(&["--help".to_owned()])?.is_none());
        assert!(Options::parse(&["-h".to_owned()])?.is_none());
        Ok(())
    }

    #[test]
    fn options_require_bucket_and_access_key_id() {
        assert!(
            Options::parse(&["--access-key-id".to_owned(), "ak".to_owned()]).is_err(),
            "missing --bucket must be rejected"
        );
        assert!(
            Options::parse(&["--bucket".to_owned(), "b".to_owned()]).is_err(),
            "missing --access-key-id must be rejected"
        );
    }

    #[test]
    fn options_reject_a_secret_flag_with_a_pointed_error() {
        let args = vec!["--secret".to_owned(), "shh".to_owned()];
        let err = Options::parse(&args).expect_err("--secret must be rejected");
        let rendered = err.to_string();
        assert!(
            rendered.to_lowercase().contains("argv"),
            "the refusal must explain secrets never travel via argv: {rendered}"
        );
    }

    /// `--secret=VALUE` (the `=`-joined form) must hit the SAME pointed
    /// refusal as the space-separated `--secret shh` form — never fall
    /// through to a generic unknown-argument bail echoing the secret.
    #[test]
    fn options_reject_a_secret_equals_form_without_leaking_the_value() {
        let args = vec!["--secret=wJalrXUtnFEMI/K7MDENG".to_owned()];
        let err = Options::parse(&args).expect_err("--secret=VALUE must be rejected");
        let rendered = err.to_string();
        assert!(
            rendered.to_lowercase().contains("argv"),
            "the refusal must explain secrets never travel via argv: {rendered}"
        );
        assert!(
            !rendered.contains("wJalrXUtnFEMI/K7MDENG"),
            "the rejected secret value must never be echoed back: {rendered}"
        );
    }

    /// Defense in depth: even for an argument the `--secret` prefix check does
    /// not recognize, the generic unknown-argument error must print only the
    /// flag NAME, never anything after `=` — so no value-shaped argument can
    /// ever be echoed verbatim.
    #[test]
    fn options_generic_unknown_argument_error_never_echoes_a_value() {
        let args = vec!["--totally-unknown=super-secret-value".to_owned()];
        let err = Options::parse(&args).expect_err("an unknown flag must be rejected");
        let rendered = err.to_string();
        assert!(
            rendered.contains("--totally-unknown"),
            "the refusal must still name the flag: {rendered}"
        );
        assert!(
            !rendered.contains("super-secret-value"),
            "no value after `=` may ever be echoed: {rendered}"
        );
    }

    #[test]
    fn options_reject_unknown_flags_and_missing_values() {
        assert!(Options::parse(&["--bogus".to_owned()]).is_err());
        assert!(Options::parse(&["--bucket".to_owned()]).is_err());
        assert!(Options::parse(&["--team".to_owned()]).is_err());
        assert!(Options::parse(&["--endpoint".to_owned()]).is_err());
    }

    #[test]
    fn require_single_local_profile_accepts_a_lone_local_profile() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = Config::from_toml_str(&local_trial_toml(dir.path()))?;
        require_single_local_profile(&cfg)?;
        Ok(())
    }

    #[test]
    fn require_single_local_profile_rejects_s3_storage() -> anyhow::Result<()> {
        let cfg = Config::from_toml_str(&s3_single_profile_toml())?;
        let err = require_single_local_profile(&cfg).expect_err("s3 storage must refuse upgrade");
        let rendered = err.to_string();
        assert!(rendered.contains("no local trial vault"), "{rendered}");
        // This refusal is also the expected shape of a config right after a
        // completed upgrade — it must not read as unconditional failure.
        assert!(rendered.contains("doctor"), "{rendered}");
        Ok(())
    }

    #[test]
    fn require_single_local_profile_rejects_multiple_profiles() -> anyhow::Result<()> {
        let cfg = Config::from_toml_str(&multi_profile_with_local_primary_toml())?;
        let err = require_single_local_profile(&cfg)
            .expect_err("a multi-profile config must refuse upgrade");
        assert!(err.to_string().contains("edit the config"), "{err}");
        Ok(())
    }

    #[test]
    fn confirm_team_allows_a_missing_or_matching_team() -> anyhow::Result<()> {
        let cfg = Config::from_toml_str(&s3_single_profile_toml())?;
        confirm_team(&cfg, None)?;
        confirm_team(&cfg, Some("trial"))?;
        Ok(())
    }

    #[test]
    fn confirm_team_rejects_a_mismatched_team() -> anyhow::Result<()> {
        let cfg = Config::from_toml_str(&s3_single_profile_toml())?;
        let err = confirm_team(&cfg, Some("someone-else"))
            .expect_err("a mismatched --team must be rejected");
        assert!(err.to_string().contains("trial"), "{err}");
        Ok(())
    }

    #[test]
    fn render_upgraded_config_produces_a_valid_s3_profile() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = Config::from_toml_str(&local_trial_toml(dir.path()))?;

        let body = render_upgraded_config(&cfg, "new-bucket", "AKID", "shh", &cfg.s3_endpoint)?;
        let upgraded = Config::from_toml_str(&body)?;

        assert_eq!(upgraded.storage, StorageBackend::S3);
        assert_eq!(upgraded.bucket, "new-bucket");
        assert_eq!(upgraded.access_key_id, "AKID");
        assert_eq!(upgraded.secret, "shh");
        assert_eq!(upgraded.team, cfg.team);
        assert_eq!(upgraded.team_key_hex, cfg.team_key_hex);
        assert_eq!(upgraded.author_seed_hex, cfg.author_seed_hex);
        assert!(
            upgraded.local_root.is_none(),
            "local_root must be dropped by the rewrite"
        );
        Ok(())
    }

    #[test]
    fn render_upgraded_config_writes_the_resolved_endpoint() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = Config::from_toml_str(&local_trial_toml(dir.path()))?;

        // `run` resolves `--endpoint` OR `cfg.s3_endpoint` BEFORE calling this
        // function (see `run`'s `endpoint` binding) — the same value the copy
        // itself used — and passes that resolved string straight through, never
        // the raw `Option<&str>` the CLI flag arrived as.
        let body = render_upgraded_config(&cfg, "new-bucket", "AKID", "shh", "https://gw.example")?;
        let upgraded = Config::from_toml_str(&body)?;

        assert_eq!(upgraded.s3_endpoint, "https://gw.example");
        Ok(())
    }

    /// The previous `UpgradedDoc` shadow struct serialized a fixed 9-field
    /// subset, silently dropping everything else a trial config might hold
    /// (`max_epoch`, `semantic_embeddings`, `relevance_floor`, `s3_region`,
    /// `chain_ws_url`, `orgs`, `catch_all`). The rewrite must round-trip
    /// through the REAL `Config` type instead, mutating only the storage
    /// fields.
    #[test]
    fn render_upgraded_config_preserves_every_field_the_flip_does_not_touch() -> anyhow::Result<()>
    {
        let dir = tempfile::tempdir()?;
        let toml = format!(
            "team = \"trial\"\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\n\
             storage = \"local\"\nlocal_root = '{root}'\n\
             max_epoch = 2\nsemantic_embeddings = false\nrelevance_floor = 0.4\n\
             s3_region = \"custom-region\"\ns3_endpoint = \"https://old.example\"\n\
             orgs = [\"github.com/acme\"]\ncatch_all = true\n",
            key = hex64("ab"),
            seed = hex64("cd"),
            root = dir.path().display(),
        );
        let cfg = Config::from_toml_str(&toml)?;

        let body =
            render_upgraded_config(&cfg, "new-bucket", "AKID", "shh", "https://new.example")?;
        let upgraded = Config::from_toml_str(&body)?;

        assert_eq!(
            upgraded.max_epoch, 2,
            "max_epoch must survive the upgrade rewrite"
        );
        assert!(
            !upgraded.semantic_embeddings,
            "semantic_embeddings must survive the upgrade rewrite"
        );
        assert_eq!(
            upgraded.relevance_floor,
            Some(0.4),
            "relevance_floor must survive the upgrade rewrite"
        );
        assert_eq!(
            upgraded.s3_region, "custom-region",
            "s3_region must survive the upgrade rewrite"
        );
        assert_eq!(
            upgraded.s3_endpoint, "https://new.example",
            "s3_endpoint must be the RESOLVED endpoint actually used for the copy, not the \
             stale pre-upgrade value and not silently dropped"
        );
        assert_eq!(
            upgraded.orgs,
            vec!["github.com/acme".to_owned()],
            "orgs must survive the upgrade rewrite"
        );
        assert!(
            upgraded.catch_all,
            "catch_all must survive the upgrade rewrite"
        );
        Ok(())
    }

    /// The switch pins that a pre-existing LOOSER mode is
    /// tightened to owner-only 0600 (never preserved — this file now holds
    /// live S3 credentials), and that the written bytes round-trip as the
    /// upgraded profile.
    #[test]
    fn switching_the_config_forces_0600_and_round_trips_the_new_profile() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let existing = local_trial_toml(dir.path());
        std::fs::write(&path, &existing)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        }

        let cfg = Config::from_toml_str(&existing)?;
        switch_config_to_bucket(&path, &cfg, "new-bucket", "AKID", "shh", &cfg.s3_endpoint)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)?.permissions().mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "a looser pre-existing mode must be tightened to owner-only 0600: {mode:o}"
            );
        }
        let upgraded = Config::from_toml_str(&std::fs::read_to_string(&path)?)?;
        assert_eq!(upgraded.storage, StorageBackend::S3);
        assert_eq!(upgraded.bucket, "new-bucket");
        Ok(())
    }

    const JOINED: &str = "\n[[teams]]\nname = \"joined\"\norgs = [\"github.com/joined\"]\n\
         bucket = \"b2\"\naccess_key_id = \"ak2\"\nsecret = \"s2\"\n";

    /// A team joined while the vault was being copied stays in the config.
    #[test]
    fn a_team_joined_during_the_copy_survives_the_switch() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let trial = local_trial_toml(dir.path());
        let copied = Config::from_toml_str(&trial)?;
        std::fs::write(
            &path,
            format!("{trial}{JOINED}author_seed_hex = \"{}\"\n", hex64("ee")),
        )?;

        let gateway = copied.s3_endpoint.clone();
        switch_config_to_bucket(&path, &copied, "new-bucket", "AKID", "shh", &gateway)?;
        let after = Config::from_toml_str(&std::fs::read_to_string(&path)?)?;
        assert_eq!(after.storage, StorageBackend::S3);
        assert_eq!(after.bucket, "new-bucket");
        assert_eq!(after.teams[0].name, "joined");
        assert_eq!(after.teams[0].author_seed_hex, hex64("ee"));

        // The joined team's gateway is the file's, so another one is refused.
        std::fs::write(
            &path,
            format!("{trial}{JOINED}author_seed_hex = \"{}\"\n", hex64("ee")),
        )?;
        let before = std::fs::read(&path)?;
        let other = "https://gw.example";
        let err = switch_config_to_bucket(&path, &copied, "new-bucket", "AKID", "shh", other)
            .expect_err("two gateways do not fit one file");
        assert!(err.to_string().contains("two gateways"), "{err}");
        assert_eq!(std::fs::read(&path)?, before);
        Ok(())
    }

    #[test]
    fn a_trial_profile_changed_during_the_copy_is_left_alone() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let trial = local_trial_toml(dir.path());
        let copied = Config::from_toml_str(&trial)?;
        let changed = trial.replace(&hex64("cd"), &hex64("ce"));
        std::fs::write(&path, &changed)?;
        let gateway = copied.s3_endpoint.clone();
        let err = switch_config_to_bucket(&path, &copied, "new-bucket", "AKID", "shh", &gateway)
            .expect_err("the vault copied is not this profile's");
        assert!(err.to_string().contains("was changed"), "{err}");
        assert_eq!(std::fs::read_to_string(&path)?, changed);
        Ok(())
    }

    #[tokio::test]
    async fn probe_destination_round_trips_and_cleans_up() -> anyhow::Result<()> {
        let dst = hippius_mem_core::MemoryBlobStore::default();
        probe_destination(&dst, "trial").await?;

        let leftover = hippius_mem_core::BlobStore::list(&dst, "").await?;
        assert!(
            leftover.is_empty(),
            "the canary object must not remain: {leftover:?}"
        );
        Ok(())
    }

    /// A destination that rejects the write must fail the probe with
    /// guidance pointing at the credentials, so bad credentials are
    /// diagnosable before any real copy runs.
    struct FailingPutStore;

    #[async_trait::async_trait]
    impl hippius_mem_core::BlobStore for FailingPutStore {
        async fn put(&self, _key: &str, _bytes: Vec<u8>) -> Result<(), MemError> {
            Err(MemError::Storage("simulated put failure".to_owned()))
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            Err(MemError::NotFound { id: key.to_owned() })
        }

        async fn list(&self, _prefix: &str) -> Result<Vec<String>, MemError> {
            Ok(Vec::new())
        }

        async fn delete(&self, _key: &str) -> Result<(), MemError> {
            Ok(())
        }
    }

    /// Keeps everything but refuses every delete, like credentials without
    /// `s3:DeleteObject`.
    struct NoDeleteStore(hippius_mem_core::MemoryBlobStore);

    #[async_trait::async_trait]
    impl hippius_mem_core::BlobStore for NoDeleteStore {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.0.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.0.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.0.list(prefix).await
        }

        async fn delete(&self, _key: &str) -> Result<(), MemError> {
            Err(MemError::Storage("simulated delete refusal".to_owned()))
        }
    }

    #[tokio::test]
    async fn a_canary_the_probe_could_not_delete_is_not_another_vault() -> anyhow::Result<()> {
        let dst = NoDeleteStore(hippius_mem_core::MemoryBlobStore::default());
        let vault = hippius_mem_core::MemoryBlobStore::default();
        hippius_mem_core::BlobStore::put(&vault, "trial/_oplog/x", b"op".to_vec()).await?;

        probe_destination(&dst, "trial").await?;
        assert_eq!(
            hippius_mem_core::BlobStore::list(&dst, "trial/").await?,
            [probe_key("trial")],
            "the canary stays behind when its delete is refused"
        );
        require_destination_holds_only_this_vault(&vault, &dst, "trial").await?;

        hippius_mem_core::BlobStore::put(&dst, "trial/_oplog/y", b"other".to_vec()).await?;
        let err = require_destination_holds_only_this_vault(&vault, &dst, "trial")
            .await
            .expect_err("an object the vault did not write is still refused");
        assert!(err.to_string().contains("trial/_oplog/y"), "{err}");
        Ok(())
    }

    /// A `doctor` probe left under the team prefix (its delete refused, or a
    /// run overlapping the upgrade) does not make the destination another
    /// vault's; a real object beside it still does.
    #[tokio::test]
    async fn a_leftover_doctor_probe_does_not_block_an_upgrade() -> anyhow::Result<()> {
        use hippius_mem_core::BlobStore as _;

        let vault = hippius_mem_core::MemoryBlobStore::default();
        vault.put("trial/_oplog/x", b"op".to_vec()).await?;
        let dst = hippius_mem_core::MemoryBlobStore::default();
        dst.put(
            "trial/_doctor/encryption-boundary-probe-01J0000000000000000000000",
            b"sealed".to_vec(),
        )
        .await?;
        dst.put(
            "trial/_probe/create-only-01J0000000000000000000000",
            b"x".to_vec(),
        )
        .await?;
        require_destination_holds_only_this_vault(&vault, &dst, "trial").await?;

        dst.put("trial/_oplog/y", b"other".to_vec()).await?;
        let err = require_destination_holds_only_this_vault(&vault, &dst, "trial")
            .await
            .expect_err("an object the vault did not write is still refused");
        assert!(err.to_string().contains("trial/_oplog/y"), "{err}");
        Ok(())
    }

    /// A destination holding a byte-identical part of this vault (a re-run
    /// after a partial copy) is allowed; the same key with other bytes is
    /// another vault's object and is refused.
    #[tokio::test]
    async fn a_copied_object_passes_only_while_its_bytes_match_the_vault() -> anyhow::Result<()> {
        use hippius_mem_core::BlobStore as _;

        let vault = hippius_mem_core::MemoryBlobStore::default();
        vault.put("trial/_oplog/x", b"op".to_vec()).await?;
        vault.put("trial/_oplog/z", b"later".to_vec()).await?;
        let dst = hippius_mem_core::MemoryBlobStore::default();
        dst.put("trial/_oplog/x", b"op".to_vec()).await?;
        require_destination_holds_only_this_vault(&vault, &dst, "trial").await?;

        dst.put("trial/_oplog/x", b"another op".to_vec()).await?;
        let err = require_destination_holds_only_this_vault(&vault, &dst, "trial")
            .await
            .expect_err("the same key with other bytes is another vault's object");
        assert!(err.to_string().contains("trial/_oplog/x"), "{err}");
        Ok(())
    }

    /// A re-run after a partial copy, with the trial vault written to in
    /// between: the vault's rewritten-in-place objects (a head pointer, a
    /// checkpoint) no longer match the copies, but they are this vault's own
    /// keys and the copy overwrites them. Write-once objects must still match.
    #[tokio::test]
    async fn a_rewritten_head_or_checkpoint_does_not_block_a_resumed_copy() -> anyhow::Result<()> {
        use hippius_mem_core::BlobStore as _;

        let vault = hippius_mem_core::MemoryBlobStore::default();
        let dst = hippius_mem_core::MemoryBlobStore::default();
        for (key, then, now) in [
            ("trial/_heads/ab12", "head at op 1", "head at op 2"),
            ("trial/_snapshots/00000000000000000001", "ckpt 1", "ckpt 1b"),
        ] {
            dst.put(key, then.as_bytes().to_vec()).await?;
            vault.put(key, now.as_bytes().to_vec()).await?;
        }
        vault.put("trial/_oplog/x", b"op".to_vec()).await?;
        dst.put("trial/_oplog/x", b"op".to_vec()).await?;
        require_destination_holds_only_this_vault(&vault, &dst, "trial").await?;

        dst.put("trial/_heads/cd34", b"another author".to_vec())
            .await?;
        let err = require_destination_holds_only_this_vault(&vault, &dst, "trial")
            .await
            .expect_err("a head this vault never wrote is another vault's");
        assert!(err.to_string().contains("trial/_heads/cd34"), "{err}");
        Ok(())
    }

    #[tokio::test]
    async fn probe_destination_surfaces_a_put_failure_with_guidance() {
        let err = probe_destination(&FailingPutStore, "trial")
            .await
            .expect_err("a destination that rejects the write must fail the probe");
        let rendered = err.to_string();
        assert!(
            rendered.contains("access-key-id") || rendered.contains("bucket"),
            "{rendered}"
        );
    }

    /// A `finish_upgrade` failure (build/bootstrap/doctor/sync — the most
    /// network-dependent step, run AFTER the copy and the config rewrite)
    /// must be reported as "the migration already succeeded", not as bare
    /// data loss: it must name the bucket, tell the operator NOT to re-run
    /// `upgrade`, point at `doctor` instead, and keep the underlying cause
    /// in the chain.
    #[test]
    fn describe_post_flip_failure_names_the_bucket_and_points_at_doctor() {
        let err = describe_post_flip_failure(anyhow::anyhow!("sync failed"), 5, "new-bucket");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("new-bucket"), "{rendered}");
        assert!(rendered.contains("5 object"), "{rendered}");
        assert!(rendered.contains("doctor"), "{rendered}");
        assert!(rendered.contains("do NOT re-run"), "{rendered}");
        assert!(
            rendered.contains("sync failed"),
            "the underlying cause must stay in the chain: {rendered}"
        );
    }
}
