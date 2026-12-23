//! The `hippius-mem doctor` subcommand: validate a memory-key bundle.
//!
//! Loads the same [`Config`] the server boots from and reports the non-secret
//! coordinates (bucket and `access_key_id`, or that the vault is local, and the
//! author SS58), so an operator can confirm
//! a bundle is well-formed before starting the server. Secrets (`secret`,
//! `team_key_hex`, `author_seed_hex`) are never logged.

use std::sync::Arc;

use anyhow::{Context, bail, ensure};
use hippius_mem_core::{
    AuditMembership, BlobStore, CreateOnly, HeadRegression, HeadWatermarks, Identity,
    KeyCheckMatch, KeyProbe, MemError, MemoryStore, OpLogStore, QuarantinedAuthor,
    RosterInspection, RosterStatus, SecretKey, Signer, Ss58, Standing, SuppressedTail,
    UnconfirmedPostRecoveryHintStatus, check_manifests_readable, derive_identity,
    find_suppressed_tails, key_check_key, legacy_format_wraps, load_manifest, load_manifest_pinned,
    load_member_keys, matches_published_key_check, members_ever_listed, observe_heads, open,
    probe_create_only, read_heads, read_wrapped_key, seal, wrapped_key_recipients,
};
use zeroize::Zeroizing;

use crate::config::{Config, StorageBackend, TeamProfile};
use crate::resolver::{self, GitRemoteReader, RemoteReader, Resolution};

/// Fixed, non-secret plaintext the live probe seals and reads back.
///
/// A constant sentinel — never key material — so it is safe to name in an
/// assertion message and safe to round-trip through a real gateway.
const PROBE_PLAINTEXT: &[u8] = b"hippius-mem doctor encryption-boundary probe";

/// The probe's object key below the team prefix: `{team}/` + this + a fresh
/// ULID ([`probe_key`]).
///
/// Under the team prefix, so a sub-token scoped to `{team}/` can run the probe
/// and a team's probe objects never sit at the bucket root beside another
/// team's. The `_doctor` segment starts with `_`, which the object-key layer
/// reserves for internal namespaces, so no note key parses inside it (note keys
/// are `{team}/{repo}/{mem_id}/ver_{ulid}`, and an escaped repo segment is
/// `_repo-…`), and every lister that walks `{team}/` for notes skips it. The
/// probe therefore cannot read or clobber a real note or op.
const PROBE_KEY_SEGMENT: &str = "_doctor/encryption-boundary-probe-";

/// The team-relative directories `doctor`'s probes write under: its own
/// encryption-boundary probe and the core create-only probe
/// (`hippius_mem_core`'s `{team}/_probe/`). Both delete their object after
/// use; one a refused delete leaves behind holds nothing of a vault, so
/// `upgrade` ignores these when it checks that a destination is empty.
pub(crate) const PROBE_DIRS: [&str; 2] = ["_doctor/", "_probe/"];

/// A probe object key no other run uses.
///
/// The key is per run, not fixed, because one bucket serves many machines and
/// teams: two `doctor` runs at once (two teammates, or an `upgrade` of another
/// team into the same bucket) would otherwise overwrite and delete each other's
/// sentinel, and one of them would fail with a missing object or a ciphertext
/// sealed under another team's key.
fn probe_key(team: &str) -> String {
    format!(
        "{team}/{PROBE_KEY_SEGMENT}{}",
        hippius_mem_core::Ulid::new()
    )
}

/// Non-secret outcome of a successful encryption-boundary probe.
///
/// Carries only the sealed byte count — a size, never any key, ciphertext, or
/// plaintext — so it is safe to log. The type deliberately holds no secret so a
/// secret cannot reach a log line even by mistake.
#[derive(Debug, Clone, Copy)]
struct ProbeReport {
    /// Ciphertext bytes written to the gateway (nonce + sealed body + tag).
    bytes_written: usize,
}

/// Run the `doctor` subcommand over the args following `doctor`.
///
/// Loads the config via [`Config::from_env_and_file`] (`HIPPIUS_MEM_CONFIG`,
/// else the user-global file, else a working-directory file only when the user
/// has no config) and runs the checks of [`run_for_config`]. Callers
/// that already hold a validated [`Config`] — because they just built or wrote
/// it themselves, so re-resolving it from the environment/cwd could pick up a
/// DIFFERENT file — should call [`run_for_config`] directly instead (see
/// `quickstart::probe_fresh_trial`, which must probe the exact bytes it just
/// wrote, not whatever `Config::from_env_and_file` separately resolves).
///
/// # Errors
///
/// Returns an error if an unknown argument is passed, the configuration is
/// missing or malformed, the launch repo routes to no team profile (memory
/// disabled here), the author identity cannot be derived from
/// `author_seed_hex`, Hermes is present but unwired, or (`--strict`) a
/// security finding was reported or a security check could not run.
const DOCTOR_HELP: &str = "\
Usage: hippius-mem doctor [OPTIONS]

Validate the resolved hippius-mem profile, key material, agent/hook wiring, and
(unless --offline) the live storage encryption boundary.

Without --offline, doctor WRITES: it stores and deletes a probe object under
<team>/_doctor/ and <team>/_probe/ in the bucket, and advances this machine's
head-watermark state for the team.

Options:
  --offline    Validate local config and wiring only; skip the live storage
               probe (no bucket reads or writes)
  --strict     Exit non-zero when a forged or unauthorized key wrap, a team
               member's broken op-log chain, or a security check that could
               not run is reported
  --json       Also print the result as JSON on stdout; the exit code is the
               same as without it
  -h, --help   Print this help message
";

fn write_doctor_help() -> anyhow::Result<()> {
    use std::io::Write as _;

    let mut out = std::io::stdout().lock();
    out.write_all(DOCTOR_HELP.as_bytes())
        .context("writing doctor help to stdout failed")?;
    out.flush().context("flushing stdout failed")
}

pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = Options::parse(args)? else {
        return write_doctor_help();
    };
    if !opts.json {
        return diagnose(&opts, &mut Summary::default()).await;
    }
    crate::logging::start_capture();
    let mut summary = Summary::default();
    let result = diagnose(&opts, &mut summary).await;
    let messages = crate::logging::take_captured();
    crate::cli::print_json(&serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "ok": result.is_ok(),
        "error": result.as_ref().err().map(|err| format!("{err:#}")),
        "offline": opts.offline,
        // As text: a path that is not UTF-8 has no JSON form.
        "config_file": summary.config_file.as_ref().map(|path| path.display().to_string()),
        "profile": summary.profile,
        "strict_findings": summary.strict_findings,
        "messages": messages,
    }))?;
    result
}

/// What `--json` reports besides the messages; filled in as far as the run got.
#[derive(Debug, Default)]
struct Summary {
    /// The config file the run loaded, or `None` when the settings came from
    /// the environment or none could be loaded.
    config_file: Option<std::path::PathBuf>,
    /// The name of the profile the run diagnosed.
    profile: Option<String>,
    /// The lines `--strict` fails on, listed with or without it.
    strict_findings: Vec<String>,
}

/// The checks of [`run`], which describes them and their errors.
async fn diagnose(opts: &Options, summary: &mut Summary) -> anyhow::Result<()> {
    // Before the load, which fails outright for a user whose only config is
    // the custom path the daemon pins.
    #[cfg(feature = "http-mcp")]
    if let Some(home) = crate::setup::home_dir()
        && let Some(line) =
            daemon_config_mismatch_line(&home, &crate::config::resolve_config_file())
    {
        tracing::warn!("{line}");
    }
    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    report_config_source(&cfg);
    summary.config_file.clone_from(&cfg.source_path);
    for line in local_file_permission_lines(&cfg) {
        tracing::warn!("{line}");
    }

    // Not in `run_for_config`: quickstart probes before it wires agents.
    // Recorded, not returned: the remaining checks still run, and the run
    // fails at the end.
    let hermes = check_hermes_wiring();
    report_mcp_adapter_warnings();
    report_hook_script_drift();
    report_hook_jq_availability();
    if cfg.update_check
        && let Some(latest) = hippius_mem::update_notice::available()
    {
        tracing::info!("update: {}", hippius_mem::update_notice::notice(&latest));
    }

    let profile = resolve_bound_profile(&cfg);
    let checks = match &profile {
        Ok(profile) => {
            summary.profile = Some(profile.name.clone());
            run_checks(&cfg, profile, opts.offline, &mut summary.strict_findings).await
        }
        Err(_) => Ok(()),
    };
    match (profile, checks, hermes) {
        (Err(err), _, hermes) | (_, Err(err), hermes) => {
            if let Err(hermes) = hermes {
                tracing::error!("{hermes:#}");
            }
            return Err(err);
        }
        (Ok(_), Ok(()), Err(hermes)) => return Err(hermes),
        (Ok(_), Ok(()), Ok(())) => {}
    }
    if opts.strict && !summary.strict_findings.is_empty() {
        bail!(
            "--strict: {} security finding(s) or skipped security check(s) above",
            summary.strict_findings.len()
        );
    }
    Ok(())
}

/// Name the config file this run loaded, so a user can tell their own config
/// from one a repository supplied; nothing from inside the file is echoed
/// here. With no file, say the settings came from the environment.
fn report_config_source(cfg: &Config) {
    if let Some(path) = &cfg.source_path {
        tracing::info!("config: {}", crate::config::quote_path(path));
    } else {
        tracing::info!("config: no file; settings come from HIPPIUS_MEM_* variables");
    }
}

/// A warning when the installed `serve` unit pins a config file that may not
/// be the one commands run from this shell load (`choice`). Hooks and bare
/// commands never see the daemon's pin, so with a custom config path they may
/// find no config of their own, and inside a repository that ships a
/// `hippius-mem.toml` load that file instead; exporting the same
/// `HIPPIUS_MEM_CONFIG` in the shell profile closes it. `None` when no unit is
/// installed or it pins the same file (see [`same_config_file`]).
#[cfg(feature = "http-mcp")]
fn daemon_config_mismatch_line(
    home: &std::path::Path,
    choice: &crate::config::ConfigChoice,
) -> Option<String> {
    let pinned = match crate::setup::daemon_unit_config_path(home)? {
        crate::setup::DaemonUnitConfig::Path(pinned) => pinned,
        crate::setup::DaemonUnitConfig::HandEdited => {
            return Some(
                "WARN: the installed hippius-mem daemon unit was edited by hand: its \
                 HIPPIUS_MEM_CONFIG holds a systemd specifier, so doctor cannot tell which \
                 config file the daemon uses, or whether commands and hooks started from this \
                 shell use the same one. Export HIPPIUS_MEM_CONFIG=<the daemon's config file> in \
                 your shell profile, or re-run `hippius-mem install`"
                    .to_owned(),
            );
        }
    };
    (!same_config_file(&pinned, &choice.path)).then(|| {
        format!(
            "WARN: the installed hippius-mem daemon is set to use the config file {pinned}, which \
             may not be {path}, the one commands and hooks started from this shell resolve{origin}. \
             If they differ, those commands do not see the daemon's config, and inside a \
             repository that ships a hippius-mem.toml (with no user config at the default path) \
             they load that file instead. Export HIPPIUS_MEM_CONFIG={pinned} in your shell \
             profile, or move that file to the default path",
            pinned = crate::config::quote_path(&pinned),
            path = crate::config::quote_path(&choice.path),
            origin = match choice.origin {
                crate::config::ConfigOrigin::WorkingDirectory => " (a working-directory file)",
                crate::config::ConfigOrigin::None => " (no file there)",
                crate::config::ConfigOrigin::Explicit | crate::config::ConfigOrigin::Global => "",
            },
        )
    })
}

/// Whether `a` and `b` name one file: compared canonically (symbolic links
/// and relative spellings resolved) when both resolve, else as text.
#[cfg(feature = "http-mcp")]
fn same_config_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// CFG-02: one line per local file or directory that holds a secret or
/// security state and that other users may read or change: the daemon
/// bearer-token file and each profile's state directory. The config file is
/// judged (and warned about, once) when it is loaded. Never prints a file's
/// contents.
fn local_file_permission_lines(cfg: &Config) -> Vec<String> {
    let mut lines = Vec::new();
    #[cfg(feature = "http-mcp")]
    {
        let token = crate::http_mcp::default_token_path_from_env();
        lines.extend(private_path_line("the daemon bearer-token file", &token));
    }
    for profile in cfg.all_profiles() {
        if let Some(dir) = crate::config::state_dir_for(&profile.name) {
            lines.extend(private_path_line(
                &format!("team {:?}'s state directory", profile.name),
                &dir,
            ));
        }
    }
    lines
}

/// A warning when `path` exists and another user owns it, or (Unix) other
/// users may read or write it; `None` when it is private or absent.
fn private_path_line(what: &str, path: &std::path::Path) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    let shown = crate::config::quote_path(path);
    if !hippius_mem_core::fs_owner::owned_by_this_user(&metadata) {
        return Some(format!(
            "WARN: {what} {shown} belongs to another user, who can change it"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Some(format!(
                "WARN: {what} {shown} is open to other users (mode {mode:o}); run: chmod {} {shown}",
                if metadata.is_dir() { "700" } else { "600" }
            ));
        }
    }
    None
}

/// Emit advisory warnings when any wired MCP client config points at a missing
/// `command` binary on disk or carries a stale HTTP `Bearer` token compared to
/// the active daemon `mcp-token` file.
fn report_mcp_adapter_warnings() {
    let Some(home) = crate::setup::home_dir() else {
        return;
    };
    let token_path = std::env::var_os("HIPPIUS_MEM_TOKEN_FILE")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            crate::setup::mcp::resolved_global_config_path()
                .and_then(|cfg| cfg.parent().map(|dir| dir.join("mcp-token")))
        });
    let expected_token = token_path
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    for warning in crate::setup::adapter_wiring_warnings(&home, expected_token.as_deref()) {
        tracing::warn!("{warning}");
    }
}

/// Emit an advisory warning when `.claude/hooks` is present in the current
/// directory while `jq` cannot be found on `PATH`.
fn report_hook_jq_availability() {
    let Ok(cwd) = std::env::current_dir() else {
        return;
    };
    let path_env = std::env::var_os("PATH");
    if let Some(warning) = hook_jq_warning(&cwd, path_env.as_deref()) {
        tracing::warn!("{warning}");
    }
}

/// Pure inner check for [`report_hook_jq_availability`]: returns an advisory
/// warning message when `<cwd>/.claude/hooks` exists and `jq` is absent from
/// `path_env`.
fn hook_jq_warning(
    cwd: &std::path::Path,
    path_env: Option<&std::ffi::OsStr>,
) -> Option<&'static str> {
    if !cwd.join(".claude/hooks").exists() || jq_on_path(path_env) {
        return None;
    }
    Some(
        "`.claude/hooks` is installed in this repo, but `jq` was not found on PATH — \
         Claude/Grok recall/remember hooks degrade to inactive without `jq`",
    )
}

/// Whether an executable `jq` binary appears in any directory of `path_env`.
pub(crate) fn jq_on_path(path_env: Option<&std::ffi::OsStr>) -> bool {
    let Some(path_env) = path_env else {
        return false;
    };
    let candidates: &[&str] = if cfg!(windows) {
        &["jq.exe", "jq.cmd", "jq.bat", "jq"]
    } else {
        &["jq"]
    };
    std::env::split_paths(path_env).any(|dir| {
        candidates
            .iter()
            .any(|name| is_executable_file(&dir.join(name)))
    })
}

fn is_executable_file(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Warn when a hook file in the launch repo is not the shim this binary
/// installs, naming `init` as the way to replace it.
///
/// A warning, never a failure: the file is a full script from a release before
/// shims that no session has upgraded yet, or one the user edited, and an
/// edited one is theirs to keep. An unreadable file is warned about for the
/// same reason: it does not make the config or the gateway, which the rest of
/// `doctor` checks, any less valid.
fn report_hook_script_drift() {
    match crate::setup::hook_scripts_differing_from_binary() {
        Ok(differing) if differing.is_empty() => {}
        Ok(differing) => tracing::warn!(
            "hooks: {} are not the hook shims this binary ({}) installs: they were edited, or \
             0.12.0 or earlier wrote them and no session has started here since (an unedited \
             one is replaced at the next session start). An edited one stays as it is and does \
             not follow the binary. Run `hippius-mem init` in this repo to replace them (this \
             overwrites local edits), then commit the change",
            differing.join(", "),
            env!("CARGO_PKG_VERSION"),
        ),
        Err(err) => tracing::warn!("hooks: cannot compare the installed scripts: {err:#}"),
    }
}

/// Run the doctor checks against an already-resolved `cfg`, skipping
/// [`Config::from_env_and_file`]'s own env/cwd resolution entirely.
///
/// The profile diagnosed is resolved from the LAUNCH repo's git remote exactly
/// as [`crate::resolver::resolve`] does for the server ([`crate::main`]'s
/// `resolve_and_build_store`) — not the flat/primary profile — so a `[[teams]]`
/// profile whose bucket doesn't match its sub-token's scope is the one probed
/// when standing in that repo, instead of doctor silently checking a different,
/// healthy profile while the real one 403s at runtime (finding [13]). With
/// `offline = true` the check stops after the offline validation; otherwise it
/// runs the live gateway/local-disk probe. Client wiring (Hermes plugin) is
/// [`run`]'s job, not this one.
///
/// # Errors
///
/// Returns an error if the launch repo routes to no team profile (memory
/// disabled here), the author identity cannot be derived from
/// `author_seed_hex`, or (unless `offline`) the live probe fails.
pub(crate) async fn run_for_config(cfg: &Config, offline: bool) -> anyhow::Result<()> {
    let profile = resolve_bound_profile(cfg)?;
    run_for_profile(cfg, &profile, offline).await
}

/// Run the full `doctor` validation & optional live encryption-boundary probe
/// against an explicit `profile` (rather than resolving from cwd's git remote).
///
/// # Errors
///
/// Returns an error if key derivation fails or (unless `offline`) the live probe fails.
pub(crate) async fn run_for_profile(
    cfg: &Config,
    profile: &TeamProfile,
    offline: bool,
) -> anyhow::Result<()> {
    run_checks(cfg, profile, offline, &mut Vec::new()).await
}

/// [`run_for_profile`], adding the lines `--strict` fails on to `strict`, also
/// when a later check fails the run.
///
/// # Errors
///
/// As [`run_for_profile`].
async fn run_checks(
    cfg: &Config,
    profile: &TeamProfile,
    offline: bool,
    strict: &mut Vec<String>,
) -> anyhow::Result<()> {
    // Deriving the signer proves `author_seed_hex` yields a usable sr25519
    // identity and hands us the SS58 to report. The SS58 is bound to the seed by
    // construction (see `Sr25519Signer`), so it is safe, non-secret output.
    let signer = profile
        .signer()
        .context("deriving the author identity from author_seed_hex failed")?;
    let author = signer.author_ss58();

    // `offline_report_lines` is handed only public coordinates — never `&cfg` or
    // `&profile` — so a secret field cannot reach the report even by mistake. The
    // profile name is the first line, so the operator sees WHICH profile this run
    // diagnosed before the coordinates that name resolved to.
    for line in offline_report_lines(
        &profile.name,
        (profile.storage == StorageBackend::S3)
            .then_some((profile.bucket.as_str(), profile.access_key_id.as_str())),
        author.as_str(),
    ) {
        tracing::info!("{line}");
    }
    // A config a repository supplied could send this machine's requests to
    // another gateway; a non-default endpoint is called out, not just listed.
    if profile.storage == StorageBackend::S3 && cfg.s3_endpoint != DEFAULT_S3_ENDPOINT {
        tracing::warn!(
            "s3_endpoint: {} is not the Hippius gateway ({DEFAULT_S3_ENDPOINT}); every request \
             of this profile, signed with its credentials, goes there",
            cfg.s3_endpoint.escape_debug()
        );
    }

    if offline {
        tracing::info!("offline check passed; skipping live gateway probe");
        return Ok(());
    }

    probe_live(cfg, profile, strict).await
}

/// Resolve the team profile bound for the current working directory's git
/// remote — the SAME routing [`crate::main`]'s `resolve_and_build_store` uses to
/// pick which profile the server binds, so `doctor` diagnoses exactly the
/// profile the server would.
///
/// Thin: reads the one live seam (the cwd's git remote) and hands off to
/// [`resolve_profile_for_remote`], which carries all the testable logic. Kept
/// separate so a test can drive the routing decision with an explicit `remote`
/// instead of depending on the test runner's own git checkout.
///
/// # Errors
///
/// Returns an error if the repo routes to no team profile (memory disabled for
/// this repo, per [`crate::resolver::DisabledReason`]).
fn resolve_bound_profile(cfg: &Config) -> anyhow::Result<TeamProfile> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let remote = GitRemoteReader.origin_url(&cwd);
    resolve_profile_for_remote(cfg, remote.as_deref())
}

/// Resolve the team profile bound for `remote` (a git `origin` URL, or `None`
/// for no/unreadable remote), the remote-independent half of
/// [`resolve_bound_profile`].
///
/// Returns an owned, cloned [`TeamProfile`] rather than a borrow of
/// [`Config::all_profiles`]'s local `Vec`: that `Vec` is rebuilt fresh on every
/// call and dropped at the end of this function, so a borrow from it cannot
/// outlive the function. `doctor` is a one-shot CLI command resolving exactly
/// one profile, so one small clone (a handful of `String` fields) is simpler
/// and cheaper than restructuring the caller around the borrow's lifetime.
///
/// # Errors
///
/// Returns an error if `remote` routes to no team profile (memory disabled for
/// this repo, per [`crate::resolver::DisabledReason`]).
fn resolve_profile_for_remote(cfg: &Config, remote: Option<&str>) -> anyhow::Result<TeamProfile> {
    let profiles = cfg.all_profiles();
    match resolver::resolve(&profiles, remote) {
        Resolution::Bound(profile) => Ok(profile.clone()),
        Resolution::Disabled(reason) => {
            bail!("team memory is disabled for this repository: {reason}")
        }
    }
}

/// Parsed `doctor` arguments.
struct Options {
    /// Run only the offline bundle validation, skipping the live gateway probe.
    offline: bool,
    /// Exit non-zero on a security finding or a skipped security check.
    strict: bool,
    /// Print the result as JSON on stdout as well.
    json: bool,
}

impl Options {
    /// Parse `[--offline] [--strict] [--json] [-h|--help]`; `None` when help
    /// was asked for.
    fn parse(args: &[String]) -> anyhow::Result<Option<Self>> {
        let mut help = false;
        let mut offline = false;
        let mut strict = false;
        let mut json = false;
        for arg in args {
            match arg.as_str() {
                "-h" | "--help" => help = true,
                "--offline" => offline = true,
                "--strict" => strict = true,
                "--json" => json = true,
                other => {
                    let flag = crate::cli::scrub_flag_value(other);
                    bail!(
                        "unknown doctor argument `{flag}`; usage: doctor [--offline] [--strict] \
                         [--json] [-h|--help]"
                    )
                }
            }
        }
        Ok((!help).then_some(Self {
            offline,
            strict,
            json,
        }))
    }
}

/// Hermes plugin / sidecar / `memory.provider` for the `doctor` CLI.
///
/// Skip when Hermes is absent; fail when it is present but incomplete.
/// `$HOME` unset is treated as absent (do not fail doctor).
fn check_hermes_wiring() -> anyhow::Result<()> {
    let Some(home) = crate::setup::home_dir() else {
        return Ok(());
    };
    apply_hermes_wiring(crate::setup::hermes::wiring_status(
        &home,
        std::env::var_os("HERMES_HOME").as_deref(),
    ))
}

/// Report or fail on [`crate::setup::hermes::wiring_status`].
///
/// `Absent` is silent. `Wired` logs one info line. `Outdated` warns: updating
/// the binary does not update the plugin. `OtherProvider` warns
/// (install will not clobber honcho/mem0/…). `Incomplete` fails the run so
/// `doctor --offline` is not a green light for a Hermes agent that skipped
/// `install --agent hermes`.
fn apply_hermes_wiring(status: crate::setup::hermes::HermesWiring) -> anyhow::Result<()> {
    use crate::setup::hermes::HermesWiring;

    match status {
        HermesWiring::Absent => Ok(()),
        HermesWiring::Wired => {
            tracing::info!("hermes: memory provider wired");
            Ok(())
        }
        HermesWiring::Outdated => {
            tracing::warn!(
                "hermes: the plugin is not the one this hippius-mem ships, so its fixes are \
                 missing; run `hippius-mem install --agent hermes` (with the `--hermes-*` flags \
                 you installed with, if any), then restart Hermes"
            );
            Ok(())
        }
        HermesWiring::OtherProvider(name) => {
            tracing::warn!(
                "hermes: memory.provider is {name}; hippius-mem will not replace another \
                 provider. Switch with `hermes config set memory.provider hippius-mem` and \
                 re-run `hippius-mem install --agent hermes`"
            );
            Ok(())
        }
        HermesWiring::Incomplete { reasons } => {
            bail!(
                "Hermes is present but hippius-mem is not wired ({}); run: \
                 hippius-mem install --agent hermes (then restart Hermes so the plugin loads)",
                reasons.join(", ")
            );
        }
    }
}

/// Build the non-secret lines of the doctor report.
///
/// Takes only public coordinates — never `&Config`/`&TeamProfile` — so a
/// secret (`secret`, `team_key_hex`, `author_seed_hex`) is structurally
/// impossible to include in the report this produces. `profile_name` is first so
/// the report always names which profile it diagnosed (finding [13]).
///
/// The `access_key_id` is masked to its first four characters: enough to tell
/// two sub-tokens apart, not the whole identifier a terminal log or a pasted
/// report would otherwise carry. A local vault has neither a bucket nor a key
/// (`None`). Values are escaped, so a config value cannot forge another report
/// line.
fn offline_report_lines(
    profile_name: &str,
    bucket_and_key: Option<(&str, &str)>,
    author_ss58: &str,
) -> Vec<String> {
    let mut lines = vec![format!("profile: {}", profile_name.escape_debug())];
    if let Some((bucket, access_key_id)) = bucket_and_key {
        lines.push(format!("bucket: {}", bucket.escape_debug()));
        lines.push(format!(
            "access_key_id: {}",
            mask_access_key_id(access_key_id)
        ));
    } else {
        lines.push("storage: local (a vault on this machine)".to_owned());
    }
    lines.push(format!("author_ss58: {author_ss58}"));
    lines
}

/// `access_key_id` cut to its first four characters plus its length.
fn mask_access_key_id(access_key_id: &str) -> String {
    let count = access_key_id.chars().count();
    if count <= 4 {
        return format!("<{count} characters>");
    }
    let head: String = access_key_id.chars().take(4).collect::<String>();
    format!("{}… ({count} characters)", head.escape_debug())
}

/// The gateway a profile uses unless its config names another.
const DEFAULT_S3_ENDPOINT: &str = "https://s3.hippius.com";

/// The manifest- and wrap-based checks of [`probe_live`] (no team key
/// needed), under the profile's founder pins: the removed-member,
/// unrotated-removal, unsigned-wrap and post-quantum checks for the current
/// `epoch` (skipped when it is unknown), then the legacy-format wrap check.
async fn manifest_check_lines(
    blob: &dyn BlobStore,
    profile: &TeamProfile,
    epoch: Option<u64>,
) -> Vec<Finding> {
    let team = profile.name.as_str();
    let founder = profile.founder().ok().flatten();
    let founder_pq = profile.founder_pq().unwrap_or_else(|err| {
        tracing::warn!("{err}");
        None
    });
    let (founder, founder_pq) = (founder.as_ref(), founder_pq.as_ref());
    let mut lines = Vec::new();
    // The checks below read a manifest they cannot fetch as an older one or none.
    if let Err(err) = check_manifests_readable(blob, team).await {
        lines.push(skipped_line(
            "the manifest-based checks against the newest manifest",
            &err,
        ));
    }
    if let Some(epoch) = epoch {
        lines.extend(
            removed_member_still_holds_key_lines(blob, team, founder, founder_pq, epoch).await,
        );
        lines.extend(unrotated_removal_lines(blob, team, founder, founder_pq, epoch).await);
        // This check never decrypts a wrap (no team key needed), only checks
        // its provisioner signature and, against the live manifest, its
        // authorization, so it reports independently of the encryption probe.
        lines.extend(
            unsigned_or_unauthorized_wrapped_key_lines(blob, team, founder, founder_pq, epoch)
                .await,
        );
        lines.extend(post_quantum_lines(blob, team, founder, founder_pq, epoch).await);
        lines.extend(post_quantum_signature_lines(blob, team, founder, founder_pq, epoch).await);
    }
    lines.extend(legacy_format_wrap_line(blob, team, founder, founder_pq).await);
    lines
}

/// Run the live encryption-boundary probe against the configured backend.
///
/// Builds the same [`SecretKey`] and blob store the server boots from FOR THE
/// RESOLVED PROFILE — `profile`'s bucket/credentials (or, for a local trial
/// profile, its trial-vault root), not the flat/primary config — then
/// delegates to [`probe_encryption_boundary`]. The blob store itself comes
/// from [`TeamProfile::build_blob_store`], the SAME construction
/// [`TeamProfile::build_store`] uses, rather than a doctor-local copy of that
/// match: `probe_live` used to hand-roll its own, and had twice drifted from
/// it — see [`TeamProfile::build_blob_store`]'s doc for both. Sharing the one
/// function is what makes "probes the exact store the server would bind" true
/// rather than aspirational. On success it logs a non-secret line carrying
/// only the sealed byte count.
///
/// # Errors
///
/// Returns an error if the team key cannot be derived, the local trial root
/// cannot be resolved (a local trial profile with no `local_root` and no
/// `XDG_CACHE_HOME`/`HOME`), or the seal/put/get/open round-trip in
/// [`probe_encryption_boundary`] fails.
async fn probe_live(
    cfg: &Config,
    profile: &TeamProfile,
    strict: &mut Vec<String>,
) -> anyhow::Result<()> {
    let key = profile
        .team_key()
        .context("deriving the team key from team_key_hex failed")?;
    let cache_root = profile
        .cache_root_key()
        .context("deriving the local cache key failed")?;
    let blob: Arc<dyn BlobStore> = profile
        .build_blob_store(cfg, &cache_root)
        .context("building the blob store for the resolved profile failed")?;

    let store = key_probe_store(cfg, profile).await?;
    // The team's current epoch: the newest one a wrap the founder or the
    // recovery key signed names, as the server counts it, so an object anyone
    // with bucket write can put under `_keys/` does not choose which epoch the
    // checks below look at. `None` when the lookup fails: the checks that need
    // it are then skipped, and the storage probe reports the fault.
    let epoch = match store.newest_provisioned_epoch(0).await {
        Ok(newest) => Some(newest.unwrap_or(0)),
        Err(err) => {
            emit(
                skipped_line(
                    "the removed-member, unrotated-removal, wrap-provisioner and post-quantum \
                     checks (they need the team's current key epoch)",
                    &err,
                ),
                strict,
            );
            None
        }
    };

    // Checked ahead of the encryption probe, and independently of its outcome:
    // no team key needed, only manifest/bucket reads, so it is still reported
    // when the probe below fails.
    for line in manifest_check_lines(blob.as_ref(), profile, epoch).await {
        emit(line, strict);
    }

    // Read-only confirmed-roster status for S3 team profiles: never acquires
    // the admin lock, never creates or modifies `confirmed-roster.json`, and
    // never fails `doctor` on an unconfirmed member machine.
    if profile.storage == StorageBackend::S3 {
        report_confirmed_roster_status(&store).await;
    }

    // Same best-effort placement and reasoning again: the op-log read needs no
    // team key, so a broken author chain and a truncated tail are reported whether
    // or not the encryption probe below succeeds.
    for line in profile_op_log_lines(&store, Arc::clone(&blob), profile).await {
        emit(line, strict);
    }

    // Checked here, reported after the probes below, so a machine that cannot
    // open the newest epoch still sees what else is wrong.
    let author = profile
        .signer()
        .context("deriving the author identity from author_seed_hex failed")?
        .author_ss58();
    let author_seed = profile
        .author_seed()
        .context("decoding author_seed_hex failed")?;
    let seed_identity = Identity::from_seed(author_seed, crate::admin::HIPPIUS_SS58_PREFIX)
        .context("deriving the X25519 identity from author_seed_hex failed")?;
    let mnemonic = std::env::var("HIPPIUS_MEM_MNEMONIC")
        .ok()
        .map(Zeroizing::new)
        .filter(|value| !value.trim().is_empty());
    let newest_epoch = match epoch {
        Some(epoch) if epoch > 0 => {
            newest_epoch_key_line(
                blob.as_ref(),
                &store,
                epoch,
                &author,
                mnemonic.as_deref().map(String::as_str),
                &seed_identity,
            )
            .await
        }
        Some(_) | None => None,
    };

    // A store of its own, because loading the rotated keys changes the ring and
    // write epoch the key probes below run against.
    let reader = match key_probe_store(cfg, profile).await {
        Ok(reader) => Some(reader),
        Err(err) => {
            let skipped =
                Finding::skipped(&format!("the keyless-epoch and member-key checks: {err:#}"));
            emit(skipped, strict);
            None
        }
    };
    if let Some(reader) = &reader {
        crate::admin::bootstrap_epochs_for_profile(reader, profile, cfg.max_epoch).await;
        for line in keyless_epoch_lines(reader, &author, mnemonic.is_some()).await {
            emit(line, strict);
        }
        report_member_key_commitment(reader, profile, strict).await;
    }

    let probed = if let Some(key) = key {
        probe_storage_then_team_key(blob.as_ref(), &profile.name, &key, &store, epoch).await
    } else {
        report_keyless_member(blob.as_ref(), &profile.name, &author, reader.as_ref()).await
    }
    .map_err(with_clock_hint);
    if let Some(line) = newest_epoch {
        // A failing probe would otherwise propagate first and this held FAIL
        // would never be printed; print it, then report whichever came first.
        if let Err(err) = probed {
            tracing::error!("{line}");
            return Err(err);
        }
        bail!("{line}");
    }
    probed
}

/// Name the fix when the gateway refused a request because this machine's clock
/// is off, which its error code states and its symptoms (every call fails with a
/// valid credential) do not.
fn with_clock_hint(err: anyhow::Error) -> anyhow::Error {
    if format!("{err:#}").contains("RequestTimeTooSkewed") {
        err.context(
            "this machine's clock differs too much from the storage gateway's; turn on automatic \
             time (NTP) and run `hippius-mem doctor` again",
        )
    } else {
        err
    }
}

/// [`op_log_integrity_lines`] for `profile`, with the marks, membership and
/// own identity the server uses.
///
/// The SAME marks the server advances (one file per team, resolved
/// identically), so a `doctor` run both reports a rolled-back head and keeps
/// the machine's memory of the honest heads current. `None` means no state
/// directory resolved; the head-regression check is then inert, which
/// `build_store` warns about on the serve path.
async fn profile_op_log_lines(
    store: &MemoryStore,
    blob: Arc<dyn BlobStore>,
    profile: &TeamProfile,
) -> Vec<Finding> {
    let watermarks = profile.head_watermarks();
    let membership = store
        .head_mark_membership()
        .await
        .map_err(|err| err.to_string());
    let own = profile.signer().ok().map(|signer| signer.author_ss58());
    op_log_integrity_lines(
        blob,
        &profile.name,
        watermarks.as_deref(),
        membership
            .as_ref()
            .map(Option::as_ref)
            .map_err(String::as_str),
        own.as_ref(),
    )
    .await
}

/// Log a check's line, and keep it for `--strict` when its [`Severity`]
/// fails a strict run.
fn emit(line: Finding, strict: &mut Vec<String>) {
    tracing::warn!("{line}");
    if line.fails_strict() {
        strict.push(line.text);
    }
}

/// Log one read-only line summarizing this machine's local confirmed-roster
/// state relative to the bucket. Never fails `doctor` and never writes local
/// or bucket state.
async fn report_confirmed_roster_status(store: &MemoryStore) {
    match store.inspect_roster().await {
        Ok(inspection) => {
            let (warn, line) = confirmed_roster_doctor_line(&inspection);
            if warn {
                tracing::warn!("{line}");
            } else {
                tracing::info!("{line}");
            }
            if let Some(size_warning) = confirmed_roster_size_warning_line(&inspection) {
                tracing::warn!("{size_warning}");
            }
            for post_recovery_warning in confirmed_roster_post_recovery_warning_lines(&inspection) {
                tracing::warn!("{post_recovery_warning}");
            }
            for unconfirmed_hint in confirmed_roster_unconfirmed_hint_lines(&inspection) {
                tracing::warn!("{unconfirmed_hint}");
            }
        }
        Err(err) => {
            tracing::warn!("confirmed_roster: could not inspect bucket ({err})");
        }
    }
}

/// Optional read-only warning lines when confirmed roster history reveals
/// earlier-provisioner wraps above the newest currently accepted epoch.
fn confirmed_roster_post_recovery_warning_lines(inspection: &RosterInspection) -> Vec<String> {
    let Some(warning) = &inspection.post_recovery_wraps else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    if let Some(historical_epoch) = warning.historical_epoch {
        lines.push(format!(
            "confirmed_roster: earlier, no longer accepted provisioner signed a wrap at epoch \
             {historical_epoch} (above newest accepted epoch {}) — nobody should restart member \
             sessions or write new notes until the current founder runs `hippius-mem rotate`",
            warning.newest_accepted_epoch
        ));
    }
    if let Some(huge_epoch) = warning.ignored_huge_epoch {
        lines.push(format!(
            "confirmed_roster: historical-only wrap at epoch {huge_epoch} exceeds the \
             1,000,000-epoch window above epoch {} and will be ignored by rotation",
            warning.newest_accepted_epoch
        ));
    }
    lines
}

/// Optional unconfirmed read-only warning lines inferred from bucket manifests
/// (never trusted, never blocks, never changes `doctor`'s exit code).
fn confirmed_roster_unconfirmed_hint_lines(inspection: &RosterInspection) -> Vec<String> {
    match &inspection.unconfirmed_post_recovery_hint {
        UnconfirmedPostRecoveryHintStatus::None => Vec::new(),
        UnconfirmedPostRecoveryHintStatus::Hint(hint) => {
            let mut lines = Vec::new();
            if let Some(hinted_epoch) = hint.hinted_epoch {
                lines.push(format!(
                    "confirmed_roster: UNCONFIRMED hint — a bucket manifest suggests an earlier \
                     founder that signed a wrap at epoch {hinted_epoch} (above newest accepted \
                     epoch {}); this could not be confirmed from local roster history. If this \
                     team ran `recover` with 0.8.1 or earlier after rotating its key and has not \
                     rotated since, nobody should restart sessions or write notes until the \
                     current founder runs `hippius-mem rotate`; otherwise all other commands keep \
                     working",
                    hint.newest_accepted_epoch
                ));
            }
            if let Some(huge_epoch) = hint.ignored_huge_epoch {
                lines.push(format!(
                    "confirmed_roster: UNCONFIRMED predecessor wrap at epoch {huge_epoch} exceeds \
                     the 1,000,000-epoch window above epoch {} and will be ignored by rotation",
                    hint.newest_accepted_epoch
                ));
            }
            lines
        }
        UnconfirmedPostRecoveryHintStatus::CheckFailed(detail) => vec![format!(
            "confirmed_roster: unconfirmed post-recovery wrap check could not run ({detail})"
        )],
    }
}

/// Optional warning line when `confirmed-roster.json` reaches 75% or more of
/// its configured byte limit.
fn confirmed_roster_size_warning_line(inspection: &RosterInspection) -> Option<String> {
    let size = inspection.file_size?;
    if !size.is_near_limit() {
        return None;
    }
    Some(format!(
        "confirmed_roster: local file is at {}% of the {}-byte limit ({} / {} bytes); founder \
         actions will refuse before writing to the bucket once the limit is reached",
        size.percent(),
        size.cap,
        size.bytes,
        size.cap,
    ))
}

/// Format the read-only `doctor` line for a [`RosterInspection`].
///
/// Returns `(is_warning, line)`. An unconfirmed machine (the normal state on
/// member machines that never run founder commands) returns `is_warning = false`
/// and never affects `doctor`'s exit code.
fn confirmed_roster_doctor_line(inspection: &RosterInspection) -> (bool, String) {
    match &inspection.status {
        RosterStatus::Confirmed {
            saved_tip_version,
            tip,
            extended: true,
            ..
        } => (
            false,
            format!(
                "confirmed_roster: confirmed at v{saved_tip_version}; bucket has valid newer tip \
                 v{}",
                tip.version
            ),
        ),
        RosterStatus::Confirmed {
            saved_tip_version,
            extended: false,
            ..
        } => (
            false,
            format!("confirmed_roster: confirmed at v{saved_tip_version}"),
        ),
        RosterStatus::ConfirmedNoManifest {
            bucket_tip: None, ..
        } => (
            false,
            "confirmed_roster: confirmed (no manifest yet)".to_owned(),
        ),
        RosterStatus::ConfirmedNoManifest {
            bucket_tip: Some(tip),
            ..
        } => (
            true,
            format!(
                "confirmed_roster: confirmed as no-manifest, but bucket now has v{} — inspect \
                 with `hippius-mem admin roster show` and confirm before founder commands",
                tip.version
            ),
        ),
        RosterStatus::NotConfirmed { tip: Some(tip), .. } => (
            false,
            format!(
                "confirmed_roster: not confirmed on this machine (bucket tip v{}; run \
                 `hippius-mem admin roster show` before founder commands)",
                tip.version
            ),
        ),
        RosterStatus::NotConfirmed {
            tip: None,
            first_time_setup: true,
            ..
        } => (
            false,
            "confirmed_roster: nothing to confirm (no membership manifests or wrapped team keys \
             were found for this team; notes were not checked by this step). If this team has \
             published a manifest or rotated its key before, run `hippius-mem admin roster show` \
             and do not run founder commands"
                .to_owned(),
        ),
        RosterStatus::NotConfirmed {
            tip: None,
            first_time_setup: false,
            ..
        } => (
            false,
            "confirmed_roster: not confirmed on this machine (no valid manifest; run \
             `hippius-mem admin roster show` before founder commands)"
                .to_owned(),
        ),
        status => (true, confirmed_roster_warning_line(status)),
    }
}

/// Format the warning-level `doctor` line for non-routine [`RosterStatus`]
/// variants.
fn confirmed_roster_warning_line(status: &RosterStatus) -> String {
    match status {
        RosterStatus::PendingPublish {
            pending,
            ready_to_finish: true,
            ..
        } => format!(
            "confirmed_roster: publish of v{} is pending locally and elected in the bucket — run \
             `hippius-mem admin roster restore` or the next founder command to finalize it",
            pending.version
        ),
        RosterStatus::PendingPublish {
            pending,
            ready_to_finish: false,
            ..
        } => format!(
            "confirmed_roster: unfinished publish of v{} is pending — inspect with `hippius-mem \
             admin roster show` and run `hippius-mem admin roster restore`",
            pending.version
        ),
        RosterStatus::MissingEntries {
            missing_versions, ..
        } => {
            let versions = missing_versions
                .iter()
                .map(|v| format!("v{v}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "confirmed_roster: confirmed manifest(s) missing from bucket ({versions}) — retry \
                 in case bucket listing lags, then run `hippius-mem admin roster restore`"
            )
        }
        RosterStatus::AnchorMismatch {
            expected_anchor,
            saved_anchor,
        } => format!(
            "confirmed_roster: anchor mismatch (expected {}, saved {}) — run `hippius-mem admin \
             roster show`",
            expected_anchor.as_str(),
            saved_anchor.as_str()
        ),
        RosterStatus::Conflict { detail } => {
            format!("confirmed_roster: conflict ({detail}) — run `hippius-mem admin roster show`")
        }
        RosterStatus::LocalFileInvalid { detail } => format!(
            "confirmed_roster: local file invalid ({detail}) — inspect with `hippius-mem admin \
             roster show` or clear with `hippius-mem admin roster reset --yes`"
        ),
        RosterStatus::StateDirUnavailable => {
            "confirmed_roster: no local state directory resolved — founder commands will refuse \
             until `HIPPIUS_MEM_STATE_DIR` or platform state directory is available"
                .to_owned()
        }
        _ => "confirmed_roster: unknown status — run `hippius-mem admin roster show`".to_owned(),
    }
}

/// The failure line when the team has rotated to `epoch` (above 0, the newest
/// epoch the founder provisioned) and this machine cannot load that epoch's
/// key, or loads one that the team's published key check for `epoch` names as
/// another key; `None` when the key loads and the check matches or is absent.
///
/// Validates `mnemonic` (`HIPPIUS_MEM_MNEMONIC`) first when set so a malformed
/// phrase fails loudly; otherwise tries `seed_identity` (`author_seed_hex`)
/// FIRST and `mnemonic` SECOND, so wraps sealed to `author_seed_hex` still pass
/// even when a different valid `HIPPIUS_MEM_MNEMONIC` is exported in the shell,
/// while legacy mnemonic-sealed wraps continue to open too.
async fn newest_epoch_key_line(
    blob: &dyn BlobStore,
    store: &MemoryStore,
    epoch: u64,
    author: &Ss58,
    mnemonic: Option<&str>,
    seed_identity: &Identity,
) -> Option<String> {
    let team = store.team();
    let author = author.as_str();
    let mnemonic_identity = match mnemonic {
        Some(phrase) => match derive_identity(phrase, crate::admin::HIPPIUS_SS58_PREFIX) {
            Ok(identity) => Some(identity),
            Err(err) => {
                return Some(format!(
                    "FAIL: team {team:?} epoch {epoch}: HIPPIUS_MEM_MNEMONIC is not a valid mnemonic \
                     ({err})"
                ));
            }
        },
        None => None,
    };

    match store.open_epoch_key(seed_identity, epoch).await {
        Ok(key) => newest_epoch_key_check_line(blob, team, epoch, &key).await,
        Err(MemError::NotFound { .. }) => {
            let remedy = missing_epoch_remedy(store, author, epoch).await;
            if mnemonic_identity.is_some() {
                Some(format!(
                    "FAIL: team {team:?} rotated to epoch {epoch}, and no wrap of its key is \
                     addressed to this machine ({author}); {remedy}"
                ))
            } else {
                Some(format!(
                    "FAIL: team {team:?} rotated to epoch {epoch}, and no wrap of its key is \
                     addressed to this machine ({author}) while HIPPIUS_MEM_MNEMONIC is not set; \
                     {remedy} (or set HIPPIUS_MEM_MNEMONIC if this member joined with a mnemonic)"
                ))
            }
        }
        Err(err @ (MemError::Unauthorized(_) | MemError::Serialize(_))) => {
            if mnemonic_identity.is_some() {
                Some(format!(
                    "FAIL: team {team:?} epoch {epoch}: the wrap addressed to this machine \
                     ({author}) is not a wrap the founder or the manifest's recovery key \
                     provisioned ({err}), so this machine's server refuses it; ask the founder to \
                     run `hippius-mem provision`"
                ))
            } else {
                Some(format!(
                    "FAIL: team {team:?} rotated to epoch {epoch}: the wrap addressed to this \
                     machine ({author}) is not a wrap the founder or the manifest's recovery key \
                     provisioned ({err}), so this machine's server refuses it \
                     (HIPPIUS_MEM_MNEMONIC is also unset); ask the founder to run \
                     `hippius-mem provision`"
                ))
            }
        }
        Err(seed_err @ MemError::Crypto) => {
            let Some(mnemonic_identity) = &mnemonic_identity else {
                return Some(format!(
                    "FAIL: team {team:?} rotated to epoch {epoch}, and the wrap addressed to this \
                     machine ({author}) does not open with author_seed_hex ({seed_err}) while \
                     HIPPIUS_MEM_MNEMONIC is not set; set HIPPIUS_MEM_MNEMONIC to the mnemonic \
                     this machine joined with. If it is lost, run `hippius-mem join --replace-key` \
                     and ask the founder to run `hippius-mem rotate`: `provision` keeps this wrap, \
                     and notes sealed under epoch {epoch} stay unreadable here"
                ));
            };
            match store.open_epoch_key(mnemonic_identity, epoch).await {
                Ok(key) => newest_epoch_key_check_line(blob, team, epoch, &key).await,
                Err(err @ MemError::Crypto) => Some(format!(
                    "FAIL: team {team:?} epoch {epoch}: the wrap addressed to this machine \
                     ({author}) does not open with author_seed_hex or HIPPIUS_MEM_MNEMONIC \
                     ({err}); check that it is the mnemonic this machine joined with. If that one \
                     is lost, run `hippius-mem join --replace-key` and ask the founder to run \
                     `hippius-mem rotate`: `provision` keeps this wrap, and notes sealed under \
                     epoch {epoch} stay unreadable here"
                )),
                // A storage fault the storage probe reports.
                Err(_) => None,
            }
        }
        // A storage fault the storage probe reports.
        Err(_) => None,
    }
}

/// One warning line per epoch whose notes `store` leaves out because it holds
/// no key for that epoch, after a sync, each naming the fix. `store` holds
/// every key this machine can load (the caller bootstrapped it from
/// `HIPPIUS_MEM_MNEMONIC` when set, else `author_seed_hex`), so an epoch named
/// here is one whose notes this machine's server does not show. A failed sync
/// is reported as a check that did not run.
///
/// Costs one full sync: the op-log read and a GET per note this machine has
/// not cached.
async fn keyless_epoch_lines(
    store: &MemoryStore,
    author: &Ss58,
    has_mnemonic: bool,
) -> Vec<Finding> {
    if let Err(err) = store.sync().await {
        return vec![skipped_line("the keyless-epoch check", &err)];
    }
    let team = store.team();
    let mut lines = Vec::new();
    for (epoch, notes) in store.keyless_notes() {
        let base = missing_epoch_remedy(store, author.as_str(), epoch).await;
        let remedy = if has_mnemonic {
            base
        } else {
            format!(
                "{base}, or set HIPPIUS_MEM_MNEMONIC to this member's mnemonic if its wraps use one"
            )
        };
        lines.push(Finding::info(format!(
            "WARN: team {team:?}: {notes} note(s) are sealed under epoch {epoch}, which this \
             machine ({author}) holds no key for, so its server does not show them; {remedy}",
            author = author.as_str(),
        )));
    }
    lines
}

/// WS-C (CRY-02): log this machine's key fingerprint, or a warning when the live
/// manifest commits this member to keys it does not hold.
///
/// A mismatch does not fail `--strict`: it is also what a re-key the founder has
/// not accepted yet looks like. A check that could not run does.
async fn report_member_key_commitment(
    reader: &MemoryStore,
    profile: &TeamProfile,
    strict: &mut Vec<String>,
) {
    // An unusable HIPPIUS_MEM_MNEMONIC, which the epoch bootstrap already warned
    // about, leaves the identity `author_seed_hex` gives.
    let identities = crate::admin::unwrap_identities_for_profile(profile)
        .or_else(|_| crate::admin::seed_identity_for_profile(profile).map(|seed| vec![seed]));
    let line = match identities {
        Ok(identities) => member_key_commitment_line(reader, &identities)
            .await
            .map_err(|err| skipped_line("the member-key commitment check", &err)),
        Err(err) => Err(Finding::skipped(&format!(
            "the member-key commitment check: {err:#}"
        ))),
    };
    match line {
        Ok(Some((true, line))) => tracing::warn!("{line}"),
        Ok(Some((false, line))) => tracing::info!("{line}"),
        Ok(None) => {}
        Err(skipped) => emit(skipped, strict),
    }
}

/// WS-C (CRY-02): `doctor`'s line on this member's encryption-key commitment:
/// `(true, "WARN: ...")` when the live manifest commits the member to keys
/// none of `identities` derive (a re-key the founder has not accepted, or an
/// older record put back), else `(false, ...)` naming this machine's key
/// fingerprint, which the founder compares before `provision --accept-rekey`.
/// `None` when the manifest makes no commitment for this member.
///
/// # Errors
///
/// When the manifest cannot be read: the check did not run.
async fn member_key_commitment_line(
    store: &MemoryStore,
    identities: &[Identity],
) -> Result<Option<(bool, String)>, MemError> {
    let team = store.team();
    if let Some(mismatch) = store.member_key_commitment_mismatch(identities).await? {
        return Ok(Some((true, format!("WARN: team {team:?}: {mismatch}"))));
    }
    let live = store.membership_manifest().await?;
    let Some(committed) = live
        .as_ref()
        .and_then(|live| live.member_enc_commitment(store.author()))
    else {
        return Ok(None);
    };
    Ok(Some((
        false,
        format!(
            "member_keys: team {team:?} commits member {} to the encryption keys this machine \
             holds ({})",
            store.author().as_str(),
            committed.fingerprint()
        ),
    )))
}

/// What a machine whose author is `author` does to get a wrap of `epoch` it
/// lacks. A member asks the founder to provision. The founder cannot provision
/// a key it does not hold: an epoch minted before the founder had a member key
/// reached the members only, so a member sends the founder a key share, which
/// the founder's next `provision` loads and wraps. No share can be made from a
/// member wrap no reader accepts, so an epoch whose every member wrap a 0.8.0
/// member `provision` replaced is lost, and the remedy says so.
async fn missing_epoch_remedy(store: &MemoryStore, author: &str, epoch: u64) -> String {
    let founder = store
        .membership_manifest()
        .await
        .ok()
        .flatten()
        .map(|manifest| manifest.founder);
    if founder.is_some_and(|founder| founder.as_str() == author) {
        format!(
            "this founder holds no key for epoch {epoch} (it was minted before this founder's \
             member key was published, so only members received it); run `hippius-mem join` \
             here if this machine has not, have a member who holds epoch {epoch} run \
             `hippius-mem admin share-epoch-keys`, then run `hippius-mem provision` here \
             (set HIPPIUS_MEM_MNEMONIC only if the founder's member key came from a \
             mnemonic); if every member's attempt says it cannot share epoch \
             {epoch}, a member's `provision` before 0.8.1 replaced their wraps and the epoch \
             cannot be recovered"
        )
    } else {
        "run `hippius-mem join` here if this machine has not, then ask the founder to run \
         `hippius-mem provision`, which wraps every epoch the founder holds"
            .to_owned()
    }
}

/// The failure line when `key`, the key this machine loaded for the rotated
/// `epoch`, is not the one the team's published key check for `epoch` names;
/// `None` when the check matches, is absent or unusable, or cannot be read
/// (the storage probe reports read faults).
///
/// The key came from a founder-signed wrap, not from `team_key_hex`, and
/// `provision` keeps accepted wraps, so the fix is a new epoch (`rotate`),
/// never an edit of this machine's configuration.
async fn newest_epoch_key_check_line(
    blob: &dyn BlobStore,
    team: &str,
    epoch: u64,
    key: &SecretKey,
) -> Option<String> {
    match matches_published_key_check(blob, team, epoch, key).await {
        Ok(KeyCheckMatch::Differs) => Some(format!(
            "FAIL: team {team:?} epoch {epoch}: the key this machine opens from its wrap does \
             not match the key check the team published at {}, or that check was replaced, so \
             this machine's writes are refused. Compare `hippius-mem doctor` on a teammate's \
             machine: if theirs matches, ask the founder to run `hippius-mem rotate` (`provision` \
             keeps accepted wraps and will not replace this one); if no machine matches, the \
             founder runs `hippius-mem rotate`",
            key_check_key(team, epoch)
        )),
        Ok(KeyCheckMatch::Matches | KeyCheckMatch::Unpublished) | Err(_) => None,
    }
}

/// Config used to build the store `doctor` probes with: never load an
/// embedding model or open a chain connection.
fn config_for_key_probe(cfg: &Config) -> Config {
    let mut probe = cfg.clone();
    probe.semantic_embeddings = false;
    probe.chain_ws_url = None;
    probe
}

/// A store over `profile` for trying the team key on the team's notes: the
/// production wiring ([`TeamProfile::build_store`]), so the probe applies the
/// same founder pin and membership filter the server does, but with the
/// lexical embedder and no chain anchor. The probe ranks and anchors nothing,
/// and loading an embedding model (a download on a fresh machine) or
/// connecting to a chain would make `doctor` slow, or fail it, for reasons
/// that have nothing to do with the key.
///
/// # Errors
///
/// When the store cannot be built from the profile.
pub(crate) async fn key_probe_store(
    cfg: &Config,
    profile: &TeamProfile,
) -> anyhow::Result<MemoryStore> {
    let cfg = config_for_key_probe(cfg);
    profile
        .build_store(&cfg)
        .await
        .context("building a store to try the team key on the team's notes failed")
}

/// The encryption-boundary probe, then the team-key comparison, in that order.
///
/// The probe's write is the step that proves the credential may store objects,
/// and its error names it ("storing the probe ciphertext failed", with the
/// gateway's refusal as the cause). Run first, the key check's GET would be the
/// first call a wrong secret fails, and the report would read as a key-check
/// problem that hides the credential fault. The key comparison only means
/// something once storage access works.
///
/// # Errors
///
/// Whatever [`probe_encryption_boundary`], the key probe on `store`, or
/// [`check_team_key`] report, in that order.
async fn probe_storage_then_team_key(
    blob: &dyn BlobStore,
    team: &str,
    key: &SecretKey,
    store: &MemoryStore,
    epoch: Option<u64>,
) -> anyhow::Result<()> {
    let report = probe_encryption_boundary(blob, team, key).await?;

    tracing::info!(
        bytes_written = report.bytes_written,
        "live encryption-boundary probe passed: the probe object was stored as ciphertext and round-tripped"
    );

    if let Some(line) = create_only_line(blob, team).await {
        tracing::warn!("{line}");
    }

    let probe = store
        .probe_team_key(0)
        .await
        .context("trying the team key on the team's oldest notes failed")?;
    check_team_key(blob, team, key, probe, epoch).await
}

/// The checks for a member with no configured team key: the storage probe,
/// whether it is still pending, and the key its wraps gave it against the
/// team's published key check, as a configured key is checked. `reader` is
/// the bootstrapped key store, `None` when it could not be built.
///
/// # Errors
///
/// When the storage probe fails, or the loaded key is not the team's.
async fn report_keyless_member(
    blob: &dyn BlobStore,
    team: &str,
    author: &Ss58,
    reader: Option<&MemoryStore>,
) -> anyhow::Result<()> {
    probe_storage_without_team_key(blob, team).await?;
    let awaiting_provision = reader.map(MemoryStore::awaiting_provision);
    let key_check = match reader {
        Some(reader) if !reader.awaiting_provision() => Some(reader.check_team_key().await),
        _ => None,
    };
    if let Some(line) = member_provision_line(team, author, awaiting_provision) {
        tracing::warn!("{line}");
    }
    match key_check {
        Some(Ok(hippius_mem_core::TeamKeyCheck::Mismatch)) => bail!(
            "the team key this machine loaded from the wrap addressed to it is not the key \
             the team's key check names: a wrong or planted wrap. Ask the founder to check \
             the team's wraps (`hippius-mem doctor` on the founder machine)"
        ),
        Some(Ok(hippius_mem_core::TeamKeyCheck::Matches)) => {
            tracing::info!(
                "the team key loaded from this machine's wrap matches the team's key check"
            );
        }
        Some(Ok(other)) => tracing::warn!(
            ?other,
            "could not confirm the team key loaded from this machine's wrap against a \
             published key check"
        ),
        Some(Err(err)) => tracing::warn!(
            error = %err,
            "could not check the team key loaded from this machine's wrap"
        ),
        None => {}
    }
    Ok(())
}

/// The storage half of [`probe_storage_then_team_key`], for a member that
/// joined from an invite and holds no configured team key: the probe object is
/// sealed under a throwaway key, which proves the credential may store and read
/// objects. Its team key comes from the wrap addressed to it, reported by
/// [`member_provision_line`].
///
/// # Errors
///
/// Whatever [`probe_encryption_boundary`] reports.
async fn probe_storage_without_team_key(blob: &dyn BlobStore, team: &str) -> anyhow::Result<()> {
    let report = probe_encryption_boundary(blob, team, &SecretKey::generate()).await?;
    tracing::info!(
        bytes_written = report.bytes_written,
        "live encryption-boundary probe passed: the probe object was stored as ciphertext and round-tripped"
    );
    if let Some(line) = create_only_line(blob, team).await {
        tracing::warn!("{line}");
    }
    Ok(())
}

/// The line for a member with no configured team key: still waiting for the
/// founder to wrap it one (`Some(true)`), or `None` once it holds a key from
/// its wraps. `awaiting` is `None` when the key store could not be built; that
/// is reported as unknown.
fn member_provision_line(team: &str, author: &Ss58, awaiting: Option<bool>) -> Option<String> {
    match awaiting {
        Some(false) => {
            tracing::info!(
                "this machine holds no configured team key and loaded its keys from the wraps \
                 the founder addressed to it"
            );
            None
        }
        Some(true) => Some(format!(
            "WARN: pending: team `{team}` has not wrapped a team key to this machine \
             ({member}) yet, so it reads no notes and writes none. Send the founder this \
             address; they run `hippius-mem team add-member {member}` (a team with no \
             member list publishes one first). This machine loads the key on its next \
             refresh or write",
            member = author.as_str()
        )),
        None => Some(format!(
            "WARN: could not tell whether team `{team}` has provisioned this machine \
             ({member}): building its key store failed",
            member = author.as_str()
        )),
    }
}

/// The warning line for a store that does not enforce create-only writes, or
/// `None` when it does.
///
/// Best-effort, like the other report lines: a failed probe is reported as a
/// line too, never as a doctor failure, because the store works without the
/// feature and only the guarantee in the line is lost.
async fn create_only_line(blob: &dyn BlobStore, team: &str) -> Option<String> {
    match probe_create_only(blob, team).await {
        Ok(CreateOnly::Enforced) => {
            tracing::info!("the storage gateway enforces create-only writes (If-None-Match)");
            None
        }
        Ok(CreateOnly::NotEnforced) => Some(
            "WARN: the storage gateway accepts a second create-only write of one key \
             (it ignores If-None-Match), so publishing the team-key check cannot tell \
             whether another publisher wrote at the same moment; the check is read back \
             after it is written, which catches every publish that is not concurrent"
                .to_owned(),
        ),
        Err(err) => Some(format!(
            "WARN: could not tell whether the storage gateway enforces create-only writes \
             (If-None-Match): {err}"
        )),
    }
}

/// Fail when the configured team key is not the team's.
///
/// The encryption probe below seals and opens with the same local key, so it
/// passes for any well-formed key. This compares the key against the team's
/// published key check for epoch 0, the epoch `team_key_hex` holds the key of,
/// and takes `probe`, the result of trying the key on epoch 0's oldest notes.
/// A published check of another key fails. With no usable check published, a
/// key that fails to open most of the notes tried ([`KeyProbe::FailsToOpen`])
/// fails too, unless the team has rotated past epoch 0 (`epoch`, the newest
/// epoch the founder provisioned; `None` when that lookup failed). A check
/// that matches decides, and a failing probe beside it is warned: when epoch
/// 0's oldest notes were sealed under another key, the right key fails the
/// probe too. Keys for rotated epochs come from founder-signed wraps, not from
/// this configuration, and [`newest_epoch_key_line`] checks the newest
/// epoch's. No usable published check is otherwise warned, not failed, with
/// the command that publishes one.
///
/// # Errors
///
/// When the key does not match the published check, when it fails to open
/// most of the notes of an unrotated team with no check published, or when a
/// read fails.
async fn check_team_key(
    blob: &dyn BlobStore,
    team: &str,
    key: &SecretKey,
    probe: KeyProbe,
    epoch: Option<u64>,
) -> anyhow::Result<()> {
    let published = matches_published_key_check(blob, team, 0, key)
        .await
        .context("reading the team-key check failed")?;

    if published == KeyCheckMatch::Differs {
        bail!(
            "the configured team key is not team {team}'s key: it does not match the key check \
             the team published at {}, or that check was replaced. Writes from this machine \
             are refused until it is fixed. Compare with `hippius-mem doctor` on a teammate's \
             machine before changing the key; then set the correct key in team_key_hex (for the primary profile, \
             HIPPIUS_MEM_TEAM_KEY_HEX overrides it when set) and run doctor again",
            key_check_key(team, 0)
        );
    }

    match probe {
        // The published check decides when there is one: when epoch 0's
        // oldest notes were sealed under another key, the right key fails
        // this probe too, so doctor neither fails nor says which side is
        // wrong. Nor after a rotation: epoch 0 is then history, and the probe
        // is all `rotate` cannot change.
        KeyProbe::FailsToOpen if published == KeyCheckMatch::Matches => tracing::warn!(
            "WARN: the configured team key matches team {team}'s published key check, but opens \
             fewer than half of epoch 0's oldest notes it tried. Either the check was published \
             from a machine with another key, or those notes were sealed under another key; \
             this run cannot tell which. Compare `hippius-mem doctor` on a teammate's machine \
             before replacing anything; `hippius-mem rotate` moves the team to a new epoch"
        ),
        KeyProbe::FailsToOpen => {
            let current = epoch.context("reading the team's newest key epoch failed")?;
            if current == 0 {
                bail!(
                    "the configured team key opens fewer than half of team {team}'s oldest notes \
                     it tried, so it is probably not the team's key: teammates cannot read what \
                     this machine writes, and this machine cannot read their notes. Set the \
                     correct key in team_key_hex (for the primary profile, \
                     HIPPIUS_MEM_TEAM_KEY_HEX overrides it when set) and run doctor again. Do not run `hippius-mem admin \
                     keycheck publish` from this machine until then"
                );
            }
            tracing::warn!(
                "WARN: the configured team key opens fewer than half of epoch 0's oldest notes \
                 it tried; team {team} has rotated to epoch {current}, so epoch 0's notes are \
                 history and this does not fail the run"
            );
        }
        KeyProbe::Opens => {
            tracing::info!(
                "the configured team key opens most of the team's oldest notes it tried"
            );
        }
        KeyProbe::NoNotes => tracing::info!(
            "the team has no notes under epoch 0 yet, so the configured team key was not tried on \
             any"
        ),
        KeyProbe::Inconclusive => tracing::warn!(
            "WARN: trying the configured team key on the team's oldest notes was inconclusive: no \
             note could be tried, or as many opened as failed"
        ),
    }

    if published == KeyCheckMatch::Matches {
        tracing::info!("the configured team key matches the team's published key check");
    } else {
        tracing::warn!(
            "WARN: team {team} has no usable team-key check for epoch 0, so this run cannot tell \
             for certain whether the configured key is the team's, and a wrong key would not be \
             refused; ask the founder to run `hippius-mem admin keycheck publish` from their \
             machine"
        );
    }
    Ok(())
}

/// The "removed member still holds the current epoch key" report lines for
/// `team`: every SS58 the current `epoch`'s team key is wrapped to (per
/// [`wrapped_key_recipients`]) that the live membership manifest (per
/// [`load_manifest`]) no longer lists. The caller passes the newest epoch the
/// founder provisioned, and skips the check when that lookup fails: falling
/// back to epoch 0, whose recipients rotations superseded, would flag
/// long-removed members on a healthy team.
///
/// This is the read-side detector for the recorded `rotate --members`
/// non-atomicity gotcha: `publish_membership` can land while `rotate_key`
/// then fails (a storage fault, or another rotation taking the epoch),
/// leaving a removed member's wrap for the CURRENT
/// epoch on the bucket even though the manifest no longer lists them —
/// `hippius-mem remove` is now resumable and reports this itself on the run
/// that hits it (see `crate::admin::remove`), but a machine that never
/// re-ran `remove`/`rotate` to finish would otherwise carry a silently
/// half-done removal forever. Running this on every `doctor` invocation
/// catches it independent of whether that original run's output was ever
/// seen.
///
/// An open team (no manifest published, so nothing to compare a wrap against)
/// yields no lines. A failed read is reported as a check that did not run.
///
/// # Known blind spot: invite-bundle-provisioned members
///
/// This check can only see who holds a `_keys/` wrap — but `join --bundle`
/// hands a member `team_key_hex` DIRECTLY (see `crate::join_bundle`), so a
/// bundle-provisioned member never appears in ANY `_keys/` wrap, at any
/// epoch. Removing such a member is therefore invisible to this check by
/// construction: there is nothing in `_keys/` to compare against the live
/// manifest for them.
///
/// This is NOT the primary guard against that exposure. `hippius-mem
/// remove` (`crate::admin::remove`) now ALWAYS rotates the team key when it
/// actually removes someone from the live roster — see
/// `crate::admin::removal_requires_rotation`, which gates on "did this
/// invocation shrink the roster", never on `_keys/` membership — so a real
/// removal already closes the exposure before this check ever runs,
/// bundle-provisioned or not. This check's remaining, genuinely useful role
/// is the residual half-done-removal case: a prior run published the
/// shrunk roster but `rotate_key` then refused (no remaining member had
/// `join`ed yet) — a state that IS visible in `_keys/`, because rotation
/// simply never happened.
async fn removed_member_still_holds_key_lines(
    blob: &dyn BlobStore,
    team: &str,
    founder: Option<&Ss58>,
    founder_pq: Option<&[u8; 32]>,
    epoch: u64,
) -> Vec<Finding> {
    let manifest = match load_manifest_pinned(blob, team, founder, founder_pq).await {
        Ok(Some(manifest)) => manifest,
        Ok(None) => return Vec::new(),
        Err(err) => return vec![skipped_line("the removed-member key check", &err)],
    };
    let recipients = match wrapped_key_recipients(blob, team, epoch).await {
        Ok(recipients) => recipients,
        Err(err) => return vec![skipped_line("the removed-member key check", &err)],
    };

    recipients
        .into_iter()
        .filter(|ss58| !manifest.members.contains(ss58))
        .map(|ss58| {
            Finding::info(format!(
                "WARN: removed member {ss58} still holds the current epoch key; run: \
                 hippius-mem rotate (then revoke their sub-token in the console)",
                ss58 = ss58.as_str(),
            ))
        })
        .collect()
}

/// One warning line per member an earlier manifest listed and the live one
/// does not, when the team never rotated past epoch 0 (`epoch`, the newest
/// epoch the founder provisioned, is 0).
///
/// The complement of [`removed_member_still_holds_key_lines`], for the case it
/// cannot see. A rotated epoch's key reaches a member only as a wrap, so for an
/// epoch above 0 a removed member who still holds it holds a wrap of it, which
/// that check reports. The founding key also travels without one: `join
/// --bundle` hands it over as `team_key_hex`, and a member who never joined
/// appears in no wrap at all. So while the team is still at epoch 0, every
/// member ever listed may hold the key every note is sealed under (if they ever
/// received it), and a removal that never rotated
/// (a `remove` before 0.8.1 with nobody joined, or a rotation that failed after
/// the roster shrank) leaves that open. Silent when the live manifest cannot
/// be loaded (the storage probe reports that); one line saying the check did
/// not run when the manifest history cannot be read.
async fn unrotated_removal_lines(
    blob: &dyn BlobStore,
    team: &str,
    founder: Option<&Ss58>,
    founder_pq: Option<&[u8; 32]>,
    epoch: u64,
) -> Vec<Finding> {
    if epoch != 0 {
        return Vec::new();
    }
    let manifest = match load_manifest_pinned(blob, team, founder, founder_pq).await {
        Ok(Some(manifest)) => manifest,
        Ok(None) => return Vec::new(),
        Err(err) => return vec![skipped_line("the unrotated-removal check", &err)],
    };
    let ever = match members_ever_listed(blob, team, &manifest).await {
        Ok(ever) => ever,
        Err(err) => {
            return vec![Finding::skipped(&format!(
                "the unrotated-removal check: the team's manifest history could not be read \
                 ({err}), so this run cannot tell whether a member was removed without a \
                 rotation; run `hippius-mem doctor` again"
            ))];
        }
    };
    ever.difference(&manifest.members)
        .map(|ss58| {
            Finding::info(format!(
                "WARN: {ss58} was removed from the roster, but the team key was never rotated, \
                 so if they ever received it they still hold the key every note is sealed \
                 under; run: hippius-mem rotate (then revoke their sub-token in the console)",
                ss58 = ss58.as_str(),
            ))
        })
        .collect()
}

/// The "wrap fails signature verification, or was sealed by an unauthorized
/// provisioner" report lines for `team`: every `WrappedKey` published at the
/// current `epoch` (the newest the founder provisioned) that either fails
/// `WrappedKey::verify` or whose `WrappedKey::provisioner` the live manifest does not authorize.
///
/// This is the PROACTIVE, doctor-side counterpart of the authorization gate
/// `fetch_team_key` enforces on the READ path: that gate only fires the
/// moment a member actually tries to bootstrap the team key from a bad wrap
/// planted on the bucket. This check surfaces the same bad wrap on a routine
/// `doctor` run, before any member hits it, naming exactly the recipient
/// whose wrap an operator must clear with a rotation.
///
/// # One source of truth, not a copy
///
/// Both the object-key format and the authorization rule are read through
/// the SAME shared primitives `fetch_team_key` itself uses, rather than a
/// doctor-local copy of either: [`hippius_mem_core::read_wrapped_key`] (which
/// internally applies the one `hippius_mem_core::wrapped_key_key` format
/// function every writer and reader in `teamkey.rs` already goes through) for
/// the raw record, and `TeamManifest::authorizes_provisioner` for the
/// founder-or-recovery-key rule. A copied rule or a copied key-format literal
/// is exactly the silent-drift hazard this check exists to catch in OTHER
/// people's wraps; it must not carry that hazard itself.
///
/// Reuses [`wrapped_key_recipients`] to enumerate the epoch's recipients —
/// the same read [`removed_member_still_holds_key_lines`] uses — then fetches
/// each recipient's raw record via `read_wrapped_key`, because this check
/// needs the signed record itself, not merely who holds one.
///
/// # Verify before authorize
///
/// A wrap that fails `WrappedKey::verify` is reported for that alone; its
/// `provisioner` field is not yet trustworthy evidence of anything once the
/// signature over it does not check out, so the authorization comparison
/// below is skipped for it rather than compounding an unverified claim with
/// a second one.
///
/// # Open team
///
/// Mirrors `fetch_team_key`'s and [`removed_member_still_holds_key_lines`]'s
/// own fallback: when no trusted manifest is published yet, every wrap that
/// verifies is accepted — an unpinned, not-yet-founded team is open by
/// design — so only a wrap failing `WrappedKey::verify` is reported.
///
/// A failed read (the recipient listing, a wrap, or the manifest) is reported as
/// a check that did not run, never as a bad wrap.
async fn unsigned_or_unauthorized_wrapped_key_lines(
    blob: &dyn BlobStore,
    team: &str,
    founder: Option<&Ss58>,
    founder_pq: Option<&[u8; 32]>,
    epoch: u64,
) -> Vec<Finding> {
    let recipients = match wrapped_key_recipients(blob, team, epoch).await {
        Ok(recipients) => recipients,
        Err(err) => {
            return vec![skipped_line(
                "the wrap signature and provisioner check",
                &err,
            )];
        }
    };

    // A manifest read failure skips the authorization half below for every
    // wrap, never failing the signature half; it is reported as a check that
    // did not run, not passed over in silence.
    let mut lines = Vec::new();
    let manifest = match load_manifest_pinned(blob, team, founder, founder_pq).await {
        Ok(manifest) => manifest,
        Err(err) => {
            lines.push(skipped_line(
                "the wrap provisioner-authorization check",
                &err,
            ));
            None
        }
    };

    let mut unreadable = 0usize;
    for ss58 in recipients {
        let Ok(wrapped) = read_wrapped_key(blob, team, epoch, ss58.as_str()).await else {
            unreadable += 1;
            continue;
        };

        if !wrapped.verify() {
            lines.push(Finding::security(format!(
                "WARN: wrap for team {team:?} epoch {epoch} recipient {:?} fails its \
                 provisioner signature check (garbage or forged signature); run: \
                 hippius-mem rotate",
                ss58.as_str(),
            )));
            continue;
        }
        if !wrapped.matches_slot(team, epoch, &ss58) {
            lines.push(Finding::security(format!(
                "WARN: wrap for team {team:?} epoch {epoch} recipient {:?} does not match its \
                 slot (bound to team {:?} epoch {} recipient {:?}); run: hippius-mem provision",
                ss58.as_str(),
                wrapped.team,
                wrapped.epoch,
                wrapped.recipient.as_str(),
            )));
            continue;
        }

        let Some(manifest) = &manifest else {
            continue;
        };
        if !manifest.authorizes_provisioner(&wrapped.provisioner) {
            lines.push(Finding::security(format!(
                "WARN: wrap for team {team:?} epoch {epoch} recipient {:?} was sealed by a \
                 provisioner the current manifest does not authorize (neither its founder \
                 nor its named recovery key); run: hippius-mem rotate",
                ss58.as_str(),
            )));
        }
    }
    if unreadable > 0 {
        lines.push(Finding::skipped(&format!(
            "the wrap signature and provisioner check for {unreadable} wrap(s) of team \
             {team:?} epoch {epoch}: they could not be read"
        )));
    }
    lines
}

/// The line for a check that could not run because a read failed.
fn skipped_line(check: &str, err: &MemError) -> Finding {
    Finding::skipped(&format!("{check}: a read failed ({err})"))
}

/// Warning lines for the post-quantum rollout of team-key wraps: one naming
/// the live members whose published member key carries no ML-KEM-768 key (they
/// run a release before hybrid wraps, so a provisioner can only seal them an
/// X25519-only wrap), and one counting the live members' wraps of the current
/// `epoch` that are X25519-only.
///
/// An X25519-only wrap stays in the bucket, and anyone who copies it could
/// open it once X25519 can be broken; rotating to a new epoch after every
/// member has published an ML-KEM key gives every member a hybrid wrap of the
/// new key. Older epochs keep their X25519-only wraps. A failed read is
/// reported as a check that did not run; a single unreadable wrap is left to
/// [`unsigned_or_unauthorized_wrapped_key_lines`], which counts those.
async fn post_quantum_lines(
    blob: &dyn BlobStore,
    team: &str,
    founder: Option<&Ss58>,
    founder_pq: Option<&[u8; 32]>,
    epoch: u64,
) -> Vec<Finding> {
    let mut lines = Vec::new();
    // Who receives wraps, as `seal_wraps` decides it: the manifest's members
    // and founder; with no manifest, every verified member on an unpinned
    // (open) team and nobody on a pinned one.
    let live: Option<std::collections::BTreeSet<Ss58>> =
        match load_manifest_pinned(blob, team, founder, founder_pq).await {
            Ok(Some(manifest)) => Some(
                manifest
                    .members
                    .iter()
                    .cloned()
                    .chain(std::iter::once(manifest.founder.clone()))
                    .collect(),
            ),
            Ok(None) if founder.is_none() => None,
            Ok(None) => return lines,
            Err(err) => return vec![skipped_line("the post-quantum wrap check", &err)],
        };
    let is_live = |ss58: &Ss58| live.as_ref().is_none_or(|live| live.contains(ss58));

    match load_member_keys(blob, team).await {
        Err(err) => lines.push(skipped_line("the post-quantum member key check", &err)),
        Ok(member_keys) => {
            let classical: Vec<&str> = member_keys
                .iter()
                .filter(|key| is_live(&key.ss58) && key.mlkem768_public().is_none())
                .map(|key| key.ss58.as_str())
                .collect();
            if !classical.is_empty() {
                lines.push(Finding::info(format!(
                    "WARN: {count} member(s) of team {team:?} have published no ML-KEM-768 key \
                 ({names}), so no new team key is wrapped to them (or, while the team \
                 manifest has no ML-DSA signature, only with X25519, which is not post-quantum). \
                 Each publishes one by upgrading and running `hippius-mem join` (or starting \
                 the MCP server)",
                    count = classical.len(),
                    names = classical.join(", "),
                )));
            }
        }
    }

    let recipients = match wrapped_key_recipients(blob, team, epoch).await {
        Ok(recipients) => recipients,
        Err(err) => {
            lines.push(skipped_line("the post-quantum wrap check", &err));
            return lines;
        }
    };
    let mut total = 0usize;
    let mut classical = 0usize;
    for recipient in recipients.iter().filter(|recipient| is_live(recipient)) {
        let Ok(wrapped) = read_wrapped_key(blob, team, epoch, recipient.as_str()).await else {
            continue;
        };
        total += 1;
        if !wrapped.is_hybrid() {
            classical += 1;
        }
    }
    if classical > 0 {
        lines.push(Finding::info(format!(
            "WARN: {classical} of the {total} key wrap(s) of team {team:?}'s current epoch \
             {epoch} are X25519-only (not post-quantum). Once every member has published an \
             ML-KEM-768 key, on the founder machine run: hippius-mem rotate"
        )));
    }
    lines
}

/// Lines for the post-quantum rollout of trust-root signatures (team
/// manifest, member keys, team-key wraps), which carry a hybrid sr25519 +
/// ML-DSA-65 signature from this release on:
///
/// - a pinned `founder_pq_fingerprint` that no founder manifest carries (the
///   team then reads as having no member list);
/// - a live manifest with no hybrid signature, and, for a hybrid one with no
///   pin configured, the fingerprint to pin;
/// - live members the manifest commits to no ML-DSA key for, and live member
///   keys with no hybrid signature;
/// - live members' wraps of the current `epoch` with no hybrid signature.
///
/// Failed reads are reported as in [`post_quantum_lines`].
async fn post_quantum_signature_lines(
    blob: &dyn BlobStore,
    team: &str,
    founder: Option<&Ss58>,
    founder_pq: Option<&[u8; 32]>,
    epoch: u64,
) -> Vec<Finding> {
    let mut lines = Vec::new();
    let manifest = match load_manifest_pinned(blob, team, founder, founder_pq).await {
        Ok(Some(manifest)) => manifest,
        Ok(None) => {
            if founder_pq.is_some()
                && matches!(load_manifest(blob, team, founder).await, Ok(Some(_)))
            {
                lines.push(Finding::info(format!(
                    "WARN: founder_pq_fingerprint is set, but no team manifest of team {team:?} \
                     by the pinned founder carries that ML-DSA key, so this machine reads the \
                     team as having no member list. Check the fingerprint, or have the founder \
                     publish a hybrid manifest first (next membership change, or \
                     `hippius-mem publish-membership` with the current members)"
                )));
            }
            return lines;
        }
        Err(err) => return vec![skipped_line("the post-quantum signature check", &err)],
    };

    match manifest.signer_pq_key_digest() {
        None => lines.push(Finding::info(format!(
            "WARN: the live team manifest of team {team:?} has no ML-DSA-65 signature \
             (classical sr25519 only). On the founder machine, the next membership change \
             publishes a hybrid one (or run `hippius-mem publish-membership` with the current \
             members)"
        ))),
        Some(digest) if founder.is_some() && founder_pq.is_none() => lines.push(Finding::info(format!(
            "INFO: the live team manifest of team {team:?} carries the founder's ML-DSA-65 \
             key; pin it with founder_pq_fingerprint = \"{fingerprint}\" (HIPPIUS_MEM_FOUNDER_PQ_FINGERPRINT covers the primary \
             profile only) after checking it with the founder",
            fingerprint = hippius_mem_core::hex::encode(digest),
        ))),
        Some(_) => {}
    }

    let live: std::collections::BTreeSet<&Ss58> = manifest
        .members
        .iter()
        .chain(std::iter::once(&manifest.founder))
        .collect();
    let uncommitted: Vec<&str> = manifest
        .members
        .iter()
        // The founder's own ML-DSA key is the one the manifest is signed with.
        .filter(|member| {
            **member != manifest.founder && manifest.member_pq_fingerprint(member).is_none()
        })
        .map(Ss58::as_str)
        .collect();
    if manifest.pq_signature.is_some() && !uncommitted.is_empty() {
        lines.push(Finding::info(format!(
            "WARN: the team manifest of team {team:?} records no ML-DSA-65 key for {count} \
             member(s) ({names}). Each upgrades and runs `hippius-mem join` (or starts the MCP \
             server); the founder's next membership change then records it",
            count = uncommitted.len(),
            names = uncommitted.join(", "),
        )));
    }
    match load_member_keys(blob, team).await {
        Err(err) => lines.push(skipped_line("the member key signature check", &err)),
        Ok(member_keys) => {
            let classical: Vec<&str> = member_keys
                .iter()
                .filter(|key| live.contains(&key.ss58) && key.mldsa65_public().is_none())
                .map(|key| key.ss58.as_str())
                .collect();
            if !classical.is_empty() {
                lines.push(Finding::info(format!(
                    "WARN: {count} member key(s) of team {team:?} have no ML-DSA-65 signature \
                 ({names}). Each republishes by upgrading and running `hippius-mem join` (or \
                 starting the MCP server)",
                    count = classical.len(),
                    names = classical.join(", "),
                )));
            }
        }
    }

    lines.extend(unsigned_pq_wrap_line(blob, team, &live, epoch).await);
    lines
}

/// The line of [`post_quantum_signature_lines`] on live members' wraps of
/// `epoch` with no ML-DSA-65 signature.
async fn unsigned_pq_wrap_line(
    blob: &dyn BlobStore,
    team: &str,
    live: &std::collections::BTreeSet<&Ss58>,
    epoch: u64,
) -> Option<Finding> {
    let recipients = match wrapped_key_recipients(blob, team, epoch).await {
        Ok(recipients) => recipients,
        Err(err) => {
            return Some(skipped_line("the wrap signature format check", &err));
        }
    };
    let mut total = 0usize;
    let mut classical = 0usize;
    for recipient in recipients
        .iter()
        .filter(|recipient| live.contains(recipient))
    {
        let Ok(wrapped) = read_wrapped_key(blob, team, epoch, recipient.as_str()).await else {
            continue;
        };
        total += 1;
        if wrapped.pq_signature.is_none() {
            classical += 1;
        }
    }
    (classical > 0).then(|| {
        Finding::info(format!(
            "WARN: {classical} of the {total} key wrap(s) of team {team:?}'s current epoch \
             {epoch} have no ML-DSA-65 signature. On the founder machine run: hippius-mem \
             provision"
        ))
    })
}

/// One warning line when wraps addressed to the team's current members (or
/// its founder) are still in the format releases up to 0.9.1 wrote, which
/// readers open until the founder retires the format with `hippius-mem
/// provision --retire-v2` (see `hippius_mem_core::WrapFormat::LegacyV2`).
/// `hippius-mem provision` on the founder machine rewrites them in the
/// current format.
///
/// A wrap addressed to someone the live manifest no longer lists is not
/// counted: `provision` never writes to that slot, and
/// [`removed_member_still_holds_key_lines`] already reports a removed member
/// who holds the current epoch. A failed read is reported as a check that did
/// not run.
async fn legacy_format_wrap_line(
    blob: &dyn BlobStore,
    team: &str,
    founder: Option<&Ss58>,
    founder_pq: Option<&[u8; 32]>,
) -> Option<Finding> {
    let skipped = |err| Some(skipped_line("the legacy wrap format check", &err));
    let manifest = match load_manifest_pinned(blob, team, founder, founder_pq).await {
        Ok(manifest) => manifest?,
        Err(err) => return skipped(err),
    };
    if manifest.retires_legacy_wraps() {
        return None;
    }
    let wraps = match legacy_format_wraps(blob, team).await {
        Ok(wraps) => wraps,
        Err(err) => return skipped(err),
    };
    let legacy: Vec<(u64, Ss58)> = wraps
        .into_iter()
        .filter(|(_, recipient)| {
            manifest.members.contains(recipient) || *recipient == manifest.founder
        })
        .collect();
    let epochs: std::collections::BTreeSet<u64> = legacy.iter().map(|(epoch, _)| *epoch).collect();
    let (first, last) = (epochs.first()?, epochs.last()?);
    let span = if first == last {
        format!("epoch {first}")
    } else {
        format!("epochs {first}..={last}")
    };
    Some(Finding::info(format!(
        "WARN: {count} key wrap(s) of team {team:?} ({span}) are still in the format releases up \
         to 0.9.1 wrote, which readers open until the founder retires that format; on the \
         founder machine run: hippius-mem provision, then hippius-mem provision --retire-v2",
        count = legacy.len(),
    )))
}

/// The op-log integrity report lines for `team`: one per author whose ops a
/// verified read had to quarantine, one per author whose own signed head pointer
/// names a tip the visible log does not contain, and one per author whose served
/// head has fallen below the highest head this machine already verified.
///
/// All three facts are otherwise invisible to an operator. The read path keeps
/// only each author's longest genesis-rooted chain and drops the rest with a
/// `tracing::warn!` deep inside the op-log module; a truncated tail and a lowered
/// head produce no log line at all. This surfaces all three where an operator is
/// already looking, alongside the `reconcile` MCP tool's `quarantined_authors`,
/// `suppressed_tails` and `head_regressions` (the same three comparisons, over the
/// same `OpLogStore::read_all_reporting_quarantine` read and the same
/// `read_heads`).
///
/// The three are reported from ONE op-log read on purpose: that read is the
/// dominant cost of a `doctor` run (see below), so the head-pointer check reuses
/// the ops it already has via `find_suppressed_tails` rather than paying for a
/// second pass. The head listing it adds is one small object per author.
///
/// # Read the HEADS first — the order is load-bearing
///
/// See the comment on the two reads below. Reading the ops first turns an ordinary
/// concurrent teammate write into a WARN accusing that teammate of a suppressed
/// tail. [`hippius_mem_core::reconcile`] takes the same two reads in the same
/// order for the same reason; keep the two in step.
///
/// A failed read is reported as a check that did not run. A failed HEAD read costs
/// EVERYTHING that rests on the heads — the tail check, the head-regression check,
/// AND the mark advance `watermarks.observe` performs — because all three sit
/// inside the one `if let Ok(heads)` block below; only the quarantine lines
/// survive it. So one unreadable head object cannot silence the whole section, but
/// it does silence two thirds of it, and it also means this run teaches the
/// machine nothing about the heads it should have remembered. Note that the
/// systemic-outage guard makes a majority fetch failure an error here, so a
/// whole-bucket outage is silent in THIS check — the live probe below is what
/// fails on it.
///
/// # Cost
///
/// Unlike its two siblings — a keys-only listing and a manifest read — this GETs
/// and crypto-verifies EVERY op object the team has ever written, because a chain
/// break is only visible once the whole log is linked up. The op-log is
/// append-only, so that cost grows monotonically with the team's history and is
/// the dominant cost of a `doctor` run on a long-lived team. It is bounded only by
/// `OPLOG_FETCH_CONCURRENCY`'s in-flight cap, not by any window or page limit.
async fn op_log_integrity_lines(
    blob: Arc<dyn BlobStore>,
    team: &str,
    watermarks: Option<&HeadWatermarks>,
    membership: Result<Option<&AuditMembership>, &str>,
    own: Option<&Ss58>,
) -> Vec<Finding> {
    // HEADS FIRST, THEN OPS. This order is load-bearing; do not swap it.
    //
    // These are two unsynchronised reads of a live bucket, so whichever runs
    // SECOND sees the fresher view, and the tail check reports "a head names a tip
    // the ops do not contain".
    //
    // Heads first: a teammate's write landing between the reads puts its op in the
    // LATER ops read while its head was absent from the earlier one. The head set
    // is then a subset of what the ops justify, which the check cannot report —
    // benign, and silent by construction.
    //
    // Ops first: that same write lands its head in the LATER heads read while its
    // op is missing from the earlier ops read. That is head-ahead-of-log, which is
    // exactly the evidence condition, so doctor prints a WARN naming an honest
    // teammate as having a suppressed tail. A false `SuppressedTail` is an
    // ACCUSATION against a named identity, and the window is the whole verified
    // op-log read — this function's dominant cost — so on an active team it is
    // likely, not exotic. A missed detection would be the lesser fault; this order
    // is chosen because it can only ever err toward silence.
    //
    // `reconcile` (`audit/reconcile.rs`) takes the same two reads in this same
    // order, with the same reasoning recorded there. Keep them in step.
    //
    // The `Result` is held rather than `?`-ed so an unreadable heads prefix still
    // leaves the quarantine lines below reported. It costs everything else the
    // heads feed: the tail check, the head-regression check, and the mark advance.
    let heads = read_heads(&blob, team).await;

    let oplog = OpLogStore::new(Arc::clone(&blob));
    let (ops, quarantined) = match oplog.read_all_reporting_quarantine(team).await {
        Ok(read) => read,
        Err(err) => {
            return vec![Finding::skipped(&format!(
                "the op-log checks (broken chains, truncated tails, rolled-back heads): reading \
                 team {team:?}'s op-log failed ({err})"
            ))];
        }
    };

    // Split by membership exactly as `reconcile` does: only a current member's
    // evidence is a finding; a removed member's or an unlisted key's is named,
    // not counted, because their ops reach no member's read and anyone with
    // bucket write can mint an unlisted key's.
    let mut lines = Vec::new();
    let standing = |address: &Ss58| match membership {
        Ok(Some(membership)) if membership.has_current_members() => {
            membership.standing_of_address(address)
        }
        _ => Standing::Current,
    };
    if let Err(err) = membership {
        lines.push(Finding::skipped(&format!(
            "telling members from other keys: the team's membership could not be resolved \
             ({err}), so every key's op-log evidence below is reported as a member's"
        )));
    }
    let (counted, uncounted): (Vec<_>, Vec<_>) = quarantined
        .into_iter()
        .partition(|entry| standing(&entry.author) == Standing::Current);
    lines.extend(
        quarantine_lines(&counted)
            .into_iter()
            .map(Finding::security),
    );
    lines.extend(uncounted.iter().map(|entry| {
        Finding::info(uncounted_line(
            standing(&entry.author),
            &entry.author,
            &format!("lost {} op(s) to a broken op-log chain", entry.dropped_ops),
        ))
    }));
    match heads {
        Ok(heads) => {
            let (counted, uncounted): (Vec<_>, Vec<_>) = find_suppressed_tails(&heads, &ops)
                .into_iter()
                .partition(|entry| standing(&entry.author) == Standing::Current);
            lines.extend(
                suppressed_tail_lines(&counted)
                    .into_iter()
                    .map(Finding::security),
            );
            lines.extend(uncounted.iter().map(|entry| {
                Finding::info(uncounted_line(
                    standing(&entry.author),
                    &entry.author,
                    "signed a head naming an op this machine cannot see",
                ))
            }));
            // The head-regression check compares those same verified heads
            // against this machine's local marks, and ADVANCES them — so a
            // `doctor` run is also how a machine that never calls `reconcile`
            // keeps its memory of the honest heads current. Only the keys
            // `reconcile` lets hold a mark may set or move one here
            // (`observe_heads`); with the membership unknown no mark moves at
            // all, because pruning or raising one on a guess is not undoable.
            // `None` marks make it inert, not wrong: the lines are simply absent.
            match (watermarks, membership) {
                (Some(watermarks), Ok(membership)) => {
                    let regressions = observe_heads(Some(watermarks), &heads, membership);
                    let (counted, uncounted): (Vec<_>, Vec<_>) = regressions
                        .into_iter()
                        .partition(|entry| standing(&entry.author) == Standing::Current);
                    lines.extend(head_regression_findings(&blob, team, counted, own).await);
                    lines.extend(uncounted.iter().map(|entry| {
                        Finding::info(uncounted_line(
                            standing(&entry.author),
                            &entry.author,
                            "signed a head behind the last head this machine remembers",
                        ))
                    }));
                }
                (Some(_), Err(_)) => lines.push(Finding::skipped(
                    "the rolled-back-head check: without the team's membership this run cannot \
                     tell whose heads may hold this machine's marks, so it left them unchanged",
                )),
                (None, _) => {}
            }
        }
        Err(err) => lines.push(Finding::skipped(&format!(
            "the truncated-tail and rolled-back-head checks: reading team {team:?}'s heads \
             failed ({err})"
        ))),
    }
    lines
}

/// Classify rolled-back heads so `--strict` does not flap on a bucket listing
/// that has not caught up.
///
/// - This machine's own identity: [`Severity::Info`]. Its mark is recorded the
///   moment its own head PUT succeeds, so an eventually consistent listing
///   right after a write serves the older head and reads as a regression that
///   clears itself; that is no finding about the bucket.
/// - Any other author: the heads are read once more, and the regression counts
///   ([`Severity::Security`]) only if it still stands, that is the re-read
///   serves no verified head for that key or one still below the remembered
///   Lamport. One that cleared is reported as [`Severity::Info`]. A failed
///   re-read leaves every regression counted: the only read there is shows it.
///
/// The marks themselves are not touched here: [`observe_heads`] already kept
/// the higher head, so a persistent runner (a CI job keeping its state
/// directory) still remembers it on the next run.
async fn head_regression_findings(
    blob: &Arc<dyn BlobStore>,
    team: &str,
    regressions: Vec<HeadRegression>,
    own: Option<&Ss58>,
) -> Vec<Finding> {
    let (mine, others): (Vec<_>, Vec<_>) = regressions
        .into_iter()
        .partition(|entry| own.is_some_and(|own| *own == entry.author));
    let mut findings: Vec<Finding> = head_regression_lines(&mine)
        .into_iter()
        .map(Finding::info)
        .collect();
    if others.is_empty() {
        return findings;
    }
    let (standing, cleared): (Vec<_>, Vec<_>) = match read_heads(blob, team).await {
        Ok(reread) => others.into_iter().partition(|entry| {
            reread
                .iter()
                .find(|head| head.author_key == entry.author_key)
                .is_none_or(|head| head.lamport < entry.remembered_lamport)
        }),
        Err(_) => (others, Vec::new()),
    };
    findings.extend(
        head_regression_lines(&standing)
            .into_iter()
            .map(Finding::security),
    );
    findings.extend(
        head_regression_lines(&cleared)
            .into_iter()
            .map(Finding::info),
    );
    findings
}

/// Prefix of a line saying a check did not run.
const SKIPPED: &str = "WARN: could not run";

/// How `--strict` treats a line a check produced. Set where the line is
/// made, so rewording a message never changes whether it fails a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Severity {
    /// Advice or a state worth knowing (an X25519-only wrap, a removed
    /// member's or unlisted key's op-log evidence): never fails `--strict`.
    Info,
    /// A security finding about what the bucket holds: a forged, misplaced or
    /// unauthorized key wrap, or a current member's broken chain, truncated
    /// tail or rolled-back head. Fails `--strict`.
    Security,
    /// A check that could not run because a read failed. Fails `--strict`,
    /// since a check that did not run is no all-clear.
    Skipped,
}

/// One line a check produced, with its [`Severity`]. Reads as its text, so
/// callers and tests can treat it as a `str`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Finding {
    severity: Severity,
    text: String,
}

impl Finding {
    fn info(text: String) -> Self {
        Self {
            severity: Severity::Info,
            text,
        }
    }

    fn security(text: String) -> Self {
        Self {
            severity: Severity::Security,
            text,
        }
    }

    /// A check that did not run: `what` follows the [`SKIPPED`] prefix.
    fn skipped(what: &str) -> Self {
        Self {
            severity: Severity::Skipped,
            text: format!("{SKIPPED} {what}"),
        }
    }

    /// Whether `--strict` fails on this line.
    fn fails_strict(&self) -> bool {
        matches!(self.severity, Severity::Security | Severity::Skipped)
    }
}

impl std::ops::Deref for Finding {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

impl std::borrow::Borrow<str> for Finding {
    fn borrow(&self) -> &str {
        &self.text
    }
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// The line for op-log evidence of a key that is not a current member: named,
/// and said plainly not to count, as `reconcile` reports it in
/// `former_member_evidence` / `non_member_evidence`.
fn uncounted_line(standing: Standing, author: &Ss58, what: &str) -> String {
    let who = match standing {
        Standing::Former => "removed member",
        Standing::Current | Standing::NeverListed => "key no team manifest lists,",
    };
    format!(
        "NOTE: {who} {author} {what}; not a finding about the team: their ops reach no \
         member's read, and `reconcile` reports this as uncounted evidence",
        author = author.as_str(),
    )
}

/// Render [`op_log_integrity_lines`]' quarantine findings, split out so the
/// wording is unit-testable without a bucket.
///
/// The wording carries the honest limit with the finding: this evidence names a
/// break, never its cause. A hostile fork, a mid-chain object the bucket dropped,
/// one this read merely failed to fetch or did not see listed, this author's own
/// cancelled-but-durable append, and two honest writers under ONE identity on
/// different MACHINES (routine here — MCP registration is user-global, so concurrent
/// agent sessions share an author key; two processes on one machine are now
/// serialized by the cross-process writer lock) are
/// indistinguishable at author granularity;
/// the two fetch/listing causes clear themselves on a later read, and a
/// cancelled-but-durable append now usually does too (the writer best-effort
/// reclaims the orphaned op object right after the failed append) — but that
/// reclaim can itself fail, leaving the orphan exactly as durable as before.
fn quarantine_lines(quarantined: &[QuarantinedAuthor]) -> Vec<String> {
    quarantined
        .iter()
        .map(|entry| {
            format!(
                "WARN: author {author} lost {dropped} op(s) to a broken op-log chain, so their \
                 history is incomplete in every read on this machine -- this reports the BREAK, \
                 not its cause: a forked or suppressed op, an object the bucket dropped for \
                 good, one this read merely failed to fetch or did not see listed, this \
                 author's own cancelled-but-durable append, and TWO HONEST WRITERS UNDER ONE \
                 IDENTITY ON DIFFERENT MACHINES all look identical here. That last one is \
                 routine, not exotic: MCP registration is user-global, so concurrent agent \
                 sessions share this author key. Two of them on ONE machine are now \
                 serialized by the cross-process writer lock, so if this is a single-machine \
                 setup that cause is closed unless no state directory resolves -- the \
                 lost ops are gone from convergence for good and must be re-issued. Re-run \
                 doctor: the fetch/listing causes clear themselves, and a cancelled-but-durable \
                 append usually does too (the writer best-effort reclaims it right after the \
                 failed append) -- but that reclaim can itself fail, and a hostile fork, a real \
                 deletion or a same-identity race never clears on its own. Then call the \
                 `reconcile` MCP tool for the anchored-suppression evidence, which this check \
                 does not cover",
                author = entry.author.as_str(),
                dropped = entry.dropped_ops,
            )
        })
        .collect()
}

/// Render [`op_log_integrity_lines`]' truncated-tail findings, split out so the
/// wording is unit-testable without a bucket.
///
/// The wording carries the honest limit with the finding, exactly as
/// [`quarantine_lines`] does. What is proved here is narrower and stronger than
/// the quarantine case: the author SIGNED the tip being named, so nobody but that
/// author could have made the claim. What is not proved is that the bucket
/// suppressed it — the op may simply not have been fetched or listed on this read,
/// or it may have been quarantined by a chain break, in which case a quarantine
/// line for the same author appears above. That pair must NOT be read as "a fork":
/// a bucket dropping one mid-chain object quarantines the whole post-gap run
/// including the tail, so while that author's head survives and is current it
/// produces the pair, while a fork produces it when the planted branch wins the
/// tiebreak or when a fork is combined with tail truncation. Nor does the pair say
/// the tip is merely quarantined and still in the bucket — it may equally have been
/// dropped or left unfetched. All the pair proves is that this author's chain broke
/// and their signed tip is not in the surviving set.
///
/// The line must not overclaim in the other direction either: this check catches
/// a truncated tail only while the author's head object survives and is current.
/// THREE residuals leave it silent, and the third is the one an operator is most
/// likely to reason past. A bucket that drops the head too, or serves an older
/// validly-signed one, is silent HERE — [`head_regression_lines`] is what reports
/// those, and only on a machine that had already verified the higher head. The
/// third needs no bucket action at all: the head publish is best-effort, so a
/// publish that merely FAILED leaves the previous tip named, and a lagging head is
/// healthy by construction — and because this machine's mark advances only on a
/// successful publish, `head_regression_lines` is silent on it too. Clean here AND
/// clean there is therefore NOT proof that no tail was truncated, on any machine.
fn suppressed_tail_lines(suppressed: &[SuppressedTail]) -> Vec<String> {
    suppressed
        .iter()
        .map(|entry| {
            let visible = match entry.visible_lamport {
                Some(lamport) => format!("the newest op visible for them is lamport {lamport}"),
                None => "not one op of theirs is visible at all".to_owned(),
            };
            format!(
                "WARN: author {author} signed a head naming op {tip} at lamport {claimed}, but \
                 that op is not in this machine's view -- {visible}. The author's SIGNATURE over \
                 that tip is what makes this evidence: nobody else could have made the claim. It \
                 does NOT prove suppression -- the op may merely have failed to fetch or not been \
                 listed on this read (which clears itself on a re-run), or it may have been \
                 quarantined by a chain break, in which case a broken-chain line above names the \
                 same author. Do NOT read that pair as a fork: a bucket dropping one mid-chain \
                 object quarantines everything after the gap including the tail, so while this \
                 author's head survives and is current it produces the pair, whereas a fork \
                 produces it when the planted branch wins or is combined with tail truncation. \
                 Nor does the pair mean the tip is merely quarantined and still in the bucket -- \
                 it may equally have been dropped or left unfetched. All it proves is that the \
                 chain broke and the signed tip is not in the surviving set, so it is a reason \
                 to look harder, not to stand down. Re-run doctor, then \
                 call the `reconcile` MCP tool. Note the reverse is not proof either: this check \
                 is silent in THREE cases -- the bucket also dropped the head object, it served \
                 an older validly-signed one, or this author's best-effort head publish simply \
                 FAILED and left the previous tip named. A head-moved-BACKWARD line reports the \
                 first two, and only on a machine that had already verified the higher head; the \
                 third is silent there too, because the served head never moved and this \
                 machine's mark only ever advances on a publish that succeeded",
                author = entry.author.as_str(),
                tip = entry.claimed_tip.to_hex(),
                claimed = entry.claimed_lamport,
            )
        })
        .collect()
}

/// Render [`op_log_integrity_lines`]' head-regression findings, split out so the
/// wording is unit-testable without a bucket.
///
/// This is the one finding in the section whose evidence is not entirely the
/// bucket's: it says the bucket serves less than this machine has already
/// verified. The wording therefore has two honest limits to carry rather than one.
///
/// It must not overclaim. A regression proves the SERVED head is below what this
/// machine verified, and nothing stronger. In particular it does NOT prove the
/// bucket withdrew anything: only the key-holder can SIGN a head, but the
/// key-holder can also publish a LOWER one, and two ordinary cases do — two
/// writers under one identity on DIFFERENT machines racing their head PUTs (the
/// PUT has no compare-and-swap, and MCP registration is user-global, so concurrent
/// sessions share an identity; two processes on ONE machine are now ordered by the
/// cross-process writer lock, which is held across the head PUT), and a restarted
/// process
/// re-seeding from a short view, which publishes a brand-new head below the mark
/// rather than restoring an old one. A third ordinary case publishes no lower head
/// at all: the heads prefix is re-read by LIST, the gateways are only eventually
/// consistent, and this machine's mark is recorded the moment its own PUT
/// succeeds — so a `remember` followed immediately by a `doctor` can report a
/// regression against this machine's OWN identity, with no concurrency involved,
/// that self-clears on the next read.
///
/// "Ordinary" must not be rendered as "harmless". The first case is a race between
/// two processes that can equally mint two ops against one `prev_op_hash` and
/// self-fork the author's chain — reported by [`quarantine_lines`] above, and
/// permanent: the losing branch's ops are dropped from convergence for good. A head
/// regression clears itself; that does not.
///
/// Nor does a regression prove any op was suppressed — the ops may all still be
/// readable, which is what the suppressed-tail line above answers separately. Two
/// further benign causes present identically: a team re-created from scratch under
/// the same name and identity, and the same team name pointed at a restored backup,
/// a staging mirror or a different endpoint, since the mark file is keyed on the
/// team name alone. The line names the state file so an operator can act on all of
/// those.
///
/// It must not underclaim either: silence here is not proof no head moved. This
/// check can only fire for an author this machine has ALREADY verified a head for,
/// so a fresh machine, a new teammate and a cleared state directory are all blind
/// by construction — which is why the line does not appear at all rather than
/// appearing as an all-clear. And it does not cover the third residual
/// [`suppressed_tail_lines`] documents at all: a head publish that merely failed
/// leaves the previous tip named without the served head ever moving backward, and
/// this machine's mark advances only on a publish that succeeded, so there is
/// nothing here to regress against.
fn head_regression_lines(regressions: &[HeadRegression]) -> Vec<String> {
    regressions
        .iter()
        .map(|entry| {
            let served = match (entry.served_lamport, entry.served_tip) {
                (Some(lamport), Some(tip)) => format!(
                    "it now serves a head at lamport {lamport} naming op {tip}",
                    tip = tip.to_hex()
                ),
                // Both fields are populated or absent together, so the remaining
                // combinations describe the same fact: no verifiable head came back.
                (None, _) | (_, None) => {
                    "it now serves no verifiable head for them at all (the object was not listed \
                     -- deleted, never written, or a listing that has not caught up -- or it was \
                     listed and then failed to decode, verify or sit at its own key path, in \
                     which case an earlier warn names it; a head that was never listed is silent \
                     in the log)"
                        .to_owned()
                }
            };
            format!(
                "WARN: this machine had already verified a signed head for author {author} at \
                 lamport {remembered} naming op {remembered_tip}, but the served head is now \
                 LOWER -- {served}. Only the key-holder can SIGN a head, so the bucket did not \
                 fabricate the higher one. It does NOT follow that the bucket withdrew it: the \
                 key-holder can also publish a LOWER head, and two ordinary cases do. (1) TWO \
                 PROCESSES UNDER ONE IDENTITY: the writer lock serializes head writes within one \
                 process only and the head PUT has no compare-and-swap, while MCP registration \
                 is user-global, so concurrent agent sessions share this identity -- if one \
                 process's head PUT lands after another's higher one, the served head goes \
                 backward with every op present. It clears on the next write above the higher \
                 lamport -- but do NOT read that as concurrent sessions being harmless: the same \
                 two processes can also mint two ops against ONE prev_op_hash and self-fork this \
                 author's chain, which a broken-chain line above reports and which does NOT \
                 clear, the losing branch's ops being gone from convergence for good. (2) A \
                 RESTARTED PROCESS RE-SEEDING FROM A SHORT VIEW: it mints a lower \
                 lamport and publishes a BRAND NEW head below the mark, so there is no \
                 rolled-back object to find -- and if the view was short because of a \
                 truncation, this line is a true detection naming the wrong artifact. (3) \
                 ORDINARY READ-LAG AGAINST THIS MACHINE'S OWN IDENTITY, with no concurrency at \
                 all: the mark is recorded as soon as this machine's own head PUT succeeds, the \
                 heads prefix is re-read by LIST, and the gateways are only eventually \
                 consistent, so a write followed immediately by this check can find no head \
                 listed for us while the one we just published is durable in the bucket. That \
                 one self-clears on the next read. A hostile \
                 bucket dropping or rolling back the head produces the same evidence, and that \
                 is the step it must take to hide a truncated tail from the head-pointer check. \
                 It does NOT by itself prove any op was suppressed: check the truncated-tail \
                 line above and call the `reconcile` MCP tool. Other BENIGN causes look \
                 identical -- a team re-created from scratch under the same name and identity \
                 restarts at a lower lamport, and the state file is keyed on the TEAM NAME \
                 alone, so the same name pointed at a restored backup, a staging mirror or a \
                 different endpoint does too; for any of those, delete this team's \
                 head-watermarks.json state file. Note the reverse is not proof either: this \
                 check is silent for any author this machine has not already verified a head \
                 for, and silent as well when a best-effort head publish merely FAILED -- that \
                 leaves the previous tip named without the served head ever moving backward, so \
                 there is nothing here to regress against",
                author = entry.author.as_str(),
                remembered = entry.remembered_lamport,
                remembered_tip = entry.remembered_tip.to_hex(),
            )
        })
        .collect()
}

/// Prove the encryption boundary holds end-to-end against `blob`: seal a known
/// plaintext, store it, read it back, and confirm the gateway only ever saw
/// ciphertext that round-trips to the original.
///
/// `blob` is injected (rather than built inside) so this is a deterministic I/O
/// seam: tests drive it against an in-memory store and against fault-injecting
/// fakes with no live gateway. The probe binds its object key as AAD on both
/// `seal` and `open`, mirroring `MemoryStore::remember`: authenticating the key
/// the bytes live under turns a relocated or swapped ciphertext into an
/// authentication failure rather than a silent content swap.
///
/// Every error and log path here is secret-free by construction — none
/// interpolate `key`, the ciphertext, or the fetched bytes. The only literal
/// bytes named anywhere are the fixed, non-secret [`PROBE_PLAINTEXT`] sentinel.
///
/// # Errors
///
/// Returns an error if sealing fails, the store rejects the write or read, the
/// gateway hands back the plaintext verbatim (the encryption boundary is
/// broken), or the fetched ciphertext does not decrypt back to
/// [`PROBE_PLAINTEXT`].
async fn probe_encryption_boundary(
    blob: &dyn BlobStore,
    team: &str,
    key: &SecretKey,
) -> anyhow::Result<ProbeReport> {
    let object_key = probe_key(team);
    let ciphertext = seal(key, PROBE_PLAINTEXT, object_key.as_bytes())
        .context("sealing the probe plaintext failed")?;

    // Defensive guard against a future `seal` regression that forgets to
    // encrypt: the real `seal` always prepends a 24-byte nonce and appends a
    // 16-byte tag, so this can never fire today. The load-bearing boundary
    // check is `fetched != PROBE_PLAINTEXT` below, since `blob` (not `seal`) is
    // the injected, untrusted seam.
    ensure!(
        ciphertext.as_slice() != PROBE_PLAINTEXT,
        "seal returned the plaintext unchanged: the encryption layer is a no-op"
    );

    blob.put(&object_key, ciphertext.clone())
        .await
        .context("storing the probe ciphertext failed")?;

    // Read back first, then delete unconditionally: the probe must never leave
    // its object behind, even when a check below fails and returns early. Delete
    // is idempotent and best-effort, so its failure must not fail the probe — but
    // a genuine transport/permission fault leaves the object behind, and each run
    // uses a new key, so it is warned with the key for the operator to delete
    // (MemError is secret-free).
    let fetched = blob.get(&object_key).await;
    if let Err(err) = blob.delete(&object_key).await {
        tracing::warn!(
            key = %object_key,
            %err,
            "could not delete doctor's probe object; delete it by hand"
        );
    }
    let fetched = fetched.context("fetching the probe ciphertext back failed")?;

    ensure!(
        fetched.as_slice() != PROBE_PLAINTEXT,
        "the gateway returned plaintext — only ciphertext must ever be stored"
    );

    let opened = open(key, &fetched, object_key.as_bytes())
        .context("decrypting the probe ciphertext failed")?;
    ensure!(
        opened.as_slice() == PROBE_PLAINTEXT,
        "decrypted probe bytes did not round-trip to the known plaintext"
    );

    Ok(ProbeReport {
        bytes_written: ciphertext.len(),
    })
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert success/failure of Result-returning probe steps"
    )]
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
    )]

    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use hippius_mem_core::{
        BlobStore, HashEmbedder, HeadPointer, HeadRegression, HeadWatermarks, InMemoryIndex,
        KeyProbe, MemError, MemberKey, MemoryBlobStore, MemoryStore, NetworkPrefix, NoopAnchor,
        NoteType, Op, OpContent, OpKind, OpLogStore, QuarantinedAuthor, RememberInput, RepoScope,
        RosterInspection, RosterStatus, SecretKey, Signature, Signer, Sr25519Signer, Ss58,
        SuppressedTail, TeamManifest, VerifyingKey, WrappedKey, content_hash, derive_identity,
        provision_team_key, publish_manifest, read_heads, seal, signer_from_mnemonic,
        wrapped_key_key,
    };

    use super::{
        PROBE_KEY_SEGMENT, PROBE_PLAINTEXT, apply_hermes_wiring, check_team_key,
        config_for_key_probe, create_only_line, head_regression_lines, keyless_epoch_lines,
        legacy_format_wrap_line, member_key_commitment_line, member_provision_line,
        newest_epoch_key_line, offline_report_lines, op_log_integrity_lines, post_quantum_lines,
        post_quantum_signature_lines, probe_encryption_boundary, probe_live,
        probe_storage_then_team_key, quarantine_lines, removed_member_still_holds_key_lines,
        resolve_profile_for_remote, suppressed_tail_lines, unrotated_removal_lines,
        unsigned_or_unauthorized_wrapped_key_lines,
    };
    use crate::config::{Config, StorageBackend};
    use crate::setup::hermes::HermesWiring;

    /// A [`BlobStore`] that hides ONE object key from `get` and `list`, forwarding
    /// everything else to an inner [`MemoryBlobStore`].
    ///
    /// The `BlobStore` trait's `delete` is not enough to model this: a test must
    /// SEED a complete bucket (so the anchor records and the head pointer are the
    /// ones a real write produced) and only then make one object invisible, which
    /// is exactly what a bucket suppressing a tail op does.
    struct HidingBlobStore {
        inner: Arc<MemoryBlobStore>,
        hidden: String,
    }

    #[async_trait::async_trait]
    impl BlobStore for HidingBlobStore {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            if key == self.hidden {
                return Err(MemError::NotFound { id: key.to_owned() });
            }
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            let keys = self.inner.list(prefix).await?;
            Ok(keys.into_iter().filter(|key| *key != self.hidden).collect())
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    /// A [`BlobStore`] that lets a teammate's write land in the bucket at exactly
    /// the boundary BETWEEN `op_log_integrity_lines`' two reads.
    ///
    /// The heads read and the op-log read are one `list` call each, so "after the
    /// first `list` returns, before the second begins" is a deterministic seam — no
    /// threads, no sleeps, no timing. `pending` holds the complete teammate write
    /// (its op object and its head object); the first `list` serves the pre-write
    /// bucket and then materialises both, so the SECOND read sees them.
    ///
    /// That is the whole test: which of the two reads runs second decides whether a
    /// concurrent write looks like a truncated tail. Heads-then-ops puts the new op
    /// in the later read and its head is simply absent — silent. Ops-then-heads puts
    /// the new head in the later read while its op is missing from the earlier one —
    /// head-ahead-of-log, a false accusation against an honest teammate.
    struct WriteBetweenReadsStore {
        inner: Arc<MemoryBlobStore>,
        /// `(key, bytes)` pairs written into `inner` once the first `list` returns.
        pending: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
    }

    #[async_trait::async_trait]
    impl BlobStore for WriteBetweenReadsStore {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            // Serve the pre-write view for THIS listing...
            let keys = self.inner.list(prefix).await?;
            // ...then land the teammate's write, so only a LATER listing sees it.
            // Drained under the guard and applied after it is dropped, so the lock
            // never spans the `put` await.
            let landing = {
                let mut pending = self
                    .pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                std::mem::take(&mut *pending)
            };
            for (key, bytes) in landing {
                self.inner.put(&key, bytes).await?;
            }
            Ok(keys)
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    /// A [`BlobStore`] fake whose `get` returns whatever bytes the test seeded,
    /// independent of what was `put`. It models a gateway that violated the
    /// encryption boundary — returning plaintext or corrupted ciphertext — which
    /// a faithful store would never do, so only an injected fake can exercise
    /// those failure paths.
    struct CannedGetStore {
        /// Bytes every `get` hands back, regardless of key.
        canned: Vec<u8>,
    }

    #[async_trait::async_trait]
    impl BlobStore for CannedGetStore {
        async fn put(&self, _key: &str, _bytes: Vec<u8>) -> Result<(), MemError> {
            Ok(())
        }

        async fn get(&self, _key: &str) -> Result<Vec<u8>, MemError> {
            Ok(self.canned.clone())
        }

        async fn list(&self, _prefix: &str) -> Result<Vec<String>, MemError> {
            Ok(Vec::new())
        }

        async fn delete(&self, _key: &str) -> Result<(), MemError> {
            Ok(())
        }
    }

    /// The doctor-surface test for the broken-chain check: the seeded-bucket
    /// wrapper, not just the renderer.
    ///
    /// What only this test covers is the wiring that stands between a real fork
    /// and the operator: constructing the [`OpLogStore`] over the doctor's own
    /// blob handle, passing the right `team`, and the best-effort `let Ok(..)
    /// else` arm. A silent failure in any of those restores the exact bug this
    /// check exists to fix — doctor reporting healthy while the evidence sits in
    /// the bucket — and the renderer test cannot see it.
    #[tokio::test]
    async fn a_forked_chain_in_the_bucket_reaches_the_doctor_report()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let signer = Sr25519Signer::from_seed_with_prefix(&[9u8; 32], NetworkPrefix::HIPPIUS)?;
        let author = signer.author_ss58();
        let store_signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
            &[9u8; 32],
            NetworkPrefix::HIPPIUS,
        )?);
        let store = MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(&blob)),
            Arc::new(NoopAnchor),
            store_signer,
            BTreeMap::from([(0_u64, SecretKey::from_bytes([7u8; 32]))]),
            0,
            TEAM.to_owned(),
            1,
        );
        store
            .remember(RememberInput {
                note_type: NoteType::Decision,
                repo: RepoScope::Global,
                tags: BTreeSet::new(),
                summary: "the honest write".to_owned(),
                body: "body of the honest write".to_owned(),
                force: true,
            })
            .await?;

        // An intact log must stay quiet, so the assertions below cannot be
        // satisfied by a check that always warns.
        assert!(
            op_log_integrity_lines(Arc::clone(&blob), TEAM, None, Ok(None), None)
                .await
                .is_empty(),
            "an unforked op-log must add no lines to the doctor report"
        );

        // Fork the author's chain root: a second op sharing the first's
        // `prev_op_hash` (GENESIS_PREV). Both branches are height-1 leaves, so the
        // tie resolves on the LOWER `(lamport, op_id, hash)` — the sibling's
        // Lamport is deliberately higher, so the SIBLING is what gets quarantined
        // and the honest op survives.
        let oplog = OpLogStore::new(Arc::clone(&blob));
        let ops = oplog.read_all(TEAM).await?;
        let root = ops.first().ok_or("the remember must have written one op")?;
        let sibling = Op::create_signed(
            &signer,
            OpContent {
                op_id: root.op_id,
                lamport: root.lamport.saturating_add(1),
                key_epoch: root.key_epoch,
                kind: OpKind::Remember,
                note_id: root.note_id,
                object_key: format!("{TEAM}/global/{}/ver_forked-sibling", root.note_id),
                cid: content_hash(b"the forked sibling's ciphertext"),
                prev_op_hash: root.prev_op_hash,
            },
        );
        oplog.append(TEAM, &sibling).await?;

        let lines = op_log_integrity_lines(Arc::clone(&blob), TEAM, None, Ok(None), None).await;

        assert_eq!(
            lines.len(),
            1,
            "one line for the one forked author: {lines:?}"
        );
        assert_eq!(
            lines[0].severity,
            super::Severity::Security,
            "a member's broken chain fails --strict"
        );
        assert!(
            lines[0].contains(author.as_str()),
            "the line must name the author whose chain broke: {}",
            lines[0]
        );
        assert!(
            lines[0].contains("lost 1 op(s)"),
            "the line must carry the exact count the read dropped: {}",
            lines[0]
        );

        // The `team` argument is really threaded through to the op-log prefix: the
        // same bucket, asked about a team that never wrote, has nothing to report.
        assert!(
            op_log_integrity_lines(
                Arc::clone(&blob),
                "a-team-that-never-wrote",
                None,
                Ok(None),
                None
            )
            .await
            .is_empty(),
            "the check must read the team it was asked about, not the whole bucket"
        );
        Ok(())
    }

    #[test]
    fn quarantined_authors_produce_one_named_line_each() {
        let first = Ss58::new("5CthWdw5iYzoh92cwLUCKb7G2dZMtW45XMUFQ5bMyv1QFjtA")
            .expect("a valid SS58 fixture");
        let second = Ss58::new("5GCNV7KK1Y62v1WNsV4rdvn81SeeXX1z24YYfvuoX2wsW6S1")
            .expect("a valid SS58 fixture");
        let lines = quarantine_lines(&[
            QuarantinedAuthor {
                author: first.clone(),
                dropped_ops: 3,
            },
            QuarantinedAuthor {
                author: second.clone(),
                dropped_ops: 1,
            },
        ]);

        assert_eq!(lines.len(), 2, "one line per affected author: {lines:?}");
        assert!(
            lines[0].contains(first.as_str()) && lines[0].contains("lost 3 op(s)"),
            "the line must name the author and the exact count: {}",
            lines[0]
        );
        assert!(
            lines[1].contains(second.as_str()) && lines[1].contains("lost 1 op(s)"),
            "counts must not be shared between authors: {}",
            lines[1]
        );
        // The honest limit travels with the finding: an operator reading only this
        // line must not conclude an attack from it.
        assert!(
            lines[0].contains("not its cause"),
            "the line must say it does not identify a cause: {}",
            lines[0]
        );
        // The cause list must include the one an operator is most likely to have
        // caused themselves and least likely to guess: two concurrent agent
        // sessions, which this product's user-global MCP registration produces
        // under a single author key. Omitting it from a list that claims to
        // enumerate the causes is how an operator concludes "bucket" and stops.
        //
        // Now scoped to DIFFERENT MACHINES, because the cross-process writer lock
        // closed the same-machine half. Asserting the narrowed wording rather than
        // a loose substring is deliberate: if that lock is ever removed or wired
        // out, the cause widens again and this line has to widen with it, so the
        // assertion should fail rather than keep passing on stale prose. This test
        // has already caught exactly that once, in the commit that narrowed it.
        assert!(
            lines[0].contains("TWO HONEST WRITERS UNDER ONE IDENTITY ON DIFFERENT MACHINES"),
            "the cause list must name the same-identity write race, scoped to the case the \
             writer lock does not close: {}",
            lines[0]
        );
        assert!(
            lines[0].contains("must be re-issued"),
            "and must say those ops are gone for good rather than self-clearing, since \
             that is what distinguishes it from a head regression: {}",
            lines[0]
        );
    }

    #[test]
    fn an_intact_op_log_produces_no_quarantine_lines() {
        assert!(
            quarantine_lines(&[]).is_empty(),
            "a healthy log must add no noise to the doctor report"
        );
        assert!(
            suppressed_tail_lines(&[]).is_empty(),
            "an untruncated log must add no noise to the doctor report"
        );
    }

    #[test]
    fn suppressed_tails_produce_one_named_line_each() {
        let author = Ss58::new("5CthWdw5iYzoh92cwLUCKb7G2dZMtW45XMUFQ5bMyv1QFjtA")
            .expect("a valid SS58 fixture");
        let tip = content_hash(b"the tip the author signed");
        let lines = suppressed_tail_lines(&[
            SuppressedTail {
                author: author.clone(),
                author_key: VerifyingKey::new([0xDD; 32]),
                claimed_tip: tip,
                claimed_lamport: 11,
                visible_lamport: Some(9),
            },
            SuppressedTail {
                author: author.clone(),
                author_key: VerifyingKey::new([0xEE; 32]),
                claimed_tip: tip,
                claimed_lamport: 4,
                visible_lamport: None,
            },
        ]);

        assert_eq!(lines.len(), 2, "one line per affected author: {lines:?}");
        // An operator must be able to act on the line alone: who claimed it, which
        // op is gone, and how far the visible log lags.
        assert!(
            lines[0].contains(author.as_str())
                && lines[0].contains(&tip.to_hex())
                && lines[0].contains("lamport 11"),
            "the line must name the author, the claimed tip, and its lamport: {}",
            lines[0]
        );
        assert!(
            lines[0].contains("newest op visible for them is lamport 9"),
            "a partially-visible author's line must report how far the log lags: {}",
            lines[0]
        );
        // The whole-author case reads differently from a truncated tail, so an
        // operator is not told there is a "newest visible op" when there is none.
        assert!(
            lines[1].contains("not one op of theirs is visible at all"),
            "an author with no visible ops must be described as such: {}",
            lines[1]
        );
        // Both honest limits travel with the finding: it is not proof of
        // suppression, and a clean run is not proof of no suppression.
        assert!(
            lines[0].contains("does NOT prove suppression"),
            "the line must not overclaim what it detected: {}",
            lines[0]
        );
        assert!(
            lines[0].contains("silent in THREE cases")
                && lines[0].contains("the bucket also dropped the head object")
                && lines[0].contains("best-effort head publish simply FAILED"),
            "the line must state ALL THREE residuals this check cannot see, including the \
             failed-publish one that head_regressions does not cover either: {}",
            lines[0]
        );
    }

    /// A teammate's write landing between the two reads must NOT be reported as a
    /// suppressed tail.
    ///
    /// This pins the read ORDER inside `op_log_integrity_lines`. Whichever of the
    /// heads read and the op-log read runs second sees the fresher bucket, and the
    /// tail check reports "a head names a tip the ops do not contain" — so reading
    /// the ops first puts a concurrent write's head in the later read while its op
    /// is missing from the earlier one, which is exactly the evidence condition. The
    /// output is not a missed detection but a WARN accusing a named, honest teammate
    /// of suppressing their own tail, over a window as wide as the whole verified
    /// op-log read.
    ///
    /// The teammate is a SECOND author whose chain is one genesis-rooted op, so
    /// their arrival cannot break anyone's chain and the only line it could produce
    /// is the false tail accusation. Swapping the two reads in
    /// `op_log_integrity_lines` fails this test with that author named.
    #[tokio::test]
    async fn a_write_landing_between_the_two_reads_is_not_reported_as_a_truncated_tail()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let inner = Arc::new(MemoryBlobStore::default());
        let blob: Arc<dyn BlobStore> = inner.clone();

        // An existing author with one settled write, so the bucket is not empty and
        // the op-log read has something to link up.
        let settled: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
            &[9u8; 32],
            NetworkPrefix::HIPPIUS,
        )?);
        let store = MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(&blob)),
            Arc::new(NoopAnchor),
            Arc::clone(&settled),
            BTreeMap::from([(0_u64, SecretKey::from_bytes([7u8; 32]))]),
            0,
            TEAM.to_owned(),
            1,
        );
        store
            .remember(RememberInput {
                note_type: NoteType::Decision,
                repo: RepoScope::Global,
                tags: BTreeSet::new(),
                summary: "the settled write".to_owned(),
                body: "body of the settled write".to_owned(),
                force: true,
            })
            .await?;

        // The teammate's write, pre-built but NOT yet in the bucket: one
        // genesis-rooted op plus the head naming it, exactly what a real write
        // publishes.
        let teammate = Sr25519Signer::from_seed_with_prefix(&[21u8; 32], NetworkPrefix::HIPPIUS)?;
        // `op_id`/`note_id` are borrowed from the settled op rather than minted here
        // (this crate does not depend on `ulid`). Sharing them is harmless: the
        // op-log key is namespaced by author key, so the two objects cannot collide,
        // and a second author writing about the same note is ordinary convergence.
        let settled_ops = OpLogStore::new(Arc::clone(&blob)).read_all(TEAM).await?;
        let settled_op = settled_ops
            .first()
            .ok_or("the settled write appended one op")?;
        let note_id = settled_op.note_id;
        let op = Op::create_signed(
            &teammate,
            OpContent {
                op_id: settled_op.op_id,
                lamport: 1,
                key_epoch: 0,
                kind: OpKind::Remember,
                note_id,
                object_key: format!("{TEAM}/global/{note_id}/ver_teammate"),
                cid: content_hash(b"the teammate's ciphertext"),
                prev_op_hash: hippius_mem_core::GENESIS_PREV,
            },
        );
        let head = HeadPointer::create_signed(&teammate, TEAM, op.lamport, op.hash());
        let pending = vec![
            (
                format!(
                    "{TEAM}/_oplog/{:020}_{}_{}",
                    op.lamport,
                    op.op_id,
                    op.author_key.to_hex()
                ),
                serde_json::to_vec(&op)?,
            ),
            (
                format!("{TEAM}/_heads/{}", op.author_key.to_hex()),
                serde_json::to_vec(&head)?,
            ),
        ];

        let racing: Arc<dyn BlobStore> = Arc::new(WriteBetweenReadsStore {
            inner: Arc::clone(&inner),
            pending: std::sync::Mutex::new(pending),
        });

        let lines = op_log_integrity_lines(Arc::clone(&racing), TEAM, None, Ok(None), None).await;

        assert!(
            lines.is_empty(),
            "a teammate's write landing between the two reads must produce no line at all; \
             reading the ops BEFORE the heads makes it look like a truncated tail: {lines:?}"
        );
        assert!(
            !lines
                .iter()
                .any(|line| line.contains(teammate.author_ss58().as_str())),
            "the honest teammate must never be named: {lines:?}"
        );

        // Positive control: once BOTH objects are settled in the bucket, the same
        // check over the same data is still silent. Without this, the assertion
        // above would also pass if the teammate's write simply never landed.
        assert!(
            op_log_integrity_lines(Arc::clone(&blob), TEAM, None, Ok(None), None)
                .await
                .is_empty(),
            "with the teammate's op and head both settled, the log is healthy"
        );
        let settled_heads = hippius_mem_core::read_heads(&blob, TEAM).await?;
        assert_eq!(
            settled_heads.len(),
            2,
            "the teammate's write really did land in the bucket, so the silence above \
             is about ordering, not about an absent write"
        );
        Ok(())
    }

    #[test]
    fn head_regressions_produce_one_named_line_each() {
        let author = Ss58::new("5CthWdw5iYzoh92cwLUCKb7G2dZMtW45XMUFQ5bMyv1QFjtA")
            .expect("a valid SS58 fixture");
        let remembered = content_hash(b"the head this machine already verified");
        let served = content_hash(b"the head the bucket serves now");
        let lines = head_regression_lines(&[
            HeadRegression {
                author: author.clone(),
                author_key: VerifyingKey::new([0xDD; 32]),
                remembered_lamport: 11,
                remembered_tip: remembered,
                served_lamport: Some(4),
                served_tip: Some(served),
            },
            HeadRegression {
                author: author.clone(),
                author_key: VerifyingKey::new([0xEE; 32]),
                remembered_lamport: 7,
                remembered_tip: remembered,
                served_lamport: None,
                served_tip: None,
            },
        ]);

        assert_eq!(lines.len(), 2, "one line per affected author: {lines:?}");
        // A rolled-back head: the line must name who, what this machine remembered,
        // and what the bucket serves instead — enough to act on without the report.
        assert!(
            lines[0].contains(author.as_str())
                && lines[0].contains(&remembered.to_hex())
                && lines[0].contains("lamport 11")
                && lines[0].contains(&served.to_hex())
                && lines[0].contains("lamport 4"),
            "the rollback line must name the author, both tips and both lamports: {}",
            lines[0]
        );
        // A withdrawn head has no served value at all, and the line must say so
        // rather than printing a misleading zero.
        assert!(
            lines[1].contains("no verifiable head"),
            "the dropped-head line must say no head came back, not invent one: {}",
            lines[1]
        );
        // Both honest limits travel with the finding: the benign re-created-team
        // cause with its remedy, and the silence a machine with no marks produces.
        for line in &lines {
            assert!(
                line.contains("head-watermarks.json"),
                "the line must name the state file so the benign cause is actionable: {line}"
            );
            assert!(
                line.contains("not already verified a head for"),
                "the line must say silence is not an all-clear: {line}"
            );
            assert!(
                line.contains("does NOT by itself prove any op was suppressed"),
                "the line must not overclaim a lowered head as a suppressed op: {line}"
            );
            // The M1 correction, pinned: the line must NOT assert that the bucket
            // withdrew the claim. The key-holder can publish a lower head too, and
            // two ordinary cases do — a line that skips this accuses the operator's
            // own identity with no qualification.
            assert!(
                line.contains("does NOT follow that the bucket withdrew it"),
                "the line must not claim a backward head proves a bucket withdrawal: {line}"
            );
            assert!(
                line.contains("TWO PROCESSES UNDER ONE IDENTITY"),
                "the line must name the same-identity head-PUT race: {line}"
            );
            assert!(
                line.contains("RESTARTED PROCESS RE-SEEDING"),
                "the line must name the re-seeded-from-a-short-view case, where the served \
                 head is brand new rather than withdrawn: {line}"
            );
            assert!(
                line.contains("keyed on the TEAM NAME"),
                "the line must name the shared-team-name cause beside the re-created-team \
                 one, since both have the same remedy: {line}"
            );
            // The third ordinary cause: no lower head is published at all, the
            // regression is against this machine's OWN identity, and no second
            // process is involved. An enumeration written as a closed set that omits
            // it sends an operator hunting for a concurrency bug that is not there.
            assert!(
                line.contains("ORDINARY READ-LAG AGAINST THIS MACHINE'S OWN IDENTITY"),
                "the line must name the eventually-consistent listing cause: {line}"
            );
            // "Routine" must never render as "harmless": the same two processes can
            // self-fork the chain, which is permanent, unlike this evidence.
            assert!(
                line.contains("self-fork this author's chain"),
                "the line must carry the self-fork counterweight beside the clears-itself \
                 promise, or 'routine' reads as 'harmless': {line}"
            );
            assert!(
                line.contains("best-effort head publish merely FAILED"),
                "the line must state that it does not cover the third suppressed-tail \
                 residual either: {line}"
            );
        }
    }

    #[test]
    fn config_for_key_probe_clears_embeddings_and_the_chain_url() {
        let mut cfg = Config::default();
        cfg.team = "keep-me".to_owned();
        cfg.semantic_embeddings = true;
        cfg.chain_ws_url = Some("wss://example.invalid".to_owned());
        let probe = config_for_key_probe(&cfg);
        assert!(!probe.semantic_embeddings);
        assert!(probe.chain_ws_url.is_none());
        assert_eq!(probe.team, "keep-me", "every other field is preserved");
    }

    /// `doctor` fails for a key other than the one the team's published key check
    /// was made from, passes for the right one, and only warns before any check is
    /// published. Regression test: doctor passed any well-formed key.
    #[tokio::test]
    async fn doctor_fails_for_a_team_key_that_is_not_the_teams()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let right = SecretKey::from_bytes([7u8; 32]);
        let wrong = SecretKey::from_bytes([8u8; 32]);
        let right_store = key_store(&blob, TEAM, [9u8; 32], [7u8; 32])?;
        let wrong_store = key_store(&blob, TEAM, [10u8; 32], [8u8; 32])?;
        assert!(
            check_team_key(
                blob.as_ref(),
                TEAM,
                &wrong,
                wrong_store.probe_team_key(0).await?,
                Some(0),
            )
            .await
            .is_ok(),
            "with no notes and no published check doctor can only warn"
        );

        right_store
            .remember(RememberInput {
                note_type: NoteType::Decision,
                repo: RepoScope::Global,
                tags: BTreeSet::new(),
                summary: "a note the right key opens".to_owned(),
                body: "body".to_owned(),
                force: true,
            })
            .await?;
        // Booting publishes nothing; the founder's `admin keycheck publish` does.
        right_store.check_team_key().await?;
        let err = check_team_key(
            blob.as_ref(),
            TEAM,
            &wrong,
            wrong_store.probe_team_key(0).await?,
            Some(0),
        )
        .await
        .err()
        .ok_or("a key that does not open the team's notes must fail doctor")?;
        assert!(
            err.to_string()
                .contains("opens fewer than half of team clientx's oldest notes"),
            "unexpected message: {err}"
        );
        check_team_key(
            blob.as_ref(),
            TEAM,
            &right,
            right_store.probe_team_key(0).await?,
            Some(0),
        )
        .await?;

        right_store
            .publish_team_key_check(0, hippius_mem_core::PublishKeyCheck::IfAbsent)
            .await?;
        check_team_key(
            blob.as_ref(),
            TEAM,
            &right,
            right_store.probe_team_key(0).await?,
            Some(0),
        )
        .await?;
        let err = check_team_key(
            blob.as_ref(),
            TEAM,
            &wrong,
            wrong_store.probe_team_key(0).await?,
            Some(0),
        )
        .await
        .err()
        .ok_or("a wrong key must fail doctor")?;
        assert!(
            err.to_string().contains("is not team clientx's key"),
            "unexpected message: {err}"
        );
        Ok(())
    }

    /// A key that fails on epoch 0's notes passes doctor, with a warning, when
    /// the team's published check is that key's, or when the team has rotated
    /// past epoch 0; it fails when neither holds.
    ///
    /// Regression test: doctor failed every right-key machine for good once
    /// epoch 0's oldest notes were sealed under another key, even after the
    /// documented recovery (`rotate`), and with a matching check it told the
    /// operator to replace the check from the other key's machine.
    #[tokio::test]
    async fn a_failing_probe_is_only_warned_beside_a_matching_check_or_after_a_rotation()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let key = SecretKey::from_bytes([8u8; 32]);

        let unrotated: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let err = check_team_key(
            unrotated.as_ref(),
            TEAM,
            &key,
            KeyProbe::FailsToOpen,
            Some(0),
        )
        .await
        .err()
        .ok_or("no check and no rotation: the probe decides")?;
        assert!(
            err.to_string().contains("opens fewer than half"),
            "unexpected message: {err}"
        );

        let rotated: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        check_team_key(rotated.as_ref(), TEAM, &key, KeyProbe::FailsToOpen, Some(1)).await?;

        let published: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        key_store(&published, TEAM, [10u8; 32], [8u8; 32])?
            .publish_team_key_check(0, hippius_mem_core::PublishKeyCheck::IfAbsent)
            .await?;
        check_team_key(
            published.as_ref(),
            TEAM,
            &key,
            KeyProbe::FailsToOpen,
            Some(0),
        )
        .await?;
        Ok(())
    }

    /// A store over `blob` for `team`, signing with `seed` and holding the key
    /// `key` for epoch 0.
    fn key_store(
        blob: &Arc<dyn BlobStore>,
        team: &str,
        seed: [u8; 32],
        key: [u8; 32],
    ) -> Result<MemoryStore, Box<dyn std::error::Error>> {
        let signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
            &seed,
            NetworkPrefix::HIPPIUS,
        )?);
        Ok(MemoryStore::new(
            Arc::clone(blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(blob)),
            Arc::new(NoopAnchor),
            signer,
            BTreeMap::from([(0_u64, SecretKey::from_bytes(key))]),
            0,
            team.to_owned(),
            1,
        ))
    }

    /// A machine without the key of an epoch that holds notes is told, with the
    /// epoch, the count and the fix; a machine that holds every key is told
    /// nothing. `doctor` used to pass a member that could not read an older
    /// epoch as long as it held the newest one.
    #[tokio::test]
    async fn keyless_epoch_lines_name_each_epoch_this_machine_cannot_read()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        const FOUNDER_PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let founder = key_store(&blob, TEAM, [41_u8; 32], [7_u8; 32])?;
        founder
            .join_as_member(&derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?)
            .await?;
        assert_eq!(founder.rotate_key(0).await?.new_epoch, 1);
        for summary in ["one under epoch one", "two under epoch one"] {
            founder
                .remember(RememberInput {
                    note_type: NoteType::Decision,
                    repo: RepoScope::Global,
                    tags: BTreeSet::new(),
                    summary: summary.to_owned(),
                    body: "body".to_owned(),
                    force: true,
                })
                .await?;
        }
        let author = Sr25519Signer::from_seed_with_prefix(&[41_u8; 32], NetworkPrefix::HIPPIUS)?
            .author_ss58();

        let lagging = key_store(&blob, TEAM, [42_u8; 32], [7_u8; 32])?;
        let lines = keyless_epoch_lines(&lagging, &author, true).await;
        let [line] = lines.as_slice() else {
            return Err(format!("one line expected: {lines:?}").into());
        };
        assert!(
            line.contains("2 note(s) are sealed under epoch 1")
                && line.contains("ask the founder to run `hippius-mem provision`"),
            "{line}"
        );
        assert!(
            keyless_epoch_lines(&founder, &author, true)
                .await
                .is_empty()
        );
        Ok(())
    }

    /// WS-C (CRY-02): `doctor` reports this member's key fingerprint as a
    /// line of its own, and a `WARN:` finding with both fingerprints once the
    /// member re-keys and the manifest still commits to the old keys.
    #[tokio::test]
    async fn member_key_commitment_line_shows_the_fingerprint_and_a_mismatch()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let identity = |seed: [u8; 32]| {
            hippius_mem_core::Identity::from_seed(
                zeroize::Zeroizing::new(seed),
                NetworkPrefix::HIPPIUS,
            )
        };
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let founder = key_store(&blob, TEAM, [43_u8; 32], [7_u8; 32])?;
        let member = key_store(&blob, TEAM, [44_u8; 32], [7_u8; 32])?;
        let member_id = identity([44_u8; 32])?;
        let new_id = identity([45_u8; 32])?;
        founder.join_as_member(&identity([43_u8; 32])?).await?;
        member.join_as_member(&member_id).await?;
        assert_eq!(
            member_key_commitment_line(&member, std::slice::from_ref(&member_id)).await?,
            None,
            "no manifest, no commitment"
        );
        founder
            .publish_membership(BTreeSet::from([
                founder.author().clone(),
                member.author().clone(),
            ]))
            .await?;
        let committed = hippius_mem_core::MemberEncCommitment::first_use(
            hippius_mem_core::member_encryption_key_digest(
                &member_id.x25519_public(),
                Some(&member_id.mlkem768_public()),
            ),
        );
        let Some((false, line)) =
            member_key_commitment_line(&member, std::slice::from_ref(&member_id)).await?
        else {
            return Err("expected an informational line".into());
        };
        assert!(line.contains(committed.fingerprint()), "{line}");

        member.replace_member_key(&new_id).await?;
        let Some((true, line)) =
            member_key_commitment_line(&member, std::slice::from_ref(&new_id)).await?
        else {
            return Err("expected a finding".into());
        };
        assert!(
            line.starts_with("WARN:") && line.contains(committed.fingerprint()),
            "{line}"
        );
        Ok(())
    }

    /// A store that refuses every request, as a gateway does for a wrong secret.
    struct RefusingStore;

    #[async_trait::async_trait]
    impl BlobStore for RefusingStore {
        async fn put(&self, _key: &str, _bytes: Vec<u8>) -> Result<(), MemError> {
            Err(MemError::Storage(
                "403 SignatureDoesNotMatch (simulated)".to_owned(),
            ))
        }

        async fn get(&self, _key: &str) -> Result<Vec<u8>, MemError> {
            Err(MemError::Storage(
                "403 SignatureDoesNotMatch (simulated)".to_owned(),
            ))
        }

        async fn list(&self, _prefix: &str) -> Result<Vec<String>, MemError> {
            Err(MemError::Storage(
                "403 SignatureDoesNotMatch (simulated)".to_owned(),
            ))
        }

        async fn delete(&self, _key: &str) -> Result<(), MemError> {
            Err(MemError::Storage(
                "403 SignatureDoesNotMatch (simulated)".to_owned(),
            ))
        }
    }

    /// Every check that reads the bucket says it did not run when the read fails,
    /// so `--strict` can't pass on it. Regression test for the member-key
    /// commitment, legacy wrap and post-quantum checks, which said nothing.
    #[tokio::test]
    async fn a_check_whose_read_fails_is_reported_as_not_run()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let refusing: Arc<dyn BlobStore> = Arc::new(RefusingStore);
        let store = key_store(&refusing, TEAM, [9u8; 32], [7u8; 32])?;
        assert!(member_key_commitment_line(&store, &[]).await.is_err());
        let line = legacy_format_wrap_line(&RefusingStore, TEAM, None, None)
            .await
            .ok_or("a line")?;
        assert!(line.fails_strict(), "{line}");

        // The manifest is readable, the member keys or the wraps are not.
        for refused in ["/_memberkeys/", "/_keys/"] {
            let blob = RefusingPrefix {
                inner: MemoryBlobStore::default(),
                refused,
            };
            let founder = Sr25519Signer::from_seed_with_prefix(&[43; 32], NetworkPrefix::HIPPIUS)?;
            let manifest =
                TeamManifest::create_signed(&founder, TEAM.to_owned(), BTreeSet::new(), 0);
            publish_manifest(&blob, &manifest).await?;
            if refused == "/_keys/" {
                let line = legacy_format_wrap_line(&blob, TEAM, None, None).await;
                assert!(line.is_some_and(|line| line.fails_strict()));
            }
            for lines in [
                post_quantum_lines(&blob, TEAM, None, None, 0).await,
                post_quantum_signature_lines(&blob, TEAM, None, None, 0).await,
            ] {
                let skipped = lines.iter().filter(|line| line.fails_strict()).count();
                assert_eq!(skipped, 1, "{refused}: {lines:?}");
            }
        }
        Ok(())
    }

    /// A manifest that is listed but cannot be fetched reads as "no manifest" to
    /// every check built on it, so that is reported.
    #[tokio::test]
    async fn an_unreadable_manifest_is_reported_as_not_run()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let founder = Sr25519Signer::from_seed_with_prefix(&[43; 32], NetworkPrefix::HIPPIUS)?;
        let manifest = TeamManifest::create_signed(&founder, TEAM.to_owned(), BTreeSet::new(), 0);
        let inner = MemoryBlobStore::default();
        publish_manifest(&inner, &manifest).await?;
        let listed = inner.list(&format!("{TEAM}/_manifest/")).await?;
        let mut profile = crate::config::TeamProfile::default();
        TEAM.clone_into(&mut profile.name);
        let readable = super::manifest_check_lines(&inner, &profile, None).await;
        assert!(readable.is_empty(), "{readable:?}");

        let blob = FailingGetStore {
            inner,
            failing_key: listed.first().ok_or("a manifest")?.clone(),
        };
        let lines = super::manifest_check_lines(&blob, &profile, None).await;
        assert!(
            lines.len() == 1 && lines[0].fails_strict() && lines[0].contains("manifest-based"),
            "{lines:?}"
        );
        Ok(())
    }

    /// Serves `inner`, but refuses to list keys under `refused`.
    struct RefusingPrefix {
        inner: MemoryBlobStore,
        refused: &'static str,
    }

    #[async_trait::async_trait]
    impl BlobStore for RefusingPrefix {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            if prefix.contains(self.refused) {
                return Err(MemError::Storage("503 (simulated)".to_owned()));
            }
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    #[test]
    fn a_skewed_clock_is_named_as_the_cause() {
        let refused = |code: &str| anyhow::anyhow!("403 {code}").context("storing the probe");
        let hinted = format!(
            "{:#}",
            super::with_clock_hint(refused("RequestTimeTooSkewed"))
        );
        assert!(
            hinted.contains("NTP") && hinted.contains("storing the probe"),
            "{hinted}"
        );
        let other = super::with_clock_hint(refused("AccessDenied"));
        assert!(!format!("{other:#}").contains("NTP"));
    }

    /// With the credential refused, doctor fails at the probe write and says so,
    /// with the gateway's refusal in the chain. Regression test: the team-key
    /// check ran first, so the report read "reading the team-key check failed"
    /// and the live `doctor_fails_loudly_when_the_s3_credential_is_wrong` broke.
    #[tokio::test]
    async fn a_refused_credential_fails_at_the_probe_write_before_the_key_check()
    -> Result<(), Box<dyn std::error::Error>> {
        let key = SecretKey::from_bytes([7u8; 32]);
        let refusing: Arc<dyn BlobStore> = Arc::new(RefusingStore);
        let store = key_store(&refusing, "clientx", [9u8; 32], [7u8; 32])?;
        let err = probe_storage_then_team_key(&RefusingStore, "clientx", &key, &store, None)
            .await
            .err()
            .ok_or("a refusing store must fail doctor")?;
        let report = format!("{err:#}");
        assert!(
            report.starts_with("storing the probe ciphertext failed"),
            "the first failed step must be the probe write: {report}"
        );
        assert!(
            report.contains("SignatureDoesNotMatch"),
            "the cause must survive: {report}"
        );
        Ok(())
    }

    /// A gateway that accepts `If-None-Match` and ignores it.
    struct IgnoresCreateOnly(MemoryBlobStore);

    #[async_trait::async_trait]
    impl BlobStore for IgnoresCreateOnly {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.0.put(key, bytes).await
        }

        async fn put_if_absent(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<hippius_mem_core::CreateOutcome, MemError> {
            self.0.put(key, bytes).await?;
            Ok(hippius_mem_core::CreateOutcome::Created)
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.0.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.0.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.0.delete(key).await
        }
    }

    /// Doctor stays quiet about a store that enforces create-only writes,
    /// names the lost guarantee for one that ignores the condition, and reports
    /// a probe that fails.
    #[tokio::test]
    async fn doctor_reports_a_gateway_that_ignores_create_only_writes() {
        assert_eq!(
            create_only_line(&MemoryBlobStore::new(), "team").await,
            None
        );

        let line = create_only_line(&IgnoresCreateOnly(MemoryBlobStore::new()), "team")
            .await
            .expect("a gateway that ignores the condition is reported");
        assert!(line.contains("ignores If-None-Match"), "{line}");

        let line = create_only_line(&RefusingStore, "team")
            .await
            .expect("a refused probe is reported");
        assert!(line.contains("could not tell"), "{line}");
    }

    /// A key the team never listed can publish a valid head (any keypair can),
    /// but through `doctor` it must neither set nor move this machine's mark
    /// for it, nor have its op-log evidence reported as a member's. Before the
    /// fix doctor fed every head to `observe`, so the outsider's head became a
    /// mark and rolling it back later reported a permanent regression.
    #[tokio::test]
    async fn a_non_members_head_never_sets_or_moves_a_watermark_through_doctor()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let dir = tempfile::tempdir()?;
        let marks_path = dir.path().join("state").join("head-watermarks.json");
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let member: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
            &[9u8; 32],
            NetworkPrefix::HIPPIUS,
        )?);
        let outsider: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
            &[5u8; 32],
            NetworkPrefix::HIPPIUS,
        )?);
        let outsider_ss58 = outsider.author_ss58();
        let outsider_store = MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(&blob)),
            Arc::new(NoopAnchor),
            outsider,
            BTreeMap::from([(0_u64, SecretKey::from_bytes([7u8; 32]))]),
            0,
            TEAM.to_owned(),
            1,
        );
        let remember = |summary: &str| RememberInput {
            note_type: NoteType::Decision,
            repo: RepoScope::Global,
            tags: BTreeSet::new(),
            summary: summary.to_owned(),
            body: format!("body of {summary}"),
            force: true,
        };
        let member_ss58 = member.author_ss58();
        let membership = hippius_mem_core::AuditMembership::new([&member_ss58], [&member_ss58])
            .with_reader(member.verifying_key());

        outsider_store.remember(remember("first")).await?;
        let stale = read_heads(&blob, TEAM)
            .await?
            .last()
            .cloned()
            .ok_or("the outsider's write publishes a head")?;
        outsider_store.remember(remember("second")).await?;

        // Two doctor runs that see the outsider's head, the second after it
        // moved: neither may record a mark for it.
        for _ in 0..2 {
            let marks = HeadWatermarks::load(marks_path.clone());
            let lines = op_log_integrity_lines(
                Arc::clone(&blob),
                TEAM,
                Some(&marks),
                Ok(Some(&membership)),
                None,
            )
            .await;
            assert!(
                lines.iter().all(|line| !line.starts_with("WARN")),
                "an outsider's evidence is not a member finding: {lines:?}"
            );
        }

        // The bucket now serves the outsider's older head. Had either run
        // recorded a mark, the open-team read below would report a regression.
        hippius_mem_core::publish_head(&blob, TEAM, &stale).await?;
        let marks = HeadWatermarks::load(marks_path);
        let lines =
            op_log_integrity_lines(Arc::clone(&blob), TEAM, Some(&marks), Ok(None), None).await;
        assert!(
            lines
                .iter()
                .all(|line| !line.contains(outsider_ss58.as_str())),
            "no mark was recorded for the outsider, so nothing regressed: {lines:?}"
        );
        Ok(())
    }

    /// With the membership unknown, doctor moves no mark and says the check
    /// did not run. The bucket holds a verified head, so a run that fed it to
    /// the marks would write the marks file; this one must not.
    #[tokio::test]
    async fn an_unresolved_membership_leaves_the_marks_alone_and_says_so()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let dir = tempfile::tempdir()?;
        let marks_path = dir.path().join("state").join("head-watermarks.json");
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let writer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
            &[9u8; 32],
            NetworkPrefix::HIPPIUS,
        )?);
        let store = MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(&blob)),
            Arc::new(NoopAnchor),
            writer,
            BTreeMap::from([(0_u64, SecretKey::from_bytes([7u8; 32]))]),
            0,
            TEAM.to_owned(),
            1,
        );
        store
            .remember(RememberInput {
                note_type: NoteType::Decision,
                repo: RepoScope::Global,
                tags: BTreeSet::new(),
                summary: "a note that publishes a head".to_owned(),
                body: "body".to_owned(),
                force: true,
            })
            .await?;
        assert!(
            !read_heads(&blob, TEAM).await?.is_empty(),
            "the write published a head for the check to see"
        );

        let marks = HeadWatermarks::load(marks_path.clone());
        let lines = op_log_integrity_lines(
            Arc::clone(&blob),
            TEAM,
            Some(&marks),
            Err("manifest unreadable"),
            None,
        )
        .await;
        assert!(
            lines.iter().any(|line| line.contains("rolled-back-head")),
            "{lines:?}"
        );
        assert!(
            !marks_path.exists(),
            "no mark may be recorded while the membership is unknown"
        );
        Ok(())
    }

    /// The doctor-surface test for the head-regression check: the seeded-bucket
    /// wrapper and the shared marks file, not just the renderer.
    ///
    /// What only this test covers is that `doctor` passes marks at all. Passing
    /// `None` there would leave the whole feature dead on this surface while every
    /// unit test above still passed, and the report would read exactly as it does
    /// on a healthy team.
    #[tokio::test]
    async fn a_rolled_back_head_in_the_bucket_reaches_the_doctor_report()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let dir = tempfile::tempdir()?;
        let marks = HeadWatermarks::load(dir.path().join("state").join("head-watermarks.json"));
        let inner = Arc::new(MemoryBlobStore::default());
        let blob: Arc<dyn BlobStore> = inner.clone();
        let store_signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
            &[9u8; 32],
            NetworkPrefix::HIPPIUS,
        )?);
        let author = store_signer.author_ss58();
        let store = MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(&blob)),
            Arc::new(NoopAnchor),
            store_signer,
            BTreeMap::from([(0_u64, SecretKey::from_bytes([7u8; 32]))]),
            0,
            TEAM.to_owned(),
            1,
        );
        let remember = |summary: &str| RememberInput {
            note_type: NoteType::Decision,
            repo: RepoScope::Global,
            tags: BTreeSet::new(),
            summary: summary.to_owned(),
            body: format!("body of {summary}"),
            force: true,
        };
        store.remember(remember("the first write")).await?;
        let stale_head = read_heads(&blob, TEAM)
            .await?
            .last()
            .cloned()
            .ok_or("the first write must publish a head")?;
        store.remember(remember("the second write")).await?;

        // THE RETURNING-MACHINE PREMISE: a healthy doctor run, which is what leaves
        // the mark at the higher head. It must also stay quiet, so the assertion
        // below cannot be satisfied by a check that always warns.
        assert!(
            op_log_integrity_lines(Arc::clone(&blob), TEAM, Some(&marks), Ok(None), None)
                .await
                .is_empty(),
            "a healthy run must add no lines, and is what records the honest head"
        );

        // The bucket rolls the head object back to the first write's. Nothing else
        // changes: every op is still present, so the truncated-tail check has
        // nothing to say and only the regression can produce a line.
        let current_tip = OpLogStore::new(Arc::clone(&blob))
            .read_all(TEAM)
            .await?
            .last()
            .ok_or("expected two ops")?
            .hash();
        hippius_mem_core::publish_head(&blob, TEAM, &stale_head).await?;

        let lines =
            op_log_integrity_lines(Arc::clone(&blob), TEAM, Some(&marks), Ok(None), None).await;

        assert_eq!(
            lines.len(),
            1,
            "one line for the one rolled-back head: {lines:?}"
        );
        assert!(
            lines[0].contains(author.as_str())
                && lines[0].contains(&current_tip.to_hex())
                && lines[0].contains(&stale_head.tip_hash.to_hex()),
            "the line must name the author, the head this machine remembered, and the \
             one the bucket serves instead: {}",
            lines[0]
        );
        Ok(())
    }

    /// Serves `stale` for `key` on the first GET only, as a gateway whose
    /// listing has not caught up with the newest head would.
    struct StaleOnceHeads {
        inner: Arc<dyn BlobStore>,
        key: String,
        stale: Vec<u8>,
        served: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl BlobStore for StaleOnceHeads {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            if key == self.key && !self.served.swap(true, std::sync::atomic::Ordering::SeqCst) {
                return Ok(self.stale.clone());
            }
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    /// Round 3: `--strict` must not flap on a rolled-back head. This machine's
    /// own identity is advice; another member's counts only when a re-read
    /// still serves the lower head.
    #[tokio::test]
    async fn a_rolled_back_head_counts_for_strict_only_when_it_stands_for_another_author()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let dir = tempfile::tempdir()?;
        let marks = HeadWatermarks::load(dir.path().join("state").join("head-watermarks.json"));
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
            &[9u8; 32],
            NetworkPrefix::HIPPIUS,
        )?);
        let author = signer.author_ss58();
        let store = MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(&blob)),
            Arc::new(NoopAnchor),
            signer,
            BTreeMap::from([(0_u64, SecretKey::from_bytes([7u8; 32]))]),
            0,
            TEAM.to_owned(),
            1,
        );
        let remember = |summary: &str| RememberInput {
            note_type: NoteType::Decision,
            repo: RepoScope::Global,
            tags: BTreeSet::new(),
            summary: summary.to_owned(),
            body: format!("body of {summary}"),
            force: true,
        };
        store.remember(remember("the first write")).await?;
        let stale = read_heads(&blob, TEAM)
            .await?
            .last()
            .cloned()
            .ok_or("a head")?;
        store.remember(remember("the second write")).await?;
        let current = read_heads(&blob, TEAM)
            .await?
            .last()
            .cloned()
            .ok_or("a head")?;
        let healthy =
            op_log_integrity_lines(Arc::clone(&blob), TEAM, Some(&marks), Ok(None), None).await;
        assert!(healthy.is_empty(), "{healthy:?}");

        hippius_mem_core::publish_head(&blob, TEAM, &stale).await?;
        let own = op_log_integrity_lines(
            Arc::clone(&blob),
            TEAM,
            Some(&marks),
            Ok(None),
            Some(&author),
        )
        .await;
        assert_eq!(own.len(), 1, "{own:?}");
        assert_eq!(own[0].severity, super::Severity::Info, "own head: advice");

        let standing =
            op_log_integrity_lines(Arc::clone(&blob), TEAM, Some(&marks), Ok(None), None).await;
        assert_eq!(standing.len(), 1, "{standing:?}");
        assert_eq!(standing[0].severity, super::Severity::Security);

        hippius_mem_core::publish_head(&blob, TEAM, &current).await?;
        let key = blob
            .list(&format!("{TEAM}/_heads/"))
            .await?
            .into_iter()
            .next()
            .ok_or("a head key")?;
        let lagging: Arc<dyn BlobStore> = Arc::new(StaleOnceHeads {
            inner: Arc::clone(&blob),
            key,
            stale: serde_json::to_vec(&stale)?,
            served: std::sync::atomic::AtomicBool::new(false),
        });
        let cleared = op_log_integrity_lines(lagging, TEAM, Some(&marks), Ok(None), None).await;
        assert_eq!(cleared.len(), 1, "{cleared:?}");
        assert_eq!(
            cleared[0].severity,
            super::Severity::Info,
            "a regression the re-read no longer shows does not count"
        );
        Ok(())
    }

    /// The doctor-surface test for the truncated-tail check: the seeded-bucket
    /// wrapper, not just the renderer.
    ///
    /// What only this test covers is the wiring between a real truncation and the
    /// operator — reading the heads over the doctor's own blob handle, passing the
    /// right `team`, and comparing against the ops the SAME read produced. A
    /// silent failure in any of those reproduces the bug this check exists to fix:
    /// doctor reporting healthy while the evidence sits in the bucket.
    #[tokio::test]
    async fn a_truncated_tail_in_the_bucket_reaches_the_doctor_report()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let inner = Arc::new(MemoryBlobStore::default());
        let blob: Arc<dyn BlobStore> = inner.clone();
        let store_signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
            &[9u8; 32],
            NetworkPrefix::HIPPIUS,
        )?);
        let author = store_signer.author_ss58();
        let store = MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(&blob)),
            Arc::new(NoopAnchor),
            store_signer,
            BTreeMap::from([(0_u64, SecretKey::from_bytes([7u8; 32]))]),
            0,
            TEAM.to_owned(),
            1,
        );
        for summary in ["the first write", "the second write"] {
            store
                .remember(RememberInput {
                    note_type: NoteType::Decision,
                    repo: RepoScope::Global,
                    tags: BTreeSet::new(),
                    summary: summary.to_owned(),
                    body: format!("body of {summary}"),
                    force: true,
                })
                .await?;
        }

        // An intact log must stay quiet, so the assertions below cannot be
        // satisfied by a check that always warns.
        assert!(
            op_log_integrity_lines(Arc::clone(&blob), TEAM, None, Ok(None), None)
                .await
                .is_empty(),
            "an untruncated op-log must add no lines to the doctor report"
        );

        // Hide the tail op object: the bucket serves the head, which still names it.
        let oplog = OpLogStore::new(Arc::clone(&blob));
        let ops = oplog.read_all(TEAM).await?;
        let tail = ops.last().ok_or("expected two ops")?;
        let tail_key = format!(
            "{TEAM}/_oplog/{:020}_{}_{}",
            tail.lamport,
            tail.op_id,
            tail.author_key.to_hex()
        );
        let truncating: Arc<dyn BlobStore> = Arc::new(HidingBlobStore {
            inner: Arc::clone(&inner),
            hidden: tail_key,
        });

        let lines =
            op_log_integrity_lines(Arc::clone(&truncating), TEAM, None, Ok(None), None).await;

        assert_eq!(
            lines.len(),
            1,
            "one line for the one truncated tail: {lines:?}"
        );
        assert!(
            lines[0].contains(author.as_str()) && lines[0].contains(&tail.hash().to_hex()),
            "the line must name the author and the tip they signed: {}",
            lines[0]
        );

        // The `team` argument is really threaded through to the heads prefix: the
        // same bucket, asked about a team that never wrote, has nothing to report.
        assert!(
            op_log_integrity_lines(
                Arc::clone(&truncating),
                "a-team-that-never-wrote",
                None,
                Ok(None),
                None
            )
            .await
            .is_empty(),
            "the check must read the team it was asked about, not the whole bucket"
        );
        Ok(())
    }

    #[test]
    fn apply_hermes_wiring_fails_when_incomplete() {
        let err = apply_hermes_wiring(HermesWiring::Incomplete {
            reasons: vec!["plugin missing".into(), "sidecar missing".into()],
        })
        .expect_err("incomplete Hermes must fail doctor");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("plugin missing") && msg.contains("sidecar missing"),
            "the operator must see the missing pieces: {msg}"
        );
        assert!(
            msg.contains("install --agent hermes"),
            "the operator must be told the fix: {msg}"
        );
        assert!(
            msg.contains("restart Hermes"),
            "a green doctor without a restart still leaves this session tool-less: {msg}"
        );
    }

    #[test]
    fn apply_hermes_wiring_is_silent_when_absent() {
        apply_hermes_wiring(HermesWiring::Absent).expect("absent Hermes is not a doctor failure");
    }

    #[test]
    fn apply_hermes_wiring_does_not_fail_an_outdated_plugin() {
        apply_hermes_wiring(HermesWiring::Outdated).expect("an old plugin is a warn, not a fail");
    }

    #[test]
    fn apply_hermes_wiring_does_not_fail_another_provider() {
        apply_hermes_wiring(HermesWiring::OtherProvider("honcho".into()))
            .expect("another provider is a warn, not a fail");
    }

    #[test]
    fn report_contains_the_four_non_secret_coordinates() {
        let lines = offline_report_lines(
            "clientx",
            Some(("team-bucket", "AKIAEXAMPLE")),
            "5GExampleSs58Address",
        );
        let joined = lines.join("\n");
        assert!(
            joined.contains("profile: clientx"),
            "report must name the diagnosed profile: {joined}"
        );
        assert!(
            joined.contains("team-bucket"),
            "report must name the bucket: {joined}"
        );
        assert!(
            joined.contains("access_key_id: AKIA…") && !joined.contains("AKIAEXAMPLE"),
            "report must mask the access_key_id to a prefix: {joined}"
        );
        assert!(
            joined.contains("5GExampleSs58Address"),
            "report must name the author SS58: {joined}"
        );
    }

    /// A minimal valid multi-profile config: primary is the catch-all
    /// (`ourovoros`), plus one org-routed `clientx` profile with a DIFFERENT
    /// bucket. Mirrors `config.rs`'s `valid_toml`/`team_block` fixtures.
    fn multi_profile_toml() -> String {
        "bucket = \"primary-bucket\"\n\
         access_key_id = \"AKID\"\n\
         secret = \"s3-sub-token-secret\"\n\
         team = \"ourovoros\"\n\
         team_key_hex = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n\
         author_seed_hex = \"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\"\n\
         \n\
         [[teams]]\n\
         name = \"clientx\"\n\
         orgs = [\"github.com/clientx\"]\n\
         bucket = \"clientx-bucket\"\n\
         access_key_id = \"AK-clientx\"\n\
         secret = \"s3-sub-token-secret\"\n\
         team_key_hex = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n\
         author_seed_hex = \"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\"\n"
            .to_owned()
    }

    #[test]
    fn resolve_profile_for_remote_routes_by_remote_not_the_primary() {
        // The bug this fixes: doctor used to always validate/probe the flat
        // PRIMARY profile (`cfg.signer()`/`cfg.bucket` etc.), never a `[[teams]]`
        // profile, so a repo routed to `clientx` would have its `clientx-bucket`
        // never checked even though that is the bucket the server actually binds
        // there (finding [13]).
        let cfg = Config::from_toml_str(&multi_profile_toml()).expect("valid multi-profile config");
        let profile = resolve_profile_for_remote(&cfg, Some("git@github.com:clientx/app.git"))
            .expect("clientx repo routes to a bound profile");
        assert_eq!(profile.name, "clientx");
        assert_eq!(
            profile.bucket, "clientx-bucket",
            "doctor must probe the CLIENTX bucket for a clientx repo, not the primary's"
        );
    }

    #[test]
    fn resolve_profile_for_remote_falls_back_to_the_catch_all() {
        // A repo whose remote matches no `orgs` still routes to the primary
        // (the effective catch-all here), exactly as the server would.
        let cfg = Config::from_toml_str(&multi_profile_toml()).expect("valid multi-profile config");
        let profile = resolve_profile_for_remote(&cfg, Some("git@github.com:someoneelse/x.git"))
            .expect("unmatched repo falls back to the catch-all");
        assert_eq!(profile.name, "ourovoros");
        assert_eq!(profile.bucket, "primary-bucket");
    }

    #[test]
    fn resolve_profile_for_remote_errors_when_memory_is_disabled() {
        // A single org-scoped profile with no catch-all: an unmatched remote must
        // surface an error naming the disabled reason, not silently fall back to
        // validating an unrelated profile.
        let toml = "bucket = \"b\"\n\
             access_key_id = \"AK\"\n\
             secret = \"s\"\n\
             team = \"ourovoros\"\n\
             team_key_hex = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n\
             author_seed_hex = \"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\"\n\
             orgs = [\"github.com/ourovoros\"]\n";
        let cfg = Config::from_toml_str(toml).expect("valid config");
        let err = resolve_profile_for_remote(&cfg, Some("git@github.com:someoneelse/x.git"))
            .expect_err("an unmatched repo with no catch-all must be disabled, not routed");
        assert!(
            err.to_string().contains("disabled"),
            "error must name the disabled reason: {err}"
        );
    }

    #[tokio::test]
    async fn probe_round_trips_over_clean_store() {
        let blob = MemoryBlobStore::default();
        let key = SecretKey::from_bytes([7u8; 32]);

        let report = probe_encryption_boundary(&blob, "clientx", &key)
            .await
            .expect("probe must succeed over a faithful store");

        assert!(
            report.bytes_written > 0,
            "probe must report the sealed byte count"
        );
        // The probe deletes its object regardless of outcome, so a clean store is
        // empty again afterwards.
        let leftover = blob.list("").await.expect("listing a memory store");
        assert!(
            leftover.is_empty(),
            "probe must clean up its object, got {leftover:?}"
        );
    }

    /// CFG-11: the probe writes under `{team}/`, where a team-scoped sub-token
    /// may write, never at the bucket root. Before the fix its key was
    /// `_doctor/…` at the root.
    #[tokio::test]
    async fn the_probe_writes_under_the_team_prefix() {
        struct Recording {
            inner: MemoryBlobStore,
            keys: std::sync::Mutex<Vec<String>>,
        }
        #[async_trait::async_trait]
        impl BlobStore for Recording {
            async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
                self.keys.lock().expect("not poisoned").push(key.to_owned());
                self.inner.put(key, bytes).await
            }
            async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
                self.inner.get(key).await
            }
            async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
                self.inner.list(prefix).await
            }
            async fn delete(&self, key: &str) -> Result<(), MemError> {
                self.inner.delete(key).await
            }
        }
        let blob = Recording {
            inner: MemoryBlobStore::default(),
            keys: std::sync::Mutex::new(Vec::new()),
        };
        probe_encryption_boundary(&blob, "clientx", &SecretKey::from_bytes([7u8; 32]))
            .await
            .expect("probe passes");
        let keys = blob.keys.lock().expect("not poisoned").clone();
        assert!(!keys.is_empty());
        assert!(
            keys.iter().all(|key| key.starts_with("clientx/_doctor/")),
            "{keys:?}"
        );
        assert!(
            keys.iter()
                .all(|key| hippius_mem_core::parse_object_key(key).is_err()),
            "a probe key never parses as a note key: {keys:?}"
        );
    }

    /// Runs a whole second probe, under another team key, against the inner
    /// store the first time `get` is called: two `doctor` runs sharing a bucket,
    /// interleaved at the worst point.
    struct InterleavedProbeStore {
        inner: MemoryBlobStore,
        interleaved: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl BlobStore for InterleavedProbeStore {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            if !self
                .interleaved
                .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                let other_team = SecretKey::from_bytes([8u8; 32]);
                probe_encryption_boundary(&self.inner, "clientx", &other_team)
                    .await
                    .map_err(|err| MemError::Malformed(format!("other probe: {err:#}")))?;
            }
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    #[tokio::test]
    async fn two_probes_in_one_bucket_at_once_both_pass() {
        let blob = InterleavedProbeStore {
            inner: MemoryBlobStore::default(),
            interleaved: std::sync::atomic::AtomicBool::new(false),
        };
        let key = SecretKey::from_bytes([7u8; 32]);

        probe_encryption_boundary(&blob, "clientx", &key)
            .await
            .expect("another team's probe in the same bucket must not fail this one");
        let leftover = blob.list("").await.expect("listing a memory store");
        assert!(
            leftover.is_empty(),
            "both probes clean up, got {leftover:?}"
        );
    }

    #[tokio::test]
    async fn probe_rejects_a_store_that_returns_plaintext() {
        let blob = CannedGetStore {
            canned: PROBE_PLAINTEXT.to_vec(),
        };
        let key = SecretKey::from_bytes([7u8; 32]);

        let err = probe_encryption_boundary(&blob, "clientx", &key)
            .await
            .expect_err("a gateway returning plaintext must fail the probe");

        // Assert it failed at the plaintext-leak check specifically, not merely
        // that some error occurred (e.g. a spurious decrypt failure would also
        // be an error but would mean the test is not exercising this boundary).
        assert!(
            err.to_string().contains("returned plaintext"),
            "expected the plaintext-leak failure, got: {err}"
        );
    }

    #[tokio::test]
    async fn probe_rejects_a_store_that_corrupts_ciphertext() {
        let key = SecretKey::from_bytes([7u8; 32]);
        // Seal a valid blob, then flip a tag byte so `open`'s authentication
        // fails — the corruption path, distinct from the plaintext-leak path.
        let mut corrupted = seal(&key, PROBE_PLAINTEXT, PROBE_KEY_SEGMENT.as_bytes())
            .expect("sealing the fixed probe plaintext is infallible here");
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xFF;
        let blob = CannedGetStore { canned: corrupted };

        let err = probe_encryption_boundary(&blob, "clientx", &key)
            .await
            .expect_err("corrupted ciphertext must fail the round-trip");

        // Assert it failed at the `open` (decrypt) step specifically: the
        // corrupted bytes pass the `fetched != PROBE_PLAINTEXT` check but must
        // fail authentication, so the error must come from decrypting.
        assert!(
            err.to_string().contains("decrypting"),
            "expected the decrypt failure, got: {err}"
        );
    }

    /// A `storage = "local"` profile's live probe must bind an `FsBlobStore`
    /// over its trial root, never the `S3BlobStore` an S3 profile uses — the
    /// bug this pins: `probe_live` used to build an `S3BlobStore`
    /// unconditionally, so a fresh trial vault's doctor probe (no bucket, no
    /// credentials) failed against the real gateway instead of succeeding
    /// against local disk.
    #[tokio::test]
    async fn probe_live_uses_fs_blob_store_for_a_local_profile() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = Config::default();
        cfg.team = "trial".to_owned();
        cfg.team_key_hex = "ab".repeat(32);
        cfg.author_seed_hex = "cd".repeat(32);
        cfg.storage = StorageBackend::Local;
        cfg.local_root = Some(dir.path().to_path_buf());
        let profile = cfg.primary_profile();

        probe_live(&cfg, &profile, &mut Vec::new()).await?;

        // The probe cleans up after itself; the trial root gains only the
        // `trial/_doctor/` directory the probe created, no leftover object.
        assert!(
            std::fs::read_dir(dir.path().join("trial").join("_doctor"))?
                .next()
                .is_none(),
            "the probe object must not remain on disk"
        );
        Ok(())
    }

    /// An object anyone with bucket write can put under `_keys/` does not make
    /// `doctor` report a rotation: only a wrap the founder signed moves the
    /// team's epoch. It used to take the highest key's epoch and fail, naming
    /// an epoch the team never rotated to.
    #[tokio::test]
    async fn a_planted_key_object_does_not_fail_doctor_as_a_rotation() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = Config::default();
        cfg.team = "trial".to_owned();
        cfg.team_key_hex = "ab".repeat(32);
        cfg.author_seed_hex = "cd".repeat(32);
        cfg.storage = StorageBackend::Local;
        cfg.local_root = Some(dir.path().to_path_buf());
        let epoch_dir = dir.path().join("trial/_keys/00000000000000009999");
        std::fs::create_dir_all(&epoch_dir)?;
        std::fs::write(epoch_dir.join("planted"), b"not a wrap")?;

        probe_live(&cfg, &cfg.primary_profile(), &mut Vec::new()).await?;
        Ok(())
    }

    /// `probe_live`'s S3 blob store must carry the SAME local encrypted cache
    /// [`crate::config::TeamProfile::build_store`] wraps every S3 profile in by
    /// default — the divergence this pins, once the hand-rolled S3-vs-local
    /// bug above was fixed: `probe_live` kept a doctor-local copy of the
    /// storage-backend match instead of calling
    /// [`crate::config::TeamProfile::build_blob_store`], so it built a BARE
    /// `S3BlobStore` and never applied the `CachingBlobStore` wrap. That made
    /// `probe_live`'s own doc claim — "probes the exact store the server
    /// would bind" — false for the common case (caching is on by default), and
    /// left it out of step with `reconcile`'s three comparisons
    /// (`op_log_integrity_lines`'s own doc says it mirrors those exactly),
    /// which DO run over the cached store. `probe_live` now calls
    /// `build_blob_store` directly, so this test on that one shared function
    /// pins `probe_live`'s actual construction, not a copy of it.
    ///
    /// No live gateway is needed: `CachingBlobStore::new` creates its cache
    /// directory synchronously at construction, before any network call, and
    /// `S3BlobStore::new` dials nothing either — so this pins the wrap from
    /// construction alone.
    #[test]
    fn probe_lives_s3_blob_store_carries_the_shared_local_cache() {
        const TEAM: &str = "doctor-build-blob-store-cache-pin";
        let Some(cache_dir) = crate::config::blob_cache_dir(TEAM) else {
            // No resolvable HOME/XDG_CACHE_HOME in this environment: caching is
            // disabled everywhere (build_blob_store's S3 branch falls back to
            // the bare S3BlobStore too, per its own `None => s3` arm), so
            // there is nothing on disk for this test to observe.
            return;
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
        let key = profile
            .team_key()
            .expect("a well-formed team_key_hex decodes")
            .expect("team_key_hex is set");

        let _blob = profile
            .build_blob_store(&cfg, &key)
            .expect("construction must not touch the network");

        assert!(
            cache_dir.is_dir(),
            "an S3 profile's blob store must be wrapped in a CachingBlobStore, whose \
             constructor creates this directory; the old hand-rolled probe_live factory \
             built a bare S3BlobStore and never created it: {}",
            cache_dir.display()
        );

        let _ = std::fs::remove_dir_all(&cache_dir);
    }

    /// `doctor` fails on a team rotated past epoch 0 when this machine cannot
    /// load the newest epoch's key: no wrap under its author address, no
    /// mnemonic, or a wrap the server refuses (one the founder did not
    /// provision, or one that does not decode). It used to exit 0 while the
    /// machine read none of the rotated epoch's notes, and then passed a
    /// planted or corrupt wrap that the server's bootstrap refuses.
    #[tokio::test]
    async fn newest_epoch_key_line_fails_without_a_loadable_wrap()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        const PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        let identity = derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
        let author = Sr25519Signer::from_seed_with_prefix(&[4_u8; 32], NetworkPrefix::HIPPIUS)?;
        let founder = Sr25519Signer::from_seed_with_prefix(&[5_u8; 32], NetworkPrefix::HIPPIUS)?;
        let team_key = SecretKey::from_bytes([1u8; 32]);
        let author_ss58 = author.author_ss58();
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let manifest = TeamManifest::create_signed(
            &founder,
            TEAM.to_owned(),
            BTreeSet::from([author_ss58.clone()]),
            0,
        );
        publish_manifest(blob.as_ref(), &manifest).await?;
        let store = key_store(&blob, TEAM, [4u8; 32], [1u8; 32])?;
        let seed_identity = hippius_mem_core::Identity::from_seed(
            zeroize::Zeroizing::new([4u8; 32]),
            NetworkPrefix::HIPPIUS,
        )?;
        let line = |mnemonic: Option<&'static str>| {
            newest_epoch_key_line(
                blob.as_ref(),
                &store,
                1,
                &author_ss58,
                mnemonic,
                &seed_identity,
            )
        };

        // The wrap sits under the mnemonic's own address, not the machine's author address.
        let mnemonic_signer = signer_from_mnemonic(PHRASE, NetworkPrefix::HIPPIUS)?;
        let elsewhere = MemberKey::create_signed(&mnemonic_signer, &identity);
        provision_team_key(
            blob.as_ref(),
            TEAM,
            &team_key,
            1,
            &[elsewhere],
            None,
            &founder,
        )
        .await?;
        let no_wrap = line(Some(PHRASE))
            .await
            .ok_or("no wrap under the author address")?;
        assert!(no_wrap.contains("no wrap"), "{no_wrap}");
        let no_wrap_headless = line(None)
            .await
            .ok_or("no wrap under the author address without mnemonic")?;
        assert!(
            no_wrap_headless.contains("rotated to epoch 1")
                && no_wrap_headless.contains("HIPPIUS_MEM_MNEMONIC")
                && no_wrap_headless.contains("hippius-mem join")
                && no_wrap_headless.contains("provision"),
            "{no_wrap_headless}"
        );

        let here = wrapped_key_key(TEAM, 1, author_ss58.as_str());
        let wrapped_by = |provisioner: &Sr25519Signer| {
            hippius_mem_core::wrap_team_key(
                TEAM,
                &team_key,
                &author_ss58,
                &identity.x25519_public(),
                None,
                1,
                provisioner,
            )
        };
        blob.put(&here, serde_json::to_vec(&wrapped_by(&author)?)?)
            .await?;
        let planted = line(Some(PHRASE)).await.ok_or("a self-provisioned wrap")?;
        assert!(planted.contains("is not a wrap the founder"), "{planted}");
        blob.put(&here, b"not a wrap".to_vec()).await?;
        let corrupt = line(Some(PHRASE))
            .await
            .ok_or("a wrap that does not decode")?;
        assert!(corrupt.contains("is not a wrap the founder"), "{corrupt}");

        blob.put(&here, serde_json::to_vec(&wrapped_by(&founder)?)?)
            .await?;
        assert_eq!(line(Some(PHRASE)).await, None);
        let unset = line(None).await.ok_or("no mnemonic")?;
        assert!(
            unset.contains("rotated to epoch 1") && unset.contains("HIPPIUS_MEM_MNEMONIC"),
            "{unset}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn newest_epoch_key_line_passes_with_headless_author_seed_wrap()
    -> Result<(), Box<dyn std::error::Error>> {
        const TEAM: &str = "clientx";
        let author = Sr25519Signer::from_seed_with_prefix(&[4_u8; 32], NetworkPrefix::HIPPIUS)?;
        let founder = Sr25519Signer::from_seed_with_prefix(&[5_u8; 32], NetworkPrefix::HIPPIUS)?;
        let team_key = SecretKey::from_bytes([1u8; 32]);
        let author_ss58 = author.author_ss58();
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let manifest = TeamManifest::create_signed(
            &founder,
            TEAM.to_owned(),
            BTreeSet::from([author_ss58.clone()]),
            0,
        );
        publish_manifest(blob.as_ref(), &manifest).await?;
        let store = key_store(&blob, TEAM, [4u8; 32], [1u8; 32])?;
        let seed_identity = hippius_mem_core::Identity::from_seed(
            zeroize::Zeroizing::new([4u8; 32]),
            NetworkPrefix::HIPPIUS,
        )?;
        let headless_member_key = MemberKey::create_signed(&author, &seed_identity);
        provision_team_key(
            blob.as_ref(),
            TEAM,
            &team_key,
            1,
            &[headless_member_key],
            None,
            &founder,
        )
        .await?;
        assert_eq!(
            newest_epoch_key_line(blob.as_ref(), &store, 1, &author_ss58, None, &seed_identity)
                .await,
            None,
            "a headless machine whose author_seed_hex was wrapped epoch 1 passes without HIPPIUS_MEM_MNEMONIC"
        );
        let other_phrase =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";
        assert_eq!(
            newest_epoch_key_line(
                blob.as_ref(),
                &store,
                1,
                &author_ss58,
                Some(other_phrase),
                &seed_identity
            )
            .await,
            None,
            "exporting an unrelated valid HIPPIUS_MEM_MNEMONIC must not break opening an author_seed_hex wrap"
        );
        let bad_mnemonic = newest_epoch_key_line(
            blob.as_ref(),
            &store,
            1,
            &author_ss58,
            Some("not a valid bip39 phrase"),
            &seed_identity,
        )
        .await
        .ok_or("malformed HIPPIUS_MEM_MNEMONIC must still fail doctor")?;
        assert!(
            bad_mnemonic.contains("not a valid mnemonic"),
            "{bad_mnemonic}"
        );
        Ok(())
    }

    /// The post-quantum report names a live member whose published key has no
    /// ML-KEM-768 key and counts the current epoch's X25519-only wraps, and
    /// says nothing once every member published one and the epoch is hybrid.
    #[tokio::test]
    async fn post_quantum_lines_name_classical_members_and_wraps() -> Result<(), MemError> {
        const TEAM: &str = "clientx";
        const FOUNDER_PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        const MEMBER_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                     abandon abandon abandon abandon about";

        let blob = MemoryBlobStore::default();
        let founder_signer = signer_from_mnemonic(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let founder = derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let member_signer = signer_from_mnemonic(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let member = derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let manifest = TeamManifest::create_signed(
            &founder_signer,
            TEAM.to_owned(),
            BTreeSet::from([member.ss58.clone()]),
            0,
        );
        publish_manifest(&blob, &manifest).await?;
        let founder_key = MemberKey::create_signed(&founder_signer, &founder);
        hippius_mem_core::publish_member_key(&blob, TEAM, &founder_key).await?;
        let mut member_key = MemberKey::create_signed(&member_signer, &member);
        member_key.mlkem768_public = None;
        member_key.pq_sig = None;
        member_key.pq_signature = None;
        hippius_mem_core::publish_member_key(&blob, TEAM, &member_key).await?;

        let key = SecretKey::from_bytes([3u8; 32]);
        let put_wrap = |identity: &hippius_mem_core::Identity, hybrid: bool| {
            let mlkem = identity.mlkem768_public();
            hippius_mem_core::wrap_team_key(
                TEAM,
                &key,
                &identity.ss58,
                &identity.x25519_public(),
                hybrid.then_some(mlkem.as_slice()),
                1,
                &founder_signer,
            )
        };
        for (identity, hybrid) in [(&founder, true), (&member, false)] {
            blob.put(
                &wrapped_key_key(TEAM, 1, identity.ss58.as_str()),
                serde_json::to_vec(&put_wrap(identity, hybrid)?)?,
            )
            .await?;
        }

        let lines = post_quantum_lines(&blob, TEAM, None, None, 1).await;
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].contains("published no ML-KEM-768 key"),
            "{lines:?}"
        );
        assert!(lines[0].contains(member.ss58.as_str()), "{lines:?}");
        assert!(
            lines[1].starts_with("WARN: 1 of the 2 key wrap(s)"),
            "{lines:?}"
        );
        assert!(lines[1].contains("hippius-mem rotate"), "{lines:?}");

        hippius_mem_core::publish_member_key(
            &blob,
            TEAM,
            &MemberKey::create_signed(&member_signer, &member),
        )
        .await?;
        blob.put(
            &wrapped_key_key(TEAM, 1, member.ss58.as_str()),
            serde_json::to_vec(&put_wrap(&member, true)?)?,
        )
        .await?;
        assert!(
            post_quantum_lines(&blob, TEAM, None, None, 1)
                .await
                .is_empty()
        );
        Ok(())
    }

    const PQ_SIG_TEAM: &str = "clientx";

    /// A founder-signed wrap of epoch 1 to `identity`, with or without its
    /// hybrid signature.
    fn pq_sig_test_wrap(
        identity: &hippius_mem_core::Identity,
        founder_signer: &Sr25519Signer,
        hybrid_sig: bool,
    ) -> Result<Vec<u8>, MemError> {
        let mlkem = identity.mlkem768_public();
        let mut wrap = hippius_mem_core::wrap_team_key(
            PQ_SIG_TEAM,
            &SecretKey::from_bytes([3u8; 32]),
            &identity.ss58,
            &identity.x25519_public(),
            Some(mlkem.as_slice()),
            1,
            founder_signer,
        )?;
        if !hybrid_sig {
            wrap.pq_signature = None;
        }
        Ok(serde_json::to_vec(&wrap)?)
    }

    /// A signer without its ML-DSA key.
    struct ClassicalOnly<'a>(&'a hippius_mem_core::Sr25519Signer);

    impl hippius_mem_core::Signer for ClassicalOnly<'_> {
        fn sign(&self, msg: &[u8]) -> hippius_mem_core::Signature {
            hippius_mem_core::Signer::sign(self.0, msg)
        }
        fn verifying_key(&self) -> hippius_mem_core::VerifyingKey {
            hippius_mem_core::Signer::verifying_key(self.0)
        }
        fn author_ss58(&self) -> hippius_mem_core::Ss58 {
            hippius_mem_core::Signer::author_ss58(self.0)
        }
    }

    /// A team whose manifest, member key and member wrap have no hybrid
    /// signature (the founder's own key and wrap do).
    async fn classical_signature_team() -> Result<
        (
            MemoryBlobStore,
            Sr25519Signer,
            hippius_mem_core::Identity,
            hippius_mem_core::Identity,
            MemberKey,
        ),
        MemError,
    > {
        const FOUNDER_PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        const MEMBER_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                     abandon abandon abandon abandon about";
        let blob = MemoryBlobStore::default();
        let founder_signer = signer_from_mnemonic(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let founder = derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let member_signer = signer_from_mnemonic(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let member = derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;

        // Signed without an ML-DSA key, as a founder on a release before hybrid
        // signatures signs: stripping the hybrid signature from a manifest this
        // release writes would break its classical signature.
        let manifest = TeamManifest::create_signed(
            &ClassicalOnly(&founder_signer),
            PQ_SIG_TEAM.to_owned(),
            BTreeSet::from([member.ss58.clone()]),
            0,
        );
        assert!(manifest.pq_signature.is_none());
        publish_manifest(&blob, &manifest).await?;
        let founder_key = MemberKey::create_signed(&founder_signer, &founder);
        hippius_mem_core::publish_member_key(&blob, PQ_SIG_TEAM, &founder_key).await?;
        let member_key = MemberKey::create_signed(&member_signer, &member);
        let mut classical_member_key = member_key.clone();
        classical_member_key.pq_signature = None;
        hippius_mem_core::publish_member_key(&blob, PQ_SIG_TEAM, &classical_member_key).await?;
        for (identity, hybrid_sig) in [(&founder, true), (&member, false)] {
            blob.put(
                &wrapped_key_key(PQ_SIG_TEAM, 1, identity.ss58.as_str()),
                pq_sig_test_wrap(identity, &founder_signer, hybrid_sig)?,
            )
            .await?;
        }
        Ok((blob, founder_signer, founder, member, member_key))
    }

    /// A classical manifest, member key and wrap are each named, with the
    /// command that upgrades each.
    #[tokio::test]
    async fn post_quantum_signature_lines_name_classical_objects() -> Result<(), MemError> {
        let (blob, _, founder, member, _) = classical_signature_team().await?;
        let lines =
            post_quantum_signature_lines(&blob, PQ_SIG_TEAM, Some(&founder.ss58), None, 1).await;
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].contains("no ML-DSA-65 signature"), "{lines:?}");
        assert!(lines[1].contains(member.ss58.as_str()), "{lines:?}");
        assert!(
            lines[2].starts_with("WARN: 1 of the 2 key wrap(s)"),
            "{lines:?}"
        );
        assert!(lines[2].contains("hippius-mem provision"), "{lines:?}");
        Ok(())
    }

    /// Once everything is hybrid, a pinned founder with no ML-DSA pin is told
    /// the fingerprint to pin, the right pin reports nothing, and a pin no
    /// manifest carries is reported.
    #[tokio::test]
    async fn post_quantum_signature_lines_suggest_and_check_the_pin() -> Result<(), MemError> {
        let (blob, founder_signer, founder, member, member_key) =
            classical_signature_team().await?;
        let fingerprint = member_key
            .mldsa65_public()
            .map(hippius_mem_core::pq_fingerprint)
            .ok_or_else(|| MemError::Malformed("member key has no ML-DSA key".to_owned()))?;
        let manifest = TeamManifest::create_signed_hybrid(
            &founder_signer,
            PQ_SIG_TEAM.to_owned(),
            BTreeSet::from([member.ss58.clone()]),
            1,
            None,
            hippius_mem_core::ManifestPqFields {
                recovery_mldsa65: None,
                member_pq_keys: std::collections::BTreeMap::from([(
                    member.ss58.clone(),
                    fingerprint,
                )]),
                ..hippius_mem_core::ManifestPqFields::default()
            },
        );
        publish_manifest(&blob, &manifest).await?;
        hippius_mem_core::publish_member_key(&blob, PQ_SIG_TEAM, &member_key).await?;
        blob.put(
            &wrapped_key_key(PQ_SIG_TEAM, 1, member.ss58.as_str()),
            pq_sig_test_wrap(&member, &founder_signer, true)?,
        )
        .await?;

        let digest = manifest
            .signer_pq_key_digest()
            .ok_or_else(|| MemError::Malformed("manifest is not hybrid".to_owned()))?;
        let founder_ss58 = Some(&founder.ss58);
        let lines = post_quantum_signature_lines(&blob, PQ_SIG_TEAM, founder_ss58, None, 1).await;
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("INFO:"), "{lines:?}");
        assert!(
            lines[0].contains(&hippius_mem_core::hex::encode(digest)),
            "{lines:?}"
        );
        let pinned =
            post_quantum_signature_lines(&blob, PQ_SIG_TEAM, founder_ss58, Some(&digest), 1);
        assert!(pinned.await.is_empty());

        let wrong =
            post_quantum_signature_lines(&blob, PQ_SIG_TEAM, founder_ss58, Some(&[0x5A; 32]), 1);
        let lines = wrong.await;
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("founder_pq_fingerprint is set"),
            "{lines:?}"
        );
        Ok(())
    }

    /// A member with no configured key is reported pending, with the founder's
    /// command, until a wrap has given it a key.
    #[test]
    fn a_member_without_a_team_key_is_reported_pending() -> Result<(), MemError> {
        let member = signer_from_mnemonic(
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
            NetworkPrefix::HIPPIUS,
        )?
        .author_ss58();
        let pending = member_provision_line("acme", &member, Some(true)).unwrap_or_default();
        assert!(pending.starts_with("WARN: pending"), "{pending}");
        assert!(
            pending.contains(&format!("hippius-mem team add-member {}", member.as_str())),
            "{pending}"
        );
        assert!(member_provision_line("acme", &member, Some(false)).is_none());
        assert!(member_provision_line("acme", &member, None).is_some());
        Ok(())
    }

    /// On an open team (no manifest, no pin) every verified member receives
    /// wraps, so the post-quantum lines cover every member; on a pinned team
    /// with no manifest nobody does, and they say nothing.
    #[tokio::test]
    async fn post_quantum_lines_cover_an_open_team() -> Result<(), MemError> {
        const TEAM: &str = "clientx";
        const FOUNDER_PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        const MEMBER_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                     abandon abandon abandon abandon about";

        let blob = MemoryBlobStore::default();
        let founder_signer = signer_from_mnemonic(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let founder = derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let member_signer = signer_from_mnemonic(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let member = derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let mut member_key = MemberKey::create_signed(&member_signer, &member);
        member_key.mlkem768_public = None;
        member_key.pq_sig = None;
        member_key.pq_signature = None;
        hippius_mem_core::publish_member_key(&blob, TEAM, &member_key).await?;
        let wrap = hippius_mem_core::wrap_team_key(
            TEAM,
            &SecretKey::from_bytes([3u8; 32]),
            &member.ss58,
            &member.x25519_public(),
            None,
            1,
            &founder_signer,
        )?;
        blob.put(
            &wrapped_key_key(TEAM, 1, member.ss58.as_str()),
            serde_json::to_vec(&wrap)?,
        )
        .await?;

        let lines = post_quantum_lines(&blob, TEAM, None, None, 1).await;
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains(member.ss58.as_str()), "{lines:?}");
        assert!(
            lines[1].starts_with("WARN: 1 of the 1 key wrap(s)"),
            "{lines:?}"
        );
        assert!(
            post_quantum_lines(&blob, TEAM, Some(&founder.ss58), None, 1)
                .await
                .is_empty()
        );
        Ok(())
    }

    /// Wraps a current member still holds in the format releases up to 0.9.1
    /// wrote produce one line naming the epochs and the fix; a v2 wrap
    /// addressed to someone the roster no longer lists is not counted, and
    /// once they are rewritten the check reports nothing.
    #[tokio::test]
    async fn legacy_format_wrap_line_names_the_epochs_and_the_fix() -> Result<(), MemError> {
        const TEAM: &str = "clientx";
        const FOUNDER_PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        const MEMBER_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                     abandon abandon abandon abandon about";
        const FORMER_PHRASE: &str =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";

        let blob = MemoryBlobStore::default();
        let founder_signer = signer_from_mnemonic(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let member = derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let former = derive_identity(FORMER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let manifest = TeamManifest::create_signed(
            &founder_signer,
            TEAM.to_owned(),
            BTreeSet::from([member.ss58.clone()]),
            0,
        );
        publish_manifest(&blob, &manifest).await?;
        let key = SecretKey::from_bytes([3u8; 32]);

        let current = |identity: &hippius_mem_core::Identity, epoch: u64| {
            hippius_mem_core::wrap_team_key(
                TEAM,
                &key,
                &identity.ss58,
                &identity.x25519_public(),
                None,
                epoch,
                &founder_signer,
            )
        };
        // The `/v2` shape: the current wrap without the fields the format
        // change added. The listing does not check signatures.
        let as_v2 =
            |identity: &hippius_mem_core::Identity, epoch: u64| -> Result<Vec<u8>, MemError> {
                let mut value = serde_json::to_value(current(identity, epoch)?)?;
                if let Some(object) = value.as_object_mut() {
                    for field in [
                        "team",
                        "recipient",
                        "recipient_x25519_public",
                        "pq_signature",
                    ] {
                        object.remove(field);
                    }
                }
                Ok(serde_json::to_vec(&value)?)
            };
        for epoch in [1, 2] {
            blob.put(
                &wrapped_key_key(TEAM, epoch, member.ss58.as_str()),
                as_v2(&member, epoch)?,
            )
            .await?;
        }
        blob.put(
            &wrapped_key_key(TEAM, 2, former.ss58.as_str()),
            as_v2(&former, 2)?,
        )
        .await?;

        let line = legacy_format_wrap_line(&blob, TEAM, None, None)
            .await
            .ok_or_else(|| MemError::Malformed("expected a line".to_owned()))?;
        assert!(line.starts_with("WARN: 2 key wrap(s)"), "{line}");
        assert!(line.contains("epochs 1..=2"), "{line}");
        assert!(line.contains("hippius-mem provision"), "{line}");

        for epoch in [1, 2] {
            blob.put(
                &wrapped_key_key(TEAM, epoch, member.ss58.as_str()),
                serde_json::to_vec(&current(&member, epoch)?)?,
            )
            .await?;
        }
        assert_eq!(legacy_format_wrap_line(&blob, TEAM, None, None).await, None);
        Ok(())
    }

    /// The doctor-surface test for the "removed member still holds the
    /// current epoch key" check: a member wrapped the CURRENT epoch's team
    /// key whom the live manifest no longer lists must produce a warning
    /// naming them and the fix — the read-side symptom of the recorded
    /// `rotate --members` non-atomicity gotcha (publish lands, rotation
    /// refuses, and nobody ever finishes the rotation).
    #[tokio::test]
    async fn removed_member_still_holds_key_lines_warns_and_names_the_fix() -> Result<(), MemError>
    {
        const TEAM: &str = "clientx";
        const FOUNDER_PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        const REMOVED_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                       abandon abandon abandon abandon about";

        let blob = MemoryBlobStore::default();
        let founder_signer = signer_from_mnemonic(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;

        // v0: the roster includes the member who will be removed, so
        // provisioning them the epoch-0 key is authorized.
        let removed_identity = derive_identity(REMOVED_PHRASE, NetworkPrefix::HIPPIUS)?;
        let removed_signer = signer_from_mnemonic(REMOVED_PHRASE, NetworkPrefix::HIPPIUS)?;
        let removed_key = MemberKey::create_signed(&removed_signer, &removed_identity);
        let manifest_v0 = TeamManifest::create_signed(
            &founder_signer,
            TEAM.to_owned(),
            BTreeSet::from([removed_identity.ss58.clone()]),
            0,
        );
        publish_manifest(&blob, &manifest_v0).await?;

        let team_key = SecretKey::from_bytes([3u8; 32]);
        provision_team_key(
            &blob,
            TEAM,
            &team_key,
            0,
            &[removed_key],
            None,
            &founder_signer,
        )
        .await?;

        // v1: the founder publishes a shrunk roster (the `remove` half that
        // landed) -- but the epoch-0 key was never rotated to a fresh epoch,
        // so the wrap above is still on the bucket at the CURRENT (highest
        // published) epoch.
        let manifest_v1 =
            TeamManifest::create_signed(&founder_signer, TEAM.to_owned(), BTreeSet::new(), 1);
        publish_manifest(&blob, &manifest_v1).await?;

        let lines = removed_member_still_holds_key_lines(&blob, TEAM, None, None, 0).await;
        assert_eq!(
            lines.len(),
            1,
            "exactly the one stale wrap must be flagged: {lines:?}"
        );
        assert!(
            lines[0].contains(removed_identity.ss58.as_str())
                && lines[0].contains("run: hippius-mem rotate"),
            "the line names the stale member and the fix: {}",
            lines[0]
        );
        Ok(())
    }

    /// Documents the check's known blind spot (see
    /// `removed_member_still_holds_key_lines`'s doc comment): a
    /// bundle-provisioned member (`join --bundle` hands `team_key_hex`
    /// directly and never wraps `_keys/` for that member) who is removed
    /// from the manifest is NOT flagged, because this check can only see
    /// `_keys/` recipients. This is acceptable because it is no longer the
    /// primary guard: `hippius-mem remove` now always rotates on a real
    /// removal regardless of `_keys/` (Task 3's fix), so this check's role
    /// is the half-done-removal backstop, not the bundle-member exposure.
    #[tokio::test]
    async fn removed_member_still_holds_key_lines_cannot_see_a_bundle_provisioned_member()
    -> Result<(), MemError> {
        const TEAM: &str = "clientx";
        const FOUNDER_PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        const BUNDLE_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                      abandon abandon abandon abandon about";

        let blob = MemoryBlobStore::default();
        let founder_signer = signer_from_mnemonic(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let founder_identity = derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let founder_key = MemberKey::create_signed(&founder_signer, &founder_identity);
        let bundle_identity = derive_identity(BUNDLE_PHRASE, NetworkPrefix::HIPPIUS)?;

        // v0: the roster includes both the founder and the bundle-provisioned
        // member. Only the founder is ever wrapped at `_keys/` -- the bundle
        // member holds `team_key_hex` directly (join --bundle) and so never
        // appears there, at any epoch.
        let manifest_v0 = TeamManifest::create_signed(
            &founder_signer,
            TEAM.to_owned(),
            BTreeSet::from([bundle_identity.ss58.clone()]),
            0,
        );
        publish_manifest(&blob, &manifest_v0).await?;
        provision_team_key(
            &blob,
            TEAM,
            &SecretKey::from_bytes([4u8; 32]),
            0,
            &[founder_key],
            None,
            &founder_signer,
        )
        .await?;

        // v1: the bundle-provisioned member is removed from the roster -- a
        // REAL removal that (via the Task 3 fix) always rotates in
        // `admin::remove`. This check, however, only ever sees `_keys/`,
        // and the bundle member was never in it.
        let manifest_v1 =
            TeamManifest::create_signed(&founder_signer, TEAM.to_owned(), BTreeSet::new(), 1);
        publish_manifest(&blob, &manifest_v1).await?;

        let lines = removed_member_still_holds_key_lines(&blob, TEAM, None, None, 0).await;
        assert!(
            lines.is_empty(),
            "a bundle-provisioned member is invisible to this _keys/-only check by \
             construction -- `remove`'s always-rotate-on-removal is the primary guard \
             against their stale key, not this doctor check: {lines:?}"
        );

        // The manifest history sees them: the team never rotated past epoch 0,
        // so the removed member still holds the key every note is sealed under.
        // Before, `doctor` passed this team silently.
        let lines = unrotated_removal_lines(&blob, TEAM, None, None, 0).await;
        assert_eq!(lines.len(), 1, "one line for the removed member: {lines:?}");
        let line = &lines[0];
        assert!(
            line.contains(bundle_identity.ss58.as_str())
                && line.contains("never rotated")
                && line.contains("run: hippius-mem rotate"),
            "{line}"
        );
        assert!(
            unrotated_removal_lines(&blob, TEAM, None, None, 1)
                .await
                .is_empty(),
            "a rotated epoch's key travels only in wraps, which the other check covers"
        );
        Ok(())
    }

    /// A [`BlobStore`] whose `get` of one key fails with a storage error.
    struct FailingGetBlobStore {
        inner: MemoryBlobStore,
        failing: String,
    }

    #[async_trait::async_trait]
    impl BlobStore for FailingGetBlobStore {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            if key == self.failing {
                return Err(MemError::Storage("the gateway is down".to_owned()));
            }
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    /// When an older manifest cannot be read, the unrotated-removal check says
    /// it did not run instead of reporting nothing. One failed read used to
    /// hide every removal warning, which reads as "no removal went unrotated".
    #[tokio::test]
    async fn unrotated_removal_lines_report_a_history_they_could_not_read() -> Result<(), MemError>
    {
        const TEAM: &str = "clientx";
        const FOUNDER_PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        let founder_signer = signer_from_mnemonic(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let removed = derive_identity(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?.ss58;
        let inner = MemoryBlobStore::default();
        for (version, members) in [(0, BTreeSet::from([removed])), (1, BTreeSet::new())] {
            let manifest =
                TeamManifest::create_signed(&founder_signer, TEAM.to_owned(), members, version);
            publish_manifest(&inner, &manifest).await?;
        }
        let mut manifests = inner.list(&format!("{TEAM}/_manifest/")).await?;
        manifests.sort();
        let blob = FailingGetBlobStore {
            inner,
            failing: manifests[0].clone(),
        };

        let lines = unrotated_removal_lines(&blob, TEAM, None, None, 0).await;
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("manifest history could not be read"),
            "{}",
            lines[0]
        );
        assert_eq!(lines[0].severity, super::Severity::Skipped);
        Ok(())
    }

    /// An open team (no manifest published yet) has no roster to compare a
    /// wrap against, so the check must stay silent rather than flag every
    /// wrap as "removed" -- it never applies before a manifest exists.
    #[tokio::test]
    async fn removed_member_still_holds_key_lines_is_silent_on_an_open_team() -> Result<(), MemError>
    {
        let blob = MemoryBlobStore::default();
        assert!(
            removed_member_still_holds_key_lines(&blob, "clientx", None, None, 0)
                .await
                .is_empty(),
            "an open team (no manifest) must never be flagged"
        );
        Ok(())
    }

    /// The doctor-surface test for Task 4: a wrap that fails
    /// [`super::WrappedKey::verify`] (a garbage/forged signature, planted
    /// directly at its `_keys/` leaf, never produced by `wrap_team_key`) AND a
    /// wrap that verifies but was provisioned by an identity the manifest does
    /// not authorize (neither its founder nor its recovery key) must BOTH be
    /// named in the report, each with the `hippius-mem rotate` remediation --
    /// while a healthy, founder-provisioned, manifest-listed member's wrap is
    /// never named.
    #[tokio::test]
    async fn unsigned_or_unauthorized_wrapped_key_lines_flags_a_bad_signature_and_an_unauthorized_provisioner()
    -> Result<(), MemError> {
        const TEAM: &str = "clientx";
        const FOUNDER_PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        const GOOD_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                    abandon abandon abandon abandon about";
        const VICTIM_PHRASE: &str =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";
        const FORGED_PHRASE: &str = "letter advice cage absurd amount doctor acoustic avoid \
                                      letter advice cage above";

        let blob = MemoryBlobStore::default();
        let founder_signer = signer_from_mnemonic(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;

        let good_identity = derive_identity(GOOD_PHRASE, NetworkPrefix::HIPPIUS)?;
        let good_signer = signer_from_mnemonic(GOOD_PHRASE, NetworkPrefix::HIPPIUS)?;
        let good_key = MemberKey::create_signed(&good_signer, &good_identity);

        let victim_identity = derive_identity(VICTIM_PHRASE, NetworkPrefix::HIPPIUS)?;
        let victim_signer = signer_from_mnemonic(VICTIM_PHRASE, NetworkPrefix::HIPPIUS)?;
        let victim_key = MemberKey::create_signed(&victim_signer, &victim_identity);

        // Named in the manifest, but never publishes a MemberKey: this test
        // plants a raw, garbage-signature WrappedKey directly at its `_keys/`
        // leaf, so no MemberKey (or `wrap_team_key` call) is needed for it.
        let forged_identity = derive_identity(FORGED_PHRASE, NetworkPrefix::HIPPIUS)?;

        let manifest = TeamManifest::create_signed(
            &founder_signer,
            TEAM.to_owned(),
            BTreeSet::from([
                good_identity.ss58.clone(),
                victim_identity.ss58.clone(),
                forged_identity.ss58.clone(),
            ]),
            0,
        );
        publish_manifest(&blob, &manifest).await?;

        // The healthy wrap: founder-provisioned, verifies, authorized. Must
        // never appear in the report.
        provision_team_key(
            &blob,
            TEAM,
            &SecretKey::from_bytes([1u8; 32]),
            0,
            &[good_key],
            None,
            &founder_signer,
        )
        .await?;

        // An attacker who is neither the founder nor a recovery key
        // provisions a REAL, correctly-signed wrap for a legitimate manifest
        // member: it verifies, but is not authorized. Mirrors
        // `hippius_mem_core::identity::teamkey`'s own
        // `fetch_rejects_a_wrap_from_an_unauthorized_provisioner` test.
        let attacker_signer =
            Sr25519Signer::from_seed_with_prefix(&[42u8; 32], NetworkPrefix::HIPPIUS)?;
        provision_team_key(
            &blob,
            TEAM,
            &SecretKey::from_bytes([2u8; 32]),
            0,
            &[victim_key],
            None,
            &attacker_signer,
        )
        .await?;

        // A raw, garbage-signature wrap planted directly at its `_keys/`
        // leaf -- no legitimate provisioner ever produced this record.
        let forged = WrappedKey {
            team: TEAM.to_owned(),
            recipient: forged_identity.ss58.clone(),
            recipient_x25519_public: forged_identity.x25519_public(),
            epoch: 0,
            ephemeral_public: [7u8; 32],
            ciphertext: vec![1, 2, 3, 4],
            provisioner: founder_signer.verifying_key(),
            sig: Signature::new([0xAB; 64]),
            pq: None,
            pq_signature: None,
            format: hippius_mem_core::WrapFormat::Current,
        };
        blob.put(
            &wrapped_key_key(TEAM, 0, forged_identity.ss58.as_str()),
            serde_json::to_vec(&forged).expect("WrappedKey serializes"),
        )
        .await?;

        let lines = unsigned_or_unauthorized_wrapped_key_lines(&blob, TEAM, None, None, 0).await;

        assert_eq!(
            lines.len(),
            2,
            "exactly the two bad wraps must be flagged: {lines:?}"
        );
        assert!(all_security(&lines));
        let forged_line = lines
            .iter()
            .find(|line| line.contains(forged_identity.ss58.as_str()))
            .expect("the garbage-signature wrap must be named");
        assert!(
            forged_line.contains("signature") && forged_line.contains("run: hippius-mem rotate"),
            "the line must name the signature failure and the fix: {forged_line}"
        );
        let unauthorized_line = lines
            .iter()
            .find(|line| line.contains(victim_identity.ss58.as_str()))
            .expect("the unauthorized-provisioner wrap must be named");
        assert!(
            unauthorized_line.contains("does not authorize")
                && unauthorized_line.contains("run: hippius-mem rotate"),
            "the line must name the authorization failure and the fix: {unauthorized_line}"
        );
        assert!(
            !lines
                .iter()
                .any(|line| line.contains(good_identity.ss58.as_str())),
            "the healthy, authorized wrap must never be named: {lines:?}"
        );
        Ok(())
    }

    /// A wrap provisioned by the manifest's TRUSTED RECOVERY key (never its
    /// founder) must be silent, not flagged -- this is the guard against
    /// regressing `recover`: once a founder key is lost and a recovery key
    /// takes over, wraps IT provisions must stay unflagged, mirroring
    /// `hippius_mem_core::identity::teamkey`'s own
    /// `fetch_accepts_a_wrap_from_the_recovery_key` test.
    #[tokio::test]
    async fn unsigned_or_unauthorized_wrapped_key_lines_is_silent_on_a_recovery_key_wrap()
    -> Result<(), MemError> {
        const TEAM: &str = "clientx";
        const FOUNDER_PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        const RECOVERY_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                        abandon abandon abandon abandon about";
        const MEMBER_PHRASE: &str =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";

        let blob = MemoryBlobStore::default();
        let founder_signer = signer_from_mnemonic(FOUNDER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let recovery_signer = signer_from_mnemonic(RECOVERY_PHRASE, NetworkPrefix::HIPPIUS)?;
        let member_identity = derive_identity(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let member_signer = signer_from_mnemonic(MEMBER_PHRASE, NetworkPrefix::HIPPIUS)?;
        let member_key = MemberKey::create_signed(&member_signer, &member_identity);

        let manifest = TeamManifest::create_signed_with_recovery(
            &founder_signer,
            TEAM.to_owned(),
            BTreeSet::from([member_identity.ss58.clone()]),
            0,
            Some(recovery_signer.verifying_key()),
        );
        publish_manifest(&blob, &manifest).await?;

        // Provisioned by the RECOVERY key, not the founder.
        provision_team_key(
            &blob,
            TEAM,
            &SecretKey::from_bytes([9u8; 32]),
            0,
            &[member_key],
            None,
            &recovery_signer,
        )
        .await?;

        assert!(
            unsigned_or_unauthorized_wrapped_key_lines(&blob, TEAM, None, None, 0)
                .await
                .is_empty(),
            "a wrap provisioned by the manifest's trusted recovery key must never be flagged"
        );
        Ok(())
    }

    /// An open team (no manifest published yet) has no roster to authorize a
    /// provisioner against, so a wrap from an arbitrary signer must stay
    /// silent -- but a wrap whose signature does not even verify must still
    /// be flagged, since `WrappedKey::verify` needs no manifest at all.
    #[tokio::test]
    async fn unsigned_or_unauthorized_wrapped_key_lines_open_team_only_checks_signatures()
    -> Result<(), MemError> {
        const TEAM: &str = "clientx";
        const PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        const FORGED_PHRASE: &str =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";

        let blob = MemoryBlobStore::default();
        let signer = signer_from_mnemonic(PHRASE, NetworkPrefix::HIPPIUS)?;
        let identity = derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
        let member_key = MemberKey::create_signed(&signer, &identity);

        // No manifest published: an arbitrary signer's wrap is accepted (an
        // open team), so long as it verifies.
        provision_team_key(
            &blob,
            TEAM,
            &SecretKey::from_bytes([3u8; 32]),
            0,
            &[member_key],
            None,
            &signer,
        )
        .await?;

        let forged_identity = derive_identity(FORGED_PHRASE, NetworkPrefix::HIPPIUS)?;
        let forged = WrappedKey {
            team: TEAM.to_owned(),
            recipient: forged_identity.ss58.clone(),
            recipient_x25519_public: forged_identity.x25519_public(),
            epoch: 0,
            ephemeral_public: [1u8; 32],
            ciphertext: vec![9, 9, 9],
            provisioner: signer.verifying_key(),
            sig: Signature::new([0xCD; 64]),
            pq: None,
            pq_signature: None,
            format: hippius_mem_core::WrapFormat::Current,
        };
        blob.put(
            &wrapped_key_key(TEAM, 0, forged_identity.ss58.as_str()),
            serde_json::to_vec(&forged).expect("WrappedKey serializes"),
        )
        .await?;

        let lines = unsigned_or_unauthorized_wrapped_key_lines(&blob, TEAM, None, None, 0).await;
        assert_eq!(
            lines.len(),
            1,
            "only the garbage-signature wrap is flagged on an open team: {lines:?}"
        );
        assert!(
            lines[0].contains(forged_identity.ss58.as_str()),
            "the line must name the forged wrap: {}",
            lines[0]
        );
        Ok(())
    }

    /// A [`BlobStore`] wrapper whose `get` fails for exactly one object key,
    /// while `list` and everything else delegate untouched -- models a bucket
    /// that LISTS an object (so its recipient is enumerated) but then fails to
    /// SERVE it, distinct from [`HidingBlobStore`] (which also hides the key
    /// from `list`, so it is never even enumerated).
    struct FailingGetStore {
        inner: MemoryBlobStore,
        /// The one object key whose `get` fails; every other key is served
        /// from `inner` untouched.
        failing_key: String,
    }

    #[async_trait::async_trait]
    impl BlobStore for FailingGetStore {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            if key == self.failing_key {
                return Err(MemError::Storage("simulated wrap fetch failure".to_owned()));
            }
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    /// A wrap this run could list (so its recipient is enumerated) but then
    /// failed to FETCH must not be flagged -- a read failure is a
    /// missed detection, the lesser fault, never a false accusation. Mirrors
    /// the best-effort reasoning `removed_member_still_holds_key_lines`
    /// already relies on for their own
    /// listing failures.
    #[tokio::test]
    async fn unsigned_or_unauthorized_wrapped_key_lines_is_silent_on_a_wrap_fetch_failure()
    -> Result<(), MemError> {
        const TEAM: &str = "clientx";
        const PHRASE: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";

        let signer = signer_from_mnemonic(PHRASE, NetworkPrefix::HIPPIUS)?;
        let identity = derive_identity(PHRASE, NetworkPrefix::HIPPIUS)?;
        let member_key = MemberKey::create_signed(&signer, &identity);

        let inner = MemoryBlobStore::default();
        provision_team_key(
            &inner,
            TEAM,
            &SecretKey::from_bytes([5u8; 32]),
            0,
            &[member_key],
            None,
            &signer,
        )
        .await?;

        let failing_key = wrapped_key_key(TEAM, 0, identity.ss58.as_str());
        let blob = FailingGetStore { inner, failing_key };

        // Never an accusation; since CFG-03 the check says it could not run
        // for that wrap instead of passing it over in silence.
        let lines = unsigned_or_unauthorized_wrapped_key_lines(&blob, TEAM, None, None, 0).await;
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with(super::SKIPPED) && lines[0].contains("1 wrap(s)"),
            "a wrap this run could not fetch must not be flagged, only named as unchecked: {lines:?}"
        );
        Ok(())
    }

    /// CFG-03 / review issue 5: `--strict` fails by severity, set where the
    /// line is made; the wording of a line plays no part. The producers' own
    /// severities are pinned in their tests (the forged-wrap and forked-chain
    /// tests above).
    /// Review issue 2 / round 3: a daemon unit pinning a custom config path
    /// that this shell's lookup does not use is reported; one pinning the same
    /// file, spelled relatively or through a symbolic link, or no unit at all,
    /// is not.
    #[cfg(all(feature = "http-mcp", unix))]
    #[test]
    fn a_daemon_pinned_to_another_config_is_reported() -> anyhow::Result<()> {
        use crate::config::{ConfigChoice, ConfigOrigin};
        let home = tempfile::tempdir()?;
        let home_path = std::fs::canonicalize(home.path())?;
        let custom = home_path.join("custom/mem.toml");
        std::fs::create_dir_all(home_path.join("custom"))?;
        std::fs::write(&custom, "")?;
        let repo_file = home_path.join("repo/hippius-mem.toml");
        let choice = |path: &std::path::Path, origin| ConfigChoice {
            path: path.to_path_buf(),
            origin,
            skipped_cwd: None,
        };
        assert_eq!(
            super::daemon_config_mismatch_line(
                &home_path,
                &choice(&repo_file, ConfigOrigin::WorkingDirectory)
            ),
            None,
            "no unit installed"
        );
        let launch = crate::setup::mcp::McpLaunch {
            command: "/bin/hippius-mem".to_owned(),
            config_path: custom.clone(),
            http: None,
        };
        crate::setup::write_daemon_unit_for_test(&home_path, &launch)?;
        let line = super::daemon_config_mismatch_line(
            &home_path,
            &choice(&repo_file, ConfigOrigin::WorkingDirectory),
        )
        .expect("a unit pinning another file is reported");
        assert!(
            line.contains("may not be") && line.contains("working-directory"),
            "{line}"
        );

        let symlinked = home_path.join("link.toml");
        std::os::unix::fs::symlink(&custom, &symlinked)?;
        let cwd = std::env::current_dir()?;
        let relative = pathdiff_from(&cwd, &custom);
        for same in [custom.clone(), symlinked, relative] {
            assert_eq!(
                super::daemon_config_mismatch_line(
                    &home_path,
                    &choice(&same, ConfigOrigin::Explicit)
                ),
                None,
                "{} is the pinned file",
                same.display()
            );
        }
        Ok(())
    }

    /// `target` spelled relative to `base` (both absolute): `..` up to their
    /// common ancestor, then down.
    #[cfg(all(feature = "http-mcp", unix))]
    fn pathdiff_from(base: &std::path::Path, target: &std::path::Path) -> std::path::PathBuf {
        let base: Vec<_> = base.components().collect();
        let target: Vec<_> = target.components().collect();
        let common = base.iter().zip(&target).take_while(|(a, b)| a == b).count();
        let mut relative = std::path::PathBuf::new();
        for _ in common..base.len() {
            relative.push("..");
        }
        for part in &target[common..] {
            relative.push(part);
        }
        relative
    }

    /// Whether every line is a [`super::Severity::Security`] finding.
    fn all_security(lines: &[super::Finding]) -> bool {
        lines
            .iter()
            .all(|line| line.severity == super::Severity::Security)
    }

    #[test]
    fn the_probe_key_sits_in_a_probe_dir_upgrade_ignores() {
        let key = super::probe_key("clientx");
        let relative = key.strip_prefix("clientx/").unwrap_or_default();
        assert!(
            super::PROBE_DIRS
                .iter()
                .any(|dir| relative.starts_with(dir)),
            "{key}"
        );
    }

    #[test]
    fn strict_fails_on_security_findings_and_skipped_checks_only() -> anyhow::Result<()> {
        use super::Finding;
        assert!(super::Options::parse(&["--strict".to_owned()])?.is_some_and(|opts| opts.strict));
        assert!(Finding::security("any wording".to_owned()).fails_strict());
        assert!(super::skipped_line("x", &MemError::Storage("down".to_owned())).fails_strict());
        assert!(
            !Finding::info("WARN: author lost 2 op(s) to a broken op-log chain".to_owned())
                .fails_strict(),
            "an info line that reads like a finding does not fail a strict run"
        );
        let mut strict = Vec::new();
        super::emit(Finding::info("NOTE: x".to_owned()), &mut strict);
        super::emit(Finding::security("WARN: y".to_owned()), &mut strict);
        assert_eq!(strict, vec!["WARN: y".to_owned()]);
        Ok(())
    }

    #[tokio::test]
    async fn options_parse_accepts_help_and_offline() -> anyhow::Result<()> {
        for help in [&["-h"][..], &["--help", "--offline"]] {
            let args: Vec<String> = help.iter().map(|arg| (*arg).to_owned()).collect();
            assert!(super::Options::parse(&args)?.is_none());
        }
        let offline = super::Options::parse(&["--offline".to_owned(), "--json".to_owned()])?;
        assert!(offline.is_some_and(|opts| opts.offline && opts.json && !opts.strict));

        super::run(&["--help".to_owned()]).await?;

        let err = super::Options::parse(&["--secret=SENTINEL_DOC".to_owned()])
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(err.contains("--secret"), "{err}");
        assert!(!err.contains("SENTINEL_DOC"), "{err}");
        Ok(())
    }

    #[test]
    fn hook_jq_warning_triggers_only_when_hooks_exist_and_jq_is_missing() -> anyhow::Result<()> {
        let repo = tempfile::tempdir()?;
        let empty_path = tempfile::tempdir()?;

        assert_eq!(
            super::hook_jq_warning(repo.path(), Some(empty_path.path().as_os_str())),
            None,
            "a repo without .claude/hooks needs no jq warning"
        );

        std::fs::create_dir_all(repo.path().join(".claude/hooks"))?;
        let warn = super::hook_jq_warning(repo.path(), Some(empty_path.path().as_os_str()))
            .ok_or_else(|| anyhow::anyhow!("missing jq must emit an advisory warning"))?;
        assert!(
            warn.contains(".claude/hooks") && warn.contains("jq"),
            "{warn}"
        );

        let bin_dir = tempfile::tempdir()?;
        let jq_name = if cfg!(windows) { "jq.exe" } else { "jq" };
        let jq_path = bin_dir.path().join(jq_name);
        std::fs::write(&jq_path, "#!/bin/sh\nexit 0\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&jq_path, std::fs::Permissions::from_mode(0o755))?;
        }
        assert_eq!(
            super::hook_jq_warning(repo.path(), Some(bin_dir.path().as_os_str())),
            None,
            "present executable jq on PATH suppresses the warning"
        );
        Ok(())
    }

    #[test]
    fn adapter_wiring_warnings_flags_missing_command_and_stale_token_without_leaking_secrets()
    -> anyhow::Result<()> {
        let home = tempfile::tempdir()?;
        std::fs::write(
            home.path().join(".claude.json"),
            r#"{"mcpServers":{"hippius-mem":{"type":"http","url":"http://127.0.0.1:17432/mcp","headers":{"Authorization":"Bearer STALE_SECRET_TOKEN_11111111111111"}}}}"#,
        )?;
        std::fs::create_dir_all(home.path().join(".cursor"))?;
        std::fs::write(
            home.path().join(".cursor/mcp.json"),
            r#"{"mcpServers":{"hippius-mem":{"command":"/nonexistent/hippius-mem-ghost"}}}"#,
        )?;

        let warnings = crate::setup::adapter_wiring_warnings(
            home.path(),
            Some("ACTIVE_SECRET_TOKEN_2222222222222"),
        );
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("claude") && w.contains("mcp-token")),
            "{warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("cursor") && w.contains("/nonexistent/hippius-mem-ghost")),
            "{warnings:?}"
        );
        for warning in &warnings {
            assert!(
                !warning.contains("STALE_SECRET_TOKEN") && !warning.contains("ACTIVE_SECRET_TOKEN"),
                "adapter warning leaked a secret token: {warning}"
            );
        }
        Ok(())
    }

    #[test]
    fn confirmed_roster_doctor_line_says_nothing_to_confirm_without_a_manifest_or_keys() {
        let (warn, line) = super::confirmed_roster_doctor_line(&RosterInspection {
            team: "acme".to_owned(),
            pinned_founder: None,
            anchor: None,
            file_size: None,
            status: RosterStatus::NotConfirmed {
                tip: None,
                chain_len: 0,
                first_time_setup: true,
            },
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint:
                hippius_mem_core::UnconfirmedPostRecoveryHintStatus::None,
        });
        assert!(
            !warn
                && line.contains("nothing to confirm")
                && line.contains("notes were not checked")
                && line.contains("do not run founder commands"),
            "{line}"
        );
    }

    #[test]
    fn confirmed_roster_doctor_line_classifies_every_status_without_failing_unconfirmed()
    -> anyhow::Result<()> {
        let signer = Sr25519Signer::from_seed_with_prefix(&[9_u8; 32], NetworkPrefix::HIPPIUS)?;
        let founder = signer.author_ss58();
        let tip = TeamManifest::create_signed(
            &signer,
            "acme".to_owned(),
            std::collections::BTreeSet::from([founder.clone()]),
            2,
        );
        let inspect = |status| RosterInspection {
            team: "acme".to_owned(),
            pinned_founder: Some(founder.clone()),
            anchor: Some(founder.clone()),
            file_size: None,
            status,
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint:
                hippius_mem_core::UnconfirmedPostRecoveryHintStatus::None,
        };

        // Routine / member-safe states are info (`warn == false`).
        for status in [
            RosterStatus::Confirmed {
                saved_tip_version: 2,
                tip: tip.clone(),
                chain_len: 3,
                extended: false,
            },
            RosterStatus::Confirmed {
                saved_tip_version: 1,
                tip: tip.clone(),
                chain_len: 3,
                extended: true,
            },
            RosterStatus::ConfirmedNoManifest {
                bucket_tip: None,
                chain_len: 0,
            },
            RosterStatus::NotConfirmed {
                tip: Some(tip.clone()),
                chain_len: 3,
                first_time_setup: false,
            },
            RosterStatus::NotConfirmed {
                tip: None,
                chain_len: 0,
                first_time_setup: true,
            },
            RosterStatus::NotConfirmed {
                tip: None,
                chain_len: 0,
                first_time_setup: false,
            },
        ] {
            let (warn, line) = super::confirmed_roster_doctor_line(&inspect(status));
            assert!(!warn, "expected info line, got warn: {line}");
            assert!(line.starts_with("confirmed_roster:"), "{line}");
        }

        // Attention-needed states are warnings (`warn == true`).
        for status in [
            RosterStatus::ConfirmedNoManifest {
                bucket_tip: Some(tip.clone()),
                chain_len: 3,
            },
            RosterStatus::PendingPublish {
                base_tip_version: Some(1),
                pending: tip.clone(),
                ready_to_finish: true,
                reason: "elected".to_owned(),
            },
            RosterStatus::PendingPublish {
                base_tip_version: Some(1),
                pending: tip,
                ready_to_finish: false,
                reason: "missing".to_owned(),
            },
            RosterStatus::MissingEntries {
                missing_versions: vec![1, 2],
                saved_tip_version: 2,
            },
            RosterStatus::AnchorMismatch {
                expected_anchor: founder.clone(),
                saved_anchor: founder.clone(),
            },
            RosterStatus::Conflict {
                detail: "divergent chain".to_owned(),
            },
            RosterStatus::LocalFileInvalid {
                detail: "bad json".to_owned(),
            },
            RosterStatus::StateDirUnavailable,
        ] {
            let (warn, line) = super::confirmed_roster_doctor_line(&inspect(status));
            assert!(warn, "expected warning line, got info: {line}");
            assert!(line.starts_with("confirmed_roster:"), "{line}");
        }
        Ok(())
    }

    #[test]
    fn confirmed_roster_size_warning_fires_at_75_percent_boundary() -> anyhow::Result<()> {
        let signer = Sr25519Signer::from_seed_with_prefix(&[9_u8; 32], NetworkPrefix::HIPPIUS)?;
        let founder = signer.author_ss58();
        let tip = TeamManifest::create_signed(
            &signer,
            "acme".to_owned(),
            std::collections::BTreeSet::from([founder.clone()]),
            1,
        );
        let inspect = |file_size| RosterInspection {
            team: "acme".to_owned(),
            pinned_founder: Some(founder.clone()),
            anchor: Some(founder.clone()),
            file_size,
            status: RosterStatus::Confirmed {
                saved_tip_version: 1,
                tip: tip.clone(),
                chain_len: 1,
                extended: false,
            },
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint:
                hippius_mem_core::UnconfirmedPostRecoveryHintStatus::None,
        };

        assert!(super::confirmed_roster_size_warning_line(&inspect(None)).is_none());
        assert!(
            super::confirmed_roster_size_warning_line(&inspect(Some(
                hippius_mem_core::ConfirmedRosterSize {
                    bytes: 749,
                    cap: 1000,
                }
            )))
            .is_none()
        );
        let warning = super::confirmed_roster_size_warning_line(&inspect(Some(
            hippius_mem_core::ConfirmedRosterSize {
                bytes: 750,
                cap: 1000,
            },
        )))
        .ok_or_else(|| anyhow::anyhow!("expected warning at 75%"))?;
        assert!(
            warning.starts_with("confirmed_roster:")
                && warning.contains("75%")
                && warning.contains("750 / 1000 bytes"),
            "{warning}"
        );

        let with_post_recovery = RosterInspection {
            post_recovery_wraps: Some(hippius_mem_core::PostRecoveryWrapWarning {
                historical_epoch: Some(2),
                newest_accepted_epoch: 0,
                ignored_huge_epoch: Some(4_000_000),
            }),
            ..inspect(None)
        };
        let warnings = super::confirmed_roster_post_recovery_warning_lines(&with_post_recovery);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].contains("epoch 2") && warnings[0].contains("hippius-mem rotate"),
            "{warnings:?}"
        );
        assert!(warnings[1].contains("4000000"), "{warnings:?}");
        Ok(())
    }

    #[test]
    fn confirmed_roster_unconfirmed_hint_lines_cover_hint_and_check_failed() -> anyhow::Result<()> {
        let signer = Sr25519Signer::from_seed_with_prefix(&[9_u8; 32], NetworkPrefix::HIPPIUS)?;
        let founder = signer.author_ss58();
        let tip = TeamManifest::create_signed(
            &signer,
            "acme".to_owned(),
            std::collections::BTreeSet::from([founder.clone()]),
            1,
        );
        let base = RosterInspection {
            team: "acme".to_owned(),
            pinned_founder: Some(founder.clone()),
            anchor: Some(founder),
            file_size: None,
            status: RosterStatus::Confirmed {
                saved_tip_version: 1,
                tip,
                chain_len: 1,
                extended: false,
            },
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint:
                hippius_mem_core::UnconfirmedPostRecoveryHintStatus::None,
        };

        let with_hint = RosterInspection {
            unconfirmed_post_recovery_hint:
                hippius_mem_core::UnconfirmedPostRecoveryHintStatus::Hint(
                    hippius_mem_core::UnconfirmedPostRecoveryWrapHint {
                        hinted_epoch: Some(3),
                        newest_accepted_epoch: 0,
                        ignored_huge_epoch: Some(7_000_000),
                    },
                ),
            ..base.clone()
        };
        let hint_lines = super::confirmed_roster_unconfirmed_hint_lines(&with_hint);
        assert_eq!(hint_lines.len(), 2, "{hint_lines:?}");
        assert!(
            hint_lines[0].contains("UNCONFIRMED")
                && hint_lines[0].contains("could not be confirmed")
                && hint_lines[0].contains("0.8.1 or earlier")
                && hint_lines[0].contains("hippius-mem rotate")
                && hint_lines[0].contains("keep working"),
            "{hint_lines:?}"
        );
        assert!(hint_lines[1].contains("7000000"), "{hint_lines:?}");

        let with_failed = RosterInspection {
            unconfirmed_post_recovery_hint:
                hippius_mem_core::UnconfirmedPostRecoveryHintStatus::CheckFailed(
                    "list timeout".to_owned(),
                ),
            ..base
        };
        let failed_lines = super::confirmed_roster_unconfirmed_hint_lines(&with_failed);
        assert_eq!(failed_lines.len(), 1, "{failed_lines:?}");
        assert!(
            failed_lines[0].contains("could not run") && failed_lines[0].contains("list timeout"),
            "{failed_lines:?}"
        );
        Ok(())
    }
}
