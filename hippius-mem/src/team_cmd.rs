//! Unified `hippius-mem team <subcommand>` CLI and reusable team-management
//! operations shared with the local dashboard.
//!
//! All existing top-level commands (`invite`, `join`, `members`,
//! `publish-membership`, `provision`, `rotate`, `remove`, `recover`) stay
//! intact for backward compatibility. `hippius-mem team` groups everyday team
//! and user lifecycle actions into one predictable, `--json`-capable surface:
//!
//! - `team list` — list configured team profiles and roles
//! - `team create` — found a new team in one command (mint sub-token or use
//!   existing creds, generate keys, pin `founder_ss58`, write `0600` config,
//!   probe, publish founder member key + key check)
//! - `team join` — join via compact `hmem1:...` token or TOML bundle (plus
//!   optional agent wiring and repo init)
//! - `team invite` — mint a per-teammate invite (compact `hmem1:...` by
//!   default; `--out <0600-file>` keeps secrets off stdout for agents)
//! - `team members` — inspect roster with human-friendly labels, roles,
//!   confirmation status, and pending invites
//! - `team add-member` — incrementally add ONE member to the roster and
//!   automatically provision wrapped epoch keys (no full-list retyping!)
//! - `team remove-member` — remove by human name OR SS58, rotate team key, and
//!   show the exact sub-token label / `access_key_id` to revoke
//! - `team label` — assign or update a human-friendly label for a member SS58
//! - `team route` — update a profile's `--orgs` git-remote routing patterns

use std::collections::BTreeSet;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use hippius_mem_core::{
    RosterCode, RosterCodeInput, RosterInspection, RosterStatus, Signer as _, Ss58,
};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::admin::{
    CarryReport, FailedCarry, LifecycleChoice, LifecycleFlags, adopt_shared_epoch_keys_in_session,
    bootstrap_epochs_for_profile, parse_roster_code_flag, publish_founder_key_checks,
    publish_membership_in_session, remove_in_session, unwrap_identities_for_profile,
};
use crate::bundle::InviteBundle;
use crate::cli::{is_help_flag, print_help, scrub_flag_value, split_flag_value, split_inline_flag};
use crate::config::{Config, StorageBackend, TeamProfile};
use crate::join_bundle::{
    WriteOutcome, generate_seed_hex, parse_bundle, parse_orgs_csv, publish_member_key,
    resolve_target_path, write_config, write_founder_config,
};
use crate::labels::{MemberDirectory, PendingInvite};
use crate::resolver::GitRemoteReader;

/// Help text for `hippius-mem team --help`.
const USAGE: &str = "\
hippius-mem team — manage teams, invites, members, labels, and org routing

Usage:
  hippius-mem team list [--json]
  hippius-mem team create --name <team> --bucket <bucket>
                          [--orgs <host/org,...>] [--endpoint <url>]
                          [--access-key-id <id>] [--secret-file <path>]
                          [--api-token-file <path> | --mnemonic-file <path>]
                          [--founder-label <name>] [--no-probe] [--json]
  hippius-mem team join [--bundle [<path|->]] [--orgs <host/org,...>]
                        [--agent <list> | --all-detected] [--init] [--json]
  hippius-mem team invite [--name <label>] [--team <profile>]
                          [--format compact|toml] [--out <path>]
                          [--mnemonic-file <path>] [--json]
  hippius-mem team members [--team <profile>] [--json]
  hippius-mem team add-member <ss58> [--name <label>] [--team <profile>]
                              [--roster-code <code|none>] [--no-provision] [--json]
  hippius-mem team remove-member <name-or-ss58> [--team <profile>]
                                 [--roster-code <code|none>] [--json]
  hippius-mem team label <ss58> <name> [--team <profile>] [--json]
  hippius-mem team route <team> --orgs <host/org,...> [--json]

Run `hippius-mem team <subcommand> --help` for subcommand details.
";

/// Entry point for `hippius-mem team ...`.
///
/// # Errors
///
/// Returns an error for unknown subcommands/flags or failures in the underlying
/// config, S3, console, or membership operations.
pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    let Some((sub, rest)) = args.split_first() else {
        return print_help(USAGE);
    };
    if is_help_flag(sub) {
        return print_help(USAGE);
    }
    match sub.as_str() {
        "list" | "ls" => run_list(rest),
        "create" | "found" => run_create(rest).await,
        "join" => run_join(rest).await,
        "invite" => run_invite(rest).await,
        "members" => run_members(rest).await,
        "add-member" | "add" => run_add_member(rest).await,
        "remove-member" | "rm-member" | "remove" => run_remove_member(rest).await,
        "label" => run_label(rest),
        "route" => run_route(rest),
        other => {
            let name = scrub_flag_value(other);
            bail!("unknown `team` subcommand `{name}`\n\n{USAGE}");
        }
    }
}

/// Resolve a team profile either by explicit `--team <name>` or from cwd git remote.
///
/// # Errors
///
/// Returns an error if `--team` names no configured profile or cwd routing fails.
pub(crate) fn resolve_team_profile(
    cfg: &Config,
    requested: Option<&str>,
) -> anyhow::Result<TeamProfile> {
    if let Some(target) = requested {
        let profiles = cfg.all_profiles();
        if let Some(found) = profiles.into_iter().find(|p| p.name == target) {
            return Ok(found);
        }
        let available: Vec<String> = cfg
            .all_profiles()
            .into_iter()
            .map(|p| p.name.clone())
            .collect();
        bail!(
            "no team profile named `{target}` in configuration (available: {})",
            available.join(", ")
        );
    }
    let (profile, _) = crate::resolver::resolve_cwd(cfg, &GitRemoteReader)?;
    Ok(profile)
}

// ---------------------------------------------------------------------------
// team list
// ---------------------------------------------------------------------------

fn run_list(args: &[String]) -> anyhow::Result<()> {
    let mut json_out = false;
    for arg in args {
        if is_help_flag(arg) {
            return print_help("Usage: hippius-mem team list [--json]\n");
        }
        if arg == "--json" {
            json_out = true;
            continue;
        }
        bail!("unknown `team list` argument `{}`", scrub_flag_value(arg));
    }

    let report = crate::status::collect_status();
    if let Some(err) = &report.config_error {
        bail!("configuration is invalid: {err}");
    }
    let mut out = std::io::stdout().lock();
    if json_out {
        serde_json::to_writer_pretty(&mut out, &report.profiles)?;
        writeln!(out)?;
        out.flush()?;
        return Ok(());
    }
    if report.profiles.is_empty() {
        writeln!(
            out,
            "No teams configured yet. Run `hippius-mem setup` (or `hippius-mem team create` / `hippius-mem team join`)."
        )?;
        out.flush()?;
        return Ok(());
    }
    for p in &report.profiles {
        let role = if p.is_founder {
            "founder"
        } else if p.storage == "local" {
            "solo trial"
        } else {
            "member"
        };
        let routing = if p.orgs.is_empty() {
            "catch-all".to_owned()
        } else {
            p.orgs.join(", ")
        };
        let marker = if p.is_current_repo { " *" } else { "" };
        writeln!(
            out,
            "{}{marker}  storage={}  role={role}  bucket={}  orgs={routing}",
            p.name,
            p.storage,
            if p.bucket.is_empty() { "-" } else { &p.bucket }
        )?;
        if let Some(ss58) = &p.author_ss58 {
            writeln!(out, "  author_ss58: {ss58}")?;
        }
    }
    out.flush()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// team create (shared with dashboard)
// ---------------------------------------------------------------------------

/// Inputs for founding a new S3 team profile on this machine.
pub(crate) struct CreateTeamInput {
    /// Team namespace (must match across all teammates).
    pub(crate) team: String,
    /// Team-owned Hippius S3 bucket name.
    pub(crate) bucket: String,
    /// Optional custom S3 endpoint (`None` uses default `https://s3.hippius.com`).
    pub(crate) s3_endpoint: Option<String>,
    /// Optional `--orgs` routing patterns (required when appending to an existing config).
    pub(crate) orgs: Vec<String>,
    /// S3 sub-token credentials (either supplied or freshly minted via console).
    pub(crate) access_key_id: String,
    /// S3 sub-token secret (zeroized on drop).
    pub(crate) secret: Zeroizing<String>,
    /// Optional human label to record for the founder's own SS58.
    pub(crate) founder_label: Option<String>,
    /// Whether to run the live S3 encryption-boundary probe after writing config.
    pub(crate) run_probe: bool,
}

/// Secret-free outcome of founding a new team.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct CreateTeamResult {
    pub(crate) team: String,
    pub(crate) bucket: String,
    pub(crate) config_path: String,
    pub(crate) author_ss58: String,
    pub(crate) founder_ss58: String,
    pub(crate) founder_pq_fingerprint: String,
    pub(crate) access_key_id: String,
    pub(crate) appended: bool,
    pub(crate) member_key_published: bool,
    pub(crate) probed: bool,
}

/// Pre-validate inputs and existing config conflict rules BEFORE minting a live
/// S3 sub-token in Hippius Console, so a bad team name, invalid TLS endpoint,
/// invalid/overlapping `--orgs`, duplicate profile, or endpoint mismatch fails
/// before creating an orphaned token.
///
/// # Errors
///
/// Returns an error if `team` or `bucket` is empty, or if writing/appending to
/// the resolved config path would fail `Config` validation.
pub(crate) fn preflight_create_team_profile(
    team: &str,
    bucket: &str,
    s3_endpoint: Option<&str>,
    orgs: &[String],
) -> anyhow::Result<()> {
    use std::fmt::Write as _;

    let team_name = team.trim();
    let bucket_name = bucket.trim();
    ensure!(!team_name.is_empty(), "team name cannot be empty");
    ensure!(!bucket_name.is_empty(), "bucket name cannot be empty");

    let dummy_key = "11".repeat(32);
    let dummy_seed = "22".repeat(32);
    let dummy_founder = derive_ss58_from_seed_hex(&dummy_seed)?;
    let ep_opt = s3_endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let path = resolve_target_path()?;
    if !path.exists() {
        let mut candidate = String::new();
        if let Some(ep) = &ep_opt {
            let _ = writeln!(
                candidate,
                "s3_endpoint = {}",
                toml::Value::String(ep.clone())
            );
        }
        let _ = writeln!(
            candidate,
            "team = {}\nbucket = {}\naccess_key_id = \"preflight-akid\"\nsecret = \"preflight-secret\"\n\
             team_key_hex = \"{dummy_key}\"\nauthor_seed_hex = \"{dummy_seed}\"\nfounder_ss58 = \"{dummy_founder}\"",
            toml::Value::String(team_name.to_owned()),
            toml::Value::String(bucket_name.to_owned()),
        );
        if !orgs.is_empty() {
            let org_vals: Vec<toml::Value> = orgs
                .iter()
                .map(|o| toml::Value::String(o.clone()))
                .collect();
            let _ = writeln!(candidate, "orgs = {}", toml::Value::Array(org_vals));
        }
        Config::from_toml_str(&candidate)
            .context("team configuration failed preflight validation")?;
        return Ok(());
    }
    let existing_text = Zeroizing::new(
        std::fs::read_to_string(&path)
            .with_context(|| format!("reading existing config at {} failed", path.display()))?,
    );
    let existing = Config::from_toml_str(&existing_text).with_context(|| {
        format!(
            "existing config at {} is invalid; fix it before adding another team",
            path.display()
        )
    })?;
    if existing.team == team_name || existing.teams.iter().any(|p| p.name == team_name) {
        bail!(
            "a profile named `{team_name}` already exists in {}",
            path.display()
        );
    }
    let default_ep = Config::default().s3_endpoint.clone();
    let requested_ep = ep_opt.as_deref().unwrap_or(&default_ep);
    if existing.s3_endpoint != requested_ep {
        bail!(
            "existing config at {} uses s3_endpoint `{}` (cannot mix with `{requested_ep}`)",
            path.display(),
            existing.s3_endpoint
        );
    }
    if orgs.is_empty() {
        bail!(
            "appending a second team requires `--orgs <host/org,...>` so repositories can route to it"
        );
    }
    // Dry-run validate the appended [[teams]] block against existing routing,
    // namespace charset, and shared-field rules without touching disk.
    let mut candidate = Zeroizing::new(existing_text.as_str().to_owned());
    let org_vals: Vec<toml::Value> = orgs
        .iter()
        .map(|o| toml::Value::String(o.clone()))
        .collect();
    let _ = write!(
        candidate,
        "\n[[teams]]\nname = {}\norgs = {}\nbucket = {}\n\
         access_key_id = \"preflight-akid\"\nsecret = \"preflight-secret\"\n\
         team_key_hex = \"{dummy_key}\"\nauthor_seed_hex = \"{dummy_seed}\"\n\
         founder_ss58 = \"{dummy_founder}\"\n",
        toml::Value::String(team_name.to_owned()),
        toml::Value::Array(org_vals),
        toml::Value::String(bucket_name.to_owned()),
    );
    Config::from_toml_str(&candidate).context("team configuration failed preflight validation")?;
    Ok(())
}

/// Interactive helper for `setup` option 3: resolves credentials quietly and
/// creates the team profile without printing prose to stdout.
///
/// # Errors
///
/// Same failure modes as [`create_team_profile`].
pub(crate) async fn create_team_interactive_creds(
    team: &str,
    bucket: &str,
    orgs: Vec<String>,
    access_key_id: &str,
) -> anyhow::Result<CreateTeamResult> {
    preflight_create_team_profile(team, bucket, None, &orgs)?;
    let (akid, secret) = if access_key_id.is_empty() {
        mint_founder_sub_token(bucket, team, None, None).await?
    } else {
        (access_key_id.to_owned(), read_s3_secret(None)?)
    };
    create_team_profile(CreateTeamInput {
        team: team.to_owned(),
        bucket: bucket.to_owned(),
        s3_endpoint: None,
        orgs,
        access_key_id: akid,
        secret,
        founder_label: None,
        run_probe: true,
    })
    .await
}

/// Found a new team profile: mint CSPRNG `team_key_hex` + `author_seed_hex`,
/// pin `founder_ss58` to this machine's derived author address, write/append
/// `0600` config, optionally probe the bucket, and publish the founder's member
/// key + key check.
///
/// # Errors
///
/// Returns an error if validation fails, the config cannot be written/appended,
/// or the live probe fails.
pub(crate) async fn create_team_profile(
    input: CreateTeamInput,
) -> anyhow::Result<CreateTeamResult> {
    let team_name = input.team.trim().to_owned();
    let bucket_name = input.bucket.trim().to_owned();
    let akid = input.access_key_id.trim().to_owned();
    ensure!(!team_name.is_empty(), "team name cannot be empty");
    ensure!(!bucket_name.is_empty(), "bucket name cannot be empty");
    ensure!(!akid.is_empty(), "access_key_id cannot be empty");
    ensure!(!input.secret.trim().is_empty(), "S3 secret cannot be empty");

    let team_key_hex = generate_seed_hex()?;
    let author_seed_hex = generate_seed_hex()?;
    let founder_ss58 = derive_ss58_from_seed_hex(&author_seed_hex)?;
    // A new team's manifests are hybrid from the start, so the founder's
    // ML-DSA key is pinned with its address.
    let founder_pq_fingerprint = derive_pq_fingerprint_from_seed_hex(&author_seed_hex)?;

    let bundle = InviteBundle {
        s3_endpoint: input
            .s3_endpoint
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        bucket: bucket_name.clone(),
        team: team_name.clone(),
        founder_ss58: Some(founder_ss58.clone()),
        founder_pq_fingerprint: Some(founder_pq_fingerprint.clone()),
        max_epoch: None,
        legacy_team_key_hex: None,
        access_key_id: akid.clone(),
        secret: input.secret.as_str().to_owned(),
    };

    let path = resolve_target_path()?;
    // Snapshot prior bytes (if any) so a failed live probe rolls back cleanly
    // instead of stranding an unusable config that blocks retries.
    let prior_bytes = if path.exists() {
        Some(Zeroizing::new(std::fs::read(&path).with_context(|| {
            format!("reading existing config at {} failed", path.display())
        })?))
    } else {
        None
    };

    let outcome = write_founder_config(
        &path,
        &bundle,
        team_key_hex.as_str(),
        &author_seed_hex,
        &input.orgs,
    )?;
    let appended = matches!(outcome, WriteOutcome::AppendedProfile);

    let written = Zeroizing::new(std::fs::read_to_string(&path).with_context(|| {
        format!(
            "re-reading the just-written config at {} failed",
            path.display()
        )
    })?);
    let cfg = Config::from_toml_str(&written)?;
    drop(written);

    let created_profile = cfg
        .all_profiles()
        .into_iter()
        .find(|p| p.name == team_name)
        .with_context(|| format!("just-written config missing profile `{team_name}`"))?;

    let mut probed = false;
    if input.run_probe {
        if let Err(err) = crate::doctor::run_for_profile(&cfg, &created_profile, false).await {
            rollback_config_file(&path, prior_bytes.as_deref().map(Vec::as_slice));
            return Err(err.context(format!(
                "live bucket probe failed for team `{team_name}` (rolled back config at {}; \
                 if a sub-token `{akid}` was freshly minted, revoke it or pass `--access-key-id {akid}` on retry)",
                path.display()
            )));
        }
        probed = true;
    }

    // Record founder label locally (public metadata only).
    let mut dir = MemberDirectory::load_for_team(&team_name);
    let label = input
        .founder_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("founder");
    dir.set_label(&founder_ss58, label);
    if let Some(entry) = dir.members.get_mut(&founder_ss58) {
        entry.access_key_id = Some(akid.clone());
    }
    let _ = dir.save_for_team(&team_name);

    let member_key_published = publish_member_key(&cfg, &team_name).await.unwrap_or(false);

    // Best-effort: publish initial epoch-0 key check so wrong keys are caught early.
    if let Ok(store) = crate::doctor::key_probe_store(&cfg, &created_profile).await {
        publish_founder_key_checks(&store).await;
    }

    Ok(CreateTeamResult {
        team: team_name,
        bucket: bucket_name,
        config_path: path.display().to_string(),
        author_ss58: founder_ss58.clone(),
        founder_ss58,
        founder_pq_fingerprint,
        access_key_id: akid,
        appended,
        member_key_published,
        probed,
    })
}

fn rollback_config_file(path: &Path, prior_bytes: Option<&[u8]>) {
    match prior_bytes {
        Some(bytes) => {
            if let Ok(target) = std::fs::canonicalize(path) {
                let _ = crate::setup::atomic::atomic_write_private(&target, bytes);
            }
        }
        None => {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn derive_ss58_from_seed_hex(seed_hex: &str) -> anyhow::Result<String> {
    Ok(signer_from_seed_hex(seed_hex)?
        .author_ss58()
        .as_str()
        .to_owned())
}

/// The ML-DSA-65 key fingerprint of the author whose sr25519 seed is
/// `seed_hex`: the value `founder_pq_fingerprint` pins.
fn derive_pq_fingerprint_from_seed_hex(seed_hex: &str) -> anyhow::Result<String> {
    let signer = signer_from_seed_hex(seed_hex)?;
    let key = hippius_mem_core::Signer::pq_signing_key(&signer)
        .context("the author signer has no ML-DSA key")?;
    Ok(hippius_mem_core::pq_fingerprint(&key.public()))
}

fn signer_from_seed_hex(seed_hex: &str) -> anyhow::Result<hippius_mem_core::Sr25519Signer> {
    let bytes = Zeroizing::new(
        hippius_mem_core::hex::decode(seed_hex)
            .context("generated author_seed_hex failed hex decode")?,
    );
    let arr: Zeroizing<[u8; 32]> = Zeroizing::new(
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("generated author_seed_hex was not 32 bytes"))?,
    );
    let signer = hippius_mem_core::Sr25519Signer::from_seed_with_prefix(
        &arr,
        crate::admin::HIPPIUS_SS58_PREFIX,
    )?;
    Ok(signer)
}

const CREATE_USAGE: &str = "\
Usage: hippius-mem team create --name <team> --bucket <bucket> [OPTIONS]

Found a new team in one command: generates team encryption & signing keys,
pins founder_ss58, writes/appends a 0600 config, publishes the founder's member
key and key check, and verifies connectivity.

Credentials:
  - Pass --access-key-id <id> (with --secret-file <path> or hidden TTY prompt)
  - OR omit --access-key-id to mint a fresh S3 sub-token automatically with
    your console API token (hippius-console: Settings -> API Token) via
    --api-token-file or HIPPIUS_MEM_API_TOKEN; a wallet-created account can use
    its recovery phrase instead (--mnemonic-file or HIPPIUS_MEM_MNEMONIC); with
    neither, a hidden TTY prompt accepts either

Options:
  --name <team>           Team namespace (required; must match teammates exactly)
  --bucket <bucket>       Team-owned Hippius S3 bucket (required)
  --orgs <host/org,...>   Git remote org patterns (required when appending to existing config)
  --endpoint <url>        Custom S3 gateway URL (default: https://s3.hippius.com)
  --access-key-id <id>    Use an existing S3 sub-token instead of minting one
  --secret-file <path>    Read S3 secret from a file (never argv)
  --api-token-file <path> Read your console API token from a file (never argv)
  --mnemonic-file <path>  Read your wallet recovery phrase from a file (never argv)
  --founder-label <name>  Human label for your own founder address (default: founder)
  --no-probe              Skip live S3 connectivity probe
  --json                  Emit machine-readable JSON
  -h, --help              Print this help message
";

struct CreateCliOpts {
    team: String,
    bucket: String,
    orgs: Vec<String>,
    endpoint: Option<String>,
    access_key_id: Option<String>,
    secret_file: Option<PathBuf>,
    api_token_file: Option<PathBuf>,
    mnemonic_file: Option<PathBuf>,
    founder_label: Option<String>,
    run_probe: bool,
    json_out: bool,
}

fn parse_create_args(args: &[String]) -> anyhow::Result<Option<CreateCliOpts>> {
    let mut team = None;
    let mut bucket = None;
    let mut orgs = Vec::new();
    let mut endpoint = None;
    let mut access_key_id = None;
    let mut secret_file: Option<PathBuf> = None;
    let mut api_token_file: Option<PathBuf> = None;
    let mut mnemonic_file: Option<PathBuf> = None;
    let mut founder_label = None;
    let mut run_probe = true;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return Ok(None);
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--name")? {
            team = Some(v.to_owned());
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--bucket")? {
            bucket = Some(v.to_owned());
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--orgs")? {
            orgs = parse_orgs_csv(v)?;
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--endpoint")? {
            endpoint = Some(v.to_owned());
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--access-key-id")? {
            access_key_id = Some(v.to_owned());
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--secret-file")? {
            secret_file = Some(PathBuf::from(v));
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--api-token-file")? {
            ensure!(!v.trim().is_empty(), "--api-token-file cannot be empty");
            api_token_file = Some(PathBuf::from(v));
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--mnemonic-file")? {
            ensure!(!v.trim().is_empty(), "--mnemonic-file cannot be empty");
            mnemonic_file = Some(PathBuf::from(v));
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--founder-label")? {
            founder_label = Some(v.to_owned());
            continue;
        }
        match arg.as_str() {
            "--no-probe" => run_probe = false,
            "--json" => json_out = true,
            other if other == "--secret" || other.starts_with("--secret=") => {
                bail!(
                    "S3 secrets are never accepted on argv — use --secret-file <path>, \
                     an interactive terminal prompt, or `hippius-mem setup --web`"
                );
            }
            other => {
                bail!(
                    "unknown `team create` argument `{}`",
                    scrub_flag_value(other)
                );
            }
        }
    }

    Ok(Some(CreateCliOpts {
        team: team.context("`team create` requires --name <team>")?,
        bucket: bucket.context("`team create` requires --bucket <bucket>")?,
        orgs,
        endpoint,
        access_key_id,
        secret_file,
        api_token_file,
        mnemonic_file,
        founder_label,
        run_probe,
        json_out,
    }))
}

async fn run_create(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = parse_create_args(args)? else {
        return print_help(CREATE_USAGE);
    };

    preflight_create_team_profile(
        &opts.team,
        &opts.bucket,
        opts.endpoint.as_deref(),
        &opts.orgs,
    )?;

    let (akid, secret) = if let Some(akid) = opts.access_key_id {
        let secret = read_s3_secret(opts.secret_file.as_deref())?;
        (akid, secret)
    } else {
        mint_founder_sub_token(
            &opts.bucket,
            &opts.team,
            opts.api_token_file.as_deref(),
            opts.mnemonic_file.as_deref(),
        )
        .await?
    };

    let result = create_team_profile(CreateTeamInput {
        team: opts.team,
        bucket: opts.bucket,
        s3_endpoint: opts.endpoint,
        orgs: opts.orgs,
        access_key_id: akid,
        secret,
        founder_label: opts.founder_label,
        run_probe: opts.run_probe,
    })
    .await?;

    let mut out = std::io::stdout().lock();
    if opts.json_out {
        serde_json::to_writer_pretty(&mut out, &result)?;
        writeln!(out)?;
    } else {
        writeln!(
            out,
            "Created team `{}` (bucket `{}`) in {} (0600).",
            result.team, result.bucket, result.config_path
        )?;
        writeln!(out, "  founder_ss58: {}", result.founder_ss58)?;
        writeln!(
            out,
            "  founder_pq_fingerprint: {}",
            result.founder_pq_fingerprint
        )?;
        writeln!(out, "  access_key_id: {}", result.access_key_id)?;
        writeln!(
            out,
            "\nNext steps:\n\
             1. Wire coding agents:  hippius-mem install --all-detected\n\
             2. Provision a repo:    cd <your-repo> && hippius-mem init\n\
             3. Invite a teammate:   hippius-mem team invite --name alice   (or open `hippius-mem dashboard`)"
        )?;
    }
    out.flush()?;
    Ok(())
}

fn read_s3_secret(secret_file: Option<&Path>) -> anyhow::Result<Zeroizing<String>> {
    if let Some(path) = secret_file {
        let raw = Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("reading S3 secret from {} failed", path.display()))?,
        );
        let trimmed = Zeroizing::new(raw.trim().to_owned());
        ensure!(
            !trimmed.is_empty(),
            "secret file {} is empty",
            path.display()
        );
        return Ok(trimmed);
    }
    if std::io::stdin().is_terminal() {
        let entered = Zeroizing::new(
            rpassword::prompt_password("Enter S3 sub-token secret (hidden): ")
                .context("reading S3 secret from terminal failed")?,
        );
        let trimmed = Zeroizing::new(entered.trim().to_owned());
        ensure!(!trimmed.is_empty(), "S3 secret cannot be empty");
        return Ok(trimmed);
    }
    bail!(
        "S3 secret required (not in an interactive terminal): pass --secret-file <path> or \
         use `hippius-mem setup --web` to enter credentials in the local browser"
    )
}

#[cfg(feature = "console")]
async fn mint_founder_sub_token(
    bucket: &str,
    team: &str,
    api_token_file: Option<&Path>,
    mnemonic_file: Option<&Path>,
) -> anyhow::Result<(String, Zeroizing<String>)> {
    let auth = crate::invite::resolve_console_auth(api_token_file, mnemonic_file)?;
    let label = format!("hippius-mem-{team}-founder");
    let creds = crate::invite::mint_sub_token(&auth, bucket, &label).await?;
    Ok((
        creds.access_key_id.clone(),
        Zeroizing::new(creds.secret.clone()),
    ))
}

#[cfg(not(feature = "console"))]
#[expect(
    clippy::unused_async,
    reason = "matches the async signature of the `console`-enabled implementation"
)]
async fn mint_founder_sub_token(
    _bucket: &str,
    _team: &str,
    _api_token_file: Option<&Path>,
    _mnemonic_file: Option<&Path>,
) -> anyhow::Result<(String, Zeroizing<String>)> {
    bail!(
        "automatic sub-token minting requires `--features console`; pass `--access-key-id <id>` \
         with an existing S3 sub-token, or install the release build"
    )
}

// ---------------------------------------------------------------------------
// team join (shared with dashboard & setup)
// ---------------------------------------------------------------------------

/// Secret-free outcome of joining a team from an invite token/bundle.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct JoinTeamResult {
    pub(crate) team: String,
    pub(crate) bucket: String,
    pub(crate) config_path: String,
    pub(crate) author_ss58: String,
    pub(crate) appended: bool,
    pub(crate) member_key_published: bool,
    pub(crate) rotated_team: bool,
}

/// Consume a compact `hmem1:...` token or TOML bundle string, write/append the
/// `0600` config, and publish this machine's member key.
///
/// # Errors
///
/// Returns an error if parsing fails, the config write is refused, or loading
/// the written config fails.
pub(crate) async fn join_from_bundle_text(
    raw_text: &str,
    orgs: &[String],
) -> anyhow::Result<JoinTeamResult> {
    let bundle = parse_bundle(raw_text)?;
    let seed_hex = generate_seed_hex()?;
    let author_ss58 = derive_ss58_from_seed_hex(&seed_hex)?;
    let path = resolve_target_path()?;
    let outcome = write_config(&path, &bundle, &seed_hex, orgs)?;
    let appended = matches!(outcome, WriteOutcome::AppendedProfile);

    let written = Zeroizing::new(std::fs::read_to_string(&path).with_context(|| {
        format!(
            "re-reading the just-written config at {} failed",
            path.display()
        )
    })?);
    let cfg = Config::from_toml_str(&written)?;
    drop(written);

    let member_key_published = publish_member_key(&cfg, &bundle.team).await?;

    Ok(JoinTeamResult {
        team: bundle.team.clone(),
        bucket: bundle.bucket.clone(),
        config_path: path.display().to_string(),
        author_ss58,
        appended,
        member_key_published,
        rotated_team: bundle.max_epoch.is_some(),
    })
}

const TEAM_JOIN_USAGE: &str = "\
Usage: hippius-mem team join [--bundle [<path|->]] [--orgs <host/org,...>]
                             [--agent <list> | --all-detected] [--init] [--json]

Join a team using either a compact one-line `hmem1:...` invite token or a
legacy TOML invite bundle.

Options:
  --bundle [<path|->]     Invite file path, `-` for stdin, or omit for paste prompt
  --orgs <host/org,...>   Git remote org patterns (required when adding a 2nd team)
  --agent <list>          Also wire these coding agents after joining
  --all-detected          Also wire all detected coding agents after joining
  --init                  Also provision the current git repo (`hippius-mem init`)
  --json                  Emit machine-readable JSON (secret-free)
  -h, --help              Print this help message
";

async fn run_join(args: &[String]) -> anyhow::Result<()> {
    let mut bundle_path: Option<String> = None;
    let mut orgs = Vec::new();
    let mut agent_arg: Option<String> = None;
    let mut all_detected = false;
    let mut do_init = false;
    let mut json_out = false;

    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return print_help(TEAM_JOIN_USAGE);
        }
        if let Some(inline) = split_inline_flag(arg, "--bundle") {
            bundle_path = Some(inline.to_owned());
            continue;
        }
        if arg == "--bundle" {
            let val = match iter.peek() {
                Some(next) if next.as_str() == "-" || !next.starts_with('-') => {
                    iter.next().cloned()
                }
                _ => None,
            };
            bundle_path = val.or_else(|| Some(String::new()));
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--orgs")? {
            orgs = parse_orgs_csv(v)?;
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--agent")? {
            agent_arg = Some(v.to_owned());
            continue;
        }
        match arg.as_str() {
            "--all-detected" => all_detected = true,
            "--init" => do_init = true,
            "--json" => json_out = true,
            other => bail!("unknown `team join` argument `{}`", scrub_flag_value(other)),
        }
    }

    if agent_arg.is_some() && all_detected {
        bail!("cannot combine `--agent` and `--all-detected`");
    }

    let raw = read_invite_input(bundle_path.as_deref())?;
    let result = join_from_bundle_text(&raw, &orgs).await?;
    drop(raw);

    if let Some(agents) = agent_arg {
        crate::setup::install(&["--agent".to_owned(), agents])?;
    } else if all_detected {
        crate::setup::install(&["--all-detected".to_owned()])?;
    }
    if do_init {
        crate::setup::init(&[])?;
    }

    let mut out = std::io::stdout().lock();
    if json_out {
        serde_json::to_writer_pretty(&mut out, &result)?;
        writeln!(out)?;
    } else {
        writeln!(
            out,
            "Joined team `{}` (wrote 0600 config at {}).",
            result.team, result.config_path
        )?;
        writeln!(out, "  your author_ss58: {}", result.author_ss58)?;
        writeln!(
            out,
            "  member key published: {}",
            if result.member_key_published {
                "yes"
            } else {
                "no (run `hippius-mem join` once online)"
            }
        )?;
        writeln!(
            out,
            "\nDelete the invite token now (it holds a live S3 secret).\n\
             The invite carries no team key: this machine is PENDING (it reads and writes\n\
             nothing for the team) until your founder wraps the key to it.\n\
             Send your founder your author_ss58 above so they can run:\n\
               hippius-mem team add-member {} --name <your-name>\n\
             (a team with no member list publishes one first). This machine loads the key\n\
             on its next refresh or write.",
            result.author_ss58
        )?;
    }
    out.flush()?;
    Ok(())
}

fn read_invite_input(source: Option<&str>) -> anyhow::Result<Zeroizing<String>> {
    match source {
        Some("-") => Ok(Zeroizing::new(
            std::io::read_to_string(std::io::stdin())
                .context("reading invite token/bundle from stdin failed")?,
        )),
        Some(path) if !path.is_empty() => {
            if crate::bundle::looks_like_raw_invite_secret(path) {
                bail!(
                    "invite secrets must not be passed as a CLI argument (they would appear in \
                     argv/history); pass a file path, `-` for stdin, or bare `--bundle` to paste"
                );
            }
            Ok(Zeroizing::new(std::fs::read_to_string(path).with_context(
                || format!("reading invite file `{path}` failed"),
            )?))
        }
        _ => {
            if !std::io::stdin().is_terminal() {
                return Ok(Zeroizing::new(
                    std::io::read_to_string(std::io::stdin())
                        .context("reading invite token/bundle from stdin failed")?,
                ));
            }
            let mut err = std::io::stderr();
            writeln!(
                err,
                "Paste the invite token (`hmem1:...`) or TOML bundle, then press Ctrl-D on an empty line:"
            )?;
            let mut buf = Zeroizing::new(String::with_capacity(4096));
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
                .context("reading pasted invite failed")?;
            Ok(buf)
        }
    }
}

// ---------------------------------------------------------------------------
// team invite
// ---------------------------------------------------------------------------

#[cfg(feature = "console")]
const TEAM_INVITE_USAGE: &str = "\
Usage: hippius-mem team invite [--name <label>] [--team <profile>]
                               [--format compact|toml] [--out <path>]
                               [--api-token-file <path> | --mnemonic-file <path>]
                               [--json]

Mint a fresh per-teammate S3 sub-token and emit an invite (compact one-line
`hmem1:...` token by default). Use `--out <path>` to write the invite to a new
0600 file so secrets never appear on stdout (recommended for coding agents).

Minting signs in as the bucket owner with the console API token (hippius-console:
Settings -> API Token) from --api-token-file or HIPPIUS_MEM_API_TOKEN. A
wallet-created account can use its recovery phrase (--mnemonic-file or
HIPPIUS_MEM_MNEMONIC). With neither, a hidden TTY prompt accepts either.

Options:
  --name <label>          Teammate / sub-token label (default: hippius-mem-invite)
  --team <profile>        Select team profile explicitly
  --format compact|toml   Output format (default: compact)
  --out <path>            Write invite to a new 0600 file (keeps secret off stdout)
  --api-token-file <path> Read the bucket owner's console API token from a file
  --mnemonic-file <path>  Read the bucket owner's recovery phrase from a file
  --json                  With --out, emit secret-free metadata JSON on stdout
  -h, --help              Print this help message
";

#[cfg(feature = "console")]
struct InviteCliOpts {
    name: String,
    team: Option<String>,
    compact: bool,
    out_path: Option<PathBuf>,
    api_token_file: Option<PathBuf>,
    mnemonic_file: Option<PathBuf>,
    json_out: bool,
}

#[cfg(feature = "console")]
fn parse_invite_args(args: &[String]) -> anyhow::Result<Option<InviteCliOpts>> {
    let mut name = crate::invite::DEFAULT_TOKEN_NAME.to_owned();
    let mut team = None;
    let mut compact = true;
    let mut out_path: Option<PathBuf> = None;
    let mut api_token_file: Option<PathBuf> = None;
    let mut mnemonic_file: Option<PathBuf> = None;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return Ok(None);
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--name")? {
            ensure!(!v.trim().is_empty(), "--name cannot be empty");
            v.clone_into(&mut name);
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--team")? {
            ensure!(!v.trim().is_empty(), "--team cannot be empty");
            team = Some(v.to_owned());
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--format")? {
            match v {
                "compact" => compact = true,
                "toml" => compact = false,
                other => bail!("invalid --format `{other}`; expected `compact` or `toml`"),
            }
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--out")? {
            ensure!(!v.trim().is_empty(), "--out cannot be empty");
            out_path = Some(PathBuf::from(v));
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--api-token-file")? {
            ensure!(!v.trim().is_empty(), "--api-token-file cannot be empty");
            api_token_file = Some(PathBuf::from(v));
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--mnemonic-file")? {
            ensure!(!v.trim().is_empty(), "--mnemonic-file cannot be empty");
            mnemonic_file = Some(PathBuf::from(v));
            continue;
        }
        if arg == "--json" {
            json_out = true;
            continue;
        }
        bail!("unknown `team invite` argument `{}`", scrub_flag_value(arg));
    }

    if json_out && out_path.is_none() {
        bail!(
            "`team invite --json` requires `--out <path>` so the invite secret is written to a \
             0600 file and never serialized into JSON logs"
        );
    }

    Ok(Some(InviteCliOpts {
        name,
        team,
        compact,
        out_path,
        api_token_file,
        mnemonic_file,
        json_out,
    }))
}

#[cfg(feature = "console")]
async fn run_invite(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = parse_invite_args(args)? else {
        return print_help(TEAM_INVITE_USAGE);
    };

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let profile =
        crate::invite::resolve_invite_profile(&cfg, opts.team.as_deref(), &GitRemoteReader)?;
    crate::config::require_s3(&profile, "team invite")?;
    if let Some(path) = &opts.out_path {
        crate::invite::preflight_invite_out_path(path)?;
    }

    let auth = crate::invite::resolve_console_auth(
        opts.api_token_file.as_deref(),
        opts.mnemonic_file.as_deref(),
    )?;
    let bundle = crate::invite::mint_invite_bundle(&cfg, &profile, &auth, &opts.name).await?;
    drop(auth);

    let rendered = if opts.compact {
        let token = bundle.encode_compact()?;
        Zeroizing::new(format!("{}\n", token.as_str()))
    } else {
        Zeroizing::new(crate::invite::render_bundle(&bundle)?)
    };

    let mut out = std::io::stdout().lock();
    if let Some(path) = &opts.out_path {
        crate::invite::write_invite_file(path, &rendered).with_context(|| {
            format!(
                "writing invite to {} failed; sub-token {} was ALREADY MINTED — revoke it in the console",
                path.display(),
                bundle.access_key_id
            )
        })?;
        if opts.json_out {
            let summary = serde_json::json!({
                "team": profile.name,
                "name": opts.name,
                "access_key_id": bundle.access_key_id,
                "format": if opts.compact { "compact" } else { "toml" },
                "invite_file": path.display().to_string(),
            });
            serde_json::to_writer_pretty(&mut out, &summary)?;
            writeln!(out)?;
        } else {
            writeln!(
                out,
                "Minted invite for `{}` (team `{}`, access_key_id `{}`).\n\
                 Saved 0600 invite file to: {}\n\
                 Share it securely with your teammate, then delete the file.",
                opts.name,
                profile.name,
                bundle.access_key_id,
                path.display()
            )?;
        }
    } else {
        out.write_all(rendered.as_bytes())?;
    }
    out.flush()?;
    Ok(())
}

#[cfg(not(feature = "console"))]
#[expect(
    clippy::unused_async,
    reason = "matches the async signature of the `console`-enabled implementation"
)]
async fn run_invite(_args: &[String]) -> anyhow::Result<()> {
    bail!("`team invite` requires building with `--features console`")
}

// ---------------------------------------------------------------------------
// team members (shared inspection for CLI + dashboard)
// ---------------------------------------------------------------------------

/// One member row returned by `team members` and the dashboard Team view.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct MemberRow {
    pub(crate) ss58: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) token_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access_key_id: Option<String>,
    pub(crate) is_founder: bool,
    pub(crate) is_you: bool,
}

/// Complete, secret-free team & roster snapshot shared by CLI and Dashboard.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct TeamMembersReport {
    pub(crate) team: String,
    pub(crate) storage: &'static str,
    pub(crate) bucket: String,
    pub(crate) orgs: Vec<String>,
    pub(crate) your_ss58: String,
    pub(crate) is_founder: bool,
    pub(crate) manifest_open: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) manifest_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) live_founder: Option<String>,
    pub(crate) confirmed_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) roster_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) roster_code: Option<String>,
    pub(crate) needs_confirmation: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) security_warnings: Vec<String>,
    pub(crate) members: Vec<MemberRow>,
    pub(crate) pending_invites: Vec<PendingInvite>,
}

/// Inspect a team profile's live roster, confirmation state, and local member labels.
///
/// # Errors
///
/// Returns an error if the store cannot be constructed or the bucket inspection fails.
pub(crate) async fn inspect_team_members(
    cfg: &Config,
    profile: &TeamProfile,
) -> anyhow::Result<TeamMembersReport> {
    let your_ss58 = profile.signer()?.author_ss58().as_str().to_owned();
    let dir = MemberDirectory::load_for_team(&profile.name);

    if profile.storage == StorageBackend::Local {
        return Ok(TeamMembersReport {
            team: profile.name.clone(),
            storage: "local",
            bucket: String::new(),
            orgs: profile.orgs.clone(),
            your_ss58: your_ss58.clone(),
            is_founder: true,
            manifest_open: true,
            manifest_version: None,
            live_founder: Some(your_ss58.clone()),
            confirmed_status: "local_trial".to_owned(),
            roster_detail: None,
            roster_code: None,
            needs_confirmation: false,
            security_warnings: Vec::new(),
            members: vec![MemberRow {
                ss58: your_ss58.clone(),
                name: dir.display_name(&your_ss58).map(str::to_owned),
                token_label: None,
                access_key_id: None,
                is_founder: true,
                is_you: true,
            }],
            pending_invites: Vec::new(),
        });
    }

    let store = crate::doctor::key_probe_store(cfg, profile).await?;
    let inspection = store.inspect_roster().await?;
    Ok(project_roster_report(
        profile,
        &your_ss58,
        &inspection,
        &dir,
    ))
}

fn project_roster_report(
    profile: &TeamProfile,
    your_ss58: &str,
    inspection: &RosterInspection,
    dir: &MemberDirectory,
) -> TeamMembersReport {
    let (tip, manifest_open, confirmed_status, roster_detail, needs_confirmation, roster_code) =
        classify_roster_status(&inspection.status);

    let mut security_warnings = Vec::new();
    if let Some(warning) = &inspection.post_recovery_wraps {
        security_warnings.push(format!(
            "Confirmed handover history shows an earlier founder signed wraps above the newest \
             accepted epoch ({warning:?}); run `hippius-mem rotate` as the live founder."
        ));
    }
    if !matches!(
        inspection.unconfirmed_post_recovery_hint,
        hippius_mem_core::UnconfirmedPostRecoveryHintStatus::None
    ) {
        security_warnings.push(format!(
            "Unconfirmed post-recovery wrap hint ({:?}); run `hippius-mem admin roster show` to inspect.",
            inspection.unconfirmed_post_recovery_hint
        ));
    }

    let live_founder = tip
        .map(|t| t.founder.as_str().to_owned())
        .or_else(|| profile.founder_ss58.clone());
    let is_founder = live_founder.as_deref() == Some(your_ss58);

    let members = build_member_rows(tip, your_ss58, live_founder.as_deref(), dir);

    TeamMembersReport {
        team: profile.name.clone(),
        storage: "s3",
        bucket: profile.bucket.clone(),
        orgs: profile.orgs.clone(),
        your_ss58: your_ss58.to_owned(),
        is_founder,
        manifest_open,
        manifest_version: tip.map(|t| t.version),
        live_founder,
        confirmed_status,
        roster_detail,
        roster_code,
        needs_confirmation,
        security_warnings,
        members,
        pending_invites: dir.pending_invites.clone(),
    }
}

fn classify_roster_status(
    status: &RosterStatus,
) -> (
    Option<&hippius_mem_core::TeamManifest>,
    bool,
    String,
    Option<String>,
    bool,
    Option<String>,
) {
    match status {
        RosterStatus::Confirmed { tip, .. } => (
            Some(tip),
            false,
            "confirmed".to_owned(),
            None,
            false,
            Some(RosterCode::for_manifest(tip).to_string()),
        ),
        RosterStatus::ConfirmedNoManifest { bucket_tip, .. } => {
            let code = bucket_tip
                .as_ref()
                .map(|t| RosterCode::for_manifest(t).to_string())
                .or_else(|| Some("none".to_owned()));
            (
                bucket_tip.as_ref(),
                bucket_tip.is_none(),
                "confirmed_no_manifest".to_owned(),
                None,
                bucket_tip.is_some(),
                code,
            )
        }
        RosterStatus::NotConfirmed {
            tip,
            first_time_setup,
            ..
        } => {
            let code = tip
                .as_ref()
                .map(|t| RosterCode::for_manifest(t).to_string())
                .or_else(|| (!first_time_setup).then(|| "none".to_owned()));
            let label = if *first_time_setup {
                "first_time_setup"
            } else {
                "not_confirmed"
            };
            (
                tip.as_ref(),
                tip.is_none(),
                label.to_owned(),
                None,
                !first_time_setup,
                code,
            )
        }
        RosterStatus::PendingPublish {
            pending,
            ready_to_finish,
            ..
        } => (
            Some(pending),
            false,
            "pending_publish".to_owned(),
            Some(if *ready_to_finish {
                "Unfinished manifest publish landed in bucket — run `hippius-mem admin roster restore --yes` to finish."
                    .to_owned()
            } else {
                "Unfinished manifest publish recorded locally — inspect with `hippius-mem admin roster show`."
                    .to_owned()
            }),
            true,
            Some(RosterCode::for_manifest(pending).to_string()),
        ),
        other => (
            None,
            false,
            "needs_attention".to_owned(),
            Some(format!(
                "Roster verification failed ({other:?}); run `hippius-mem admin roster show` before making founder changes."
            )),
            true,
            None,
        ),
    }
}

fn build_member_rows(
    tip: Option<&hippius_mem_core::TeamManifest>,
    your_ss58: &str,
    live_founder: Option<&str>,
    dir: &MemberDirectory,
) -> Vec<MemberRow> {
    let mut members = Vec::new();
    if let Some(manifest) = tip {
        for ss58 in &manifest.members {
            let addr = ss58.as_str().to_owned();
            let lbl = dir.get(&addr);
            members.push(MemberRow {
                is_founder: addr == manifest.founder.as_str(),
                is_you: addr == your_ss58,
                name: lbl.map(|l| l.name.clone()).filter(|s| !s.is_empty()),
                token_label: lbl.and_then(|l| l.token_label.clone()),
                access_key_id: lbl.and_then(|l| l.access_key_id.clone()),
                ss58: addr,
            });
        }
    } else {
        let mut seen = BTreeSet::new();
        seen.insert(your_ss58.to_owned());
        for addr in dir.members.keys() {
            seen.insert(addr.clone());
        }
        for addr in seen {
            let lbl = dir.get(&addr);
            members.push(MemberRow {
                is_founder: live_founder == Some(addr.as_str()),
                is_you: addr == your_ss58,
                name: lbl.map(|l| l.name.clone()).filter(|s| !s.is_empty()),
                token_label: lbl.and_then(|l| l.token_label.clone()),
                access_key_id: lbl.and_then(|l| l.access_key_id.clone()),
                ss58: addr,
            });
        }
    }
    members
}

async fn run_members(args: &[String]) -> anyhow::Result<()> {
    let mut team = None;
    let mut json_out = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return print_help("Usage: hippius-mem team members [--team <profile>] [--json]\n");
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--team")? {
            team = Some(v.to_owned());
            continue;
        }
        if arg == "--json" {
            json_out = true;
            continue;
        }
        bail!(
            "unknown `team members` argument `{}`",
            scrub_flag_value(arg)
        );
    }

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let profile = resolve_team_profile(&cfg, team.as_deref())?;
    let report = inspect_team_members(&cfg, &profile).await?;

    let mut out = std::io::stdout().lock();
    if json_out {
        serde_json::to_writer_pretty(&mut out, &report)?;
        writeln!(out)?;
        out.flush()?;
        return Ok(());
    }

    writeln!(
        out,
        "Team `{}` ({}, bucket: {})",
        report.team,
        if report.manifest_open {
            "open — no manifest published".to_owned()
        } else {
            format!(
                "closed — manifest v{}",
                report.manifest_version.unwrap_or(0)
            )
        },
        if report.bucket.is_empty() {
            "-"
        } else {
            &report.bucket
        }
    )?;
    writeln!(
        out,
        "  you:    {}{}",
        report.your_ss58,
        if report.is_founder { " (founder)" } else { "" }
    )?;
    if let Some(code) = &report.roster_code {
        writeln!(out, "  roster: {} (code: {code})", report.confirmed_status)?;
    }
    writeln!(out, "\nMembers ({}):", report.members.len())?;
    for m in &report.members {
        let mut tags = Vec::new();
        if m.is_founder {
            tags.push("founder");
        }
        if m.is_you {
            tags.push("you");
        }
        let tag_str = if tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", tags.join(", "))
        };
        let label = m.name.as_deref().unwrap_or("(unlabeled)");
        writeln!(out, "  - {label:<16} {}{tag_str}", m.ss58)?;
        if let Some(akid) = &m.access_key_id {
            let tlbl = m.token_label.as_deref().unwrap_or("-");
            writeln!(out, "      sub-token: label={tlbl}  access_key_id={akid}")?;
        }
    }
    if !report.pending_invites.is_empty() {
        writeln!(out, "\nPending invites ({}):", report.pending_invites.len())?;
        for inv in &report.pending_invites {
            writeln!(
                out,
                "  - {:<16} access_key_id={} (awaiting teammate's author_ss58)",
                inv.name, inv.access_key_id
            )?;
        }
    }
    out.flush()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// team add-member (incremental add + auto-provision, shared with dashboard)
// ---------------------------------------------------------------------------

/// Secret-free outcome of incrementally adding a member.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct AddMemberResult {
    pub(crate) team: String,
    pub(crate) added_ss58: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    pub(crate) already_member: bool,
    pub(crate) total_members: usize,
    pub(crate) wraps_written: usize,
    pub(crate) wraps_kept: usize,
    /// What the publish printed: on an open team, the plan for the authors
    /// the first manifest leaves out.
    pub(crate) output: String,
    /// Hides of those authors that could not be re-issued: the manifest was
    /// published, and these notes come back for the team until carried.
    pub(crate) failed_carries: Vec<FailedCarry>,
}

/// Incrementally add `member_ss58` to the team's manifest (keeping all existing
/// members + the founder), optionally provision wrapped epoch keys immediately,
/// and store an optional human-friendly `name` in `MemberDirectory`.
///
/// Safety guard on OPEN teams (no manifest published yet): publishing a first
/// manifest filters out notes by every author it does not list. Therefore, when
/// no manifest exists yet, this refuses unless `allow_first_manifest` is
/// explicitly `true` (`--close-team`), directing the founder to publish the
/// complete initial roster with `publish-membership --members ...` first so no
/// existing teammate's notes are silently hidden. With `--close-team`, the
/// authors the first manifest leaves out are departing members: when their
/// `forget` or `redact` alone hides a note, `lifecycle` must say whether it
/// is carried (see [`LifecycleChoice`]).
///
/// # Errors
///
/// Returns an error if the profile is local, `member_ss58` is invalid, the
/// caller is not the live founder, the team is open without
/// `allow_first_manifest`, roster confirmation fails, the lifecycle choice
/// is missing or does not fit the plan, publishing fails, or provisioning
/// fails.
#[expect(
    clippy::too_many_arguments,
    reason = "one caller per surface (CLI, dashboard); a struct would only rename them"
)]
pub(crate) async fn add_team_member(
    cfg: &Config,
    profile: &TeamProfile,
    member_ss58: &str,
    name: Option<&str>,
    roster_code: Option<RosterCodeInput>,
    do_provision: bool,
    allow_first_manifest: bool,
    lifecycle: &LifecycleChoice,
) -> anyhow::Result<AddMemberResult> {
    crate::config::require_s3(profile, "team add-member")?;
    let target = Ss58::try_from(member_ss58.trim().to_owned())
        .with_context(|| format!("invalid SS58 address `{}`", member_ss58.trim()))?;

    let store = profile.build_store(cfg).await?;
    let mut session = store.begin_admin_session().await?;
    let resolved = session.confirm_for_command(roster_code).await?;

    let founder_ss58 = profile.signer()?.author_ss58();
    if let Some(tip) = resolved.tip()
        && tip.founder != founder_ss58
    {
        bail!(
            "only the live founder ({}) may add members to team `{}` (this machine is {})",
            tip.founder.as_str(),
            profile.name,
            founder_ss58.as_str()
        );
    }

    if resolved.tip().is_none() && !allow_first_manifest {
        bail!(
            "team `{}` is currently OPEN (no membership manifest published yet). Publishing a \
             first manifest filters out notes by every author it does not list — including \
             teammates who already wrote notes. To close the team safely with all existing \
             authors, run `hippius-mem publish-membership --members <founder,member1,...>` first, \
             or pass `--close-team` if you are certain only you and `{}` should be listed.",
            profile.name,
            target.as_str()
        );
    }

    let already_member = resolved
        .tip()
        .is_some_and(|tip| tip.members.contains(&target));

    let mut members: BTreeSet<Ss58> = resolved
        .tip()
        .map(|t| t.members.clone())
        .unwrap_or_default();
    members.insert(founder_ss58);
    members.insert(target.clone());

    let mut captured = Vec::new();
    let mut failed_carries = Vec::new();
    if !already_member {
        let published =
            publish_membership_in_session(&mut session, members.clone(), lifecycle, &mut captured)
                .await;
        match published {
            Ok(report) => failed_carries = report.failed,
            Err(err) => {
                let printed = String::from_utf8_lossy(&captured);
                return Err(if printed.trim().is_empty() {
                    err
                } else {
                    err.context(printed.trim_end().to_owned())
                });
            }
        }
    }

    let mut wraps_written = 0usize;
    let mut wraps_kept = 0usize;
    if do_provision {
        bootstrap_epochs_for_profile(&store, profile, cfg.max_epoch).await;
        let founder_identities = unwrap_identities_for_profile(profile)?;
        let mut adopted_out = Vec::new();
        adopt_shared_epoch_keys_in_session(&mut session, &founder_identities, &mut adopted_out)
            .await?;
        let provisioned = session.provision_members().await?;
        wraps_written = provisioned.written.len();
        wraps_kept = provisioned.kept;
        publish_founder_key_checks(&store).await;
    }

    if let Some(label) = name.map(str::trim).filter(|s| !s.is_empty()) {
        let mut dir = MemberDirectory::load_for_team(&profile.name);
        dir.set_label(target.as_str(), label);
        let _ = dir.save_for_team(&profile.name);
    }

    Ok(AddMemberResult {
        team: profile.name.clone(),
        added_ss58: target.as_str().to_owned(),
        name: name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        already_member,
        total_members: members.len(),
        wraps_written,
        wraps_kept,
        output: String::from_utf8_lossy(&captured).into_owned(),
        failed_carries,
    })
}

const ADD_MEMBER_USAGE: &str = "\
Usage: hippius-mem team add-member <ss58> [--name <label>] [--team <profile>]
                                   [--roster-code <code|none>] [--close-team]
                                   [--no-provision] [--json]

Founder: incrementally add one teammate to the team roster (preserving all
existing members) and wrap every held epoch key to them automatically.

Options:
  --name <label>              Human-friendly label stored locally for this member
  --team <profile>            Select team profile explicitly
  --roster-code <code|none>   Confirm roster code non-interactively
  --close-team                Explicitly publish the first manifest on an open team
                              (only use when no other authors need to be listed)
  --carry-lifecycle           With --close-team: re-issue the forget/redact of the
                              authors left out where it alone hides a note
  --exclude-note <mem_id>     With --carry-lifecycle: leave this note out (repeatable)
  --no-carry                  With --close-team: carry none of them; those notes
                              come back for the team
  --no-provision              Skip wrapping epoch keys after updating the roster
  --json                      Emit machine-readable JSON
  -h, --help                  Print this help message
";

async fn run_add_member(args: &[String]) -> anyhow::Result<()> {
    let mut target: Option<String> = None;
    let mut name: Option<String> = None;
    let mut team: Option<String> = None;
    let mut roster_code: Option<RosterCodeInput> = None;
    let mut do_provision = true;
    let mut close_team = false;
    let mut json_out = false;
    let mut lifecycle = LifecycleFlags::default();

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return print_help(ADD_MEMBER_USAGE);
        }
        if parse_roster_code_flag(arg, &mut iter, &mut roster_code)? {
            continue;
        }
        if lifecycle.take(arg, &mut iter)? {
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--name")? {
            name = Some(v.to_owned());
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--team")? {
            team = Some(v.to_owned());
            continue;
        }
        match arg.as_str() {
            "--no-provision" => do_provision = false,
            "--close-team" => close_team = true,
            "--json" => json_out = true,
            other if other.starts_with('-') => {
                bail!(
                    "unknown `team add-member` argument `{}`",
                    scrub_flag_value(other)
                );
            }
            positional => {
                if target.is_some() {
                    bail!("unexpected extra argument `{positional}`");
                }
                target = Some(positional.to_owned());
            }
        }
    }

    let ss58 = target.context("`team add-member` requires <ss58>")?;
    let lifecycle = lifecycle.finish()?;
    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let profile = resolve_team_profile(&cfg, team.as_deref())?;

    let result = add_team_member(
        &cfg,
        &profile,
        &ss58,
        name.as_deref(),
        roster_code,
        do_provision,
        close_team,
        &lifecycle,
    )
    .await?;

    let mut out = std::io::stdout().lock();
    if json_out {
        serde_json::to_writer_pretty(&mut out, &result)?;
        writeln!(out)?;
    } else {
        out.write_all(result.output.as_bytes())?;
        let display = match &result.name {
            Some(lbl) => format!("{lbl} ({})", result.added_ss58),
            None => result.added_ss58.clone(),
        };
        if result.already_member {
            writeln!(
                out,
                "{display} is already on team `{}` ({} members; provisioned {} new wraps, {} kept).",
                result.team, result.total_members, result.wraps_written, result.wraps_kept
            )?;
        } else {
            writeln!(
                out,
                "Added {display} to team `{}` ({} total members; provisioned {} new wraps, {} kept).",
                result.team, result.total_members, result.wraps_written, result.wraps_kept
            )?;
        }
    }
    out.flush()?;
    CarryReport {
        failed: result.failed_carries,
    }
    .into_exit("the membership change was published")
}

// ---------------------------------------------------------------------------
// team remove-member (by name OR SS58, shared with dashboard)
// ---------------------------------------------------------------------------

/// Secret-free outcome of removing a member and rotating the team key.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct RemoveMemberResult {
    pub(crate) team: String,
    pub(crate) removed_ss58: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) token_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access_key_id: Option<String>,
    pub(crate) output: String,
    /// The member's hides that could not be re-issued: the removal went
    /// ahead, and these notes come back for the team until carried.
    pub(crate) failed_carries: Vec<FailedCarry>,
}

impl RemoveMemberResult {
    /// `Ok` when every chosen hide was carried; otherwise the error a CLI
    /// exits non-zero with, after it has printed this result.
    pub(crate) fn into_exit(self) -> anyhow::Result<()> {
        CarryReport {
            failed: self.failed_carries,
        }
        .into_exit("the member was removed")
    }
}

/// Remove a member (by human label or SS58), publish the shrunk roster, rotate
/// the team key, and return any tracked sub-token metadata so the founder knows
/// exactly which sub-token to revoke in Hippius Console.
///
/// # Errors
///
/// Returns an error if the member identifier cannot be resolved, the profile is
/// local, roster confirmation fails, or removal/rotation fails.
pub(crate) async fn remove_team_member(
    cfg: &Config,
    profile: &TeamProfile,
    member_query: &str,
    roster_code: Option<RosterCodeInput>,
    lifecycle: &LifecycleChoice,
) -> anyhow::Result<RemoveMemberResult> {
    crate::config::require_s3(profile, "team remove-member")?;
    let mut dir = MemberDirectory::load_for_team(&profile.name);
    let target = dir.resolve_member(member_query)?;
    let tracked = dir.get(target.as_str()).cloned();

    let store = profile.build_store(cfg).await?;
    let founder_identities = unwrap_identities_for_profile(profile)?;
    let mut session = store.begin_admin_session().await?;
    let resolved = session.confirm_for_command(roster_code).await?;
    bootstrap_epochs_for_profile(&store, profile, cfg.max_epoch).await;

    let mut captured = Vec::new();
    let report = remove_in_session(
        cfg,
        &mut session,
        &resolved,
        &founder_identities,
        &target,
        lifecycle,
        &mut captured,
    )
    .await
    .map_err(|err| {
        // The plan and any FAILED carry lines went to `captured`: keep them
        // with the error, which is all a caller sees on failure.
        let printed = String::from_utf8_lossy(&captured);
        if printed.trim().is_empty() {
            err
        } else {
            err.context(printed.trim_end().to_owned())
        }
    })?;

    // Clear the removed member's local label so if they later re-join on a new
    // device under the same human name, `resolve_member` is never ambiguous.
    if dir.remove(target.as_str()) {
        let _ = dir.save_for_team(&profile.name);
    }

    let output = String::from_utf8_lossy(&captured).into_owned();
    Ok(RemoveMemberResult {
        team: profile.name.clone(),
        removed_ss58: target.as_str().to_owned(),
        name: tracked.as_ref().map(|t| t.name.clone()),
        token_label: tracked.as_ref().and_then(|t| t.token_label.clone()),
        access_key_id: tracked.as_ref().and_then(|t| t.access_key_id.clone()),
        output,
        failed_carries: report.failed,
    })
}

/// The parsed arguments of `team remove-member`.
#[derive(Debug, PartialEq, Eq)]
struct RemoveMemberArgs {
    /// The member's label or SS58.
    query: String,
    /// `--team`.
    team: Option<String>,
    /// `--roster-code`.
    roster_code: Option<RosterCodeInput>,
    /// `--json`.
    json_out: bool,
    /// The lifecycle choice.
    lifecycle: LifecycleChoice,
}

/// Parse `team remove-member` arguments; `None` when help was printed.
fn parse_remove_member_args(args: &[String]) -> anyhow::Result<Option<RemoveMemberArgs>> {
    let mut query: Option<String> = None;
    let mut team: Option<String> = None;
    let mut roster_code: Option<RosterCodeInput> = None;
    let mut json_out = false;
    let mut lifecycle = LifecycleFlags::default();

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            print_help(
                "Usage: hippius-mem team remove-member <name-or-ss58> [--team <profile>] \
                 [--roster-code <code|none>] [--json]\n\
                 [--carry-lifecycle [--exclude-note <mem_id>]... | --no-carry]\n\n\
                 When the member's forget or redact is the only thing hiding a note, the notes\n\
                 are listed and the removal is refused until you choose (see `hippius-mem\n\
                 remove --help`).\n",
            )?;
            return Ok(None);
        }
        if parse_roster_code_flag(arg, &mut iter, &mut roster_code)? {
            continue;
        }
        if lifecycle.take(arg, &mut iter)? {
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--team")? {
            team = Some(v.to_owned());
            continue;
        }
        if arg == "--json" {
            json_out = true;
            continue;
        }
        if arg.starts_with('-') {
            bail!(
                "unknown `team remove-member` argument `{}`",
                scrub_flag_value(arg)
            );
        }
        if query.is_some() {
            bail!("unexpected extra argument `{arg}`");
        }
        query = Some(arg.clone());
    }

    let query = query.context("`team remove-member` requires <name-or-ss58>")?;
    Ok(Some(RemoveMemberArgs {
        query,
        team,
        roster_code,
        json_out,
        lifecycle: lifecycle.finish()?,
    }))
}

async fn run_remove_member(args: &[String]) -> anyhow::Result<()> {
    let Some(RemoveMemberArgs {
        query,
        team,
        roster_code,
        json_out,
        lifecycle,
    }) = parse_remove_member_args(args)?
    else {
        return Ok(());
    };
    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let profile = resolve_team_profile(&cfg, team.as_deref())?;
    let result = remove_team_member(&cfg, &profile, &query, roster_code, &lifecycle).await?;

    let mut out = std::io::stdout().lock();
    if json_out {
        serde_json::to_writer_pretty(&mut out, &result)?;
        writeln!(out)?;
    } else {
        out.write_all(result.output.as_bytes())?;
        if let Some(akid) = &result.access_key_id {
            writeln!(
                out,
                "\nTracked sub-token to revoke in Hippius Console: label=`{}` access_key_id=`{akid}`",
                result.token_label.as_deref().unwrap_or("-")
            )?;
        }
    }
    out.flush()?;
    result.into_exit()
}

// ---------------------------------------------------------------------------
// team label
// ---------------------------------------------------------------------------

fn run_label(args: &[String]) -> anyhow::Result<()> {
    let mut positionals = Vec::new();
    let mut team: Option<String> = None;
    let mut json_out = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return print_help(
                "Usage: hippius-mem team label <ss58> <name> [--team <profile>] [--json]\n",
            );
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--team")? {
            team = Some(v.to_owned());
            continue;
        }
        if arg == "--json" {
            json_out = true;
            continue;
        }
        if arg.starts_with('-') {
            bail!("unknown `team label` argument `{}`", scrub_flag_value(arg));
        }
        positionals.push(arg.clone());
    }
    if positionals.len() != 2 {
        bail!("usage: hippius-mem team label <ss58> <name> [--team <profile>] [--json]");
    }
    let ss58 = Ss58::try_from(positionals[0].trim().to_owned())
        .with_context(|| format!("invalid SS58 address `{}`", positionals[0]))?;
    let label = positionals[1].trim();
    ensure!(!label.is_empty(), "member label cannot be empty");

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let profile = resolve_team_profile(&cfg, team.as_deref())?;
    let mut dir = MemberDirectory::load_for_team(&profile.name);
    dir.set_label(ss58.as_str(), label);
    dir.save_for_team(&profile.name)?;

    let mut out = std::io::stdout().lock();
    if json_out {
        serde_json::to_writer_pretty(
            &mut out,
            &serde_json::json!({
                "team": profile.name,
                "ss58": ss58.as_str(),
                "name": label,
            }),
        )?;
        writeln!(out)?;
    } else {
        writeln!(
            out,
            "Labeled {} as `{label}` in team `{}`.",
            ss58.as_str(),
            profile.name
        )?;
    }
    out.flush()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// team route (update `orgs` routing patterns without hand-editing 0600 TOML)
// ---------------------------------------------------------------------------

/// Update a configured team profile's `orgs` routing list in `hippius-mem.toml`,
/// validating the full resulting document before replacing the `0600` file
/// atomically via randomized `O_EXCL` staging + `fchmod`.
///
/// # Errors
///
/// Returns an error if the config file cannot be read, fails validation,
/// `team_name` is not found, the updated config fails validation, or writing fails.
pub(crate) fn update_team_orgs(team_name: &str, orgs: &[String]) -> anyhow::Result<PathBuf> {
    let path = resolve_existing_config_path()?;
    update_team_orgs_at_path(&path, team_name, orgs)?;
    Ok(path)
}

/// The config file `team route` edits: the one a bare command loads
/// (`crate::config::resolve_config_file`), so an edit never lands in a
/// working-directory file the read side ignores; with no config anywhere, the
/// write side's target.
fn resolve_existing_config_path() -> anyhow::Result<PathBuf> {
    let choice = crate::config::resolve_config_file();
    if choice.origin == crate::config::ConfigOrigin::None {
        return resolve_target_path();
    }
    Ok(choice.path)
}

pub(crate) fn update_team_orgs_at_path(
    path: &Path,
    team_name: &str,
    orgs: &[String],
) -> anyhow::Result<()> {
    let existing = Zeroizing::new(
        std::fs::read_to_string(path)
            .with_context(|| format!("reading config at {} failed", path.display()))?,
    );
    // Validate first via Config::from_toml_str so any TOML syntax error is
    // span-free and value-scrubbed (never echoing secret lines from toml_edit).
    Config::from_toml_str(&existing)
        .with_context(|| format!("existing config at {} failed validation", path.display()))?;

    let mut doc: toml_edit::DocumentMut =
        existing.parse().map_err(|err: toml_edit::TomlError| {
            anyhow::anyhow!(
                "config at {} could not be edited ({})",
                path.display(),
                crate::config::scrub_value_payload(err.message())
            )
        })?;

    let mut array = toml_edit::Array::new();
    for org in orgs {
        array.push(org.as_str());
    }

    let mut updated = false;
    if doc.get("team").and_then(toml_edit::Item::as_str) == Some(team_name) {
        if orgs.is_empty() {
            doc.remove("orgs");
        } else {
            doc["orgs"] = toml_edit::value(array.clone());
        }
        updated = true;
    } else if let Some(teams) = doc
        .get_mut("teams")
        .and_then(toml_edit::Item::as_array_of_tables_mut)
    {
        for table in teams.iter_mut() {
            if table.get("name").and_then(toml_edit::Item::as_str) == Some(team_name) {
                if orgs.is_empty() {
                    table.remove("orgs");
                } else {
                    table["orgs"] = toml_edit::value(array.clone());
                }
                updated = true;
                break;
            }
        }
    }

    if !updated {
        bail!(
            "no team profile named `{team_name}` found in {}",
            path.display()
        );
    }

    let candidate = Zeroizing::new(doc.to_string());
    Config::from_toml_str(&candidate).with_context(|| {
        format!(
            "updating orgs for `{team_name}` would make {} invalid (check org format host/org and ensure at most one catch-all)",
            path.display()
        )
    })?;
    let target = std::fs::canonicalize(path)
        .with_context(|| format!("resolving config path {} failed", path.display()))?;
    crate::setup::atomic::atomic_write_private(&target, candidate.as_bytes())
        .with_context(|| format!("replacing config at {} failed", path.display()))
}

fn run_route(args: &[String]) -> anyhow::Result<()> {
    let mut team: Option<String> = None;
    let mut orgs: Option<Vec<String>> = None;
    let mut catch_all = false;
    let mut json_out = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return print_help(
                "Usage: hippius-mem team route <team> (--orgs <host/org,...> | --catch-all) [--json]\n",
            );
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--orgs")? {
            orgs = Some(parse_orgs_csv(v)?);
            continue;
        }
        match arg.as_str() {
            "--catch-all" => {
                catch_all = true;
                continue;
            }
            "--json" => {
                json_out = true;
                continue;
            }
            _ => {}
        }
        if arg.starts_with('-') {
            bail!("unknown `team route` argument `{}`", scrub_flag_value(arg));
        }
        if team.is_some() {
            bail!("unexpected extra argument `{arg}`");
        }
        team = Some(arg.clone());
    }
    let team = team.context("`team route` requires <team>")?;
    if catch_all && orgs.is_some() {
        bail!("cannot combine `--catch-all` with `--orgs`");
    }
    let orgs = if catch_all {
        Vec::new()
    } else {
        orgs.context("`team route` requires `--orgs <host/org,...>` or `--catch-all`")?
    };

    let path = update_team_orgs(&team, &orgs)?;
    let mut out = std::io::stdout().lock();
    if json_out {
        serde_json::to_writer_pretty(
            &mut out,
            &serde_json::json!({
                "team": team,
                "orgs": orgs,
                "config_path": path.display().to_string(),
            }),
        )?;
        writeln!(out)?;
    } else if orgs.is_empty() {
        writeln!(
            out,
            "Updated routing for team `{team}` to catch-all in {}.",
            path.display()
        )?;
    } else {
        writeln!(
            out,
            "Updated routing for team `{team}` to [{}] in {}.",
            orgs.join(", "),
            path.display()
        )?;
    }
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert on deterministic fixtures directly"
    )]

    use std::collections::BTreeSet;

    use crate::config::Config;
    use crate::labels::MemberDirectory;
    use hippius_mem_core::{
        NetworkPrefix, RosterInspection, RosterStatus, Signer as _, Sr25519Signer, TeamManifest,
        UnconfirmedPostRecoveryHintStatus,
    };

    use super::{
        RemoveMemberArgs, derive_ss58_from_seed_hex, parse_create_args, parse_remove_member_args,
        project_roster_report, resolve_team_profile, update_team_orgs_at_path,
    };
    use crate::admin::LifecycleChoice;

    #[cfg(feature = "console")]
    use super::parse_invite_args;

    fn sample_multi_team_toml() -> String {
        let key = "ab".repeat(32);
        let seed = "cd".repeat(32);
        format!(
            "team = \"personal\"\nbucket = \"b1\"\naccess_key_id = \"ak1\"\n\
             secret = \"s1\"\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\n\
             \n[[teams]]\nname = \"acme\"\norgs = [\"github.com/acme\"]\n\
             bucket = \"b2\"\naccess_key_id = \"ak2\"\nsecret = \"s2\"\n\
             team_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\n"
        )
    }

    #[test]
    fn derive_ss58_is_deterministic_and_valid() {
        let seed = "11".repeat(32);
        let a = derive_ss58_from_seed_hex(&seed).expect("valid seed");
        let b = derive_ss58_from_seed_hex(&seed).expect("valid seed");
        assert_eq!(a, b);
        assert!(
            a.starts_with('5'),
            "Hippius SS58 prefix 42 starts with 5: {a}"
        );
    }

    #[test]
    fn resolve_team_profile_selects_named_profile_or_errors_listing_available() {
        let cfg =
            Config::from_toml_str(&sample_multi_team_toml()).expect("valid multi-team config");

        let p = resolve_team_profile(&cfg, Some("acme")).expect("acme resolves");
        assert_eq!(p.name, "acme");
        assert_eq!(p.bucket, "b2");

        let err = resolve_team_profile(&cfg, Some("nope")).expect_err("unknown profile errors");
        let msg = err.to_string();
        assert!(msg.contains("personal") && msg.contains("acme"), "{msg}");
    }

    #[test]
    fn parse_create_args_validates_flags_and_blocks_secret_on_argv() {
        let parsed = parse_create_args(&[
            "--name".to_owned(),
            "acme".to_owned(),
            "--bucket".to_owned(),
            "acme-mem".to_owned(),
            "--orgs".to_owned(),
            "github.com/acme,gitlab.com/acme".to_owned(),
            "--no-probe".to_owned(),
            "--json".to_owned(),
        ])
        .expect("valid create args")
        .expect("not help");
        assert_eq!(parsed.team, "acme");
        assert_eq!(parsed.bucket, "acme-mem");
        assert_eq!(parsed.orgs, vec!["github.com/acme", "gitlab.com/acme"]);
        assert!(!parsed.run_probe);
        assert!(parsed.json_out);

        assert!(
            parse_create_args(&["--help".to_owned()])
                .expect("help ok")
                .is_none()
        );

        let secret_err = parse_create_args(&[
            "--name".to_owned(),
            "acme".to_owned(),
            "--bucket".to_owned(),
            "acme-mem".to_owned(),
            "--secret=LEAKME".to_owned(),
        ])
        .err()
        .expect("--secret must be rejected");
        assert!(!secret_err.to_string().contains("LEAKME"));
        assert!(secret_err.to_string().contains("--secret-file"));
    }

    #[test]
    fn parse_create_args_rejects_empty_credential_file_paths() {
        for flag in ["--api-token-file=", "--mnemonic-file="] {
            let err = parse_create_args(&[
                "--name".to_owned(),
                "t".to_owned(),
                "--bucket".to_owned(),
                "b".to_owned(),
                flag.to_owned(),
            ])
            .err()
            .expect("an empty path is a usage error");
            assert!(err.to_string().contains("cannot be empty"), "{flag}: {err}");
        }
    }

    #[cfg(feature = "console")]
    #[test]
    fn parse_invite_args_requires_out_for_json_and_validates_format() {
        let ok = parse_invite_args(&[
            "--name".to_owned(),
            "alice".to_owned(),
            "--format".to_owned(),
            "toml".to_owned(),
            "--out".to_owned(),
            "/tmp/alice.toml".to_owned(),
            "--json".to_owned(),
        ])
        .expect("valid invite args")
        .expect("not help");
        assert_eq!(ok.name, "alice");
        assert!(!ok.compact);
        assert!(ok.json_out);
        assert_eq!(
            ok.out_path.as_deref(),
            Some(std::path::Path::new("/tmp/alice.toml"))
        );

        let err = parse_invite_args(&["--json".to_owned()])
            .err()
            .expect("--json without --out must fail");
        assert!(err.to_string().contains("--out"));

        let fmt_err = parse_invite_args(&["--format".to_owned(), "yaml".to_owned()])
            .err()
            .expect("invalid format must fail");
        assert!(fmt_err.to_string().contains("compact"));
    }

    #[test]
    fn update_team_orgs_at_path_updates_primary_secondary_and_catch_all() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("hippius-mem.toml");
        std::fs::write(&path, sample_multi_team_toml()).expect("seed config");

        // Update secondary [[teams]] profile orgs.
        update_team_orgs_at_path(
            &path,
            "acme",
            &[
                "github.com/acme".to_owned(),
                "github.com/acme-labs".to_owned(),
            ],
        )
        .expect("update secondary");
        let after = Config::from_toml_str(&std::fs::read_to_string(&path).expect("read"))
            .expect("still valid");
        let acme = resolve_team_profile(&after, Some("acme")).expect("acme");
        assert_eq!(
            acme.orgs,
            vec![
                "github.com/acme".to_owned(),
                "github.com/acme-labs".to_owned()
            ]
        );

        // Update primary profile orgs, then clear back to catch-all.
        update_team_orgs_at_path(&path, "personal", &["github.com/me".to_owned()])
            .expect("set primary orgs");
        let after2 =
            Config::from_toml_str(&std::fs::read_to_string(&path).expect("read")).expect("valid");
        assert_eq!(after2.orgs, vec!["github.com/me".to_owned()]);

        update_team_orgs_at_path(&path, "personal", &[]).expect("clear to catch-all");
        let after3 =
            Config::from_toml_str(&std::fs::read_to_string(&path).expect("read")).expect("valid");
        assert!(after3.orgs.is_empty());

        // Unknown team must error cleanly without modifying the file.
        let before_err = std::fs::read_to_string(&path).expect("read");
        assert!(update_team_orgs_at_path(&path, "missing", &[]).is_err());
        assert_eq!(std::fs::read_to_string(&path).expect("read"), before_err);
    }

    #[test]
    fn project_roster_report_classifies_confirmed_pending_and_error_states() {
        let cfg = Config::from_toml_str(&sample_multi_team_toml()).expect("valid config");
        let profile = resolve_team_profile(&cfg, Some("acme")).expect("acme");
        let prefix = NetworkPrefix::new(42).expect("prefix 42");
        let founder_signer =
            Sr25519Signer::from_seed_with_prefix(&[0x11; 32], prefix).expect("founder signer");
        let founder_ss58 = founder_signer.author_ss58().clone();
        let member_signer =
            Sr25519Signer::from_seed_with_prefix(&[0x22; 32], prefix).expect("member signer");
        let member_ss58 = member_signer.author_ss58().clone();

        let members = BTreeSet::from([founder_ss58.clone(), member_ss58.clone()]);
        let manifest = TeamManifest::create_signed(&founder_signer, "acme".to_owned(), members, 1);

        let dir = MemberDirectory::default();
        let confirmed = RosterInspection {
            team: "acme".to_owned(),
            pinned_founder: Some(founder_ss58.clone()),
            anchor: Some(founder_ss58.clone()),
            file_size: None,
            status: RosterStatus::Confirmed {
                saved_tip_version: 1,
                tip: manifest,
                chain_len: 1,
                extended: false,
            },
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus::None,
        };
        let report_ok = project_roster_report(&profile, founder_ss58.as_str(), &confirmed, &dir);
        assert!(!report_ok.manifest_open);
        assert!(!report_ok.needs_confirmation);
        assert_eq!(report_ok.confirmed_status, "confirmed");
        assert!(report_ok.is_founder);
        assert_eq!(report_ok.members.len(), 2);

        // Fault state (e.g. AnchorMismatch) must NEVER appear as manifest_open and must demand attention.
        let fault = RosterInspection {
            team: "acme".to_owned(),
            pinned_founder: Some(founder_ss58.clone()),
            anchor: Some(founder_ss58.clone()),
            file_size: None,
            status: RosterStatus::AnchorMismatch {
                expected_anchor: founder_ss58.clone(),
                saved_anchor: member_ss58,
            },
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus::None,
        };
        let report_fault = project_roster_report(&profile, founder_ss58.as_str(), &fault, &dir);
        assert!(!report_fault.manifest_open);
        assert!(report_fault.needs_confirmation);
        assert_eq!(report_fault.confirmed_status, "needs_attention");
        assert!(report_fault.roster_detail.is_some());
    }

    #[test]
    fn remove_member_parses_the_lifecycle_flags_and_refuses_contradictions() {
        let args = |list: &[&str]| list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        let id = hippius_mem_core::NoteId::new().to_string();
        assert_eq!(
            parse_remove_member_args(&args(&["alice", "--team", "t", "--json"]))
                .expect("parses")
                .expect("not help"),
            RemoveMemberArgs {
                query: "alice".to_owned(),
                team: Some("t".to_owned()),
                roster_code: None,
                json_out: true,
                lifecycle: LifecycleChoice::Unset,
            }
        );
        assert_eq!(
            parse_remove_member_args(&args(&["alice", "--no-carry"]))
                .expect("parses")
                .expect("not help")
                .lifecycle,
            LifecycleChoice::NoCarry
        );
        assert_eq!(
            parse_remove_member_args(&args(&[
                "--carry-lifecycle",
                "--exclude-note",
                &id,
                "alice"
            ]))
            .expect("parses")
            .expect("not help")
            .lifecycle,
            LifecycleChoice::Carry {
                exclude: BTreeSet::from([id.parse().expect("an id")]),
            }
        );
        for bad in [
            &["alice", "--carry-lifecycle", "--no-carry"][..],
            &["alice", "--exclude-note", &id][..],
            &["alice", "--no-carry", "--exclude-note", &id][..],
            &["alice", "--carry-lifecycle", "--exclude-note", "mem_bad"][..],
            &["--no-carry"][..],
            &["alice", "bob"][..],
        ] {
            assert!(
                parse_remove_member_args(&args(bad)).is_err(),
                "{bad:?} must be refused"
            );
        }
    }
}
