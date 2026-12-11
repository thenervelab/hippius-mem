//! Setup, team/member management, agent wiring, and secret-safe browser handoff
//! endpoints for the local loopback dashboard.
//!
//! Security boundary:
//! - Mounted inside the same router gated by `require_token` (loopback `Host` +
//!   `HttpOnly; SameSite=Strict` session cookie) AND `require_origin` (loopback
//!   `Origin` + `Sec-Fetch-Site: same-origin` CSRF gate).
//! - Secret fields submitted over loopback (S3 secrets, Hippius founder
//!   mnemonics, invite bundles/tokens) are immediately moved into
//!   [`Zeroizing<String>`] on entry, never logged, never echoed in errors, and
//!   never persisted beyond `hippius-mem.toml` (mode `0600`). Founder mnemonics
//!   are NEVER stored on disk.

use axum::extract::{Path, State};
use axum::response::Json;
use hippius_mem_core::{RosterCodeInput, Ss58};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize as _, Zeroizing};

use crate::admin::{
    adopt_shared_epoch_keys_in_session, bootstrap_epochs_for_profile,
    publish_and_rotate_in_session, publish_founder_key_checks, unwrap_identities_for_profile,
};
#[cfg(feature = "console")]
use crate::config::StorageBackend;
use crate::config::{Config, TeamProfile};
use crate::labels::MemberDirectory;
use crate::setup::AgentStatus;
use crate::setup_cmd::SetupOutcome;
use crate::status::{RepoStatus, StatusReport};
use crate::team_cmd::{
    AddMemberResult, CreateTeamInput, CreateTeamResult, JoinTeamResult, RemoveMemberResult,
    TeamMembersReport, add_team_member, create_team_profile, inspect_team_members,
    join_from_bundle_text, remove_team_member, update_team_orgs_at_path,
};

use super::{ApiError, DashboardState};

/// Envelope returned by `GET /api/status`: the full secret-free machine/repo
/// status plus UI mode flags.
#[derive(Serialize)]
pub(super) struct DashboardStatusDto {
    #[serde(flatten)]
    status: StatusReport,
    initial_mode: &'static str,
    handoff_active: bool,
}

/// `GET /api/status`: returns complete machine/config/teams/agents/repo state
/// without requiring an existing config.
pub(super) async fn get_status(State(state): State<DashboardState>) -> Json<DashboardStatusDto> {
    let status = crate::status::collect_status_with_default(&super::dashboard_config_default());
    let handoff_active = state.has_pending_handoff();
    let initial_mode = if !status.config_valid || state.prefer_setup_mode {
        "setup"
    } else {
        "notes"
    };
    Json(DashboardStatusDto {
        status,
        initial_mode,
        handoff_active,
    })
}

// ---------------------------------------------------------------------------
// Setup / onboarding endpoints (zero-config capable)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub(super) struct SoloSetupReq {
    #[serde(default)]
    team: Option<String>,
}

#[derive(Serialize)]
pub(super) struct SoloSetupResp {
    team: String,
    config_path: Option<String>,
    author_ss58: Option<String>,
}

/// `POST /api/setup/solo`: create a local trial vault without leaving the browser.
pub(super) async fn setup_solo(
    State(state): State<DashboardState>,
    Json(req): Json<SoloSetupReq>,
) -> Result<Json<SoloSetupResp>, ApiError> {
    let team_name = req
        .team
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("trial")
        .to_owned();
    let summary = crate::quickstart::create_trial_vault(&team_name)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    state.reload_config().await;
    let config_path = Some(summary.config_path.display().to_string());

    state.record_last_setup(SetupOutcome {
        ok: true,
        mode: "solo".to_owned(),
        team: summary.team.clone(),
        bucket: None,
        author_ss58: summary.author_ss58.clone(),
        config_path: config_path.clone(),
        agents_wired: false,
        repo_initialized: false,
        trust_notice: None,
    });

    Ok(Json(SoloSetupResp {
        team: summary.team,
        config_path,
        author_ss58: summary.author_ss58,
    }))
}

#[derive(Deserialize)]
pub(super) struct JoinSetupReq {
    bundle: String,
    #[serde(default)]
    orgs: Vec<String>,
}

impl Drop for JoinSetupReq {
    fn drop(&mut self) {
        self.bundle.zeroize();
    }
}

/// `POST /api/setup/join`: consume a compact `hmem1:...` token or TOML bundle.
pub(super) async fn setup_join(
    State(state): State<DashboardState>,
    Json(mut req): Json<JoinSetupReq>,
) -> Result<Json<JoinTeamResult>, ApiError> {
    let raw = Zeroizing::new(std::mem::take(&mut req.bundle));
    let orgs: Vec<String> = std::mem::take(&mut req.orgs)
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let result = join_from_bundle_text(&raw, &orgs)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    drop(raw);

    state.reload_config().await;
    state.record_last_setup(SetupOutcome {
        ok: true,
        mode: "invite".to_owned(),
        team: result.team.clone(),
        bucket: Some(result.bucket.clone()),
        author_ss58: Some(result.author_ss58.clone()),
        config_path: Some(result.config_path.clone()),
        agents_wired: false,
        repo_initialized: false,
        trust_notice: Some(result.trust_notice.clone()),
    });
    Ok(Json(result))
}

#[derive(Deserialize)]
pub(super) struct CreateSetupReq {
    team: String,
    bucket: String,
    #[serde(default)]
    s3_endpoint: Option<String>,
    #[serde(default)]
    orgs: Vec<String>,
    #[serde(default)]
    access_key_id: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    mnemonic: Option<String>,
    #[serde(default)]
    founder_label: Option<String>,
    #[serde(default = "default_true")]
    run_probe: bool,
}

impl Drop for CreateSetupReq {
    fn drop(&mut self) {
        if let Some(s) = &mut self.secret {
            s.zeroize();
        }
        if let Some(m) = &mut self.mnemonic {
            m.zeroize();
        }
    }
}

const fn default_true() -> bool {
    true
}

/// `POST /api/setup/create`: found a new team using either a founder mnemonic
/// (auto-mints a fresh S3 sub-token) or existing S3 credentials.
pub(super) async fn setup_create(
    State(state): State<DashboardState>,
    Json(mut req): Json<CreateSetupReq>,
) -> Result<Json<CreateTeamResult>, ApiError> {
    let secret_raw = req.secret.take().map(Zeroizing::new);
    let mnemonic_raw = req.mnemonic.take().map(Zeroizing::new);
    let orgs: Vec<String> = req
        .orgs
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    // Validate team/bucket/existing-config conflicts BEFORE minting a live sub-token.
    crate::team_cmd::preflight_create_team_profile(
        &req.team,
        &req.bucket,
        req.s3_endpoint.as_deref(),
        &orgs,
    )
    .map_err(|err| ApiError::BadRequest(err.to_string()))?;

    let (akid, secret) = match (
        req.access_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        secret_raw
            .as_ref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty()),
        mnemonic_raw
            .as_ref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty()),
    ) {
        (Some(akid), Some(sec), _) => (akid.to_owned(), Zeroizing::new(sec.to_owned())),
        (_, _, Some(mnemonic)) => mint_sub_token_from_browser(mnemonic, &req.bucket, &req.team)
            .await
            .map_err(|err| ApiError::BadRequest(format!("{err:#}")))?,
        _ => {
            return Err(ApiError::BadRequest(
                "provide either your console API token or wallet recovery phrase (to mint a \
                 sub-token automatically) or both access_key_id and secret"
                    .to_owned(),
            ));
        }
    };
    drop(mnemonic_raw);
    drop(secret_raw);

    let result = create_team_profile(CreateTeamInput {
        team: req.team.clone(),
        bucket: req.bucket.clone(),
        s3_endpoint: req.s3_endpoint.clone(),
        orgs,
        access_key_id: akid,
        secret,
        founder_label: req.founder_label.clone(),
        run_probe: req.run_probe,
    })
    .await
    .map_err(|err| ApiError::BadRequest(err.to_string()))?;

    state.reload_config().await;
    state.record_last_setup(SetupOutcome {
        ok: true,
        mode: "create".to_owned(),
        team: result.team.clone(),
        bucket: Some(result.bucket.clone()),
        author_ss58: Some(result.author_ss58.clone()),
        config_path: Some(result.config_path.clone()),
        agents_wired: false,
        repo_initialized: false,
        trust_notice: None,
    });
    Ok(Json(result))
}

#[cfg(feature = "console")]
async fn mint_sub_token_from_browser(
    credential: &str,
    bucket: &str,
    team: &str,
) -> anyhow::Result<(String, Zeroizing<String>)> {
    // The field takes either secret: a single string is a console API token,
    // a 12/24-word value is a wallet recovery phrase.
    let auth = crate::invite::ConsoleAuth::detect(credential, "the dashboard")?;
    let label = format!("hippius-mem-{}-founder", team.trim());
    let creds = crate::invite::mint_sub_token(&auth, bucket.trim(), &label).await?;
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
async fn mint_sub_token_from_browser(
    _credential: &str,
    _bucket: &str,
    _team: &str,
) -> anyhow::Result<(String, Zeroizing<String>)> {
    anyhow::bail!(
        "automatic sub-token minting requires `--features console`; enter access_key_id and secret instead"
    )
}

#[derive(Deserialize)]
pub(super) struct UpgradeSetupReq {
    bucket: String,
    #[serde(default)]
    access_key_id: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    mnemonic: Option<String>,
    #[serde(default)]
    endpoint: Option<String>,
}

impl Drop for UpgradeSetupReq {
    fn drop(&mut self) {
        if let Some(s) = &mut self.secret {
            s.zeroize();
        }
        if let Some(m) = &mut self.mnemonic {
            m.zeroize();
        }
    }
}

#[derive(Serialize)]
pub(super) struct UpgradeSetupResp {
    team: String,
    bucket: String,
    copied: u64,
    config_path: String,
}

/// `POST /api/setup/upgrade`: migrate a solo local trial vault to Hippius S3.
pub(super) async fn setup_upgrade(
    State(state): State<DashboardState>,
    Json(mut req): Json<UpgradeSetupReq>,
) -> Result<Json<UpgradeSetupResp>, ApiError> {
    let secret_raw = req.secret.take().map(Zeroizing::new);
    let mnemonic_raw = req.mnemonic.take().map(Zeroizing::new);

    if req.bucket.trim().is_empty() {
        return Err(ApiError::BadRequest("bucket name is required".to_owned()));
    }

    // Release cached local vault liveness locks and verify the trial vault is
    // eligible and unlocked BEFORE minting a live sub-token.
    state.release_all_cached_stores().await;
    crate::upgrade::preflight_upgrade_target(None)
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;

    let (akid, secret, minted_from_console) = match (
        req.access_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        secret_raw
            .as_ref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty()),
        mnemonic_raw
            .as_ref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty()),
    ) {
        (Some(akid), Some(sec), _) => (akid.to_owned(), Zeroizing::new(sec.to_owned()), false),
        (_, _, Some(mnemonic)) => {
            let (id, sec) = mint_sub_token_from_browser(mnemonic, &req.bucket, "upgrade")
                .await
                .map_err(|err| ApiError::BadRequest(format!("{err:#}")))?;
            (id, sec, true)
        }
        _ => {
            return Err(ApiError::BadRequest(
                "provide either your console API token or wallet recovery phrase, or both \
                 access_key_id and secret"
                    .to_owned(),
            ));
        }
    };
    drop(mnemonic_raw);
    drop(secret_raw);

    let endpoint = req
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let summary =
        crate::upgrade::upgrade_with_secret(req.bucket.trim(), &akid, &secret, None, endpoint)
            .await
            .map_err(|err| {
                let msg = if minted_from_console {
                    format!(
                        "{err} (note: sub-token `{akid}` was freshly minted in Hippius Console — \
                         revoke it or reuse it via Existing S3 Key on retry)"
                    )
                } else {
                    err.to_string()
                };
                ApiError::BadRequest(msg)
            })?;

    state.reload_config().await;
    let status = crate::status::collect_status_with_default(&super::dashboard_config_default());
    let author_ss58 = status
        .profiles
        .iter()
        .find(|p| p.name == summary.team)
        .and_then(|p| p.author_ss58.clone());
    state.record_last_setup(SetupOutcome {
        ok: true,
        mode: "upgrade".to_owned(),
        team: summary.team.clone(),
        bucket: Some(summary.bucket.clone()),
        author_ss58,
        config_path: Some(summary.config_path.display().to_string()),
        agents_wired: false,
        repo_initialized: false,
        trust_notice: None,
    });

    Ok(Json(UpgradeSetupResp {
        team: summary.team,
        bucket: summary.bucket,
        copied: summary.copied,
        config_path: summary.config_path.display().to_string(),
    }))
}

#[derive(Serialize)]
pub(super) struct CompleteHandoffResp {
    completed: bool,
}

/// `POST /api/setup/complete`: signal a waiting `hippius-mem setup --web` CLI
/// invocation to exit cleanly with the completed setup outcome.
pub(super) async fn setup_complete(
    State(state): State<DashboardState>,
) -> Json<CompleteHandoffResp> {
    let completed = state.finish_handoff();
    Json(CompleteHandoffResp { completed })
}

// ---------------------------------------------------------------------------
// Coding-agent wiring & repo init endpoints
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub(super) struct AgentsInstallReq {
    #[serde(default)]
    agents: Vec<String>,
    #[serde(default)]
    all_detected: bool,
    #[serde(default)]
    uninstall: bool,
}

#[derive(Serialize)]
pub(super) struct AgentsInstallResp {
    agents: Vec<AgentStatus>,
}

/// `POST /api/agents/install`: wire or unwire selected coding agents.
pub(super) async fn agents_install(
    Json(req): Json<AgentsInstallReq>,
) -> Result<Json<AgentsInstallResp>, ApiError> {
    let mut args = Vec::new();
    if req.all_detected {
        args.push("--all-detected".to_owned());
    } else if !req.agents.is_empty() {
        args.push("--agent".to_owned());
        args.push(req.agents.join(","));
    } else {
        return Err(ApiError::BadRequest(
            "select at least one agent or pass all_detected: true".to_owned(),
        ));
    }
    if req.uninstall {
        args.push("--uninstall".to_owned());
    }
    crate::setup::install(&args).map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let status = crate::status::collect_status_with_default(&super::dashboard_config_default());
    Ok(Json(AgentsInstallResp {
        agents: status.agents,
    }))
}

#[derive(Deserialize)]
pub(super) struct RepoInitReq {
    #[serde(default)]
    no_hooks: bool,
}

/// `POST /api/repo/init`: provision the current working directory git repo.
pub(super) async fn repo_init(Json(req): Json<RepoInitReq>) -> Result<Json<RepoStatus>, ApiError> {
    let default_cfg = super::dashboard_config_default();
    let before = crate::status::collect_status_with_default(&default_cfg).repo;
    if before.is_vendor_checkout {
        return Err(ApiError::BadRequest(
            "refusing to run `init` inside the hippius-mem source checkout; run from your project repo"
                .to_owned(),
        ));
    }
    let mut args = Vec::new();
    if req.no_hooks {
        args.push("--no-hooks".to_owned());
    }
    crate::setup::init(&args).map_err(|err| ApiError::BadRequest(err.to_string()))?;
    Ok(Json(
        crate::status::collect_status_with_default(&default_cfg).repo,
    ))
}

// ---------------------------------------------------------------------------
// Vault-scoped Team & Member management endpoints
// ---------------------------------------------------------------------------

fn resolve_profile_from_state(
    state: &DashboardState,
    vault: &str,
) -> Result<(Config, TeamProfile), ApiError> {
    let cfg = state.current_config().ok_or(ApiError::NotFound)?;
    let profile = cfg
        .all_profiles()
        .into_iter()
        .find(|p| p.name == vault)
        .ok_or(ApiError::NotFound)?;
    Ok((cfg, profile))
}

/// `GET /api/vaults/{vault}/team`: inspect team roster, labels, roles,
/// confirmation status, and pending invites.
pub(super) async fn get_team(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
) -> Result<Json<TeamMembersReport>, ApiError> {
    let (cfg, profile) = resolve_profile_from_state(&state, &vault)?;
    let report = inspect_team_members(&cfg, &profile)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    Ok(Json(report))
}

#[derive(Deserialize)]
pub(super) struct ConfirmRosterReq {
    roster_code: String,
}

/// `POST /api/vaults/{vault}/team/confirm-roster`: record the human's explicit
/// review & confirmation of the current roster in `confirmed-roster.json`.
pub(super) async fn confirm_roster(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Json(req): Json<ConfirmRosterReq>,
) -> Result<Json<TeamMembersReport>, ApiError> {
    let (cfg, profile) = resolve_profile_from_state(&state, &vault)?;
    crate::config::require_s3(&profile, "confirm-roster")
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let code = RosterCodeInput::parse(req.roster_code.trim())
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let store = crate::doctor::key_probe_store(&cfg, &profile)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let mut session = store
        .begin_admin_session()
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    session
        .confirm_roster(code)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let report = inspect_team_members(&cfg, &profile)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    Ok(Json(report))
}

#[derive(Deserialize)]
#[cfg_attr(
    not(feature = "console"),
    expect(
        dead_code,
        reason = "deserialized payload fields are only consumed when the `console` feature is enabled"
    )
)]
pub(super) struct InviteReq {
    #[serde(default)]
    name: Option<String>,
    mnemonic: String,
    #[serde(default)]
    format: Option<String>,
}

impl Drop for InviteReq {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
    }
}

#[derive(Serialize)]
pub(super) struct InviteResp {
    team: String,
    name: String,
    access_key_id: String,
    format: String,
    token: String,
    /// The founder-side trust notice: the safety code to read to the
    /// teammate, the values it covers and the warnings that apply.
    trust_notice: String,
}

impl Drop for InviteResp {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// `POST /api/vaults/{vault}/team/invite`: mint a fresh per-teammate sub-token
/// and return the shown-once invite token directly to this loopback browser tab.
#[cfg(feature = "console")]
pub(super) async fn create_invite(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Json(mut req): Json<InviteReq>,
) -> Result<Json<InviteResp>, ApiError> {
    let mnemonic = Zeroizing::new(std::mem::take(&mut req.mnemonic));
    if mnemonic.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "the bucket owner's console API token (or wallet recovery phrase) is required to \
             mint a per-teammate S3 sub-token"
                .to_owned(),
        ));
    }
    let format = req
        .format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("compact")
        .to_owned();
    if !matches!(format.as_str(), "compact" | "toml") {
        return Err(ApiError::BadRequest(format!(
            "invalid format `{format}`; expected `compact` or `toml`"
        )));
    }
    let (cfg, profile) = resolve_profile_from_state(&state, &vault)?;
    if profile.storage == StorageBackend::Local {
        return Err(ApiError::BadRequest(
            "local trial vaults are solo-only; upgrade to a Hippius S3 bucket first".to_owned(),
        ));
    }
    let label = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(crate::invite::DEFAULT_TOKEN_NAME)
        .to_owned();

    let auth = crate::invite::ConsoleAuth::detect(&mnemonic, "the dashboard")
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    drop(mnemonic);
    let bundle = crate::invite::mint_invite_bundle(&cfg, &profile, &auth, &label)
        .await
        .map_err(|err| ApiError::BadRequest(format!("{err:#}")))?;
    drop(auth);

    let token = if format == "toml" {
        Zeroizing::new(
            crate::invite::render_bundle(&bundle)
                .map_err(|err| ApiError::BadRequest(err.to_string()))?,
        )
    } else {
        bundle
            .encode_compact()
            .map_err(|err| ApiError::BadRequest(err.to_string()))?
    };

    Ok(Json(InviteResp {
        team: profile.name.clone(),
        name: label,
        access_key_id: bundle.access_key_id.clone(),
        format,
        token: token.as_str().to_owned(),
        trust_notice: bundle.trust_notice(crate::bundle::TrustSide::Founder),
    }))
}

#[cfg(not(feature = "console"))]
pub(super) async fn create_invite(
    State(_state): State<DashboardState>,
    Path(_vault): Path<String>,
    Json(_req): Json<InviteReq>,
) -> Result<Json<InviteResp>, ApiError> {
    Err(ApiError::BadRequest(
        "inviting teammates requires `--features console` (included in all release builds)"
            .to_owned(),
    ))
}

#[derive(Deserialize)]
pub(super) struct AddMemberReq {
    ss58: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    roster_code: Option<String>,
    #[serde(default = "default_true")]
    provision: bool,
    #[serde(default)]
    close_team: bool,
    /// With `close_team`, what to do with the `forget` and `redact` of the
    /// authors the first manifest leaves out, as in [`RemoveMemberReq`].
    #[serde(default)]
    carry_lifecycle: Option<bool>,
    /// With `carry_lifecycle: true`, the `mem_...` ids left out of the carry.
    #[serde(default)]
    exclude_notes: Vec<String>,
}

/// `POST /api/vaults/{vault}/team/members/add`: incrementally add one member
/// and provision wrapped epoch keys.
pub(super) async fn add_member(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Json(req): Json<AddMemberReq>,
) -> Result<Json<AddMemberResult>, ApiError> {
    let (cfg, profile) = resolve_profile_from_state(&state, &vault)?;
    let code = parse_optional_roster_code(req.roster_code.as_deref())?;
    let lifecycle = lifecycle_choice(req.carry_lifecycle, &req.exclude_notes)?;
    let result = add_team_member(
        &cfg,
        &profile,
        &req.ss58,
        req.name.as_deref(),
        code,
        req.provision,
        req.close_team,
        &lifecycle,
    )
    .await
    .map_err(|err| ApiError::BadRequest(format!("{err:#}")))?;
    Ok(Json(result))
}

#[derive(Deserialize)]
pub(super) struct RemoveMemberReq {
    member: String,
    #[serde(default)]
    roster_code: Option<String>,
    /// What to do with the removed member's `forget` and `redact` when they
    /// alone hide a note: `true` carries them (but `exclude_notes`), `false`
    /// carries none. Absent, such a removal is refused with the list.
    #[serde(default)]
    carry_lifecycle: Option<bool>,
    /// With `carry_lifecycle: true`, the `mem_...` ids left out of the carry.
    #[serde(default)]
    exclude_notes: Vec<String>,
}

/// The [`LifecycleChoice`](crate::admin::LifecycleChoice) a request's
/// `carry_lifecycle` and `exclude_notes` make.
fn lifecycle_choice(
    carry_lifecycle: Option<bool>,
    exclude_notes: &[String],
) -> Result<crate::admin::LifecycleChoice, ApiError> {
    let mut exclude = std::collections::BTreeSet::new();
    for raw in exclude_notes {
        exclude.insert(
            raw.parse::<hippius_mem_core::NoteId>()
                .map_err(|err| ApiError::BadRequest(format!("exclude_notes {raw}: {err}")))?,
        );
    }
    match (carry_lifecycle, exclude.is_empty()) {
        (Some(true), _) => Ok(crate::admin::LifecycleChoice::Carry { exclude }),
        (Some(false), true) => Ok(crate::admin::LifecycleChoice::NoCarry),
        (None, true) => Ok(crate::admin::LifecycleChoice::Unset),
        (_, false) => Err(ApiError::BadRequest(
            "exclude_notes goes with carry_lifecycle: true".to_owned(),
        )),
    }
}

/// `POST /api/vaults/{vault}/team/members/remove`: remove member and rotate team key.
pub(super) async fn remove_member(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Json(req): Json<RemoveMemberReq>,
) -> Result<Json<RemoveMemberResult>, ApiError> {
    let (cfg, profile) = resolve_profile_from_state(&state, &vault)?;
    remove_member_with(&state, &vault, req, async |member, code, lifecycle| {
        remove_team_member(&cfg, &profile, &member, code, &lifecycle).await
    })
    .await
}

/// The remove route after its profile is resolved, with the removal itself
/// supplied by `remove`. A removal that went ahead always evicts the cached
/// store and answers 200, listing in `failed_carries` the hides it could
/// not carry; only a removal that did not happen is an error.
pub(super) async fn remove_member_with(
    state: &DashboardState,
    vault: &str,
    req: RemoveMemberReq,
    remove: impl AsyncFnOnce(
        String,
        Option<RosterCodeInput>,
        crate::admin::LifecycleChoice,
    ) -> anyhow::Result<RemoveMemberResult>,
) -> Result<Json<RemoveMemberResult>, ApiError> {
    let code = parse_optional_roster_code(req.roster_code.as_deref())?;
    let lifecycle = lifecycle_choice(req.carry_lifecycle, &req.exclude_notes)?;
    let result = remove(req.member, code, lifecycle)
        .await
        .map_err(|err| ApiError::BadRequest(format!("{err:#}")))?;
    // The membership changed (and the key rotated) even when some carry
    // entry failed: evict so subsequent views reflect it.
    state.evict_cached_store(vault).await;
    Ok(Json(result))
}

#[derive(Deserialize)]
pub(super) struct LabelMemberReq {
    ss58: String,
    name: String,
}

#[derive(Serialize)]
pub(super) struct LabelMemberResp {
    ss58: String,
    name: String,
}

/// `POST /api/vaults/{vault}/team/members/label`: set a human-friendly name for a member SS58.
pub(super) async fn label_member(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Json(req): Json<LabelMemberReq>,
) -> Result<Json<LabelMemberResp>, ApiError> {
    let (_cfg, profile) = resolve_profile_from_state(&state, &vault)?;
    let ss58 = Ss58::try_from(req.ss58.trim().to_owned())
        .map_err(|err| ApiError::BadRequest(format!("invalid SS58 address: {err}")))?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("name cannot be empty".to_owned()));
    }
    let mut dir = MemberDirectory::load_for_team(&profile.name);
    dir.set_label(ss58.as_str(), name);
    dir.save_for_team(&profile.name)
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    Ok(Json(LabelMemberResp {
        ss58: ss58.as_str().to_owned(),
        name: name.to_owned(),
    }))
}

#[derive(Deserialize)]
pub(super) struct RosterActionReq {
    #[serde(default)]
    roster_code: Option<String>,
}

#[derive(Serialize)]
pub(super) struct ProvisionResp {
    team: String,
    written: usize,
    kept: usize,
}

/// `POST /api/vaults/{vault}/team/provision`: wrap held epoch keys to all
/// authorized published member keys.
pub(super) async fn provision_team(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Json(req): Json<RosterActionReq>,
) -> Result<Json<ProvisionResp>, ApiError> {
    let (cfg, profile) = resolve_profile_from_state(&state, &vault)?;
    crate::config::require_s3(&profile, "provision")
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let code = parse_optional_roster_code(req.roster_code.as_deref())?;

    let store = profile
        .build_store(&cfg)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let mut session = store
        .begin_admin_session()
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let _resolved = session
        .confirm_for_command(code)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;

    bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;
    let founder_identities = unwrap_identities_for_profile(&profile)
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let mut adopted_out = Vec::new();
    adopt_shared_epoch_keys_in_session(&mut session, &founder_identities, &mut adopted_out)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let provisioned = session
        .provision_members()
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    publish_founder_key_checks(&store).await;

    Ok(Json(ProvisionResp {
        team: profile.name.clone(),
        written: provisioned.written.len(),
        kept: provisioned.kept,
    }))
}

#[derive(Serialize)]
pub(super) struct RotateResp {
    team: String,
    rotated: bool,
    output: String,
}

/// `POST /api/vaults/{vault}/team/rotate`: rotate the team key to a fresh epoch.
pub(super) async fn rotate_team(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Json(req): Json<RosterActionReq>,
) -> Result<Json<RotateResp>, ApiError> {
    let (cfg, profile) = resolve_profile_from_state(&state, &vault)?;
    crate::config::require_s3(&profile, "rotate")
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let code = parse_optional_roster_code(req.roster_code.as_deref())?;

    let store = profile
        .build_store(&cfg)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let founder_identities = unwrap_identities_for_profile(&profile)
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let mut session = store
        .begin_admin_session()
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let _ = session
        .confirm_for_command(code)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;
    let mut captured = Vec::new();
    publish_and_rotate_in_session(
        &cfg,
        &mut session,
        &founder_identities,
        None,
        true,
        &crate::admin::LifecycleChoice::Unset,
        &mut captured,
    )
    .await
    .and_then(|report| report.into_exit("rotated"))
    .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    state.evict_cached_store(&vault).await;
    Ok(Json(RotateResp {
        team: profile.name.clone(),
        rotated: true,
        output: String::from_utf8_lossy(&captured).into_owned(),
    }))
}

#[derive(Deserialize)]
pub(super) struct RouteUpdateReq {
    orgs: Vec<String>,
}

#[derive(Serialize)]
pub(super) struct RouteUpdateResp {
    team: String,
    orgs: Vec<String>,
    config_path: String,
}

/// `POST /api/vaults/{vault}/team/route`: update a profile's git org routing.
pub(super) async fn update_route(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Json(req): Json<RouteUpdateReq>,
) -> Result<Json<RouteUpdateResp>, ApiError> {
    let orgs: Vec<String> = req
        .orgs
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let path = state
        .current_config()
        .and_then(|c| c.source_path.clone())
        .unwrap_or_else(|| std::path::PathBuf::from(super::dashboard_config_default()));
    update_team_orgs_at_path(&path, &vault, &orgs)
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    state.reload_config().await;
    Ok(Json(RouteUpdateResp {
        team: vault,
        orgs,
        config_path: path.display().to_string(),
    }))
}

fn parse_optional_roster_code(raw: Option<&str>) -> Result<Option<RosterCodeInput>, ApiError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(val) => RosterCodeInput::parse(val)
            .map(Some)
            .map_err(|err| ApiError::BadRequest(err.to_string())),
    }
}
