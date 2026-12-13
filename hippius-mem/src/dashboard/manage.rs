//! Setup, team/member management, agent wiring, and secret-safe browser handoff
//! endpoints for the local loopback dashboard.
//!
//! Security boundary:
//! - Mounted inside the same router gated by `require_token` (loopback `Host` +
//!   `HttpOnly; SameSite=Strict` session cookie) AND `require_origin` (loopback
//!   `Origin` + `Sec-Fetch-Site: same-origin` CSRF gate).
//! - Secret-bearing request bodies (S3 secrets, console tokens, recovery
//!   phrases, invite bundles/tokens) are read through [`SecretJson`] into a
//!   buffer wiped when it drops, their fields are wiped when the request value
//!   drops, and the invite token goes back in a response buffer wiped once
//!   sent. Best-effort: the HTTP library's own socket buffers are out of
//!   reach. Secrets are never logged, never echoed in errors, and never
//!   persisted beyond `hippius-mem.toml` (mode `0600`). Founder mnemonics are
//!   NEVER stored on disk.
//! - Blocking local work (status collection, agent wiring, `init`) runs on
//!   the blocking pool; nothing here does network I/O there.

use std::collections::BTreeSet;

use axum::extract::{FromRequest, Path, Request, State};
use axum::http::header;
use axum::response::{Json, Response};
use hippius_mem_core::{NoteId, OpKind, RosterCodeInput, Ss58};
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

/// Largest body a secret-bearing route reads.
const SECRET_BODY_LIMIT: usize = 64 * 1024;

/// A JSON request body that may hold secrets.
///
/// Read into a buffer wiped when it drops, rather than through axum's
/// `Json`, whose raw bytes are freed unwiped; the bytes the HTTP library
/// handed over are wiped too when nothing else shares them. A parse error
/// names only where it failed, never the text, which may be a secret.
pub(super) struct SecretJson<T>(pub(super) T);

impl<S, T> FromRequest<S> for SecretJson<T>
where
    S: Send + Sync,
    T: serde::de::DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        let json = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));
        if !json {
            return Err(ApiError::BadRequest(
                "expected a JSON body (`Content-Type: application/json`)".to_owned(),
            ));
        }
        let bytes = axum::body::to_bytes(req.into_body(), SECRET_BODY_LIMIT)
            .await
            .map_err(|_| ApiError::BadRequest("request body unreadable or too large".to_owned()))?;
        let body = Zeroizing::new(bytes.to_vec());
        if let Ok(mut owned) = bytes.try_into_mut() {
            owned.as_mut().zeroize();
        }
        serde_json::from_slice(&body)
            .map(SecretJson)
            .map_err(|err| {
                ApiError::BadRequest(format!(
                    "invalid request body ({:?} error at line {}, column {})",
                    err.classify(),
                    err.line(),
                    err.column()
                ))
            })
    }
}

/// `value` as a JSON response whose buffer is wiped once the response is
/// sent. Serialized into one buffer sized up front from `size_hint`, so no
/// partial copy is left behind by a reallocation.
#[cfg(feature = "console")]
fn secret_json_response<T: Serialize>(value: &T, size_hint: usize) -> Result<Response, ApiError> {
    let mut buffer = Zeroizing::new(Vec::with_capacity(size_hint.saturating_mul(2) + 4096));
    serde_json::to_writer(&mut *buffer, value)
        .map_err(|err| ApiError::Failed(format!("could not encode the response: {err}")))?;
    let mut resp = Response::new(axum::body::Body::from(axum::body::Bytes::from_owner(
        buffer,
    )));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    Ok(resp)
}

/// Parse a member's address and check it is a valid SS58 address of the
/// Hippius network (checksum and network prefix), not just its alphabet.
fn member_address(raw: &str) -> Result<Ss58, ApiError> {
    let ss58 = Ss58::try_from(raw.trim().to_owned())
        .map_err(|err| ApiError::BadRequest(format!("invalid SS58 address: {err}")))?;
    let (_, prefix) = hippius_mem_core::ss58_decode(&ss58)
        .map_err(|err| ApiError::BadRequest(format!("invalid SS58 address: {err}")))?;
    if prefix != crate::admin::HIPPIUS_SS58_PREFIX {
        return Err(ApiError::BadRequest(format!(
            "{} is an address of another network; a member's address is a Hippius one",
            ss58.as_str()
        )));
    }
    Ok(ss58)
}

/// Run local blocking work (files, `git`, process spawns; never network) on
/// the blocking pool.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| ApiError::Failed(format!("the request's work did not finish: {err}")))
}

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
pub(super) async fn get_status(
    State(state): State<DashboardState>,
) -> Result<Json<DashboardStatusDto>, ApiError> {
    let status =
        blocking(|| crate::status::collect_status_with_default(&super::dashboard_config_default()))
            .await?;
    let handoff_active = state.has_pending_handoff();
    let initial_mode = if !status.config_valid || state.prefer_setup_mode {
        "setup"
    } else {
        "notes"
    };
    Ok(Json(DashboardStatusDto {
        status,
        initial_mode,
        handoff_active,
    }))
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
    let summary = crate::quickstart::create_trial_vault(&team_name).await?;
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
    SecretJson(mut req): SecretJson<JoinSetupReq>,
) -> Result<Json<JoinTeamResult>, ApiError> {
    let raw = Zeroizing::new(std::mem::take(&mut req.bundle));
    let orgs: Vec<String> = std::mem::take(&mut req.orgs)
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let result = join_from_bundle_text(&raw, &orgs).await?;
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
        if let Some(id) = &mut self.access_key_id {
            id.zeroize();
        }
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
    SecretJson(mut req): SecretJson<CreateSetupReq>,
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
        (_, _, Some(mnemonic)) => {
            mint_sub_token_from_browser(mnemonic, &req.bucket, &req.team).await?
        }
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
    .await?;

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
        if let Some(id) = &mut self.access_key_id {
            id.zeroize();
        }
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
    SecretJson(mut req): SecretJson<UpgradeSetupReq>,
) -> Result<Json<UpgradeSetupResp>, ApiError> {
    let secret_raw = req.secret.take().map(Zeroizing::new);
    let mnemonic_raw = req.mnemonic.take().map(Zeroizing::new);

    if req.bucket.trim().is_empty() {
        return Err(ApiError::BadRequest("bucket name is required".to_owned()));
    }

    // From here to the migration no vault is bound: a page request that
    // bound the trial vault again would hold its liveness lock and fail the
    // migration after the sub-token was minted. Binds already running finish
    // first; later ones answer 409 until the guard drops.
    let _no_binds = state.hold_binds().await;
    // Release cached local vault liveness locks and verify the trial vault is
    // eligible and unlocked BEFORE minting a live sub-token.
    state.release_all_cached_stores();
    crate::upgrade::preflight_upgrade_target(None)
        .map_err(|err| ApiError::Conflict(err.to_string()))?;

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
            let (id, sec) = mint_sub_token_from_browser(mnemonic, &req.bucket, "upgrade").await?;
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
                if minted_from_console {
                    ApiError::from(err.context(format!(
                        "sub-token `{akid}` was freshly minted in Hippius Console: revoke it, or \
                         reuse it via Existing S3 Key on retry"
                    )))
                } else {
                    ApiError::from(err)
                }
            })?;

    state.reload_config().await;
    let status =
        blocking(|| crate::status::collect_status_with_default(&super::dashboard_config_default()))
            .await?;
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
    let completed = state.finish_handoff().await;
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
    let status = blocking(move || {
        crate::setup::install(&args)?;
        anyhow::Ok(crate::status::collect_status_with_default(
            &super::dashboard_config_default(),
        ))
    })
    .await??;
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
    let before = {
        let default_cfg = default_cfg.clone();
        blocking(move || crate::status::collect_status_with_default(&default_cfg).repo).await?
    };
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
    let after = blocking(move || {
        crate::setup::init(&args)?;
        anyhow::Ok(crate::status::collect_status_with_default(&default_cfg).repo)
    })
    .await??;
    Ok(Json(after))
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
    let report = inspect_team_members(&cfg, &profile).await?;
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
    let store = crate::doctor::key_probe_store(&cfg, &profile).await?;
    let mut session = store.begin_admin_session().await?;
    session.confirm_roster(code).await?;
    let report = inspect_team_members(&cfg, &profile).await?;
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
    /// The join deadline, as `--expires` takes it (`14d`, `30`, `never`);
    /// absent, the default 14 days.
    #[serde(default)]
    expires: Option<String>,
    /// The credential's own console expiry, as `--token-expires` takes it;
    /// absent, the credential does not expire.
    #[serde(default)]
    token_expires: Option<String>,
}

impl Drop for InviteReq {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
    }
}

#[cfg(feature = "console")]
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
    /// The 24-digit safety code alone, six groups of four.
    safety_code: String,
    /// The join deadline (UTC) the joiner's clock checks; `None` for `never`.
    join_deadline: Option<String>,
    /// When the console was asked to expire the credential (UTC); `None`
    /// when it was not.
    token_expires_at: Option<String>,
    /// The key prefix the sub-token was requested for. The console may not
    /// enforce it.
    requested_prefix: String,
}

#[cfg(feature = "console")]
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
    SecretJson(mut req): SecretJson<InviteReq>,
) -> Result<Response, ApiError> {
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
    let policy = invite_policy(req.expires.as_deref(), req.token_expires.as_deref())?;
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
    let bundle =
        crate::invite::mint_invite_bundle_with(&cfg, &profile, &auth, &label, &policy).await?;
    drop(auth);

    let token = if format == "toml" {
        Zeroizing::new(crate::invite::render_bundle(&bundle)?)
    } else {
        bundle.encode_compact()?
    };

    let resp = InviteResp {
        team: profile.name.clone(),
        name: label,
        access_key_id: bundle.access_key_id.clone(),
        format,
        token: token.as_str().to_owned(),
        trust_notice: bundle.trust_notice(crate::bundle::TrustSide::Founder),
        safety_code: bundle.safety_code(),
        join_deadline: bundle.expires_at.clone(),
        token_expires_at: bundle.token_expires_at.clone(),
        requested_prefix: format!("{}/", profile.name),
    };
    secret_json_response(&resp, token.len())
}

/// The [`InvitePolicy`](crate::invite::InvitePolicy) an invite request's
/// `expires` and `token_expires` make, parsed as the CLI parses its flags.
#[cfg(feature = "console")]
fn invite_policy(
    expires: Option<&str>,
    token_expires: Option<&str>,
) -> Result<crate::invite::InvitePolicy, ApiError> {
    fn present(raw: Option<&str>) -> Option<&str> {
        raw.map(str::trim).filter(|value| !value.is_empty())
    }
    let mut policy = crate::invite::InvitePolicy::default();
    if let Some(raw) = present(expires) {
        policy.expiry = crate::invite::InviteExpiry::parse(raw)
            .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    }
    if let Some(raw) = present(token_expires) {
        policy.token_expiry = crate::invite::InviteExpiry::parse_token(raw)
            .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    }
    Ok(policy)
}

#[cfg(not(feature = "console"))]
pub(super) async fn create_invite(
    State(_state): State<DashboardState>,
    Path(_vault): Path<String>,
    SecretJson(_req): SecretJson<InviteReq>,
) -> Result<Response, ApiError> {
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
    let ss58 = member_address(&req.ss58)?;
    let code = parse_optional_roster_code(req.roster_code.as_deref())?;
    let lifecycle = lifecycle_choice(req.carry_lifecycle, &req.exclude_notes)?;
    let result = add_team_member(
        &cfg,
        &profile,
        ss58.as_str(),
        req.name.as_deref(),
        code,
        req.provision,
        req.close_team,
        &lifecycle,
    )
    .await?;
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
    let mut exclude = BTreeSet::new();
    for raw in exclude_notes {
        exclude.insert(
            raw.parse::<NoteId>()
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
        remove_team_member(&cfg, &profile, member.as_str(), code, &lifecycle).await
    })
    .await
}

/// The member a remove request names (a label or an address), checked to
/// be a valid Hippius address before anything runs. The label file is read
/// on the blocking pool.
async fn departing_member(vault: &str, query: &str) -> Result<Ss58, ApiError> {
    let (vault, query) = (vault.to_owned(), query.to_owned());
    let resolved = blocking(move || MemberDirectory::load_for_team(&vault).resolve_member(&query))
        .await?
        .map_err(|err| ApiError::BadRequest(format!("{err:#}")))?;
    member_address(resolved.as_str())
}

#[derive(Deserialize)]
pub(super) struct RemovePlanReq {
    member: String,
}

/// One hide a removal would drop, as the remove form lists it.
#[derive(Serialize)]
pub(super) struct RemovePlanEntry {
    note_id: String,
    /// `forget` or `redact`.
    kind: &'static str,
    /// The departing member who signed it.
    signed_by: String,
    /// For a `forget`, the summary of the version the note would come back
    /// as. Never sent for a `redact`.
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<String>,
    /// For a `redact`: whether ciphertext of the note is still in the bucket.
    ciphertext_present: bool,
}

/// The answer of the remove-plan route.
#[derive(Serialize)]
pub(super) struct RemovePlanResp {
    /// The resolved address of the member.
    member: String,
    /// The hides the removal would drop, the first [`REMOVE_PLAN_SHOWN`].
    entries: Vec<RemovePlanEntry>,
    /// How many there are in all.
    total: usize,
    /// Why the plan could not be read, when it could not: the form then
    /// offers a retry, and a removal that sends no choice reads the plan
    /// itself and refuses if any note would come back.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Most plan entries the remove form is sent.
pub(super) const REMOVE_PLAN_SHOWN: usize = 500;

/// `POST /api/vaults/{vault}/team/members/remove-plan`: the departing
/// member's `forget` and `redact` that alone hide a note, so the remove form
/// can ask whether to carry them. A plan that cannot be read answers 200
/// with `error`, so the form can say why and offer a retry.
pub(super) async fn remove_member_plan(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Json(req): Json<RemovePlanReq>,
) -> Result<Json<RemovePlanResp>, ApiError> {
    let (_cfg, profile) = resolve_profile_from_state(&state, &vault)?;
    crate::config::require_s3(&profile, "team remove-member")
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let member = departing_member(&vault, &req.member).await?;
    let plan = match state.store_for(&vault).await {
        Ok(store) => store
            .lifecycle_before_removal(&BTreeSet::from([member.clone()]))
            .await
            .map_err(|err| err.to_string()),
        Err(err) => Err(err.message()),
    };
    Ok(Json(remove_plan_resp(&member, plan)))
}

/// The remove-plan answer for `plan`.
fn remove_plan_resp(
    member: &Ss58,
    plan: Result<Vec<hippius_mem_core::LifecycleCarry>, String>,
) -> RemovePlanResp {
    match plan {
        Ok(plan) => RemovePlanResp {
            member: member.as_str().to_owned(),
            total: plan.len(),
            entries: plan
                .into_iter()
                .take(REMOVE_PLAN_SHOWN)
                .map(|carry| {
                    let redact = carry.kind == OpKind::Redact;
                    RemovePlanEntry {
                        note_id: carry.note_id.to_string(),
                        kind: if redact { "redact" } else { "forget" },
                        signed_by: carry.origin_author.as_str().to_owned(),
                        summary: if redact { None } else { carry.summary },
                        ciphertext_present: carry.ciphertext_present,
                    }
                })
                .collect(),
            error: None,
        },
        Err(error) => RemovePlanResp {
            member: member.as_str().to_owned(),
            entries: Vec::new(),
            total: 0,
            error: Some(error),
        },
    }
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
        Ss58,
        Option<RosterCodeInput>,
        crate::admin::LifecycleChoice,
    ) -> anyhow::Result<RemoveMemberResult>,
) -> Result<Json<RemoveMemberResult>, ApiError> {
    let member = departing_member(vault, &req.member).await?;
    let code = parse_optional_roster_code(req.roster_code.as_deref())?;
    let lifecycle = lifecycle_choice(req.carry_lifecycle, &req.exclude_notes)?;
    let result = remove(member, code, lifecycle).await?;
    // The membership changed (and the key rotated) even when some carry
    // entry failed: evict so subsequent views reflect it.
    state.evict_cached_store(vault);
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
    let ss58 = member_address(&req.ss58)?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("name cannot be empty".to_owned()));
    }
    let name = name.to_owned();
    let (team, address, label) = (profile.name.clone(), ss58.clone(), name.clone());
    blocking(move || {
        let mut dir = MemberDirectory::load_for_team(&team);
        dir.set_label(address.as_str(), &label);
        dir.save_for_team(&team)
    })
    .await??;
    Ok(Json(LabelMemberResp {
        ss58: ss58.as_str().to_owned(),
        name,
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

    let store = profile.build_store(&cfg).await?;
    let mut session = store.begin_admin_session().await?;
    let _resolved = session.confirm_for_command(code).await?;

    bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;
    let founder_identities = unwrap_identities_for_profile(&profile)?;
    let mut adopted_out = Vec::new();
    adopt_shared_epoch_keys_in_session(&mut session, &founder_identities, &mut adopted_out).await?;
    let provisioned = session.provision_members().await?;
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

    let store = profile.build_store(&cfg).await?;
    let founder_identities = unwrap_identities_for_profile(&profile)?;
    let mut session = store.begin_admin_session().await?;
    let _ = session.confirm_for_command(code).await?;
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
    .and_then(|report| report.into_exit("rotated"))?;
    state.evict_cached_store(&vault);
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
    update_team_orgs_at_path(&path, &vault, &orgs)?;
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

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        clippy::panic,
        reason = "tests assert on fixtures where construction cannot fail, and fail loudly"
    )]

    use axum::body::Body;
    use axum::extract::FromRequest as _;
    use axum::http::Request;

    use super::{ApiError, SecretJson, member_address};

    const SECRET: &str = "correct horse battery staple";

    /// A body with a typed field, to provoke a type error.
    #[derive(Debug, serde::Deserialize)]
    struct Typed {
        #[expect(dead_code, reason = "only the parse error is under test")]
        n: u64,
    }

    async fn extract(
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Result<serde_json::Value, ApiError> {
        let mut req = Request::builder().method("POST").uri("/");
        if let Some(value) = content_type {
            req = req.header("content-type", value);
        }
        SecretJson::<serde_json::Value>::from_request(req.body(Body::from(body)).unwrap(), &())
            .await
            .map(|SecretJson(value)| value)
    }

    #[tokio::test]
    async fn a_secret_body_parses_and_its_errors_never_echo_it() {
        let good = extract(
            Some("application/json; charset=utf-8"),
            format!(r#"{{"mnemonic":"{SECRET}"}}"#).into_bytes(),
        )
        .await
        .map_err(ApiError::message)
        .unwrap();
        assert_eq!(good["mnemonic"], SECRET);

        // A malformed body: the error names where, never what.
        let bad = extract(
            Some("application/json"),
            format!(r#"{{"mnemonic": {SECRET}}}"#).into_bytes(),
        )
        .await;
        let Err(ApiError::BadRequest(message)) = bad else {
            panic!("a malformed body is a 400");
        };
        assert!(message.contains("line 1"), "{message}");
        for word in SECRET.split(' ') {
            assert!(
                !message.contains(word),
                "the error echoed the body: {message}"
            );
        }

        // A type error is where serde would quote the value itself.
        let typed = SecretJson::<Typed>::from_request(
            Request::builder()
                .method("POST")
                .uri("/")
                .header("content-type", "application/json")
                .body(Body::from(format!(r#"{{"n":"{SECRET}"}}"#)))
                .unwrap(),
            &(),
        )
        .await;
        let Err(ApiError::BadRequest(message)) = typed else {
            panic!("a mistyped body is a 400");
        };
        assert!(
            !message.contains("horse"),
            "the error echoed the body: {message}"
        );

        assert!(matches!(
            extract(None, br#"{"mnemonic":"x"}"#.to_vec()).await,
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            extract(Some("text/plain"), br#"{"mnemonic":"x"}"#.to_vec()).await,
            Err(ApiError::BadRequest(_))
        ));
        let huge = format!(
            r#"{{"mnemonic":"{}"}}"#,
            "a".repeat(super::SECRET_BODY_LIMIT)
        );
        assert!(matches!(
            extract(Some("application/json"), huge.into_bytes()).await,
            Err(ApiError::BadRequest(_))
        ));
    }

    #[test]
    fn a_member_address_must_be_a_valid_hippius_address() {
        let alice = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
        assert_eq!(
            member_address(&format!("  {alice} "))
                .map_err(ApiError::message)
                .unwrap()
                .as_str(),
            alice
        );
        // The same key on another network (Polkadot, prefix 0).
        let Err(ApiError::BadRequest(message)) =
            member_address("15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5")
        else {
            panic!("another network's address is refused");
        };
        assert!(message.contains("another network"), "{message}");
        // A typo breaks the checksum.
        let typo = alice.replace("NoHG", "NoHH");
        assert!(matches!(
            member_address(&typo),
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            member_address("alice"),
            Err(ApiError::BadRequest(_))
        ));
    }

    #[cfg(feature = "console")]
    #[test]
    fn invite_deadlines_parse_as_the_cli_flags_do() {
        use crate::invite::InviteExpiry;

        let default = super::invite_policy(None, Some("  "))
            .map_err(ApiError::message)
            .unwrap();
        assert_eq!(default.expiry, InviteExpiry::Days(14));
        assert_eq!(default.token_expiry, InviteExpiry::Never);
        let chosen = super::invite_policy(Some("30d"), Some("90"))
            .map_err(ApiError::message)
            .unwrap();
        assert_eq!(chosen.expiry, InviteExpiry::Days(30));
        assert_eq!(chosen.token_expiry, InviteExpiry::Days(90));
        assert_eq!(
            super::invite_policy(Some("never"), None)
                .map_err(ApiError::message)
                .unwrap()
                .expiry,
            InviteExpiry::Never
        );
        for (expires, token) in [
            (Some("0"), None),
            (Some("366d"), None),
            (Some("soon"), None),
            (None, Some("never")),
            (None, Some("0d")),
        ] {
            assert!(
                matches!(
                    super::invite_policy(expires, token),
                    Err(ApiError::BadRequest(_))
                ),
                "{expires:?} {token:?}"
            );
        }
    }
}
