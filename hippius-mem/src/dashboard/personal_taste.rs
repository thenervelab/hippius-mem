//! The Taste tab's "Your personal taste" card: read and edit this machine
//! user's own taste for a vault. Personal taste is a local file
//! ([`hippius_mem_core::taste_personal`]), so these routes read and write it
//! directly: no daemon, no writer lock and no op-log are involved.

use axum::extract::{Path, State};
use axum::response::Json;
use hippius_mem::server::PersonalTasteDto;
use hippius_mem_core::TasteTopic;
use hippius_mem_core::taste_personal::{PersonalTaste, PersonalTasteError};
use serde::{Deserialize, Serialize};

use super::{ApiError, DashboardState};

/// Answer of `GET /api/vaults/{vault}/taste/personal`.
#[derive(Serialize)]
pub(super) struct PersonalTasteList {
    /// `false` when no state directory resolves on this machine.
    available: bool,
    /// Every personal profile with its body.
    profiles: Vec<PersonalTasteDto>,
}

/// Body of `POST /api/vaults/{vault}/taste/personal`: replace one personal
/// profile (an empty `body` deletes it).
#[derive(Deserialize)]
pub(super) struct SavePersonalTaste {
    topic: String,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    body: String,
    #[serde(default)]
    expected_version: Option<String>,
}

/// The personal taste file for `vault`, refusing a vault this dashboard's
/// configuration does not name (the name becomes a path segment).
fn personal_for(state: &DashboardState, vault: &str) -> Result<Option<PersonalTaste>, ApiError> {
    let cfg = state.current_config().ok_or(ApiError::NotFound)?;
    if !cfg.all_profiles().iter().any(|p| p.name == vault) {
        return Err(ApiError::NotFound);
    }
    Ok(crate::config::personal_taste_for(vault))
}

fn dto(profile: &hippius_mem_core::taste_personal::PersonalProfile) -> PersonalTasteDto {
    PersonalTasteDto {
        scope: "personal".to_owned(),
        topic: profile.topic.to_string(),
        repo: super::repo_to_dto(&profile.scope()),
        summary: profile.summary.clone(),
        body: Some(profile.body.clone()),
        version: profile.version(),
        updated: profile.updated,
    }
}

fn api_error(err: PersonalTasteError) -> ApiError {
    match err {
        PersonalTasteError::VersionMismatch { .. } => ApiError::Conflict(err.to_string()),
        other => ApiError::BadRequest(other.to_string()),
    }
}

/// List this user's personal taste for `vault`.
pub(super) async fn list_personal_taste(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
) -> Result<Json<PersonalTasteList>, ApiError> {
    let Some(personal) = personal_for(&state, &vault)? else {
        return Ok(Json(PersonalTasteList {
            available: false,
            profiles: Vec::new(),
        }));
    };
    let set = personal.load().map_err(api_error)?;
    Ok(Json(PersonalTasteList {
        available: true,
        profiles: set.profiles.iter().map(dto).collect(),
    }))
}

/// Create, replace or (with an empty body) delete one personal profile.
pub(super) async fn save_personal_taste(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Json(req): Json<SavePersonalTaste>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let personal = personal_for(&state, &vault)?.ok_or_else(|| {
        ApiError::BadRequest(
            "personal taste is unavailable: no state directory resolves (set HOME or \
             HIPPIUS_MEM_STATE_DIR)"
                .to_owned(),
        )
    })?;
    let topic =
        TasteTopic::parse(&req.topic).map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let scope = hippius_mem::server::parse_repo(req.repo.as_deref());
    let written = personal
        .set(
            &topic,
            &scope,
            &req.body,
            req.summary.as_deref(),
            req.expected_version.as_deref(),
        )
        .await
        .map_err(api_error)?;
    Ok(Json(serde_json::json!({
        "profile": written.profile.as_ref().map(dto),
        "created": written.created,
    })))
}
