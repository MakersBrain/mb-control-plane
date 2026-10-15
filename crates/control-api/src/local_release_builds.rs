//! Local builds are durable commands for a separate, explicitly enabled development runner.
use std::sync::Arc;

use axum::{
    Extension, Json,
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    authentication::PlatformAuthority,
    config::ApiConfigError,
    platform::{PlatformError, PlatformHttpError, ReleaseMutationState},
};

/// Startup-only capability: no request can choose a source directory or build command.
#[derive(Clone, Debug, Default)]
pub struct LocalBuildConfig {
    enabled: bool,
    workspace: String,
}
impl LocalBuildConfig {
    /// Loads the explicit development opt-in and rejects production configurations.
    pub fn from_environment() -> Result<Self, ApiConfigError> {
        Self::parse(
            &std::env::var("CONTROL_LOCAL_RELEASE_BUILDS_ENABLED")
                .unwrap_or_else(|_| "false".into()),
            &std::env::var("CONTROL_DATA_MODE").unwrap_or_default(),
            &std::env::var("CONTROL_WORKSPACE").unwrap_or_default(),
        )
    }
    fn parse(enabled: &str, mode: &str, workspace: &str) -> Result<Self, ApiConfigError> {
        let invalid = |reason: &str| ApiConfigError::Invalid {
            name: "CONTROL_LOCAL_RELEASE_BUILDS_ENABLED",
            reason: reason.into(),
        };
        let enabled = match enabled {
            "true" => true,
            "false" => false,
            _ => return Err(invalid("must be true or false")),
        };
        if !enabled {
            return Ok(Self::default());
        }
        if mode != "synthetic" {
            return Err(invalid("local builds require CONTROL_DATA_MODE=synthetic"));
        }
        if workspace.is_empty()
            || workspace.len() > 63
            || !workspace
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(invalid(
                "local builds require a valid CONTROL_WORKSPACE name",
            ));
        }
        Ok(Self {
            enabled,
            workspace: workspace.to_owned(),
        })
    }
}

/// Idempotent local source snapshot request.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalReleaseBuildRequest {
    /// Durable correlation chosen once by the client.
    pub request_id: Uuid,
}

/// Public build receipt, excluding command keys and actor identities.
#[derive(Serialize, Deserialize, ToSchema)]
#[expect(
    missing_docs,
    reason = "wire fields describe the durable build progress record"
)]
pub struct LocalReleaseBuild {
    pub id: Uuid,
    pub source: String,
    pub workspace: String,
    pub status: LocalReleaseBuildStatus,
    pub snapshot_digest: Option<String>,
    pub base_commit: Option<String>,
    pub dirty: Option<bool>,
    pub release_id: Option<String>,
    pub error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Durable development build lifecycle.
#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(missing_docs, reason = "stage names are the public build lifecycle")]
pub enum LocalReleaseBuildStatus {
    Queued,
    Snapshotting,
    Building,
    Checking,
    Ready,
    Failed,
}

/// A bounded history of builds in the configured workspace.
#[derive(Serialize, ToSchema)]
pub struct LocalReleaseBuildList {
    /// Whether this synthetic workspace explicitly enables its build runner.
    pub configured: bool,
    /// Fixed workspace name, never supplied by the request.
    pub workspace: String,
    /// Fixed repository display name.
    pub repository: String,
    /// Recent builds, newest first.
    pub builds: Vec<LocalReleaseBuild>,
}

/// Lists development build progress without granting command capability.
pub async fn list(
    Extension(state): Extension<Arc<ReleaseMutationState>>,
    Extension(_scope): Extension<PlatformAuthority>,
) -> Result<Json<LocalReleaseBuildList>, PlatformHttpError> {
    let config = &state.local_builds;
    let builds = if config.enabled {
        state
            .mutations
            .local_release_builds(&config.workspace)
            .await
            .map_err(PlatformError::Persistence)?
    } else {
        vec![]
    };
    Ok(Json(LocalReleaseBuildList {
        configured: config.enabled,
        workspace: config.workspace.clone(),
        repository: "mb-odoo-addons".into(),
        builds: builds
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<_, _>>()
            .map_err(|_| PlatformError::StoredContract)?,
    }))
}

/// Enqueues exactly one fixed-workspace build; the API never invokes Docker.
pub async fn enqueue(
    Extension(state): Extension<Arc<ReleaseMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    Json(body): Json<LocalReleaseBuildRequest>,
) -> Result<(StatusCode, Json<LocalReleaseBuild>), PlatformHttpError> {
    let config = &state.local_builds;
    if !config.enabled {
        return Err(PlatformError::Precondition(
            "Local builds are not enabled for this development workspace",
        )
        .into());
    }
    let key = crate::platform::required_idempotency(&headers)?;
    state
        .mutations
        .enqueue_local_release_build(
            body.request_id,
            &key,
            &config.workspace,
            scope.principal().user_id,
        )
        .await
        .map_err(PlatformError::Persistence)?;
    let build = state
        .mutations
        .local_release_build(&key, &config.workspace)
        .await
        .map_err(PlatformError::Persistence)?
        .ok_or(PlatformError::Conflict(
            "Request ID already belongs to another build command",
        ))?;
    if build["id"] != json!(body.request_id) {
        return Err(PlatformError::Conflict(
            "Idempotency-Key was used for another local build request",
        )
        .into());
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::from_value(build).map_err(|_| PlatformError::StoredContract)?),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_builds_require_explicit_synthetic_workspace() {
        assert!(
            !LocalBuildConfig::parse("false", "personal", "")
                .unwrap()
                .enabled
        );
        assert!(LocalBuildConfig::parse("true", "personal", "dev1").is_err());
        assert!(LocalBuildConfig::parse("true", "", "dev1").is_err());
        assert!(LocalBuildConfig::parse("yes", "synthetic", "dev1").is_err());
        assert!(LocalBuildConfig::parse("true", "synthetic", "../dev1").is_err());
        assert!(LocalBuildConfig::parse("true", "synthetic", "").is_err());
        assert!(
            LocalBuildConfig::parse("true", "synthetic", "dev1")
                .unwrap()
                .enabled
        );
    }
    #[test]
    fn requests_cannot_override_source_or_command() {
        let id = Uuid::new_v4();
        assert!(
            serde_json::from_value::<LocalReleaseBuildRequest>(json!({"request_id":id})).is_ok()
        );
        for field in ["path", "command", "workspace", "repository"] {
            assert!(
                serde_json::from_value::<LocalReleaseBuildRequest>(
                    json!({"request_id":id,field:"arbitrary"})
                )
                .is_err()
            );
        }
    }
}
