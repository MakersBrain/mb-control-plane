//! Operator-facing CI builds. External dispatches are durably claimed exactly once.
use crate::{
    authentication::PlatformAuthority,
    platform::{PlatformError, PlatformHttpError, ReleaseMutationState},
};
use axum::{
    Extension, Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{Cursor, Read},
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;

/// Startup configuration; the credential is consumed into a sensitive HTTP header.
pub struct ReleaseCiConfig {
    /// Dedicated GitHub credential.
    pub token: crate::config::ApiSecret,
    /// Allowed owner/repository.
    pub repository: String,
    /// Allowed workflow filename.
    pub workflow: String,
    /// Allowed protected branch.
    pub branch: String,
}
/// Bounded GitHub capability. Neither callers nor CI responses choose the API host.
#[derive(Clone)]
pub struct ReleaseCi {
    client: reqwest::Client,
    download: reqwest::Client,
    authorization: HeaderValue,
    repository: String,
    workflow: String,
    branch: String,
    base: String,
    cache: Arc<tokio::sync::Mutex<Option<(std::time::Instant, Value)>>>,
}
impl ReleaseCi {
    /// Constructs bounded clients and validates the fixed CI source.
    pub fn new(config: ReleaseCiConfig) -> Result<Self, String> {
        let component = |s: &str| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.len() <= 100
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        if config.repository.split('/').count() != 2
            || !config.repository.split('/').all(component)
            || !component(&config.workflow)
            || !component(&config.branch)
        {
            return Err("release CI repository, workflow or branch is invalid".into());
        }
        let mut authorization = HeaderValue::from_str(&format!(
            "Bearer {}",
            config.token.expose_for_construction()
        ))
        .map_err(|_| "release CI credential is invalid")?;
        authorization.set_sensitive(true);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(12))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "release CI client construction failed")?;
        Ok(Self {
            download: client.clone(),
            client,
            authorization,
            repository: config.repository,
            workflow: config.workflow,
            branch: config.branch,
            base: "https://api.github.com".into(),
            cache: Arc::new(tokio::sync::Mutex::new(None)),
        })
    }
    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(
                method,
                format!("{}/repos/{}/{}", self.base, self.repository, path),
            )
            .header("authorization", self.authorization.clone())
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2026-03-10")
            .header("user-agent", "makersbrain-control")
    }
    async fn get(&self, path: &str) -> Result<Value, PlatformError> {
        let response = self
            .request(reqwest::Method::GET, path)
            .send()
            .await
            .map_err(|_| upstream())?;
        if !response.status().is_success() {
            return Err(upstream());
        }
        let body = bounded_body(response, 2 * 1024 * 1024).await?;
        serde_json::from_slice(&body).map_err(|_| upstream())
    }
    async fn artifacts(&self, id: i64) -> Result<Vec<Value>, PlatformError> {
        let data = self
            .get(&format!("actions/runs/{id}/artifacts?per_page=100"))
            .await?;
        Ok(data["artifacts"].as_array().cloned().unwrap_or_default())
    }
    fn trusted_run(&self, run: &Value) -> bool {
        run["id"].as_i64().is_some_and(|id| id > 0)
            && run["head_sha"]
                .as_str()
                .is_some_and(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
            && run["head_branch"].as_str() == Some(&self.branch)
            && run["repository"]["full_name"].as_str() == Some(&self.repository)
            && run["head_repository"]["full_name"].as_str() == Some(&self.repository)
            && run["path"].as_str() == Some(&format!(".github/workflows/{}", self.workflow))
            && matches!(run["event"].as_str(), Some("push" | "workflow_dispatch"))
    }
    fn artifact<'a>(&self, run: &Value, artifacts: &'a [Value]) -> Option<&'a Value> {
        let name = format!("application-release-{}", run["head_sha"].as_str()?);
        let mut matches = artifacts.iter().filter(|a| {
            a["name"].as_str() == Some(&name)
                && a["expired"] == false
                && a["id"].as_i64().is_some_and(|id| id > 0)
        });
        let first = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(first)
    }
}
fn upstream() -> PlatformError {
    PlatformError::Precondition(
        "GitHub could not complete the request; check the release CI connection and try again",
    )
}
async fn bounded_body(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, PlatformError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| upstream())? {
        if bytes.len() + chunk.len() > limit {
            return Err(PlatformError::Validation(
                "CI response exceeds the size limit",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
fn configured(state: &ReleaseMutationState) -> Result<&ReleaseCi, PlatformError> {
    state.ci.as_ref().ok_or(PlatformError::Precondition(
        "Connect GitHub release CI before starting or importing builds",
    ))
}
/// Lists fixed-workflow builds and reconciles dispatch receipts without resubmission.
pub async fn list(
    Extension(state): Extension<Arc<ReleaseMutationState>>,
    Extension(_scope): Extension<PlatformAuthority>,
) -> Result<Json<Value>, PlatformHttpError> {
    let Some(ci) = state.ci.as_ref() else {
        return Ok(Json(
            json!({"configured":false,"repository":"MakersBrain/mb-odoo-addons","workflow":"release.yml","branch":"main","builds":[],"requests":[]}),
        ));
    };
    let mut cache = ci.cache.lock().await;
    if let Some((at, value)) = cache.as_ref()
        && at.elapsed() < Duration::from_secs(15)
    {
        return Ok(Json(value.clone()));
    }
    let artifacts = ci.get("actions/artifacts?per_page=100").await?;
    let artifacts = artifacts["artifacts"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let data = ci
        .get(&format!(
            "actions/workflows/{}/runs?branch={}&per_page=30",
            ci.workflow, ci.branch
        ))
        .await?;
    let mut requests = state
        .mutations
        .release_build_requests()
        .await
        .map_err(PlatformError::Persistence)?;
    let mut builds = Vec::new();
    for run in data["workflow_runs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| ci.trusted_run(r))
    {
        let Some(id) = run["id"].as_i64() else {
            continue;
        };
        for request in &mut requests {
            let correlation = format!(
                "release-request-{}",
                request["id"].as_str().unwrap_or_default()
            );
            if request["repository"] == ci.repository
                && request["workflow"] == ci.workflow
                && request["branch"] == ci.branch
                && request["status"] != "linked"
                && run["display_title"].as_str() == Some(&correlation)
                && data["workflow_runs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|r| {
                        ci.trusted_run(r) && r["display_title"].as_str() == Some(&correlation)
                    })
                    .count()
                    == 1
                && let Some(id_str) = request["id"].as_str()
                && let Ok(request_id) = Uuid::parse_str(id_str)
            {
                state
                    .mutations
                    .update_release_build(request_id, "linked", Some(id), None)
                    .await
                    .map_err(PlatformError::Persistence)?;
                request["status"] = json!("linked");
                request["run_id"] = json!(id);
                request["error"] = Value::Null;
            }
        }
        let importable = if run["status"] == "completed" && run["conclusion"] == "success" {
            ci.artifact(
                run,
                &artifacts
                    .iter()
                    .filter(|a| a["workflow_run"]["id"] == id)
                    .cloned()
                    .collect::<Vec<_>>(),
            )
            .is_some()
        } else {
            false
        };
        builds.push(json!({"id":id,"head_sha":run["head_sha"],"status":run["status"],"conclusion":run["conclusion"],"html_url":format!("https://github.com/{}/actions/runs/{id}",ci.repository),"created_at":run["created_at"],"importable":importable}));
    }
    let result = json!({"configured":true,"repository":ci.repository,"workflow":ci.workflow,"branch":ci.branch,"builds":builds,"requests":requests});
    *cache = Some((std::time::Instant::now(), result.clone()));
    Ok(Json(result))
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
/// Client-selected durable build correlation.
pub struct BuildRequest {
    /// Unique identifier used in the CI run name.
    pub request_id: Uuid,
}
/// Claims one durable dispatch before contacting GitHub. An uncertain result remains uncertain.
pub async fn dispatch(
    Extension(state): Extension<Arc<ReleaseMutationState>>,
    Extension(scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    Json(body): Json<BuildRequest>,
) -> Result<(StatusCode, Json<Value>), PlatformHttpError> {
    let ci = configured(&state)?;
    let key = crate::platform::required_idempotency(&headers)?;
    let claimed = state
        .mutations
        .claim_release_build(
            body.request_id,
            &key,
            &ci.repository,
            &ci.workflow,
            &ci.branch,
            scope.principal().user_id,
        )
        .await
        .map_err(PlatformError::Persistence)?;
    if claimed {
        *ci.cache.lock().await = None;
        let response = ci
            .request(
                reqwest::Method::POST,
                &format!("actions/workflows/{}/dispatches", ci.workflow),
            )
            .json(&json!({"ref":ci.branch,"inputs":{"request_id":body.request_id}}))
            .send()
            .await;
        let (status, run_id, error) = match response {
            Ok(response) if response.status().is_success() => {
                let data = bounded_body(response, 65536)
                    .await
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
                (
                    "submitted",
                    data.and_then(|v| v["workflow_run_id"].as_i64()),
                    None,
                )
            }
            Ok(response)
                if response.status().is_client_error()
                    && response.status() != StatusCode::REQUEST_TIMEOUT =>
            {
                (
                    "rejected",
                    None,
                    Some(
                        "GitHub rejected this build request. Check workflow availability and connection permissions.",
                    ),
                )
            }
            _ => (
                "uncertain",
                None,
                Some(
                    "Build submission could not be confirmed. Refresh to locate the existing run; do not submit another build until this is resolved.",
                ),
            ),
        };
        state
            .mutations
            .update_release_build(body.request_id, status, run_id, error)
            .await
            .map_err(PlatformError::Persistence)?;
    }
    let result = state
        .mutations
        .release_build_request(&key)
        .await
        .map_err(PlatformError::Persistence)?
        .ok_or(PlatformError::Conflict(
            "request ID already belongs to another command",
        ))?;
    if result["id"] != body.request_id.to_string()
        || result["repository"] != ci.repository
        || result["workflow"] != ci.workflow
        || result["branch"] != ci.branch
        || result["actor_id"] != scope.principal().user_id.to_string()
    {
        return Err(
            PlatformError::Conflict("Idempotency-Key was used for another build request").into(),
        );
    }
    Ok((StatusCode::ACCEPTED, Json(result)))
}
/// Imports a successful trusted workflow artifact through normal publication validation.
pub async fn import(
    Extension(state): Extension<Arc<ReleaseMutationState>>,
    Extension(_scope): Extension<PlatformAuthority>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<
    (
        StatusCode,
        Json<crate::contracts::ReleasePublicationResponse>,
    ),
    PlatformHttpError,
> {
    let ci = configured(&state)?;
    let key = crate::platform::required_idempotency(&headers)?;
    if id <= 0 {
        return Err(PlatformError::Validation("CI build ID must be positive").into());
    }
    let run = ci.get(&format!("actions/runs/{id}")).await?;
    if !ci.trusted_run(&run) || run["status"] != "completed" || run["conclusion"] != "success" {
        return Err(PlatformError::Validation("Only successful release builds from the configured repository and branch can be imported").into());
    }
    let artifacts = ci.artifacts(id).await?;
    let artifact=ci.artifact(&run,&artifacts).ok_or(PlatformError::Validation("This build does not contain a supported application release manifest; start a new build"))?;
    let artifact_id = artifact["id"]
        .as_i64()
        .ok_or(PlatformError::StoredContract)?;
    let response = ci
        .request(
            reqwest::Method::GET,
            &format!("actions/artifacts/{artifact_id}/zip"),
        )
        .send()
        .await
        .map_err(|_| upstream())?;
    if response.status() != StatusCode::FOUND {
        return Err(upstream().into());
    }
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .and_then(archive_location)
        .ok_or_else(upstream)?;
    // The signed archive URL comes only from authenticated GitHub. Never forward its bearer credential.
    let response = ci
        .download
        .get(location)
        .send()
        .await
        .map_err(|_| upstream())?;
    if !response.status().is_success() {
        return Err(upstream().into());
    }
    let bytes = bounded_body(response, 2 * 1024 * 1024).await?;
    let manifest = manifest_from_zip(bytes)?;
    if manifest["source_commit"] != run["head_sha"] {
        return Err(
            PlatformError::Validation("Release source commit does not match its CI build").into(),
        );
    }
    let result = crate::platform::publish_release(
        &state.mutations,
        manifest,
        crate::platform::ReleasePublicationCommand {
            idempotency_key: key,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await?;
    Ok((
        StatusCode::from_u16(result.status).map_err(|_| PlatformError::StoredContract)?,
        Json(serde_json::from_value(result.body).map_err(|_| PlatformError::StoredContract)?),
    ))
}
fn archive_location(value: &str) -> Option<url::Url> {
    let url = url::Url::parse(value).ok()?;
    let host = url.host_str()?;
    // GitHub stores its signed artifact archives on GitHub or Azure blob hosts.
    let approved = [
        ".actions.githubusercontent.com",
        ".githubusercontent.com",
        ".blob.core.windows.net",
    ]
    .iter()
    .any(|suffix| host.ends_with(suffix));
    (approved
        && url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.fragment().is_none())
    .then_some(url)
}
fn manifest_from_zip(bytes: Vec<u8>) -> Result<Value, PlatformError> {
    let invalid =
        || PlatformError::Validation("CI artifact must contain one valid application-release.json");
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| invalid())?;
    if archive.len() > 10 {
        return Err(invalid());
    }
    if archive
        .file_names()
        .filter(|n| *n == "application-release.json")
        .count()
        != 1
    {
        return Err(invalid());
    }
    let file = archive
        .by_name("application-release.json")
        .map_err(|_| invalid())?;
    if file.size() > 1024 * 1024 {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() > 1024 * 1024 {
        return Err(invalid());
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}

/// A build from the configured CI release workflow.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct CiBuildResponse {
    /// GitHub run identifier.
    pub id: i64,
    /// Exact source commit.
    pub head_sha: String,
    /// GitHub run lifecycle state.
    pub status: String,
    /// GitHub result after completion.
    pub conclusion: Option<String>,
    /// GitHub run page.
    pub html_url: String,
    /// Run creation timestamp.
    pub created_at: String,
    /// A supported unexpired manifest artifact is available.
    pub importable: bool,
}
/// Durable receipt for one build intent.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct CiBuildRequestResponse {
    /// Client correlation identifier.
    pub id: Uuid,
    /// Dispatch state; uncertain requests are never dispatched again.
    pub status: String,
    /// Confirmed GitHub run identifier.
    pub run_id: Option<i64>,
    /// Bounded operator-facing failure explanation.
    pub error: Option<String>,
    /// Allowed repository.
    pub repository: String,
    /// Allowed workflow filename.
    pub workflow: String,
    /// Allowed protected branch.
    pub branch: String,
    /// Identity which requested this build.
    pub actor_id: Uuid,
    /// Dispatch admission timestamp.
    pub created_at: String,
    /// Last receipt update timestamp.
    pub updated_at: String,
}
/// CI connection state, available builds, and durable dispatch receipts.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct CiBuildsResponse {
    /// Whether a dedicated release CI credential is configured.
    pub configured: bool,
    /// Allowed repository.
    pub repository: String,
    /// Allowed workflow filename.
    pub workflow: String,
    /// Allowed protected branch.
    pub branch: String,
    /// Recent builds.
    pub builds: Vec<CiBuildResponse>,
    /// Recent dispatch requests.
    pub requests: Vec<CiBuildRequestResponse>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn ci() -> ReleaseCi {
        ReleaseCi::new(ReleaseCiConfig {
            token: crate::config::ApiSecret::from_secret("test-dedicated-token".into()),
            repository: "MakersBrain/mb-odoo-addons".into(),
            workflow: "release.yml".into(),
            branch: "main".into(),
        })
        .unwrap()
    }
    fn run() -> Value {
        json!({"id":42,"head_sha":"a".repeat(40),"head_branch":"main","repository":{"full_name":"MakersBrain/mb-odoo-addons"},"head_repository":{"full_name":"MakersBrain/mb-odoo-addons"},"path":".github/workflows/release.yml","event":"workflow_dispatch"})
    }
    #[test]
    fn only_exact_configured_workflow_sources_are_admitted() {
        let ci = ci();
        let valid = run();
        assert!(ci.trusted_run(&valid));
        for (field, value) in [
            ("head_branch", json!("feature")),
            ("path", json!(".github/workflows/untrusted.yml")),
            ("event", json!("pull_request")),
            ("head_sha", json!("not-a-commit")),
            ("id", json!(-1)),
            ("head_repository", json!({"full_name":"attacker/fork"})),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            assert!(!ci.trusted_run(&invalid), "{field}");
        }
    }
    #[test]
    fn archive_urls_are_bounded_to_github_artifact_storage() {
        for url in [
            "https://productionresultssa.blob.core.windows.net/actions/a.zip?sig=opaque",
            "https://results.actions.githubusercontent.com/a.zip",
        ] {
            assert!(archive_location(url).is_some());
        }
        for url in [
            "https://127.0.0.1/private",
            "https://169.254.169.254/latest/meta-data",
            "http://results.actions.githubusercontent.com/a",
            "https://attacker.test/a",
            "https://blob.core.windows.net.attacker.test/a",
            "https://user:password@results.actions.githubusercontent.com/a",
            "https://results.actions.githubusercontent.com:444/a",
            "https://results.actions.githubusercontent.com/a#fragment",
        ] {
            assert!(archive_location(url).is_none(), "{url}");
        }
    }
    #[test]
    fn importability_requires_supported_unique_unexpired_artifact() {
        let ci = ci();
        let run = run();
        let valid =
            json!({"id":7,"name":format!("application-release-{}","a".repeat(40)),"expired":false});
        assert!(ci.artifact(&run, std::slice::from_ref(&valid)).is_some());
        assert!(ci.artifact(&run, &[valid.clone(), valid.clone()]).is_none());
        let mut expired = valid;
        expired["expired"] = json!(true);
        assert!(ci.artifact(&run, &[expired]).is_none());
        assert!(
            ci.artifact(
                &run,
                &[json!({"id":7,"name":"odoo-release-old","expired":false})]
            )
            .is_none()
        );
    }
    fn archive(name: &str, bytes: &[u8]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(bytes).unwrap();
        writer.finish().unwrap().into_inner()
    }
    #[test]
    fn archive_parser_rejects_wrong_path_invalid_json_and_expansion_limit() {
        assert_eq!(
            manifest_from_zip(archive(
                "application-release.json",
                b"{\"release_id\":\"test\"}"
            ))
            .unwrap()["release_id"],
            "test"
        );
        assert!(manifest_from_zip(archive("../application-release.json", b"{}")).is_err());
        assert!(manifest_from_zip(archive("application-release.json", b"invalid")).is_err());
        assert!(
            manifest_from_zip(archive(
                "application-release.json",
                &vec![b' '; 1024 * 1024 + 1]
            ))
            .is_err()
        );
    }
    async fn server(status: &str, body: &str) -> (String, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 8192];
            let size = socket.read(&mut request).await.unwrap();
            socket.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&request[..size]).into_owned()
        });
        (format!("http://{address}"), task)
    }
    #[tokio::test]
    async fn github_transport_sends_fixed_path_and_bounded_safe_errors() {
        let (base, server) = server("200 OK", "{\"workflow_runs\":[]}").await;
        let mut ci = ci();
        ci.base = base;
        assert_eq!(
            ci.get("actions/workflows/release.yml/runs").await.unwrap()["workflow_runs"],
            json!([])
        );
        let request = server.await.unwrap();
        assert!(request.starts_with(
            "GET /repos/MakersBrain/mb-odoo-addons/actions/workflows/release.yml/runs HTTP/1.1"
        ));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer test-dedicated-token")
        );
        let (base, server) = self::server(
            "403 Forbidden",
            "{\"message\":\"secret-upstream-diagnostic\"}",
        )
        .await;
        ci.base = base;
        let error = ci
            .get("actions/workflows/release.yml/runs")
            .await
            .unwrap_err();
        assert!(!format!("{error:?}").contains("secret-upstream-diagnostic"));
        server.await.unwrap();
    }
    #[tokio::test]
    async fn github_transport_does_not_follow_redirects_or_accept_oversized_json() {
        let (base, server) = server("302 Found", "{}").await;
        let mut ci = ci();
        ci.base = base;
        assert!(ci.get("actions/runs/1").await.is_err());
        server.await.unwrap();
        let (base, server) = self::server("200 OK", "123456").await;
        ci.base = base;
        let response = ci
            .request(reqwest::Method::GET, "actions/runs/1")
            .send()
            .await
            .unwrap();
        assert!(bounded_body(response, 5).await.is_err());
        server.await.unwrap();
    }
    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn dispatch_replays_once_even_after_ambiguous_github_response() {
        let store = control_persistence::Store::connect(
            &std::env::var("CONTROL_TEST_DATABASE_URL").expect("disposable PostgreSQL URL"),
        )
        .await
        .unwrap_or_else(|_| panic!("dispatch should return durable receipt"));
        let mut migrator = sqlx::migrate!("../../migrations");
        migrator.dangerous_set_table_name("public._sqlx_migrations");
        migrator.run(store.pool()).await.unwrap();
        let (base, server) = server("503 Service Unavailable", "private upstream diagnostic").await;
        let mut ci = ci();
        ci.base = base;
        let state = Arc::new(
            ReleaseMutationState::new(
                control_persistence::api_platform::PlatformOverviewStore::new(store.clone()),
                control_persistence::api_platform::PlatformMutationStore::new(
                    store.clone(),
                    store.worker_tenant_scope(),
                ),
                Arc::new(crate::trace_context::current_trace_context),
            )
            .with_ci(Some(ci)),
        );
        let scope = PlatformAuthority::from_current_roles(
            crate::authentication::Principal {
                user_id: Uuid::new_v4(),
                issuer: "test".into(),
                subject: "test".into(),
                email: "test@example.invalid".into(),
                recent_strong_authentication: true,
            },
            crate::authentication::PlatformPermission::OperateFleet,
        );
        let id = Uuid::new_v4();
        let mut headers = HeaderMap::new();
        headers.insert("idempotency-key", id.to_string().parse().unwrap());
        let (_, Json(first)) = dispatch(
            Extension(state.clone()),
            Extension(scope.clone()),
            headers.clone(),
            Json(BuildRequest { request_id: id }),
        )
        .await
        .unwrap_or_else(|_| panic!("dispatch should return durable receipt"));
        assert_eq!(first["status"], "uncertain");
        server.await.unwrap();
        // The listener is now gone. Replaying must read the durable receipt without contacting it.
        let (_, Json(replayed)) = dispatch(
            Extension(state.clone()),
            Extension(scope.clone()),
            headers.clone(),
            Json(BuildRequest { request_id: id }),
        )
        .await
        .unwrap_or_else(|_| panic!("dispatch should return durable receipt"));
        assert_eq!(replayed, first);
        assert!(
            dispatch(
                Extension(state.clone()),
                Extension(scope.clone()),
                headers.clone(),
                Json(BuildRequest {
                    request_id: Uuid::new_v4()
                })
            )
            .await
            .is_err()
        );
        headers.insert(
            "idempotency-key",
            Uuid::new_v4().to_string().parse().unwrap(),
        );
        assert!(
            dispatch(
                Extension(state),
                Extension(scope),
                headers,
                Json(BuildRequest { request_id: id })
            )
            .await
            .is_err()
        );
    }
}
