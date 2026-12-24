use super::*;
use futures_util::StreamExt as _;

// Docker Engine calls may use a Unix socket and are local runtime-control
// protocol messages rather than service-to-service HTTP. They deliberately do
// not receive W3C headers; operation IDs already correlate runtime mutations.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DockerRestartPolicy {
    No,
    UnlessStopped,
}

impl DockerRestartPolicy {
    fn name(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::UnlessStopped => "unless-stopped",
        }
    }
}

fn apply_restart_policy(body: &mut Value, policy: DockerRestartPolicy) -> Result<(), DriverError> {
    let host = body
        .as_object_mut()
        .ok_or_else(|| DriverError::internal("Docker container body must be an object"))?
        .entry("HostConfig")
        .or_insert_with(|| json!({}));
    host.as_object_mut()
        .ok_or_else(|| DriverError::internal("Docker HostConfig must be an object"))?
        .insert(
            "RestartPolicy".to_owned(),
            json!({"Name":policy.name(),"MaximumRetryCount":0}),
        );
    Ok(())
}

pub(super) async fn docker_exec(
    state: &DriverState,
    container: &str,
    command: &[&str],
) -> Result<(), DriverError> {
    let response = state
        .transport
        .runtime
        .client
        .post(
            state
                .transport
                .runtime
                .endpoint(&format!("/containers/{container}/exec")),
        )
        .json(&json!({"AttachStdout":false,"AttachStderr":false,"Cmd":command}))
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() {
        return Err(DriverError::internal(format!(
            "Docker exec create returned {}",
            response.status()
        )));
    }
    let id = response
        .json::<Value>()
        .await
        .map_err(DriverError::internal)?
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| DriverError::internal("Docker exec id missing"))?
        .to_owned();
    let response = state
        .transport
        .runtime
        .client
        .post(
            state
                .transport
                .runtime
                .endpoint(&format!("/exec/{id}/start")),
        )
        .json(&json!({"Detach":true,"Tty":false}))
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() {
        return Err(DriverError::internal(format!(
            "Docker exec start returned {}",
            response.status()
        )));
    }
    for _ in 0..50 {
        let value = state
            .transport
            .runtime
            .client
            .get(
                state
                    .transport
                    .runtime
                    .endpoint(&format!("/exec/{id}/json")),
            )
            .send()
            .await
            .map_err(DriverError::internal)?
            .json::<Value>()
            .await
            .map_err(DriverError::internal)?;
        if value.get("Running").and_then(Value::as_bool) == Some(false) {
            return match value.get("ExitCode").and_then(Value::as_i64) {
                Some(0) => Ok(()),
                Some(code) => Err(DriverError::internal(format!(
                    "container command exited with {code}"
                ))),
                None => Err(DriverError::internal("Docker exec exit code missing")),
            };
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(DriverError::internal("Docker exec timeout"))
}

pub(super) async fn docker_container_exists(
    state: &DriverState,
    name: &str,
) -> Result<bool, DriverError> {
    let response = state
        .transport
        .runtime
        .client
        .get(
            state
                .transport
                .runtime
                .endpoint(&format!("/containers/{name}/json")),
        )
        .send()
        .await
        .map_err(DriverError::internal)?;
    match response.status() {
        StatusCode::OK => Ok(true),
        StatusCode::NOT_FOUND => Ok(false),
        status => Err(DriverError::internal(format!(
            "Docker inspect returned {status}"
        ))),
    }
}

pub(super) async fn docker_pull_image(
    state: &DriverState,
    reference: &str,
) -> Result<(), DriverError> {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("fromImage", reference)
        .finish();
    let response = state
        .transport
        .runtime
        .client
        .post(
            state
                .transport
                .runtime
                .endpoint(&format!("/images/create?{query}")),
        )
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() {
        return Err(DriverError::internal(format!(
            "image pull returned {}",
            response.status()
        )));
    }
    // Docker can report a failed pull inside a successful HTTP response. Bound
    // the stream while reading and validate every progress object before an
    // existing local image can be mistaken for a successful new pull.
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(DriverError::internal)?;
        if chunk.len() > MAX_PULL_PROGRESS_BYTES.saturating_sub(bytes.len()) {
            return Err(DriverError::internal(
                "image pull response exceeded its bound",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    validate_pull_progress(&bytes)
}

const MAX_PULL_PROGRESS_BYTES: usize = 8 * 1024 * 1024;

fn validate_pull_progress(bytes: &[u8]) -> Result<(), DriverError> {
    if bytes.is_empty() || bytes.len() > MAX_PULL_PROGRESS_BYTES {
        return Err(DriverError::internal(
            "image pull progress is empty or oversized",
        ));
    }
    let mut observed = false;
    for event in serde_json::Deserializer::from_slice(bytes).into_iter::<Value>() {
        let event = event.map_err(|_| DriverError::internal("image pull progress is malformed"))?;
        let object = event
            .as_object()
            .ok_or_else(|| DriverError::internal("image pull progress is not an object"))?;
        if object.get("error").is_some_and(|value| !value.is_null())
            || object
                .get("errorDetail")
                .is_some_and(|value| !value.is_null())
        {
            // Registry error messages may contain sensitive URLs or upstream
            // details, so never include their body in the driver response.
            return Err(DriverError::internal(
                "image pull failed in the engine progress stream",
            ));
        }
        observed = true;
    }
    if !observed {
        return Err(DriverError::internal("image pull progress is empty"));
    }
    Ok(())
}

pub(super) async fn docker_inspect_image(
    state: &DriverState,
    reference: &str,
) -> Result<Value, DriverError> {
    let encoded: String = url::form_urlencoded::byte_serialize(reference.as_bytes()).collect();
    let response = state
        .transport
        .runtime
        .client
        .get(
            state
                .transport
                .runtime
                .endpoint(&format!("/images/{encoded}/json")),
        )
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() {
        return Err(DriverError::internal(format!(
            "image inspect returned {}",
            response.status()
        )));
    }
    response.json().await.map_err(DriverError::internal)
}

pub(super) async fn docker_inspect_container(
    state: &DriverState,
    name: &str,
) -> Result<Value, DriverError> {
    let response = state
        .transport
        .runtime
        .client
        .get(
            state
                .transport
                .runtime
                .endpoint(&format!("/containers/{name}/json")),
        )
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() {
        return Err(DriverError::internal(format!(
            "Docker inspect returned {}",
            response.status()
        )));
    }
    response.json().await.map_err(DriverError::internal)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OptionalInspectResponse {
    Present,
    Absent,
}

fn classify_optional_inspect_status(
    status: StatusCode,
) -> Result<OptionalInspectResponse, DriverError> {
    match status {
        StatusCode::OK => Ok(OptionalInspectResponse::Present),
        StatusCode::NOT_FOUND => Ok(OptionalInspectResponse::Absent),
        _ => Err(DriverError::internal(format!(
            "Docker inspect returned {status}"
        ))),
    }
}

/// Inspect one Docker executor, treating an authoritative 404 as absence.
pub(super) async fn docker_inspect_optional_container(
    state: &DriverState,
    name: &str,
) -> Result<Option<Value>, DriverError> {
    let response = state
        .transport
        .runtime
        .client
        .get(
            state
                .transport
                .runtime
                .endpoint(&format!("/containers/{name}/json")),
        )
        .send()
        .await
        .map_err(DriverError::internal)?;
    match classify_optional_inspect_status(response.status())? {
        OptionalInspectResponse::Present => response
            .json()
            .await
            .map(Some)
            .map_err(DriverError::internal),
        OptionalInspectResponse::Absent => Ok(None),
    }
}

pub(super) async fn docker_create_container(
    state: &DriverState,
    name: &str,
    restart_policy: DockerRestartPolicy,
    mut body: Value,
) -> Result<(), DriverError> {
    apply_restart_policy(&mut body, restart_policy)?;
    let labels = body
        .as_object_mut()
        .ok_or_else(|| DriverError::internal("Docker container body must be an object"))?
        .entry("Labels")
        .or_insert_with(|| json!({}));
    labels
        .as_object_mut()
        .ok_or_else(|| DriverError::internal("Docker container labels must be an object"))?
        .insert(
            "mb.workspace".to_owned(),
            json!(state.config.workspace_namespace),
        );
    let response = state
        .transport
        .runtime
        .client
        .post(
            state
                .transport
                .runtime
                .endpoint(&format!("/containers/create?name={name}")),
        )
        .json(&body)
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() {
        let status = response.status();
        let detail = response.text().await.unwrap_or_default();
        return Err(DriverError::internal(format!(
            "Docker create returned {status}: {detail}"
        )));
    }
    Ok(())
}

pub(super) async fn docker_update_restart_policy(
    state: &DriverState,
    name: &str,
    restart_policy: DockerRestartPolicy,
) -> Result<(), DriverError> {
    let response = state
        .transport
        .runtime
        .client
        .post(
            state
                .transport
                .runtime
                .endpoint(&format!("/containers/{name}/update")),
        )
        .json(&json!({
            "RestartPolicy": {
                "Name": restart_policy.name(),
                "MaximumRetryCount": 0
            }
        }))
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() {
        return Err(DriverError::internal(format!(
            "Docker restart-policy update returned {}",
            response.status()
        )));
    }
    Ok(())
}

pub(super) async fn docker_ensure_restart_policy(
    state: &DriverState,
    name: &str,
    restart_policy: DockerRestartPolicy,
) -> Result<bool, DriverError> {
    let inspect = docker_inspect_container(state, name).await?;
    if observed_restart_policy(&inspect) == Some(restart_policy.name()) {
        return Ok(false);
    }
    docker_update_restart_policy(state, name, restart_policy).await?;
    let observed = docker_inspect_container(state, name).await?;
    if observed_restart_policy(&observed) != Some(restart_policy.name()) {
        return Err(DriverError::internal(
            "Docker restart-policy postcondition did not converge",
        ));
    }
    Ok(true)
}

pub(super) fn observed_restart_policy(inspect: &Value) -> Option<&str> {
    inspect
        .pointer("/HostConfig/RestartPolicy/Name")
        .and_then(Value::as_str)
}

pub(super) async fn docker_start_container(
    state: &DriverState,
    name: &str,
) -> Result<(), DriverError> {
    let response = state
        .transport
        .runtime
        .client
        .post(
            state
                .transport
                .runtime
                .endpoint(&format!("/containers/{name}/start")),
        )
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() && response.status() != StatusCode::NOT_MODIFIED {
        return Err(DriverError::internal(format!(
            "Docker start returned {}",
            response.status()
        )));
    }
    Ok(())
}

pub(super) async fn docker_stop_container(
    state: &DriverState,
    name: &str,
) -> Result<(), DriverError> {
    let response = state
        .transport
        .runtime
        .client
        .post(
            state
                .transport
                .runtime
                .endpoint(&format!("/containers/{name}/stop?t=30")),
        )
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() && response.status() != StatusCode::NOT_MODIFIED {
        return Err(DriverError::internal(format!(
            "Docker stop returned {}",
            response.status()
        )));
    }
    Ok(())
}

pub(super) async fn docker_signal_container(
    state: &DriverState,
    name: &str,
    signal: &str,
) -> Result<(), DriverError> {
    let response = state
        .transport
        .runtime
        .client
        .post(
            state
                .transport
                .runtime
                .endpoint(&format!("/containers/{name}/kill?signal={signal}")),
        )
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() {
        return Err(DriverError::internal(format!(
            "Docker signal returned {}",
            response.status()
        )));
    }
    Ok(())
}

pub(super) async fn docker_wait_container(
    state: &DriverState,
    name: &str,
) -> Result<i64, DriverError> {
    wait_executor(
        || docker_inspect_container(state, name),
        Duration::from_secs(6 * 60 * 60),
    )
    .await
}

async fn wait_executor<F, Fut>(mut inspect: F, timeout: Duration) -> Result<i64, DriverError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Value, DriverError>>,
{
    // Inspect requests are short. The executor deadline is independent of the
    // runtime client's request timeout; failed observation never authorizes kill.
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let observed = inspect().await?;
        match observed.pointer("/State/Status").and_then(Value::as_str) {
            Some("exited") => {
                return observed
                    .pointer("/State/ExitCode")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| DriverError::internal("executor exit code missing"));
            }
            Some("running" | "created" | "restarting") => {}
            _ => return Err(DriverError::internal("executor state is unknown")),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(DriverError::internal(
                "executor deadline exceeded; reconciliation required",
            ));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Reads the last lines a container wrote. The Engine's stream framing is left
/// in place: callers search the text and never show it.
pub(super) async fn docker_log_tail(
    state: &DriverState,
    name: &str,
) -> Result<String, DriverError> {
    let path = format!("/containers/{name}/logs?stdout=1&stderr=1&tail=40");
    let response = state
        .transport
        .runtime
        .client
        .get(state.transport.runtime.endpoint(&path))
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() {
        return Err(DriverError::internal(format!(
            "Docker logs returned {}",
            response.status()
        )));
    }
    let bytes = response.bytes().await.map_err(DriverError::internal)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(super) async fn docker_delete_container(
    state: &DriverState,
    name: &str,
) -> Result<(), DriverError> {
    let response = state
        .transport
        .runtime
        .client
        .delete(
            state
                .transport
                .runtime
                .endpoint(&format!("/containers/{name}?force=true")),
        )
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() && response.status() != StatusCode::NOT_FOUND {
        return Err(DriverError::internal(format!(
            "Docker delete returned {}",
            response.status()
        )));
    }
    Ok(())
}

pub(super) async fn docker_create_volume(
    state: &DriverState,
    name: &str,
) -> Result<(), DriverError> {
    let response = state
        .transport.runtime
        .client
        .post(state.transport.runtime.endpoint("/volumes/create"))
        .json(&json!({"Name":name,"Labels":{"mb.kind":"paperless-volume","mb.workspace":state.config.workspace_namespace}}))
        .send()
        .await
        .map_err(DriverError::internal)?;
    if !response.status().is_success() {
        return Err(DriverError::internal(format!(
            "Docker volume create returned {}",
            response.status()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn executor_can_run_past_http_timeout_and_preserves_its_exit_status() {
        let started = tokio::time::Instant::now();
        let status = wait_executor(
            || async {
                Ok(if started.elapsed() >= Duration::from_secs(600) {
                    json!({"State":{"Status":"exited","ExitCode":23}})
                } else {
                    json!({"State":{"Status":"running"}})
                })
            },
            Duration::from_secs(601),
        )
        .await
        .unwrap();
        assert_eq!(status, 23);
        assert_eq!(started.elapsed(), Duration::from_secs(600));
    }

    #[tokio::test(start_paused = true)]
    async fn executor_observation_failure_or_deadline_is_not_success() {
        assert!(
            wait_executor(
                || async { Err(DriverError::internal("lost observation")) },
                Duration::from_secs(5)
            )
            .await
            .is_err()
        );
        assert!(
            wait_executor(
                || async { Ok(json!({"State":{"Status":"running"}})) },
                Duration::from_secs(5)
            )
            .await
            .is_err()
        );
        assert!(
            wait_executor(
                || async { Ok(json!({"State":{"Status":"exited"}})) },
                Duration::from_secs(5)
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn pull_progress_rejects_http_success_with_engine_error() {
        assert!(
            validate_pull_progress(
                b"{\"status\":\"Pulling\"}\n{\"status\":\"Image is up to date\"}\n"
            )
            .is_ok()
        );
        for stream in [
            b"{\"status\":\"Pulling\"}\n{\"error\":\"registry denied\"}".as_slice(),
            b"{\"errorDetail\":{\"message\":\"registry denied\"}}".as_slice(),
            b"{\"status\":\"Pulling\"}\n{".as_slice(),
            b"[]".as_slice(),
            b"\n\t".as_slice(),
        ] {
            assert!(validate_pull_progress(stream).is_err());
        }
    }

    #[test]
    fn pull_progress_is_bounded_and_error_details_are_not_returned() {
        assert!(validate_pull_progress(&vec![b' '; MAX_PULL_PROGRESS_BYTES + 1]).is_err());
        let error = validate_pull_progress(b"{\"error\":\"secret-token\"}").unwrap_err();
        assert!(!format!("{error:?}").contains("secret-token"));
    }

    #[test]
    fn docker_runtime_uses_the_supported_engine_api() {
        let runtime = crate::application::DriverRuntimeClient {
            client: reqwest::Client::new(),
        };
        assert_eq!(runtime.endpoint("/info"), "http://localhost/v1.45/info");
    }

    #[test]
    fn optional_executor_inspect_is_absent_only_on_not_found() {
        assert_eq!(
            classify_optional_inspect_status(StatusCode::OK).unwrap(),
            OptionalInspectResponse::Present
        );
        assert_eq!(
            classify_optional_inspect_status(StatusCode::NOT_FOUND).unwrap(),
            OptionalInspectResponse::Absent
        );
        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            assert!(classify_optional_inspect_status(status).is_err());
        }
    }

    #[test]
    fn every_create_request_gets_an_explicit_closed_restart_policy() {
        let mut persistent = json!({"Image":"paperless","HostConfig":{"ReadonlyRootfs":true}});
        apply_restart_policy(&mut persistent, DockerRestartPolicy::UnlessStopped).unwrap();
        assert_eq!(
            persistent.pointer("/HostConfig/RestartPolicy/Name"),
            Some(&json!("unless-stopped"))
        );
        assert_eq!(
            persistent.pointer("/HostConfig/RestartPolicy/MaximumRetryCount"),
            Some(&json!(0))
        );

        let mut job = json!({"Image":"helper"});
        apply_restart_policy(&mut job, DockerRestartPolicy::No).unwrap();
        assert_eq!(
            job.pointer("/HostConfig/RestartPolicy/Name"),
            Some(&json!("no"))
        );
    }
}
