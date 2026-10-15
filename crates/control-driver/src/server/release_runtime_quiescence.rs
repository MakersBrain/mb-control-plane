//! Stops the exact prior shared runtime before any fleet database is backed up.
use super::*;
use async_trait::async_trait;
use control_persistence::driver_release_operation::ActiveReleaseRuntimeIdentity;

#[async_trait]
trait RuntimeStopPort {
    async fn inspect(&self) -> Result<Value, DriverError>;
    async fn disable_restart(&self, object_id: &str) -> Result<(), DriverError>;
    async fn stop(&self, object_id: &str) -> Result<(), DriverError>;
}

fn validate_identity(
    observed: &Value,
    identity: &ActiveReleaseRuntimeIdentity,
    workspace: &str,
) -> Result<String, DriverError> {
    for (pointer, expected) in [
        ("/Config/Labels/mb.kind", "odoo-release-runtime"),
        ("/Config/Labels/mb.workspace", workspace),
        (
            "/Config/Labels/mb.image-digest",
            identity.deployment_ref.as_str(),
        ),
        (
            "/Config/Labels/mb.config-digest",
            identity.config_digest.as_str(),
        ),
        ("/Config/Image", identity.deployment_ref.as_str()),
    ] {
        if observed.pointer(pointer).and_then(Value::as_str) != Some(expected) {
            return Err(DriverError::internal(
                "prior release runtime identity mismatch",
            ));
        }
    }
    observed
        .get("Id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| DriverError::internal("prior release runtime object identity missing"))
}

async fn stop_exact(
    port: &impl RuntimeStopPort,
    identity: &ActiveReleaseRuntimeIdentity,
    workspace: &str,
) -> Result<(), DriverError> {
    let before = port.inspect().await?;
    let object_id = validate_identity(&before, identity, workspace)?;
    port.disable_restart(&object_id).await?;
    // Observe again before stop: a name alone cannot authorize a replacement object.
    let before_stop = port.inspect().await?;
    if validate_identity(&before_stop, identity, workspace)? != object_id {
        return Err(DriverError::internal(
            "prior release runtime was replaced before stop",
        ));
    }
    port.stop(&object_id).await?;
    let after = port.inspect().await?;
    if validate_identity(&after, identity, workspace)? != object_id
        || after.pointer("/State/Running").and_then(Value::as_bool) != Some(false)
        || after.pointer("/State/Restarting").and_then(Value::as_bool) == Some(true)
    {
        return Err(DriverError::internal(
            "prior release runtime did not remain stopped",
        ));
    }
    Ok(())
}

struct LiveStop<'a> {
    state: &'a DriverState,
    slot: &'a str,
    container: String,
}

#[async_trait]
impl RuntimeStopPort for LiveStop<'_> {
    async fn inspect(&self) -> Result<Value, DriverError> {
        docker_inspect_container(self.state, &self.container).await
    }
    async fn disable_restart(&self, object_id: &str) -> Result<(), DriverError> {
        match &self.state.backend {
            RuntimeBackend::Docker => {
                docker_ensure_restart_policy(self.state, object_id, DockerRestartPolicy::No)
                    .await
                    .map(|_| ())
            }
            RuntimeBackend::Quadlet(backend) => {
                backend.set_odoo_boot_selected(self.slot, false).await
            }
        }
    }
    async fn stop(&self, object_id: &str) -> Result<(), DriverError> {
        let observed = self.inspect().await?;
        if observed.pointer("/State/Running").and_then(Value::as_bool) == Some(true) {
            let target = match &self.state.backend {
                RuntimeBackend::Docker => object_id,
                RuntimeBackend::Quadlet(_) => self.container.as_str(),
            };
            docker_stop_container(self.state, target).await?;
        }
        if matches!(self.state.backend, RuntimeBackend::Docker) {
            let observed = self.inspect().await?;
            if observed
                .pointer("/HostConfig/RestartPolicy/Name")
                .and_then(Value::as_str)
                != Some("no")
            {
                return Err(DriverError::internal(
                    "prior release runtime restart policy remains enabled",
                ));
            }
        }
        Ok(())
    }
}

/// Call only after the entire frozen fleet has observed maintenance routes.
/// Re-read durable authority immediately before stopping, including on replay.
pub(super) async fn quiesce_prior_runtime(
    state: &DriverState,
    lease: &ReleaseDriverLease,
    expected: &ActiveReleaseRuntimeIdentity,
) -> Result<(), DriverError> {
    let current = control_persistence::driver_release_operation::active_runtime_identity(
        &state.persistence.store,
        &lease.authority,
    )
    .await
    .map_err(DriverError::internal)?;
    if current.as_ref() != Some(expected) {
        return Err(DriverError::internal(
            "prior release runtime authority changed",
        ));
    }
    let port = LiveStop {
        state,
        slot: &expected.slot,
        container: state
            .config
            .docker_resource(format!("odoo-{}", expected.slot)),
    };
    stop_exact(&port, expected, &state.config.workspace_namespace).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake {
        observations: Mutex<std::collections::VecDeque<Value>>,
        calls: Mutex<Vec<&'static str>>,
    }
    #[async_trait]
    impl RuntimeStopPort for Fake {
        async fn inspect(&self) -> Result<Value, DriverError> {
            self.calls.lock().unwrap().push("inspect");
            Ok(self.observations.lock().unwrap().pop_front().unwrap())
        }
        async fn disable_restart(&self, _object_id: &str) -> Result<(), DriverError> {
            self.calls.lock().unwrap().push("disable");
            Ok(())
        }
        async fn stop(&self, _object_id: &str) -> Result<(), DriverError> {
            self.calls.lock().unwrap().push("stop");
            Ok(())
        }
    }
    fn identity() -> ActiveReleaseRuntimeIdentity {
        ActiveReleaseRuntimeIdentity {
            slot: "blue".into(),
            release_id: "prior".into(),
            deployment_ref: "image@sha256:abc".into(),
            config_digest: "config".into(),
        }
    }
    fn observed(id: &str, running: bool) -> Value {
        json!({"Id":id,"Config":{"Image":"image@sha256:abc","Labels":{
            "mb.kind":"odoo-release-runtime","mb.workspace":"dev1",
            "mb.image-digest":"image@sha256:abc","mb.config-digest":"config"}},
            "State":{"Running":running,"Restarting":false}})
    }
    fn fake(rows: Vec<Value>) -> Fake {
        Fake {
            observations: Mutex::new(rows.into()),
            calls: Mutex::new(vec![]),
        }
    }
    #[tokio::test]
    async fn disables_restart_then_stops_and_observes_same_runtime() {
        let port = fake(vec![
            observed("old", true),
            observed("old", true),
            observed("old", false),
        ]);
        stop_exact(&port, &identity(), "dev1").await.unwrap();
        assert_eq!(
            *port.calls.lock().unwrap(),
            vec!["inspect", "disable", "inspect", "stop", "inspect"]
        );
    }
    #[tokio::test]
    async fn rejects_wrong_runtime_before_any_effect() {
        let port = fake(vec![observed("old", true)]);
        assert!(stop_exact(&port, &identity(), "other").await.is_err());
        assert_eq!(*port.calls.lock().unwrap(), vec!["inspect"]);
    }
    #[tokio::test]
    async fn refuses_to_stop_replacement_object() {
        let port = fake(vec![observed("old", true), observed("replacement", true)]);
        assert!(stop_exact(&port, &identity(), "dev1").await.is_err());
        assert!(!port.calls.lock().unwrap().contains(&"stop"));
    }
    #[tokio::test]
    async fn running_or_replaced_runtime_is_not_quiescence() {
        for after in [observed("old", true), observed("new", false)] {
            let port = fake(vec![observed("old", true), observed("old", true), after]);
            assert!(stop_exact(&port, &identity(), "dev1").await.is_err());
        }
    }
}
