//! Exact, read-only observation of an interrupted release executor.

use async_trait::async_trait;
use base64::Engine as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Runtime label containing the fleet-run identity.
pub const FLEET_RUN_LABEL: &str = "mb.fleet-run";
/// Runtime label containing the durable driver-operation identity.
pub const DRIVER_OPERATION_LABEL: &str = "mb.driver-operation";
/// Runtime label containing the original global fence token.
pub const DRIVER_FENCE_LABEL: &str = "mb.driver-fence";
/// Runtime label containing the tenant-adoption identity.
pub const ADOPTION_LABEL: &str = "mb.release-adoption";

/// Errors returned by executor identity construction and observation.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ExecutorObservationError {
    /// The supplied durable identity cannot name one executor attempt.
    #[error("release executor identity is invalid")]
    InvalidIdentity,
    /// A live observation could not be completed authoritatively.
    #[error("release executor observation failed")]
    ObservationFailed,
}

/// Closed durable identity shared by the runtime job and its PostgreSQL sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseExecutorIdentity {
    fleet_run_id: Uuid,
    driver_operation_id: Uuid,
    original_fence_token: i64,
    adoption_id: Uuid,
}

impl ReleaseExecutorIdentity {
    /// Constructs one valid, closed executor identity.
    pub fn new(
        fleet_run_id: Uuid,
        driver_operation_id: Uuid,
        original_fence_token: i64,
        adoption_id: Uuid,
    ) -> Result<Self, ExecutorObservationError> {
        if fleet_run_id.is_nil()
            || driver_operation_id.is_nil()
            || original_fence_token <= 0
            || adoption_id.is_nil()
        {
            return Err(ExecutorObservationError::InvalidIdentity);
        }
        Ok(Self {
            fleet_run_id,
            driver_operation_id,
            original_fence_token,
            adoption_id,
        })
    }

    /// Returns the exact labels attached to the runtime executor object.
    pub fn labels(&self) -> Value {
        json!({
            FLEET_RUN_LABEL: self.fleet_run_id.to_string(),
            DRIVER_OPERATION_LABEL: self.driver_operation_id.to_string(),
            DRIVER_FENCE_LABEL: self.original_fence_token.to_string(),
            ADOPTION_LABEL: self.adoption_id.to_string(),
        })
    }

    /// Returns the bounded PostgreSQL `application_name` for this exact attempt.
    pub fn postgres_application_name(&self) -> String {
        let canonical = format!(
            "v1/{}/{}/{}/{}",
            self.fleet_run_id,
            self.driver_operation_id,
            self.original_fence_token,
            self.adoption_id
        );
        let digest = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(canonical.as_bytes()));
        format!("mb-release-v1-{digest}")
    }

    /// Produces the two representations that release dispatch must persist.
    pub fn binding(&self) -> ReleaseExecutorBinding {
        ReleaseExecutorBinding {
            application_name: self.postgres_application_name(),
            labels: self.labels(),
        }
    }

    fn matches_labels(&self, inspect: &Value) -> bool {
        let labels = inspect.pointer("/Config/Labels").and_then(Value::as_object);
        labels.is_some_and(|labels| {
            labels.get(FLEET_RUN_LABEL).and_then(Value::as_str)
                == Some(self.fleet_run_id.to_string().as_str())
                && labels.get(DRIVER_OPERATION_LABEL).and_then(Value::as_str)
                    == Some(self.driver_operation_id.to_string().as_str())
                && labels.get(DRIVER_FENCE_LABEL).and_then(Value::as_str)
                    == Some(self.original_fence_token.to_string().as_str())
                && labels.get(ADOPTION_LABEL).and_then(Value::as_str)
                    == Some(self.adoption_id.to_string().as_str())
        })
    }
}

/// Runtime labels and PostgreSQL identity derived from one closed identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseExecutorBinding {
    application_name: String,
    labels: Value,
}

impl ReleaseExecutorBinding {
    /// Returns the exact PostgreSQL application name.
    pub fn application_name(&self) -> &str {
        &self.application_name
    }

    /// Returns the Odoo configuration line that persists the database identity.
    pub fn odoo_configuration_line(&self) -> String {
        format!("db_app_name = {}\n", self.application_name)
    }

    /// Returns the process environment entry carrying the same identity.
    pub fn postgres_environment(&self) -> String {
        format!("PGAPPNAME={}", self.application_name)
    }

    /// Returns the exact runtime labels for the same identity.
    pub fn labels(&self) -> &Value {
        &self.labels
    }
}

/// PostgreSQL application name assigned to one deployment-driver process.
pub fn driver_postgres_application_name(instance_id: Uuid) -> String {
    format!("mb-driver-v1-{instance_id}")
}

/// Authoritative state of an exact executor identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutorState {
    /// At least one exact executor is still active.
    Active,
    /// Every observed executor is authoritatively absent or terminal.
    Quiescent,
    /// Observation cannot prove either active or quiescent state.
    Ambiguous,
}

/// Interprets an exact runtime object inspection without performing I/O.
pub fn observe_runtime_object(
    identity: &ReleaseExecutorIdentity,
    inspect: Option<&Value>,
) -> ExecutorState {
    let Some(inspect) = inspect else {
        return ExecutorState::Quiescent;
    };
    if !identity.matches_labels(inspect) {
        return ExecutorState::Ambiguous;
    }
    match inspect.pointer("/State/Running").and_then(Value::as_bool) {
        Some(true) => ExecutorState::Active,
        Some(false) => ExecutorState::Quiescent,
        None => ExecutorState::Ambiguous,
    }
}

/// Combines runtime and database observations conservatively.
pub fn combine_executor_states(states: &[ExecutorState]) -> ExecutorState {
    if states.contains(&ExecutorState::Active) {
        ExecutorState::Active
    } else if states.contains(&ExecutorState::Ambiguous) {
        ExecutorState::Ambiguous
    } else {
        ExecutorState::Quiescent
    }
}

/// Read-only live observations required to prove executor quiescence.
#[async_trait]
pub trait ExecutorObservationPort: Send + Sync {
    /// Loads the exact runtime object, or `None` after authoritative not-found.
    async fn runtime_object(
        &self,
        container: &str,
    ) -> Result<Option<Value>, ExecutorObservationError>;

    /// Reports whether a backend exists for the exact release executor.
    async fn release_executor_active(
        &self,
        application_name: &str,
    ) -> Result<bool, ExecutorObservationError>;

    /// Reports whether the original driver process still owns non-idle SQL work.
    async fn driver_executor_active(
        &self,
        application_name: &str,
    ) -> Result<bool, ExecutorObservationError>;
}

/// Observes every executor surface in order and returns a fail-closed result.
pub async fn observe_release_executor_quiescence<P: ExecutorObservationPort>(
    port: &P,
    container: &str,
    identity: &ReleaseExecutorIdentity,
    original_instance_id: Uuid,
) -> Result<ExecutorState, ExecutorObservationError> {
    if original_instance_id.is_nil() {
        return Err(ExecutorObservationError::InvalidIdentity);
    }
    let runtime = observe_runtime_object(identity, port.runtime_object(container).await?.as_ref());
    let release = if port
        .release_executor_active(&identity.postgres_application_name())
        .await?
    {
        ExecutorState::Active
    } else {
        ExecutorState::Quiescent
    };
    let driver = if port
        .driver_executor_active(&driver_postgres_application_name(original_instance_id))
        .await?
    {
        ExecutorState::Active
    } else {
        ExecutorState::Quiescent
    };
    Ok(combine_executor_states(&[runtime, release, driver]))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    fn identity() -> ReleaseExecutorIdentity {
        ReleaseExecutorIdentity::new(
            Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
            Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
            41,
            Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn identity_rejects_missing_or_unfenced_authority() {
        let valid = identity();
        assert_eq!(
            ReleaseExecutorIdentity::new(
                Uuid::nil(),
                valid.driver_operation_id,
                valid.original_fence_token,
                valid.adoption_id,
            ),
            Err(ExecutorObservationError::InvalidIdentity)
        );
        assert_eq!(
            ReleaseExecutorIdentity::new(
                valid.fleet_run_id,
                valid.driver_operation_id,
                0,
                valid.adoption_id,
            ),
            Err(ExecutorObservationError::InvalidIdentity)
        );
    }

    #[test]
    fn dispatch_binding_uses_one_identity_for_every_surface() {
        let identity = identity();
        let binding = identity.binding();
        let name = identity.postgres_application_name();
        assert_eq!(binding.application_name(), name);
        assert_eq!(
            binding.odoo_configuration_line(),
            format!("db_app_name = {name}\n")
        );
        assert_eq!(binding.postgres_environment(), format!("PGAPPNAME={name}"));
        assert_eq!(binding.labels(), &identity.labels());
    }

    #[test]
    fn postgres_name_is_bounded_and_binds_every_identity_field() {
        let identity = identity();
        let name = identity.postgres_application_name();
        assert_eq!(name.len(), 57);
        for changed in [
            ReleaseExecutorIdentity {
                original_fence_token: 42,
                ..identity.clone()
            },
            ReleaseExecutorIdentity {
                adoption_id: Uuid::new_v4(),
                ..identity.clone()
            },
            ReleaseExecutorIdentity {
                fleet_run_id: Uuid::new_v4(),
                ..identity.clone()
            },
            ReleaseExecutorIdentity {
                driver_operation_id: Uuid::new_v4(),
                ..identity
            },
        ] {
            assert_ne!(name, changed.postgres_application_name());
        }
    }

    #[test]
    fn runtime_identity_is_fail_closed() {
        let identity = identity();
        let running = json!({"Config":{"Labels":identity.labels()},"State":{"Running":true}});
        let mut drifted = running.clone();
        drifted["Config"]["Labels"][DRIVER_FENCE_LABEL] = json!("42");
        assert_eq!(
            observe_runtime_object(&identity, Some(&running)),
            ExecutorState::Active
        );
        assert_eq!(
            observe_runtime_object(&identity, Some(&drifted)),
            ExecutorState::Ambiguous
        );
        assert_eq!(
            observe_runtime_object(&identity, None),
            ExecutorState::Quiescent
        );
    }

    #[test]
    fn combined_state_preserves_active_and_ambiguous_observations() {
        assert_eq!(
            combine_executor_states(&[ExecutorState::Quiescent, ExecutorState::Ambiguous]),
            ExecutorState::Ambiguous
        );
        assert_eq!(
            combine_executor_states(&[ExecutorState::Ambiguous, ExecutorState::Active]),
            ExecutorState::Active
        );
    }

    #[test]
    fn driver_postgres_name_is_exact_and_bounded() {
        let instance = Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap();
        let name = driver_postgres_application_name(instance);
        assert_eq!(name, "mb-driver-v1-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
        assert!(name.len() <= 63);
    }

    struct RecordingPort {
        calls: Mutex<Vec<String>>,
        fail_release: bool,
    }

    #[async_trait]
    impl ExecutorObservationPort for RecordingPort {
        async fn runtime_object(
            &self,
            container: &str,
        ) -> Result<Option<Value>, ExecutorObservationError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("runtime:{container}"));
            Ok(None)
        }

        async fn release_executor_active(
            &self,
            name: &str,
        ) -> Result<bool, ExecutorObservationError> {
            self.calls.lock().unwrap().push(format!("release:{name}"));
            if self.fail_release {
                Err(ExecutorObservationError::ObservationFailed)
            } else {
                Ok(false)
            }
        }

        async fn driver_executor_active(
            &self,
            name: &str,
        ) -> Result<bool, ExecutorObservationError> {
            self.calls.lock().unwrap().push(format!("driver:{name}"));
            Ok(false)
        }
    }

    #[tokio::test]
    async fn recording_port_receives_exact_identities_in_order() {
        let identity = identity();
        let original = Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap();
        let port = RecordingPort {
            calls: Mutex::new(Vec::new()),
            fail_release: false,
        };
        let state =
            observe_release_executor_quiescence(&port, "release-job", &identity, original).await;
        assert_eq!(state, Ok(ExecutorState::Quiescent));
        assert_eq!(
            port.calls.into_inner().unwrap(),
            vec![
                "runtime:release-job".to_owned(),
                format!("release:{}", identity.postgres_application_name()),
                format!("driver:{}", driver_postgres_application_name(original)),
            ]
        );
    }

    #[tokio::test]
    async fn observation_failure_prevents_later_effects() {
        let port = RecordingPort {
            calls: Mutex::new(Vec::new()),
            fail_release: true,
        };
        let result =
            observe_release_executor_quiescence(&port, "release-job", &identity(), Uuid::new_v4())
                .await;
        assert_eq!(result, Err(ExecutorObservationError::ObservationFailed));
        assert_eq!(port.calls.into_inner().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn nil_driver_identity_prevents_every_observation() {
        let port = RecordingPort {
            calls: Mutex::new(Vec::new()),
            fail_release: false,
        };
        let result =
            observe_release_executor_quiescence(&port, "release-job", &identity(), Uuid::nil())
                .await;
        assert_eq!(result, Err(ExecutorObservationError::InvalidIdentity));
        assert!(port.calls.into_inner().unwrap().is_empty());
    }
}
