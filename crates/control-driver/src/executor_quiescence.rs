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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExecutorState {
    Active,
    Quiescent,
    Ambiguous,
}

/// Result of the ordered fleet-wide quiescence proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseExecutorFleetState {
    /// The original deployment-driver process still owns non-idle SQL work.
    OriginalDriverActive,
    /// A release executor is active or cannot be identified authoritatively.
    ReleaseExecutorNotQuiescent,
    /// The original driver and every release executor are quiescent.
    Quiescent,
}

fn observe_runtime_object(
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

/// One runtime executor that must be proven quiescent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseExecutorObservationTarget {
    container: String,
    adoption_id: Uuid,
}

impl ReleaseExecutorObservationTarget {
    /// Binds a runtime object name to its tenant-adoption identity.
    #[must_use]
    pub fn new(container: String, adoption_id: Uuid) -> Self {
        Self {
            container,
            adoption_id,
        }
    }

    fn container(&self) -> &str {
        &self.container
    }

    fn adoption_id(&self) -> Uuid {
        self.adoption_id
    }
}

/// Runtime transport needed to inspect release executor objects.
#[async_trait]
pub trait ExecutorRuntimeObservationPort: Send + Sync {
    /// Loads the exact runtime object, or `None` after authoritative not-found.
    async fn runtime_object(
        &self,
        container: &str,
    ) -> Result<Option<Value>, ExecutorObservationError>;
}

#[async_trait]
trait ExecutorObservationEffects: Send + Sync {
    async fn runtime_object(
        &self,
        container: &str,
    ) -> Result<Option<Value>, ExecutorObservationError>;

    async fn release_executor_active(
        &self,
        application_name: &str,
    ) -> Result<bool, ExecutorObservationError>;

    async fn driver_executor_active(
        &self,
        application_name: &str,
    ) -> Result<bool, ExecutorObservationError>;
}

struct LiveExecutorObservation<'a, P> {
    runtime: &'a P,
    postgres: &'a control_persistence::Store,
}

#[async_trait]
impl<P: ExecutorRuntimeObservationPort> ExecutorObservationEffects
    for LiveExecutorObservation<'_, P>
{
    async fn runtime_object(
        &self,
        container: &str,
    ) -> Result<Option<Value>, ExecutorObservationError> {
        self.runtime.runtime_object(container).await
    }

    async fn release_executor_active(
        &self,
        application_name: &str,
    ) -> Result<bool, ExecutorObservationError> {
        control_persistence::driver_executor_quiescence::release_executor_count(
            self.postgres.pool(),
            application_name,
        )
        .await
        .map(|count| count != 0)
        .map_err(|_| ExecutorObservationError::ObservationFailed)
    }

    async fn driver_executor_active(
        &self,
        application_name: &str,
    ) -> Result<bool, ExecutorObservationError> {
        control_persistence::driver_executor_quiescence::active_driver_count(
            self.postgres.pool(),
            application_name,
        )
        .await
        .map(|count| count != 0)
        .map_err(|_| ExecutorObservationError::ObservationFailed)
    }
}

/// Proves the original driver and every release executor quiescent in strict order.
///
/// The original driver's non-idle PostgreSQL sessions are checked first. Each
/// release executor is then checked at the runtime before its exact PostgreSQL
/// identity. Any active, ambiguous, or failed observation prevents all later
/// observations.
pub async fn observe_release_executor_fleet_quiescence<P: ExecutorRuntimeObservationPort>(
    runtime: &P,
    postgres: &control_persistence::Store,
    fleet_run_id: Uuid,
    driver_operation_id: Uuid,
    original_fence_token: i64,
    original_instance_id: Uuid,
    targets: &[ReleaseExecutorObservationTarget],
) -> Result<ReleaseExecutorFleetState, ExecutorObservationError> {
    observe_release_executor_fleet(
        &LiveExecutorObservation { runtime, postgres },
        fleet_run_id,
        driver_operation_id,
        original_fence_token,
        original_instance_id,
        targets,
    )
    .await
}

async fn observe_release_executor_fleet<P: ExecutorObservationEffects>(
    effects: &P,
    fleet_run_id: Uuid,
    driver_operation_id: Uuid,
    original_fence_token: i64,
    original_instance_id: Uuid,
    targets: &[ReleaseExecutorObservationTarget],
) -> Result<ReleaseExecutorFleetState, ExecutorObservationError> {
    if original_instance_id.is_nil() {
        return Err(ExecutorObservationError::InvalidIdentity);
    }
    if effects
        .driver_executor_active(&driver_postgres_application_name(original_instance_id))
        .await?
    {
        return Ok(ReleaseExecutorFleetState::OriginalDriverActive);
    }
    for target in targets {
        let identity = ReleaseExecutorIdentity::new(
            fleet_run_id,
            driver_operation_id,
            original_fence_token,
            target.adoption_id(),
        )?;
        let runtime = observe_runtime_object(
            &identity,
            effects.runtime_object(target.container()).await?.as_ref(),
        );
        if runtime != ExecutorState::Quiescent {
            return Ok(ReleaseExecutorFleetState::ReleaseExecutorNotQuiescent);
        }
        if effects
            .release_executor_active(&identity.postgres_application_name())
            .await?
        {
            return Ok(ReleaseExecutorFleetState::ReleaseExecutorNotQuiescent);
        }
    }
    Ok(ReleaseExecutorFleetState::Quiescent)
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
    fn driver_postgres_name_is_exact_and_bounded() {
        let instance = Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap();
        let name = driver_postgres_application_name(instance);
        assert_eq!(name, "mb-driver-v1-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
        assert!(name.len() <= 63);
    }

    struct RecordingEffects {
        calls: Mutex<Vec<String>>,
        driver_active: bool,
        runtime_objects: Mutex<Vec<Option<Value>>>,
        release_results: Mutex<Vec<Result<bool, ExecutorObservationError>>>,
    }

    #[async_trait]
    impl ExecutorObservationEffects for RecordingEffects {
        async fn runtime_object(
            &self,
            container: &str,
        ) -> Result<Option<Value>, ExecutorObservationError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("runtime:{container}"));
            Ok(self.runtime_objects.lock().unwrap().remove(0))
        }

        async fn release_executor_active(
            &self,
            name: &str,
        ) -> Result<bool, ExecutorObservationError> {
            self.calls.lock().unwrap().push(format!("release:{name}"));
            self.release_results.lock().unwrap().remove(0)
        }

        async fn driver_executor_active(
            &self,
            name: &str,
        ) -> Result<bool, ExecutorObservationError> {
            self.calls.lock().unwrap().push(format!("driver:{name}"));
            Ok(self.driver_active)
        }
    }

    fn target(container: &str, adoption_id: Uuid) -> ReleaseExecutorObservationTarget {
        ReleaseExecutorObservationTarget::new(container.to_owned(), adoption_id)
    }

    #[tokio::test]
    async fn recording_effects_receive_every_exact_identity_in_live_order() {
        let first = identity();
        let second = ReleaseExecutorIdentity::new(
            first.fleet_run_id,
            first.driver_operation_id,
            first.original_fence_token,
            Uuid::parse_str("44444444-4444-4444-8444-444444444444").unwrap(),
        )
        .unwrap();
        let original = Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap();
        let effects = RecordingEffects {
            calls: Mutex::new(Vec::new()),
            driver_active: false,
            runtime_objects: Mutex::new(vec![None, None]),
            release_results: Mutex::new(vec![Ok(false), Ok(false)]),
        };
        let state = observe_release_executor_fleet(
            &effects,
            first.fleet_run_id,
            first.driver_operation_id,
            first.original_fence_token,
            original,
            &[
                target("release-first", first.adoption_id),
                target("release-second", second.adoption_id),
            ],
        )
        .await;
        assert_eq!(state, Ok(ReleaseExecutorFleetState::Quiescent));
        assert_eq!(
            effects.calls.into_inner().unwrap(),
            vec![
                format!("driver:{}", driver_postgres_application_name(original)),
                "runtime:release-first".to_owned(),
                format!("release:{}", first.postgres_application_name()),
                "runtime:release-second".to_owned(),
                format!("release:{}", second.postgres_application_name()),
            ]
        );
    }

    #[tokio::test]
    async fn observation_failure_prevents_later_effects() {
        let effects = RecordingEffects {
            calls: Mutex::new(Vec::new()),
            driver_active: false,
            runtime_objects: Mutex::new(vec![None]),
            release_results: Mutex::new(vec![Err(ExecutorObservationError::ObservationFailed)]),
        };
        let result = observe_release_executor_fleet(
            &effects,
            identity().fleet_run_id,
            identity().driver_operation_id,
            identity().original_fence_token,
            Uuid::new_v4(),
            &[target("release-job", identity().adoption_id)],
        )
        .await;
        assert_eq!(result, Err(ExecutorObservationError::ObservationFailed));
        assert_eq!(effects.calls.into_inner().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn active_driver_and_ambiguous_runtime_stop_before_later_surfaces() {
        let active = RecordingEffects {
            calls: Mutex::new(Vec::new()),
            driver_active: true,
            runtime_objects: Mutex::new(Vec::new()),
            release_results: Mutex::new(Vec::new()),
        };
        assert_eq!(
            observe_release_executor_fleet(
                &active,
                identity().fleet_run_id,
                identity().driver_operation_id,
                identity().original_fence_token,
                Uuid::new_v4(),
                &[target("release-job", identity().adoption_id)],
            )
            .await,
            Ok(ReleaseExecutorFleetState::OriginalDriverActive)
        );
        assert_eq!(active.calls.into_inner().unwrap().len(), 1);

        let ambiguous = RecordingEffects {
            calls: Mutex::new(Vec::new()),
            driver_active: false,
            runtime_objects: Mutex::new(vec![Some(json!({"State":{"Running":false}}))]),
            release_results: Mutex::new(Vec::new()),
        };
        assert_eq!(
            observe_release_executor_fleet(
                &ambiguous,
                identity().fleet_run_id,
                identity().driver_operation_id,
                identity().original_fence_token,
                Uuid::new_v4(),
                &[target("release-job", identity().adoption_id)],
            )
            .await,
            Ok(ReleaseExecutorFleetState::ReleaseExecutorNotQuiescent)
        );
        assert_eq!(ambiguous.calls.into_inner().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn active_release_and_invalid_later_identity_stop_at_the_exact_target() {
        let exact = identity();
        let active = RecordingEffects {
            calls: Mutex::new(Vec::new()),
            driver_active: false,
            runtime_objects: Mutex::new(vec![None]),
            release_results: Mutex::new(vec![Ok(true)]),
        };
        assert_eq!(
            observe_release_executor_fleet(
                &active,
                exact.fleet_run_id,
                exact.driver_operation_id,
                exact.original_fence_token,
                Uuid::new_v4(),
                &[
                    target("release-first", exact.adoption_id),
                    target("release-second", Uuid::new_v4()),
                ],
            )
            .await,
            Ok(ReleaseExecutorFleetState::ReleaseExecutorNotQuiescent)
        );
        assert_eq!(active.calls.into_inner().unwrap().len(), 3);

        let invalid = RecordingEffects {
            calls: Mutex::new(Vec::new()),
            driver_active: false,
            runtime_objects: Mutex::new(vec![None]),
            release_results: Mutex::new(vec![Ok(false)]),
        };
        assert_eq!(
            observe_release_executor_fleet(
                &invalid,
                exact.fleet_run_id,
                exact.driver_operation_id,
                exact.original_fence_token,
                Uuid::new_v4(),
                &[
                    target("release-first", exact.adoption_id),
                    target("release-invalid", Uuid::nil()),
                ],
            )
            .await,
            Err(ExecutorObservationError::InvalidIdentity)
        );
        assert_eq!(invalid.calls.into_inner().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn nil_driver_identity_prevents_every_observation() {
        let effects = RecordingEffects {
            calls: Mutex::new(Vec::new()),
            driver_active: false,
            runtime_objects: Mutex::new(Vec::new()),
            release_results: Mutex::new(Vec::new()),
        };
        let result = observe_release_executor_fleet(
            &effects,
            identity().fleet_run_id,
            identity().driver_operation_id,
            identity().original_fence_token,
            Uuid::nil(),
            &[target("release-job", identity().adoption_id)],
        )
        .await;
        assert_eq!(result, Err(ExecutorObservationError::InvalidIdentity));
        assert!(effects.calls.into_inner().unwrap().is_empty());
    }
}
