//! Compatibility facade for driver-owned executor-quiescence semantics.

use async_trait::async_trait;
use control_driver::executor_quiescence::{ExecutorObservationError, ExecutorObservationPort};
use control_persistence::driver_executor_quiescence::{
    active_driver_count, release_executor_count,
};

use super::*;

pub(crate) use control_driver::executor_quiescence::{
    ExecutorState, ReleaseExecutorIdentity, driver_postgres_application_name,
    observe_runtime_object,
};

impl From<ExecutorObservationError> for DriverError {
    fn from(error: ExecutorObservationError) -> Self {
        Self::internal(error)
    }
}

struct LiveExecutorObservation<'a> {
    state: &'a DriverState,
}

#[async_trait]
impl ExecutorObservationPort for LiveExecutorObservation<'_> {
    async fn runtime_object(
        &self,
        container: &str,
    ) -> Result<Option<Value>, ExecutorObservationError> {
        validate_name(container).map_err(|_| ExecutorObservationError::ObservationFailed)?;
        match &self.state.backend {
            RuntimeBackend::Docker => {
                let response = self
                    .state
                    .runtime
                    .client
                    .get(
                        self.state
                            .runtime
                            .endpoint(&format!("/containers/{container}/json")),
                    )
                    .send()
                    .await
                    .map_err(|_| ExecutorObservationError::ObservationFailed)?;
                match response.status() {
                    StatusCode::OK => response
                        .json()
                        .await
                        .map(Some)
                        .map_err(|_| ExecutorObservationError::ObservationFailed),
                    StatusCode::NOT_FOUND => Ok(None),
                    _ => Err(ExecutorObservationError::ObservationFailed),
                }
            }
            RuntimeBackend::Quadlet(backend) => backend
                .inspect_job(container)
                .await
                .map_err(|_| ExecutorObservationError::ObservationFailed),
        }
    }

    async fn release_executor_active(
        &self,
        application_name: &str,
    ) -> Result<bool, ExecutorObservationError> {
        release_executor_count(&self.state.postgres, application_name)
            .await
            .map(|count| count != 0)
            .map_err(|_| ExecutorObservationError::ObservationFailed)
    }

    async fn driver_executor_active(
        &self,
        application_name: &str,
    ) -> Result<bool, ExecutorObservationError> {
        active_driver_count(&self.state.postgres, application_name)
            .await
            .map(|count| count != 0)
            .map_err(|_| ExecutorObservationError::ObservationFailed)
    }
}

pub(super) async fn observe_runtime_executor(
    state: &DriverState,
    container: &str,
    identity: &ReleaseExecutorIdentity,
) -> Result<ExecutorState, DriverError> {
    let inspect = LiveExecutorObservation { state }
        .runtime_object(container)
        .await
        .map_err(DriverError::internal)?;
    Ok(observe_runtime_object(identity, inspect.as_ref()))
}

pub(super) async fn observe_postgres_executor(
    state: &DriverState,
    identity: &ReleaseExecutorIdentity,
) -> Result<ExecutorState, DriverError> {
    LiveExecutorObservation { state }
        .release_executor_active(&identity.postgres_application_name())
        .await
        .map(|active| {
            if active {
                ExecutorState::Active
            } else {
                ExecutorState::Quiescent
            }
        })
        .map_err(DriverError::internal)
}

pub(super) async fn observe_postgres_driver(
    state: &DriverState,
    original_instance_id: Uuid,
) -> Result<ExecutorState, DriverError> {
    LiveExecutorObservation { state }
        .driver_executor_active(&driver_postgres_application_name(original_instance_id))
        .await
        .map(|active| {
            if active {
                ExecutorState::Active
            } else {
                ExecutorState::Quiescent
            }
        })
        .map_err(DriverError::internal)
}

#[allow(dead_code)] // consumed by the next fleet-reconciliation admission slice
pub(super) async fn observe_release_executor_quiescence(
    state: &DriverState,
    container: &str,
    identity: &ReleaseExecutorIdentity,
    original_instance_id: Uuid,
) -> Result<ExecutorState, DriverError> {
    control_driver::executor_quiescence::observe_release_executor_quiescence(
        &LiveExecutorObservation { state },
        container,
        identity,
        original_instance_id,
    )
    .await
    .map_err(DriverError::internal)
}
