//! Compatibility facade for observation-only fleet activation reconciliation.

use std::time::Duration;

use async_trait::async_trait;
use control_driver::fleet_reconciliation::{
    FleetObservationError, FleetObservationPort, FleetReconciliationIdentity, FleetRunObservation,
    FleetRuntimeObservation, GatewayIdentity, ReleaseObservation,
};
use control_persistence::driver_fleet_reconciliation_state::{
    self, Authority as PersistenceAuthority,
};

use super::*;

fn persistence_store(state: &DriverState) -> control_persistence::Store {
    control_persistence::Store::from_existing_pool(state.ledger.clone())
}

fn observation_error(error: FleetObservationError) -> DriverError {
    match error {
        FleetObservationError::InvalidRequest(message) => DriverError::bad(message),
        FleetObservationError::Inconclusive(message) => DriverError::internal(message),
    }
}

fn identity(
    reconciliation: &FleetReleaseReconciliation,
) -> Result<FleetReconciliationIdentity, DriverError> {
    let gateway = GatewayIdentity::new(
        reconciliation.gateway_identity.fleet_run_id,
        reconciliation.gateway_identity.driver_action_id,
        reconciliation.gateway_identity.original_driver_fence_token,
        reconciliation
            .gateway_identity
            .gateway_configuration_digest
            .clone(),
        reconciliation.gateway_identity.target_slot.as_str(),
    )
    .map_err(observation_error)?;
    FleetReconciliationIdentity::new(
        reconciliation.id,
        reconciliation.driver_operation_id,
        reconciliation.original_fence_token,
        reconciliation.original_instance_owner,
        reconciliation.instance_owner,
        reconciliation.execution_token,
        gateway,
    )
    .map_err(observation_error)
}

async fn finish(
    state: &DriverState,
    reconciliation: &FleetReleaseReconciliation,
    outcome: &str,
    response: Option<&Value>,
) -> Result<(), DriverError> {
    let finished = driver_fleet_reconciliation_state::finish(
        &persistence_store(state),
        &PersistenceAuthority {
            id: reconciliation.id,
            instance_owner: reconciliation.instance_owner,
            execution_token: reconciliation.execution_token,
        },
        outcome,
        response,
    )
    .await
    .map_err(DriverError::internal)?;
    if !finished {
        return Err(DriverError::internal(
            "fleet release reconciliation fence was lost",
        ));
    }
    Ok(())
}

struct LiveFleetObservation<'a> {
    state: &'a DriverState,
    reconciliation: &'a FleetReleaseReconciliation,
}

#[async_trait]
impl FleetObservationPort for LiveFleetObservation<'_> {
    async fn load_fleet_run(
        &self,
        fleet_run_id: Uuid,
        release_id: &str,
        original_fence_token: i64,
    ) -> Result<FleetRunObservation, FleetObservationError> {
        let run = driver_fleet_reconciliation_state::fleet_run(
            &persistence_store(self.state),
            fleet_run_id,
            release_id,
            original_fence_token,
        )
        .await
        .map_err(|_| FleetObservationError::Inconclusive("fleet reconciliation run drifted"))?;
        Ok(FleetRunObservation::new(
            run.tenant_snapshot,
            run.fleet_generation,
            run.operation_id,
        ))
    }

    async fn load_release(
        &self,
        release_id: &str,
    ) -> Result<ReleaseObservation, FleetObservationError> {
        let release =
            driver_fleet_reconciliation_state::release(&persistence_store(self.state), release_id)
                .await
                .map_err(|_| {
                    FleetObservationError::Inconclusive("fleet reconciliation release is absent")
                })?;
        Ok(ReleaseObservation::new(
            release.manifest,
            release.status,
            release.odoo_subject_digest,
        ))
    }

    async fn observe_runtime(
        &self,
        request: &FleetRuntimeObservation<'_>,
    ) -> Result<Value, FleetObservationError> {
        let manifest: crate::release::ApplicationReleaseManifest =
            serde_json::from_value(request.manifest().clone()).map_err(|_| {
                FleetObservationError::Inconclusive(
                    "fleet reconciliation release manifest is invalid",
                )
            })?;
        manifest.validate().map_err(|_| {
            FleetObservationError::Inconclusive("fleet reconciliation release manifest is invalid")
        })?;
        let observation = super::release_runtime_observation::observe_release_runtime(
            self.state,
            super::release_runtime_observation::ReleaseRuntimeObservationRequest {
                reconciliation_authority: Some(
                    super::release_runtime_observation::ReleaseRuntimeReconciliationAuthority {
                        reconciliation_id: request.identity().reconciliation_id(),
                        instance_owner: request.identity().instance_owner(),
                        execution_token: request.identity().execution_token(),
                    },
                ),
                fleet_run_id: request.identity().gateway().fleet_run_id(),
                release_id: request.release_id(),
                control_operation_id: request.control_operation_id(),
                driver_operation_id: request.identity().driver_operation_id(),
                original_instance_owner: request.identity().original_instance_owner(),
                original_global_fence_token: request.identity().original_fence_token(),
                target_slot: self.reconciliation.gateway_identity.target_slot,
                manifest: &manifest,
                expected_tenant_snapshot: request.tenant_snapshot(),
                gateway_identity: &self.reconciliation.gateway_identity,
            },
        )
        .await
        .map_err(|_| {
            FleetObservationError::Inconclusive("fleet runtime observation was inconclusive")
        })?;
        Ok(observation.completion_evidence(
            request.release_id(),
            &manifest,
            request.fleet_generation(),
            &self.reconciliation.gateway_identity,
            request.identity().driver_operation_id(),
            request.identity().original_fence_token(),
        ))
    }
}

async fn observe(
    state: &DriverState,
    payload: &Value,
    reconciliation: &FleetReleaseReconciliation,
) -> Result<Value, DriverError> {
    control_driver::fleet_reconciliation::observe_fleet_release(
        &LiveFleetObservation {
            state,
            reconciliation,
        },
        payload,
        &identity(reconciliation)?,
    )
    .await
    .map_err(observation_error)
}

#[tracing::instrument(
    name = "deployment_driver.release_reconciliation.observe_fleet",
    skip_all,
    fields(reconciliation.id = %reconciliation.id,
        driver_operation_id = %reconciliation.driver_operation_id,
        reconciliation.outcome = tracing::field::Empty)
)]
pub(super) async fn reconcile_fleet_release(
    state: &DriverState,
    payload: &Value,
    reconciliation: &FleetReleaseReconciliation,
) -> Result<Value, DriverError> {
    match tokio::time::timeout(
        Duration::from_secs(540),
        observe(state, payload, reconciliation),
    )
    .await
    {
        Ok(Ok(response)) => {
            if let Err(error) = finish(state, reconciliation, "succeeded", Some(&response)).await {
                tracing::warn!(
                    error_class = error.safe_class(),
                    "fleet release reconciliation success was not durably confirmed"
                );
                return Err(fleet_reconciliation_inconclusive());
            }
            tracing::Span::current().record("reconciliation.outcome", "succeeded");
            Ok(response)
        }
        Ok(Err(error)) => {
            tracing::warn!(
                error_class = error.safe_class(),
                "fleet release observation was inconclusive"
            );
            if let Err(finish_error) = finish(state, reconciliation, "inconclusive", None).await {
                tracing::warn!(
                    error_class = finish_error.safe_class(),
                    "fleet release reconciliation inconclusive result was not durably confirmed"
                );
            }
            tracing::Span::current().record("reconciliation.outcome", "inconclusive");
            Err(fleet_reconciliation_inconclusive())
        }
        Err(_) => {
            if let Err(error) = finish(state, reconciliation, "inconclusive", None).await {
                tracing::warn!(
                    error_class = error.safe_class(),
                    "fleet release reconciliation timeout was not durably confirmed"
                );
            }
            tracing::Span::current().record("reconciliation.outcome", "timed_out");
            Err(fleet_reconciliation_inconclusive())
        }
    }
}
