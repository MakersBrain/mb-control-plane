//! Compatibility adapter for the worker-owned lifecycle application.

use async_trait::async_trait;
use control_persistence::lifecycle::ErasureReplay;
use control_persistence::route_projection::CommittedRouteProjection;
use control_worker::deployment_driver::TenantDriverAction;
use control_worker::lifecycle::{ErasureSubject, LifecycleEffects};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::integrations::deployment_driver::{
    driver_request_with_key, enter_route_maintenance, exit_route_maintenance,
};
use crate::worker_config::DeploymentDriverConfig;
use control_domain::IntegrationError;
use control_persistence::{LeasedOperation, TenantStore};

struct ProductionLifecycleEffects<'a> {
    driver: &'a DeploymentDriverConfig,
    crypto: &'a crate::privacy_crypto::PrivacyCrypto,
}

#[async_trait]
impl LifecycleEffects for ProductionLifecycleEffects<'_> {
    async fn apply_tombstone(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        projection: &CommittedRouteProjection,
    ) -> Result<control_worker::routes::ConfirmedRouteApplication, IntegrationError> {
        control_worker::routes::apply_with_driver(
            operation,
            workshop,
            "lifecycle-delete-tombstone",
            projection,
            self.driver,
            &crate::telemetry::current_trace_context(),
        )
        .await
    }

    async fn enter_maintenance(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
    ) -> Result<Value, IntegrationError> {
        enter_route_maintenance(
            operation,
            workshop,
            &format!("restore-maintenance-enter:{}", operation.id),
            &json!({"reason":"restore"}),
            self.driver,
        )
        .await
    }

    async fn exit_maintenance(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        effect_run_id: Uuid,
    ) -> Result<Value, IntegrationError> {
        exit_route_maintenance(
            operation,
            workshop,
            &format!("restore-maintenance-exit:{}", operation.id),
            &json!({"effect_run_id":effect_run_id}),
            self.driver,
        )
        .await
    }

    async fn execute(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
    ) -> Result<Value, IntegrationError> {
        driver_request_with_key(
            operation,
            workshop,
            TenantDriverAction::Lifecycle,
            &operation.id.to_string(),
            &operation.payload,
            self.driver,
        )
        .await
    }

    fn decrypt_subject(&self, replay: &ErasureReplay) -> Result<ErasureSubject, IntegrationError> {
        if replay.key_id != self.crypto.lookup_key_id() {
            return Err(IntegrationError::Unauthorized);
        }
        let plaintext =
            self.crypto
                .decrypt_lookup(replay.tombstone_id, &replay.nonce, &replay.ciphertext)?;
        let lookup: Value =
            serde_json::from_slice(&plaintext).map_err(|_| IntegrationError::ContractDrift)?;
        Ok(ErasureSubject {
            control_user_id: lookup
                .get("control_user_id")
                .and_then(Value::as_str)
                .and_then(|value| Uuid::parse_str(value).ok())
                .ok_or(IntegrationError::ContractDrift)?,
            rauthy_subject: lookup
                .get("rauthy_subject")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty() && value.len() <= 255)
                .ok_or(IntegrationError::ContractDrift)?
                .to_owned(),
        })
    }

    async fn replay_erasure(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        replay: &ErasureReplay,
        location: &str,
        subject: &ErasureSubject,
    ) -> Result<(), IntegrationError> {
        driver_request_with_key(operation, workshop, TenantDriverAction::Erasure, &format!("erasure-replay:{}:{location}", replay.tombstone_id), &json!({
            "restore_operation_id":operation.id,"replay_id":replay.replay_id,"tombstone_id":replay.tombstone_id,"location":location,
            "control_user_id":subject.control_user_id,"rauthy_subject":subject.rauthy_subject,"subject_key":replay.subject_key
        }), self.driver).await?;
        Ok(())
    }
}

#[tracing::instrument(name = "lifecycle.execute", skip_all, fields(operation = %operation.id))]
pub(crate) async fn run(
    tenant_store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    deployment_driver: &DeploymentDriverConfig,
    crypto: &crate::privacy_crypto::PrivacyCrypto,
) -> Result<(), IntegrationError> {
    control_worker::lifecycle::run(
        tenant_store,
        workshop,
        operation,
        &ProductionLifecycleEffects {
            driver: deployment_driver,
            crypto,
        },
    )
    .await
}

#[tracing::instrument(name = "lifecycle.failure_cleanup", skip_all, fields(operation = %operation.id))]
pub(crate) async fn failed(
    tenant_store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    control_worker::lifecycle::failed(tenant_store, workshop, operation).await
}
