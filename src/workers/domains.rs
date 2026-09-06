use std::time::Duration;

use async_trait::async_trait;
use control_persistence::route_projection::CommittedRouteProjection;
use control_persistence::service_instances::ServiceEndpoint;
use control_worker::domains::{
    CustomHostnameDeletionObservation, CustomHostnameObservation, CustomHostnameProvider,
    OdooDomainProjection, RouteApplication, ValidationRecord,
};
use sha2::{Digest, Sha256};
use tracing::field;
use uuid::Uuid;

use crate::integrations::cloudflare::{
    CloudflareCustomHostnameClient, CustomHostnameDeletionObservation as CloudflareDeletion,
    CustomHostnameObservation as CloudflareObservation,
};
use crate::integrations::odoo::{OdooClient, WebshopDomainCommand};
use crate::worker_config::DeploymentDriverConfig;
use control_domain::IntegrationError;
use control_persistence::{LeasedOperation, TenantStore};

fn observation(value: CloudflareObservation) -> CustomHostnameObservation {
    CustomHostnameObservation {
        provider_ref: value.provider_ref,
        hostname: value.hostname,
        hostname_status: value.hostname_status,
        certificate_status: value.certificate_status,
        validation_records: value
            .validation_records
            .into_iter()
            .map(|record| ValidationRecord {
                record_type: record.record_type,
                name: record.name,
                value: record.value,
            })
            .collect(),
        error_class: value.error_class,
    }
}

#[async_trait]
impl CustomHostnameProvider for CloudflareCustomHostnameClient {
    async fn create(
        &self,
        hostname: &str,
        workshop_id: Uuid,
        domain_id: Uuid,
    ) -> Result<CustomHostnameObservation, IntegrationError> {
        self.create(hostname, workshop_id, domain_id)
            .await
            .map(observation)
    }

    async fn find(
        &self,
        hostname: &str,
    ) -> Result<Option<CustomHostnameObservation>, IntegrationError> {
        self.find(hostname)
            .await
            .map(|value| value.map(observation))
    }

    async fn observe(
        &self,
        provider_ref: &str,
    ) -> Result<CustomHostnameObservation, IntegrationError> {
        self.observe(provider_ref).await.map(observation)
    }

    async fn observe_deletion(
        &self,
        provider_ref: &str,
    ) -> Result<CustomHostnameDeletionObservation, IntegrationError> {
        self.observe_deletion(provider_ref)
            .await
            .map(|value| match value {
                CloudflareDeletion::Absent => CustomHostnameDeletionObservation::Absent,
                CloudflareDeletion::Present(value) => {
                    CustomHostnameDeletionObservation::Present(observation(value))
                }
            })
    }

    async fn delete(&self, provider_ref: &str) -> Result<(), IntegrationError> {
        self.delete(provider_ref).await
    }
}

struct DriverRoutes<'a>(&'a DeploymentDriverConfig);

#[async_trait]
impl RouteApplication for DriverRoutes<'_> {
    async fn apply(
        &self,
        operation: &LeasedOperation,
        workshop_id: Uuid,
        key_prefix: &str,
        route: &CommittedRouteProjection,
    ) -> Result<control_worker::routes::ConfirmedRouteApplication, IntegrationError> {
        control_worker::routes::apply_with_driver(
            operation,
            workshop_id,
            key_prefix,
            route,
            self.0,
            &crate::telemetry::current_trace_context(),
        )
        .await
    }
}

struct OdooProjection;

#[async_trait]
impl OdooDomainProjection for OdooProjection {
    async fn project(
        &self,
        workshop_id: Uuid,
        domain_id: Uuid,
        hostname: String,
        provider_ref: &str,
        service: ServiceEndpoint,
    ) -> Result<(), IntegrationError> {
        let digest = format!(
            "{:x}",
            Sha256::digest(format!("{hostname}\0{provider_ref}").as_bytes())
        );
        let secret = control_worker::service_secret::resolve_service_secret_value(
            &service.secret_reference,
        )?
        .expose_for_construction();
        OdooClient::new(
            &service.base_url,
            &secret,
            service.database_reference.as_deref(),
            Duration::from_secs(20),
        )
        .map_err(|_| IntegrationError::ContractDrift)?
        .project_webshop_domain(&WebshopDomainCommand {
            operation_key: format!("webshop-domain:{domain_id}:{digest}"),
            workshop_id,
            hostname,
        })
        .await
        .map(|_| ())
    }
}

#[tracing::instrument(
    name = "worker.webshop_domain.reconcile",
    skip_all,
    fields(
        operation_id = %operation.id,
        operation_attempt = operation.attempt,
        workshop_id = %workshop_id,
        domain_id = field::Empty,
        outcome = field::Empty,
        error_class = field::Empty
    )
)]
pub(crate) async fn run(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
    tenant_domain: &str,
    deployment_driver: &DeploymentDriverConfig,
    provider: &CloudflareCustomHostnameClient,
) -> Result<(), IntegrationError> {
    if let Ok(domain_id) = control_worker::payload_uuid(&operation.payload, "domain_id") {
        tracing::Span::current().record("domain_id", field::display(domain_id));
    }
    let result = control_worker::domains::run(
        tenant_store,
        workshop_id,
        operation,
        tenant_domain,
        provider,
        &DriverRoutes(deployment_driver),
        &OdooProjection,
    )
    .await;
    match &result {
        Ok(()) => {
            tracing::Span::current().record("outcome", "succeeded");
        }
        Err(error) => {
            tracing::Span::current().record(
                "outcome",
                if error.retryable() {
                    "retryable"
                } else {
                    "terminal"
                },
            );
            tracing::Span::current().record("error_class", error.failure_class());
        }
    }
    result
}

#[tracing::instrument(name = "worker.webshop_domain.fail", skip_all, fields(operation_id = %operation.id, operation_attempt = operation.attempt, workshop_id = %workshop_id))]
pub(crate) async fn failed(
    tenant_store: &TenantStore,
    workshop_id: Uuid,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    control_worker::domains::failed(tenant_store, workshop_id, operation).await
}
