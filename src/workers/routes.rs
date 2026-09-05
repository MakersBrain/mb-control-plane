use serde_json::Value;
use uuid::Uuid;

use crate::domain::IntegrationError;
use crate::integrations::deployment_driver::driver_request_with_key;
use crate::persistence::{LeasedOperation, WorkshopTransaction};
use crate::worker_config::DeploymentDriverConfig;

pub(crate) use control_persistence::route_projection::{CommittedRouteProjection, RouteProjection};

pub(crate) enum ConfirmedRouteApplication {
    Production(control_worker::routes::ConfirmedRouteApplication),
    #[cfg(test)]
    Test(Value),
}

impl ConfirmedRouteApplication {
    pub(crate) fn route_evidence(&self) -> &Value {
        match self {
            Self::Production(confirmation) => confirmation.route_evidence(),
            #[cfg(test)]
            Self::Test(evidence) => evidence,
        }
    }
}

#[cfg(test)]
impl ConfirmedRouteApplication {
    pub(super) fn for_test() -> Self {
        Self::Test(serde_json::json!("confirmed"))
    }
}

pub(crate) async fn lock_current_operation(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    control_persistence::route_projection::lock_current_operation(transaction, operation).await
}

pub(crate) async fn lock_authority(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    control_persistence::route_projection::lock_authority(transaction, operation).await
}

pub(crate) async fn materialize(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
    tenant_domain: &str,
    project_to_odoo: bool,
) -> Result<RouteProjection, IntegrationError> {
    control_persistence::route_projection::materialize(
        transaction,
        operation,
        tenant_domain,
        project_to_odoo,
    )
    .await
}

pub(crate) async fn materialize_tombstone(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
) -> Result<RouteProjection, IntegrationError> {
    control_persistence::route_projection::materialize_tombstone(transaction, operation).await
}

pub(crate) async fn commit_projection(
    transaction: WorkshopTransaction<'_>,
    projection: RouteProjection,
) -> Result<CommittedRouteProjection, IntegrationError> {
    control_persistence::route_projection::commit_projection(transaction, projection)
        .await
        .map_err(|error| match error {
            crate::persistence::PersistenceError::AmbiguousCommit => {
                IntegrationError::UnknownOutcome
            }
            crate::persistence::PersistenceError::Unavailable
            | crate::persistence::PersistenceError::Constraint
            | crate::persistence::PersistenceError::Authorization
            | crate::persistence::PersistenceError::Serialization
            | crate::persistence::PersistenceError::NotFound => IntegrationError::Unavailable,
        })
}

struct DriverRoutes<'a>(&'a DeploymentDriverConfig);

#[async_trait::async_trait]
impl control_worker::routes::RouteDriver for DriverRoutes<'_> {
    async fn apply_route(
        &self,
        operation: &LeasedOperation,
        workshop_id: Uuid,
        idempotency_key: &str,
        payload: &Value,
    ) -> Result<Value, IntegrationError> {
        driver_request_with_key(
            operation,
            workshop_id,
            "route-project",
            idempotency_key,
            payload,
            self.0,
        )
        .await
    }
}

pub(crate) async fn apply(
    operation: &LeasedOperation,
    workshop: Uuid,
    key_prefix: &str,
    route: &CommittedRouteProjection,
    deployment_driver: &DeploymentDriverConfig,
) -> Result<ConfirmedRouteApplication, IntegrationError> {
    control_worker::routes::apply(
        operation,
        workshop,
        key_prefix,
        route,
        &DriverRoutes(deployment_driver),
    )
    .await
    .map(ConfirmedRouteApplication::Production)
}

pub(crate) async fn apply_worker(
    operation: &LeasedOperation,
    workshop: Uuid,
    key_prefix: &str,
    route: &CommittedRouteProjection,
    deployment_driver: &DeploymentDriverConfig,
) -> Result<control_worker::routes::ConfirmedRouteApplication, IntegrationError> {
    control_worker::routes::apply(
        operation,
        workshop,
        key_prefix,
        route,
        &DriverRoutes(deployment_driver),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn route(workshop: Uuid) -> (RouteProjection, Value) {
        let route = RouteProjection {
            payload: json!({}),
            generation: 4,
            projection_digest: format!("sha256:{}", "a".repeat(64)),
            disposition: "present",
            odoo: None,
        };
        let response = json!({"outcome":"applied","route_evidence":{"workshop_id":workshop,"route_generation":4,"projection_digest":route.projection_digest,"disposition":"present"}});
        (route, response)
    }

    #[test]
    fn route_confirmation_is_bound_to_workshop_generation_and_digest() {
        let workshop = Uuid::new_v4();
        let (route, response) = route(workshop);
        assert!(control_worker::routes::confirm_application(&response, workshop, &route).is_ok());
        let mut stale = response;
        stale["route_evidence"]["route_generation"] = json!(3);
        assert_eq!(
            control_worker::routes::confirm_application(&stale, workshop, &route),
            Err(IntegrationError::UnknownOutcome)
        );
    }
}
