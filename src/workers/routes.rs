use serde_json::Value;
use uuid::Uuid;

use crate::integrations::deployment_driver::project_route;
use crate::worker_config::DeploymentDriverConfig;
use control_domain::IntegrationError;
use control_persistence::LeasedOperation;

use control_persistence::route_projection::CommittedRouteProjection;
#[cfg(test)]
use control_persistence::route_projection::RouteProjection;

struct DriverRoutes<'a> {
    config: &'a DeploymentDriverConfig,
    projection: &'a CommittedRouteProjection,
}

#[async_trait::async_trait]
impl control_worker::routes::RouteDriver for DriverRoutes<'_> {
    async fn apply_route(
        &self,
        operation: &LeasedOperation,
        workshop_id: Uuid,
        idempotency_key: &str,
        _payload: &Value,
    ) -> Result<Value, IntegrationError> {
        project_route(
            operation,
            workshop_id,
            idempotency_key,
            self.projection,
            self.config,
        )
        .await
    }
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
        control_worker::routes::select_root(route),
        &DriverRoutes {
            config: deployment_driver,
            projection: route,
        },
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
        let response = json!({"outcome":"applied","route_evidence":{"workshop_id":workshop,"route_generation":4,"projection_digest":route.projection_digest,"disposition":"present","rendered_digest":format!("sha256:{}", "b".repeat(64)),"driver_operation_id":Uuid::new_v4(),"route_fence_token":7}});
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
