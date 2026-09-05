use serde_json::Value;
use std::future::Future;
use std::ops::Deref;
use uuid::Uuid;

use crate::domain::IntegrationError;
use crate::integrations::deployment_driver::driver_request_with_key;
use crate::persistence::{LeasedOperation, WorkshopTransaction};
use crate::worker_config::DeploymentDriverConfig;

pub(crate) type ServiceConnection = control_persistence::service_instances::ServiceEndpoint;
pub(crate) type RouteProjection = control_persistence::route_projection::RouteProjection;

pub(crate) struct ConfirmedRouteApplication(Value);

impl Deref for ConfirmedRouteApplication {
    type Target = Value;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
impl ConfirmedRouteApplication {
    pub(super) fn for_test() -> Self {
        Self(serde_json::json!({"outcome": "applied"}))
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

pub(crate) fn confirm_application(
    response: &Value,
    workshop: Uuid,
    route: &RouteProjection,
) -> Result<(), IntegrationError> {
    let evidence = response
        .get("route_evidence")
        .and_then(Value::as_object)
        .ok_or(IntegrationError::UnknownOutcome)?;
    match response.get("outcome").and_then(Value::as_str) {
        Some("applied") | Some("replayed") => {}
        Some("superseded") => return Err(IntegrationError::Unavailable),
        _ => return Err(IntegrationError::UnknownOutcome),
    }
    if evidence.get("workshop_id").and_then(Value::as_str) != Some(workshop.to_string().as_str())
        || evidence.get("route_generation").and_then(Value::as_i64) != Some(route.generation)
        || evidence.get("projection_digest").and_then(Value::as_str)
            != Some(route.projection_digest.as_str())
        || evidence.get("disposition").and_then(Value::as_str) != Some(route.disposition)
    {
        return Err(IntegrationError::UnknownOutcome);
    }
    Ok(())
}

async fn confirm_after_request<Request>(
    workshop: Uuid,
    route: &RouteProjection,
    request: Request,
) -> Result<ConfirmedRouteApplication, IntegrationError>
where
    Request: Future<Output = Result<Value, IntegrationError>>,
{
    let response = request.await?;
    confirm_application(&response, workshop, route)?;
    Ok(ConfirmedRouteApplication(response))
}

pub(crate) async fn apply(
    operation: &LeasedOperation,
    workshop: Uuid,
    key_prefix: &str,
    route: &RouteProjection,
    deployment_driver: &DeploymentDriverConfig,
) -> Result<ConfirmedRouteApplication, IntegrationError> {
    confirm_after_request(
        workshop,
        route,
        driver_request_with_key(
            operation,
            workshop,
            "route-project",
            &format!(
                "{key_prefix}:{}:{}",
                route.generation, route.projection_digest
            ),
            &route.payload,
            deployment_driver,
        ),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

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
        assert!(confirm_application(&response, workshop, &route).is_ok());
        let mut stale = response;
        stale["route_evidence"]["route_generation"] = json!(3);
        assert_eq!(
            confirm_application(&stale, workshop, &route),
            Err(IntegrationError::UnknownOutcome)
        );
    }

    #[tokio::test]
    async fn confirmation_precedes_producer_finalization() {
        let workshop = Uuid::new_v4();
        let (route, response) = route(workshop);
        let events = Arc::new(Mutex::new(Vec::new()));
        let driver_events = events.clone();
        confirm_after_request(workshop, &route, async move {
            driver_events.lock().unwrap().push("driver_response");
            Ok(response)
        })
        .await
        .unwrap();
        events.lock().unwrap().push("producer_finalization");
        assert_eq!(
            *events.lock().unwrap(),
            ["driver_response", "producer_finalization"]
        );
    }
}
