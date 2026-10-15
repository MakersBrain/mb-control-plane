//! Committed route-projection application and evidence validation.

use async_trait::async_trait;
use control_domain::IntegrationError;
use control_persistence::route_projection::{CommittedRouteProjection, RouteProjection};
use control_persistence::{LeasedOperation, W3cTraceContext};
use serde_json::Value;
use uuid::Uuid;

const EMPTY_RENDERED_DIGEST: &str =
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Opaque evidence that the driver accepted the exact selected projection.
pub struct ConfirmedRouteApplication(Value);

/// Opaque authority selecting the committed generation root for one route effect.
///
/// This witness can only borrow a persistence-minted committed projection, so
/// neither an uncommitted projection nor an arbitrary payload can reach the
/// route transport.
///
/// ```compile_fail
/// use control_worker::routes::SelectedRouteRoot;
/// let forged = SelectedRouteRoot(());
/// ```
pub struct SelectedRouteRoot<'a>(&'a CommittedRouteProjection);

/// Selects the exact committed projection as the root of the next route effect.
#[must_use]
pub const fn select_root(committed: &CommittedRouteProjection) -> SelectedRouteRoot<'_> {
    SelectedRouteRoot(committed)
}

impl ConfirmedRouteApplication {
    /// Returns the already validated route evidence payload.
    pub fn route_evidence(&self) -> &Value {
        &self.0["route_evidence"]
    }
}

#[cfg(test)]
pub(crate) fn confirmed_for_test() -> ConfirmedRouteApplication {
    ConfirmedRouteApplication(serde_json::json!({"route_evidence": {}}))
}

/// Narrow deployment-driver route capability.
#[async_trait]
pub trait RouteDriver: Sync {
    /// Applies one route projection using an exact idempotency key.
    async fn apply_route(
        &self,
        operation: &LeasedOperation,
        workshop_id: Uuid,
        idempotency_key: &str,
        payload: &Value,
    ) -> Result<Value, IntegrationError>;
}

/// Validates driver evidence against an exact durable projection.
pub fn confirm_application(
    response: &Value,
    workshop_id: Uuid,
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
    if evidence.len() != 7
        || evidence.get("workshop_id").and_then(Value::as_str)
            != Some(workshop_id.to_string().as_str())
        || evidence.get("route_generation").and_then(Value::as_i64) != Some(route.generation)
        || evidence.get("projection_digest").and_then(Value::as_str)
            != Some(route.projection_digest.as_str())
        || evidence.get("disposition").and_then(Value::as_str) != Some(route.disposition)
        || !evidence
            .get("rendered_digest")
            .and_then(Value::as_str)
            .is_some_and(is_sha256_digest)
        || !valid_route_authority(evidence)
        || (response.get("release_route_evidence").is_some()
            && !valid_release_authority(response, evidence))
        || (evidence.contains_key("effect_run_id")
            && response["route_set_evidence"]["publication_kind"] != "startup")
        || evidence
            .get("route_fence_token")
            .and_then(Value::as_i64)
            .is_none_or(|value| value <= 0)
        || (route.disposition == "absent"
            && evidence.get("rendered_digest").and_then(Value::as_str)
                != Some(EMPTY_RENDERED_DIGEST))
    {
        return Err(IntegrationError::UnknownOutcome);
    }
    Ok(())
}

fn valid_release_authority(response: &Value, route: &serde_json::Map<String, Value>) -> bool {
    let Some(release) = response["release_route_evidence"].as_object() else {
        return false;
    };
    let fleet = release
        .get("fleet_run_id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok());
    release.len() == 8
        && response.get("route_set_evidence").is_none()
        && response["outcome"] == "replayed"
        && route.get("disposition").and_then(Value::as_str) == Some("present")
        && release.get("protocol_version").and_then(Value::as_i64) == Some(1)
        && route.contains_key("driver_operation_id")
        && release.get("driver_operation_id") == route.get("driver_operation_id")
        && release.get("overlay_kind").and_then(Value::as_str) == Some("candidate")
        && fleet.is_some_and(|id| {
            !id.is_nil()
                && release.get("selector").and_then(Value::as_str)
                    == Some(format!("generations/release-{}-candidate", id.simple()).as_str())
        })
        && release
            .get("route_set_digest")
            .and_then(Value::as_str)
            .is_some_and(is_sha256_digest)
        && release
            .get("global_fence_token")
            .and_then(Value::as_i64)
            .is_some_and(|value| value > 0)
        && matches!(
            release.get("target_slot").and_then(Value::as_str),
            Some("blue" | "green")
        )
}

fn valid_route_authority(evidence: &serde_json::Map<String, Value>) -> bool {
    let id = |key: &str| {
        evidence
            .get(key)
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok())
            .is_some_and(|value| !value.is_nil())
    };
    match (
        evidence.contains_key("driver_operation_id"),
        evidence.contains_key("effect_run_id"),
    ) {
        (true, false) => id("driver_operation_id"),
        (false, true) => id("effect_run_id"),
        _ => false,
    }
}

fn is_sha256_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// Validates a driver response and turns it into route-application authority.
fn confirmed_application(
    response: Value,
    workshop_id: Uuid,
    route: &RouteProjection,
) -> Result<ConfirmedRouteApplication, IntegrationError> {
    confirm_application(&response, workshop_id, route)?;
    Ok(ConfirmedRouteApplication(response))
}

/// Applies a durable route and returns evidence only after exact confirmation.
pub async fn apply(
    operation: &LeasedOperation,
    workshop_id: Uuid,
    key_prefix: &str,
    selected: SelectedRouteRoot<'_>,
    driver: &impl RouteDriver,
) -> Result<ConfirmedRouteApplication, IntegrationError> {
    apply_projection(
        operation,
        workshop_id,
        key_prefix,
        selected.0.projection(),
        driver,
    )
    .await
}

struct DeploymentRouteDriver<'a, D> {
    config: &'a crate::deployment_driver::DeploymentDriverConfig,
    projection: &'a CommittedRouteProjection,
    decorate: D,
}

fn with_route_trace_context(
    request: reqwest::RequestBuilder,
    trace: &W3cTraceContext,
) -> reqwest::RequestBuilder {
    crate::outbound_http::inject_reported_trace_context(request, trace)
}

#[async_trait]
impl<D> RouteDriver for DeploymentRouteDriver<'_, D>
where
    D: Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder + Sync,
{
    async fn apply_route(
        &self,
        operation: &LeasedOperation,
        workshop_id: Uuid,
        idempotency_key: &str,
        _payload: &Value,
    ) -> Result<Value, IntegrationError> {
        crate::deployment_driver::project_route(
            crate::deployment_driver::DriverOperationLease::new(
                operation.id,
                operation.attempt,
                &operation.leased_by,
            ),
            workshop_id,
            idempotency_key,
            self.projection,
            self.config,
            |request| (self.decorate)(request),
        )
        .await
    }
}

/// Applies a committed route through the authenticated production driver.
///
/// The durable trace carrier is attached request-locally, and exact driver
/// evidence is validated before application authority is returned.
pub async fn apply_with_driver(
    operation: &LeasedOperation,
    workshop_id: Uuid,
    key_prefix: &str,
    route: &CommittedRouteProjection,
    driver: &crate::deployment_driver::DeploymentDriverConfig,
    trace: &W3cTraceContext,
) -> Result<ConfirmedRouteApplication, IntegrationError> {
    apply_with_driver_decorated(
        operation,
        workshop_id,
        key_prefix,
        route,
        driver,
        |request| with_route_trace_context(request, trace),
    )
    .await
}

pub(crate) async fn apply_with_driver_decorated<D>(
    operation: &LeasedOperation,
    workshop_id: Uuid,
    key_prefix: &str,
    route: &CommittedRouteProjection,
    driver: &crate::deployment_driver::DeploymentDriverConfig,
    decorate: D,
) -> Result<ConfirmedRouteApplication, IntegrationError>
where
    D: Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder + Sync,
{
    apply(
        operation,
        workshop_id,
        key_prefix,
        select_root(route),
        &DeploymentRouteDriver {
            config: driver,
            projection: route,
            decorate,
        },
    )
    .await
}

async fn apply_projection(
    operation: &LeasedOperation,
    workshop_id: Uuid,
    key_prefix: &str,
    route: &RouteProjection,
    driver: &impl RouteDriver,
) -> Result<ConfirmedRouteApplication, IntegrationError> {
    let response = driver
        .apply_route(
            operation,
            workshop_id,
            &format!(
                "{key_prefix}:{}:{}",
                route.generation, route.projection_digest
            ),
            &route.payload,
        )
        .await?;
    confirmed_application(response, workshop_id, route)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    struct RecordingDriver {
        events: Arc<Mutex<Vec<&'static str>>>,
        response: Value,
    }

    #[async_trait]
    impl RouteDriver for RecordingDriver {
        async fn apply_route(
            &self,
            _: &LeasedOperation,
            _: Uuid,
            _: &str,
            _: &Value,
        ) -> Result<Value, IntegrationError> {
            self.events.lock().unwrap().push("driver_response");
            Ok(self.response.clone())
        }
    }

    fn route(workshop_id: Uuid) -> (RouteProjection, Value) {
        let route = RouteProjection {
            payload: json!({}),
            generation: 4,
            projection_digest: format!("sha256:{}", "a".repeat(64)),
            disposition: "present",
            odoo: None,
        };
        let response = json!({"outcome":"applied","route_evidence":{"workshop_id":workshop_id,"route_generation":4,"projection_digest":route.projection_digest,"disposition":"present","rendered_digest":format!("sha256:{}", "b".repeat(64)),"driver_operation_id":Uuid::new_v4(),"route_fence_token":7}});
        (route, response)
    }

    #[test]
    fn startup_receipt_uses_exact_effect_authority() {
        let workshop = Uuid::new_v4();
        let (route, mut response) = route(workshop);
        response["outcome"] = json!("replayed");
        response["route_evidence"]
            .as_object_mut()
            .unwrap()
            .remove("driver_operation_id");
        response["route_evidence"]["effect_run_id"] = json!(Uuid::new_v4());
        response["route_set_evidence"] = json!({"publication_kind":"startup"});
        confirm_application(&response, workshop, &route).unwrap();
        response["route_evidence"]["driver_operation_id"] = json!(Uuid::new_v4());
        assert_eq!(
            confirm_application(&response, workshop, &route),
            Err(IntegrationError::UnknownOutcome)
        );
        response["route_evidence"]
            .as_object_mut()
            .unwrap()
            .remove("driver_operation_id");
        response["route_evidence"]["effect_run_id"] = json!(Uuid::nil());
        assert_eq!(
            confirm_application(&response, workshop, &route),
            Err(IntegrationError::UnknownOutcome)
        );
    }

    #[test]
    fn release_receipt_preserves_real_driver_and_candidate_identity() {
        let workshop = Uuid::new_v4();
        let (route, mut response) = route(workshop);
        let fleet = Uuid::new_v4();
        response["outcome"] = json!("replayed");
        response["release_route_evidence"] = json!({"protocol_version":1,
            "driver_operation_id":response["route_evidence"]["driver_operation_id"],
            "fleet_run_id":fleet,"overlay_kind":"candidate",
            "selector":format!("generations/release-{}-candidate",fleet.simple()),
            "route_set_digest":format!("sha256:{}","a".repeat(64)),
            "global_fence_token":7,"target_slot":"green"});
        confirm_application(&response, workshop, &route).unwrap();
        for (key, value) in [
            ("driver_operation_id", json!(Uuid::new_v4())),
            ("selector", json!("generations/boot-live")),
            ("overlay_kind", json!("maintenance")),
            ("global_fence_token", json!(0)),
            ("target_slot", json!("unknown")),
            ("unexpected", json!(true)),
        ] {
            let mut invalid = response.clone();
            invalid["release_route_evidence"][key] = value;
            assert_eq!(
                confirm_application(&invalid, workshop, &route),
                Err(IntegrationError::UnknownOutcome)
            );
        }
    }

    fn operation() -> LeasedOperation {
        LeasedOperation {
            id: Uuid::new_v4(),
            kind: "tenant.provision".into(),
            workshop_id: None,
            target_user_id: None,
            desired_epoch: None,
            payload: json!({}),
            attempt: 1,
            max_attempts: 3,
            leased_by: "worker".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        }
    }

    #[tokio::test]
    async fn exact_driver_confirmation_precedes_producer_finalization() {
        let workshop_id = Uuid::new_v4();
        let (route, response) = route(workshop_id);
        let events = Arc::new(Mutex::new(Vec::new()));
        let driver = RecordingDriver {
            events: events.clone(),
            response,
        };
        apply_projection(&operation(), workshop_id, "route", &route, &driver)
            .await
            .unwrap();
        events.lock().unwrap().push("producer_finalization");
        assert_eq!(
            *events.lock().unwrap(),
            ["driver_response", "producer_finalization"]
        );
    }

    #[tokio::test]
    async fn mismatched_driver_evidence_cannot_authorize_finalization() {
        let workshop_id = Uuid::new_v4();
        let (route, mut response) = route(workshop_id);
        response["route_evidence"]["route_generation"] = json!(3);
        let events = Arc::new(Mutex::new(Vec::new()));
        let recorded = events.clone();
        let result = apply_projection(
            &operation(),
            workshop_id,
            "route",
            &route,
            &RecordingDriver { events, response },
        )
        .await;
        assert!(matches!(result, Err(IntegrationError::UnknownOutcome)));
        assert_eq!(*recorded.lock().unwrap(), ["driver_response"]);
    }

    #[test]
    fn route_confirmation_rejects_unknown_evidence_fields() {
        let workshop_id = Uuid::new_v4();
        let (route, mut response) = route(workshop_id);
        response["route_evidence"]["unexpected"] = json!(true);
        assert!(matches!(
            confirm_application(&response, workshop_id, &route),
            Err(IntegrationError::UnknownOutcome)
        ));
    }

    #[test]
    fn route_confirmation_rejects_nil_driver_operation_identity() {
        let workshop_id = Uuid::new_v4();
        let (route, mut response) = route(workshop_id);
        response["route_evidence"]["driver_operation_id"] = json!(Uuid::nil());
        assert!(matches!(
            confirm_application(&response, workshop_id, &route),
            Err(IntegrationError::UnknownOutcome)
        ));
    }

    #[test]
    fn absent_route_requires_canonical_empty_rendered_digest() {
        let workshop_id = Uuid::new_v4();
        let (mut route, mut response) = route(workshop_id);
        route.disposition = "absent";
        response["route_evidence"]["disposition"] = json!("absent");
        assert!(matches!(
            confirm_application(&response, workshop_id, &route),
            Err(IntegrationError::UnknownOutcome)
        ));
        response["route_evidence"]["rendered_digest"] = json!(EMPTY_RENDERED_DIGEST);
        assert!(confirm_application(&response, workshop_id, &route).is_ok());
    }

    #[test]
    fn production_route_trace_is_request_local_and_fail_closed() {
        let trace = W3cTraceContext {
            trace_parent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into()),
            trace_state: Some("vendor=value".into()),
        };
        let request = with_route_trace_context(
            reqwest::Client::new().get("https://driver.example.test/v1/routes"),
            &trace,
        )
        .build()
        .unwrap();
        assert!(request.headers()["traceparent"].is_sensitive());
        assert!(request.headers()["tracestate"].is_sensitive());

        let invalid = with_route_trace_context(
            reqwest::Client::new().get("https://driver.example.test/v1/routes"),
            &W3cTraceContext {
                trace_parent: Some("invalid\nparent".into()),
                trace_state: Some("must-not-travel-alone".into()),
            },
        )
        .build()
        .unwrap();
        assert!(!invalid.headers().contains_key("traceparent"));
        assert!(!invalid.headers().contains_key("tracestate"));
    }
}
