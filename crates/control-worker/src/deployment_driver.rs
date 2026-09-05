//! Authenticated deployment-driver request capability.

use std::path::{Path, PathBuf};
use std::time::Duration;

use control_domain::IntegrationError;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde_json::Value;
use url::Url;
use uuid::Uuid;

use crate::driver_response::classify_driver_response;

/// Validated deployment-driver endpoint, credential, and reusable transport.
///
/// This type intentionally does not implement `Debug`: it owns a sensitive
/// authorization header. Composition code must validate the URL, header, and
/// optional socket path before constructing it.
pub struct DeploymentDriverConfig {
    url: Url,
    authorization: HeaderValue,
    socket: Option<PathBuf>,
    client: reqwest::Client,
}

impl DeploymentDriverConfig {
    /// Constructs a capability from values validated by process composition.
    #[must_use]
    pub fn from_validated_parts(
        url: Url,
        authorization: HeaderValue,
        socket: Option<PathBuf>,
        client: reqwest::Client,
    ) -> Self {
        Self {
            url,
            authorization,
            socket,
            client,
        }
    }

    /// Returns the validated driver base URL.
    #[must_use]
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Returns the sensitive bearer authorization header.
    #[must_use]
    pub fn authorization(&self) -> &HeaderValue {
        &self.authorization
    }

    /// Returns the validated Unix-socket path, when configured.
    #[must_use]
    pub fn socket(&self) -> Option<&Path> {
        self.socket.as_deref()
    }

    /// Returns the process-scoped HTTP transport.
    #[must_use]
    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Constructs a short-timeout HTTP configuration for root-crate tests.
    #[doc(hidden)]
    #[must_use]
    pub fn for_test(url: &str) -> Self {
        let mut authorization = HeaderValue::from_static("Bearer test-driver");
        authorization.set_sensitive(true);
        Self {
            url: Url::parse(url).expect("test deployment-driver URL"),
            authorization,
            socket: None,
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .expect("test deployment-driver client"),
        }
    }
}

/// Lease identity authenticated on every deployment-driver request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverOperationLease<'a> {
    operation_id: Uuid,
    attempt: i32,
    leased_by: &'a str,
}

impl<'a> DriverOperationLease<'a> {
    /// Captures the persisted lease fields required by the driver protocol.
    #[must_use]
    pub fn new(operation_id: Uuid, attempt: i32, leased_by: &'a str) -> Self {
        Self {
            operation_id,
            attempt,
            leased_by,
        }
    }
}

/// Sends a workshop-scoped request using the operation ID as idempotency key.
///
/// # Errors
///
/// Returns a bounded integration error for transport failure, malformed
/// responses, rejected responses, or an invalid lease-owner header.
pub async fn driver_request(
    operation: DriverOperationLease<'_>,
    workshop: Uuid,
    action: &str,
    payload: &Value,
    deployment_driver: &DeploymentDriverConfig,
    decorate: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
) -> Result<Value, IntegrationError> {
    let idempotency_key = operation.operation_id.to_string();
    driver_request_with_key(
        operation,
        workshop,
        action,
        &idempotency_key,
        payload,
        deployment_driver,
        decorate,
    )
    .await
}

/// Sends a workshop-scoped request with an explicit idempotency key.
///
/// # Errors
///
/// Returns a bounded integration error for transport failure, malformed
/// responses, rejected responses, or an invalid lease-owner header.
pub async fn driver_request_with_key(
    operation: DriverOperationLease<'_>,
    workshop: Uuid,
    action: &str,
    idempotency_key: &str,
    payload: &Value,
    deployment_driver: &DeploymentDriverConfig,
    decorate: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
) -> Result<Value, IntegrationError> {
    send_driver_request(
        operation,
        workshop,
        action,
        idempotency_key,
        payload,
        deployment_driver,
        decorate,
    )
    .await
}

/// Sends a fleet-scoped release request with an explicit idempotency key.
///
/// # Errors
///
/// Returns a bounded integration error for transport failure, malformed
/// responses, rejected responses, or an invalid lease-owner header.
pub async fn release_driver_request_with_key(
    operation: DriverOperationLease<'_>,
    idempotency_key: &str,
    payload: &Value,
    deployment_driver: &DeploymentDriverConfig,
    decorate: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
) -> Result<Value, IntegrationError> {
    send_driver_request(
        operation,
        Uuid::nil(),
        "release",
        idempotency_key,
        payload,
        deployment_driver,
        decorate,
    )
    .await
}

async fn send_driver_request(
    operation: DriverOperationLease<'_>,
    workshop: Uuid,
    action: &str,
    idempotency_key: &str,
    payload: &Value,
    deployment_driver: &DeploymentDriverConfig,
    decorate: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
) -> Result<Value, IntegrationError> {
    let request = build_driver_request(
        operation,
        workshop,
        action,
        idempotency_key,
        payload,
        deployment_driver,
    )?;
    let response = decorate(request).send().await.map_err(|error| {
        if error.is_timeout() {
            IntegrationError::UnknownOutcome
        } else {
            IntegrationError::Unavailable
        }
    })?;
    let status = response.status();
    let value: Value = response
        .json()
        .await
        .map_err(|_| IntegrationError::ContractDrift)?;
    if !status.is_success() {
        return Err(classify_driver_response(action, status, &value));
    }
    Ok(value)
}

fn build_driver_request(
    operation: DriverOperationLease<'_>,
    workshop: Uuid,
    action: &str,
    idempotency_key: &str,
    payload: &Value,
    deployment_driver: &DeploymentDriverConfig,
) -> Result<reqwest::RequestBuilder, IntegrationError> {
    let lease_owner =
        HeaderValue::try_from(operation.leased_by).map_err(|_| IntegrationError::ContractDrift)?;
    let url = deployment_driver
        .url
        .join(&format!("/v1/tenants/{workshop}/{action}"))
        .map_err(|_| IntegrationError::ContractDrift)?;
    Ok(deployment_driver
        .client
        .post(url)
        .header(AUTHORIZATION, deployment_driver.authorization.clone())
        .header("idempotency-key", idempotency_key)
        .header("x-control-operation-id", operation.operation_id.to_string())
        .header("x-control-operation-attempt", operation.attempt)
        .header("x-control-operation-lease-owner", lease_owner)
        .json(payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request(
        workshop: Uuid,
        action: &str,
        idempotency_key: &str,
    ) -> Result<reqwest::Request, IntegrationError> {
        let operation_id = Uuid::from_u128(1);
        build_driver_request(
            DriverOperationLease::new(operation_id, 7, "worker-1"),
            workshop,
            action,
            idempotency_key,
            &json!({"desired":"state"}),
            &DeploymentDriverConfig::for_test("http://driver.test/base"),
        )?
        .build()
        .map_err(|_| IntegrationError::ContractDrift)
    }

    #[test]
    fn request_contains_exact_authentication_lease_and_idempotency_headers() {
        let workshop = Uuid::from_u128(2);
        let operation_id = Uuid::from_u128(1).to_string();
        let request = request(workshop, "reconcile", "operation:step").unwrap();
        assert_eq!(
            request.url().as_str(),
            format!("http://driver.test/v1/tenants/{workshop}/reconcile")
        );
        for (name, expected) in [
            ("authorization", "Bearer test-driver"),
            ("idempotency-key", "operation:step"),
            ("x-control-operation-id", operation_id.as_str()),
            ("x-control-operation-attempt", "7"),
            ("x-control-operation-lease-owner", "worker-1"),
        ] {
            assert_eq!(request.headers().get(name).unwrap(), expected);
        }
        assert!(request.headers().get(AUTHORIZATION).unwrap().is_sensitive());
        assert_eq!(
            request.body().unwrap().as_bytes(),
            Some(br#"{"desired":"state"}"#.as_slice())
        );
    }

    #[test]
    fn invalid_lease_owner_fails_before_request_delivery() {
        let result = build_driver_request(
            DriverOperationLease::new(Uuid::from_u128(1), 1, "invalid\nowner"),
            Uuid::from_u128(2),
            "reconcile",
            "key",
            &json!({}),
            &DeploymentDriverConfig::for_test("http://driver.test"),
        );
        assert!(matches!(result, Err(IntegrationError::ContractDrift)));
    }

    #[test]
    fn release_request_uses_nil_workshop_and_release_action() {
        let request = request(Uuid::nil(), "release", "release:key").unwrap();
        assert_eq!(
            request.url().path(),
            "/v1/tenants/00000000-0000-0000-0000-000000000000/release"
        );
    }
}
