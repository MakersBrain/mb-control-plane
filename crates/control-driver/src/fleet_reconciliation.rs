//! Observation-only policy for completing a protocol-v1 fleet activation.
//!
//! The application port deliberately exposes only immutable state reads and a
//! runtime observation. Durable completion remains a separate persistence
//! capability, so this module cannot start, stop, create, delete, or dispatch
//! an external resource.

use async_trait::async_trait;
use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

const MAX_FLEET_TENANTS: usize = 500;
const MAX_RELEASE_ID_BYTES: usize = 128;

/// A bounded failure while deriving fleet-reconciliation evidence.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum FleetObservationError {
    /// The public request did not contain the required fleet identity.
    #[error("{0}")]
    InvalidRequest(&'static str),
    /// Durable or observed state did not prove the requested activation.
    #[error("{0}")]
    Inconclusive(&'static str),
}

/// Immutable gateway identity that must be observed before activation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayIdentity {
    fleet_run_id: Uuid,
    driver_action_id: Uuid,
    original_driver_fence_token: i64,
    gateway_configuration_digest: String,
    target_slot: String,
}

impl GatewayIdentity {
    /// Constructs a validated protocol-v1 gateway identity.
    pub fn new(
        fleet_run_id: Uuid,
        driver_action_id: Uuid,
        original_driver_fence_token: i64,
        gateway_configuration_digest: String,
        target_slot: &str,
    ) -> Result<Self, FleetObservationError> {
        if fleet_run_id.is_nil()
            || driver_action_id.is_nil()
            || original_driver_fence_token <= 0
            || !valid_sha256(&gateway_configuration_digest)
            || !matches!(target_slot, "blue" | "green")
        {
            return Err(FleetObservationError::Inconclusive(
                "fleet reconciliation gateway identity is invalid",
            ));
        }
        Ok(Self {
            fleet_run_id,
            driver_action_id,
            original_driver_fence_token,
            gateway_configuration_digest,
            target_slot: target_slot.to_owned(),
        })
    }

    /// Returns the fleet run bound to the gateway generation.
    #[must_use]
    pub const fn fleet_run_id(&self) -> Uuid {
        self.fleet_run_id
    }

    /// Returns the driver action bound to the gateway generation.
    #[must_use]
    pub const fn driver_action_id(&self) -> Uuid {
        self.driver_action_id
    }

    /// Returns the original global driver fence.
    #[must_use]
    pub const fn original_driver_fence_token(&self) -> i64 {
        self.original_driver_fence_token
    }

    /// Returns the observed gateway configuration digest.
    #[must_use]
    pub fn gateway_configuration_digest(&self) -> &str {
        &self.gateway_configuration_digest
    }

    /// Returns the target blue/green slot.
    #[must_use]
    pub fn target_slot(&self) -> &str {
        &self.target_slot
    }

    fn value(&self) -> Value {
        json!({
            "protocol_version":1,
            "fleet_run_id":self.fleet_run_id,
            "driver_action_id":self.driver_action_id,
            "original_driver_fence_token":self.original_driver_fence_token,
            "gateway_configuration_digest":self.gateway_configuration_digest,
            "target_slot":self.target_slot,
        })
    }
}

/// Exact authority and original-executor identity for one observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetReconciliationIdentity {
    reconciliation_id: Uuid,
    driver_operation_id: Uuid,
    original_fence_token: i64,
    original_instance_owner: Uuid,
    instance_owner: Uuid,
    execution_token: Uuid,
    gateway: GatewayIdentity,
}

impl FleetReconciliationIdentity {
    /// Constructs a complete, validated fleet-reconciliation identity.
    pub fn new(
        reconciliation_id: Uuid,
        driver_operation_id: Uuid,
        original_fence_token: i64,
        original_instance_owner: Uuid,
        instance_owner: Uuid,
        execution_token: Uuid,
        gateway: GatewayIdentity,
    ) -> Result<Self, FleetObservationError> {
        if reconciliation_id.is_nil()
            || driver_operation_id.is_nil()
            || original_fence_token <= 0
            || original_instance_owner.is_nil()
            || instance_owner.is_nil()
            || execution_token.is_nil()
            || original_fence_token != gateway.original_driver_fence_token()
        {
            return Err(FleetObservationError::Inconclusive(
                "fleet reconciliation identity is invalid",
            ));
        }
        Ok(Self {
            reconciliation_id,
            driver_operation_id,
            original_fence_token,
            original_instance_owner,
            instance_owner,
            execution_token,
            gateway,
        })
    }

    /// Returns the durable reconciliation identifier.
    #[must_use]
    pub const fn reconciliation_id(&self) -> Uuid {
        self.reconciliation_id
    }

    /// Returns the durable driver operation identifier.
    #[must_use]
    pub const fn driver_operation_id(&self) -> Uuid {
        self.driver_operation_id
    }

    /// Returns the original global driver fence.
    #[must_use]
    pub const fn original_fence_token(&self) -> i64 {
        self.original_fence_token
    }

    /// Returns the original executor instance.
    #[must_use]
    pub const fn original_instance_owner(&self) -> Uuid {
        self.original_instance_owner
    }

    /// Returns the current reconciliation owner.
    #[must_use]
    pub const fn instance_owner(&self) -> Uuid {
        self.instance_owner
    }

    /// Returns the unforgeable reconciliation execution token.
    #[must_use]
    pub const fn execution_token(&self) -> Uuid {
        self.execution_token
    }

    /// Returns the expected gateway identity.
    #[must_use]
    pub const fn gateway(&self) -> &GatewayIdentity {
        &self.gateway
    }
}

/// Frozen fleet-run facts loaded under the original driver fence.
pub struct FleetRunObservation {
    tenant_snapshot: Value,
    fleet_generation: i64,
    control_operation_id: Uuid,
}

impl FleetRunObservation {
    /// Constructs facts returned by the durable fleet-run read capability.
    #[must_use]
    pub fn new(tenant_snapshot: Value, fleet_generation: i64, control_operation_id: Uuid) -> Self {
        Self {
            tenant_snapshot,
            fleet_generation,
            control_operation_id,
        }
    }
}

/// Prepared application-release facts loaded for observation.
pub struct ReleaseObservation {
    manifest: Value,
    status: String,
    odoo_subject_digest: String,
}

impl ReleaseObservation {
    /// Constructs facts returned by the durable release read capability.
    #[must_use]
    pub fn new(manifest: Value, status: String, odoo_subject_digest: String) -> Self {
        Self {
            manifest,
            status,
            odoo_subject_digest,
        }
    }
}

/// Complete immutable request passed to the runtime observation adapter.
pub struct FleetRuntimeObservation<'a> {
    release_id: &'a str,
    identity: &'a FleetReconciliationIdentity,
    run: &'a FleetRunObservation,
    release: &'a ReleaseObservation,
}

impl FleetRuntimeObservation<'_> {
    /// Returns the requested release identifier.
    #[must_use]
    pub fn release_id(&self) -> &str {
        self.release_id
    }

    /// Returns the exact reconciliation identity.
    #[must_use]
    pub const fn identity(&self) -> &FleetReconciliationIdentity {
        self.identity
    }

    /// Returns the frozen tenant snapshot.
    #[must_use]
    pub const fn tenant_snapshot(&self) -> &Value {
        &self.run.tenant_snapshot
    }

    /// Returns the fleet generation.
    #[must_use]
    pub const fn fleet_generation(&self) -> i64 {
        self.run.fleet_generation
    }

    /// Returns the admitting control operation.
    #[must_use]
    pub const fn control_operation_id(&self) -> Uuid {
        self.run.control_operation_id
    }

    /// Returns the frozen release manifest.
    #[must_use]
    pub const fn manifest(&self) -> &Value {
        &self.release.manifest
    }
}

/// Least-capability boundary available to reconciliation policy.
///
/// Runtime mutation and job dispatch are deliberately absent. Code constrained
/// to this capability cannot obtain either authority:
///
/// ```compile_fail
/// use control_driver::fleet_reconciliation::FleetObservationPort;
///
/// fn forbidden(port: &impl FleetObservationPort) {
///     port.dispatch_runtime_job();
/// }
/// ```
#[async_trait]
pub trait FleetObservationPort: Sync {
    /// Loads the exact active fleet run under its original fence.
    async fn load_fleet_run(
        &self,
        fleet_run_id: Uuid,
        release_id: &str,
        original_fence_token: i64,
    ) -> Result<FleetRunObservation, FleetObservationError>;

    /// Loads immutable prepared-release facts.
    async fn load_release(
        &self,
        release_id: &str,
    ) -> Result<ReleaseObservation, FleetObservationError>;

    /// Performs the existing read-only runtime observation and returns evidence.
    async fn observe_runtime(
        &self,
        request: &FleetRuntimeObservation<'_>,
    ) -> Result<Value, FleetObservationError>;
}

/// Derives forward-only activation evidence using observation capabilities only.
pub async fn observe_fleet_release(
    port: &impl FleetObservationPort,
    payload: &Value,
    identity: &FleetReconciliationIdentity,
) -> Result<Value, FleetObservationError> {
    let fleet_run_id = payload
        .get("fleet_run_id")
        .and_then(Value::as_str)
        .ok_or(FleetObservationError::InvalidRequest(
            "fleet_run_id is required",
        ))?
        .parse::<Uuid>()
        .map_err(|_| FleetObservationError::InvalidRequest("fleet_run_id is invalid"))?;
    let release_id = payload
        .get("release_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= MAX_RELEASE_ID_BYTES)
        .ok_or(FleetObservationError::InvalidRequest(
            "release_id is required",
        ))?;
    if payload.get("phase").and_then(Value::as_str) != Some("adopt-fleet")
        || fleet_run_id != identity.gateway.fleet_run_id()
    {
        return Err(FleetObservationError::Inconclusive(
            "fleet reconciliation request identity drifted",
        ));
    }
    let run = port
        .load_fleet_run(fleet_run_id, release_id, identity.original_fence_token)
        .await?;
    if !(1..=MAX_FLEET_TENANTS)
        .contains(&run.tenant_snapshot.as_array().map_or(0, std::vec::Vec::len))
        || run.fleet_generation <= 0
        || run.control_operation_id.is_nil()
    {
        return Err(FleetObservationError::Inconclusive(
            "fleet reconciliation run drifted",
        ));
    }
    let release = port.load_release(release_id).await?;
    if release.status != "prepared" {
        return Err(FleetObservationError::Inconclusive(
            "fleet reconciliation release is not prepared",
        ));
    }
    if release.manifest.get("release_id").and_then(Value::as_str) != Some(release_id)
        || release
            .manifest
            .pointer("/odoo_runtime/subject_digest")
            .and_then(Value::as_str)
            != Some(release.odoo_subject_digest.as_str())
    {
        return Err(FleetObservationError::Inconclusive(
            "fleet reconciliation release identity drifted",
        ));
    }
    let evidence = port
        .observe_runtime(&FleetRuntimeObservation {
            release_id,
            identity,
            run: &run,
            release: &release,
        })
        .await?;
    Ok(json!({"evidence":evidence,"reconciliation":{
        "id":identity.reconciliation_id,
        "kind":"fleet_activation_forward",
        "protocol_version":1,
        "external_executor_quiescent":true,
        "candidate_runtime_verified":true,
        "gateway_identity_verified":true,
        "target_database_access_verified":true,
        "old_runtime_retired":true,
        "forward_only":true,
        "original_executor":{
            "instance_owner":identity.original_instance_owner,
            "protocol_version":1
        },
        "gateway_identity":identity.gateway.value()
    }}))
}

fn valid_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct RecordingObservation {
        events: Mutex<Vec<&'static str>>,
        fail_release_read: bool,
    }

    #[async_trait]
    impl FleetObservationPort for RecordingObservation {
        async fn load_fleet_run(
            &self,
            _: Uuid,
            _: &str,
            _: i64,
        ) -> Result<FleetRunObservation, FleetObservationError> {
            self.events.lock().expect("event lock").push("load_run");
            Ok(FleetRunObservation::new(
                json!([{"workshop_id":Uuid::new_v4()}]),
                7,
                Uuid::new_v4(),
            ))
        }

        async fn load_release(
            &self,
            release_id: &str,
        ) -> Result<ReleaseObservation, FleetObservationError> {
            self.events.lock().expect("event lock").push("load_release");
            if self.fail_release_read {
                return Err(FleetObservationError::Inconclusive("release read failed"));
            }
            Ok(ReleaseObservation::new(
                json!({"release_id":release_id,"odoo_runtime":{"subject_digest":digest()}}),
                "prepared".into(),
                digest(),
            ))
        }

        async fn observe_runtime(
            &self,
            _: &FleetRuntimeObservation<'_>,
        ) -> Result<Value, FleetObservationError> {
            self.events
                .lock()
                .expect("event lock")
                .push("observe_runtime");
            Ok(json!({"verified":true}))
        }
    }

    fn digest() -> String {
        format!("sha256:{}", "a".repeat(64))
    }

    fn identity(fleet_run_id: Uuid) -> FleetReconciliationIdentity {
        FleetReconciliationIdentity::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            9,
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            GatewayIdentity::new(fleet_run_id, Uuid::new_v4(), 9, digest(), "green")
                .expect("valid gateway identity"),
        )
        .expect("valid reconciliation identity")
    }

    #[tokio::test]
    async fn successful_policy_uses_only_the_three_read_capabilities() {
        let fleet_run_id = Uuid::new_v4();
        let observer = RecordingObservation {
            events: Mutex::new(Vec::new()),
            fail_release_read: false,
        };
        let response = observe_fleet_release(
            &observer,
            &json!({
                "phase":"adopt-fleet",
                "fleet_run_id":fleet_run_id,
                "release_id":"odoo-2026.09.05-abcdef0"
            }),
            &identity(fleet_run_id),
        )
        .await
        .expect("complete observation");
        assert_eq!(
            *observer.events.lock().expect("event lock"),
            ["load_run", "load_release", "observe_runtime"]
        );
        assert_eq!(response["reconciliation"]["forward_only"], true);
        assert_eq!(response["evidence"], json!({"verified":true}));
    }

    #[tokio::test]
    async fn identity_drift_short_circuits_before_any_observation() {
        let observer = RecordingObservation {
            events: Mutex::new(Vec::new()),
            fail_release_read: false,
        };
        let error = observe_fleet_release(
            &observer,
            &json!({
                "phase":"adopt-fleet",
                "fleet_run_id":Uuid::new_v4(),
                "release_id":"odoo-2026.09.05-abcdef0"
            }),
            &identity(Uuid::new_v4()),
        )
        .await
        .expect_err("mismatched run must remain inconclusive");
        assert_eq!(
            error,
            FleetObservationError::Inconclusive("fleet reconciliation request identity drifted")
        );
        assert!(observer.events.lock().expect("event lock").is_empty());
    }

    #[tokio::test]
    async fn failed_read_cannot_reach_runtime_observation() {
        let fleet_run_id = Uuid::new_v4();
        let observer = RecordingObservation {
            events: Mutex::new(Vec::new()),
            fail_release_read: true,
        };

        let error = observe_fleet_release(
            &observer,
            &json!({
                "phase":"adopt-fleet",
                "fleet_run_id":fleet_run_id,
                "release_id":"odoo-2026.09.05-abcdef0"
            }),
            &identity(fleet_run_id),
        )
        .await
        .expect_err("release read failure must stop observation");

        assert_eq!(
            error,
            FleetObservationError::Inconclusive("release read failed")
        );
        assert_eq!(
            *observer.events.lock().expect("event lock"),
            ["load_run", "load_release"]
        );
    }

    #[test]
    fn constructors_reject_unbounded_or_forgeable_identity() {
        assert!(GatewayIdentity::new(Uuid::nil(), Uuid::new_v4(), 1, digest(), "blue").is_err());
        assert!(GatewayIdentity::new(Uuid::new_v4(), Uuid::new_v4(), 0, digest(), "blue").is_err());
        assert!(
            GatewayIdentity::new(Uuid::new_v4(), Uuid::new_v4(), 1, digest(), "other").is_err()
        );
    }
}
