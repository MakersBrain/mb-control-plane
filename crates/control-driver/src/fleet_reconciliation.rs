//! Observation-only policy for completing a protocol-v1 fleet activation.
//!
//! The application port exposes only the unavoidable runtime observation.
//! Durable reads, the bounded observation deadline, and fenced completion are
//! owned here through named persistence capabilities.

use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

const MAX_FLEET_TENANTS: usize = 500;
const MAX_RELEASE_ID_BYTES: usize = 128;
const FLEET_OBSERVATION_TIMEOUT: Duration = Duration::from_secs(540);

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

/// Raw gateway facts held by an already-admitted reconciliation claim.
///
/// Construction deliberately does not validate observation identity. The
/// coordinator must retain the enclosing claim authority so invalid gateway
/// facts can still be finalized durably as inconclusive.
pub struct FleetGatewayClaim {
    fleet_run_id: Uuid,
    driver_action_id: Uuid,
    original_driver_fence_token: i64,
    gateway_configuration_digest: String,
    target_slot: String,
}

impl FleetGatewayClaim {
    /// Captures raw gateway facts from durable admission.
    #[must_use]
    pub fn new(
        fleet_run_id: Uuid,
        driver_action_id: Uuid,
        original_driver_fence_token: i64,
        gateway_configuration_digest: String,
        target_slot: String,
    ) -> Self {
        Self {
            fleet_run_id,
            driver_action_id,
            original_driver_fence_token,
            gateway_configuration_digest,
            target_slot,
        }
    }
}

/// Raw authority and observation facts for one admitted fleet reconciliation.
///
/// This type has no `Debug` implementation because its execution token is a
/// live durable authority.
pub struct FleetReconciliationClaim {
    reconciliation_id: Uuid,
    driver_operation_id: Uuid,
    original_fence_token: i64,
    original_instance_owner: Uuid,
    instance_owner: Uuid,
    execution_token: Uuid,
    gateway: FleetGatewayClaim,
}

impl FleetReconciliationClaim {
    /// Captures one admitted claim without pre-validating observation facts.
    #[must_use]
    pub fn new(
        reconciliation_id: Uuid,
        driver_operation_id: Uuid,
        original_fence_token: i64,
        original_instance_owner: Uuid,
        instance_owner: Uuid,
        execution_token: Uuid,
        gateway: FleetGatewayClaim,
    ) -> Self {
        Self {
            reconciliation_id,
            driver_operation_id,
            original_fence_token,
            original_instance_owner,
            instance_owner,
            execution_token,
            gateway,
        }
    }
}

/// Bounded terminal failure from fleet reconciliation coordination.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum FleetReconciliationError {
    /// Observation was inconclusive and durable inconclusive finalization succeeded.
    #[error("fleet release observation was inconclusive")]
    ObservationInconclusive(FleetObservationError),
    /// Observation was inconclusive and its finalization could not be confirmed.
    #[error("fleet release observation and finalization were inconclusive")]
    ObservationFinalizationFailed(FleetObservationError),
    /// Observation exceeded its deadline and durable inconclusive finalization succeeded.
    #[error("fleet release observation timed out")]
    TimedOut,
    /// Observation timed out and its finalization could not be confirmed.
    #[error("fleet release timeout finalization was inconclusive")]
    TimeoutFinalizationFailed,
    /// Positive evidence could not be durably finalized.
    #[error("fleet release success finalization was inconclusive")]
    SuccessFinalizationFailed,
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

fn observation_identity(
    claim: &FleetReconciliationClaim,
) -> Result<FleetReconciliationIdentity, FleetObservationError> {
    let gateway = GatewayIdentity::new(
        claim.gateway.fleet_run_id,
        claim.gateway.driver_action_id,
        claim.gateway.original_driver_fence_token,
        claim.gateway.gateway_configuration_digest.clone(),
        &claim.gateway.target_slot,
    )?;
    FleetReconciliationIdentity::new(
        claim.reconciliation_id,
        claim.driver_operation_id,
        claim.original_fence_token,
        claim.original_instance_owner,
        claim.instance_owner,
        claim.execution_token,
        gateway,
    )
}

struct FleetRunObservation {
    tenant_snapshot: Value,
    fleet_generation: i64,
    control_operation_id: Uuid,
}

struct ReleaseObservation {
    manifest: Value,
    status: String,
    odoo_subject_digest: String,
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

/// Least-capability runtime boundary available to reconciliation policy.
///
/// Runtime mutation and job dispatch are deliberately absent. Code constrained
/// to this capability cannot obtain either authority:
///
/// ```compile_fail
/// use control_driver::fleet_reconciliation::FleetRuntimeObservationPort;
///
/// fn forbidden(port: &impl FleetRuntimeObservationPort) {
///     port.dispatch_runtime_job();
/// }
/// ```
#[async_trait]
pub trait FleetRuntimeObservationPort: Sync {
    /// Performs the existing read-only runtime observation and returns evidence.
    async fn observe_runtime(
        &self,
        request: &FleetRuntimeObservation<'_>,
    ) -> Result<Value, FleetObservationError>;
}

#[async_trait]
trait FleetReconciliationEffects: Sync {
    async fn load_fleet_run(
        &self,
        fleet_run_id: Uuid,
        release_id: &str,
        original_fence_token: i64,
    ) -> Result<FleetRunObservation, FleetObservationError>;

    async fn load_release(
        &self,
        release_id: &str,
    ) -> Result<ReleaseObservation, FleetObservationError>;

    async fn observe_runtime(
        &self,
        request: &FleetRuntimeObservation<'_>,
    ) -> Result<Value, FleetObservationError>;

    async fn finish(
        &self,
        claim: &FleetReconciliationClaim,
        outcome: &'static str,
        response: Option<&Value>,
    ) -> Result<bool, ()>;
}

struct LiveFleetReconciliation<'a, P> {
    runtime: &'a P,
    store: &'a control_persistence::Store,
}

#[async_trait]
impl<P: FleetRuntimeObservationPort> FleetReconciliationEffects for LiveFleetReconciliation<'_, P> {
    async fn load_fleet_run(
        &self,
        fleet_run_id: Uuid,
        release_id: &str,
        original_fence_token: i64,
    ) -> Result<FleetRunObservation, FleetObservationError> {
        let run = control_persistence::driver_fleet_reconciliation_state::fleet_run(
            self.store,
            fleet_run_id,
            release_id,
            original_fence_token,
        )
        .await
        .map_err(|_| FleetObservationError::Inconclusive("fleet reconciliation run drifted"))?;
        Ok(FleetRunObservation {
            tenant_snapshot: run.tenant_snapshot,
            fleet_generation: run.fleet_generation,
            control_operation_id: run.operation_id,
        })
    }

    async fn load_release(
        &self,
        release_id: &str,
    ) -> Result<ReleaseObservation, FleetObservationError> {
        let release =
            control_persistence::driver_fleet_reconciliation_state::release(self.store, release_id)
                .await
                .map_err(|_| {
                    FleetObservationError::Inconclusive("fleet reconciliation release is absent")
                })?;
        Ok(ReleaseObservation {
            manifest: release.manifest,
            status: release.status,
            odoo_subject_digest: release.odoo_subject_digest,
        })
    }

    async fn observe_runtime(
        &self,
        request: &FleetRuntimeObservation<'_>,
    ) -> Result<Value, FleetObservationError> {
        self.runtime.observe_runtime(request).await
    }

    async fn finish(
        &self,
        claim: &FleetReconciliationClaim,
        outcome: &'static str,
        response: Option<&Value>,
    ) -> Result<bool, ()> {
        control_persistence::driver_fleet_reconciliation_state::finish(
            self.store,
            &control_persistence::driver_fleet_reconciliation_state::Authority {
                id: claim.reconciliation_id,
                instance_owner: claim.instance_owner,
                execution_token: claim.execution_token,
            },
            outcome,
            response,
        )
        .await
        .map_err(|_| ())
    }
}

async fn observe_fleet_release(
    port: &impl FleetReconciliationEffects,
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

/// Observes and durably finalizes one admitted fleet reconciliation.
///
/// The observation is bounded to 540 seconds. Invalid observation identity,
/// read or runtime failure, and timeout all attempt exactly one fenced
/// `inconclusive` finalization. Positive evidence is returned only after an
/// exact `succeeded` finalization is confirmed.
pub async fn reconcile_fleet_release<P: FleetRuntimeObservationPort>(
    runtime: &P,
    store: &control_persistence::Store,
    payload: &Value,
    claim: &FleetReconciliationClaim,
) -> Result<Value, FleetReconciliationError> {
    coordinate_fleet_release(
        &LiveFleetReconciliation { runtime, store },
        payload,
        claim,
        FLEET_OBSERVATION_TIMEOUT,
    )
    .await
}

async fn coordinate_fleet_release(
    effects: &impl FleetReconciliationEffects,
    payload: &Value,
    claim: &FleetReconciliationClaim,
    timeout: Duration,
) -> Result<Value, FleetReconciliationError> {
    let observation = tokio::time::timeout(timeout, async {
        let identity = observation_identity(claim)?;
        observe_fleet_release(effects, payload, &identity).await
    })
    .await;
    match observation {
        Ok(Ok(response)) => {
            if effects.finish(claim, "succeeded", Some(&response)).await == Ok(true) {
                Ok(response)
            } else {
                Err(FleetReconciliationError::SuccessFinalizationFailed)
            }
        }
        Ok(Err(error)) => {
            if effects.finish(claim, "inconclusive", None).await == Ok(true) {
                Err(FleetReconciliationError::ObservationInconclusive(error))
            } else {
                Err(FleetReconciliationError::ObservationFinalizationFailed(
                    error,
                ))
            }
        }
        Err(_) => {
            if effects.finish(claim, "inconclusive", None).await == Ok(true) {
                Err(FleetReconciliationError::TimedOut)
            } else {
                Err(FleetReconciliationError::TimeoutFinalizationFailed)
            }
        }
    }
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

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FailurePoint {
        ReleaseRead,
        Runtime,
        PendingRuntime,
    }

    #[derive(Clone, Copy)]
    enum FinishBehavior {
        Confirmed,
        Refused,
        Failed,
    }

    struct RecordingEffects {
        events: Mutex<Vec<String>>,
        finish_authorities: Mutex<Vec<(Uuid, Uuid, Uuid)>>,
        failure: Option<FailurePoint>,
        finish: FinishBehavior,
    }

    #[async_trait]
    impl FleetReconciliationEffects for RecordingEffects {
        async fn load_fleet_run(
            &self,
            _: Uuid,
            _: &str,
            _: i64,
        ) -> Result<FleetRunObservation, FleetObservationError> {
            self.events
                .lock()
                .expect("event lock")
                .push("load_run".into());
            Ok(FleetRunObservation {
                tenant_snapshot: json!([{"workshop_id":Uuid::new_v4()}]),
                fleet_generation: 7,
                control_operation_id: Uuid::new_v4(),
            })
        }

        async fn load_release(
            &self,
            release_id: &str,
        ) -> Result<ReleaseObservation, FleetObservationError> {
            self.events
                .lock()
                .expect("event lock")
                .push("load_release".into());
            if self.failure == Some(FailurePoint::ReleaseRead) {
                return Err(FleetObservationError::Inconclusive("release read failed"));
            }
            Ok(ReleaseObservation {
                manifest: json!({"release_id":release_id,"odoo_runtime":{"subject_digest":digest()}}),
                status: "prepared".into(),
                odoo_subject_digest: digest(),
            })
        }

        async fn observe_runtime(
            &self,
            _: &FleetRuntimeObservation<'_>,
        ) -> Result<Value, FleetObservationError> {
            self.events
                .lock()
                .expect("event lock")
                .push("observe_runtime".into());
            if self.failure == Some(FailurePoint::PendingRuntime) {
                return std::future::pending().await;
            }
            if self.failure == Some(FailurePoint::Runtime) {
                return Err(FleetObservationError::Inconclusive(
                    "runtime observation failed",
                ));
            }
            Ok(json!({"verified":true}))
        }

        async fn finish(
            &self,
            claim: &FleetReconciliationClaim,
            outcome: &'static str,
            response: Option<&Value>,
        ) -> Result<bool, ()> {
            self.finish_authorities
                .lock()
                .expect("finish authority lock")
                .push((
                    claim.reconciliation_id,
                    claim.instance_owner,
                    claim.execution_token,
                ));
            self.events
                .lock()
                .expect("event lock")
                .push(format!("finish:{outcome}:{}", response.is_some()));
            match self.finish {
                FinishBehavior::Confirmed => Ok(true),
                FinishBehavior::Refused => Ok(false),
                FinishBehavior::Failed => Err(()),
            }
        }
    }

    fn digest() -> String {
        format!("sha256:{}", "a".repeat(64))
    }

    fn claim(fleet_run_id: Uuid) -> FleetReconciliationClaim {
        FleetReconciliationClaim::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            9,
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            FleetGatewayClaim::new(fleet_run_id, Uuid::new_v4(), 9, digest(), "green".into()),
        )
    }

    fn payload(fleet_run_id: Uuid) -> Value {
        json!({
            "phase":"adopt-fleet",
            "fleet_run_id":fleet_run_id,
            "release_id":"odoo-2026.09.05-abcdef0"
        })
    }

    #[tokio::test]
    async fn successful_coordination_orders_reads_runtime_and_durable_finish() {
        let fleet_run_id = Uuid::new_v4();
        let effects = RecordingEffects {
            events: Mutex::new(Vec::new()),
            finish_authorities: Mutex::new(Vec::new()),
            failure: None,
            finish: FinishBehavior::Confirmed,
        };
        let response = coordinate_fleet_release(
            &effects,
            &payload(fleet_run_id),
            &claim(fleet_run_id),
            Duration::from_secs(1),
        )
        .await
        .expect("complete and finalize observation");
        assert_eq!(response["reconciliation"]["forward_only"], true);
        assert_eq!(response["evidence"], json!({"verified":true}));
        assert_eq!(
            *effects.events.lock().expect("event lock"),
            [
                "load_run",
                "load_release",
                "observe_runtime",
                "finish:succeeded:true"
            ]
        );
    }

    #[tokio::test]
    async fn invalid_identity_uses_raw_authority_to_finalize_inconclusive() {
        let fleet_run_id = Uuid::new_v4();
        let effects = RecordingEffects {
            events: Mutex::new(Vec::new()),
            finish_authorities: Mutex::new(Vec::new()),
            failure: None,
            finish: FinishBehavior::Confirmed,
        };
        let reconciliation_id = Uuid::new_v4();
        let instance_owner = Uuid::new_v4();
        let execution_token = Uuid::new_v4();
        let invalid = FleetReconciliationClaim::new(
            reconciliation_id,
            Uuid::new_v4(),
            9,
            Uuid::new_v4(),
            instance_owner,
            execution_token,
            FleetGatewayClaim::new(Uuid::nil(), Uuid::new_v4(), 9, digest(), "green".into()),
        );
        assert_eq!(
            coordinate_fleet_release(
                &effects,
                &payload(fleet_run_id),
                &invalid,
                Duration::from_secs(1),
            )
            .await,
            Err(FleetReconciliationError::ObservationInconclusive(
                FleetObservationError::Inconclusive(
                    "fleet reconciliation gateway identity is invalid",
                ),
            ))
        );
        assert_eq!(
            *effects.events.lock().expect("event lock"),
            ["finish:inconclusive:false"]
        );
        assert_eq!(
            *effects
                .finish_authorities
                .lock()
                .expect("finish authority lock"),
            [(reconciliation_id, instance_owner, execution_token)]
        );
    }

    #[tokio::test]
    async fn failed_read_stops_runtime_and_finalizes_inconclusive_once() {
        let fleet_run_id = Uuid::new_v4();
        let effects = RecordingEffects {
            events: Mutex::new(Vec::new()),
            finish_authorities: Mutex::new(Vec::new()),
            failure: Some(FailurePoint::ReleaseRead),
            finish: FinishBehavior::Confirmed,
        };
        assert_eq!(
            coordinate_fleet_release(
                &effects,
                &payload(fleet_run_id),
                &claim(fleet_run_id),
                Duration::from_secs(1),
            )
            .await,
            Err(FleetReconciliationError::ObservationInconclusive(
                FleetObservationError::Inconclusive("release read failed"),
            ))
        );
        assert_eq!(
            *effects.events.lock().expect("event lock"),
            ["load_run", "load_release", "finish:inconclusive:false"]
        );
    }

    #[tokio::test]
    async fn invalid_request_class_survives_inconclusive_finalization() {
        let fleet_run_id = Uuid::new_v4();
        let effects = RecordingEffects {
            events: Mutex::new(Vec::new()),
            finish_authorities: Mutex::new(Vec::new()),
            failure: None,
            finish: FinishBehavior::Confirmed,
        };
        assert_eq!(
            coordinate_fleet_release(
                &effects,
                &json!({"phase":"adopt-fleet","fleet_run_id":fleet_run_id}),
                &claim(fleet_run_id),
                Duration::from_secs(1),
            )
            .await,
            Err(FleetReconciliationError::ObservationInconclusive(
                FleetObservationError::InvalidRequest("release_id is required"),
            ))
        );
        assert_eq!(
            *effects.events.lock().expect("event lock"),
            ["finish:inconclusive:false"]
        );
    }

    #[tokio::test]
    async fn finalization_refusal_or_failure_never_returns_positive_evidence() {
        for behavior in [FinishBehavior::Refused, FinishBehavior::Failed] {
            let fleet_run_id = Uuid::new_v4();
            let effects = RecordingEffects {
                events: Mutex::new(Vec::new()),
                finish_authorities: Mutex::new(Vec::new()),
                failure: None,
                finish: behavior,
            };
            assert_eq!(
                coordinate_fleet_release(
                    &effects,
                    &payload(fleet_run_id),
                    &claim(fleet_run_id),
                    Duration::from_secs(1),
                )
                .await,
                Err(FleetReconciliationError::SuccessFinalizationFailed)
            );
            assert_eq!(
                effects.events.lock().expect("event lock").last(),
                Some(&"finish:succeeded:true".to_owned())
            );
        }
    }

    #[tokio::test]
    async fn timeout_cancels_observation_then_finalizes_inconclusive_once() {
        for (finish, expected) in [
            (
                FinishBehavior::Confirmed,
                FleetReconciliationError::TimedOut,
            ),
            (
                FinishBehavior::Failed,
                FleetReconciliationError::TimeoutFinalizationFailed,
            ),
        ] {
            let fleet_run_id = Uuid::new_v4();
            let effects = RecordingEffects {
                events: Mutex::new(Vec::new()),
                finish_authorities: Mutex::new(Vec::new()),
                failure: Some(FailurePoint::PendingRuntime),
                finish,
            };
            assert_eq!(
                coordinate_fleet_release(
                    &effects,
                    &payload(fleet_run_id),
                    &claim(fleet_run_id),
                    Duration::from_millis(1),
                )
                .await,
                Err(expected)
            );
            assert_eq!(
                *effects.events.lock().expect("event lock"),
                [
                    "load_run",
                    "load_release",
                    "observe_runtime",
                    "finish:inconclusive:false"
                ]
            );
        }
    }

    #[tokio::test]
    async fn observation_and_finalization_failure_remain_distinct() {
        let fleet_run_id = Uuid::new_v4();
        let effects = RecordingEffects {
            events: Mutex::new(Vec::new()),
            finish_authorities: Mutex::new(Vec::new()),
            failure: Some(FailurePoint::Runtime),
            finish: FinishBehavior::Failed,
        };
        assert_eq!(
            coordinate_fleet_release(
                &effects,
                &payload(fleet_run_id),
                &claim(fleet_run_id),
                Duration::from_secs(1),
            )
            .await,
            Err(FleetReconciliationError::ObservationFinalizationFailed(
                FleetObservationError::Inconclusive("runtime observation failed"),
            ))
        );
        assert_eq!(
            *effects.events.lock().expect("event lock"),
            [
                "load_run",
                "load_release",
                "observe_runtime",
                "finish:inconclusive:false"
            ]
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
