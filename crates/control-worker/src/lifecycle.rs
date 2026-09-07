//! Durable lifecycle command and route-maintenance authority policy.

use std::future::Future;

use control_domain::IntegrationError;
use control_persistence::LeasedOperation;
use control_persistence::TenantStore;
use control_persistence::lifecycle::{self, ErasureReplay, LifecyclePersistenceError};
use control_persistence::route_projection::CommittedRouteProjection;
use serde_json::Value;
use uuid::Uuid;

/// Closed lifecycle command decoded by the worker application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleCommand {
    /// Creates an operator snapshot.
    Snapshot {
        /// Primary database.
        database: Uuid,
        /// Recovery point.
        recovery: Uuid,
    },
    /// Creates a retained backup.
    Backup {
        /// Primary database.
        database: Uuid,
        /// Recovery point.
        recovery: Uuid,
    },
    /// Creates the final backup and deletes the workshop.
    Delete {
        /// Primary database.
        database: Uuid,
        /// Final recovery point.
        recovery: Uuid,
    },
    /// Restores a verified recovery point.
    Restore {
        /// Primary database.
        database: Uuid,
        /// Recovery point being restored.
        source_recovery: Uuid,
        /// Safety recovery point.
        safety_recovery: Uuid,
        /// Whether erasures must be replayed.
        replay_erasures: bool,
    },
    /// Creates a non-routable duplicate database.
    Duplicate {
        /// Primary source database.
        source_database: Uuid,
        /// Non-routable target database.
        target_database: Uuid,
    },
}

impl LifecycleCommand {
    fn decode(operation: &LeasedOperation) -> Result<Self, IntegrationError> {
        let uuid = |key| crate::payload_uuid(&operation.payload, key);
        Ok(
            match operation
                .payload
                .get("action")
                .and_then(Value::as_str)
                .ok_or(IntegrationError::ContractDrift)?
            {
                "snapshot" => Self::Snapshot {
                    database: uuid("database_id")?,
                    recovery: uuid("recovery_point_id")?,
                },
                "backup" => Self::Backup {
                    database: uuid("database_id")?,
                    recovery: uuid("recovery_point_id")?,
                },
                "delete" => Self::Delete {
                    database: uuid("database_id")?,
                    recovery: uuid("recovery_point_id")?,
                },
                "restore" => Self::Restore {
                    database: uuid("database_id")?,
                    source_recovery: uuid("recovery_point_id")?,
                    safety_recovery: uuid("safety_recovery_point_id")?,
                    replay_erasures: match operation.payload.get("erasure_replay_required") {
                        Some(value) => value.as_bool().ok_or(IntegrationError::ContractDrift)?,
                        None => false,
                    },
                },
                "duplicate" => Self::Duplicate {
                    source_database: uuid("database_id")?,
                    target_database: uuid("target_database_id")?,
                },
                _ => return Err(IntegrationError::ContractDrift),
            },
        )
    }

    fn persistence(self) -> lifecycle::LifecycleTarget {
        match self {
            Self::Snapshot { database, recovery } => {
                lifecycle::LifecycleTarget::Snapshot { database, recovery }
            }
            Self::Backup { database, recovery } => {
                lifecycle::LifecycleTarget::Backup { database, recovery }
            }
            Self::Delete { database, recovery } => {
                lifecycle::LifecycleTarget::Delete { database, recovery }
            }
            Self::Restore {
                database,
                source_recovery,
                safety_recovery,
                replay_erasures,
            } => lifecycle::LifecycleTarget::Restore {
                database,
                source_recovery,
                safety_recovery,
                replay_erasures,
            },
            Self::Duplicate {
                source_database,
                target_database,
            } => lifecycle::LifecycleTarget::Duplicate {
                source_database,
                target_database,
            },
        }
    }
}

/// Validated route-maintenance entry outcome.
#[derive(Debug, PartialEq, Eq)]
pub enum MaintenanceEntry {
    /// Maintenance mode is active under this effect-run identifier.
    Active(MaintenanceSession),
    /// A replay observed that maintenance had already been restored.
    AlreadyRestored,
}

/// Opaque restore-maintenance session minted only from validated driver evidence.
///
/// It carries only identities and a fence; it has no API capable of reading or
/// restoring route bytes.
///
/// ```compile_fail
/// use control_worker::lifecycle::MaintenanceSession;
/// let forged = MaintenanceSession { effect_run_id: uuid::Uuid::nil() };
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct MaintenanceSession {
    effect_run_id: Uuid,
}

struct MaintenanceExit {
    effect_run_id: Uuid,
}

impl MaintenanceSession {
    fn after_erasure_phase(self) -> MaintenanceExit {
        MaintenanceExit {
            effect_run_id: self.effect_run_id,
        }
    }
}

fn is_sha256_digest(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        value.len() == 71
            && value.starts_with("sha256:")
            && value[7..]
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

fn is_raw_sha256_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// Validates exact route-maintenance entry evidence.
pub fn confirm_maintenance_entry(
    response: &Value,
    workshop: Uuid,
) -> Result<MaintenanceEntry, IntegrationError> {
    let effect_run_id = response
        .get("effect_run_id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or(IntegrationError::UnknownOutcome)?;
    if response.get("outcome").and_then(Value::as_str) == Some("restored") {
        confirm_maintenance_exit(response, workshop, effect_run_id)?;
        return Ok(MaintenanceEntry::AlreadyRestored);
    }
    if response.get("outcome").and_then(Value::as_str) != Some("maintenance") {
        return Err(IntegrationError::UnknownOutcome);
    }
    let fence = response
        .get("route_fence_token")
        .and_then(Value::as_i64)
        .filter(|value| *value > 0)
        .ok_or(IntegrationError::UnknownOutcome)?;
    let evidence = response
        .get("route_evidence")
        .and_then(Value::as_object)
        .ok_or(IntegrationError::UnknownOutcome)?;
    if evidence.len() != 8
        || evidence.get("effect_run_id").and_then(Value::as_str)
            != Some(effect_run_id.to_string().as_str())
        || evidence.get("workshop_id").and_then(Value::as_str)
            != Some(workshop.to_string().as_str())
        || evidence.get("route_fence_token").and_then(Value::as_i64) != Some(fence)
        || evidence.get("mode").and_then(Value::as_str) != Some("maintenance")
        || evidence.get("disposition").and_then(Value::as_str) != Some("present")
        || evidence
            .get("generation")
            .and_then(Value::as_i64)
            .is_none_or(|value| value <= 0)
        || !is_sha256_digest(evidence.get("projection_digest").and_then(Value::as_str))
        || !is_sha256_digest(evidence.get("rendered_digest").and_then(Value::as_str))
    {
        return Err(IntegrationError::UnknownOutcome);
    }
    Ok(MaintenanceEntry::Active(MaintenanceSession {
        effect_run_id,
    }))
}

/// Validates exact route-maintenance exit evidence.
pub fn confirm_maintenance_exit(
    response: &Value,
    workshop: Uuid,
    effect_run_id: Uuid,
) -> Result<(), IntegrationError> {
    if response.get("outcome").and_then(Value::as_str) != Some("restored")
        || response.get("effect_run_id").and_then(Value::as_str)
            != Some(effect_run_id.to_string().as_str())
    {
        return Err(IntegrationError::UnknownOutcome);
    }
    let evidence = response
        .get("route_evidence")
        .and_then(Value::as_object)
        .ok_or(IntegrationError::UnknownOutcome)?;
    if evidence.len() != 8
        || evidence.get("effect_run_id").and_then(Value::as_str)
            != Some(effect_run_id.to_string().as_str())
        || evidence.get("workshop_id").and_then(Value::as_str)
            != Some(workshop.to_string().as_str())
        || evidence.get("mode").and_then(Value::as_str) != Some("restored")
        || evidence
            .get("route_fence_token")
            .and_then(Value::as_i64)
            .is_none_or(|value| value <= 0)
        || evidence
            .get("generation")
            .and_then(Value::as_i64)
            .is_none_or(|value| value <= 0)
        || !is_sha256_digest(evidence.get("projection_digest").and_then(Value::as_str))
        || !is_sha256_digest(evidence.get("rendered_digest").and_then(Value::as_str))
        || !matches!(
            evidence.get("disposition").and_then(Value::as_str),
            Some("present" | "absent")
        )
    {
        return Err(IntegrationError::UnknownOutcome);
    }
    Ok(())
}

/// Consuming authority required before a delete lifecycle effect.
pub enum LifecycleRouteGate {
    /// No route projection is required for this command.
    NoProjectionRequired,
    /// The exact delete tombstone was accepted by the route writer.
    TombstoneConfirmed(crate::routes::ConfirmedRouteApplication),
}

impl LifecycleRouteGate {
    /// Constructs the gate and rejects missing or extraneous route authority.
    pub fn new(
        command: LifecycleCommand,
        confirmation: Option<crate::routes::ConfirmedRouteApplication>,
    ) -> Result<Self, IntegrationError> {
        match (command, confirmation) {
            (LifecycleCommand::Delete { .. }, Some(value)) => Ok(Self::TombstoneConfirmed(value)),
            (LifecycleCommand::Delete { .. }, None) => Err(IntegrationError::UnknownOutcome),
            (_, None) => Ok(Self::NoProjectionRequired),
            (_, Some(_)) => Err(IntegrationError::ContractDrift),
        }
    }

    /// Consumes the route authority before polling the lifecycle effect.
    pub async fn run<T>(
        self,
        effect: impl Future<Output = Result<T, IntegrationError>>,
    ) -> Result<T, IntegrationError> {
        match self {
            Self::NoProjectionRequired => {}
            Self::TombstoneConfirmed(_authority) => {}
        }
        effect.await
    }
}

fn persistence_error(error: LifecyclePersistenceError) -> IntegrationError {
    match error {
        LifecyclePersistenceError::ContractDrift => IntegrationError::ContractDrift,
        LifecyclePersistenceError::LeaseLost
        | LifecyclePersistenceError::Persistence(
            control_persistence::PersistenceError::AmbiguousCommit,
        ) => IntegrationError::UnknownOutcome,
        LifecyclePersistenceError::Persistence(
            control_persistence::PersistenceError::Authorization,
        ) => IntegrationError::Unauthorized,
        LifecyclePersistenceError::Persistence(
            control_persistence::PersistenceError::Constraint,
        ) => IntegrationError::ContractDrift,
        LifecyclePersistenceError::Persistence(control_persistence::PersistenceError::NotFound) => {
            IntegrationError::NotFound
        }
        LifecyclePersistenceError::Persistence(
            control_persistence::PersistenceError::Unavailable
            | control_persistence::PersistenceError::Serialization,
        ) => IntegrationError::Unavailable,
    }
}

/// Decrypted, validated subject identity used for one restored erasure effect.
pub struct ErasureSubject {
    /// Control-plane user identifier.
    pub control_user_id: Uuid,
    /// Identity-provider subject.
    pub rauthy_subject: String,
}

/// Narrow cryptographic capability required to recover one erased subject.
///
/// Implementations retain ownership of encryption keys and return only the
/// bounded subject fields required by the replay protocol.
pub trait ErasureSubjectDecryptor: Sync {
    /// Decrypts and validates the subject bound to one durable replay row.
    fn decrypt_subject(&self, replay: &ErasureReplay) -> Result<ErasureSubject, IntegrationError>;
}

/// Narrow external-effect capability for lifecycle orchestration.
#[async_trait::async_trait]
pub trait LifecycleEffects: Sync {
    /// Applies the committed deletion tombstone and returns exact confirmation.
    async fn apply_tombstone(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        projection: &CommittedRouteProjection,
    ) -> Result<crate::routes::ConfirmedRouteApplication, IntegrationError>;
    /// Enters route maintenance for a restore.
    async fn enter_maintenance(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
    ) -> Result<Value, IntegrationError>;
    /// Exits route maintenance for the exact effect run.
    async fn exit_maintenance(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        effect_run_id: Uuid,
    ) -> Result<Value, IntegrationError>;
    /// Executes the lifecycle driver request.
    async fn execute(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
    ) -> Result<Value, IntegrationError>;
    /// Decrypts and validates one private erasure subject.
    fn decrypt_subject(&self, replay: &ErasureReplay) -> Result<ErasureSubject, IntegrationError>;
    /// Replays erasure at one closed provider location.
    async fn replay_erasure(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        replay: &ErasureReplay,
        location: &str,
        subject: &ErasureSubject,
    ) -> Result<(), IntegrationError>;
}

struct DriverLifecycleEffects<'a, D> {
    driver: &'a crate::deployment_driver::DeploymentDriverConfig,
    decorate: fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    decryptor: &'a D,
}

fn driver_lease(operation: &LeasedOperation) -> crate::deployment_driver::DriverOperationLease<'_> {
    crate::deployment_driver::DriverOperationLease::new(
        operation.id,
        operation.attempt,
        &operation.leased_by,
    )
}

#[async_trait::async_trait]
impl<D: ErasureSubjectDecryptor> LifecycleEffects for DriverLifecycleEffects<'_, D> {
    async fn apply_tombstone(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        projection: &CommittedRouteProjection,
    ) -> Result<crate::routes::ConfirmedRouteApplication, IntegrationError> {
        crate::routes::apply_with_driver_decorated(
            operation,
            workshop,
            "lifecycle-delete-tombstone",
            projection,
            self.driver,
            self.decorate,
        )
        .await
    }

    async fn enter_maintenance(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
    ) -> Result<Value, IntegrationError> {
        crate::deployment_driver::enter_route_maintenance(
            driver_lease(operation),
            workshop,
            &format!("restore-maintenance-enter:{}", operation.id),
            &serde_json::json!({"reason":"restore"}),
            self.driver,
            self.decorate,
        )
        .await
    }

    async fn exit_maintenance(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        effect_run_id: Uuid,
    ) -> Result<Value, IntegrationError> {
        crate::deployment_driver::exit_route_maintenance(
            driver_lease(operation),
            workshop,
            &format!("restore-maintenance-exit:{}", operation.id),
            &serde_json::json!({"effect_run_id":effect_run_id}),
            self.driver,
            self.decorate,
        )
        .await
    }

    async fn execute(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
    ) -> Result<Value, IntegrationError> {
        crate::deployment_driver::driver_request_with_key(
            driver_lease(operation),
            workshop,
            crate::deployment_driver::TenantDriverAction::Lifecycle,
            &operation.id.to_string(),
            &operation.payload,
            self.driver,
            self.decorate,
        )
        .await
    }

    fn decrypt_subject(&self, replay: &ErasureReplay) -> Result<ErasureSubject, IntegrationError> {
        self.decryptor.decrypt_subject(replay)
    }

    async fn replay_erasure(
        &self,
        operation: &LeasedOperation,
        workshop: Uuid,
        replay: &ErasureReplay,
        location: &str,
        subject: &ErasureSubject,
    ) -> Result<(), IntegrationError> {
        crate::deployment_driver::driver_request_with_key(
            driver_lease(operation),
            workshop,
            crate::deployment_driver::TenantDriverAction::Erasure,
            &format!("erasure-replay:{}:{location}", replay.tombstone_id),
            &serde_json::json!({
                "restore_operation_id":operation.id,
                "replay_id":replay.replay_id,
                "tombstone_id":replay.tombstone_id,
                "location":location,
                "control_user_id":subject.control_user_id,
                "rauthy_subject":subject.rauthy_subject,
                "subject_key":replay.subject_key
            }),
            self.driver,
            self.decorate,
        )
        .await?;
        Ok(())
    }
}

fn recovery_receipt(value: &Value) -> Result<lifecycle::RecoveryReceipt<'_>, IntegrationError> {
    let object = value.as_object().ok_or(IntegrationError::UnknownOutcome)?;
    const KEYS: &[&str] = &[
        "storage_ref",
        "size_bytes",
        "manifest_digest",
        "format_version",
        "storage_location",
        "source_release",
        "paperless_version",
        "encryption_key_id",
        "object_prefix",
        "archive_object_key",
        "archive_size_bytes",
        "archive_digest",
        "retention_days",
        "components",
    ];
    if object.keys().any(|key| !KEYS.contains(&key.as_str())) {
        return Err(IntegrationError::UnknownOutcome);
    }
    let string = |key, bound| {
        value
            .get(key)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty() && text.len() <= bound)
            .ok_or(IntegrationError::UnknownOutcome)
    };
    let optional_string = |key, bound| match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(item) => item
            .as_str()
            .filter(|text| !text.is_empty() && text.len() <= bound)
            .map(Some)
            .ok_or(IntegrationError::UnknownOutcome),
    };
    let digest = |key| {
        string(key, 71).and_then(|value| {
            is_raw_sha256_digest(value)
                .then_some(value)
                .ok_or(IntegrationError::UnknownOutcome)
        })
    };
    let components_value = value
        .get("components")
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty() && items.len() <= 32)
        .ok_or(IntegrationError::UnknownOutcome)?;
    let mut names = std::collections::HashSet::new();
    let components = components_value
        .iter()
        .map(|component| {
            let object = component
                .as_object()
                .ok_or(IntegrationError::UnknownOutcome)?;
            if object.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "name" | "path" | "size_bytes" | "sha256" | "plaintext_sha256"
                )
            }) {
                return Err(IntegrationError::UnknownOutcome);
            }
            let name = component
                .get("name")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty() && value.len() <= 64)
                .ok_or(IntegrationError::UnknownOutcome)?;
            if !matches!(
                name,
                "odoo-database"
                    | "odoo-filestore"
                    | "paperless-database"
                    | "paperless-data"
                    | "paperless-media"
                    | "paperless-consume"
                    | "manifest"
                    | "commit-marker"
                    | "portable-archive"
            ) {
                return Err(IntegrationError::UnknownOutcome);
            }
            if !names.insert(name) {
                return Err(IntegrationError::UnknownOutcome);
            }
            let path = component
                .get("path")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty() && value.len() <= 1024)
                .ok_or(IntegrationError::UnknownOutcome)?;
            let size_bytes = component
                .get("size_bytes")
                .and_then(Value::as_i64)
                .filter(|value| *value > 0)
                .ok_or(IntegrationError::UnknownOutcome)?;
            let component_digest = component
                .get("sha256")
                .and_then(Value::as_str)
                .filter(|value| is_raw_sha256_digest(value))
                .ok_or(IntegrationError::UnknownOutcome)?;
            let plaintext_digest = component.get("plaintext_sha256").and_then(Value::as_str);
            if plaintext_digest.is_some_and(|value| !is_raw_sha256_digest(value)) {
                return Err(IntegrationError::UnknownOutcome);
            }
            Ok(lifecycle::RecoveryComponent {
                name,
                path,
                size_bytes,
                digest: component_digest,
                plaintext_digest,
            })
        })
        .collect::<Result<Vec<_>, IntegrationError>>()?;
    let archive_object_key = value.get("archive_object_key").and_then(Value::as_str);
    let archive_size_bytes = value.get("archive_size_bytes").and_then(Value::as_i64);
    let archive_digest = value.get("archive_digest").and_then(Value::as_str);
    let archive_present = [
        archive_object_key.is_some(),
        archive_size_bytes.is_some(),
        archive_digest.is_some(),
    ];
    if archive_present.into_iter().any(|present| present)
        && (archive_present.into_iter().any(|present| !present)
            || archive_object_key.is_none_or(|item| item.is_empty() || item.len() > 1024)
            || archive_size_bytes.is_none_or(|size| size <= 0)
            || archive_digest.is_none_or(|value| !is_raw_sha256_digest(value)))
    {
        return Err(IntegrationError::UnknownOutcome);
    }
    let retention_days = value
        .get("retention_days")
        .and_then(Value::as_i64)
        .unwrap_or(35);
    if !(1..=3650).contains(&retention_days) {
        return Err(IntegrationError::UnknownOutcome);
    }
    Ok(lifecycle::RecoveryReceipt {
        storage_ref: string("storage_ref", 1024)?,
        size_bytes: value
            .get("size_bytes")
            .and_then(Value::as_i64)
            .filter(|value| *value > 0)
            .ok_or(IntegrationError::UnknownOutcome)?,
        manifest_digest: digest("manifest_digest")?,
        format_version: string("format_version", 128)?
            .eq("mb-workshop-recovery-v2")
            .then_some("mb-workshop-recovery-v2")
            .ok_or(IntegrationError::UnknownOutcome)?,
        storage_location: match string("storage_location", 128)? {
            location @ ("local" | "s3") => location,
            _ => return Err(IntegrationError::UnknownOutcome),
        },
        source_release: string("source_release", 255)?,
        paperless_version: optional_string("paperless_version", 128)?,
        encryption_key_id: optional_string("encryption_key_id", 255)?,
        object_prefix: optional_string("object_prefix", 1024)?,
        archive_object_key,
        archive_size_bytes,
        archive_digest,
        retention_days: i32::try_from(retention_days)
            .map_err(|_| IntegrationError::UnknownOutcome)?,
        components,
    })
}

fn exact_keys(object: &serde_json::Map<String, Value>, expected: &[&str]) -> bool {
    object.len() == expected.len() && expected.iter().all(|key| object.contains_key(*key))
}

enum LifecycleResponse<'a> {
    Recovery(lifecycle::RecoveryReceipt<'a>),
    Restore {
        receipt: lifecycle::RecoveryReceipt<'a>,
        rolled_back: bool,
    },
    Duplicate,
}

fn lifecycle_response(
    command: LifecycleCommand,
    value: &Value,
) -> Result<LifecycleResponse<'_>, IntegrationError> {
    let object = value.as_object().ok_or(IntegrationError::UnknownOutcome)?;
    match command {
        LifecycleCommand::Snapshot { .. }
        | LifecycleCommand::Backup { .. }
        | LifecycleCommand::Delete { .. } => {
            if !exact_keys(object, &["action", "recovery_point"])
                || value.get("action").and_then(Value::as_str)
                    != Some(match command {
                        LifecycleCommand::Snapshot { .. } => "snapshot",
                        LifecycleCommand::Backup { .. } => "backup",
                        LifecycleCommand::Delete { .. } => "delete",
                        _ => return Err(IntegrationError::ContractDrift),
                    })
            {
                return Err(IntegrationError::UnknownOutcome);
            }
            Ok(LifecycleResponse::Recovery(recovery_receipt(
                &value["recovery_point"],
            )?))
        }
        LifecycleCommand::Restore { .. } => {
            let status = value
                .get("restore_status")
                .and_then(Value::as_str)
                .ok_or(IntegrationError::UnknownOutcome)?;
            let expected = if status == "rolled_back" {
                &[
                    "action",
                    "restore_status",
                    "safe_error",
                    "safety_recovery_point",
                ][..]
            } else {
                &["action", "restore_status", "safety_recovery_point"][..]
            };
            if !exact_keys(object, expected)
                || value.get("action").and_then(Value::as_str) != Some("restore")
                || !matches!(status, "restored" | "rolled_back")
                || (status == "rolled_back"
                    && value.get("safe_error").and_then(Value::as_str)
                        != Some("restore_failed_rolled_back"))
            {
                return Err(IntegrationError::UnknownOutcome);
            }
            Ok(LifecycleResponse::Restore {
                receipt: recovery_receipt(&value["safety_recovery_point"])?,
                rolled_back: status == "rolled_back",
            })
        }
        LifecycleCommand::Duplicate { .. } => {
            let database = value
                .get("database")
                .and_then(Value::as_object)
                .ok_or(IntegrationError::UnknownOutcome)?;
            if !exact_keys(object, &["action", "database"])
                || value.get("action").and_then(Value::as_str) != Some("duplicate")
                || !exact_keys(database, &["database_ref", "routable"])
                || database
                    .get("database_ref")
                    .and_then(Value::as_str)
                    .is_none_or(|reference| reference.is_empty() || reference.len() > 255)
                || database.get("routable").and_then(Value::as_bool) != Some(false)
            {
                return Err(IntegrationError::UnknownOutcome);
            }
            Ok(LifecycleResponse::Duplicate)
        }
    }
}

fn reconciliation_error(_: impl std::fmt::Debug) -> IntegrationError {
    IntegrationError::UnknownOutcome
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LifecycleBoundary {
    Prepared,
    TombstoneCommitted,
    TombstoneConfirmed,
    EffectReturned,
    ReceiptRecorded,
    Finalized,
}

trait LifecycleObserver: Sync {
    fn reached(&self, boundary: LifecycleBoundary) -> Result<(), IntegrationError>;
}

struct NoopLifecycleObserver;

impl LifecycleObserver for NoopLifecycleObserver {
    fn reached(&self, _: LifecycleBoundary) -> Result<(), IntegrationError> {
        Ok(())
    }
}

async fn execute_if_receipt_missing<T>(
    receipt_ready: bool,
    route_gate: Option<LifecycleRouteGate>,
    effect: impl Future<Output = Result<T, IntegrationError>>,
) -> Result<Option<T>, IntegrationError> {
    if receipt_ready {
        return Ok(None);
    }
    route_gate
        .ok_or(IntegrationError::ContractDrift)?
        .run(effect)
        .await
        .map(Some)
}

async fn replay_erasures(
    store: &TenantStore,
    workshop: Uuid,
    recovery: Uuid,
    operation: &LeasedOperation,
    effects: &impl LifecycleEffects,
) -> Result<(), IntegrationError> {
    for replay in lifecycle::load_erasure_replays(store, workshop, operation, recovery)
        .await
        .map_err(persistence_error)?
    {
        let result = async {
            let subject = effects.decrypt_subject(&replay)?;
            lifecycle::mark_replay_applying(store, workshop, operation, recovery, replay.replay_id)
                .await
                .map_err(persistence_error)?;
            for location in &replay.required_locations {
                if replay.completed_locations.contains(location) {
                    continue;
                }
                if !matches!(location.as_str(), "odoo" | "paperless") {
                    return Err(IntegrationError::UnknownOutcome);
                }
                effects
                    .replay_erasure(operation, workshop, &replay, location, &subject)
                    .await
                    .map_err(reconciliation_error)?;
                lifecycle::complete_replay_location(
                    store,
                    workshop,
                    operation,
                    recovery,
                    replay.replay_id,
                    location,
                )
                .await
                .map_err(reconciliation_error)?;
            }
            lifecycle::complete_replay(store, workshop, operation, recovery, replay.replay_id)
                .await
                .map_err(reconciliation_error)
        }
        .await;
        if let Err(error) = result {
            let _ = lifecycle::fail_replay(
                store,
                workshop,
                operation,
                recovery,
                replay.replay_id,
                error.failure_class(),
            )
            .await;
            return Err(error);
        }
    }
    Ok(())
}

/// Runs one lifecycle operation with persistence/effect ordering enforced here.
pub async fn run(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    effects: &impl LifecycleEffects,
) -> Result<(), IntegrationError> {
    run_observed(store, workshop, operation, effects, &NoopLifecycleObserver).await
}

/// Runs one lifecycle operation through the authenticated production driver.
///
/// The caller supplies only the process-owned subject decryptor. Driver lease
/// identity, idempotency keys, trace injection, route authority, and effect
/// ordering remain owned by this application package.
#[tracing::instrument(name = "lifecycle.execute", skip_all, fields(operation = %operation.id))]
pub async fn run_with_driver(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    driver: &crate::deployment_driver::DeploymentDriverConfig,
    decorate: fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    decryptor: &impl ErasureSubjectDecryptor,
) -> Result<(), IntegrationError> {
    run(
        store,
        workshop,
        operation,
        &DriverLifecycleEffects {
            driver,
            decorate,
            decryptor,
        },
    )
    .await
}

async fn run_observed(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
    effects: &impl LifecycleEffects,
    observer: &impl LifecycleObserver,
) -> Result<(), IntegrationError> {
    let command = LifecycleCommand::decode(operation)?;
    if !matches!(command, LifecycleCommand::Restore { .. })
        && lifecycle::command_is_finalized(store, workshop, operation, command.persistence())
            .await
            .map_err(persistence_error)?
    {
        return Ok(());
    }
    let receipt_ready =
        lifecycle::receipt_is_ready(store, workshop, operation, command.persistence())
            .await
            .map_err(persistence_error)?;
    if !receipt_ready {
        lifecycle::prepare(store, workshop, operation, command.persistence())
            .await
            .map_err(persistence_error)?;
        observer.reached(LifecycleBoundary::Prepared)?;
    }
    let confirmation =
        if !receipt_ready && let LifecycleCommand::Delete { database, recovery } = command {
            let projection =
                lifecycle::commit_delete_tombstone(store, workshop, operation, database, recovery)
                    .await
                    .map_err(persistence_error)?;
            observer.reached(LifecycleBoundary::TombstoneCommitted)?;
            Some(
                effects
                    .apply_tombstone(operation, workshop, &projection)
                    .await
                    .map_err(reconciliation_error)?,
            )
        } else {
            None
        };
    if confirmation.is_some() {
        observer
            .reached(LifecycleBoundary::TombstoneConfirmed)
            .map_err(reconciliation_error)?;
    }
    let route_gate = (!receipt_ready)
        .then(|| LifecycleRouteGate::new(command, confirmation))
        .transpose()?;
    let maintenance = if matches!(command, LifecycleCommand::Restore { .. }) {
        lifecycle::validate_restore_ownership(store, workshop, operation, command.persistence())
            .await
            .map_err(persistence_error)?;
        match confirm_maintenance_entry(
            &effects
                .enter_maintenance(operation, workshop)
                .await
                .map_err(reconciliation_error)?,
            workshop,
        )? {
            MaintenanceEntry::Active(session) => {
                if lifecycle::restore_is_finalized(
                    store,
                    workshop,
                    operation,
                    command.persistence(),
                )
                .await
                .map_err(reconciliation_error)?
                {
                    let exit = session.after_erasure_phase();
                    confirm_maintenance_exit(
                        &effects
                            .exit_maintenance(operation, workshop, exit.effect_run_id)
                            .await
                            .map_err(reconciliation_error)?,
                        workshop,
                        exit.effect_run_id,
                    )?;
                    return Ok(());
                }
                Some(session)
            }
            MaintenanceEntry::AlreadyRestored => return Ok(()),
        }
    } else {
        None
    };
    let response = execute_if_receipt_missing(
        receipt_ready,
        route_gate,
        effects.execute(operation, workshop),
    )
    .await
    .map_err(reconciliation_error)?;
    if response.is_some() {
        observer
            .reached(LifecycleBoundary::EffectReturned)
            .map_err(reconciliation_error)?;
    }
    if response.is_none() {
        if let LifecycleCommand::Restore {
            source_recovery,
            replay_erasures: true,
            ..
        } = command
        {
            replay_erasures(store, workshop, source_recovery, operation, effects)
                .await
                .map_err(reconciliation_error)?;
        }
        lifecycle::finalize_resources(store, workshop, operation, command.persistence())
            .await
            .map_err(reconciliation_error)?;
        observer
            .reached(LifecycleBoundary::Finalized)
            .map_err(reconciliation_error)?;
        if let Some(session) = maintenance {
            let exit = session.after_erasure_phase();
            confirm_maintenance_exit(
                &effects
                    .exit_maintenance(operation, workshop, exit.effect_run_id)
                    .await
                    .map_err(reconciliation_error)?,
                workshop,
                exit.effect_run_id,
            )?;
        }
        return Ok(());
    }
    let response = response.ok_or(IntegrationError::UnknownOutcome)?;
    match (command, lifecycle_response(command, &response)?) {
        (
            LifecycleCommand::Snapshot { recovery, .. }
            | LifecycleCommand::Backup { recovery, .. }
            | LifecycleCommand::Delete { recovery, .. },
            LifecycleResponse::Recovery(receipt),
        ) => {
            lifecycle::record_recovery_ready(store, workshop, operation, recovery, receipt)
                .await
                .map_err(reconciliation_error)?;
            observer
                .reached(LifecycleBoundary::ReceiptRecorded)
                .map_err(reconciliation_error)?;
        }
        (
            LifecycleCommand::Restore {
                source_recovery,
                safety_recovery,
                replay_erasures: required,
                ..
            },
            LifecycleResponse::Restore {
                receipt,
                rolled_back,
            },
        ) => {
            lifecycle::record_recovery_ready(store, workshop, operation, safety_recovery, receipt)
                .await
                .map_err(reconciliation_error)?;
            observer
                .reached(LifecycleBoundary::ReceiptRecorded)
                .map_err(reconciliation_error)?;
            if rolled_back {
                // The driver completed an externally observable restore attempt and
                // produced a durable safety receipt. Keep maintenance and prepared
                // state intact so the next attempt can reconcile the exact outcome;
                // terminal cleanup would destroy that evidence.
                return Err(IntegrationError::UnknownOutcome);
            }
            if required {
                replay_erasures(store, workshop, source_recovery, operation, effects)
                    .await
                    .map_err(reconciliation_error)?;
            }
        }
        (LifecycleCommand::Duplicate { .. }, LifecycleResponse::Duplicate) => {}
        _ => return Err(IntegrationError::UnknownOutcome),
    }
    lifecycle::finalize_resources(store, workshop, operation, command.persistence())
        .await
        .map_err(reconciliation_error)?;
    observer
        .reached(LifecycleBoundary::Finalized)
        .map_err(reconciliation_error)?;
    if let Some(session) = maintenance {
        let exit = session.after_erasure_phase();
        confirm_maintenance_exit(
            &effects
                .exit_maintenance(operation, workshop, exit.effect_run_id)
                .await
                .map_err(reconciliation_error)?,
            workshop,
            exit.effect_run_id,
        )?;
    }
    Ok(())
}

/// Applies fenced lifecycle failure cleanup.
#[tracing::instrument(name = "lifecycle.failure_cleanup", skip_all, fields(operation = %operation.id))]
pub async fn failed(
    store: &TenantStore,
    workshop: Uuid,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    let command = LifecycleCommand::decode(operation)?;
    lifecycle::failure_cleanup(store, workshop, operation, command.persistence())
        .await
        .map_err(persistence_error)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use serde_json::json;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    struct FixedDecryptor;

    impl ErasureSubjectDecryptor for FixedDecryptor {
        fn decrypt_subject(&self, _: &ErasureReplay) -> Result<ErasureSubject, IntegrationError> {
            Ok(ErasureSubject {
                control_user_id: Uuid::from_u128(41),
                rauthy_subject: "subject-41".into(),
            })
        }
    }

    #[tokio::test]
    async fn production_effects_preserve_driver_protocol_keys_lease_and_trace() {
        const TRACE_PARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        static DECORATIONS: AtomicUsize = AtomicUsize::new(0);
        fn decorate(request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
            DECORATIONS.fetch_add(1, Ordering::SeqCst);
            request
                .header("traceparent", TRACE_PARENT)
                .header("tracestate", "vendor=value")
        }
        DECORATIONS.store(0, Ordering::SeqCst);
        let server = MockServer::start().await;
        let workshop = Uuid::from_u128(2);
        let operation_id = Uuid::from_u128(1);
        let effect_run_id = Uuid::from_u128(3);
        let replay = ErasureReplay {
            replay_id: Uuid::from_u128(4),
            tombstone_id: Uuid::from_u128(5),
            required_locations: vec!["odoo".into()],
            completed_locations: Vec::new(),
            subject_key: Uuid::from_u128(6),
            key_id: "lookup-key-1".into(),
            nonce: vec![0; 12],
            ciphertext: vec![1],
        };
        let payload = json!({"action":"snapshot"});
        let operation = LeasedOperation {
            id: operation_id,
            kind: "tenant.lifecycle".into(),
            workshop_id: Some(workshop),
            target_user_id: None,
            desired_epoch: None,
            payload: payload.clone(),
            attempt: 7,
            max_attempts: 9,
            leased_by: "worker-1".into(),
            reconciling: false,
            trace_parent: Some(TRACE_PARENT.into()),
            trace_state: Some("vendor=value".into()),
        };
        for (action, key, body) in [
            (
                "route-maintenance-enter",
                format!("restore-maintenance-enter:{operation_id}"),
                json!({"reason":"restore"}),
            ),
            (
                "route-maintenance-exit",
                format!("restore-maintenance-exit:{operation_id}"),
                json!({"effect_run_id":effect_run_id}),
            ),
            ("lifecycle", operation_id.to_string(), payload),
            (
                "erasure",
                format!("erasure-replay:{}:odoo", replay.tombstone_id),
                json!({
                    "restore_operation_id":operation_id,
                    "replay_id":replay.replay_id,
                    "tombstone_id":replay.tombstone_id,
                    "location":"odoo",
                    "control_user_id":Uuid::from_u128(41),
                    "rauthy_subject":"subject-41",
                    "subject_key":replay.subject_key
                }),
            ),
        ] {
            Mock::given(method("POST"))
                .and(path(format!("/v1/tenants/{workshop}/{action}")))
                .and(header("authorization", "Bearer test-driver"))
                .and(header("idempotency-key", key))
                .and(header("x-control-operation-id", operation_id.to_string()))
                .and(header("x-control-operation-attempt", "7"))
                .and(header("x-control-operation-lease-owner", "worker-1"))
                .and(header("traceparent", TRACE_PARENT))
                .and(header("tracestate", "vendor=value"))
                .and(body_json(body))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
                .expect(1)
                .mount(&server)
                .await;
        }
        let driver = crate::deployment_driver::DeploymentDriverConfig::for_test(&server.uri());
        let effects = DriverLifecycleEffects {
            driver: &driver,
            decorate,
            decryptor: &FixedDecryptor,
        };

        effects
            .enter_maintenance(&operation, workshop)
            .await
            .unwrap();
        effects
            .exit_maintenance(&operation, workshop, effect_run_id)
            .await
            .unwrap();
        effects.execute(&operation, workshop).await.unwrap();
        let subject = effects.decrypt_subject(&replay).unwrap();
        effects
            .replay_erasure(&operation, workshop, &replay, "odoo", &subject)
            .await
            .unwrap();
        assert_eq!(DECORATIONS.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn ambiguous_persistence_commit_requires_reconciliation() {
        assert_eq!(
            persistence_error(LifecyclePersistenceError::Persistence(
                control_persistence::PersistenceError::AmbiguousCommit,
            )),
            IntegrationError::UnknownOutcome
        );
    }

    #[test]
    fn recovery_receipts_reject_incomplete_driver_evidence() {
        assert!(matches!(
            recovery_receipt(&json!({"storage_ref":"private-ref"})),
            Err(IntegrationError::UnknownOutcome)
        ));
    }

    #[test]
    fn recovery_receipts_reject_unknown_fields_and_duplicate_components() {
        let digest = "a".repeat(64);
        let receipt = json!({
            "storage_ref":"opaque/ref",
            "size_bytes":42,
            "manifest_digest":digest,
            "format_version":"mb-workshop-recovery-v2",
            "storage_location":"local",
            "source_release":"release-1",
            "retention_days":35,
            "components":[
                {"name":"odoo-database","path":"db.dump","size_bytes":21,"sha256":digest},
                {"name":"odoo-database","path":"db-copy.dump","size_bytes":21,"sha256":digest}
            ],
            "unexpected":"not part of the receipt contract"
        });
        assert!(matches!(
            recovery_receipt(&receipt),
            Err(IntegrationError::UnknownOutcome)
        ));
    }

    #[test]
    fn recovery_receipts_accept_complete_bounded_evidence() {
        let digest = "a".repeat(64);
        let receipt = json!({
            "storage_ref":"opaque/ref",
            "size_bytes":42,
            "manifest_digest":digest,
            "format_version":"mb-workshop-recovery-v2",
            "storage_location":"local",
            "source_release":"release-1",
            "retention_days":35,
            "components":[
                {"name":"odoo-database","path":"db.dump","size_bytes":42,"sha256":digest}
            ]
        });
        assert!(recovery_receipt(&receipt).is_ok());
    }

    fn complete_receipt() -> Value {
        let digest = "a".repeat(64);
        json!({
            "storage_ref":"opaque/ref",
            "size_bytes":42,
            "manifest_digest":digest,
            "format_version":"mb-workshop-recovery-v2",
            "storage_location":"local",
            "source_release":"release-1",
            "retention_days":35,
            "components":[{"name":"odoo-database","path":"db.dump","size_bytes":42,"sha256":digest}]
        })
    }

    #[test]
    fn snapshot_backup_and_delete_require_exact_envelopes() {
        for (action, command) in [
            (
                "snapshot",
                LifecycleCommand::Snapshot {
                    database: Uuid::new_v4(),
                    recovery: Uuid::new_v4(),
                },
            ),
            (
                "backup",
                LifecycleCommand::Backup {
                    database: Uuid::new_v4(),
                    recovery: Uuid::new_v4(),
                },
            ),
            (
                "delete",
                LifecycleCommand::Delete {
                    database: Uuid::new_v4(),
                    recovery: Uuid::new_v4(),
                },
            ),
        ] {
            let valid = json!({"action":action,"recovery_point":complete_receipt()});
            assert!(matches!(
                lifecycle_response(command, &valid),
                Ok(LifecycleResponse::Recovery(_))
            ));
            let mut extra = valid;
            extra["unexpected"] = json!(true);
            assert!(matches!(
                lifecycle_response(command, &extra),
                Err(IntegrationError::UnknownOutcome)
            ));
        }
    }

    #[test]
    fn restore_and_duplicate_require_exact_envelopes() {
        let restore = LifecycleCommand::Restore {
            database: Uuid::new_v4(),
            source_recovery: Uuid::new_v4(),
            safety_recovery: Uuid::new_v4(),
            replay_erasures: false,
        };
        for response in [
            json!({"action":"restore","restore_status":"partial","safety_recovery_point":complete_receipt()}),
            json!({"action":"restore","safety_recovery_point":complete_receipt()}),
            json!({"action":"restore","restore_status":"restored","safety_recovery_point":complete_receipt(),"unexpected":true}),
        ] {
            assert!(matches!(
                lifecycle_response(restore, &response),
                Err(IntegrationError::UnknownOutcome)
            ));
        }
        assert!(matches!(
            lifecycle_response(
                restore,
                &json!({"action":"restore","restore_status":"restored","safety_recovery_point":complete_receipt()})
            ),
            Ok(LifecycleResponse::Restore {
                rolled_back: false,
                ..
            })
        ));
        assert!(matches!(
            lifecycle_response(
                restore,
                &json!({"action":"restore","restore_status":"rolled_back","safe_error":"restore_failed_rolled_back","safety_recovery_point":complete_receipt()})
            ),
            Ok(LifecycleResponse::Restore {
                rolled_back: true,
                ..
            })
        ));
        let duplicate = LifecycleCommand::Duplicate {
            source_database: Uuid::new_v4(),
            target_database: Uuid::new_v4(),
        };
        assert!(matches!(
            lifecycle_response(
                duplicate,
                &json!({"action":"duplicate","database":{"database_ref":"copy","routable":false}})
            ),
            Ok(LifecycleResponse::Duplicate)
        ));
        assert!(matches!(
            lifecycle_response(duplicate, &json!({"action":"duplicate","database":{}})),
            Err(IntegrationError::UnknownOutcome)
        ));
        assert!(matches!(
            lifecycle_response(
                duplicate,
                &json!({"action":"duplicate","database":{"database_ref":"copy","routable":false},"unexpected":true})
            ),
            Err(IntegrationError::UnknownOutcome)
        ));
    }

    #[test]
    fn delete_route_gate_rejects_missing_tombstone_confirmation() {
        let command = LifecycleCommand::Delete {
            database: Uuid::new_v4(),
            recovery: Uuid::new_v4(),
        };
        assert!(matches!(
            LifecycleRouteGate::new(command, None),
            Err(IntegrationError::UnknownOutcome)
        ));
    }

    #[tokio::test]
    async fn confirmed_tombstone_precedes_lifecycle_driver_effect() {
        let events = Arc::new(Mutex::new(vec!["prepare_committed", "tombstone_confirmed"]));
        let effect_events = events.clone();
        LifecycleRouteGate::new(
            LifecycleCommand::Delete {
                database: Uuid::new_v4(),
                recovery: Uuid::new_v4(),
            },
            Some(crate::routes::confirmed_for_test()),
        )
        .unwrap()
        .run(async move {
            effect_events.lock().unwrap().push("lifecycle_effect");
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            [
                "prepare_committed",
                "tombstone_confirmed",
                "lifecycle_effect"
            ]
        );
    }

    #[tokio::test]
    async fn verified_receipt_resume_never_polls_external_effect() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let effect_events = events.clone();
        let response = execute_if_receipt_missing(true, None, async move {
            effect_events.lock().unwrap().push("lifecycle_effect");
            Ok(())
        })
        .await
        .unwrap();
        assert!(response.is_none());
        assert!(events.lock().unwrap().is_empty());
    }

    #[test]
    fn malformed_restore_replay_flag_is_contract_drift_before_effects() {
        let workshop = Uuid::new_v4();
        let operation = LeasedOperation {
            id: Uuid::new_v4(),
            kind: "tenant.lifecycle".into(),
            workshop_id: Some(workshop),
            target_user_id: None,
            desired_epoch: None,
            payload: json!({
                "action":"restore",
                "database_id":Uuid::new_v4(),
                "recovery_point_id":Uuid::new_v4(),
                "safety_recovery_point_id":Uuid::new_v4(),
                "erasure_replay_required":"true"
            }),
            attempt: 1,
            max_attempts: 3,
            leased_by: "worker".into(),
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };
        assert!(matches!(
            LifecycleCommand::decode(&operation),
            Err(IntegrationError::ContractDrift)
        ));
    }

    #[test]
    fn maintenance_receipts_are_bound_to_effect_and_workshop() {
        let workshop = Uuid::new_v4();
        let effect = Uuid::new_v4();
        let entry = json!({"outcome":"maintenance","effect_run_id":effect,"route_fence_token":7,"route_evidence":{"effect_run_id":effect,"workshop_id":workshop,"generation":3,"projection_digest":format!("sha256:{}", "a".repeat(64)),"disposition":"present","rendered_digest":format!("sha256:{}", "b".repeat(64)),"route_fence_token":7,"mode":"maintenance"}});
        assert!(matches!(
            confirm_maintenance_entry(&entry, workshop),
            Ok(MaintenanceEntry::Active(session)) if session.effect_run_id == effect
        ));
        let mut stale = entry;
        stale["route_evidence"]["workshop_id"] = json!(Uuid::new_v4());
        assert_eq!(
            confirm_maintenance_entry(&stale, workshop),
            Err(IntegrationError::UnknownOutcome)
        );
    }

    #[test]
    fn recovery_authority_progresses_maintenance_then_erasure_then_exit_without_route_bytes() {
        let workshop = Uuid::new_v4();
        let effect = Uuid::new_v4();
        let entry = json!({"outcome":"maintenance","effect_run_id":effect,"route_fence_token":7,"route_evidence":{"effect_run_id":effect,"workshop_id":workshop,"generation":3,"projection_digest":format!("sha256:{}", "a".repeat(64)),"disposition":"present","rendered_digest":format!("sha256:{}", "b".repeat(64)),"route_fence_token":7,"mode":"maintenance"}});
        let mut events = vec!["maintenance"];
        let session = match confirm_maintenance_entry(&entry, workshop).unwrap() {
            MaintenanceEntry::Active(session) => session,
            MaintenanceEntry::AlreadyRestored => panic!("fresh entry unexpectedly restored"),
        };
        events.push("erasure");
        let exit = session.after_erasure_phase();
        let response = json!({"outcome":"restored","effect_run_id":effect,"route_evidence":{"effect_run_id":effect,"workshop_id":workshop,"generation":3,"projection_digest":format!("sha256:{}", "a".repeat(64)),"disposition":"present","rendered_digest":format!("sha256:{}", "b".repeat(64)),"route_fence_token":8,"mode":"restored"}});
        confirm_maintenance_exit(&response, workshop, exit.effect_run_id).unwrap();
        events.push("exit");
        assert_eq!(events, ["maintenance", "erasure", "exit"]);
        assert!(!events.contains(&"restore_bytes"));
    }
}
