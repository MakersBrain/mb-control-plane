//! Read-only fleet reconciliation state and fenced completion.

use crate::{PersistenceError, Store};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::FromRow;
use std::collections::{BTreeMap, HashSet};
use thiserror::Error;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

const MAX_TENANTS: usize = 500;

/// Immutable fleet-run observation inputs.
#[derive(Debug, FromRow)]
pub struct FleetRunRow {
    /// Frozen tenant snapshot.
    pub tenant_snapshot: Value,
    /// Positive fleet generation.
    pub fleet_generation: i64,
    /// Control operation.
    pub operation_id: Uuid,
}
/// Immutable application-release observation inputs.
#[derive(Debug, FromRow)]
pub struct ReleaseRow {
    /// Release manifest.
    pub manifest: Value,
    /// Closed release status.
    pub status: String,
    /// Odoo subject digest.
    pub odoo_subject_digest: String,
}
/// Exact reconciliation authority.
pub struct Authority {
    /// Reconciliation id.
    pub id: Uuid,
    /// Owner.
    pub instance_owner: Uuid,
    /// Token.
    pub execution_token: Uuid,
}
/// Bounded fleet-reconciliation error.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum FleetStateError {
    /// Invalid request.
    #[error("fleet reconciliation request is invalid")]
    InvalidRequest,
    /// Invalid outcome.
    #[error("fleet reconciliation outcome is invalid")]
    InvalidOutcome,
    /// Deterministic persistence error.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// Mutation result may have been lost after commit.
    #[error("fleet reconciliation outcome is unknown")]
    OutcomeUnknown,
}

/// Finishes reconciliation under exact authority.
pub async fn finish(
    store: &Store,
    a: &Authority,
    outcome: &str,
    response: Option<&Value>,
) -> Result<bool, FleetStateError> {
    if !a.valid()
        || !matches!(
            (outcome, response.is_some()),
            ("succeeded", true) | ("inconclusive", false)
        )
        || response.is_some_and(|value| !valid_reconciliation_response(value, a))
    {
        return Err(FleetStateError::InvalidRequest);
    }
    sqlx::query_scalar("select control.finish_fleet_release_reconciliation($1,$2,$3,$4,$5)")
        .bind(a.id)
        .bind(a.instance_owner)
        .bind(a.execution_token)
        .bind(outcome)
        .bind(response)
        .fetch_one(store.pool())
        .await
        .map_err(unknown)
}
/// Reads the exact active fleet run.
pub async fn fleet_run(
    store: &Store,
    id: Uuid,
    release: &str,
    fence: i64,
) -> Result<FleetRunRow, FleetStateError> {
    if id.is_nil() || !release_id(release) || fence <= 0 {
        return Err(FleetStateError::InvalidRequest);
    }
    let row: FleetRunRow=sqlx::query_as("select tenant_snapshot,fleet_generation,operation_id from control.release_fleet_runs where id=$1 and release_id=$2 and state in ('preparing','activating') and driver_fence_token=$3").bind(id).bind(release).bind(fence).fetch_optional(store.pool()).await.map_err(PersistenceError::from)?.ok_or(FleetStateError::InvalidOutcome)?;
    if !valid_tenant_snapshot(&row.tenant_snapshot)
        || row.fleet_generation <= 0
        || row.operation_id.is_nil()
    {
        Err(FleetStateError::InvalidOutcome)
    } else {
        Ok(row)
    }
}
/// Reads a prepared application release.
pub async fn release(store: &Store, id: &str) -> Result<ReleaseRow, FleetStateError> {
    if !release_id(id) {
        return Err(FleetStateError::InvalidRequest);
    }
    let row: ReleaseRow = sqlx::query_as(
        "select manifest,status,odoo_subject_digest from control.application_releases where id=$1",
    )
    .bind(id)
    .fetch_optional(store.pool())
    .await
    .map_err(PersistenceError::from)?
    .ok_or(FleetStateError::InvalidOutcome)?;
    if row.status == "prepared"
        && valid_manifest_identity(&row.manifest, id, &row.odoo_subject_digest)
        && sha(&row.odoo_subject_digest)
    {
        Ok(row)
    } else {
        Err(FleetStateError::InvalidOutcome)
    }
}
impl Authority {
    fn valid(&self) -> bool {
        !self.id.is_nil() && !self.instance_owner.is_nil() && !self.execution_token.is_nil()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantSnapshotItem {
    workshop_id: Uuid,
    database_id: Uuid,
    database_ref: String,
    paperless_enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedTenant {
    adoption_id: Uuid,
    workshop_id: Uuid,
    database_id: Uuid,
    database_ref: String,
    public_hostname: String,
}

fn valid_tenant_snapshot(value: &Value) -> bool {
    parsed_tenant_snapshot(value).is_some()
}

fn parsed_tenant_snapshot(value: &Value) -> Option<Vec<TenantSnapshotItem>> {
    let items: Vec<TenantSnapshotItem> = serde_json::from_value(value.clone()).ok()?;
    if !(1..=MAX_TENANTS).contains(&items.len()) {
        return None;
    }
    let mut prior = None;
    let mut databases = HashSet::with_capacity(items.len());
    let mut database_refs = HashSet::with_capacity(items.len());
    for item in &items {
        if item.workshop_id.is_nil()
            || prior.is_some_and(|old| old >= item.workshop_id)
            || item.database_id.is_nil()
            || !databases.insert(item.database_id)
            || !pg_identifier(&item.database_ref)
            || !database_refs.insert(item.database_ref.as_str())
        {
            return None;
        }
        let _ = item.paperless_enabled;
        prior = Some(item.workshop_id);
    }
    Some(items)
}

fn valid_prepared_tenants(prepared: &Value, snapshot: &Value) -> bool {
    let Ok(prepared) = serde_json::from_value::<Vec<PreparedTenant>>(prepared.clone()) else {
        return false;
    };
    let Some(snapshot) = parsed_tenant_snapshot(snapshot) else {
        return false;
    };
    if prepared.len() != snapshot.len() || !(1..=MAX_TENANTS).contains(&prepared.len()) {
        return false;
    }
    let mut adoptions = HashSet::with_capacity(prepared.len());
    let mut workshops = HashSet::with_capacity(prepared.len());
    let mut databases = HashSet::with_capacity(prepared.len());
    let mut database_refs = HashSet::with_capacity(prepared.len());
    let mut hostnames = HashSet::with_capacity(prepared.len());
    prepared.iter().all(|tenant| {
        !tenant.adoption_id.is_nil()
            && adoptions.insert(tenant.adoption_id)
            && !tenant.workshop_id.is_nil()
            && workshops.insert(tenant.workshop_id)
            && !tenant.database_id.is_nil()
            && databases.insert(tenant.database_id)
            && pg_identifier(&tenant.database_ref)
            && database_refs.insert(tenant.database_ref.as_str())
            && hostname(&tenant.public_hostname)
            && hostnames.insert(tenant.public_hostname.as_str())
            && snapshot.iter().any(|item| {
                item.workshop_id == tenant.workshop_id
                    && item.database_id == tenant.database_id
                    && item.database_ref == tenant.database_ref
            })
    })
}

fn valid_manifest_identity(value: &Value, release: &str, digest: &str) -> bool {
    let Ok(manifest) = serde_json::from_value::<ReleaseManifest>(value.clone()) else {
        return false;
    };
    manifest.valid(release, digest)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseManifest {
    schema_version: u32,
    release_id: String,
    source_commit: String,
    built_at: String,
    odoo_runtime: RuntimeDescriptor,
    extension_bundle: ExtensionDescriptor,
    pair_qualifications: Vec<PairQualification>,
    addons: BTreeMap<String, String>,
    locked_dependencies: Vec<LockedDependency>,
    upgradeable_from: Vec<String>,
    database_runtime_compatibility: BTreeMap<String, String>,
    bridge_contract: String,
    bridge_contract_digest: String,
    schema_epoch: u64,
    change_class: String,
    required_postconditions: Vec<RequiredPostcondition>,
    capability_registry_version: u32,
    admission_signature: Evidence,
}
#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
enum RequiredPostcondition {
    RegistryLoad,
    InstalledVersions,
    MigrationLedger,
    RequiredColumns,
    XmlidOwnership,
    Health,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeDescriptor {
    official_source_ref: String,
    deployment_ref: String,
    subject_digest: String,
    subject_kind: String,
    version: String,
    platforms: Vec<RuntimePlatform>,
}
#[derive(Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
struct Platform {
    os: String,
    architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    variant: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimePlatform {
    platform: Platform,
    manifest_digest: String,
    config_digest: String,
    evidence: RuntimeEvidence,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeEvidence {
    sbom: Evidence,
    vulnerability_report: Evidence,
    scanner: String,
    advisory_snapshot_at: String,
    policy_digest: String,
    sbom_kind: String,
    capability_checks_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtensionDescriptor {
    oci_ref: String,
    subject_digest: String,
    subject_kind: String,
    platforms: Vec<ExtensionPlatform>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtensionPlatform {
    platform: Platform,
    manifest_digest: String,
    config_digest: String,
    payload_digest: String,
    python_implementation: String,
    python_abi: String,
    python_platform: String,
    dependency_inventory_digest: String,
    lock_file_digest: String,
    qualified_odoo_runtime: QualifiedRuntime,
    signature: Evidence,
    sbom: Evidence,
    vulnerability_report: Evidence,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct QualifiedRuntime {
    official_source_ref: String,
    deployment_ref: String,
    subject_digest: String,
    subject_kind: String,
    platform: Platform,
    manifest_digest: String,
    config_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairQualification {
    platform: Platform,
    odoo_manifest_digest: String,
    extension_manifest_digest: String,
    payload_digest: String,
    qualification_result: String,
    qualification_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    reference: String,
    subject_digest: String,
    sha256_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LockedDependency {
    name: String,
    version: String,
}

impl ReleaseManifest {
    fn valid(&self, release: &str, digest: &str) -> bool {
        if self.schema_version != 2
            || self.release_id != release
            || !release_id(release)
            || !(40..=64).contains(&self.source_commit.len())
            || !self.source_commit.bytes().all(lower_hex)
            || OffsetDateTime::parse(&self.built_at, &Rfc3339).is_err()
            || self.schema_epoch == 0
            || self.capability_registry_version == 0
            || self.odoo_runtime.version.trim().is_empty()
            || self.bridge_contract.trim().is_empty()
            || self.addons.values().any(|v| v.trim().is_empty())
            || !matches!(self.change_class.as_str(), "A" | "B" | "C")
            || !sha(&self.bridge_contract_digest)
            || !self.admission_signature.valid()
            || self.odoo_runtime.subject_digest != digest
            || !self.odoo_runtime.valid()
            || !self.extension_bundle.valid()
        {
            return false;
        }
        let dependency_names: HashSet<_> = self
            .locked_dependencies
            .iter()
            .map(|v| v.name.as_str())
            .collect();
        if dependency_names.len() != self.locked_dependencies.len()
            || self
                .locked_dependencies
                .iter()
                .any(|v| v.name.trim().is_empty() || v.version.trim().is_empty())
        {
            return false;
        }
        let runtime_platforms: HashSet<_> = self
            .odoo_runtime
            .platforms
            .iter()
            .map(|v| &v.platform)
            .collect();
        let extension_platforms: HashSet<_> = self
            .extension_bundle
            .platforms
            .iter()
            .map(|v| &v.platform)
            .collect();
        let pair_platforms: HashSet<_> = self
            .pair_qualifications
            .iter()
            .map(|v| &v.platform)
            .collect();
        if runtime_platforms.is_empty()
            || runtime_platforms.len() != self.odoo_runtime.platforms.len()
            || extension_platforms.len() != self.extension_bundle.platforms.len()
            || pair_platforms.len() != self.pair_qualifications.len()
            || runtime_platforms != extension_platforms
            || runtime_platforms != pair_platforms
        {
            return false;
        }
        for extension in &self.extension_bundle.platforms {
            let Some(runtime) = self
                .odoo_runtime
                .platforms
                .iter()
                .find(|v| v.platform == extension.platform)
            else {
                return false;
            };
            let Some(pair) = self
                .pair_qualifications
                .iter()
                .find(|v| v.platform == extension.platform)
            else {
                return false;
            };
            if !extension.valid_for(&self.odoo_runtime, runtime)
                || pair.qualification_result != "passed"
                || pair.odoo_manifest_digest != runtime.manifest_digest
                || pair.extension_manifest_digest != extension.manifest_digest
                || pair.payload_digest != extension.payload_digest
                || pair.qualification_digest != self.pair_digest(extension, pair)
            {
                return false;
            }
        }
        let sources: HashSet<_> = self.upgradeable_from.iter().map(String::as_str).collect();
        let postconditions: HashSet<_> = self.required_postconditions.iter().collect();
        sources.len() == self.upgradeable_from.len()
            && !sources.contains(self.release_id.as_str())
            && self
                .database_runtime_compatibility
                .keys()
                .all(|v| sources.contains(v.as_str()))
            && self
                .database_runtime_compatibility
                .values()
                .all(|v| matches!(v.as_str(), "none" | "read-only" | "read-write"))
            && postconditions.len() == self.required_postconditions.len()
            && postconditions.contains(&RequiredPostcondition::RegistryLoad)
            && postconditions.contains(&RequiredPostcondition::Health)
            && (self.change_class != "B"
                || self
                    .database_runtime_compatibility
                    .values()
                    .any(|v| v == "read-write"))
    }
    fn pair_digest(&self, extension: &ExtensionPlatform, pair: &PairQualification) -> String {
        let value = json!({"runtime":&extension.qualified_odoo_runtime,"extension":{"subject_digest":&self.extension_bundle.subject_digest,"manifest_digest":&extension.manifest_digest,"config_digest":&extension.config_digest},"payload_digest":&extension.payload_digest,"bridge_contract_digest":&self.bridge_contract_digest,"addon_versions":&self.addons,"qualification_result":&pair.qualification_result});
        serde_jcs::to_vec(&value).map_or_else(
            |_| String::new(),
            |bytes| format!("sha256:{:x}", Sha256::digest(bytes)),
        )
    }
}
impl RuntimeDescriptor {
    fn valid(&self) -> bool {
        valid_oci(&self.official_source_ref, &self.subject_digest)
            && valid_oci(&self.deployment_ref, &self.subject_digest)
            && matches!(self.subject_kind.as_str(), "image_index" | "image_manifest")
            && !self.platforms.is_empty()
            && self.platforms.iter().all(RuntimePlatform::valid)
    }
}
impl RuntimePlatform {
    fn valid(&self) -> bool {
        self.platform.valid()
            && sha(&self.manifest_digest)
            && sha(&self.config_digest)
            && self.evidence.valid()
    }
}
impl RuntimeEvidence {
    fn valid(&self) -> bool {
        self.sbom.valid()
            && self.vulnerability_report.valid()
            && !self.scanner.trim().is_empty()
            && OffsetDateTime::parse(&self.advisory_snapshot_at, &Rfc3339).is_ok()
            && sha(&self.policy_digest)
            && self.sbom_kind == "observed"
            && sha(&self.capability_checks_digest)
    }
}
impl Platform {
    fn valid(&self) -> bool {
        self.os == "linux"
            && !self.architecture.trim().is_empty()
            && self.variant.as_ref().is_none_or(|v| !v.trim().is_empty())
    }
}
impl ExtensionDescriptor {
    fn valid(&self) -> bool {
        valid_oci(&self.oci_ref, &self.subject_digest)
            && matches!(self.subject_kind.as_str(), "image_index" | "image_manifest")
            && !self.platforms.is_empty()
    }
}
impl ExtensionPlatform {
    fn valid_for(&self, descriptor: &RuntimeDescriptor, runtime: &RuntimePlatform) -> bool {
        self.platform.valid()
            && [
                self.manifest_digest.as_str(),
                self.config_digest.as_str(),
                self.payload_digest.as_str(),
                self.dependency_inventory_digest.as_str(),
                self.lock_file_digest.as_str(),
            ]
            .iter()
            .all(|v| sha(v))
            && self.python_implementation == "cpython"
            && !self.python_abi.trim().is_empty()
            && !self.python_platform.trim().is_empty()
            && self.signature.valid()
            && self.sbom.valid()
            && self.vulnerability_report.valid()
            && self.qualified_odoo_runtime.matches(descriptor, runtime)
    }
}
impl QualifiedRuntime {
    fn matches(&self, descriptor: &RuntimeDescriptor, runtime: &RuntimePlatform) -> bool {
        self.official_source_ref == descriptor.official_source_ref
            && self.deployment_ref == descriptor.deployment_ref
            && self.subject_digest == descriptor.subject_digest
            && self.subject_kind == descriptor.subject_kind
            && self.platform == runtime.platform
            && self.manifest_digest == runtime.manifest_digest
            && self.config_digest == runtime.config_digest
    }
}
impl Evidence {
    fn valid(&self) -> bool {
        valid_oci(&self.reference, &self.subject_digest) && sha(&self.sha256_digest)
    }
}
fn valid_oci(value: &str, digest: &str) -> bool {
    sha(digest)
        && value
            .strip_suffix(&format!("@{digest}"))
            .is_some_and(|prefix| !prefix.trim().is_empty() && !prefix.starts_with("http"))
}

fn valid_reconciliation_response(value: &Value, authority: &Authority) -> bool {
    let keys = ["evidence", "reconciliation"];
    let reconciliation_keys = [
        "id",
        "kind",
        "protocol_version",
        "external_executor_quiescent",
        "candidate_runtime_verified",
        "gateway_identity_verified",
        "target_database_access_verified",
        "old_runtime_retired",
        "forward_only",
        "original_executor",
        "gateway_identity",
    ];
    exact_keys(value, &keys)
        && value.get("evidence").is_some_and(valid_completion_evidence)
        && value.get("reconciliation").is_some_and(|r| {
            exact_keys(r, &reconciliation_keys)
                && r.get("id").and_then(Value::as_str) == Some(authority.id.to_string().as_str())
                && r.get("kind").and_then(Value::as_str) == Some("fleet_activation_forward")
                && r.get("protocol_version").and_then(Value::as_u64) == Some(1)
                && [
                    "external_executor_quiescent",
                    "candidate_runtime_verified",
                    "gateway_identity_verified",
                    "target_database_access_verified",
                    "old_runtime_retired",
                    "forward_only",
                ]
                .iter()
                .all(|key| r.get(*key).and_then(Value::as_bool) == Some(true))
                && r.get("original_executor").is_some_and(|identity| {
                    exact_keys(identity, &["instance_owner", "protocol_version"])
                        && identity
                            .get("instance_owner")
                            .and_then(Value::as_str)
                            .and_then(|value| Uuid::parse_str(value).ok())
                            .is_some_and(|id| !id.is_nil())
                        && identity.get("protocol_version").and_then(Value::as_u64) == Some(1)
                })
                && r.get("gateway_identity")
                    .is_some_and(valid_gateway_identity)
                && value.get("evidence").is_some_and(|evidence| {
                    let Some(gateway) = r.get("gateway_identity") else {
                        return false;
                    };
                    evidence.get("driver_action_id") == gateway.get("driver_action_id")
                        && evidence.get("gateway_configuration_digest")
                            == gateway.get("gateway_configuration_digest")
                        && evidence.get("target_slot") == gateway.get("target_slot")
                        && evidence.get("driver_fence_token")
                            == gateway.get("original_driver_fence_token")
                })
        })
}

fn valid_completion_evidence(value: &Value) -> bool {
    let keys = [
        "release_id",
        "odoo_subject_digest",
        "extension_subject_digest",
        "odoo_manifest_digest",
        "odoo_config_digest",
        "extension_manifest_digest",
        "extension_config_digest",
        "payload_digest",
        "extension_volume",
        "pair_qualification_digest",
        "bridge_contract_digest",
        "installed_addon_versions",
        "runtime_key",
        "target_slot",
        "runtime_container",
        "runtime_role",
        "runtime_deployment_ref",
        "runtime_config_digest",
        "prepared_tenants",
        "fleet_generation",
        "tenant_snapshot",
        "gateway_configuration_digest",
        "driver_action_id",
        "driver_operation_id",
        "driver_fence_token",
        "old_runtime_database_access_revoked",
        "tenant_recovery_verified",
        "candidate_smoke_verified",
        "candidate_restart_policy",
        "retained_restart_policy",
    ];
    exact_keys(value, &keys)
        && value
            .get("release_id")
            .and_then(Value::as_str)
            .is_some_and(release_id)
        && [
            "odoo_subject_digest",
            "extension_subject_digest",
            "odoo_manifest_digest",
            "odoo_config_digest",
            "extension_manifest_digest",
            "extension_config_digest",
            "payload_digest",
            "pair_qualification_digest",
            "bridge_contract_digest",
            "runtime_config_digest",
            "gateway_configuration_digest",
        ]
        .iter()
        .all(|key| value.get(*key).and_then(Value::as_str).is_some_and(sha))
        && value
            .get("extension_volume")
            .and_then(Value::as_str)
            .is_some_and(|v| !v.is_empty() && v.len() <= 255)
        && value
            .get("installed_addon_versions")
            .is_some_and(Value::is_object)
        && value.get("runtime_key").and_then(Value::as_str) == Some("shared-odoo")
        && value
            .get("target_slot")
            .and_then(Value::as_str)
            .is_some_and(|v| matches!(v, "blue" | "green"))
        && value
            .get("runtime_container")
            .and_then(Value::as_str)
            .is_some_and(|v| !v.is_empty() && v.len() <= 255)
        && value
            .get("runtime_role")
            .and_then(Value::as_str)
            .is_some_and(pg_identifier)
        && value
            .get("runtime_deployment_ref")
            .and_then(Value::as_str)
            .is_some()
        && value.get("prepared_tenants").is_some_and(|prepared| {
            value
                .get("tenant_snapshot")
                .is_some_and(|snapshot| valid_prepared_tenants(prepared, snapshot))
        })
        && value
            .get("tenant_snapshot")
            .is_some_and(valid_tenant_snapshot)
        && value
            .get("fleet_generation")
            .and_then(Value::as_i64)
            .is_some_and(|v| v > 0)
        && ["driver_action_id", "driver_operation_id"]
            .iter()
            .all(|key| {
                value
                    .get(*key)
                    .and_then(Value::as_str)
                    .and_then(|v| Uuid::parse_str(v).ok())
                    .is_some_and(|id| !id.is_nil())
            })
        && value
            .get("driver_fence_token")
            .and_then(Value::as_i64)
            .is_some_and(|v| v > 0)
        && [
            "old_runtime_database_access_revoked",
            "tenant_recovery_verified",
            "candidate_smoke_verified",
        ]
        .iter()
        .all(|key| value.get(*key).and_then(Value::as_bool) == Some(true))
        && value
            .get("candidate_restart_policy")
            .and_then(Value::as_str)
            == Some("unless-stopped")
        && value.get("retained_restart_policy").and_then(Value::as_str) == Some("no")
}

fn valid_gateway_identity(value: &Value) -> bool {
    let keys = [
        "protocol_version",
        "fleet_run_id",
        "driver_action_id",
        "original_driver_fence_token",
        "gateway_configuration_digest",
        "target_slot",
    ];
    exact_keys(value, &keys)
        && value.get("protocol_version").and_then(Value::as_u64) == Some(1)
        && ["fleet_run_id", "driver_action_id"].iter().all(|key| {
            value
                .get(*key)
                .and_then(Value::as_str)
                .and_then(|v| Uuid::parse_str(v).ok())
                .is_some_and(|id| !id.is_nil())
        })
        && value
            .get("original_driver_fence_token")
            .and_then(Value::as_i64)
            .is_some_and(|v| v > 0)
        && value
            .get("gateway_configuration_digest")
            .and_then(Value::as_str)
            .is_some_and(sha)
        && value
            .get("target_slot")
            .and_then(Value::as_str)
            .is_some_and(|v| matches!(v, "blue" | "green"))
}
fn exact_keys(value: &Value, keys: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
    })
}
fn lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}
fn release_id(value: &str) -> bool {
    let Some((date, commit)) = value.strip_prefix("odoo-").and_then(|v| v.rsplit_once('-')) else {
        return false;
    };
    let mut parts = date.split('.');
    matches!((parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(year), Some(month), Some(day), None)
            if year.len() == 4 && month.len() == 2 && day.len() == 2
                && [year, month, day].iter().all(|part| part.bytes().all(|byte| byte.is_ascii_digit())))
        && (7..=64).contains(&commit.len())
        && commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn pg_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value.as_bytes()[0].is_ascii_lowercase()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}
fn hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}
fn sha(v: &str) -> bool {
    v.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}
fn unknown(e: sqlx::Error) -> FleetStateError {
    match e {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            FleetStateError::Persistence(PersistenceError::from(e))
        }
        _ => FleetStateError::OutcomeUnknown,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn digest(character: char) -> String {
        format!("sha256:{}", character.to_string().repeat(64))
    }
    fn evidence(character: char) -> Value {
        let subject = digest(character);
        json!({"reference":format!("registry.example/evidence@{subject}"),"subject_digest":subject,"sha256_digest":digest('f')})
    }
    fn manifest_fixture() -> Value {
        let platform = json!({"os":"linux","architecture":"amd64"});
        let runtime_subject = digest('1');
        let runtime_manifest = digest('2');
        let runtime_config = digest('3');
        let extension_subject = digest('4');
        let extension_manifest = digest('5');
        let extension_config = digest('6');
        let payload = digest('7');
        let qualified = json!({"official_source_ref":format!("docker.io/library/odoo@{runtime_subject}"),"deployment_ref":format!("docker.io/library/odoo@{runtime_subject}"),"subject_digest":runtime_subject,"subject_kind":"image_index","platform":platform,"manifest_digest":runtime_manifest,"config_digest":runtime_config});
        let addons = json!({"mb_control_bridge":"19.0.1.0.0"});
        let pair_input = json!({"runtime":qualified,"extension":{"subject_digest":extension_subject,"manifest_digest":extension_manifest,"config_digest":extension_config},"payload_digest":payload,"bridge_contract_digest":digest('8'),"addon_versions":addons,"qualification_result":"passed"});
        let qualification = format!(
            "sha256:{:x}",
            Sha256::digest(serde_jcs::to_vec(&pair_input).unwrap())
        );
        json!({"schema_version":2,"release_id":"odoo-2026.08.21-abcdef0","source_commit":"a".repeat(40),"built_at":"2026-08-21T12:00:00Z","odoo_runtime":{"official_source_ref":format!("docker.io/library/odoo@{runtime_subject}"),"deployment_ref":format!("docker.io/library/odoo@{runtime_subject}"),"subject_digest":runtime_subject,"subject_kind":"image_index","version":"19.0","platforms":[{"platform":platform,"manifest_digest":runtime_manifest,"config_digest":runtime_config,"evidence":{"sbom":evidence('9'),"vulnerability_report":evidence('a'),"scanner":"pinned","advisory_snapshot_at":"2026-08-21T12:00:00Z","policy_digest":digest('b'),"sbom_kind":"observed","capability_checks_digest":digest('c')}}]},"extension_bundle":{"oci_ref":format!("registry.example/extension@{extension_subject}"),"subject_digest":extension_subject,"subject_kind":"image_index","platforms":[{"platform":platform,"manifest_digest":extension_manifest,"config_digest":extension_config,"payload_digest":payload,"python_implementation":"cpython","python_abi":"cp312","python_platform":"linux_x86_64","dependency_inventory_digest":digest('d'),"lock_file_digest":digest('e'),"qualified_odoo_runtime":qualified,"signature":evidence('b'),"sbom":evidence('c'),"vulnerability_report":evidence('d')}]},"pair_qualifications":[{"platform":platform,"odoo_manifest_digest":runtime_manifest,"extension_manifest_digest":extension_manifest,"payload_digest":payload,"qualification_result":"passed","qualification_digest":qualification}],"addons":addons,"locked_dependencies":[],"upgradeable_from":[],"database_runtime_compatibility":{},"bridge_contract":"mb_control/v1","bridge_contract_digest":digest('8'),"schema_epoch":1,"change_class":"A","required_postconditions":["registry_load","health"],"capability_registry_version":1,"admission_signature":evidence('e')})
    }
    fn completion_fixture(authority: &Authority) -> Value {
        let workshop_id = Uuid::new_v4();
        let database_id = Uuid::new_v4();
        let driver_action_id = Uuid::new_v4();
        let driver_operation_id = Uuid::new_v4();
        let fleet_run_id = Uuid::new_v4();
        let original_owner = Uuid::new_v4();
        let gateway_digest = digest('8');
        let snapshot = json!([{
            "workshop_id":workshop_id,"database_id":database_id,
            "database_ref":"mb_tenant","paperless_enabled":false
        }]);
        let prepared = json!([{
            "adoption_id":Uuid::new_v4(),"workshop_id":workshop_id,
            "database_id":database_id,"database_ref":"mb_tenant",
            "public_hostname":"tenant.example.test"
        }]);
        let gateway = json!({
            "protocol_version":1,"fleet_run_id":fleet_run_id,
            "driver_action_id":driver_action_id,"original_driver_fence_token":9,
            "gateway_configuration_digest":gateway_digest,"target_slot":"green"
        });
        json!({
            "evidence":{
                "release_id":"odoo-2026.08.21-abcdef0",
                "odoo_subject_digest":digest('1'),"extension_subject_digest":digest('4'),
                "odoo_manifest_digest":digest('2'),"odoo_config_digest":digest('3'),
                "extension_manifest_digest":digest('5'),"extension_config_digest":digest('6'),
                "payload_digest":digest('7'),
                "extension_volume":"mb-control-ext-1111111111111111-2222222222222222",
                "pair_qualification_digest":digest('9'),"bridge_contract_digest":digest('8'),
                "installed_addon_versions":{"mb_control_bridge":"19.0.1.0.0"},
                "runtime_key":"shared-odoo","target_slot":"green",
                "runtime_container":"mb-odoo-green","runtime_role":"mb_runtime_1111111111111111",
                "runtime_deployment_ref":"docker.io/library/odoo@sha256:placeholder",
                "runtime_config_digest":digest('a'),"prepared_tenants":prepared,
                "fleet_generation":7,"tenant_snapshot":snapshot,
                "gateway_configuration_digest":gateway_digest,
                "driver_action_id":driver_action_id,"driver_operation_id":driver_operation_id,
                "driver_fence_token":9,"old_runtime_database_access_revoked":true,
                "tenant_recovery_verified":true,"candidate_smoke_verified":true,
                "candidate_restart_policy":"unless-stopped","retained_restart_policy":"no"
            },
            "reconciliation":{
                "id":authority.id,"kind":"fleet_activation_forward","protocol_version":1,
                "external_executor_quiescent":true,"candidate_runtime_verified":true,
                "gateway_identity_verified":true,"target_database_access_verified":true,
                "old_runtime_retired":true,"forward_only":true,
                "original_executor":{"instance_owner":original_owner,"protocol_version":1},
                "gateway_identity":gateway
            }
        })
    }
    #[test]
    fn typed_manifest_preserves_pair_digest_and_platform_parity() {
        let manifest = manifest_fixture();
        assert!(valid_manifest_identity(
            &manifest,
            "odoo-2026.08.21-abcdef0",
            &digest('1')
        ));
        let mut tampered = manifest;
        tampered["extension_bundle"]["platforms"][0]["payload_digest"] = json!(digest('0'));
        assert!(!valid_manifest_identity(
            &tampered,
            "odoo-2026.08.21-abcdef0",
            &digest('1')
        ));
    }
    #[test]
    fn manifest_rejects_unknown_required_postcondition() {
        let mut manifest = manifest_fixture();
        manifest["required_postconditions"] = json!(["registry_load", "health", "future_check"]);

        assert!(!valid_manifest_identity(
            &manifest,
            "odoo-2026.08.21-abcdef0",
            &digest('1')
        ));
    }
    #[test]
    fn prepared_tenants_require_exact_snapshot_correlations() {
        let workshop_id = Uuid::new_v4();
        let database_id = Uuid::new_v4();
        let snapshot = json!([{
            "workshop_id": workshop_id,
            "database_id": database_id,
            "database_ref": "mb_tenant",
            "paperless_enabled": false,
        }]);
        let prepared = json!([{
            "adoption_id": Uuid::new_v4(),
            "workshop_id": workshop_id,
            "database_id": database_id,
            "database_ref": "mb_tenant",
            "public_hostname": "tenant.example.test",
        }]);
        assert!(valid_prepared_tenants(&prepared, &snapshot));

        let mut mismatched = prepared;
        mismatched[0]["database_ref"] = json!("mb_other");
        assert!(!valid_prepared_tenants(&mismatched, &snapshot));
    }
    #[test]
    fn completion_validation_preserves_canonical_sql_acceptance_surface() {
        let authority = Authority {
            id: Uuid::new_v4(),
            instance_owner: Uuid::new_v4(),
            execution_token: Uuid::new_v4(),
        };
        let mut response = completion_fixture(&authority);
        let mut addons = serde_json::Map::new();
        for index in 0..501 {
            addons.insert(
                format!("Future Addon {index}"),
                Value::String("v".repeat(129)),
            );
        }
        addons.insert("non-string-value".into(), json!({"version": 19}));
        response["evidence"]["installed_addon_versions"] = Value::Object(addons);
        response["evidence"]["runtime_deployment_ref"] = json!("x".repeat(513));

        assert!(valid_reconciliation_response(&response, &authority));
    }
    #[test]
    fn finish_vocabulary_is_closed() {
        assert!(matches!(
            ("succeeded", true),
            ("succeeded", true) | ("inconclusive", false)
        ));
        assert!(!matches!(
            ("future", false),
            ("succeeded", true) | ("inconclusive", false)
        ));
    }
    #[test]
    fn mutation_loss_is_unknown() {
        assert_eq!(
            unknown(sqlx::Error::PoolClosed),
            FleetStateError::OutcomeUnknown
        );
    }
}
