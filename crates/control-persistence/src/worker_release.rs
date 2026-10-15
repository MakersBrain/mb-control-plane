//! Durable release-worker workflows with exact lease and lock fencing.

use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

use crate::{LeasedOperation, PersistenceError, Store};

/// Queues a candidate's readiness checks in the caller's publication transaction.
/// The release row lock makes publication, manual preflight, and backfill race-safe.
pub(crate) async fn enqueue_candidate_preflight(
    transaction: &mut sqlx::PgConnection,
    release_id: &str,
    correlation_id: Uuid,
    trace_context: crate::W3cTraceContext,
) -> Result<Option<i64>, PersistenceError> {
    let version = sqlx::query_scalar::<_, i64>(
        "update control.application_releases set status='preflighting',version=version+1
         where id=$1 and status='candidate' returning version",
    )
    .bind(release_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    let Some(version) = version else {
        return Ok(None);
    };
    let operation_id = Store::enqueue(
        transaction,
        crate::NewOperation {
            kind: control_domain::OperationKind::OdooReleaseAdopt,
            workshop_id: None,
            target_user_id: None,
            desired_epoch: None,
            payload: &json!({"release_id":release_id,"phase":"preflight"}),
            requested_by: None,
            correlation_id,
            idempotency_key: &format!("release-preflight:{release_id}:{version}"),
        },
        trace_context,
    )
    .await?;
    sqlx::query(
        "insert into control.audit_events(id,actor_audit_subject_id,workshop_id,action,target_type,target_id,correlation_id,outcome,detail)
         values($1,null,null,'release.preflight','application_release',$2,$3,'accepted',
                jsonb_build_object('operation_id',$4::text,'source','automatic','result_class','accepted'))",
    )
    .bind(Uuid::new_v4())
    .bind(release_id)
    .bind(correlation_id)
    .bind(operation_id)
    .execute(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    Ok(Some(version))
}

/// Durably schedules a bounded batch of candidates published before automation.
/// Concurrent workers skip locked rows; repeated ticks never duplicate operations.
pub async fn schedule_candidate_preflights(
    store: &Store,
    trace_context: crate::W3cTraceContext,
) -> Result<u64, PersistenceError> {
    let mut transaction = store.begin().await?;
    let candidates = sqlx::query_scalar::<_, String>(
        "select id from control.application_releases where status='candidate'
         order by published_at,id limit 32 for update skip locked",
    )
    .fetch_all(&mut *transaction)
    .await
    .map_err(PersistenceError::from)?;
    let mut admitted = 0;
    for release_id in candidates {
        if enqueue_candidate_preflight(
            &mut transaction,
            &release_id,
            Uuid::new_v4(),
            trace_context.clone(),
        )
        .await?
        .is_some()
        {
            admitted += 1;
        }
    }
    transaction
        .commit()
        .await
        .map_err(|_| PersistenceError::AmbiguousCommit)?;
    Ok(admitted)
}

/// A bounded release persistence failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ReleasePersistenceError {
    /// The exact operation attempt no longer owns an unexpired lease.
    #[error("release operation lease was lost")]
    LeaseLost,
    /// A required durable release record does not exist.
    #[error("release record was not found")]
    NotFound,
    /// Durable state does not permit the requested transition.
    #[error("release transition was rejected")]
    Rejected,
    /// Persisted data disagrees with the bounded release protocol.
    #[error("release persistence contract drifted")]
    ContractDrift,
    /// The immutable preflight checkpoint disagrees with an earlier write.
    #[error("release preflight checkpoint conflicts with durable state")]
    CheckpointConflict,
    /// A post-effect or commit outcome requires reconciliation.
    #[error("release outcome is unknown")]
    UnknownOutcome,
    /// PostgreSQL could not execute a pre-commit request.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Immutable release facts read before provenance verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightSnapshot {
    /// Exact stored manifest.
    pub manifest: Value,
    /// Stored canonical manifest digest.
    pub manifest_digest: String,
    /// Current release status.
    pub status: String,
}

/// Mutable fleet facts intentionally sampled after provenance verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightTargets {
    /// Exact mutable inputs bound into the readiness checkpoint.
    pub readiness_inputs: Value,
    /// Releases currently active for at least one tenant.
    pub active_sources: Vec<String>,
    /// Ordered active tenant database snapshot.
    pub tenants: Vec<ReleaseTenant>,
}

/// One tenant database included in release preflight.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
pub struct ReleaseTenant {
    /// Workshop identifier.
    pub workshop_id: Uuid,
    /// Primary database identifier.
    pub database_id: Uuid,
    /// Driver-visible database reference.
    pub database_ref: String,
}

/// Current fleet-run identity and state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetRun {
    /// Fleet-run identifier.
    pub id: Uuid,
    /// Durable fleet-run state.
    pub state: String,
}

/// Exact successful deployment-driver receipt binding.
///
/// The fields are opaque so callers cannot pair one receipt identity or fence
/// with evidence returned by another driver operation.
pub struct DriverReceipt<'a> {
    driver_operation_id: Uuid,
    driver_fence_token: i64,
    target_key: &'a str,
    evidence: &'a Value,
}

impl<'a> DriverReceipt<'a> {
    /// Validates and binds driver identity and fencing evidence to one target.
    pub fn parse(
        evidence: &'a Value,
        target_key: &'a str,
    ) -> Result<Self, ReleasePersistenceError> {
        let driver_operation_id = evidence
            .get("driver_operation_id")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok())
            .filter(|value| !value.is_nil())
            .ok_or(ReleasePersistenceError::ContractDrift)?;
        let driver_fence_token = evidence
            .get("driver_fence_token")
            .and_then(Value::as_i64)
            .filter(|value| *value > 0)
            .ok_or(ReleasePersistenceError::ContractDrift)?;
        Ok(Self {
            driver_operation_id,
            driver_fence_token,
            target_key,
            evidence,
        })
    }

    /// Returns the positive driver fencing token bound into the evidence.
    pub const fn fence_token(&self) -> i64 {
        self.driver_fence_token
    }

    /// Returns the exact immutable evidence bound into this receipt.
    pub const fn evidence(&self) -> &Value {
        self.evidence
    }
}

fn database(error: sqlx::Error) -> ReleasePersistenceError {
    ReleasePersistenceError::Persistence(PersistenceError::from(error))
}

fn commit(_error: sqlx::Error) -> ReleasePersistenceError {
    ReleasePersistenceError::UnknownOutcome
}

/// Loads the immutable facts required before release provenance effects.
pub async fn preflight_snapshot(
    store: &Store,
    release_id: &str,
) -> Result<PreflightSnapshot, ReleasePersistenceError> {
    let (manifest, manifest_digest, status) = sqlx::query_as::<_, (Value, String, String)>(
        "select manifest,manifest_digest,status from control.application_releases where id=$1",
    )
    .bind(release_id)
    .fetch_optional(store.pool())
    .await
    .map_err(database)?
    .ok_or(ReleasePersistenceError::NotFound)?;
    Ok(PreflightSnapshot {
        manifest,
        manifest_digest,
        status,
    })
}

/// Reads the active capability registry after local manifest validation.
pub async fn active_registry_version(store: &Store) -> Result<i32, ReleasePersistenceError> {
    sqlx::query_scalar("select version from control.capability_registry_versions where active")
        .fetch_one(store.pool())
        .await
        .map_err(database)
}

/// Samples upgrade sources and active tenants after immutable provenance is verified.
pub async fn preflight_targets(store: &Store) -> Result<PreflightTargets, ReleasePersistenceError> {
    let readiness_inputs: Value = sqlx::query_scalar("select control.release_readiness_inputs()")
        .fetch_one(store.pool())
        .await
        .map_err(database)?;
    let active_sources = serde_json::from_value(readiness_inputs["active_sources"].clone())
        .map_err(|_| ReleasePersistenceError::ContractDrift)?;
    let tenants = serde_json::from_value(readiness_inputs["tenants"].clone())
        .map_err(|_| ReleasePersistenceError::ContractDrift)?;
    Ok(PreflightTargets {
        readiness_inputs,
        active_sources,
        tenants,
    })
}

/// Saves the exact verified preflight checkpoint under the current lease.
pub async fn save_preflight_checkpoint(
    store: &Store,
    operation: &LeasedOperation,
    release_id: &str,
    manifest_digest: &str,
    targets: &PreflightTargets,
) -> Result<(), ReleasePersistenceError> {
    let checkpoint = json!({
        "release_id":release_id,
        "manifest_digest":manifest_digest,
        "readiness_inputs": targets.readiness_inputs,
        "tenants":targets.tenants.iter().map(|tenant| json!({
            "workshop_id":tenant.workshop_id,
            "database_id":tenant.database_id,
            "database_ref":tenant.database_ref,
        })).collect::<Vec<_>>(),
        "verified":{"manifest":true,"directional_compatibility":true,"oci_digest_bound":true}
    });
    store
        .save_operation_checkpoint(operation, &checkpoint)
        .await
        .map_err(|error| match error {
            crate::CheckpointSaveError::LeaseLost => ReleasePersistenceError::LeaseLost,
            crate::CheckpointSaveError::Conflict => ReleasePersistenceError::CheckpointConflict,
            crate::CheckpointSaveError::Database(error) => {
                ReleasePersistenceError::Persistence(error)
            }
        })
}

/// Reuses verified initial runtime preparation across readiness refreshes.
/// The driver target belongs to the original preflight operation permanently;
/// refreshing fleet checks must not try to transfer that operation's authority.
pub async fn prepared_initial_receipt_exists(
    store: &Store,
    release_id: &str,
    manifest_digest: &str,
) -> Result<bool, ReleasePersistenceError> {
    sqlx::query_scalar(
        "select exists(
            select 1 from control.runtime_release_slots slot
            join control.deployment_driver_operations driver
              on driver.id::text=slot.evidence->>'driver_operation_id'
            join control.operations operation on operation.id=driver.control_operation_id
            where slot.runtime_key='shared-odoo' and slot.release_id=$1 and slot.state='prepared'
              and slot.started_at is not null and slot.verified_at is not null
              and slot.evidence->>'release_id'=$1 and slot.evidence->>'manifest_digest'=$2
              and slot.evidence->'provenance_verified'='true'::jsonb
              and slot.evidence->'runtime_inspection_verified'='true'::jsonb
              and driver.action='release' and driver.state='succeeded'
              and driver.target_key='initial/'||$1
              and driver.response->'evidence'=slot.evidence
              and operation.kind='odoo.release.adopt' and operation.state='succeeded'
              and operation.payload->>'phase'='preflight'
              and operation.payload->>'release_id'=$1
              and operation.checkpoint->>'manifest_digest'=$2
              and operation.checkpoint->'verified'->'manifest'='true'::jsonb
              and operation.checkpoint->'verified'->'oci_digest_bound'='true'::jsonb
        )",
    )
    .bind(release_id)
    .bind(manifest_digest)
    .fetch_one(store.pool())
    .await
    .map_err(database)
}

/// Confirms an exact successful initial-release driver receipt.
pub async fn initial_receipt_exists(
    store: &Store,
    operation: &LeasedOperation,
    release_id: &str,
    receipt: &DriverReceipt<'_>,
) -> Result<bool, ReleasePersistenceError> {
    if receipt.driver_operation_id.is_nil()
        || receipt.driver_fence_token <= 0
        || receipt.target_key != format!("initial/{release_id}")
    {
        return Err(ReleasePersistenceError::ContractDrift);
    }
    sqlx::query_scalar(
        "select exists(select 1 from control.deployment_driver_operations
         where id=$1 and action='release' and state='succeeded'
           and control_operation_id=$2 and control_operation_attempt=$3
           and control_operation_lease_owner=$4 and target_key=$5
           and response->'evidence'=$6
           and (response->'evidence'->>'driver_fence_token')::bigint=$7)",
    )
    .bind(receipt.driver_operation_id)
    .bind(operation.id)
    .bind(operation.attempt)
    .bind(&operation.leased_by)
    .bind(receipt.target_key)
    .bind(receipt.evidence)
    .bind(receipt.driver_fence_token)
    .fetch_one(store.pool())
    .await
    .map_err(database)
}

/// Marks artifact preflight prepared; tenant rehearsal runs before maintenance under the exact live lease.
pub async fn finish_preflight(
    store: &Store,
    operation: &LeasedOperation,
    release_id: &str,
    observed_status: &str,
) -> Result<(), ReleasePersistenceError> {
    let mut transaction = store.begin().await?;
    let current_operation = sqlx::query_scalar::<_, Uuid>(
        "select id from control.operations
         where id=$1 and state='in_flight' and leased_by=$2 and attempt=$3
           and lease_expires_at>now() for update",
    )
    .bind(operation.id)
    .bind(&operation.leased_by)
    .bind(operation.attempt)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    if current_operation.is_none() {
        return Err(ReleasePersistenceError::LeaseLost);
    }
    let mut current = sqlx::query_scalar::<_, String>(
        "select status from control.application_releases where id=$1 for update",
    )
    .bind(release_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or(ReleasePersistenceError::NotFound)?;
    if current != observed_status {
        return Err(ReleasePersistenceError::UnknownOutcome);
    }
    for (from, to) in [("preflighting", "prepared"), ("canary", "prepared")] {
        if current == from {
            let changed = sqlx::query(
                "update control.application_releases set status=$3,version=version+1
                 where id=$1 and status=$2",
            )
            .bind(release_id)
            .bind(from)
            .bind(to)
            .execute(&mut *transaction)
            .await
            .map_err(database)?
            .rows_affected();
            if changed != 1 {
                return Err(ReleasePersistenceError::UnknownOutcome);
            }
            current = to.to_owned();
        }
    }
    if current != "prepared" {
        return Err(ReleasePersistenceError::Rejected);
    }
    transaction.commit().await.map_err(commit)
}

/// Loads the fleet run bound to an exact operation and release.
pub async fn fleet_run(
    store: &Store,
    operation_id: Uuid,
    release_id: &str,
) -> Result<FleetRun, ReleasePersistenceError> {
    sqlx::query_as::<_, (Uuid, String)>(
        "select id,state from control.release_fleet_runs where operation_id=$1 and release_id=$2",
    )
    .bind(operation_id)
    .bind(release_id)
    .fetch_optional(store.pool())
    .await
    .map_err(database)?
    .map(|(id, state)| FleetRun { id, state })
    .ok_or(ReleasePersistenceError::NotFound)
}

/// Checks whether a failed fleet is eligible only for certified pre-upgrade recovery.
pub async fn preupgrade_abort_eligible(
    store: &Store,
    operation_id: Uuid,
) -> Result<bool, ReleasePersistenceError> {
    sqlx::query_scalar("select control.worker_release_preupgrade_abort_eligible($1)")
        .bind(operation_id)
        .fetch_one(store.pool())
        .await
        .map_err(database)
}

/// Loads the exact stored manifest for pre-effect evidence validation.
pub async fn release_manifest(
    store: &Store,
    release_id: &str,
) -> Result<Value, ReleasePersistenceError> {
    sqlx::query_scalar("select manifest from control.application_releases where id=$1")
        .bind(release_id)
        .fetch_optional(store.pool())
        .await
        .map_err(database)?
        .ok_or(ReleasePersistenceError::NotFound)
}

/// Records terminal failure while preserving activation and split-state safety.
pub async fn record_terminal_failure(
    store: &Store,
    operation: &LeasedOperation,
    release_id: &str,
) -> Result<(), ReleasePersistenceError> {
    let mut transaction = store.begin().await?;
    let operation_locked = sqlx::query_scalar::<_, Uuid>(
        "select id from control.operations where id=$1 and state='in_flight'
         and leased_by=$2 and attempt=$3 and lease_expires_at>now() for update",
    )
    .bind(operation.id)
    .bind(&operation.leased_by)
    .bind(operation.attempt)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .is_some();
    if !operation_locked {
        return Ok(());
    }
    let release_status = sqlx::query_scalar::<_, String>(
        "select status from control.application_releases where id=$1 for update",
    )
    .bind(release_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    let run = sqlx::query_as::<_, (Uuid, String)>(
        "select id,state from control.release_fleet_runs
         where operation_id=$1 and release_id=$2 for update",
    )
    .bind(operation.id)
    .bind(release_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    let release_active = release_status.as_deref() == Some("active");
    let run_active = run.as_ref().is_some_and(|(_, state)| state == "active");
    match (release_active, run_active) {
        (true, true) => return transaction.commit().await.map_err(commit),
        (true, false) | (false, true) => return Err(ReleasePersistenceError::UnknownOutcome),
        (false, false) => {}
    }
    sqlx::query(
        "update control.application_releases set status='failed',version=version+1
         where id=$1 and status in ('candidate','preflighting','canary','prepared')",
    )
    .bind(release_id)
    .execute(&mut *transaction)
    .await
    .map_err(database)?;
    sqlx::query(
        "update control.release_fleet_runs set state='failed',
         failure_class='release_operation_failed',updated_at=now()
         where operation_id=$1 and state in ('preflighting','preparing','paused','activating')",
    )
    .bind(operation.id)
    .execute(&mut *transaction)
    .await
    .map_err(database)?;
    sqlx::query(
        "update control.runtime_release_slots set state='failed',version=version+1
         where release_id=$1 and state='prepared'",
    )
    .bind(release_id)
    .execute(&mut *transaction)
    .await
    .map_err(database)?;
    transaction.commit().await.map_err(commit)
}

/// Atomically validates and activates an exact fleet driver receipt.
///
/// Locks are always acquired in operation, release, then fleet-run order.
pub async fn activate_fleet(
    store: &Store,
    operation: &LeasedOperation,
    release_id: &str,
    run_id: Uuid,
    validated_manifest: &Value,
    receipt: &DriverReceipt<'_>,
) -> Result<(), ReleasePersistenceError> {
    if receipt.driver_operation_id.is_nil()
        || receipt.driver_fence_token <= 0
        || receipt.target_key != format!("fleet/{run_id}")
    {
        return Err(ReleasePersistenceError::ContractDrift);
    }
    let evidence = receipt.evidence;
    let target_slot = evidence
        .get("target_slot")
        .and_then(Value::as_str)
        .ok_or(ReleasePersistenceError::ContractDrift)?;
    let runtime_key = evidence
        .get("runtime_key")
        .and_then(Value::as_str)
        .ok_or(ReleasePersistenceError::ContractDrift)?;
    let odoo_subject = evidence
        .get("odoo_subject_digest")
        .and_then(Value::as_str)
        .ok_or(ReleasePersistenceError::ContractDrift)?;
    let extension_subject = evidence
        .get("extension_subject_digest")
        .and_then(Value::as_str)
        .ok_or(ReleasePersistenceError::ContractDrift)?;
    let pair_digest = evidence
        .get("pair_qualification_digest")
        .and_then(Value::as_str)
        .ok_or(ReleasePersistenceError::ContractDrift)?;
    let extension_volume = evidence
        .get("extension_volume")
        .and_then(Value::as_str)
        .ok_or(ReleasePersistenceError::ContractDrift)?;
    let prepared = evidence
        .get("prepared_tenants")
        .and_then(Value::as_array)
        .ok_or(ReleasePersistenceError::ContractDrift)?;
    let driver_action_id = evidence
        .get("driver_action_id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or(ReleasePersistenceError::ContractDrift)?;
    let mut transaction = store.begin().await?;
    let operation_locked = sqlx::query_scalar::<_, Uuid>(
        "select id from control.operations where id=$1 and state='in_flight'
         and leased_by=$2 and attempt=$3 and lease_expires_at>now() for update",
    )
    .bind(operation.id)
    .bind(&operation.leased_by)
    .bind(operation.attempt)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?;
    if operation_locked.is_none() {
        return Err(ReleasePersistenceError::LeaseLost);
    }
    let release = sqlx::query_as::<_, (String, String, String, Value)>(
        "select odoo_subject_digest,extension_subject_digest,status,manifest
         from control.application_releases where id=$1 for update",
    )
    .bind(release_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or(ReleasePersistenceError::NotFound)?;
    let run = sqlx::query_as::<_, (String,Value,i64,Option<i64>)>(
        "select state,tenant_snapshot,fleet_generation,driver_fence_token
         from control.release_fleet_runs where id=$1 and operation_id=$2 and release_id=$3 for update",
    ).bind(run_id).bind(operation.id).bind(release_id)
      .fetch_optional(&mut *transaction).await.map_err(database)?
      .ok_or(ReleasePersistenceError::NotFound)?;
    if release.0 != odoo_subject
        || release.1 != extension_subject
        || release.2 != "prepared"
        || release.3 != *validated_manifest
    {
        return Err(ReleasePersistenceError::ContractDrift);
    }
    if !matches!(run.0.as_str(), "preparing" | "activating")
        || evidence.get("tenant_snapshot") != Some(&run.1)
        || evidence.get("fleet_generation").and_then(Value::as_i64) != Some(run.2)
        || run.3 != Some(receipt.driver_fence_token)
    {
        return Err(ReleasePersistenceError::Rejected);
    }
    let response_matches = sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from control.deployment_driver_operations
         where id=$1 and action='release' and state='succeeded'
         and control_operation_id=$2 and control_operation_attempt=$3
         and control_operation_lease_owner=$4 and target_key=$5 and response->'evidence'=$6)",
    )
    .bind(receipt.driver_operation_id)
    .bind(operation.id)
    .bind(operation.attempt)
    .bind(&operation.leased_by)
    .bind(receipt.target_key)
    .bind(evidence)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    if !response_matches {
        return Err(ReleasePersistenceError::ContractDrift);
    }
    let expected_prepared = sqlx::query_scalar::<_, Value>(
        "select coalesce(jsonb_agg(jsonb_build_object('adoption_id',a.id,'workshop_id',a.workshop_id,
         'database_id',a.database_id,'database_ref',d.database_ref,'public_hostname',d.public_hostname)
         order by a.created_at,a.id),'[]'::jsonb) from control.tenant_release_adoptions a
         join control.odoo_databases d on d.id=a.database_id and d.workshop_id=a.workshop_id
         where a.operation_id=$1 and a.release_id=$2 and a.state='prepared'",
    ).bind(operation.id).bind(release_id).fetch_one(&mut *transaction).await.map_err(database)?;
    let prepared_value = Value::Array(prepared.clone());
    if expected_prepared != prepared_value {
        return Err(ReleasePersistenceError::ContractDrift);
    }
    let intent = sqlx::query_as::<
        _,
        (
            String,
            String,
            String,
            String,
            String,
            Value,
            String,
            Option<String>,
            bool,
            Option<i64>,
            Uuid,
            Option<i16>,
        ),
    >(
        "select runtime_key,target_slot,odoo_subject_digest,extension_subject_digest,
         pair_qualification_digest,prepared_tenants,gateway_configuration_digest,
         observed_configuration_digest,activated_at is not null,driver_fence_token,
         driver_action_id,gateway_identity_version from control.fleet_activation_intents
         where fleet_run_id=$1 and release_id=$2 and abandoned_at is null for update",
    )
    .bind(run_id)
    .bind(release_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database)?
    .ok_or(ReleasePersistenceError::ContractDrift)?;
    if intent.0 != runtime_key
        || intent.1 != target_slot
        || intent.2 != odoo_subject
        || intent.3 != extension_subject
        || intent.4 != pair_digest
        || intent.5 != prepared_value
        || evidence
            .get("gateway_configuration_digest")
            .and_then(Value::as_str)
            != Some(intent.6.as_str())
        || intent.7.as_deref() != Some(intent.6.as_str())
        || !intent.8
        || intent.9 != Some(receipt.driver_fence_token)
        || intent.10 != driver_action_id
        || intent.11 != Some(1)
    {
        return Err(ReleasePersistenceError::ContractDrift);
    }
    sqlx::query("update control.tenant_release_adoptions old set state='superseded',superseded_at=now(),version=old.version+1 from control.tenant_release_adoptions candidate where candidate.operation_id=$1 and candidate.release_id=$2 and old.workshop_id=candidate.workshop_id and old.database_id=candidate.database_id and old.state='active'")
        .bind(operation.id).bind(release_id).execute(&mut *transaction).await.map_err(database)?;
    let activated = sqlx::query("update control.tenant_release_adoptions set state='active',activated_at=now(),version=version+1 where operation_id=$1 and release_id=$2 and state='prepared'")
        .bind(operation.id).bind(release_id).execute(&mut *transaction).await.map_err(database)?.rows_affected();
    let expected_count =
        u64::try_from(prepared.len()).map_err(|_| ReleasePersistenceError::ContractDrift)?;
    if activated != expected_count {
        return Err(ReleasePersistenceError::UnknownOutcome);
    }
    sqlx::query("update control.runtime_release_slots set state='retained',version=version+1 where runtime_key=$1 and state='active' and slot<>$2")
        .bind(runtime_key).bind(target_slot).execute(&mut *transaction).await.map_err(database)?;
    let field = |name| {
        evidence
            .get(name)
            .and_then(Value::as_str)
            .ok_or(ReleasePersistenceError::ContractDrift)
    };
    sqlx::query("insert into control.runtime_release_slots(runtime_key,slot,release_id,state,odoo_subject_digest,odoo_manifest_digest,odoo_config_digest,extension_subject_digest,extension_manifest_digest,extension_config_digest,payload_digest,extension_volume,pair_qualification_digest,bridge_contract_digest,installed_addon_versions,started_at,verified_at,activated_at,evidence) values($1,$2,$3,'active',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,now(),now(),now(),$15) on conflict(runtime_key,slot) do update set release_id=excluded.release_id,state='active',odoo_subject_digest=excluded.odoo_subject_digest,odoo_manifest_digest=excluded.odoo_manifest_digest,odoo_config_digest=excluded.odoo_config_digest,extension_subject_digest=excluded.extension_subject_digest,extension_manifest_digest=excluded.extension_manifest_digest,extension_config_digest=excluded.extension_config_digest,payload_digest=excluded.payload_digest,extension_volume=excluded.extension_volume,pair_qualification_digest=excluded.pair_qualification_digest,bridge_contract_digest=excluded.bridge_contract_digest,installed_addon_versions=excluded.installed_addon_versions,started_at=coalesce(control.runtime_release_slots.started_at,now()),verified_at=now(),activated_at=now(),evidence=excluded.evidence,version=control.runtime_release_slots.version+1")
        .bind(runtime_key).bind(target_slot).bind(release_id).bind(odoo_subject)
        .bind(field("odoo_manifest_digest")?).bind(field("odoo_config_digest")?)
        .bind(extension_subject).bind(field("extension_manifest_digest")?)
        .bind(field("extension_config_digest")?).bind(field("payload_digest")?)
        .bind(extension_volume).bind(pair_digest).bind(field("bridge_contract_digest")?)
        .bind(evidence.get("installed_addon_versions").cloned().ok_or(ReleasePersistenceError::ContractDrift)?)
        .bind(evidence).execute(&mut *transaction).await.map_err(database)?;
    sqlx::query("update control.application_releases set status='retained',version=version+1 where status='active' and id<>$1")
        .bind(release_id).execute(&mut *transaction).await.map_err(database)?;
    let run_activated = sqlx::query("update control.release_fleet_runs set state='active',evidence=$2,updated_at=now() where id=$1 and operation_id=$3 and release_id=$4 and state in ('preparing','activating')")
        .bind(run_id).bind(evidence).bind(operation.id).bind(release_id).execute(&mut *transaction).await.map_err(database)?.rows_affected();
    let release_activated = sqlx::query("update control.application_releases set status='active',version=version+1 where id=$1 and status='prepared'")
        .bind(release_id).execute(&mut *transaction).await.map_err(database)?.rows_affected();
    if run_activated != 1 || release_activated != 1 {
        return Err(ReleasePersistenceError::UnknownOutcome);
    }
    sqlx::query_scalar::<_, i32>(
        "select control.enqueue_activated_release_tenant_reconciliations($1,$2,$3,$4,$5)",
    )
    .bind(operation.id)
    .bind(operation.attempt)
    .bind(&operation.leased_by)
    .bind(release_id)
    .bind(run_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database)?;
    transaction.commit().await.map_err(commit)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn preflight_and_failure_require_the_exact_live_worker_lease() {
        let database_url =
            std::env::var("CONTROL_TEST_DATABASE_URL").expect("CONTROL_TEST_DATABASE_URL");
        let store = Store::connect(&database_url).await.expect("connect store");
        sqlx::query(
            "update control.application_releases release
             set status='retained',version=version+1
             where status='active' and exists (
               select 1 from control.release_fleet_runs run
               join control.operations operation on operation.id=run.operation_id
               where run.release_id=release.id
                 and operation.idempotency_key like 'worker-release-operation:%'
             )",
        )
        .execute(store.pool())
        .await
        .expect("retire completed release test fixture");
        sqlx::query(
            "update control.release_fleet_runs set state='failed',updated_at=now()
             where state in ('preflighting','preparing','paused','activating')
               and operation_id in (
                 select id from control.operations
                 where idempotency_key like 'worker-release-operation:%'
               )",
        )
        .execute(store.pool())
        .await
        .expect("clean interrupted release test fixture");
        let suffix = Uuid::new_v4().simple().to_string();
        let release_id = format!("odoo-2026.09.05-{}", &suffix[..12]);
        let digest = format!("sha256:{:x}", Sha256::digest(&suffix));
        sqlx::query(
            "insert into control.application_releases(
             id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,
             odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,
             compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,
             manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,
             publication_idempotency_key,publication_request_digest)
             values($1,$2,'19.0',$3,$3,'{}','{}','[{}]',$3,'{}','{}','>=3.2.0,<4.0.0',1,
             'A','[]','{}','oci://signature','oci://extension-signature','oci://sbom',now(),$4,$5)",
        )
        .bind(&release_id)
        .bind("a".repeat(40))
        .bind(&digest)
        .bind(format!("worker-release:{release_id}"))
        .bind(vec![7_u8; 32])
        .execute(store.pool())
        .await
        .expect("insert release");
        sqlx::query(
            "update control.application_releases set status='preflighting',version=version+1
             where id=$1",
        )
        .bind(&release_id)
        .execute(store.pool())
        .await
        .expect("enter preflight");
        let operation_id = Uuid::new_v4();
        let owner = format!("release-worker-{operation_id}");
        sqlx::query(
            "insert into control.operations(id,kind,queue,payload,correlation_id,idempotency_key,
             state,attempt,max_attempts,leased_by,lease_expires_at)
             values($1,'odoo.release.adopt','release-adoption',$2,$3,$4,'in_flight',1,3,$5,
             now()+interval '10 minutes')",
        )
        .bind(operation_id)
        .bind(json!({"phase":"preflight","release_id":release_id}))
        .bind(Uuid::new_v4())
        .bind(format!("worker-release-operation:{operation_id}"))
        .bind(&owner)
        .execute(store.pool())
        .await
        .expect("insert operation");
        let operation = LeasedOperation {
            id: operation_id,
            kind: "odoo.release.adopt".into(),
            workshop_id: None,
            target_user_id: None,
            desired_epoch: None,
            payload: json!({"phase":"preflight","release_id":release_id}),
            attempt: 1,
            max_attempts: 3,
            leased_by: owner,
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };
        let stale = LeasedOperation {
            leased_by: "not-the-owner".into(),
            ..operation.clone()
        };
        let driver_operation_id = Uuid::new_v4();
        let target = format!("initial/{release_id}");
        let evidence = json!({
            "driver_operation_id":driver_operation_id,
            "driver_fence_token":7,
            "release_id":release_id,
        });
        sqlx::query(
            "insert into control.deployment_driver_operations(
             id,idempotency_key,action,request_digest,state,response,
             control_operation_id,control_operation_attempt,
             control_operation_lease_owner,target_key)
             values($1,$2,'release',$3,'succeeded',$4,$5,$6,$7,$8)",
        )
        .bind(driver_operation_id)
        .bind(format!("release-initial:{release_id}"))
        .bind("0".repeat(64))
        .bind(json!({"evidence":evidence}))
        .bind(operation.id)
        .bind(operation.attempt)
        .bind(&operation.leased_by)
        .bind(&target)
        .execute(store.pool())
        .await
        .expect("insert exact driver receipt");
        let receipt = DriverReceipt::parse(&evidence, &target).expect("parse exact receipt");
        assert!(
            initial_receipt_exists(&store, &operation, &release_id, &receipt)
                .await
                .expect("exact receipt query")
        );
        assert!(
            !initial_receipt_exists(&store, &stale, &release_id, &receipt)
                .await
                .expect("stale authority receipt query")
        );
        let wrong_target = DriverReceipt {
            target_key: "initial/different",
            ..receipt
        };
        assert_eq!(
            initial_receipt_exists(&store, &operation, &release_id, &wrong_target).await,
            Err(ReleasePersistenceError::ContractDrift)
        );
        assert_eq!(
            finish_preflight(&store, &stale, &release_id, "preflighting").await,
            Err(ReleasePersistenceError::LeaseLost)
        );
        let status: String =
            sqlx::query_scalar("select status from control.application_releases where id=$1")
                .bind(&release_id)
                .fetch_one(store.pool())
                .await
                .expect("read unchanged release");
        assert_eq!(status, "preflighting");
        finish_preflight(&store, &operation, &release_id, "preflighting")
            .await
            .expect("finish exact preflight");
        let run_id = Uuid::new_v4();
        sqlx::query(
            "insert into control.release_fleet_runs(
             id,release_id,operation_id,fleet_generation,state,tenant_snapshot)
             values($1,$2,$3,1,'preparing','[]')",
        )
        .bind(run_id)
        .bind(&release_id)
        .bind(operation.id)
        .execute(store.pool())
        .await
        .expect("insert fleet run");
        let mut activation = store.begin().await.expect("begin activation race");
        sqlx::query("select id from control.operations where id=$1 for update")
            .bind(operation.id)
            .execute(&mut *activation)
            .await
            .expect("acquire operation lock");
        sqlx::query("select id from control.application_releases where id=$1 for update")
            .bind(&release_id)
            .execute(&mut *activation)
            .await
            .expect("acquire release lock");
        sqlx::query("select id from control.release_fleet_runs where id=$1 for update")
            .bind(run_id)
            .execute(&mut *activation)
            .await
            .expect("acquire fleet lock");
        let failure_store = store.clone();
        let failure_operation = operation.clone();
        let failure_release = release_id.clone();
        let failure = tokio::spawn(async move {
            record_terminal_failure(&failure_store, &failure_operation, &failure_release).await
        });
        sqlx::query(
            "update control.application_releases
             set status='active',version=version+1 where id=$1",
        )
        .bind(&release_id)
        .execute(&mut *activation)
        .await
        .expect("activate release");
        sqlx::query("update control.release_fleet_runs set state='active' where id=$1")
            .bind(run_id)
            .execute(&mut *activation)
            .await
            .expect("activate run");
        activation.commit().await.expect("commit activation race");
        failure
            .await
            .expect("join terminal failure")
            .expect("active terminal failure is a no-op");
        sqlx::query(
            "update control.operations set lease_expires_at=now()-interval '1 second' where id=$1",
        )
        .bind(operation_id)
        .execute(store.pool())
        .await
        .expect("expire lease");
        record_terminal_failure(&store, &operation, &release_id)
            .await
            .expect("lost lease is a no-op");
        let status: String =
            sqlx::query_scalar("select status from control.application_releases where id=$1")
                .bind(&release_id)
                .fetch_one(store.pool())
                .await
                .expect("read prepared release");
        assert_eq!(status, "active");
    }

    #[tokio::test]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn fleet_activation_fences_every_durable_boundary_and_rolls_back_dual_cas() {
        let database_url =
            std::env::var("CONTROL_TEST_DATABASE_URL").expect("CONTROL_TEST_DATABASE_URL");
        let store = Store::connect(&database_url).await.expect("connect store");
        let suffix = Uuid::new_v4().simple().to_string();
        let release_id = format!("odoo-2026.09.05-{}", &suffix[..12]);
        let operation_id = Uuid::new_v4();
        let run_id = Uuid::new_v4();
        let workshop_id = Uuid::new_v4();
        let database_id = Uuid::new_v4();
        let adoption_id = Uuid::new_v4();
        let driver_operation_id = Uuid::new_v4();
        let owner = format!("release-worker-{operation_id}");
        let digest =
            |name: &str| format!("sha256:{:x}", Sha256::digest(format!("{name}-{suffix}")));
        let odoo_subject = digest("odoo-subject");
        let extension_subject = digest("extension-subject");
        let pair_digest = digest("pair");
        let gateway_digest = digest("gateway");
        let manifest = json!({"release_id":release_id,"fixture":"w6-activation"});
        sqlx::query("insert into control.capability_registry_versions(version,source_digest,active) values(1,$1,true) on conflict(version) do nothing")
            .bind(digest("registry")).execute(store.pool()).await.expect("insert registry");
        sqlx::query("insert into control.workshops(id,slug,display_name,time_zone,status) values($1,$2,'W6 activation','Europe/Paris','active')")
            .bind(workshop_id).bind(format!("w6-{}", &suffix[..16])).execute(store.pool()).await.expect("insert workshop");
        let database_ref = format!("mb_{}", workshop_id.simple());
        let public_hostname = format!("{}.example.test", &suffix[..16]);
        sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
            .bind(database_id).bind(workshop_id).bind(&database_ref).bind(&public_hostname).execute(store.pool()).await.expect("insert database");
        sqlx::query("insert into control.application_releases(id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,publication_idempotency_key,publication_request_digest) values($1,$2,'19.0',$3,$4,'{}','{}','[{}]',$5,'{}','{}','>=3.2.0,<4.0.0',1,'A','[]',$6,'oci://signature','oci://extension-signature','oci://sbom',now(),$7,$8)")
            .bind(&release_id).bind("a".repeat(40)).bind(&odoo_subject).bind(&extension_subject)
            .bind(digest("manifest")).bind(&manifest).bind(format!("w6-activation:{release_id}"))
            .bind(vec![9_u8;32]).execute(store.pool()).await.expect("insert release");
        for status in ["preflighting", "canary", "prepared"] {
            sqlx::query(
                "update control.application_releases set status=$2,version=version+1 where id=$1",
            )
            .bind(&release_id)
            .bind(status)
            .execute(store.pool())
            .await
            .expect("advance release");
        }
        sqlx::query("insert into control.operations(id,kind,queue,payload,correlation_id,idempotency_key,state,attempt,max_attempts,leased_by,lease_expires_at) values($1,'odoo.release.adopt','release-adoption',$2,$3,$4,'in_flight',2,3,$5,now()+interval '10 minutes')")
            .bind(operation_id).bind(json!({"phase":"adopt","release_id":release_id})).bind(Uuid::new_v4())
            .bind(format!("w6-activation-operation:{operation_id}")).bind(&owner).execute(store.pool()).await.expect("insert operation");
        let prepared = json!([{"adoption_id":adoption_id,"workshop_id":workshop_id,"database_id":database_id,"database_ref":database_ref,"public_hostname":public_hostname}]);
        sqlx::query("insert into control.release_fleet_runs(id,release_id,operation_id,fleet_generation,state,tenant_snapshot,target_slot,driver_fence_token) values($1,$2,$3,11,'preparing',$4,'green',7)")
            .bind(run_id).bind(&release_id).bind(operation_id).bind(&prepared).execute(store.pool()).await.expect("insert fleet run");
        sqlx::query("insert into control.tenant_release_adoptions(id,workshop_id,database_id,release_id,registry_version,state,operation_id,target_schema_epoch,verified_at) values($1,$2,$3,$4,1,'prepared',$5,1,now())")
            .bind(adoption_id).bind(workshop_id).bind(database_id).bind(&release_id).bind(operation_id).execute(store.pool()).await.expect("insert prepared adoption");
        let mut evidence = json!({
            "release_id":release_id,"target_slot":"green","runtime_key":"shared-odoo",
            "prepared_tenants":prepared,"tenant_snapshot":prepared,"fleet_generation":11,
            "old_runtime_database_access_revoked":true,"tenant_recovery_verified":true,
            "candidate_smoke_verified":true,"odoo_subject_digest":odoo_subject,
            "extension_subject_digest":extension_subject,"pair_qualification_digest":pair_digest,
            "gateway_configuration_digest":gateway_digest,"odoo_manifest_digest":digest("om"),
            "odoo_config_digest":digest("oc"),"extension_manifest_digest":digest("em"),
            "extension_config_digest":digest("ec"),"payload_digest":digest("payload"),
            "bridge_contract_digest":digest("bridge"),"extension_volume":format!("mb-ext-{}-{}",&suffix[..16],&suffix[16..32]),
            "installed_addon_versions":{},"driver_action_id":driver_operation_id,
            "driver_operation_id":driver_operation_id,"driver_fence_token":7
        });
        sqlx::query("insert into control.deployment_driver_operations(id,idempotency_key,action,request_digest,state,response,control_operation_id,control_operation_attempt,control_operation_lease_owner,target_key) values($1,$2,'release',$3,'succeeded',$4,$5,2,$6,$7)")
            .bind(driver_operation_id).bind(format!("release-fleet:{run_id}")).bind("1".repeat(64))
            .bind(json!({"evidence":evidence})).bind(operation_id).bind(&owner).bind(format!("fleet/{run_id}"))
            .execute(store.pool()).await.expect("insert driver receipt");
        sqlx::query("insert into control.fleet_activation_intents(id,fleet_run_id,release_id,runtime_key,target_slot,odoo_subject_digest,extension_subject_digest,pair_qualification_digest,prepared_tenants,gateway_configuration_digest,driver_action_id,observed_configuration_digest,activated_at,driver_fence_token,gateway_identity_version) values($1,$2,$3,'shared-odoo','green',$4,$5,$6,$7,$8,$9,$8,now(),7,1)")
            .bind(Uuid::new_v4()).bind(run_id).bind(&release_id).bind(&odoo_subject).bind(&extension_subject)
            .bind(&pair_digest).bind(&prepared).bind(&gateway_digest).bind(driver_operation_id)
            .execute(store.pool()).await.expect("insert activation intent");
        let operation = LeasedOperation {
            id: operation_id,
            kind: "odoo.release.adopt".into(),
            workshop_id: None,
            target_user_id: None,
            desired_epoch: None,
            payload: json!({"phase":"adopt","release_id":release_id}),
            attempt: 2,
            max_attempts: 3,
            leased_by: owner,
            reconciling: false,
            trace_parent: None,
            trace_state: None,
        };
        let target = format!("fleet/{run_id}");
        let receipt = DriverReceipt {
            driver_operation_id,
            driver_fence_token: 7,
            target_key: &target,
            evidence: &evidence,
        };

        sqlx::query(
            "update control.operations set lease_expires_at=now()-interval '1 second' where id=$1",
        )
        .bind(operation_id)
        .execute(store.pool())
        .await
        .expect("expire lease");
        assert_eq!(
            activate_fleet(&store, &operation, &release_id, run_id, &manifest, &receipt).await,
            Err(ReleasePersistenceError::LeaseLost)
        );
        sqlx::query("update control.operations set lease_expires_at=now()+interval '10 minutes' where id=$1").bind(operation_id).execute(store.pool()).await.expect("renew lease");
        let wrong_target =
            DriverReceipt::parse(&evidence, "fleet/different").expect("parse wrong target probe");
        assert_eq!(
            activate_fleet(
                &store,
                &operation,
                &release_id,
                run_id,
                &manifest,
                &wrong_target
            )
            .await,
            Err(ReleasePersistenceError::ContractDrift)
        );

        let mut substituted_fence_evidence = evidence.clone();
        substituted_fence_evidence["driver_fence_token"] = json!(8);
        sqlx::query("update control.deployment_driver_operations set response=$2 where id=$1")
            .bind(driver_operation_id)
            .bind(json!({"evidence":substituted_fence_evidence}))
            .execute(store.pool())
            .await
            .expect("substitute fence-eight evidence behind fence-seven receipt");
        assert_eq!(
            activate_fleet(&store, &operation, &release_id, run_id, &manifest, &receipt,).await,
            Err(ReleasePersistenceError::ContractDrift)
        );

        let original_evidence = evidence.clone();
        evidence["prepared_tenants"] = json!([]);
        sqlx::query("update control.deployment_driver_operations set response=$2 where id=$1")
            .bind(driver_operation_id)
            .bind(json!({"evidence":evidence}))
            .execute(store.pool())
            .await
            .expect("substitute receipt evidence");
        let mismatched =
            DriverReceipt::parse(&evidence, &target).expect("parse prepared-set mismatch receipt");
        assert_eq!(
            activate_fleet(
                &store,
                &operation,
                &release_id,
                run_id,
                &manifest,
                &mismatched
            )
            .await,
            Err(ReleasePersistenceError::ContractDrift)
        );
        evidence = original_evidence;
        sqlx::query("update control.deployment_driver_operations set response=$2 where id=$1")
            .bind(driver_operation_id)
            .bind(json!({"evidence":evidence}))
            .execute(store.pool())
            .await
            .expect("restore receipt evidence");

        evidence["driver_fence_token"] = json!(8);
        sqlx::query("update control.release_fleet_runs set driver_fence_token=8 where id=$1")
            .bind(run_id)
            .execute(store.pool())
            .await
            .expect("advance run fence for mismatch probe");
        sqlx::query("update control.deployment_driver_operations set response=$2 where id=$1")
            .bind(driver_operation_id)
            .bind(json!({"evidence":evidence}))
            .execute(store.pool())
            .await
            .expect("advance receipt fence for mismatch probe");
        let wrong_intent_fence =
            DriverReceipt::parse(&evidence, &target).expect("parse intent-fence mismatch receipt");
        assert_eq!(
            activate_fleet(
                &store,
                &operation,
                &release_id,
                run_id,
                &manifest,
                &wrong_intent_fence,
            )
            .await,
            Err(ReleasePersistenceError::ContractDrift)
        );
        evidence["driver_fence_token"] = json!(7);
        sqlx::query("update control.release_fleet_runs set driver_fence_token=7 where id=$1")
            .bind(run_id)
            .execute(store.pool())
            .await
            .expect("restore run fence");
        sqlx::query("update control.deployment_driver_operations set response=$2 where id=$1")
            .bind(driver_operation_id)
            .bind(json!({"evidence":evidence}))
            .execute(store.pool())
            .await
            .expect("restore receipt fence");

        sqlx::query("create function public.w6_skip_release_activation() returns trigger language plpgsql as 'begin return null; end'")
            .execute(store.pool()).await.expect("create CAS fault");
        sqlx::query("create trigger w6_skip_release_activation before update on control.application_releases for each row when (new.status='active') execute function public.w6_skip_release_activation()")
            .execute(store.pool()).await.expect("install CAS fault");
        let receipt = DriverReceipt::parse(&evidence, &target).expect("parse restored receipt");
        assert_eq!(
            activate_fleet(&store, &operation, &release_id, run_id, &manifest, &receipt).await,
            Err(ReleasePersistenceError::UnknownOutcome)
        );
        let rolled_back:(String,String,String,i64)=sqlx::query_as("select r.status,f.state,a.state,(select count(*) from control.runtime_release_slots where release_id=$1) from control.application_releases r join control.release_fleet_runs f on f.release_id=r.id join control.tenant_release_adoptions a on a.release_id=r.id where r.id=$1")
            .bind(&release_id).fetch_one(store.pool()).await.expect("read rolled back activation");
        assert_eq!(
            rolled_back,
            ("prepared".into(), "preparing".into(), "prepared".into(), 0)
        );
        sqlx::query("drop trigger w6_skip_release_activation on control.application_releases")
            .execute(store.pool())
            .await
            .expect("drop CAS trigger");
        sqlx::query("drop function public.w6_skip_release_activation()")
            .execute(store.pool())
            .await
            .expect("drop CAS function");

        let projection_source = Uuid::new_v4();
        sqlx::query("insert into control.operations(id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,state) values($1,'tenant.provision','tenant-provisioning',$2,'{}',$1,$3,'succeeded')")
            .bind(projection_source).bind(workshop_id).bind(projection_source.to_string()).execute(store.pool()).await.unwrap();
        sqlx::query("insert into control.workshop_route_projections(workshop_id,generation,projection_digest,projection,source_operation_id,source_operation_attempt,disposition) values($1,1,$2,$3,$4,2,'present')")
            .bind(workshop_id).bind(digest("projection"))
            .bind(json!({"database_id":database_id,"database_ref":database_ref,"public_hostname":public_hostname,"paperless_mode":"read_only","paperless_hostname":"docs.example.test","custom_hostnames":[{"hostname":"shop.example.test","canonical":true}]}))
            .bind(projection_source).execute(store.pool()).await.expect("seed canonical reconciliation payload");
        let prior_driver = Uuid::new_v4();
        sqlx::query("insert into control.deployment_driver_operations(id,workshop_id,action,idempotency_key,request_digest,state,response,target_key,route_generation,route_projection_digest,route_fence_token) values($1,$2,'route-project',$3,repeat('c',64),'succeeded','{}',$4,1,$5,4)")
            .bind(prior_driver).bind(workshop_id).bind(prior_driver.to_string()).bind(format!("route/{workshop_id}")).bind(digest("projection")).execute(store.pool()).await.unwrap();
        sqlx::query("update control.workshop_route_projection_state set desired_generation=1,desired_digest=$2,desired_disposition='present',applied_generation=1,applied_digest=$2,applied_disposition='present',applied_driver_operation_id=$3,applied_rendered_digest=$2,applied_fence_token=4 where workshop_id=$1")
            .bind(workshop_id).bind(digest("projection")).bind(prior_driver).execute(store.pool()).await.expect("seed current projection head");
        activate_fleet(&store, &operation, &release_id, run_id, &manifest, &receipt)
            .await
            .expect("activate exact fleet evidence");
        let queued: i64=sqlx::query_scalar("select count(*) from control.operations where kind='tenant.reconcile' and workshop_id=$1 and idempotency_key=$2")
            .bind(workshop_id).bind(format!("release-activated:{release_id}:{workshop_id}"))
            .fetch_one(store.pool()).await.expect("activation queues endpoint refresh");
        assert_eq!(queued, 1);
        let queued_payload:Value=sqlx::query_scalar("select payload from control.operations where kind='tenant.reconcile' and workshop_id=$1 and idempotency_key=$2")
            .bind(workshop_id).bind(format!("release-activated:{release_id}:{workshop_id}"))
            .fetch_one(store.pool()).await.unwrap();
        assert_eq!(queued_payload["paperless_mode"], "read_only");
        assert_eq!(queued_payload["paperless_enabled"], true);
        assert_eq!(queued_payload["paperless_hostname"], "docs.example.test");
        assert_eq!(
            queued_payload["custom_hostnames"],
            json!([{"hostname":"shop.example.test","canonical":true}])
        );
        let mut replay = store.begin().await.unwrap();
        sqlx::query("set local role control_release_worker")
            .execute(&mut *replay)
            .await
            .unwrap();
        let replayed: i32 = sqlx::query_scalar(
            "select control.enqueue_activated_release_tenant_reconciliations($1,$2,$3,$4,$5)",
        )
        .bind(operation_id)
        .bind(operation.attempt)
        .bind(&operation.leased_by)
        .bind(&release_id)
        .bind(run_id)
        .fetch_one(&mut *replay)
        .await
        .expect("restricted-role replay");
        assert_eq!(replayed, 1);
        replay.commit().await.unwrap();
        let queued_after: i64=sqlx::query_scalar("select count(*) from control.operations where kind='tenant.reconcile' and workshop_id=$1 and idempotency_key=$2")
            .bind(workshop_id).bind(format!("release-activated:{release_id}:{workshop_id}"))
            .fetch_one(store.pool()).await.unwrap();
        assert_eq!(queued_after, 1);
        let completed:(String,String,String,i64)=sqlx::query_as("select r.status,f.state,a.state,(select count(*) from control.runtime_release_slots where release_id=$1 and state='active') from control.application_releases r join control.release_fleet_runs f on f.release_id=r.id join control.tenant_release_adoptions a on a.release_id=r.id where r.id=$1")
            .bind(&release_id).fetch_one(store.pool()).await.expect("read completed activation");
        assert_eq!(
            completed,
            ("active".into(), "active".into(), "active".into(), 1)
        );
    }
}
