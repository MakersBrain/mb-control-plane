//! Durable admission and completion for recovery route-set publications.
//!
//! The persistence layer owns SQL execution and fencing. Filesystem evidence
//! parsing and generation typestate remain in the deployment driver.

use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use crate::{PersistenceError, Store};

const MIN_TTL_SECONDS: i32 = 60;
const MAX_TTL_SECONDS: i32 = 1_200;

/// Raw admission result returned by the recovery publication functions.
pub type AdmissionRow = (
    String,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    Option<i64>,
    Option<i64>,
    Option<String>,
    Option<i32>,
    Option<i64>,
    Option<String>,
    Option<String>,
    Option<Value>,
);

/// Raw read-result row returned for an existing recovery publication.
pub type PublicationResultRow = (
    String,
    Option<Uuid>,
    Option<Uuid>,
    Option<String>,
    Option<Value>,
);

/// A bounded request or persistence failure.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RecoveryPublicationError {
    /// Supplied durable authority was incomplete or outside protocol bounds.
    #[error("recovery route-set publication request is invalid")]
    InvalidRequest,
    /// A mutating database function may have committed before its response was lost.
    #[error("recovery route-set publication outcome is unknown")]
    OutcomeUnknown,
    /// PostgreSQL rejected or could not complete the workflow.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Durable control-operation lease bound into recovery admission.
#[derive(Clone, Copy)]
pub struct ControlOperation<'a> {
    /// Durable operation identifier.
    pub id: Uuid,
    /// Positive execution attempt.
    pub attempt: i32,
    /// Worker holding the operation lease.
    pub owner: &'a str,
}

/// Read or admission identity for one recovery-maintenance or restore effect.
pub enum RecoveryAdmission<'a> {
    /// Enter maintenance for one workshop under a new idempotent effect run.
    Maintenance {
        /// Durable operation lease.
        operation: ControlOperation<'a>,
        /// Target workshop.
        workshop_id: Uuid,
        /// Bounded caller idempotency key.
        idempotency_key: &'a str,
        /// Bare SHA-256 request digest.
        request_digest: &'a str,
    },
    /// Restore normal routing for an existing recovery effect run.
    Restore {
        /// Existing recovery effect-run identifier.
        effect_run_id: Uuid,
        /// Durable operation lease.
        operation: ControlOperation<'a>,
        /// Target workshop.
        workshop_id: Uuid,
    },
}

impl RecoveryAdmission<'_> {
    fn validate(&self) -> Result<(), RecoveryPublicationError> {
        let (operation, workshop_id) = match self {
            Self::Maintenance {
                operation,
                workshop_id,
                idempotency_key,
                request_digest,
            } => {
                if idempotency_key.is_empty()
                    || idempotency_key.len() > 180
                    || !bare_sha256(request_digest)
                {
                    return Err(RecoveryPublicationError::InvalidRequest);
                }
                (operation, workshop_id)
            }
            Self::Restore {
                effect_run_id,
                operation,
                workshop_id,
            } => {
                if effect_run_id.is_nil() {
                    return Err(RecoveryPublicationError::InvalidRequest);
                }
                (operation, workshop_id)
            }
        };
        if operation.id.is_nil()
            || operation.attempt <= 0
            || operation.owner.trim().is_empty()
            || workshop_id.is_nil()
        {
            return Err(RecoveryPublicationError::InvalidRequest);
        }
        Ok(())
    }
}

/// Additional fenced authority required when admission may acquire a writer.
#[derive(Clone, Copy)]
pub struct AdmissionAuthority {
    /// Driver instance acquiring publication authority.
    pub instance_owner: Uuid,
    /// Unforgeable token for this execution attempt.
    pub execution_token: Uuid,
    /// Global fleet lease token.
    pub global_lease_token: Uuid,
    /// Target route lease token.
    pub route_lease_token: Uuid,
    /// Bounded lease duration.
    pub ttl_seconds: i32,
}

impl AdmissionAuthority {
    fn validate(self) -> Result<(), RecoveryPublicationError> {
        if self.instance_owner.is_nil()
            || self.execution_token.is_nil()
            || self.global_lease_token.is_nil()
            || self.route_lease_token.is_nil()
            || !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&self.ttl_seconds)
        {
            return Err(RecoveryPublicationError::InvalidRequest);
        }
        Ok(())
    }
}

/// Reads prior admission without acquiring new recovery publication authority.
pub async fn read_admission(
    store: &Store,
    request: &RecoveryAdmission<'_>,
) -> Result<AdmissionRow, RecoveryPublicationError> {
    request.validate()?;
    let row =
        match request {
            RecoveryAdmission::Maintenance {
                operation,
                workshop_id,
                idempotency_key,
                request_digest,
            } => sqlx::query_as(
                "select outcome,publication_id,effect_run_id,target_workshop_id,global_fence_token,
                target_route_fence_token,selector,snapshot_count,target_generation,
                target_projection_digest,target_disposition,stored_response
               from control.read_route_set_recovery_maintenance_admission(
                 $1,$2,$3,$4,$5,$6)",
            )
            .bind(workshop_id)
            .bind(operation.id)
            .bind(operation.attempt)
            .bind(operation.owner)
            .bind(idempotency_key)
            .bind(request_digest)
            .fetch_one(store.pool())
            .await,
            RecoveryAdmission::Restore {
                effect_run_id,
                operation,
                workshop_id,
            } => sqlx::query_as(
                "select outcome,publication_id,effect_run_id,target_workshop_id,global_fence_token,
                target_route_fence_token,selector,snapshot_count,target_generation,
                target_projection_digest,target_disposition,stored_response
               from control.read_route_set_recovery_restore_admission(
                 $1,$2,$3,$4,$5)",
            )
            .bind(effect_run_id)
            .bind(workshop_id)
            .bind(operation.id)
            .bind(operation.attempt)
            .bind(operation.owner)
            .fetch_one(store.pool())
            .await,
        };
    row.map_err(PersistenceError::from).map_err(Into::into)
}

/// Attempts to acquire recovery publication authority.
pub async fn admit(
    store: &Store,
    request: &RecoveryAdmission<'_>,
    authority: AdmissionAuthority,
) -> Result<AdmissionRow, RecoveryPublicationError> {
    request.validate()?;
    authority.validate()?;
    let row =
        match request {
            RecoveryAdmission::Maintenance {
                operation,
                workshop_id,
                idempotency_key,
                request_digest,
            } => sqlx::query_as(
                "select outcome,publication_id,effect_run_id,target_workshop_id,global_fence_token,
                target_route_fence_token,selector,snapshot_count,target_generation,
                target_projection_digest,target_disposition,stored_response
               from control.admit_route_set_recovery_maintenance(
                 $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
            )
            .bind(operation.id)
            .bind(operation.attempt)
            .bind(operation.owner)
            .bind(workshop_id)
            .bind("restore")
            .bind(idempotency_key)
            .bind(request_digest)
            .bind(authority.instance_owner)
            .bind(authority.execution_token)
            .bind(authority.global_lease_token)
            .bind(authority.route_lease_token)
            .bind(authority.ttl_seconds)
            .fetch_one(store.pool())
            .await,
            RecoveryAdmission::Restore {
                effect_run_id,
                operation,
                workshop_id,
            } => sqlx::query_as(
                "select outcome,publication_id,effect_run_id,target_workshop_id,global_fence_token,
                target_route_fence_token,selector,snapshot_count,target_generation,
                target_projection_digest,target_disposition,stored_response
               from control.admit_route_set_recovery_restore(
                 $1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            )
            .bind(effect_run_id)
            .bind(workshop_id)
            .bind(operation.id)
            .bind(operation.attempt)
            .bind(operation.owner)
            .bind(authority.instance_owner)
            .bind(authority.execution_token)
            .bind(authority.global_lease_token)
            .bind(authority.route_lease_token)
            .bind(authority.ttl_seconds)
            .fetch_one(store.pool())
            .await,
        };
    row.map_err(mutation_error)
}

/// Identity required to read an existing recovery publication result.
pub struct ResultIdentity {
    /// Durable publication identifier.
    pub publication_id: Uuid,
    /// Owning recovery effect-run identifier.
    pub effect_run_id: Uuid,
    /// Control operation that admitted the publication.
    pub control_operation_id: Uuid,
}

/// Reads the exact durable result for a recovery publication.
pub async fn read_result(
    store: &Store,
    identity: &ResultIdentity,
) -> Result<PublicationResultRow, RecoveryPublicationError> {
    if identity.publication_id.is_nil()
        || identity.effect_run_id.is_nil()
        || identity.control_operation_id.is_nil()
    {
        return Err(RecoveryPublicationError::InvalidRequest);
    }
    sqlx::query_as(
        "select outcome,publication_id,effect_run_id,publication_kind,response
           from control.read_route_set_recovery_publication_result($1,$2,$3)",
    )
    .bind(identity.publication_id)
    .bind(identity.effect_run_id)
    .bind(identity.control_operation_id)
    .fetch_one(store.pool())
    .await
    .map_err(PersistenceError::from)
    .map_err(Into::into)
}

/// Complete fenced authority for finalizing one recovery publication.
pub struct FinishAuthority {
    /// Durable publication identifier.
    pub publication_id: Uuid,
    /// Driver instance holding publication authority.
    pub instance_owner: Uuid,
    /// Unforgeable execution token.
    pub execution_token: Uuid,
    /// Global fleet lease token.
    pub global_lease_token: Uuid,
    /// Target route lease token.
    pub route_lease_token: Uuid,
    /// Positive global fencing token.
    pub global_fence_token: i64,
    /// Positive target-route fencing token.
    pub target_route_fence_token: i64,
}

/// Finishes an exact recovery publication and returns its durable response.
pub async fn finish(
    store: &Store,
    authority: &FinishAuthority,
) -> Result<(String, Option<Value>), RecoveryPublicationError> {
    if authority.publication_id.is_nil()
        || authority.instance_owner.is_nil()
        || authority.execution_token.is_nil()
        || authority.global_lease_token.is_nil()
        || authority.route_lease_token.is_nil()
        || authority.global_fence_token <= 0
        || authority.target_route_fence_token <= 0
    {
        return Err(RecoveryPublicationError::InvalidRequest);
    }
    sqlx::query_as(
        "select outcome,response from control.finish_route_set_recovery_publication(
           $1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(authority.publication_id)
    .bind(authority.instance_owner)
    .bind(authority.execution_token)
    .bind(authority.global_lease_token)
    .bind(authority.route_lease_token)
    .bind(authority.global_fence_token)
    .bind(authority.target_route_fence_token)
    .fetch_one(store.pool())
    .await
    .map_err(mutation_error)
}

fn bare_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn mutation_error(error: sqlx::Error) -> RecoveryPublicationError {
    match error {
        sqlx::Error::Database(_) | sqlx::Error::RowNotFound => {
            RecoveryPublicationError::Persistence(PersistenceError::from(error))
        }
        _ => RecoveryPublicationError::OutcomeUnknown,
    }
}

#[cfg(test)]
mod tests {
    use super::{ControlOperation, RecoveryAdmission, RecoveryPublicationError, mutation_error};
    use uuid::Uuid;

    #[test]
    fn maintenance_admission_validates_digest_and_idempotency_before_sql() {
        let operation = ControlOperation {
            id: Uuid::new_v4(),
            attempt: 1,
            owner: "worker-1",
        };
        let workshop_id = Uuid::new_v4();
        let valid = RecoveryAdmission::Maintenance {
            operation,
            workshop_id,
            idempotency_key: "recovery-1",
            request_digest: &"a".repeat(64),
        };
        assert_eq!(valid.validate(), Ok(()));
        let invalid = RecoveryAdmission::Maintenance {
            operation,
            workshop_id,
            idempotency_key: "recovery-1",
            request_digest: "sha256:not-bare",
        };
        assert_eq!(
            invalid.validate(),
            Err(RecoveryPublicationError::InvalidRequest)
        );
    }

    #[test]
    fn restore_admission_requires_the_existing_effect_run() {
        let invalid = RecoveryAdmission::Restore {
            effect_run_id: Uuid::nil(),
            operation: ControlOperation {
                id: Uuid::new_v4(),
                attempt: 1,
                owner: "worker-1",
            },
            workshop_id: Uuid::new_v4(),
        };
        assert_eq!(
            invalid.validate(),
            Err(RecoveryPublicationError::InvalidRequest)
        );
    }

    #[test]
    fn lost_mutation_response_is_classified_as_unknown_outcome() {
        assert_eq!(
            mutation_error(sqlx::Error::PoolClosed),
            RecoveryPublicationError::OutcomeUnknown
        );
    }
}
