//! Durable operation-detail visibility and projection.

use control_domain::WorkshopRole;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PersistenceError, Store};

/// Named persistence capability for authenticated operation-detail reads.
#[derive(Clone)]
pub struct OperationPersistence {
    store: Store,
}

/// Scope discovered before any platform-authority bootstrap is attempted.
#[derive(Clone, Copy)]
pub struct OperationScope {
    /// Owning workshop, or `None` for a platform-scoped operation.
    pub workshop_id: Option<Uuid>,
}

/// Complete durable operation detail after visibility has been revalidated.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OperationDetailRow {
    /// Operation identifier.
    pub id: Uuid,
    /// Durable operation kind.
    pub kind: String,
    /// Durable operation state.
    pub state: String,
    /// Optional workshop scope.
    pub workshop_id: Option<Uuid>,
    /// Current attempt number.
    pub attempt: i32,
    /// Maximum attempt count.
    pub max_attempts: i32,
    /// Bounded failure class.
    pub failure_class: Option<String>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Completion timestamp.
    pub finished_at: Option<OffsetDateTime>,
    /// Durable progress percentage.
    pub progress_percent: i16,
    /// Bounded progress phase.
    pub progress_phase: Option<String>,
    /// Bounded progress message.
    pub progress_message: Option<String>,
    /// Last progress update timestamp.
    pub progress_updated_at: Option<OffsetDateTime>,
    /// Requesting user, required for platform-scoped operation visibility.
    pub requested_by: Option<Uuid>,
}

/// Closed failures from operation-detail persistence.
#[derive(Debug, thiserror::Error)]
pub enum OperationWorkflowError {
    /// The operation is absent or not visible to the authenticated principal.
    #[error("operation was not found")]
    NotFound,
    /// Durable operation or membership data violates its closed contract.
    #[error("operation persistence contract drift")]
    ContractDrift,
    /// PostgreSQL failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

impl OperationPersistence {
    /// Constructs the capability from the platform store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Discovers whether an existing operation is workshop- or platform-scoped.
    pub async fn scope(
        &self,
        operation_id: Uuid,
    ) -> Result<OperationScope, OperationWorkflowError> {
        sqlx::query_scalar("select workshop_id from control.operations where id=$1")
            .bind(operation_id)
            .fetch_optional(self.store.pool())
            .await
            .map_err(PersistenceError::from)?
            .map(|workshop_id| OperationScope { workshop_id })
            .ok_or(OperationWorkflowError::NotFound)
    }

    /// Re-reads one operation and validates its current durable visibility in
    /// the same transaction as the returned projection.
    pub async fn operation(
        &self,
        operation_id: Uuid,
        principal_id: Uuid,
        operator_observed: bool,
    ) -> Result<OperationDetailRow, OperationWorkflowError> {
        let mut transaction = self.store.begin().await?;
        let row = sqlx::query_as::<_, OperationDetailRow>(
            "select id,kind,state,workshop_id,attempt,max_attempts,failure_class,
               created_at,finished_at,progress_percent,progress_phase,progress_message,
               progress_updated_at,requested_by
             from control.operations where id=$1 for share",
        )
        .bind(operation_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?
        .ok_or(OperationWorkflowError::NotFound)?;

        if let Some(workshop_id) = row.workshop_id {
            let current_operator = if operator_observed {
                sqlx::query_scalar::<_, String>(
                    "select role from control.platform_role_assignments
                     where user_id=$1 and revoked_at is null order by role limit 1 for share",
                )
                .bind(principal_id)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(PersistenceError::from)?
                .is_some()
            } else {
                false
            };
            if !current_operator {
                let role = sqlx::query_scalar::<_, String>(
                    "select role from control.memberships
                     where workshop_id=$1 and user_id=$2 and status='active' for share",
                )
                .bind(workshop_id)
                .bind(principal_id)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(PersistenceError::from)?
                .ok_or(OperationWorkflowError::NotFound)?;
                role.parse::<WorkshopRole>()
                    .map_err(|_| OperationWorkflowError::ContractDrift)?;
            }
        } else {
            match row.requested_by {
                Some(requested_by) if requested_by == principal_id => {}
                Some(_) => return Err(OperationWorkflowError::NotFound),
                None => return Err(OperationWorkflowError::ContractDrift),
            }
        }

        transaction.commit().await.map_err(PersistenceError::from)?;
        Ok(row)
    }
}
