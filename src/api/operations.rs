use super::*;

use control_api::contracts::OperationResponse;
use control_api::operations::{OperationError, OperationState};

fn operation_state(state: &AppState) -> OperationState {
    OperationState::new(
        control_persistence::api_operations::OperationPersistence::new(state.store.clone()),
        control_persistence::api_authentication::CurrentIdentityStore::new(state.store.clone()),
    )
}

fn operation_error(error: OperationError) -> ApiError {
    match error {
        OperationError::NotFound => ApiError::NotFound,
        OperationError::Forbidden => ApiError::Forbidden,
        OperationError::Conflict => {
            ApiError::Conflict("only dead-letter operations can be retried")
        }
        OperationError::ContractDrift => {
            ApiError::Internal(anyhow::anyhow!("operation persistence contract drift"))
        }
        OperationError::Timestamp(error) => ApiError::Internal(error.into()),
        OperationError::Persistence(error) => ApiError::from(error),
        OperationError::Command(error) => command_error(error),
    }
}

pub(super) async fn operation(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(operation_id): Path<Uuid>,
) -> ApiResult<Json<OperationResponse>> {
    let bootstrap_eligible = state.operator_emails.contains(&principal.email);
    control_api::operations::operation(
        &operation_state(&state),
        &principal,
        operation_id,
        bootstrap_eligible,
    )
    .await
    .map(Json)
    .map_err(operation_error)
}

pub(super) async fn retry_operation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(principal): Extension<Principal>,
    Path(operation_id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let idempotency_key = idempotency(&headers)?;
    let bootstrap_eligible = state.operator_emails.contains(&principal.email);
    let outcome = control_api::operations::retry_operation(
        &operation_state(&state),
        &principal,
        operation_id,
        bootstrap_eligible,
        idempotency_key,
        Uuid::new_v4(),
    )
    .await
    .map_err(operation_error)?;
    Ok((StatusCode::ACCEPTED, Json(outcome.body)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_and_contract_drift_map_to_bounded_internal_errors() {
        let timestamp = operation_error(OperationError::Timestamp(
            control_api::timestamp::TimestampError,
        ))
        .into_response();
        assert_eq!(timestamp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let drift = operation_error(OperationError::ContractDrift).into_response();
        assert_eq!(drift.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
