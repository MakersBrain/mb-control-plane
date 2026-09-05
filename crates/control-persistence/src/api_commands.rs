//! Idempotent API command admission and completion capabilities.

use async_trait::async_trait;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Postgres, Transaction};
use thiserror::Error;
use uuid::Uuid;

use crate::{PersistenceError, WorkshopTransaction};

/// A command admission request bound to its actor and semantic payload.
pub struct NewCommand<'a> {
    /// Authenticated actor admitting the command.
    pub actor_user_id: Uuid,
    /// Stable resource scope for idempotency.
    pub scope: &'a str,
    /// Stable command kind for idempotency.
    pub command_kind: &'a str,
    /// Caller-provided bounded idempotency key.
    pub idempotency_key: &'a str,
    /// Semantic request used to reject key reuse with different content.
    pub semantic_request: &'a Value,
    /// Optional optimistic-concurrency version.
    pub expected_version: Option<i64>,
}

/// Durable command-admission result.
#[derive(Debug, PartialEq)]
pub enum CommandAdmission {
    /// This invocation admitted a new command.
    New {
        /// Stable durable command identifier.
        command_id: Uuid,
    },
    /// A completed command was replayed.
    Replay {
        /// Stable durable command identifier.
        command_id: Uuid,
        /// Operation created by the original invocation, when any.
        operation_id: Option<Uuid>,
        /// Exact stored HTTP response status.
        response_status: u16,
        /// Exact stored response body, when any.
        response_body: Option<Value>,
        /// Opaque stored result reference, when any.
        result_ref: Option<String>,
    },
    /// The matching command is still executing.
    InProgress {
        /// Stable durable command identifier.
        command_id: Uuid,
        /// Operation already created for the command, when any.
        operation_id: Option<Uuid>,
    },
}

/// Failure to admit or complete an API command.
#[derive(Debug, Error)]
pub enum CommandError {
    /// The key is empty, oversized, or unsafe for an HTTP header.
    #[error("idempotency key is invalid")]
    InvalidIdempotencyKey,
    /// The key was reused with different semantic content.
    #[error("idempotency key was already used for another semantic request")]
    PayloadMismatch,
    /// The semantic JSON value could not be canonicalized.
    #[error("command request canonicalization failed")]
    Canonicalization,
    /// The bounded persistence request failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Returns the RFC 8785 digest used for command identity.
pub fn request_digest(request: &Value) -> Result<[u8; 32], CommandError> {
    let canonical = serde_jcs::to_vec(request).map_err(|_| CommandError::Canonicalization)?;
    Ok(Sha256::digest(&canonical).into())
}

/// Looks up a previously admitted command without inserting or locking it.
///
/// This supports application workflows that must replay a completed response
/// before performing a safe but externally observable preflight read.
pub async fn existing_command(
    transaction: &mut WorkshopTransaction<'_>,
    command: NewCommand<'_>,
) -> Result<Option<CommandAdmission>, CommandError> {
    if !valid_idempotency_key(command.idempotency_key) {
        return Err(CommandError::InvalidIdempotencyKey);
    }
    let digest = request_digest(command.semantic_request)?;
    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            Vec<u8>,
            Option<i64>,
            String,
            Option<Uuid>,
            Option<i32>,
            Option<Value>,
            Option<String>,
        ),
    >(
        "select id,request_digest,expected_version,state,operation_id,
                response_status,response_body,result_ref
           from control.commands
          where actor_user_id=$1 and scope=$2 and command_kind=$3 and idempotency_key=$4",
    )
    .bind(command.actor_user_id)
    .bind(command.scope)
    .bind(command.command_kind)
    .bind(command.idempotency_key)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(PersistenceError::from)?;
    let Some(row) = row else {
        return Ok(None);
    };
    if row.1.as_slice() != digest || row.2 != command.expected_version {
        return Err(CommandError::PayloadMismatch);
    }
    if row.3 == "completed" {
        return Ok(Some(CommandAdmission::Replay {
            command_id: row.0,
            operation_id: row.4,
            response_status: u16::try_from(row.5.unwrap_or(500)).unwrap_or(500),
            response_body: row.6,
            result_ref: row.7,
        }));
    }
    Ok(Some(CommandAdmission::InProgress {
        command_id: row.0,
        operation_id: row.4,
    }))
}

async fn admit_command_on_connection(
    tx: &mut PgConnection,
    command: NewCommand<'_>,
) -> Result<CommandAdmission, CommandError> {
    if !valid_idempotency_key(command.idempotency_key) {
        return Err(CommandError::InvalidIdempotencyKey);
    }
    let id = Uuid::new_v4();
    let digest = request_digest(command.semantic_request)?;
    let inserted = sqlx::query(
        "insert into control.commands(
           id,actor_user_id,scope,command_kind,idempotency_key,request_digest,expected_version
         ) values($1,$2,$3,$4,$5,$6,$7)
         on conflict(actor_user_id,scope,command_kind,idempotency_key) do nothing",
    )
    .bind(id)
    .bind(command.actor_user_id)
    .bind(command.scope)
    .bind(command.command_kind)
    .bind(command.idempotency_key)
    .bind(digest.as_slice())
    .bind(command.expected_version)
    .execute(&mut *tx)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected()
        == 1;

    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            Vec<u8>,
            Option<i64>,
            String,
            Option<Uuid>,
            Option<i32>,
            Option<Value>,
            Option<String>,
        ),
    >(
        "select id,request_digest,expected_version,state,operation_id,
           response_status,response_body,result_ref
         from control.commands
         where actor_user_id=$1 and scope=$2 and command_kind=$3 and idempotency_key=$4
         for update",
    )
    .bind(command.actor_user_id)
    .bind(command.scope)
    .bind(command.command_kind)
    .bind(command.idempotency_key)
    .fetch_one(&mut *tx)
    .await
    .map_err(PersistenceError::from)?;

    if row.1.as_slice() != digest || row.2 != command.expected_version {
        return Err(CommandError::PayloadMismatch);
    }
    if inserted {
        return Ok(CommandAdmission::New { command_id: row.0 });
    }
    if row.3 == "completed" {
        return Ok(CommandAdmission::Replay {
            command_id: row.0,
            operation_id: row.4,
            response_status: u16::try_from(row.5.unwrap_or(500)).unwrap_or(500),
            response_body: row.6,
            result_ref: row.7,
        });
    }
    Ok(CommandAdmission::InProgress {
        command_id: row.0,
        operation_id: row.4,
    })
}

/// Persisted response attached to a successfully completed command.
pub struct CommandResult<'a> {
    /// Durable operation created for the command, when any.
    pub operation_id: Option<Uuid>,
    /// Exact HTTP response status replayed to the caller.
    pub response_status: u16,
    /// Optional JSON response body replayed to the caller.
    pub response_body: Option<&'a Value>,
    /// Optional opaque result reference.
    pub result_ref: Option<&'a str>,
}

async fn complete_command_on_connection(
    tx: &mut PgConnection,
    command_id: Uuid,
    result: CommandResult<'_>,
) -> Result<(), CommandError> {
    let changed = sqlx::query(
        "update control.commands set state='completed',operation_id=$2,response_status=$3,
           response_body=$4,result_ref=$5,completed_at=now()
         where id=$1 and state='admitted'",
    )
    .bind(command_id)
    .bind(result.operation_id)
    .bind(i32::from(result.response_status))
    .bind(result.response_body)
    .bind(result.result_ref)
    .execute(&mut *tx)
    .await
    .map_err(PersistenceError::from)?
    .rows_affected();
    if changed != 1 {
        return Err(CommandError::Persistence(PersistenceError::NotFound));
    }
    Ok(())
}

mod sealed {
    pub trait Sealed {}

    impl Sealed for sqlx::Transaction<'_, sqlx::Postgres> {}
    impl Sealed for crate::WorkshopTransaction<'_> {}
}

/// A transaction authorized to admit and complete replayable API commands.
///
/// The sealed capability keeps SQLx executor types out of application method
/// signatures while allowing both platform and workshop transactions to retain
/// their existing atomic workflow boundaries.
#[async_trait]
pub trait CommandTransaction: sealed::Sealed + Send {
    /// Atomically admits or replays one idempotent command.
    async fn admit_command(
        &mut self,
        command: NewCommand<'_>,
    ) -> Result<CommandAdmission, CommandError>;

    /// Completes an admitted command with its replayable result.
    async fn complete_command(
        &mut self,
        command_id: Uuid,
        result: CommandResult<'_>,
    ) -> Result<(), CommandError>;
}

#[async_trait]
impl CommandTransaction for Transaction<'_, Postgres> {
    async fn admit_command(
        &mut self,
        command: NewCommand<'_>,
    ) -> Result<CommandAdmission, CommandError> {
        admit_command_on_connection(self, command).await
    }

    async fn complete_command(
        &mut self,
        command_id: Uuid,
        result: CommandResult<'_>,
    ) -> Result<(), CommandError> {
        complete_command_on_connection(self, command_id, result).await
    }
}

#[async_trait]
impl CommandTransaction for WorkshopTransaction<'_> {
    async fn admit_command(
        &mut self,
        command: NewCommand<'_>,
    ) -> Result<CommandAdmission, CommandError> {
        admit_command_on_connection(self, command).await
    }

    async fn complete_command(
        &mut self,
        command_id: Uuid,
        result: CommandResult<'_>,
    ) -> Result<(), CommandError> {
        complete_command_on_connection(self, command_id, result).await
    }
}

fn valid_idempotency_key(value: &str) -> bool {
    (1..=255).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn semantic_digest_is_stable_across_object_key_order() {
        let left: Value =
            serde_json::from_str(r#"{"role":"artisan","email":"a@example.test"}"#).unwrap();
        let right: Value =
            serde_json::from_str(r#"{"email":"a@example.test","role":"artisan"}"#).unwrap();
        assert_eq!(
            request_digest(&left).unwrap(),
            request_digest(&right).unwrap()
        );
        assert_ne!(
            request_digest(&left).unwrap(),
            request_digest(&json!({"email":"b@example.test","role":"artisan"})).unwrap()
        );
    }

    #[test]
    fn idempotency_keys_are_bounded_and_header_safe() {
        assert!(valid_idempotency_key(
            "invite:550e8400-e29b-41d4-a716-446655440000"
        ));
        assert!(!valid_idempotency_key(""));
        assert!(!valid_idempotency_key("contains a space"));
        assert!(!valid_idempotency_key(&"x".repeat(256)));
    }

    #[test]
    fn digest_uses_rfc_8785_number_and_utf16_key_canonicalization() {
        let value: Value = serde_json::from_str(
            r#"{"\r":3.333333333333333e29,"1":333333333.33333329,"€":1e30,"😀":4.50,"ö":2e-3}"#,
        )
        .unwrap();
        let canonical = serde_jcs::to_string(&value).unwrap();
        assert_eq!(
            canonical,
            r#"{"\r":3.333333333333333e+29,"1":333333333.3333333,"ö":0.002,"€":1e+30,"😀":4.5}"#
        );
        let expected: [u8; 32] = Sha256::digest(canonical).into();
        assert_eq!(request_digest(&value).unwrap(), expected);
    }
}
