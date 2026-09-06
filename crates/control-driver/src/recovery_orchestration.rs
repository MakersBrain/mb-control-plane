//! Opaque authority for tenant-bound route recovery and maintenance.

use async_trait::async_trait;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Composite tenant and database identity required by recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryIdentity {
    /// Workshop that owns the route and database.
    pub workshop_id: Uuid,
    /// Physical database bound to the workshop.
    pub database_id: Uuid,
}

/// Proposed recovery identity and digest, validated by durable authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryIntent {
    /// Composite workshop/database identity.
    pub identity: RecoveryIdentity,
    /// Lowercase SHA-256 of the exact route bytes recorded durably.
    pub route_digest: String,
}

/// Opaque route projection authenticated against durable recovery metadata.
pub struct VerifiedRecoveryProjection {
    identity: RecoveryIdentity,
    bytes: Box<[u8]>,
}

impl VerifiedRecoveryProjection {
    /// Authenticates bounded route bytes against a durable request.
    ///
    /// # Errors
    ///
    /// Rejects empty/oversized bytes and digest mismatches.
    fn authenticate(request: &RecoveryRequest, bytes: Vec<u8>) -> Result<Self, RecoveryError> {
        if bytes.is_empty() || bytes.len() > 1024 * 1024 {
            return Err(RecoveryError::InvalidProjection);
        }
        let digest = format!("{:x}", Sha256::digest(&bytes));
        if digest != request.route_digest {
            return Err(RecoveryError::ProjectionMismatch);
        }
        Ok(Self {
            identity: request.identity,
            bytes: bytes.into_boxed_slice(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecoveryRequest {
    identity: RecoveryIdentity,
    route_digest: String,
}

/// Opaque proof that durable maintenance admission succeeded.
#[derive(Debug)]
pub struct MaintenanceSession {
    identity: RecoveryIdentity,
    lease_id: Uuid,
}

/// Recovery admission containing opaque maintenance and projection authority.
pub struct AdmittedRecovery {
    session: MaintenanceSession,
    request: RecoveryRequest,
}

/// Opaque proof that route restoration finished before maintenance exit.
pub struct RestoredMaintenance {
    session: MaintenanceSession,
}

/// Bounded recovery failure without projection bytes or credentials.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RecoveryError {
    /// Durable authority rejected the composite identity or lease.
    #[error("recovery authority is unavailable")]
    Unauthorized,
    /// Projection bytes violated the bounded route contract.
    #[error("recovery projection is invalid")]
    InvalidProjection,
    /// Projection bytes do not match the durable digest.
    #[error("recovery projection does not match durable evidence")]
    ProjectionMismatch,
    /// The external route effect failed.
    #[error("recovery route effect failed")]
    Effect,
}

/// Durable recovery authority; no SQL executor or raw pool crosses this boundary.
#[async_trait]
pub trait RecoveryAuthority {
    /// Validates composite ownership and enters maintenance atomically.
    async fn enter(&mut self, intent: &RecoveryIntent) -> Result<Uuid, RecoveryError>;
    /// Records successful route restoration under the exact maintenance lease.
    async fn finish_restore(
        &mut self,
        identity: RecoveryIdentity,
        lease_id: Uuid,
    ) -> Result<(), RecoveryError>;
    /// Exits only a previously finalized maintenance session.
    async fn exit(
        &mut self,
        identity: RecoveryIdentity,
        lease_id: Uuid,
    ) -> Result<(), RecoveryError>;
}

/// External route writer that can consume only authenticated projection evidence.
#[async_trait]
pub trait RecoveryRouteEffect {
    /// Restores the exact bytes hidden in `projection`.
    async fn restore(
        &mut self,
        identity: RecoveryIdentity,
        bytes: &[u8],
    ) -> Result<(), RecoveryError>;
}

/// Enters maintenance after durable composite-identity validation.
///
/// # Errors
///
/// Returns [`RecoveryError::Unauthorized`] or a classified durable error.
pub async fn enter_maintenance<A: RecoveryAuthority + Send>(
    authority: &mut A,
    intent: RecoveryIntent,
) -> Result<AdmittedRecovery, RecoveryError> {
    let lease_id = authority.enter(&intent).await?;
    Ok(AdmittedRecovery {
        session: MaintenanceSession {
            identity: intent.identity,
            lease_id,
        },
        request: RecoveryRequest {
            identity: intent.identity,
            route_digest: intent.route_digest,
        },
    })
}

/// Authenticates bounded route bytes against a durably admitted recovery.
///
/// # Errors
///
/// Rejects invalid bytes and any digest substitution.
pub fn authenticate_projection(
    admitted: &AdmittedRecovery,
    bytes: Vec<u8>,
) -> Result<VerifiedRecoveryProjection, RecoveryError> {
    VerifiedRecoveryProjection::authenticate(&admitted.request, bytes)
}

/// Restores the authenticated route and durably finalizes it.
///
/// # Errors
///
/// Stops before durable finalization if the route effect fails.
pub async fn restore_route<A, E>(
    authority: &mut A,
    effect: &mut E,
    admitted: AdmittedRecovery,
    projection: VerifiedRecoveryProjection,
) -> Result<RestoredMaintenance, (MaintenanceSession, RecoveryError)>
where
    A: RecoveryAuthority + Send,
    E: RecoveryRouteEffect + Send,
{
    let session = admitted.session;
    if session.identity != projection.identity {
        return Err((session, RecoveryError::Unauthorized));
    }
    if let Err(error) = effect.restore(session.identity, &projection.bytes).await {
        return Err((session, error));
    }
    if let Err(error) = authority
        .finish_restore(session.identity, session.lease_id)
        .await
    {
        return Err((session, error));
    }
    Ok(RestoredMaintenance { session })
}

/// Exits maintenance only after route restoration was durably finalized.
///
/// # Errors
///
/// Returns a classified durable authorization error.
pub async fn exit_maintenance<A: RecoveryAuthority + Send>(
    authority: &mut A,
    restored: RestoredMaintenance,
) -> Result<(), RecoveryError> {
    authority
        .exit(restored.session.identity, restored.session.lease_id)
        .await
}

/// ```compile_fail
/// use control_driver::recovery_orchestration::{MaintenanceSession, RecoveryIdentity};
/// # use uuid::Uuid;
/// let _forged = MaintenanceSession {
///     identity: RecoveryIdentity { workshop_id: Uuid::nil(), database_id: Uuid::nil() },
///     lease_id: Uuid::nil(),
/// };
/// ```
pub struct MaintenanceAuthorityCannotBeForged;

#[cfg(test)]
mod tests {
    use super::*;

    struct Recording(Vec<&'static str>);
    #[async_trait]
    impl RecoveryAuthority for Recording {
        async fn enter(&mut self, _: &RecoveryIntent) -> Result<Uuid, RecoveryError> {
            self.0.push("enter");
            Ok(Uuid::nil())
        }
        async fn finish_restore(
            &mut self,
            _: RecoveryIdentity,
            _: Uuid,
        ) -> Result<(), RecoveryError> {
            self.0.push("finish");
            Ok(())
        }
        async fn exit(&mut self, _: RecoveryIdentity, _: Uuid) -> Result<(), RecoveryError> {
            self.0.push("exit");
            Ok(())
        }
    }
    #[async_trait]
    impl RecoveryRouteEffect for Recording {
        async fn restore(&mut self, _: RecoveryIdentity, _: &[u8]) -> Result<(), RecoveryError> {
            self.0.push("restore");
            Ok(())
        }
    }

    #[tokio::test]
    async fn exit_requires_effect_then_durable_finalization() {
        let bytes = b"route".to_vec();
        let intent = RecoveryIntent {
            identity: RecoveryIdentity {
                workshop_id: Uuid::new_v4(),
                database_id: Uuid::new_v4(),
            },
            route_digest: format!("{:x}", Sha256::digest(&bytes)),
        };
        let mut authority = Recording(Vec::new());
        let mut effect = Recording(Vec::new());
        let admitted = enter_maintenance(&mut authority, intent).await.unwrap();
        let projection = authenticate_projection(&admitted, bytes).unwrap();
        let restored = restore_route(&mut authority, &mut effect, admitted, projection)
            .await
            .unwrap();
        exit_maintenance(&mut authority, restored).await.unwrap();
        assert_eq!(authority.0, ["enter", "finish", "exit"]);
        assert_eq!(effect.0, ["restore"]);
    }
}
