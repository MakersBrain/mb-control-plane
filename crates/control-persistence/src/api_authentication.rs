//! Durable identity lookup used after bearer-token verification.
//!
//! The application layer receives this named capability instead of a pool or
//! SQL executor. Raw authentication SQL and disabled-identity semantics stay
//! inside the persistence boundary.

use uuid::Uuid;

use crate::{PersistenceError, Store};

/// Durable identity details for one exact issuer and subject pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedIdentity {
    /// Stable control-plane user identifier.
    pub user_id: Uuid,
    /// Current normalized user email.
    pub email: String,
}

/// Named persistence capability for bearer authentication.
#[derive(Clone)]
pub struct AuthenticationStore {
    store: Store,
}

impl AuthenticationStore {
    /// Creates an authentication capability from the application store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Looks up an enabled identity by its exact issuer and subject.
    ///
    /// Disabled users and disabled external identities deliberately project as
    /// absent so callers cannot distinguish account state from an unknown
    /// credential. Database failures are returned as bounded persistence
    /// errors.
    pub async fn enabled_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<AuthenticatedIdentity>, PersistenceError> {
        let row = sqlx::query_as::<
            _,
            (
                Uuid,
                String,
                Option<time::OffsetDateTime>,
                Option<time::OffsetDateTime>,
            ),
        >(
            "select u.id,u.email,u.disabled_at,i.disabled_at
             from control.external_identities i join control.users u on u.id=i.user_id
             where i.issuer=$1 and i.subject=$2",
        )
        .bind(issuer)
        .bind(subject)
        .fetch_optional(self.store.pool())
        .await
        .map_err(PersistenceError::from)?;

        Ok(
            row.and_then(|(user_id, email, user_disabled, identity_disabled)| {
                (user_disabled.is_none() && identity_disabled.is_none())
                    .then_some(AuthenticatedIdentity { user_id, email })
            }),
        )
    }
}
