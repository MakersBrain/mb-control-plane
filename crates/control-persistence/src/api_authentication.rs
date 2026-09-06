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

/// Durable current-identity projection and one-way platform bootstrap.
#[derive(Clone)]
pub struct CurrentIdentityStore {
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

impl CurrentIdentityStore {
    /// Creates the current-identity capability from the application store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Returns current platform roles, performing the one-time configured
    /// administrator bootstrap when this identity is eligible.
    pub async fn platform_roles(
        &self,
        user_id: Uuid,
        bootstrap_eligible: bool,
    ) -> Result<Vec<String>, PersistenceError> {
        let roles = sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments
              where user_id=$1 and revoked_at is null order by role",
        )
        .bind(user_id)
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)?;
        if !roles.is_empty() || !bootstrap_eligible {
            return Ok(roles);
        }

        let mut transaction = self.store.begin().await?;
        let bootstrapped = sqlx::query_scalar::<_, bool>(
            "select initial_admin_bootstrapped
               from control.platform_authority_state where singleton for update",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
        if !bootstrapped {
            sqlx::query(
                "insert into control.platform_role_assignments(
                   id,user_id,role,granted_by,grant_reason_code)
                 values($1,$2,'technical_admin',$2,'initial_project_owner')",
            )
            .bind(Uuid::new_v4())
            .bind(user_id)
            .execute(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?;
            sqlx::query(
                "update control.platform_authority_state
                    set initial_admin_bootstrapped=true,bootstrapped_at=now() where singleton",
            )
            .execute(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?;
            sqlx::query(
                "insert into control.audit_events(
                   id,actor_audit_subject_id,workshop_id,action,target_type,target_id,
                   correlation_id,outcome)
                 values($1,(select audit_subject_id from control.users where id=$2),null,
                        'platform.authority.bootstrap','user',$3,$4,'accepted')",
            )
            .bind(Uuid::new_v4())
            .bind(user_id)
            .bind(user_id.to_string())
            .bind(Uuid::new_v4())
            .execute(&mut *transaction)
            .await
            .map_err(PersistenceError::from)?;
        }
        transaction.commit().await.map_err(PersistenceError::from)?;

        sqlx::query_scalar::<_, String>(
            "select role from control.platform_role_assignments
              where user_id=$1 and revoked_at is null order by role",
        )
        .bind(user_id)
        .fetch_all(self.store.pool())
        .await
        .map_err(PersistenceError::from)
    }
}
