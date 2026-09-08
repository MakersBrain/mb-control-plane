//! Read-only Odoo database identity verification for release workflows.

use std::collections::BTreeMap;

use sqlx::{PgConnection, PgPool};
use thiserror::Error;
use uuid::Uuid;

use crate::PersistenceError;

/// Exact release identity observed from one Odoo database.
#[derive(Debug, PartialEq, Eq)]
pub struct ReleaseDatabaseIdentitySnapshot {
    workshop_id: Uuid,
    installed_addons: BTreeMap<String, String>,
}

impl ReleaseDatabaseIdentitySnapshot {
    /// Returns the sole canonical workshop identity stored by Odoo.
    #[must_use]
    pub fn workshop_id(&self) -> Uuid {
        self.workshop_id
    }

    /// Returns the exact installed versions for every requested release addon.
    #[must_use]
    pub fn installed_addons(&self) -> &BTreeMap<String, String> {
        &self.installed_addons
    }
}

/// Closed failures while observing a release database identity.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReleaseDatabaseIdentityError {
    /// One or more required Odoo registry tables are absent.
    #[error("Odoo registry tables are unavailable")]
    RegistryUnavailable,
    /// The release expectation contains no addons to verify.
    #[error("release addon expectation is empty")]
    AddonsMissing,
    /// A release addon is absent from the Odoo module registry.
    #[error("installed addon {module} does not match the release manifest")]
    AddonMissing {
        /// Exact manifest addon name.
        module: String,
    },
    /// A release addon is present but not installed.
    #[error("installed addon {module} does not match the release manifest")]
    AddonNotInstalled {
        /// Exact manifest addon name.
        module: String,
    },
    /// An installed release addon has no version observation.
    #[error("installed addon {module} does not match the release manifest")]
    AddonVersionMissing {
        /// Exact manifest addon name.
        module: String,
    },
    /// An installed release addon differs from the manifest version.
    #[error("installed addon {module} does not match the release manifest")]
    AddonVersionDrift {
        /// Exact manifest addon name.
        module: String,
    },
    /// No company carries a workshop identity.
    #[error("tenant postcondition resolved another workshop identity")]
    WorkshopIdentityMissing,
    /// More than one company carries a workshop identity.
    #[error("tenant postcondition resolved another workshop identity")]
    WorkshopIdentityMultiple,
    /// The sole stored workshop identity is invalid or unexpected.
    #[error("tenant postcondition resolved another workshop identity")]
    WorkshopIdentityConflict,
    /// PostgreSQL failed while reading the snapshot.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Consuming read capability for one dedicated Odoo database pool.
pub struct ReleaseDatabaseIdentityReader {
    pool: PgPool,
}

impl ReleaseDatabaseIdentityReader {
    /// Wraps the dedicated one-database pool created by driver composition.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Reads and verifies one exact workshop and release-addon snapshot.
    ///
    /// The dedicated pool is closed after every completed success or failure.
    pub async fn verify(
        self,
        expected_workshop_id: Uuid,
        expected_addons: &BTreeMap<String, String>,
    ) -> Result<ReleaseDatabaseIdentitySnapshot, ReleaseDatabaseIdentityError> {
        let result = read_snapshot(&self.pool, expected_workshop_id, expected_addons).await;
        self.pool.close().await;
        result
    }
}

async fn read_snapshot(
    pool: &PgPool,
    expected_workshop_id: Uuid,
    expected_addons: &BTreeMap<String, String>,
) -> Result<ReleaseDatabaseIdentitySnapshot, ReleaseDatabaseIdentityError> {
    if expected_addons.is_empty() {
        return Err(ReleaseDatabaseIdentityError::AddonsMissing);
    }
    let mut transaction = pool.begin().await.map_err(PersistenceError::from)?;
    sqlx::query("set transaction isolation level repeatable read read only")
        .execute(&mut *transaction)
        .await
        .map_err(PersistenceError::from)?;
    let result =
        read_coherent_snapshot(&mut transaction, expected_workshop_id, expected_addons).await;
    match result {
        Ok(snapshot) => {
            transaction.commit().await.map_err(PersistenceError::from)?;
            Ok(snapshot)
        }
        Err(error) => {
            transaction
                .rollback()
                .await
                .map_err(PersistenceError::from)?;
            Err(error)
        }
    }
}

async fn read_coherent_snapshot(
    connection: &mut PgConnection,
    expected_workshop_id: Uuid,
    expected_addons: &BTreeMap<String, String>,
) -> Result<ReleaseDatabaseIdentitySnapshot, ReleaseDatabaseIdentityError> {
    let registry = sqlx::query_scalar::<_, bool>(
        "select to_regclass('public.ir_module_module') is not null
             and to_regclass('public.ir_model_data') is not null
             and to_regclass('public.res_company') is not null",
    )
    .fetch_one(&mut *connection)
    .await
    .map_err(PersistenceError::from)?;
    if !registry {
        return Err(ReleaseDatabaseIdentityError::RegistryUnavailable);
    }

    let requested = expected_addons.keys().cloned().collect::<Vec<_>>();
    let rows = sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
        "select name,state,latest_version from public.ir_module_module
          where name=any($1) order by name",
    )
    .bind(&requested)
    .fetch_all(&mut *connection)
    .await
    .map_err(PersistenceError::from)?;
    let observed = rows
        .into_iter()
        .map(|(name, state, version)| (name, (state, version)))
        .collect::<BTreeMap<_, _>>();
    let mut installed_addons = BTreeMap::new();
    for (module, expected_version) in expected_addons {
        let Some((state, version)) = observed.get(module) else {
            return Err(ReleaseDatabaseIdentityError::AddonMissing {
                module: module.clone(),
            });
        };
        if state.as_deref() != Some("installed") {
            return Err(ReleaseDatabaseIdentityError::AddonNotInstalled {
                module: module.clone(),
            });
        }
        let Some(version) = version else {
            return Err(ReleaseDatabaseIdentityError::AddonVersionMissing {
                module: module.clone(),
            });
        };
        if version != expected_version {
            return Err(ReleaseDatabaseIdentityError::AddonVersionDrift {
                module: module.clone(),
            });
        }
        installed_addons.insert(module.clone(), version.clone());
    }

    let identities = sqlx::query_scalar::<_, String>(
        "select mb_control_workshop_id from public.res_company
          where mb_control_workshop_id is not null order by id",
    )
    .fetch_all(&mut *connection)
    .await
    .map_err(PersistenceError::from)?;
    let [identity] = identities.as_slice() else {
        return if identities.is_empty() {
            Err(ReleaseDatabaseIdentityError::WorkshopIdentityMissing)
        } else {
            Err(ReleaseDatabaseIdentityError::WorkshopIdentityMultiple)
        };
    };
    let workshop_id = identity
        .parse::<Uuid>()
        .map_err(|_| ReleaseDatabaseIdentityError::WorkshopIdentityConflict)?;
    if workshop_id != expected_workshop_id || identity != &expected_workshop_id.to_string() {
        return Err(ReleaseDatabaseIdentityError::WorkshopIdentityConflict);
    }

    Ok(ReleaseDatabaseIdentitySnapshot {
        workshop_id,
        installed_addons,
    })
}
