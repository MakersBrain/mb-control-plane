//! Authorized privacy-export snapshot read by the deployment driver.
//!
//! The driver performs processor effects only for a request that is still
//! executing, whose subject is a member of the workshop, so the two durable
//! facts and the processor topology are read together before any effect.

use sqlx::FromRow;
use thiserror::Error;
use uuid::Uuid;

use crate::{PersistenceError, Store, TenantStore};

/// One processor service that holds the workshop's personal data.
#[derive(Clone, Debug, FromRow)]
pub struct ProcessorService {
    /// Closed service label, `odoo` or `paperless`.
    pub service: String,
    /// Service base URL.
    pub base_url: String,
    /// Tenant-scoped secret reference for the service credential.
    pub secret_ref: String,
    /// Primary Odoo database reference, present only for the `odoo` service.
    pub database_ref: Option<String>,
}

/// Subject and processors for one authorized privacy export.
#[derive(Clone, Debug)]
pub struct ExportSnapshot {
    /// Subject user whose data is exported.
    pub subject_user_id: Uuid,
    /// External identity subject of that user.
    pub subject: String,
    /// Processor services in service-name order.
    pub services: Vec<ProcessorService>,
}

/// Failure reading an authorized export snapshot.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ExportSnapshotError {
    /// No executing access/portability request covers this workshop and subject.
    #[error("privacy export is not authorized")]
    NotAuthorized,
    /// Database observation failed.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Reads the export subject and processor services for one executing request.
///
/// The request is resolved on the control ledger. Workshop membership and the
/// processor topology are then read in one workshop-scoped transaction.
///
/// # Errors
///
/// Returns [`ExportSnapshotError::NotAuthorized`] when the request is not an
/// executing access or portability request covering `workshop`, or when its
/// subject is not a member of `workshop`.
pub async fn load_export_snapshot(
    store: &Store,
    tenants: &TenantStore,
    workshop: Uuid,
    request_id: Uuid,
) -> Result<ExportSnapshot, ExportSnapshotError> {
    let subject: (Uuid, String) = sqlx::query_as(
        "select r.subject_user_id,i.subject
           from control.data_subject_requests r
           join control.external_identities i on i.user_id=r.subject_user_id
          where r.id=$1 and r.status='executing'
            and r.request_type in ('access','portability')
            and (coalesce(jsonb_array_length(r.scope->'workshop_ids'),0)=0
                 or coalesce(r.scope->'workshop_ids','[]'::jsonb) ? $2)
          order by i.linked_at,i.id limit 1",
    )
    .bind(request_id)
    .bind(workshop.to_string())
    .fetch_optional(store.pool())
    .await
    .map_err(PersistenceError::from)?
    .ok_or(ExportSnapshotError::NotAuthorized)?;
    let mut tx = tenants.begin(workshop).await?;
    let membership_exists: bool = sqlx::query_scalar(
        "select exists(select 1 from control.memberships
         where workshop_id=$1 and user_id=$2)",
    )
    .bind(workshop)
    .bind(subject.0)
    .fetch_one(&mut *tx)
    .await
    .map_err(PersistenceError::from)?;
    if !membership_exists {
        return Err(ExportSnapshotError::NotAuthorized);
    }
    let services: Vec<ProcessorService> = sqlx::query_as(
        "select si.service,si.base_url,si.secret_ref,
                case when si.service='odoo' then od.database_ref else null end as database_ref
           from control.service_instances si
           left join control.odoo_databases od on od.workshop_id=si.workshop_id
             and od.kind='primary' and od.deleted_at is null and si.service='odoo'
          where si.workshop_id=$1 and si.service in ('odoo','paperless')
          order by si.service",
    )
    .bind(workshop)
    .fetch_all(&mut *tx)
    .await
    .map_err(PersistenceError::from)?;
    tx.commit().await?;
    Ok(ExportSnapshot {
        subject_user_id: subject.0,
        subject: subject.1,
        services,
    })
}
