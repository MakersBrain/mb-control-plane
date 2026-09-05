use uuid::Uuid;

use super::{PersistenceError, Store, WorkshopTransaction};

/// Network and credential references for one workshop service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceEndpoint {
    /// Base URL for the service instance.
    pub base_url: String,
    /// Runtime secret reference used to authenticate to the service.
    pub secret_reference: String,
    /// Optional physical database reference for database-backed services.
    pub database_reference: Option<String>,
}

/// Finds a workshop service through the unscoped platform store.
pub async fn find(
    store: &Store,
    workshop_id: Uuid,
    service: &str,
) -> Result<Option<ServiceEndpoint>, PersistenceError> {
    sqlx::query_as::<_, (String, String, Option<String>)>(
        "select instance.base_url,instance.secret_ref,database.database_ref
         from control.service_instances instance
         left join control.odoo_databases database
           on database.workshop_id=instance.workshop_id
          and database.kind='primary' and database.deleted_at is null
          and instance.service='odoo'
         where instance.workshop_id=$1 and instance.service=$2",
    )
    .bind(workshop_id)
    .bind(service)
    .fetch_optional(store.pool())
    .await
    .map(|row| {
        row.map(
            |(base_url, secret_reference, database_reference)| ServiceEndpoint {
                base_url,
                secret_reference,
                database_reference,
            },
        )
    })
    .map_err(PersistenceError::from)
}

/// Finds a service through an already scoped workshop transaction.
pub async fn find_scoped(
    transaction: &mut WorkshopTransaction<'_>,
    service: &str,
) -> Result<Option<ServiceEndpoint>, PersistenceError> {
    let workshop_id = transaction.workshop_id();
    sqlx::query_as::<_, (String, String, Option<String>)>(
        "select instance.base_url,instance.secret_ref,database.database_ref
         from control.service_instances instance
         left join control.odoo_databases database
           on database.workshop_id=instance.workshop_id
          and database.kind='primary' and database.deleted_at is null
          and instance.service='odoo'
         where instance.workshop_id=$1 and instance.service=$2",
    )
    .bind(workshop_id)
    .bind(service)
    .fetch_optional(&mut **transaction)
    .await
    .map(|row| {
        row.map(
            |(base_url, secret_reference, database_reference)| ServiceEndpoint {
                base_url,
                secret_reference,
                database_reference,
            },
        )
    })
    .map_err(PersistenceError::from)
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use super::*;

    #[test]
    fn scoped_service_loader_requires_a_workshop_transaction_capability() {
        fn invoke<'borrow, 'connection>(
            transaction: &'borrow mut WorkshopTransaction<'connection>,
            service: &'borrow str,
        ) -> impl Future<Output = Result<Option<ServiceEndpoint>, PersistenceError>> + 'borrow
        {
            find_scoped(transaction, service)
        }

        let _compiler_checked_capability = invoke;
    }
}
