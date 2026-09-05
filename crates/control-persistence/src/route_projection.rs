use control_domain::IntegrationError;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{LeasedOperation, PersistenceError, WorkshopTransaction, service_instances};

/// One durable route projection prepared within a tenant transaction.
pub struct RouteProjection {
    /// Driver request payload containing generation evidence.
    pub payload: Value,
    /// Monotonic route generation.
    pub generation: i64,
    /// Digest of the canonical projection preimage.
    pub projection_digest: String,
    /// Stable `present` or `absent` disposition.
    pub disposition: &'static str,
    /// Odoo endpoint needed by the producer after route application.
    pub odoo: Option<super::service_instances::ServiceEndpoint>,
}

/// Opaque evidence that the transaction producing a route projection committed.
///
/// This witness can only be created by [`commit_projection`]. Route transports
/// accept it instead of an uncommitted [`RouteProjection`].
pub struct CommittedRouteProjection(RouteProjection);

impl CommittedRouteProjection {
    /// Borrows the exact projection covered by this commit evidence.
    pub fn projection(&self) -> &RouteProjection {
        &self.0
    }
}

impl std::ops::Deref for CommittedRouteProjection {
    type Target = RouteProjection;

    fn deref(&self) -> &Self::Target {
        self.projection()
    }
}

/// Commits the transaction that materialized `projection` and mints route-I/O authority.
pub async fn commit_projection(
    transaction: WorkshopTransaction<'_>,
    projection: RouteProjection,
) -> Result<CommittedRouteProjection, PersistenceError> {
    transaction.commit().await?;
    Ok(CommittedRouteProjection(projection))
}

/// Locks the exact current operation lease.
pub async fn lock_current_operation(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    let current = sqlx::query_scalar::<_, Uuid>("select id from control.operations where id=$1 and workshop_id=$2 and state='in_flight' and attempt=$3 and leased_by=$4 and lease_expires_at>now() for update")
        .bind(operation.id).bind(transaction.workshop_id()).bind(operation.attempt).bind(&operation.leased_by)
        .fetch_optional(&mut **transaction).await.map_err(|_| IntegrationError::Unavailable)?;
    current.map(|_| ()).ok_or(IntegrationError::UnknownOutcome)
}

/// Locks the exact operation followed by its route-projection head.
pub async fn lock_authority(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    lock_current_operation(transaction, operation).await?;
    match sqlx::query_scalar::<_, i64>("select control.lock_workshop_route_projection($1,$2,$3,$4)")
        .bind(operation.id)
        .bind(operation.attempt)
        .bind(&operation.leased_by)
        .bind(transaction.workshop_id())
        .fetch_one(&mut **transaction)
        .await
    {
        Ok(_) => Ok(()),
        Err(error)
            if error
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref()
                == Some("55000") =>
        {
            Err(IntegrationError::UnknownOutcome)
        }
        Err(_) => Err(IntegrationError::Unavailable),
    }
}

/// Materializes a present route projection under the held route authority.
pub async fn materialize(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
    tenant_domain: &str,
    project_to_odoo: bool,
) -> Result<RouteProjection, IntegrationError> {
    let workshop = transaction.workshop_id();
    let tenant = sqlx::query_as::<_, (Uuid, String, String, String, String)>("select database.id,workshop.slug,database.database_ref,database.public_hostname, coalesce((select case when module.state in ('installing','enabled') then 'read_write' when module.state in ('restricting','restricted') then 'read_only' else 'absent' end from control.workshop_modules module join control.service_instances paperless on paperless.workshop_id=module.workshop_id and paperless.service='paperless' and paperless.health='ready' where module.workshop_id=workshop.id and module.module_key='documents'),'absent') from control.workshops workshop join control.odoo_databases database on database.workshop_id=workshop.id where workshop.id=$1 and database.kind='primary' and database.deleted_at is null")
        .bind(workshop).fetch_optional(&mut **transaction).await.map_err(|_| IntegrationError::Unavailable)?.ok_or(IntegrationError::NotFound)?;
    let custom_hostnames = routable_custom_hostnames(transaction)
        .await
        .map_err(|_| IntegrationError::Unavailable)?;
    let odoo = if project_to_odoo {
        Some(
            service_instances::find_scoped(transaction, "odoo")
                .await
                .map_err(|_| IntegrationError::Unavailable)?
                .ok_or(IntegrationError::NotFound)?,
        )
    } else {
        None
    };
    let paperless_hostname =
        (tenant.4 != "absent").then(|| format!("docs-{}.{}", tenant.1, tenant_domain));
    let projection = json!({"database_id":tenant.0,"database_ref":tenant.2,"public_hostname":tenant.3,"paperless_mode":tenant.4,"paperless_hostname":paperless_hostname,"custom_hostnames":custom_hostnames});
    persist_projection(transaction, operation, projection, false, odoo).await
}

/// Materializes an absent route tombstone under the held route authority.
pub async fn materialize_tombstone(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
) -> Result<RouteProjection, IntegrationError> {
    let projection = json!({"database_id":null,"database_ref":null,"public_hostname":null,"paperless_mode":"absent","paperless_hostname":null,"custom_hostnames":[]});
    persist_projection(transaction, operation, projection, true, None).await
}

async fn persist_projection(
    transaction: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
    projection: Value,
    tombstone: bool,
    odoo: Option<super::service_instances::ServiceEndpoint>,
) -> Result<RouteProjection, IntegrationError> {
    let digest = format!(
        "sha256:{:x}",
        Sha256::digest(
            serde_jcs::to_vec(&projection).map_err(|_| IntegrationError::ContractDrift)?
        )
    );
    let function = if tombstone {
        "select outcome,generation,projection_digest,projection from control.materialize_workshop_route_tombstone($1,$2,$3,$4,$5,$6)"
    } else {
        "select outcome,generation,projection_digest,projection from control.materialize_workshop_route_projection($1,$2,$3,$4,$5,$6)"
    };
    let row = sqlx::query_as::<_, (String, Option<i64>, Option<String>, Option<Value>)>(function)
        .bind(operation.id)
        .bind(operation.attempt)
        .bind(&operation.leased_by)
        .bind(transaction.workshop_id())
        .bind(&projection)
        .bind(&digest)
        .fetch_one(&mut **transaction)
        .await
        .map_err(|_| IntegrationError::Unavailable)?;
    let (generation, projection_digest, mut stored) = match row.0.as_str() {
        "created" | "reused" => (
            row.1.ok_or(IntegrationError::ContractDrift)?,
            row.2.ok_or(IntegrationError::ContractDrift)?,
            row.3.ok_or(IntegrationError::ContractDrift)?,
        ),
        "upstream_lease_lost" | "digest_conflict" => return Err(IntegrationError::UnknownOutcome),
        _ => return Err(IntegrationError::ContractDrift),
    };
    if generation <= 0 || projection_digest != digest || stored != projection {
        return Err(IntegrationError::ContractDrift);
    }
    let object = stored
        .as_object_mut()
        .ok_or(IntegrationError::ContractDrift)?;
    object.insert("route_generation".into(), json!(generation));
    object.insert(
        "route_projection_digest".into(),
        Value::String(projection_digest.clone()),
    );
    let disposition = if tombstone {
        object.insert("route_disposition".into(), Value::String("absent".into()));
        "absent"
    } else {
        "present"
    };
    Ok(RouteProjection {
        payload: stored,
        generation,
        projection_digest,
        disposition,
        odoo,
    })
}

/// Load the routable custom hostnames visible to one workshop transaction.
pub async fn routable_custom_hostnames(
    transaction: &mut WorkshopTransaction<'_>,
) -> Result<Value, PersistenceError> {
    sqlx::query_scalar::<_, Value>(
        "select coalesce(jsonb_agg(jsonb_build_object(
                    'hostname',hostname,'canonical',canonical) order by hostname),'[]'::jsonb)
           from control.webshop_domains
          where workshop_id=$1 and state in ('testing','active') and desired_state='active'",
    )
    .bind(transaction.workshop_id())
    .fetch_one(&mut **transaction)
    .await
    .map_err(PersistenceError::from)
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use super::*;

    #[test]
    fn routable_hostname_loader_requires_a_workshop_transaction_capability() {
        fn invoke<'borrow, 'connection>(
            transaction: &'borrow mut WorkshopTransaction<'connection>,
        ) -> impl Future<Output = Result<Value, PersistenceError>> + 'borrow {
            routable_custom_hostnames(transaction)
        }

        let _compiler_checked_capability = invoke;
    }
}
