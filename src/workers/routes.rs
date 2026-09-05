use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::ops::Deref;
use uuid::Uuid;

use crate::domain::IntegrationError;
use crate::integrations::deployment_driver::driver_request_with_key;
use crate::persistence::{
    LeasedOperation, WorkshopTransaction, route_projection,
    service_instances::{self, ServiceEndpoint},
};
use crate::worker_config::DeploymentDriverConfig;

pub(crate) type ServiceConnection = ServiceEndpoint;

pub(crate) struct RouteProjection {
    pub(crate) payload: Value,
    pub(crate) generation: i64,
    pub(crate) projection_digest: String,
    pub(crate) disposition: &'static str,
    pub(crate) odoo: Option<ServiceConnection>,
}

pub(crate) struct ConfirmedRouteApplication(Value);

impl Deref for ConfirmedRouteApplication {
    type Target = Value;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
impl ConfirmedRouteApplication {
    pub(super) fn for_test() -> Self {
        Self(json!({"outcome": "applied"}))
    }
}

pub(crate) async fn lock_current_operation(
    tx: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    let current = sqlx::query_scalar::<_, Uuid>(
        "select id from control.operations
         where id=$1 and workshop_id=$2 and state='in_flight'
           and attempt=$3 and leased_by=$4 and lease_expires_at>now()
         for update",
    )
    .bind(operation.id)
    .bind(tx.workshop_id())
    .bind(operation.attempt)
    .bind(&operation.leased_by)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| IntegrationError::Unavailable)?;
    if current.is_none() {
        return Err(IntegrationError::UnknownOutcome);
    }
    Ok(())
}

pub(crate) async fn lock_authority(
    tx: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    lock_current_operation(tx, operation).await?;
    match sqlx::query_scalar::<_, i64>("select control.lock_workshop_route_projection($1,$2,$3,$4)")
        .bind(operation.id)
        .bind(operation.attempt)
        .bind(&operation.leased_by)
        .bind(tx.workshop_id())
        .fetch_one(&mut **tx)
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

async fn scoped_service(
    tx: &mut WorkshopTransaction<'_>,
    name: &str,
) -> Result<ServiceConnection, IntegrationError> {
    service_instances::find_scoped(tx, name)
        .await
        .map_err(|_| IntegrationError::Unavailable)?
        .ok_or(IntegrationError::NotFound)
}

pub(crate) async fn materialize(
    tx: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
    tenant_domain: &str,
    project_to_odoo: bool,
) -> Result<RouteProjection, IntegrationError> {
    let workshop = tx.workshop_id();
    let tenant = sqlx::query_as::<_, (Uuid, String, String, String, String)>(
        "select database.id,workshop.slug,database.database_ref,database.public_hostname,
                coalesce((select case
                            when module.state in ('installing','enabled') then 'read_write'
                            when module.state in ('restricting','restricted') then 'read_only'
                            else 'absent' end
                          from control.workshop_modules module
                          join control.service_instances paperless
                            on paperless.workshop_id=module.workshop_id
                           and paperless.service='paperless'
                           and paperless.health='ready'
                       where module.workshop_id=workshop.id
                         and module.module_key='documents'),'absent')
         from control.workshops workshop
         join control.odoo_databases database on database.workshop_id=workshop.id
         where workshop.id=$1 and database.kind='primary' and database.deleted_at is null",
    )
    .bind(workshop)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| IntegrationError::Unavailable)?
    .ok_or(IntegrationError::NotFound)?;
    let custom_hostnames = route_projection::routable_custom_hostnames(tx)
        .await
        .map_err(|_| IntegrationError::Unavailable)?;
    let odoo = if project_to_odoo {
        Some(scoped_service(tx, "odoo").await?)
    } else {
        None
    };
    let paperless_hostname =
        (tenant.4 != "absent").then(|| format!("docs-{}.{}", tenant.1, tenant_domain));
    let projection = json!({
        "database_id":tenant.0,
        "database_ref":tenant.2,
        "public_hostname":tenant.3,
        "paperless_mode":tenant.4,
        "paperless_hostname":paperless_hostname,
        "custom_hostnames":custom_hostnames,
    });
    let digest = format!(
        "sha256:{:x}",
        Sha256::digest(
            serde_jcs::to_vec(&projection).map_err(|_| IntegrationError::ContractDrift)?
        )
    );
    let row = sqlx::query_as::<_, (String, Option<i64>, Option<String>, Option<Value>)>(
        "select outcome,generation,projection_digest,projection
           from control.materialize_workshop_route_projection($1,$2,$3,$4,$5,$6)",
    )
    .bind(operation.id)
    .bind(operation.attempt)
    .bind(&operation.leased_by)
    .bind(workshop)
    .bind(&projection)
    .bind(&digest)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| IntegrationError::Unavailable)?;
    let (generation, projection_digest, stored_projection) = match row.0.as_str() {
        "created" | "reused" => (
            row.1.ok_or(IntegrationError::ContractDrift)?,
            row.2.ok_or(IntegrationError::ContractDrift)?,
            row.3.ok_or(IntegrationError::ContractDrift)?,
        ),
        "upstream_lease_lost" => return Err(IntegrationError::UnknownOutcome),
        _ => return Err(IntegrationError::ContractDrift),
    };
    if generation <= 0 || projection_digest != digest || stored_projection != projection {
        return Err(IntegrationError::ContractDrift);
    }
    let mut payload = stored_projection;
    let object = payload
        .as_object_mut()
        .ok_or(IntegrationError::ContractDrift)?;
    object.insert("route_generation".into(), json!(generation));
    object.insert(
        "route_projection_digest".into(),
        Value::String(projection_digest.clone()),
    );
    Ok(RouteProjection {
        payload,
        generation,
        projection_digest,
        disposition: "present",
        odoo,
    })
}

pub(crate) async fn materialize_tombstone(
    tx: &mut WorkshopTransaction<'_>,
    operation: &LeasedOperation,
) -> Result<RouteProjection, IntegrationError> {
    let workshop = tx.workshop_id();
    let projection = json!({
        "database_id":null,
        "database_ref":null,
        "public_hostname":null,
        "paperless_mode":"absent",
        "paperless_hostname":null,
        "custom_hostnames":[],
    });
    let digest = format!(
        "sha256:{:x}",
        Sha256::digest(
            serde_jcs::to_vec(&projection).map_err(|_| IntegrationError::ContractDrift)?
        )
    );
    let row = sqlx::query_as::<_, (String, Option<i64>, Option<String>, Option<Value>)>(
        "select outcome,generation,projection_digest,projection
           from control.materialize_workshop_route_tombstone($1,$2,$3,$4,$5,$6)",
    )
    .bind(operation.id)
    .bind(operation.attempt)
    .bind(&operation.leased_by)
    .bind(workshop)
    .bind(&projection)
    .bind(&digest)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| IntegrationError::Unavailable)?;
    let (generation, projection_digest, stored_projection) = match row.0.as_str() {
        "created" | "reused" => (
            row.1.ok_or(IntegrationError::ContractDrift)?,
            row.2.ok_or(IntegrationError::ContractDrift)?,
            row.3.ok_or(IntegrationError::ContractDrift)?,
        ),
        "upstream_lease_lost" => return Err(IntegrationError::UnknownOutcome),
        "digest_conflict" => return Err(IntegrationError::UnknownOutcome),
        _ => return Err(IntegrationError::ContractDrift),
    };
    if generation <= 0 || projection_digest != digest || stored_projection != projection {
        return Err(IntegrationError::ContractDrift);
    }
    let mut payload = stored_projection;
    let object = payload
        .as_object_mut()
        .ok_or(IntegrationError::ContractDrift)?;
    object.insert("route_generation".into(), json!(generation));
    object.insert(
        "route_projection_digest".into(),
        Value::String(projection_digest.clone()),
    );
    object.insert("route_disposition".into(), Value::String("absent".into()));
    Ok(RouteProjection {
        payload,
        generation,
        projection_digest,
        disposition: "absent",
        odoo: None,
    })
}

pub(crate) fn confirm_application(
    response: &Value,
    workshop: Uuid,
    route: &RouteProjection,
) -> Result<(), IntegrationError> {
    let evidence = response
        .get("route_evidence")
        .and_then(Value::as_object)
        .ok_or(IntegrationError::UnknownOutcome)?;
    match response.get("outcome").and_then(Value::as_str) {
        Some("applied") | Some("replayed") => {}
        Some("superseded") => return Err(IntegrationError::Unavailable),
        _ => return Err(IntegrationError::UnknownOutcome),
    }
    if evidence.get("workshop_id").and_then(Value::as_str) != Some(workshop.to_string().as_str())
        || evidence.get("route_generation").and_then(Value::as_i64) != Some(route.generation)
        || evidence.get("projection_digest").and_then(Value::as_str)
            != Some(route.projection_digest.as_str())
        || evidence.get("disposition").and_then(Value::as_str) != Some(route.disposition)
    {
        return Err(IntegrationError::UnknownOutcome);
    }
    Ok(())
}

async fn confirm_after_request<Request>(
    workshop: Uuid,
    route: &RouteProjection,
    request: Request,
) -> Result<ConfirmedRouteApplication, IntegrationError>
where
    Request: Future<Output = Result<Value, IntegrationError>>,
{
    let response = request.await?;
    confirm_application(&response, workshop, route)?;
    Ok(ConfirmedRouteApplication(response))
}

pub(crate) async fn apply(
    operation: &LeasedOperation,
    workshop: Uuid,
    key_prefix: &str,
    route: &RouteProjection,
    deployment_driver: &DeploymentDriverConfig,
) -> Result<ConfirmedRouteApplication, IntegrationError> {
    confirm_after_request(
        workshop,
        route,
        driver_request_with_key(
            operation,
            workshop,
            "route-project",
            &format!(
                "{key_prefix}:{}:{}",
                route.generation, route.projection_digest
            ),
            &route.payload,
            deployment_driver,
        ),
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    fn route(workshop: Uuid) -> (RouteProjection, Value) {
        let route = RouteProjection {
            payload: json!({}),
            generation: 4,
            projection_digest: format!("sha256:{}", "a".repeat(64)),
            disposition: "present",
            odoo: None,
        };
        let response = json!({
            "outcome":"applied",
            "route_evidence":{
                "workshop_id":workshop,
                "route_generation":4,
                "projection_digest":route.projection_digest,
                "disposition":"present",
            }
        });
        (route, response)
    }

    #[test]
    fn route_confirmation_is_bound_to_workshop_generation_and_digest() {
        let workshop = Uuid::new_v4();
        let (route, response) = route(workshop);
        assert!(confirm_application(&response, workshop, &route).is_ok());
        let mut stale = response.clone();
        stale["route_evidence"]["route_generation"] = json!(3);
        assert!(matches!(
            confirm_application(&stale, workshop, &route),
            Err(IntegrationError::UnknownOutcome)
        ));
        let mut wrong_disposition = response;
        wrong_disposition["route_evidence"]["disposition"] = json!("absent");
        assert!(matches!(
            confirm_application(&wrong_disposition, workshop, &route),
            Err(IntegrationError::UnknownOutcome)
        ));
    }

    #[tokio::test]
    async fn confirmed_application_is_returned_only_after_matching_driver_evidence() {
        let workshop = Uuid::new_v4();
        let (route, response) = route(workshop);
        let events = Arc::new(Mutex::new(Vec::new()));
        let driver_events = events.clone();
        let confirmed = confirm_after_request(workshop, &route, async move {
            driver_events.lock().unwrap().push("driver_response");
            Ok(response)
        })
        .await
        .unwrap();
        events.lock().unwrap().push("producer_finalization");
        assert_eq!(confirmed["outcome"], "applied");
        assert_eq!(
            *events.lock().unwrap(),
            ["driver_response", "producer_finalization"]
        );
    }

    #[tokio::test]
    async fn mismatched_driver_evidence_cannot_authorize_producer_finalization() {
        let workshop = Uuid::new_v4();
        let (route, mut response) = route(workshop);
        response["route_evidence"]["route_generation"] = json!(3);
        assert!(
            confirm_after_request(workshop, &route, async { Ok(response) })
                .await
                .is_err()
        );
    }
}
