//! Full database and filestore recovery from independently verified release backups.
use super::*;
use control_persistence::driver_release_route_recovery as recovery;
use control_persistence::driver_release_verified_restore as ledger;

fn text<'a>(tenant: &'a Value, key: &str) -> Result<&'a str, DriverError> {
    tenant
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DriverError::internal("verified release backup identity is incomplete"))
}

pub(super) async fn restore_backups(
    state: &DriverState,
    claim: &recovery::ClaimLease<'_>,
    certificate: &Value,
) -> Result<(), DriverError> {
    let tenants = certificate["tenants"]
        .as_array()
        .filter(|rows| !rows.is_empty() && rows.len() <= 500)
        .ok_or_else(|| DriverError::internal("verified restore fleet is invalid"))?;
    for tenant in tenants {
        if !recovery::renew(&state.persistence.store, claim)
            .await
            .map_err(DriverError::internal)?
        {
            return Err(DriverError::internal(
                "verified backup restore claim expired",
            ));
        }
        let workshop =
            Uuid::parse_str(text(tenant, "workshop_id")?).map_err(DriverError::internal)?;
        let recovery_id =
            Uuid::parse_str(text(tenant, "recovery_point_id")?).map_err(DriverError::internal)?;
        let scope: Vec<String> = serde_json::from_value(tenant["component_scope"].clone())
            .map_err(DriverError::internal)?;
        let expected = super::recovery::VerifiedRestoreIdentity {
            recovery_id,
            manifest_digest: text(tenant, "manifest_digest")?,
            source_release: text(tenant, "source_release")?,
            database_ref: text(tenant, "database_ref")?,
            encryption_key_id: text(tenant, "encryption_key_id")?,
        };
        let admitted =
            ledger::begin_database_restore(&state.persistence.store, claim, workshop, recovery_id)
                .await
                .map_err(DriverError::internal)?;
        super::recovery::restore_recovery_set_verified(
            state,
            workshop,
            text(tenant, "storage_ref")?,
            &scope,
            text(tenant, "format_version")?,
            &expected,
        )
        .await?;
        ledger::record_database_restored(admitted)
            .await
            .map_err(DriverError::internal)?;
    }
    Ok(())
}
