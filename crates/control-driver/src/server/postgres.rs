use super::*;

pub(super) async fn ensure_database(
    persistence: &control_persistence::driver_persistence::DriverPersistence,
    database: &str,
    role: &str,
    password: Option<&str>,
) -> Result<bool, DriverError> {
    control_persistence::driver_postgres::ensure_database_on_pool(
        &persistence.postgres,
        database,
        role,
        password,
    )
    .await
    .map_err(|error| match error {
        control_persistence::driver_postgres::DriverPostgresError::InvalidIdentifier => {
            DriverError::bad("unsafe PostgreSQL identifier")
        }
        control_persistence::driver_postgres::DriverPostgresError::MissingPassword => {
            DriverError::bad("database role is missing")
        }
        control_persistence::driver_postgres::DriverPostgresError::InvalidPassword => {
            DriverError::bad("unsafe generated database password")
        }
        other => DriverError::internal(other),
    })
}

pub(super) async fn replace_database(
    state: &DriverState,
    database: &str,
) -> Result<(), DriverError> {
    replace_database_owned(state, database, "odoo").await
}

pub(super) async fn replace_database_owned(
    state: &DriverState,
    database: &str,
    owner: &str,
) -> Result<(), DriverError> {
    control_persistence::driver_postgres::replace_database_on_pool(
        &state.persistence.postgres,
        database,
        owner,
    )
    .await
    .map_err(|error| match error {
        control_persistence::driver_postgres::DriverPostgresError::InvalidIdentifier => {
            DriverError::bad("unsafe PostgreSQL identifier")
        }
        other => DriverError::internal(other),
    })
}

pub(super) async fn drop_database(state: &DriverState, database: &str) -> Result<(), DriverError> {
    control_persistence::driver_postgres::drop_database_on_pool(
        &state.persistence.postgres,
        database,
    )
    .await
    .map_err(|error| match error {
        control_persistence::driver_postgres::DriverPostgresError::InvalidIdentifier => {
            DriverError::bad("unsafe PostgreSQL identifier")
        }
        other => DriverError::internal(other),
    })
}

pub(super) async fn run_postgres_job(
    state: &DriverState,
    container: &str,
    command: Vec<String>,
) -> Result<(), DriverError> {
    let password = secret_value(&state.config.postgres_admin_password_path, 65_536)
        .map_err(DriverError::internal)?;
    run_postgres_job_as(
        state,
        container,
        &state.config.postgres_admin_user,
        &password,
        command,
    )
    .await
}

pub(super) async fn run_postgres_job_as(
    state: &DriverState,
    container: &str,
    username: &str,
    password: &str,
    command: Vec<String>,
) -> Result<(), DriverError> {
    if !control_persistence::driver_postgres::safe_identifier(username) {
        return Err(DriverError::bad("unsafe PostgreSQL job credential"));
    }
    let pgpass = pgpass_line(state, username, password);
    run_docker_job_with_secrets(
        state,
        container,
        json!({
            "Image":state.config.postgres_image,
            "Cmd":command,
            "Env":["PGPASSFILE=/run/mb-job-secrets/pgpass"],
            "Labels":{"mb.kind":"postgres-lifecycle-job"},
            "HostConfig":{
                "NetworkMode":state.config.docker_network,
                "Binds":[format!("{}:/backups",state.config.backup_volume)]
            }
        }),
        &[("pgpass", &pgpass)],
    )
    .await
}

pub(super) fn postgres_admin_pgpass(state: &DriverState) -> Result<String, DriverError> {
    let password = secret_value(&state.config.postgres_admin_password_path, 65_536)
        .map_err(DriverError::internal)?;
    Ok(pgpass_line(
        state,
        &state.config.postgres_admin_user,
        &password,
    ))
}

fn pgpass_line(state: &DriverState, username: &str, password: &str) -> String {
    let escape = |value: &str| value.replace('\\', "\\\\").replace(':', "\\:");
    format!(
        "{}:{}:*:{}:{}",
        escape(&state.config.postgres_host),
        state.config.postgres_port,
        escape(username),
        escape(password)
    )
}
