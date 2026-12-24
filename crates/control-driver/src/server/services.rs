use super::*;

use crate::outbound_http::TraceRequestBuilderExt as _;
use async_trait::async_trait;

struct RauthyOidcTransport<'a>(&'a reqwest::Client);

#[async_trait]
impl crate::oidc::OidcTransport for RauthyOidcTransport<'_> {
    async fn get(&self, url: &str) -> Result<crate::oidc::OidcResponse, String> {
        let response = self
            .0
            .get(url)
            .with_current_trace_context()
            .send()
            .await
            .map_err(|error| error.to_string())?;
        Ok(crate::oidc::OidcResponse {
            status: response.status().as_u16(),
            body: response
                .bytes()
                .await
                .map_err(|error| error.to_string())?
                .to_vec(),
        })
    }

    async fn post_json(&self, url: &str, body: Value) -> Result<crate::oidc::OidcResponse, String> {
        let response = self
            .0
            .post(url)
            .json(&body)
            .with_current_trace_context()
            .send()
            .await
            .map_err(|error| error.to_string())?;
        Ok(crate::oidc::OidcResponse {
            status: response.status().as_u16(),
            body: response
                .bytes()
                .await
                .map_err(|error| error.to_string())?
                .to_vec(),
        })
    }

    async fn put_json(&self, url: &str, body: Value) -> Result<crate::oidc::OidcResponse, String> {
        let response = self
            .0
            .put(url)
            .json(&body)
            .with_current_trace_context()
            .send()
            .await
            .map_err(|error| error.to_string())?;
        Ok(crate::oidc::OidcResponse {
            status: response.status().as_u16(),
            body: response
                .bytes()
                .await
                .map_err(|error| error.to_string())?
                .to_vec(),
        })
    }
}

/// Starts the workshop's private Redis broker for Paperless and returns its URL.
///
/// Each workshop gets its own small Redis container with a password, so no
/// shared Redis and no ACL management are needed.
pub(super) async fn ensure_paperless_redis(
    state: &DriverState,
    workshop: Uuid,
    container: &str,
    password: &str,
) -> Result<String, DriverError> {
    let directory = runtime_secret_root(&state.config.job_secret_root)
        .expect("validated job-secret root has a parent")
        .join("paperless-redis")
        .join(workshop.to_string());
    secure_directory(&directory).map_err(DriverError::internal)?;
    let configuration =
        format!("requirepass {password}\nsave \"\"\nappendonly no\nprotected-mode no\n");
    write_protected_configuration(&directory.join("redis.conf"), &configuration)
        .map_err(DriverError::internal)?;
    let config_digest = format!(
        "{:x}",
        Sha256::digest(format!("{}\0{configuration}", state.config.redis_image).as_bytes())
    );
    if let Some(inspect) = docker_inspect_optional_container(state, container).await? {
        if inspect
            .pointer("/Config/Labels/mb.config-digest")
            .and_then(Value::as_str)
            == Some(config_digest.as_str())
        {
            if inspect.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
                docker_start_container(state, container).await?;
            }
            return Ok(format!("redis://:{password}@{container}:6379"));
        }
        let _ = docker_stop_container(state, container).await;
        docker_delete_container(state, container).await?;
    }
    docker_create_container(
        state,
        container,
        DockerRestartPolicy::UnlessStopped,
        json!({
            "Image":state.config.redis_image,
            "Cmd":["redis-server","/run/mb-secrets/redis.conf"],
            "Labels":{"mb.kind":"paperless-redis","mb.workshop":workshop.to_string(),"mb.config-digest":config_digest},
            "HostConfig":{
                "NetworkMode":state.config.docker_network,
                "ReadonlyRootfs":true,
                "CapDrop":["ALL"],
                "GroupAdd":["0"],
                "Tmpfs":{"/data":"rw,noexec,nosuid,size=64m"},
                "Mounts":[secret_mount_payload(
                    &state.config.runtime_secret_source,
                    &Path::new("runtime").join("paperless-redis").join(workshop.to_string()),
                    "/run/mb-secrets",
                )?]
            }
        }),
    )
    .await?;
    docker_start_container(state, container).await?;
    Ok(format!("redis://:{password}@{container}:6379"))
}

pub(super) async fn ensure_oidc_clients(
    state: &DriverState,
    tenant_key: &str,
    odoo_hostname: &str,
    paperless_hostname: Option<&str>,
) -> Result<(String, Option<(String, String)>), DriverError> {
    let odoo_origin = state.config.public_origin(odoo_hostname);
    let paperless_origin = paperless_hostname.map(|hostname| state.config.public_origin(hostname));
    crate::oidc::ensure_clients(
        &RauthyOidcTransport(&state.transport.rauthy),
        &state.config.rauthy_admin_url,
        tenant_key,
        &odoo_origin,
        paperless_origin.as_deref(),
    )
    .await
    .map_err(|error| DriverError::internal(error.to_string()))
}

pub(super) async fn ensure_odoo_database(
    state: &DriverState,
    database_ref: &str,
    tenant_key: &str,
    progress: OperationProgress,
) -> Result<(), DriverError> {
    let bridge_token = secret_value(&state.config.odoo_bridge_token_path, 65_536)
        .map_err(DriverError::internal)?;
    let odoo_postgres_password = secret_value(&state.config.odoo_postgres_password_path, 65_536)
        .map_err(DriverError::internal)?;
    let image = super::release::current_odoo_image(state).await?;
    let container = state
        .config
        .docker_resource(format!("odoo-init-{tenant_key}"));
    if docker_container_exists(state, &container).await? {
        let _ = docker_delete_container(state, &container).await;
    }
    let configuration = super::release::odoo_configuration(state, "odoo", &odoo_postgres_password)?;
    let secrets = [
        ("odoo.conf", configuration.as_str()),
        ("bridge-token", bridge_token.as_str()),
    ];
    let body = json!({
        "Image":image,
        "Cmd":["odoo","--database",database_ref,"--stop-after-init","--no-http","--no-database-list",super::release::ODOO_ADDONS_PATH_ARG,"--init=mb_control_bridge,mb_brand,mb_workshop_pos,l10n_fr_micro_enterprise","--update=mb_control_bridge","--without-demo=all"],
        "Env":[
            format!("MB_ODOO_DATABASE={database_ref}"),
            format!("HOST={}",state.config.postgres_host),
            format!("PORT={}",state.config.postgres_port),
            "USER=odoo",
            "ODOO_RC=/run/mb-job-secrets/odoo.conf",
            "MB_CONTROL_BRIDGE_TOKEN_FILE=/run/mb-job-secrets/bridge-token"
        ],
        "Labels":{"mb.kind":"odoo-init"},
        "HostConfig":{"NetworkMode":state.config.docker_network,"ReadonlyRootfs":true,"CapDrop":["ALL"],"Tmpfs":{"/tmp":"rw,noexec,nosuid,size=64m","/var/run/odoo":"rw,noexec,nosuid,size=16m"},"Binds":[format!("{}:/var/lib/odoo",state.config.odoo_volume)]}
    });
    let job = run_docker_job_with_secrets(state, &container, body, &secrets);
    // The job decides the outcome; following its log only ends with it.
    tokio::select! {
        result = job => result,
        never = progress.follow_odoo(state, &container) => match never {},
    }
}

pub(super) async fn ensure_odoo_break_glass(
    state: &DriverState,
    workshop: Uuid,
    database_ref: &str,
    tenant_key: &str,
) -> Result<(), DriverError> {
    let odoo_postgres_password = secret_value(&state.config.odoo_postgres_password_path, 65_536)
        .map_err(DriverError::internal)?;
    let image = super::release::current_odoo_image(state).await?;
    let container = state
        .config
        .docker_resource(format!("odoo-break-glass-{tenant_key}"));
    if docker_container_exists(state, &container).await? {
        let _ = docker_delete_container(state, &container).await;
    }
    run_docker_job_with_secrets(
        state,
        &container,
        json!({
            "Image":image,
            "Cmd":[
                "/bin/sh",
                "-ec",
                "odoo shell --database=\"$MB_ODOO_DATABASE\" --no-http --addons-path=/opt/makersbrain/addons,/usr/lib/python3/dist-packages/odoo/addons < /opt/makersbrain/addons/mb_control_bridge/scripts/set_break_glass_password.py"
            ],
            "Env":[
                format!("MB_ODOO_DATABASE={database_ref}"),
                format!("HOST={}",state.config.postgres_host),
                format!("PORT={}",state.config.postgres_port),
                "USER=odoo",
                "ODOO_RC=/run/mb-job-secrets/odoo.conf",
                "MB_BREAK_GLASS_PASSWORD_FILE=/run/mb-odoo-secrets/admin-password"
            ],
            "Labels":{"mb.kind":"odoo-break-glass"},
            "HostConfig":{
                "NetworkMode":state.config.docker_network,
                "GroupAdd":["0"],
                "ReadonlyRootfs":true,"CapDrop":["ALL"],"Tmpfs":{"/tmp":"rw,noexec,nosuid,size=64m","/var/run/odoo":"rw,noexec,nosuid,size=16m"},
                "Binds":[format!("{}:/var/lib/odoo",state.config.odoo_volume)],
                "Mounts":[secret_mount_payload(&state.config.runtime_secret_source, &Path::new("runtime").join(PathBuf::from("odoo").join(workshop.to_string())), "/run/mb-odoo-secrets")?]
            }
        }),
        &[("odoo.conf", &super::release::odoo_configuration(state, "odoo", &odoo_postgres_password)?)],
    )
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn ensure_paperless(
    state: &DriverState,
    workshop: Uuid,
    container: &str,
    database: &str,
    role: &str,
    database_password: &str,
    admin_password: &str,
    secret_key: &str,
    redis_url: &str,
    oidc_client_id: &str,
    oidc_secret: &str,
    tenant_bridge_token: &str,
    public_hostname: &str,
) -> Result<(), DriverError> {
    let paperless_image = state
        .config
        .paperless_image
        .as_deref()
        .ok_or_else(|| DriverError::bad("Paperless is not configured for this deployment"))?;
    for suffix in ["data", "media", "consume"] {
        let volume = state
            .config
            .docker_resource(format!("paperless-{workshop}-{suffix}"));
        docker_create_volume(state, &volume).await?;
    }
    let providers = json!({"openid_connect":{"APPS":[{"provider_id":"rauthy","name":"MakersBrain","client_id":oidc_client_id,"secret":oidc_secret,"settings":{"server_url":format!("{}/.well-known/openid-configuration",state.config.oidc_issuer),"oauth_pkce_enabled":true,"email_authentication":true}}]}}).to_string();
    let tenant_secret_dir = runtime_secret_root(&state.config.job_secret_root)
        .expect("validated job-secret root has a parent")
        .join("paperless")
        .join(workshop.to_string());
    secure_directory(&tenant_secret_dir).map_err(DriverError::internal)?;
    for (name, value) in [
        ("database-password", database_password),
        ("secret-key", secret_key),
        ("admin-password", admin_password),
        ("webhook-secret", tenant_bridge_token),
    ] {
        write_secret(&tenant_secret_dir.join(name), value).map_err(DriverError::internal)?;
    }
    write_secret(&tenant_secret_dir.join("redis-url"), redis_url).map_err(DriverError::internal)?;
    write_secret(&tenant_secret_dir.join("providers"), &providers)
        .map_err(DriverError::internal)?;
    let public_origin = state.config.public_origin(public_hostname);
    let mut environment = vec![
        "PAPERLESS_REDIS_FILE=/run/mb-secrets/redis-url".into(),
        "PAPERLESS_DBENGINE=postgresql".into(),
        format!("PAPERLESS_DBHOST={}", state.config.postgres_host),
        format!("PAPERLESS_DBPORT={}", state.config.postgres_port),
        format!("PAPERLESS_DBNAME={database}"),
        format!("PAPERLESS_DBUSER={role}"),
        "PAPERLESS_DBPASS_FILE=/run/mb-secrets/database-password".into(),
        "PAPERLESS_SECRET_KEY_FILE=/run/mb-secrets/secret-key".into(),
        format!("PAPERLESS_URL={public_origin}"),
        "PAPERLESS_TIME_ZONE=Europe/Paris".into(),
        "PAPERLESS_OCR_LANGUAGE=fra+eng".into(),
        "PAPERLESS_APPS=allauth.socialaccount.providers.openid_connect".into(),
        "PAPERLESS_SOCIALACCOUNT_PROVIDERS_FILE=/run/mb-secrets/providers".into(),
        "PAPERLESS_DISABLE_REGULAR_LOGIN=true".into(),
        "PAPERLESS_REDIRECT_LOGIN_TO_SSO=true".into(),
        "PAPERLESS_SOCIAL_AUTO_SIGNUP=false".into(),
        "PAPERLESS_ADMIN_USER=local-admin".into(),
        "PAPERLESS_ADMIN_PASSWORD_FILE=/run/mb-secrets/admin-password".into(),
        "PAPERLESS_POST_CONSUME_SCRIPT=/usr/src/paperless/post-consume.py".into(),
        "PAPERLESS_WEBHOOK_SECRET_FILE=/run/mb-secrets/webhook-secret".into(),
        format!("MAKERSBRAIN_WORKSHOP_ID={workshop}"),
        format!(
            "MAKERSBRAIN_CONTROL_URL={}",
            state.config.control_internal_url
        ),
    ];
    let mut mounts = vec![secret_mount_payload(
        &state.config.runtime_secret_source,
        &Path::new("runtime").join(PathBuf::from("paperless").join(workshop.to_string())),
        "/run/mb-secrets",
    )?];
    if let Some(ca_mount) = build_postgres_ca_mount(state.config.postgres_ca_source.as_deref())? {
        environment.push(
            "PAPERLESS_DB_OPTIONS=sslmode=verify-full,sslrootcert=/run/mb-postgres-ca/postgres-ca.crt"
                .into(),
        );
        mounts.push(ca_mount);
    }
    let config_digest = format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(&(
                "paperless-secret-boundary-v2",
                &state.config.runtime_secret_source,
                paperless_image,
                &environment,
                database_password,
                admin_password,
                secret_key,
                redis_url,
                oidc_secret,
                tenant_bridge_token,
            ))
            .map_err(DriverError::internal)?
        )
    );
    let volumes = ["data", "media", "consume"]
        .map(|suffix| {
            state
                .config
                .docker_resource(format!("paperless-{workshop}-{suffix}"))
        })
        .to_vec();
    let runtime_spec = json!({
        "version": 1,
        "image": paperless_image,
        "config_digest": config_digest,
        "container_name": container,
        "database_ref": database,
        "database_role": role,
        "public_hostname": public_hostname,
        "volumes": volumes,
    });
    if docker_container_exists(state, container).await? {
        let inspect = docker_inspect_container(state, container).await?;
        let current_digest = inspect
            .pointer("/Config/Labels/mb.config-digest")
            .and_then(Value::as_str);
        if current_digest != Some(&config_digest) {
            docker_delete_container(state, container).await?;
        } else {
            if inspect.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
                docker_start_container(state, container).await?;
            }
            wait_for_healthy_container(state, container, "Paperless").await?;
            persist_paperless_runtime_spec(state, workshop, &runtime_spec).await?;
            return Ok(());
        }
    }
    docker_create_container(
        state,
        container,
        DockerRestartPolicy::UnlessStopped,
        json!({
            "Image":paperless_image,
            "Env":environment,
            "Labels":{"mb.kind":"paperless","mb.workshop":workshop.to_string(),"mb.config-digest":config_digest},
            "HostConfig":{
                "NetworkMode":state.config.docker_network,
                "Binds":[format!("{}:/usr/src/paperless/data",state.config.docker_resource(format!("paperless-{workshop}-data"))),format!("{}:/usr/src/paperless/media",state.config.docker_resource(format!("paperless-{workshop}-media"))),format!("{}:/usr/src/paperless/consume",state.config.docker_resource(format!("paperless-{workshop}-consume")))],
                "GroupAdd":["0"],
                "Mounts":mounts
            }
        }),
    )
    .await?;
    docker_start_container(state, container).await?;
    wait_for_healthy_container(state, container, "Paperless").await?;
    persist_paperless_runtime_spec(state, workshop, &runtime_spec).await
}

async fn persist_paperless_runtime_spec(
    state: &DriverState,
    workshop: Uuid,
    runtime_spec: &Value,
) -> Result<(), DriverError> {
    let persisted = control_persistence::driver_services::persist_paperless_runtime_spec(
        &state.persistence.store,
        workshop,
        runtime_spec,
    )
    .await
    .map_err(DriverError::internal)?;
    if !persisted {
        return Err(DriverError::internal(
            "Paperless service instance is missing while persisting runtime specification",
        ));
    }
    Ok(())
}

pub(super) async fn wait_for_healthy_container(
    state: &DriverState,
    container: &str,
    label: &str,
) -> Result<(), DriverError> {
    for _ in 0..90 {
        let inspect = docker_inspect_container(state, container).await?;
        let health = inspect
            .pointer("/State/Health/Status")
            .and_then(Value::as_str);
        if health == Some("healthy") {
            return Ok(());
        }
        if inspect.pointer("/State/Running").and_then(Value::as_bool) == Some(false) {
            return Err(DriverError::internal(format!(
                "{label} stopped during startup"
            )));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(DriverError::internal(format!("{label} health timeout")))
}
