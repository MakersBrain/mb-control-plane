//! Gateway route publication.
//!
//! Every workshop route is rendered from `control.gateway_routes` into a fresh
//! directory under the route root. The `current` symlink is swapped to it, the
//! gateway configuration is tested, and nginx reloads. A rejected
//! configuration swaps the symlink back.

use super::*;
use control_persistence::driver_routes::GatewayRoute;

/// Name of the selector symlink the gateway includes (`current/*.conf`).
const CURRENT: &str = "current";

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(super) struct CustomHostnameRoute {
    pub hostname: String,
    pub canonical: bool,
}

/// Renders the maintenance page server block for one workshop's hostnames.
fn maintenance_config(hostnames: &[&str]) -> String {
    format!(
        "server {{\n  listen 8080;\n  server_name {};\n  add_header Retry-After 120 always;\n  return 503;\n}}\n",
        hostnames.join(" ")
    )
}

/// Renders one workshop's complete gateway configuration.
pub(super) fn render_route(
    state: &DriverState,
    route: &GatewayRoute,
    fleet_maintenance: bool,
) -> Result<String, DriverError> {
    let public_hostname = validated_route_hostname(&route.public_hostname)?;
    let custom_hostnames = route
        .custom_hostnames
        .iter()
        .map(|(hostname, canonical)| {
            validated_route_hostname(hostname).map(|hostname| CustomHostnameRoute {
                hostname: hostname.to_owned(),
                canonical: *canonical,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if custom_hostnames
        .iter()
        .filter(|route| route.canonical)
        .count()
        > 1
    {
        return Err(DriverError::internal(
            "workshop has several canonical hostnames",
        ));
    }
    let paperless_hostname = match route.paperless_mode.as_str() {
        "absent" => None,
        "read_write" | "read_only" => Some(format!(
            "docs-{}.{}",
            route.slug, state.config.tenant_domain
        )),
        _ => return Err(DriverError::internal("workshop Paperless route is invalid")),
    };
    if let Some(hostname) = &paperless_hostname {
        validated_route_hostname(hostname)?;
    }
    if route.maintenance || fleet_maintenance {
        let mut hostnames = vec![public_hostname];
        hostnames.extend(custom_hostnames.iter().map(|route| route.hostname.as_str()));
        hostnames.extend(paperless_hostname.as_deref());
        return Ok(maintenance_config(&hostnames));
    }
    if !crate::application::valid_runtime_name(&route.database_ref) {
        return Err(DriverError::internal(
            "workshop database reference is invalid",
        ));
    }
    let paperless_container = state
        .config
        .docker_resource(format!("paperless-{}", tenant_key(route.workshop_id)));
    Ok(route_config_for_upstream(
        &route.database_ref,
        public_hostname,
        &super::odoo_runtime_container(state),
        paperless_hostname
            .as_deref()
            .map(|hostname| (hostname, paperless_container.as_str())),
        route.paperless_mode == "read_only",
        &custom_hostnames,
    ))
}

fn validated_route_hostname(value: &str) -> Result<&str, DriverError> {
    if crate::application::validate_hostname(value) {
        Ok(value)
    } else {
        Err(DriverError::internal("stored route hostname is invalid"))
    }
}

/// Renders every route from the database and makes nginx serve them.
///
/// Callers hold the `gateway` resource lock, so publications never race.
pub(super) async fn sync_routes(state: &DriverState) -> Result<Value, DriverError> {
    let lock = state
        .resource_locks
        .lock("gateway".into())
        .map_err(|_| DriverError::internal("resource lock registry is poisoned"))?;
    let _guard = lock.lock().await;
    let routes = control_persistence::driver_routes::gateway_routes(&state.persistence.ledger)
        .await
        .map_err(DriverError::internal)?;
    let fleet_maintenance = state
        .fleet_maintenance
        .load(std::sync::atomic::Ordering::SeqCst);
    let mut files = Vec::with_capacity(routes.len());
    for route in &routes {
        files.push((
            format!("{}.conf", route.workshop_id),
            render_route(state, route, fleet_maintenance)?,
        ));
    }
    let digest = publish_files(&state.config.route_root, &files)?;
    let previous = replace_current(&state.config.route_root, &digest)?;
    let reloaded = async {
        docker_exec(state, &state.config.gateway_container, &["nginx", "-t"]).await?;
        docker_signal_container(state, &state.config.gateway_container, "HUP").await
    }
    .await;
    match reloaded {
        Ok(()) => {
            prune_generations(&state.config.route_root, &digest, previous.as_deref());
            Ok(json!({"outcome":"applied","routes":routes.len(),"rendered_digest":digest}))
        }
        Err(error) => {
            if let Some(previous) = previous {
                let _ = replace_current(&state.config.route_root, &previous);
            }
            Err(error)
        }
    }
}

/// Writes the rendered files into a content-addressed generation directory.
fn publish_files(root: &Path, files: &[(String, String)]) -> Result<String, DriverError> {
    let mut hasher = Sha256::new();
    for (name, body) in files {
        hasher.update(name.as_bytes());
        hasher.update([0]);
        hasher.update(body.as_bytes());
        hasher.update([0]);
    }
    let digest = format!("{:x}", hasher.finalize());
    let generation = format!("gen-{}", &digest[..16]);
    let directory = root.join(&generation);
    if directory.is_dir() {
        return Ok(generation);
    }
    let staging = root.join(format!(".staging-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&staging).map_err(DriverError::internal)?;
    for (name, body) in files {
        std::fs::write(staging.join(name), body).map_err(DriverError::internal)?;
    }
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))
            .map_err(DriverError::internal)?;
    }
    std::fs::rename(&staging, &directory).map_err(DriverError::internal)?;
    Ok(generation)
}

/// Points `current` at `generation` atomically and returns the previous target.
fn replace_current(root: &Path, generation: &str) -> Result<Option<String>, DriverError> {
    let current = root.join(CURRENT);
    let previous = std::fs::read_link(&current)
        .ok()
        .and_then(|target| target.to_str().map(str::to_owned));
    let temporary = root.join(format!(".current-{}", Uuid::new_v4().simple()));
    std::os::unix::fs::symlink(generation, &temporary).map_err(DriverError::internal)?;
    if let Err(error) = std::fs::rename(&temporary, &current) {
        let _ = std::fs::remove_file(&temporary);
        return Err(DriverError::internal(error));
    }
    Ok(previous.filter(|previous| previous != generation))
}

/// Removes every generation except the current and previous ones.
fn prune_generations(root: &Path, current: &str, previous: Option<&str>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let stale = (name.starts_with("gen-") && name != current && Some(name) != previous)
            || name.starts_with(".staging-")
            || name.starts_with(".current-");
        if stale {
            let path = entry.path();
            let _ = if path.is_dir() && !path.is_symlink() {
                std::fs::remove_dir_all(path)
            } else {
                std::fs::remove_file(path)
            };
        }
    }
}

#[cfg(test)]
pub(super) fn route_config_with_custom_hostnames(
    database_ref: &str,
    odoo_hostname: &str,
    paperless: Option<(&str, &str)>,
    paperless_read_only: bool,
    custom_hostnames: &[CustomHostnameRoute],
) -> String {
    route_config_for_upstream(
        database_ref,
        odoo_hostname,
        "odoo",
        paperless,
        paperless_read_only,
        custom_hostnames,
    )
}

pub(super) fn route_config_for_upstream(
    database_ref: &str,
    odoo_hostname: &str,
    odoo_container: &str,
    paperless: Option<(&str, &str)>,
    paperless_read_only: bool,
    custom_hostnames: &[CustomHostnameRoute],
) -> String {
    let custom_canonical = custom_hostnames
        .iter()
        .find(|route| route.canonical)
        .map(|route| route.hostname.as_str());
    let canonical = custom_canonical.unwrap_or(odoo_hostname);
    // The stable platform hostname remains a direct route because it is the registered
    // OIDC origin and the durable staff/back-office entry point. A custom canonical name
    // controls storefront redirects without invalidating that operational origin.
    let proxy_names = if custom_canonical.is_some() {
        vec![canonical, odoo_hostname]
    } else {
        vec![canonical]
    };
    let mut config = format!(
        "server {{\n  listen 8080;\n  server_name {};\n  location / {{\n    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-Host $host;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto $forwarded_proto;\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n    proxy_set_header X-Odoo-Dbfilter '^{}\\Z';\n    proxy_set_header X-Odoo-Database '{1}';\n    set $tenant_upstream \"{odoo_container}:8069\";\n    proxy_pass http://$tenant_upstream;\n  }}\n}}\n",
        proxy_names.join(" "),
        database_ref
    );
    let redirects = if custom_canonical.is_some() {
        custom_hostnames
            .iter()
            .filter(|route| !route.canonical)
            .map(|route| route.hostname.as_str())
            .collect::<Vec<_>>()
    } else {
        custom_hostnames
            .iter()
            .map(|route| route.hostname.as_str())
            .collect::<Vec<_>>()
    };
    if !redirects.is_empty() {
        config.push_str(&format!(
            "server {{\n  listen 8080;\n  server_name {};\n  return 308 https://{canonical}$request_uri;\n}}\n",
            redirects.join(" ")
        ));
    }
    if let Some((paperless_hostname, paperless_container)) = paperless {
        let mutation_gate = if paperless_read_only {
            "    limit_except GET HEAD OPTIONS { deny all; }\n"
        } else {
            ""
        };
        config.push_str(&format!(
            "server {{\n  listen 8080;\n  server_name {paperless_hostname};\n  location / {{\n{mutation_gate}    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-Host $host;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto $forwarded_proto;\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n    set $tenant_upstream \"{paperless_container}:8000\";\n    proxy_pass http://$tenant_upstream;\n  }}\n}}\n"
        ));
    }
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generations_are_content_addressed_and_the_selector_swaps_atomically() {
        let root = std::env::temp_dir().join(format!("mb-routes-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let first = publish_files(&root, &[("a.conf".into(), "one".into())]).unwrap();
        assert_eq!(
            publish_files(&root, &[("a.conf".into(), "one".into())]).unwrap(),
            first
        );
        assert_eq!(replace_current(&root, &first).unwrap(), None);
        let second = publish_files(&root, &[("a.conf".into(), "two".into())]).unwrap();
        assert_ne!(first, second);
        assert_eq!(
            replace_current(&root, &second).unwrap(),
            Some(first.clone())
        );
        assert_eq!(
            std::fs::read_to_string(root.join(CURRENT).join("a.conf")).unwrap(),
            "two"
        );
        let third = publish_files(&root, &[]).unwrap();
        replace_current(&root, &third).unwrap();
        prune_generations(&root, &third, Some(&second));
        assert!(!root.join(&first).exists());
        assert!(root.join(&second).exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn maintenance_answers_every_workshop_hostname_with_503() {
        let config = maintenance_config(&["a.example.test", "docs-a.example.test"]);
        assert!(config.contains("server_name a.example.test docs-a.example.test;"));
        assert!(config.contains("return 503;"));
    }

    #[test]
    fn custom_canonical_keeps_the_platform_oidc_origin_routable() {
        let config = route_config_with_custom_hostnames(
            "mb_0123456789abcdef0123456789abcdef",
            "atelier.makersbrain.test",
            None,
            false,
            &[
                CustomHostnameRoute {
                    hostname: "shop.atelier.test".into(),
                    canonical: true,
                },
                CustomHostnameRoute {
                    hostname: "www.atelier.test".into(),
                    canonical: false,
                },
            ],
        );
        assert!(config.contains("server_name shop.atelier.test atelier.makersbrain.test;"));
        assert!(config.contains(
            "server_name www.atelier.test;\n  return 308 https://shop.atelier.test$request_uri;"
        ));
        assert!(!config.contains("server_name atelier.makersbrain.test;\n  return 308"));
    }
}
