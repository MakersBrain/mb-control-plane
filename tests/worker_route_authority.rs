fn production(source: &'static str) -> &'static str {
    source
        .split("\n#[cfg(test)]\nmod tests")
        .next()
        .unwrap_or(source)
}

fn section<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source
        .split(start)
        .nth(1)
        .unwrap_or_else(|| panic!("missing source marker {start:?}"))
        .split(end)
        .next()
        .unwrap_or_else(|| panic!("missing source marker {end:?}"))
}

fn startup_route_root_accesses_are_safe(source: &str) -> bool {
    let lines = source.lines().collect::<Vec<_>>();
    lines.iter().enumerate().all(|(index, line)| {
        if !line.contains("config.route_root") {
            return true;
        }
        let context = lines[index.saturating_sub(2)..=index].join("\n");
        context.contains("selected_route_root(")
            || context.contains("startup_generation_fs::")
            || context.contains("StartupGenerationDirectory::create(")
            || context.contains("SharedOdooHostGuard::acquire(")
            || context.contains("reconcile_interrupted_startup_publications(")
    })
}

#[test]
fn generic_driver_actions_have_no_physical_route_writer() {
    let driver = production(include_str!("../src/docker_driver.rs"));
    let gateway = production(include_str!("../src/docker_driver/gateway.rs"));

    let provision = section(
        driver,
        "async fn provision(",
        "async fn apply_route_projection(",
    );
    assert!(!provision.contains("write_routes("));
    assert!(!provision.contains("apply_fenced_routes("));
    assert!(!provision.contains("replace_route_config("));

    let restriction = section(
        gateway,
        "pub(super) async fn restrict_capability(",
        "#[cfg(test)]",
    );
    assert!(!restriction.contains("write_gateway_file("));
    assert!(!restriction.contains("replace_route_config("));
    assert!(!restriction.contains("reload_gateway_runtime("));

    assert!(driver.contains("\"route-project\" => {"));
    assert_eq!(
        driver.matches("apply_route_projection(").count(),
        2,
        "only the function definition and dedicated route-project dispatch may apply a route"
    );
}

#[test]
fn shared_worker_materializer_owns_modes_and_commits_before_route_io() {
    let worker = production(include_str!("../src/worker.rs"));
    let routes = production(include_str!("../src/workers/routes.rs"));
    assert_eq!(
        routes
            .matches("materialize_workshop_route_projection")
            .count(),
        1,
        "provisioning and module changes must share one projection materializer"
    );
    assert!(routes.contains("when module.state in ('installing','enabled') then 'read_write'"));
    assert!(routes.contains("when module.state in ('restricting','restricted') then 'read_only'"));
    assert!(routes.contains("\"route-project\""));

    let mut remaining = worker;
    let mut producers = 0;
    while let Some(materialized) = remaining.find("crate::workers::routes::materialize(") {
        let after_materialize = &remaining[materialized..];
        let commit = after_materialize
            .find(".commit()")
            .expect("the source transaction must commit explicitly");
        let route_io = after_materialize
            .find("crate::workers::routes::apply(")
            .expect("materialized projections must use the dedicated driver action");
        assert!(
            commit < route_io,
            "no worker transaction may span deployment-driver route I/O"
        );
        producers += 1;
        remaining = &after_materialize["crate::workers::routes::materialize(".len()..];
    }
    assert!(
        producers >= 3,
        "provision, enable, and restrict must project routes"
    );
}

#[test]
fn recovery_maintenance_is_worker_orchestrated_and_never_restores_backup_bytes() {
    let worker = production(include_str!("../src/workers/lifecycle.rs"));
    let recovery = production(include_str!("../src/docker_driver/recovery.rs"));
    let lifecycle = section(
        recovery,
        "pub(super) async fn lifecycle(",
        "pub(super) async fn apply_restored_erasure(",
    );
    assert!(!lifecycle.contains("enter_workshop_maintenance("));
    assert!(!lifecycle.contains("leave_workshop_maintenance("));
    assert!(worker.contains("\"route-maintenance-enter\""));
    assert!(worker.contains("\"route-maintenance-exit\""));
    let run = section(worker, "pub(crate) async fn run(", "async fn prepare(");
    assert!(
        run.find("finalize(").unwrap() < run.rfind("exit_maintenance(").unwrap(),
        "maintenance exit must follow restore finalization"
    );
    let finalize = section(
        worker,
        "async fn finalize(",
        "async fn replay_restored_erasures(",
    );
    assert!(finalize.contains("replay_restored_erasures("));

    let exit = section(
        recovery,
        "pub(super) async fn apply_recovery_maintenance_exit(",
        "pub(super) async fn leave_workshop_maintenance(",
    );
    assert!(exit.contains("route_projection::RouteProjection::parse_optional("));
    assert!(exit.contains("projection.render("));
    assert!(!exit.contains("route_config_for_upstream("));
    assert!(!exit.contains("recovery.bak"));
    assert!(!exit.contains("std::fs::read("));
}

#[test]
fn startup_route_snapshot_uses_gap_free_bounded_keyset_pages() {
    let migration = include_str!("../migrations/0013_route_effect_authority.sql");
    let database_reader = section(
        migration,
        "create or replace function control.read_startup_route_rebuild_batch(",
        "-- Initialize only an uninitialized reservation",
    );
    assert!(
        database_reader
            .contains("p_after_workshop is null or reservation.workshop_id>p_after_workshop")
    );
    assert!(database_reader.contains("order by reservation.workshop_id limit p_limit"));
    assert!(database_reader.contains("p_limit between 1 and 500"));
}

#[test]
fn every_route_effect_resolves_the_selected_generation_boundary() {
    for (name, source) in [
        (
            "gateway",
            production(include_str!("../src/docker_driver/gateway.rs")),
        ),
        (
            "recovery",
            production(include_str!("../src/docker_driver/recovery.rs")),
        ),
        (
            "release",
            production(include_str!("../src/docker_driver/release.rs")),
        ),
    ] {
        assert_eq!(
            source.matches("config.route_root").count(),
            source
                .matches("selected_route_root(&state.config.route_root)")
                .count(),
            "{name} contains a route-root access outside the selected generation boundary"
        );
    }

    let startup = production(include_str!("../src/docker_driver/startup.rs"));
    assert!(
        startup_route_root_accesses_are_safe(startup),
        "startup route-root access must use the selected boundary, descriptor-safe generation API, or host guard"
    );
    assert!(startup_route_root_accesses_are_safe(
        "let selected = selected_route_root(&state.config.route_root)?;"
    ));
    assert!(!startup_route_root_accesses_are_safe(
        "std::fs::write(&state.config.route_root, bytes)?;"
    ));
    assert!(!startup_route_root_accesses_are_safe(
        "let route_root = &state.config.route_root;\nstd::fs::write(route_root, bytes)?;"
    ));

    let gateway = include_str!("../deploy/gateway.conf");
    assert!(gateway.contains("include /etc/nginx/tenants/current/*.conf;"));
    assert!(!gateway.contains("include /etc/nginx/tenants/*.conf;"));

    let reset = include_str!("../deploy/gateway-route-reset.sh");
    for step in [
        "mkdir -p /routes/generations/boot-live",
        "ln -s generations/boot-live /routes/current.next",
        "mv -Tf /routes/current.next /routes/current",
    ] {
        assert!(
            reset.contains(step),
            "route reset is missing atomic selector step {step}"
        );
    }
}
