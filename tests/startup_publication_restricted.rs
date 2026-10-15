//! Cross-layer empty-fleet protocol regression using the real restricted driver role.
use control_driver::route_set_generation_fs::{
    RouteSetGenerationDirectory, RouteSetGenerationIntent,
};
use control_persistence::Store;
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use std::os::unix::fs::PermissionsExt;
use uuid::Uuid;
type StartupAdmissionRow = (
    String,
    Option<Uuid>,
    Option<Uuid>,
    Option<i64>,
    Option<i32>,
    Option<String>,
);

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn empty_generation_v1_startup_completes_as_restricted_driver() {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").unwrap();
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .unwrap();
    sqlx::query("do $$ begin if not exists(select 1 from pg_roles where rolname='control_driver_ledger') then create role control_driver_ledger nologin; end if; end $$").execute(&admin).await.unwrap();
    let name = format!("startup_restricted_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("create database {name}")))
        .execute(&admin)
        .await
        .unwrap();
    let url = format!("{}{name}", &admin_url[..=admin_url.rfind('/').unwrap()]);
    let store = Store::connect(&url).await.unwrap();
    control_persistence::migrate_embedded_registry(&store)
        .await
        .unwrap();
    sqlx::query("update control.route_set_publication_protocol_state set normal_ready=true,recovery_ready=true,startup_ready=true,release_ready=true,mode='generation_v1',activation_epoch=1,activated_at=now(),updated_at=now() where singleton").execute(store.pool()).await.unwrap();
    let mut connection = store.pool().acquire().await.unwrap();
    sqlx::query("set role control_driver_ledger")
        .execute(&mut *connection)
        .await
        .unwrap();
    let boot = Uuid::new_v4();
    let owner = Uuid::new_v4();
    let execution = Uuid::new_v4();
    let global = Uuid::new_v4();
    let route = Uuid::new_v4();
    let (outcome,publication,effect,fence,count,selector):StartupAdmissionRow=sqlx::query_as("select outcome,publication_id,effect_run_id,global_fence_token,snapshot_count,selector from control.admit_route_set_startup_publication($1,'restricted-empty',repeat('b',64),$2,$3,$4,$5,300,1::smallint)")
        .bind(boot).bind(owner).bind(execution).bind(global).bind(route).fetch_one(&mut *connection).await.unwrap();
    assert_eq!(outcome, "acquired");
    assert_eq!(count, Some(0));
    let publication = publication.unwrap();
    let effect = effect.unwrap();
    let fence = fence.unwrap();
    let selector = selector.unwrap();
    let prior:String=sqlx::query_scalar("select control.record_route_set_startup_prior($1,$2,$3,$4,$5,$6,'generations/boot-live',71,72,null)")
        .bind(publication).bind(owner).bind(execution).bind(global).bind(route).bind(fence).fetch_one(&mut *connection).await.unwrap();
    assert_eq!(prior, "recorded");
    let renewed: bool = sqlx::query_scalar(
        "select control.renew_route_set_startup_publication($1,$2,$3,$4,$5,$6,300)",
    )
    .bind(publication)
    .bind(owner)
    .bind(execution)
    .bind(global)
    .bind(route)
    .bind(fence)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert!(renewed, "restricted role can renew generation-v1 authority");
    let root = std::env::temp_dir().join(format!("startup-generation-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o750)).unwrap();
    std::fs::create_dir(root.join("generations")).unwrap();
    std::fs::set_permissions(
        root.join("generations"),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    let intent = RouteSetGenerationIntent::new_startup(publication, effect, fence).unwrap();
    let mut generation = RouteSetGenerationDirectory::create_or_open(&root, intent).unwrap();
    let plan = generation.begin_seal().unwrap().finish().unwrap();
    let sealed = generation.seal(plan).unwrap();
    let evidence = sealed.evidence();
    assert_eq!(selector, evidence.selector.target());
    assert_eq!(evidence.route_count, 0);
    let digest = &evidence.identity.route_set_digest;
    let sql_digest: String = sqlx::query_scalar("select control.route_set_publication_digest($1)")
        .bind(publication)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(
        *digest, sql_digest,
        "shared filesystem and SQL generation digest"
    );
    let sealed_result: String = sqlx::query_scalar(
        "select control.seal_route_set_startup_publication($1,$2,$3,$4,$5,$6,0,0,$7,$8,$9)",
    )
    .bind(publication)
    .bind(owner)
    .bind(execution)
    .bind(global)
    .bind(route)
    .bind(fence)
    .bind(digest)
    .bind(i64::try_from(evidence.selector.directory_device()).unwrap())
    .bind(i64::try_from(evidence.selector.directory_inode()).unwrap())
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(sealed_result, "sealed");
    let started: String =
        sqlx::query_scalar("select control.start_route_set_startup_publication($1,$2,$3,$4,$5,$6)")
            .bind(publication)
            .bind(owner)
            .bind(execution)
            .bind(global)
            .bind(route)
            .bind(fence)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(started, "started");
    let observed: String = sqlx::query_scalar(
        "select control.observe_route_set_startup_publication($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(publication)
    .bind(owner)
    .bind(execution)
    .bind(global)
    .bind(route)
    .bind(fence)
    .bind(&selector)
    .bind(serde_json::to_value(&evidence.identity).unwrap())
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(observed, "observed");
    let (finished,response):(String,Value)=sqlx::query_as("select outcome,response from control.finish_route_set_startup_publication($1,$2,$3,$4,$5,$6)")
        .bind(publication).bind(owner).bind(execution).bind(global).bind(route).bind(fence).fetch_one(&mut *connection).await.unwrap();
    assert_eq!(finished, "applied");
    assert_eq!(response["workshop_count"], 0);
    assert_eq!(response["projection_set_digest"], *digest);
    let (replayed,replayed_response):(String,Value)=sqlx::query_as("select outcome,response from control.finish_route_set_startup_publication($1,$2,$3,$4,$5,$6)")
        .bind(publication).bind(owner).bind(execution).bind(global).bind(route).bind(fence).fetch_one(&mut *connection).await.unwrap();
    assert_eq!(replayed, "replay");
    assert_eq!(replayed_response, response);
    let helper: String = sqlx::query_scalar(
        "select control.route_set_startup_terminal_decision_digest($1,$2,$3,'prior',$4)",
    )
    .bind(publication)
    .bind(fence)
    .bind(global)
    .bind(digest)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(helper.len(), 64);
    assert!(helper.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(
        sqlx::query("select * from control.workshop_route_set_publications")
            .execute(&mut *connection)
            .await
            .is_err()
    );
    drop(connection);
    store.pool().close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("drop database {name}")))
        .execute(&admin)
        .await
        .unwrap();
    std::fs::set_permissions(root.join(&selector), std::fs::Permissions::from_mode(0o750)).unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn exact_owner_aborts_before_candidate_creation_without_expiry() {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").unwrap();
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .unwrap();
    sqlx::query("do $$ begin if not exists(select 1 from pg_roles where rolname='control_driver_ledger') then create role control_driver_ledger nologin; end if; end $$").execute(&admin).await.unwrap();
    let name = format!("startup_restricted_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("create database {name}")))
        .execute(&admin)
        .await
        .unwrap();
    let url = format!("{}{name}", &admin_url[..=admin_url.rfind('/').unwrap()]);
    let store = Store::connect(&url).await.unwrap();
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator.run(store.pool()).await.unwrap();
    sqlx::query("update control.route_set_publication_protocol_state set normal_ready=true,recovery_ready=true,startup_ready=true,release_ready=true,mode='generation_v1',activation_epoch=1,activated_at=now(),updated_at=now() where singleton").execute(store.pool()).await.unwrap();
    let mut connection = store.pool().acquire().await.unwrap();
    sqlx::query("set role control_driver_ledger")
        .execute(&mut *connection)
        .await
        .unwrap();
    let boot = Uuid::new_v4();
    let owner = Uuid::new_v4();
    let execution = Uuid::new_v4();
    let global = Uuid::new_v4();
    let route = Uuid::new_v4();
    let (outcome,publication,effect,fence,count,selector):StartupAdmissionRow=sqlx::query_as("select outcome,publication_id,effect_run_id,global_fence_token,snapshot_count,selector from control.admit_route_set_startup_publication($1,'restricted-empty',repeat('b',64),$2,$3,$4,$5,300,1::smallint)")
        .bind(boot).bind(owner).bind(execution).bind(global).bind(route).fetch_one(&mut *connection).await.unwrap();
    assert_eq!(outcome, "acquired");
    assert_eq!(count, Some(0));
    let publication = publication.unwrap();
    let effect = effect.unwrap();
    let fence = fence.unwrap();
    let selector = selector.unwrap();

    let root = std::env::temp_dir().join(format!("startup-abort-{}", Uuid::new_v4()));
    std::fs::create_dir_all(root.join("generations/boot-live")).unwrap();
    for path in [
        &root,
        &root.join("generations"),
        &root.join("generations/boot-live"),
    ] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    std::os::unix::fs::symlink("generations/boot-live", root.join("current")).unwrap();
    let boot_prior = control_driver::route_generation_fs::observe_current_selector(&root).unwrap();
    let mut generation = RouteSetGenerationDirectory::create_or_open(
        &root,
        RouteSetGenerationIntent::new_startup(Uuid::new_v4(), Uuid::new_v4(), 1).unwrap(),
    )
    .unwrap();
    let plan = generation.begin_seal().unwrap().finish().unwrap();
    let sealed = generation.seal(plan).unwrap();
    let prior = sealed.evidence().clone();
    sealed.publish(&boot_prior).unwrap();
    assert!(!root.join(&selector).exists());
    let identity = serde_json::to_value(&prior.identity).unwrap();
    let recorded: String = sqlx::query_scalar(
        "select control.record_route_set_startup_prior($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(publication)
    .bind(owner)
    .bind(execution)
    .bind(global)
    .bind(route)
    .bind(fence)
    .bind(prior.selector.target())
    .bind(prior.selector.directory_device() as i64)
    .bind(prior.selector.directory_inode() as i64)
    .bind(&identity)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(recorded, "recorded");
    let proof = serde_json::json!({"selector":prior.selector.target(),"directory_device":prior.selector.directory_device(),"directory_inode":prior.selector.directory_inode(),"loaded_identity":identity,"candidate_absent":true});
    for (token, mut evidence) in [(Uuid::new_v4(), proof.clone()), (execution, proof.clone())] {
        if token == execution {
            evidence["candidate_absent"] = serde_json::json!(false);
        }
        let rejected: bool = sqlx::query_scalar(
            "select control.abort_route_set_startup_prepublication($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(publication)
        .bind(owner)
        .bind(token)
        .bind(global)
        .bind(route)
        .bind(fence)
        .bind(evidence)
        .fetch_one(&mut *connection)
        .await
        .unwrap();
        assert!(!rejected);
    }
    for _ in 0..2 {
        let aborted: bool = sqlx::query_scalar(
            "select control.abort_route_set_startup_prepublication($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(publication)
        .bind(owner)
        .bind(execution)
        .bind(global)
        .bind(route)
        .bind(fence)
        .bind(&proof)
        .fetch_one(&mut *connection)
        .await
        .unwrap();
        assert!(aborted);
    }
    let terminal:(String,String,i64)=sqlx::query_as("select g.state,e.state,(select count(*) from control.route_set_startup_prepublication_aborts) from control.deployment_driver_resource_leases g cross join control.workshop_route_effect_runs e where g.resource_key='runtime/shared-odoo' and e.id=$1").bind(effect).fetch_one(store.pool()).await.unwrap();
    assert_eq!(terminal, ("idle".into(), "cancelled".into(), 1));
    assert_eq!(
        control_driver::route_generation_fs::observe_current_selector(&root).unwrap(),
        prior.selector
    );
    drop(connection);
    store.pool().close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("drop database {name}")))
        .execute(&admin)
        .await
        .unwrap();
    std::fs::set_permissions(
        root.join(prior.selector.target()),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
