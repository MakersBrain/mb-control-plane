use control_domain::modules::CATALOG;
use control_persistence::{MigrationError, Store};
use serde::Deserialize;
use sqlx::AssertSqlSafe;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[derive(Deserialize)]
struct CatalogManifest {
    postgres_major: i32,
    relations: Vec<String>,
    catalog: std::collections::BTreeMap<String, CatalogFingerprint>,
}

#[derive(Deserialize)]
struct CatalogFingerprint {
    count: i64,
    digest: String,
}

fn database_url(admin_url: &str, database: &str) -> String {
    let mut url = url::Url::parse(admin_url).expect("CONTROL_TEST_ADMIN_URL must be a URL");
    url.set_path(database);
    url.to_string()
}

async fn create_database(admin_url: &str, database: &str) -> sqlx::PgPool {
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(admin_url)
        .await
        .expect("connect test PostgreSQL administrator");
    sqlx::query(AssertSqlSafe(format!("create database \"{database}\"")))
        .execute(&admin)
        .await
        .expect("create disposable schema-epoch database");
    admin
}

async fn drop_database(admin: &sqlx::PgPool, database: &str) {
    sqlx::query(AssertSqlSafe(format!(
        "drop database \"{database}\" with (force)"
    )))
    .execute(admin)
    .await
    .expect("drop disposable schema-epoch database");
}

/// Runtime roles are cluster-wide, so a test that fails before dropping them
/// must not make every later test fail on `role already exists`.
const RUNTIME_ROLES: [&str; 13] = [
    "control_api",
    "control_tenant_api",
    "control_backup_scheduler",
    "control_driver_ledger",
    "control_email_worker",
    "control_inventory_worker",
    "control_invoice_worker",
    "control_lifecycle_worker",
    "control_membership_worker",
    "control_provisioning_worker",
    "control_reconciliation_worker",
    "control_release_worker",
    "control_privacy_worker",
];

async fn create_runtime_roles(admin: &sqlx::PgPool) {
    for role in RUNTIME_ROLES {
        sqlx::query(AssertSqlSafe(format!(
            "do $$ begin
               if not exists(select 1 from pg_roles where rolname='{role}') then
                 create role {role};
               end if;
             end $$"
        )))
        .execute(admin)
        .await
        .expect("create runtime roles for complete ACL catalog assertion");
    }
}

async fn drop_runtime_roles(admin: &sqlx::PgPool) {
    for role in RUNTIME_ROLES {
        // A role may still own privileges in a database an earlier failed test
        // left behind; leave it for the next test's idempotent creation.
        let _ = sqlx::query(AssertSqlSafe(format!("drop role if exists {role}")))
            .execute(admin)
            .await;
    }
}

#[tokio::test]
#[ignore = "requires a PostgreSQL 17 CONTROL_TEST_ADMIN_URL with CREATEDB"]
async fn blank_database_migrates_and_second_startup_is_a_no_op() {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").expect("CONTROL_TEST_ADMIN_URL");
    let database = format!("control_epoch_{}", Uuid::new_v4().simple());
    let admin = create_database(&admin_url, &database).await;
    let store = Store::connect(&database_url(&admin_url, &database))
        .await
        .expect("connect disposable database");

    control_persistence::migrate_embedded_registry(&store)
        .await
        .expect("apply fresh baseline");
    let embedded_migrations = i64::try_from(sqlx::migrate!("./migrations").iter().count()).unwrap();
    let first = sqlx::query_as::<_, (i64, i64, i64)>(
        "select
            (select count(*) from public._sqlx_migrations),
            (select count(*) from control.capability_registry_versions where active),
            (select count(*) from control.capability_registry_entries)",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(first.0, embedded_migrations);
    assert_eq!(first.1, 1);
    assert_eq!(first.2, i64::try_from(CATALOG.len()).unwrap());

    control_persistence::migrate_embedded_registry(&store)
        .await
        .expect("second migration startup");
    let second: i64 = sqlx::query_scalar("select count(*) from public._sqlx_migrations")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(
        second, embedded_migrations,
        "the second startup must not append a ledger row"
    );
    store.pool().close().await;
    drop_database(&admin, &database).await;
}

#[test]
fn release_generation_retention_migration_keeps_the_boundary_dormant_and_fenced() {
    let migration = include_str!("../migrations/0038_release_generation_retention.sql");
    for required in [
        "fleet_release_generation_retention_subjects",
        "fleet_release_generation_retention_claims",
        "fleet_release_generation_retention_attempts",
        "generation_retention_protected_selectors",
        "discover_fleet_release_generation_retention_candidates",
        "claim_fleet_release_generation_retention",
        "renew_fleet_release_generation_retention_claim",
        "finish_fleet_release_generation_retention",
        "authority_kind='release-retention'",
        "mode='generation_v1'",
        "claim_token_digest",
        "protected_current",
        "identity_mismatch",
    ] {
        assert!(migration.contains(required), "missing {required}");
    }
    assert!(
        migration.contains("after insert on control.fleet_release_route_publication_completions")
    );
    assert!(
        migration
            .contains("after insert on control.fleet_release_route_publication_recovery_terminals")
    );
    assert!(migration.contains("on conflict(driver_operation_id,overlay_kind) do nothing"));
    assert!(
        migration.contains("p_evidence ?& array['observed_target_device','observed_target_inode'")
    );
    assert!(!migration.contains("grant select"));
    assert!(!migration.contains("grant insert"));
    assert!(!migration.contains("grant update"));
    assert!(!migration.contains("grant delete"));
}

#[test]
fn interrupted_release_snapshot_reader_is_claim_authenticated_and_function_only() {
    let migration =
        include_str!("../migrations/0039_interrupted_release_route_snapshot_reader.sql");
    for required in [
        "create function control.read_interrupted_immutable_release_route_snapshot_batch",
        "security definer set search_path=pg_catalog,control",
        "control.lock_immutable_release_route_recovery_claim",
        "claim_lost",
        "wrong_phase",
        "complete",
        "claimed",
        "v_claim.claim_mode<>'forward_only'",
        "v_publication.phase<>'quarantined'",
        "v_publication.interrupted_phase<>'candidate_staging'",
        "v_publication.external_effects_started_at is null",
        "control.fleet_release_route_snapshots",
        "control.fleet_release_route_snapshot_items",
        "control.fleet_release_route_publication_owners",
        "control.fleet_release_route_publication_recovery_route_heads",
        "p_limit<1 or p_limit>500",
        "00000000-0000-0000-0000-000000000000",
        "order by item.workshop_id limit p_limit",
        "to control_driver_ledger",
    ] {
        assert!(migration.contains(required), "missing {required}");
    }
    assert_eq!(migration.matches("create function ").count(), 1);
    assert!(!migration.contains("create table"));
    assert!(!migration.contains("grant select"));
    assert!(!migration.contains("grant insert"));
    assert!(!migration.contains("grant update"));
    assert!(!migration.contains("grant delete"));
}

#[test]
fn interrupted_release_runtime_expectation_is_dormant_fenced_and_fail_closed() {
    let migration = include_str!("../migrations/0040_interrupted_release_runtime_expectation.sql");
    for required in [
        "create function control.read_interrupted_immutable_release_runtime_expectation",
        "security definer set search_path=pg_catalog,control",
        "control.lock_immutable_release_route_recovery_claim",
        "claim_lost",
        "wrong_phase",
        "state_drift",
        "claimed",
        "v_claim.claim_mode<>'forward_only'",
        "v_publication.phase<>'quarantined'",
        "v_global.state<>'quarantined'",
        "v_intent_count<>1",
        "v_intent.prepared_tenants is distinct from v_prepared",
        "rename to resolve_interrupted_immutable_release_route_publication_unsafe_v1",
        "rename to finish_interrupted_immutable_release_route_publication_unsafe_v1",
        "return 'unsupported_resolution'",
        "resolution_kind<>'unstarted'",
        "not valid",
        "to control_driver_ledger",
    ] {
        assert!(migration.contains(required), "missing {required}");
    }
    assert!(!migration.contains("grant select"));
    assert!(!migration.contains("grant insert"));
    assert!(!migration.contains("grant update"));
    assert!(!migration.contains("grant delete"));
}

#[test]
fn interrupted_release_runtime_receipt_and_review_are_separate_capabilities() {
    let migration =
        include_str!("../migrations/0041_interrupted_release_runtime_receipt_review.sql");
    for required in [
        "fleet_release_route_publication_recovery_runtime_observations",
        "fleet_release_route_publication_recovery_reviews",
        "record_interrupted_immutable_release_runtime_observation",
        "authorize_interrupted_immutable_release_route_candidate_from_observation",
        "runtime_observation_required",
        "resolve_interrupted_immutable_release_route_publication_without_runtime_receipt_v2",
        "review_interrupted_immutable_release_runtime_observation",
        "finish_reviewed_interrupted_immutable_release_route_publication",
        "release_route_recovery_runtime_observation_digest",
        "release_route_recovery_review_digest",
        "resolution_digest",
        "accept_candidate",
        "keep_quarantined",
        "security definer set search_path=pg_catalog,control",
        "to control_driver_ledger",
        "to control_release_worker",
    ] {
        assert!(migration.contains(required), "missing {required}");
    }
    assert!(migration.contains("before update or delete"));
    assert!(migration.contains("valid_immutable_release_route_completion_response"));
    assert!(!migration.contains("grant select"));
    assert!(!migration.contains("grant insert"));
    assert!(!migration.contains("grant update"));
    assert!(!migration.contains("grant delete"));
}

#[tokio::test]
#[ignore = "requires a PostgreSQL 17 CONTROL_TEST_ADMIN_URL with CREATEDB"]
async fn old_epoch_ledger_fails_closed_without_modification() {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").expect("CONTROL_TEST_ADMIN_URL");
    let database = format!("control_old_epoch_{}", Uuid::new_v4().simple());
    let admin = create_database(&admin_url, &database).await;
    let url = database_url(&admin_url, &database);
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    sqlx::query(
        "create table public._sqlx_migrations(
            version bigint primary key,description text not null,
            installed_on timestamptz not null default now(),success boolean not null,
            checksum bytea not null,execution_time bigint not null
         )",
    )
    .execute(&pool)
    .await
    .unwrap();
    let old_checksum = vec![0_u8; 48];
    sqlx::query(
        "insert into public._sqlx_migrations
         (version,description,success,checksum,execution_time)
         values(1,'control plane',true,$1,1)",
    )
    .bind(&old_checksum)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let store = Store::connect(&url).await.unwrap();
    let error = control_persistence::migrate_embedded_registry(&store)
        .await
        .expect_err("old epoch must fail closed");
    assert!(matches!(error, MigrationError::EmbeddedMigration));
    let ledger =
        sqlx::query_as::<_, (i64, Vec<u8>)>("select version,checksum from public._sqlx_migrations")
            .fetch_all(store.pool())
            .await
            .unwrap();
    assert_eq!(ledger, vec![(1, old_checksum)]);
    let schema_created: bool = sqlx::query_scalar(
        "select exists(select 1 from information_schema.schemata where schema_name='control')",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert!(!schema_created, "refusal must happen before baseline DDL");
    store.pool().close().await;
    drop_database(&admin, &database).await;
}

#[tokio::test]
#[ignore = "requires a PostgreSQL 17 CONTROL_TEST_ADMIN_URL with CREATEDB"]
async fn fresh_catalog_matches_the_curated_baseline_manifest() {
    let expected: CatalogManifest =
        serde_json::from_str(include_str!("control_plane_catalog.json")).unwrap();
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").expect("CONTROL_TEST_ADMIN_URL");
    let database = format!("control_catalog_{}", Uuid::new_v4().simple());
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .unwrap();
    create_runtime_roles(&admin).await;
    sqlx::query(AssertSqlSafe(format!("create database \"{database}\"")))
        .execute(&admin)
        .await
        .unwrap();
    let store = Store::connect(&database_url(&admin_url, &database))
        .await
        .unwrap();
    control_persistence::migrate_embedded_registry(&store)
        .await
        .unwrap();
    let server_major: i32 =
        sqlx::query_scalar("select current_setting('server_version_num')::integer / 10000")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(server_major, expected.postgres_major);
    let relations = sqlx::query_scalar::<_, String>(
        "select c.relname from pg_class c join pg_namespace n on n.oid=c.relnamespace
         where n.nspname='control' and c.relkind in ('r','v') order by c.relname",
    )
    .fetch_all(store.pool())
    .await
    .unwrap();

    let actual = sqlx::query_as::<_, (String, i64, String)>(
        "with
         columns as (
           select jsonb_agg(jsonb_build_object(
             'table',c.relname,'name',a.attname,'type',format_type(a.atttypid,a.atttypmod),
             'nullable',not a.attnotnull,'default',pg_get_expr(d.adbin,d.adrelid)
           ) order by c.relname,a.attnum) value,count(*) count
           from pg_attribute a join pg_class c on c.oid=a.attrelid
           join pg_namespace n on n.oid=c.relnamespace
           left join pg_attrdef d on d.adrelid=a.attrelid and d.adnum=a.attnum
           where n.nspname='control' and c.relkind in ('r','v')
             and a.attnum>0 and not a.attisdropped
         ), constraints as (
           select jsonb_agg(jsonb_build_object(
             'table',c.relname,'name',con.conname,
             'definition',pg_get_constraintdef(con.oid,true)
           ) order by c.relname,con.conname) value,count(*) count
           from pg_constraint con join pg_class c on c.oid=con.conrelid
           join pg_namespace n on n.oid=c.relnamespace where n.nspname='control'
         ), indexes as (
           select jsonb_agg(jsonb_build_object('name',i.relname,'definition',pg_get_indexdef(i.oid))
             order by i.relname) value,count(*) count
           from pg_class i join pg_namespace n on n.oid=i.relnamespace
           where n.nspname='control' and i.relkind='i'
         ), functions as (
           select jsonb_agg(jsonb_build_object(
             'name',p.proname,'arguments',pg_get_function_identity_arguments(p.oid),
             'security_definer',p.prosecdef,'config',p.proconfig
           ) order by p.proname,pg_get_function_identity_arguments(p.oid)) value,count(*) count
           from pg_proc p join pg_namespace n on n.oid=p.pronamespace
           where n.nspname='control'
         ), triggers as (
           select jsonb_agg(jsonb_build_object(
             'table',c.relname,'name',t.tgname,'definition',pg_get_triggerdef(t.oid,true)
           ) order by c.relname,t.tgname) value,count(*) count
           from pg_trigger t join pg_class c on c.oid=t.tgrelid
           join pg_namespace n on n.oid=c.relnamespace
           where n.nspname='control' and not t.tgisinternal
         ), privileges as (
           select 'schema'::text object_type,n.nspname object_name,
             case when acl.grantee=n.nspowner then 'OWNER'
                  when acl.grantee=0 then 'PUBLIC' else role.rolname end grantee,
             acl.privilege_type::text privilege
           from pg_namespace n
           cross join lateral aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) acl
           left join pg_roles role on role.oid=acl.grantee
           where n.nspname='control'
           union all
           select case object.relkind when 'S' then 'sequence' when 'v' then 'view' else 'table' end,
             namespace.nspname||'.'||object.relname,
             case when acl.grantee=object.relowner then 'OWNER'
                  when acl.grantee=0 then 'PUBLIC' else role.rolname end,
             acl.privilege_type::text
           from pg_class object join pg_namespace namespace on namespace.oid=object.relnamespace
           cross join lateral aclexplode(coalesce(object.relacl,acldefault(
             case when object.relkind='S' then 'S'::\"char\" else 'r'::\"char\" end,
             object.relowner))) acl
           left join pg_roles role on role.oid=acl.grantee
           where namespace.nspname='control' and object.relkind in ('r','v','S')
           union all
           select 'function',namespace.nspname||'.'||procedure.proname||'('||
             pg_get_function_identity_arguments(procedure.oid)||')',
             case when acl.grantee=procedure.proowner then 'OWNER'
                  when acl.grantee=0 then 'PUBLIC' else role.rolname end,
             acl.privilege_type::text
           from pg_proc procedure join pg_namespace namespace on namespace.oid=procedure.pronamespace
           cross join lateral aclexplode(coalesce(procedure.proacl,acldefault('f',procedure.proowner))) acl
           left join pg_roles role on role.oid=acl.grantee
           where namespace.nspname='control'
         ), privilege_value as (
           select jsonb_agg(jsonb_build_object(
             'object_type',object_type,'object_name',object_name,
             'grantee',grantee,'privilege',privilege
           ) order by object_type,object_name,grantee,privilege) value,count(*) count
           from privileges
         ), default_privileges as (
           select kinds.name,
             coalesce(jsonb_agg(jsonb_build_object(
               'grantee',case when acl.grantee=owner.oid then 'OWNER'
                              when acl.grantee=0 then 'PUBLIC' else role.rolname end,
               'privilege',acl.privilege_type::text
             ) order by case when acl.grantee=owner.oid then 'OWNER'
                             when acl.grantee=0 then 'PUBLIC' else role.rolname end,
                        acl.privilege_type),'[]'::jsonb) privileges
           from (values('functions','f'::\"char\"),('sequences','S'::\"char\"),
                       ('tables','r'::\"char\")) kinds(name,objtype)
           left join pg_default_acl defaults
             on defaults.defaclrole=(select oid from pg_roles where rolname=current_user)
            and defaults.defaclnamespace=0 and defaults.defaclobjtype=kinds.objtype
           left join lateral aclexplode(coalesce(defaults.defaclacl,
             acldefault(kinds.objtype,(select oid from pg_roles where rolname=current_user)))) acl on true
           left join pg_roles role on role.oid=acl.grantee
           cross join lateral (select oid from pg_roles where rolname=current_user) owner
           group by kinds.name
         ), default_privilege_value as (
           select jsonb_agg(jsonb_build_object(
             'object_type',name,'privileges',privileges
           ) order by name) value,count(*) count from default_privileges
         )
         select 'columns',count,md5(value::text) from columns
         union all select 'constraints',count,md5(value::text) from constraints
         union all select 'indexes',count,md5(value::text) from indexes
         union all select 'functions',count,md5(value::text) from functions
         union all select 'triggers',count,md5(value::text) from triggers
         union all select 'privileges',count,md5(value::text) from privilege_value
         union all select 'default_privileges',count,md5(value::text) from default_privilege_value",
    )
    .fetch_all(store.pool())
    .await
    .unwrap();
    // CONTROL_UPDATE_CATALOG=1 rewrites the manifest after a reviewed schema change.
    if std::env::var_os("CONTROL_UPDATE_CATALOG").is_some() {
        let catalog = actual
            .iter()
            .map(|(name, count, digest)| {
                (
                    name.clone(),
                    serde_json::json!({"count":count,"digest":digest}),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let manifest = serde_json::json!({
            "postgres_major": server_major,
            "relations": relations,
            "catalog": catalog,
        });
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/control_plane_catalog.json"
            ),
            serde_json::to_string_pretty(&manifest).unwrap() + "\n",
        )
        .unwrap();
        store.pool().close().await;
        drop_database(&admin, &database).await;
        drop_runtime_roles(&admin).await;
        return;
    }
    assert_eq!(relations, expected.relations);
    let mut drift = Vec::new();
    for (name, count, digest) in actual {
        let fingerprint = expected.catalog.get(&name).unwrap();
        if count != fingerprint.count || digest != fingerprint.digest {
            drift.push(format!(
                "{name}: count={count}, digest={digest} (expected count={}, digest={})",
                fingerprint.count, fingerprint.digest
            ));
        }
    }
    store.pool().close().await;
    drop_database(&admin, &database).await;
    drop_runtime_roles(&admin).await;
    assert!(drift.is_empty(), "catalog drift:\n{}", drift.join("\n"));
}
