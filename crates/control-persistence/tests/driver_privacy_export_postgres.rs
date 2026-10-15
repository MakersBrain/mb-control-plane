//! Privacy-export snapshot and runtime-role predicate used by the driver.

use control_persistence::driver_postgres::role_is_unprivileged_login;
use control_persistence::driver_privacy_export::{ExportSnapshotError, load_export_snapshot};
use control_persistence::{Store, TenantStore};
use sqlx::AssertSqlSafe;
use uuid::Uuid;

#[path = "support/disposable_database.rs"]
mod disposable_database;
use disposable_database::fixture;

struct Tenant {
    workshop: Uuid,
    user: Uuid,
}

async fn tenant(store: &Store, member: bool) -> Tenant {
    let workshop = Uuid::new_v4();
    let user = Uuid::new_v4();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Export fixture','Europe/Paris')")
        .bind(workshop)
        .bind(format!("export-{}", workshop.simple()))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(user)
        .bind(format!("{}@example.test", user.simple()))
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query(
        "insert into control.external_identities(id,user_id,issuer,subject,email_at_link)
         values($1,$2,'https://issuer.example.test',$3,$4)",
    )
    .bind(Uuid::new_v4())
    .bind(user)
    .bind(format!("subject-{}", user.simple()))
    .bind(format!("{}@example.test", user.simple()))
    .execute(store.pool())
    .await
    .unwrap();
    if member {
        sqlx::query("insert into control.memberships(workshop_id,user_id,role,status) values($1,$2,'owner','active')")
            .bind(workshop)
            .bind(user)
            .execute(store.pool())
            .await
            .unwrap();
    }
    for service in ["odoo", "paperless"] {
        sqlx::query(
            "insert into control.service_instances(id,workshop_id,service,base_url,secret_ref)
             values($1,$2,$3,$4,$5)",
        )
        .bind(Uuid::new_v4())
        .bind(workshop)
        .bind(service)
        .bind(format!("https://{service}.example.test"))
        .bind(format!("docker/{workshop}/{service}"))
        .execute(store.pool())
        .await
        .unwrap();
    }
    sqlx::query(
        "insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,routable)
         values($1,$2,'primary',$3,$4,'Primary',true)",
    )
    .bind(Uuid::new_v4())
    .bind(workshop)
    .bind(format!("mb_{}", workshop.simple()))
    .bind(format!("{}.example.test", workshop.simple()))
    .execute(store.pool())
    .await
    .unwrap();
    Tenant { workshop, user }
}

async fn request(
    store: &Store,
    user: Uuid,
    kind: &str,
    status: &str,
    scope: serde_json::Value,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "insert into control.data_subject_requests(id,subject_user_id,request_type,scope,status)
         values($1,$2,$3,$4,$5)",
    )
    .bind(id)
    .bind(user)
    .bind(kind)
    .bind(scope)
    .bind(status)
    .execute(store.pool())
    .await
    .unwrap();
    id
}

fn tenants(store: &Store) -> TenantStore {
    store.worker_tenant_scope()
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn export_snapshot_returns_the_subject_and_ordered_processors() {
    let fixture = fixture("driver_privacy_export").await;
    let store = &fixture.store;
    let tenant = tenant(store, true).await;
    for (kind, scope) in [
        ("access", serde_json::json!({})),
        (
            "portability",
            serde_json::json!({"workshop_ids":[tenant.workshop.to_string()]}),
        ),
    ] {
        let request = request(store, tenant.user, kind, "executing", scope).await;
        let snapshot = load_export_snapshot(store, &tenants(store), tenant.workshop, request)
            .await
            .unwrap();
        assert_eq!(snapshot.subject_user_id, tenant.user);
        assert_eq!(
            snapshot.subject,
            format!("subject-{}", tenant.user.simple())
        );
        let services: Vec<&str> = snapshot
            .services
            .iter()
            .map(|s| s.service.as_str())
            .collect();
        assert_eq!(services, ["odoo", "paperless"]);
        assert_eq!(
            snapshot.services[0].database_ref.as_deref(),
            Some(format!("mb_{}", tenant.workshop.simple()).as_str())
        );
        assert_eq!(snapshot.services[1].database_ref, None);
        assert_eq!(
            snapshot.services[0].secret_ref,
            format!("docker/{}/odoo", tenant.workshop)
        );
    }
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn export_snapshot_refuses_requests_that_are_not_exactly_authorized() {
    let fixture = fixture("driver_privacy_export").await;
    let store = &fixture.store;
    let member = tenant(store, true).await;
    let other_workshop = Uuid::new_v4();
    let outsider = tenant(store, false).await;
    let cases = [
        (
            member.user,
            member.workshop,
            "access",
            "received",
            serde_json::json!({}),
        ),
        (
            member.user,
            member.workshop,
            "erasure",
            "executing",
            serde_json::json!({}),
        ),
        (
            member.user,
            member.workshop,
            "access",
            "executing",
            serde_json::json!({"workshop_ids":[other_workshop.to_string()]}),
        ),
        (
            outsider.user,
            outsider.workshop,
            "access",
            "executing",
            serde_json::json!({}),
        ),
    ];
    for (user, workshop, kind, status, scope) in cases {
        let request = request(store, user, kind, status, scope).await;
        assert_eq!(
            load_export_snapshot(store, &tenants(store), workshop, request)
                .await
                .unwrap_err(),
            ExportSnapshotError::NotAuthorized,
            "{kind} {status} must be refused"
        );
    }
    // A request for a different workshop than its subject belongs to is refused.
    let request = request(
        store,
        member.user,
        "access",
        "executing",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        load_export_snapshot(store, &tenants(store), outsider.workshop, request)
            .await
            .unwrap_err(),
        ExportSnapshotError::NotAuthorized
    );
    assert_eq!(
        load_export_snapshot(store, &tenants(store), member.workshop, Uuid::new_v4())
            .await
            .unwrap_err(),
        ExportSnapshotError::NotAuthorized
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL"]
async fn runtime_role_predicate_rejects_every_elevated_attribute() {
    let fixture = fixture("driver_role_predicate").await;
    let suffix = Uuid::new_v4().simple().to_string();
    let roles = [
        (format!("mb_rt_plain_{suffix}"), "login", true),
        (format!("mb_rt_nologin_{suffix}"), "nologin", false),
        (format!("mb_rt_super_{suffix}"), "login superuser", false),
        (format!("mb_rt_createdb_{suffix}"), "login createdb", false),
        (
            format!("mb_rt_createrole_{suffix}"),
            "login createrole",
            false,
        ),
        (
            format!("mb_rt_replication_{suffix}"),
            "login replication",
            false,
        ),
        (
            format!("mb_rt_bypassrls_{suffix}"),
            "login bypassrls",
            false,
        ),
    ];
    for (name, attributes, _) in &roles {
        sqlx::query(AssertSqlSafe(format!(
            "create role \"{name}\" {attributes}"
        )))
        .execute(&fixture.admin)
        .await
        .unwrap();
    }
    for (name, attributes, expected) in &roles {
        assert_eq!(
            role_is_unprivileged_login(&fixture.admin, name)
                .await
                .unwrap(),
            *expected,
            "{attributes}"
        );
    }
    assert!(
        !role_is_unprivileged_login(&fixture.admin, &format!("mb_rt_absent_{suffix}"))
            .await
            .unwrap()
    );
    for (name, _, _) in &roles {
        sqlx::query(AssertSqlSafe(format!("drop role \"{name}\"")))
            .execute(&fixture.admin)
            .await
            .unwrap();
    }
    fixture.cleanup().await;
}
