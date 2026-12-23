use control_api::authentication::{
    VerifiedToken, WorkshopMembershipError, workshop_route_membership,
};
use control_api::identity::{
    IdentityLinkError, IdentityLinkState, link_router, link_verified_identity,
};
use control_domain::WorkshopRole;
use control_persistence::Store;
use control_persistence::api_authentication::{AuthenticationStore, IdentityLinkStore};
use control_persistence::api_commands::request_digest;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt as _;
use uuid::Uuid;

struct Fixture {
    store: Store,
    admin: sqlx::PgPool,
    database_name: String,
}

impl Fixture {
    async fn cleanup(self) {
        drop(self.store);
        sqlx::query(
            "select pg_terminate_backend(pid) from pg_stat_activity
             where datname=$1 and pid<>pg_backend_pid()",
        )
        .bind(&self.database_name)
        .execute(&self.admin)
        .await
        .expect("terminate identity-link test database clients");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "drop database \"{}\"",
            self.database_name
        )))
        .execute(&self.admin)
        .await
        .expect("drop identity-link test database");
    }
}

async fn fixture() -> Fixture {
    let admin_url =
        std::env::var("CONTROL_TEST_ADMIN_URL").expect("disposable PostgreSQL admin URL");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect PostgreSQL admin database");
    let database_name = format!("api_identity_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create identity-link test database");
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url)
        .await
        .expect("connect identity-link test database");
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate identity-link test database");
    Fixture {
        store,
        admin,
        database_name,
    }
}

fn verified(email: String) -> VerifiedToken {
    VerifiedToken {
        issuer: "https://identity.example.test".into(),
        subject: format!("subject-{}", Uuid::new_v4()),
        email,
        recent_strong_authentication: false,
    }
}

async fn insert_user(store: &Store, email: &str) -> Uuid {
    let user_id = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(user_id)
        .bind(email)
        .execute(store.pool())
        .await
        .expect("insert identity-link user");
    user_id
}

async fn insert_identity(store: &Store, user_id: Uuid, token: &VerifiedToken) -> Uuid {
    let identity_id = Uuid::new_v4();
    sqlx::query(
        "insert into control.external_identities(id,user_id,issuer,subject,email_at_link)
         values($1,$2,$3,$4,$5)",
    )
    .bind(identity_id)
    .bind(user_id)
    .bind(&token.issuer)
    .bind(&token.subject)
    .bind(&token.email)
    .execute(store.pool())
    .await
    .expect("insert external identity");
    identity_id
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL for a disposable PostgreSQL database"]
async fn workshop_route_membership_is_tenant_bound_active_and_exact() {
    let fixture = fixture().await;
    let principal_id = insert_user(
        &fixture.store,
        &format!("route-member-{}@example.test", Uuid::new_v4().simple()),
    )
    .await;
    let owner_id = insert_user(
        &fixture.store,
        &format!("route-owner-{}@example.test", Uuid::new_v4().simple()),
    )
    .await;
    let workshop_id = Uuid::new_v4();
    let other_workshop_id = Uuid::new_v4();
    for (id, slug) in [
        (workshop_id, format!("route-membership-{workshop_id}")),
        (
            other_workshop_id,
            format!("other-route-membership-{other_workshop_id}"),
        ),
    ] {
        sqlx::query(
            "insert into control.workshops(id,slug,display_name,time_zone)
             values($1,$2,'Route membership','Europe/Paris')",
        )
        .bind(id)
        .bind(slug)
        .execute(fixture.store.pool())
        .await
        .expect("insert route-membership workshop");
        sqlx::query(
            "insert into control.memberships(
               workshop_id,user_id,role,status,authority_epoch)
             values($1,$2,'owner','active',1)",
        )
        .bind(id)
        .bind(owner_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert schema-valid workshop owner");
    }
    sqlx::query(
        "insert into control.memberships(
           workshop_id,user_id,role,status,authority_epoch)
         values($1,$2,'studio_manager','active',11)",
    )
    .bind(workshop_id)
    .bind(principal_id)
    .execute(fixture.store.pool())
    .await
    .expect("insert exact active membership");

    let authentication = AuthenticationStore::new(fixture.store.clone());
    let projected = workshop_route_membership(&authentication, principal_id, workshop_id)
        .await
        .expect("project exact active membership");
    assert_eq!(projected.workshop_id(), workshop_id);
    assert_eq!(projected.role(), WorkshopRole::StudioManager);
    assert_eq!(projected.authority_epoch(), 11);
    assert!(matches!(
        workshop_route_membership(&authentication, principal_id, other_workshop_id).await,
        Err(WorkshopMembershipError::NotFound)
    ));
    assert!(matches!(
        workshop_route_membership(&authentication, Uuid::new_v4(), workshop_id).await,
        Err(WorkshopMembershipError::NotFound)
    ));

    sqlx::query(
        "update control.memberships
         set status='revoked',revoked_at=now(),authority_epoch=12
         where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop_id)
    .bind(principal_id)
    .execute(fixture.store.pool())
    .await
    .expect("revoke route membership");
    assert!(matches!(
        workshop_route_membership(&authentication, principal_id, workshop_id).await,
        Err(WorkshopMembershipError::NotFound)
    ));

    drop(authentication);
    fixture.cleanup().await;
}

async fn post_identity_link(
    app: axum::Router,
    idempotency_key: Option<&str>,
) -> (axum::http::StatusCode, axum::http::HeaderMap, Value) {
    let mut request = axum::http::Request::builder()
        .method(axum::http::Method::POST)
        .uri("/v1/identity/link");
    if let Some(key) = idempotency_key {
        request = request.header("idempotency-key", key);
    }
    let response = app
        .oneshot(
            request
                .body(axum::body::Body::empty())
                .expect("identity-link HTTP request"),
        )
        .await
        .expect("identity-link HTTP response");
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("identity-link HTTP body");
    (
        status,
        headers,
        serde_json::from_slice(&body).expect("identity-link HTTP JSON"),
    )
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL for a disposable PostgreSQL database"]
async fn linking_existing_user_is_atomic_exact_and_replayable() {
    let fixture = fixture().await;
    let token = verified(format!("identity-{}@example.test", Uuid::new_v4().simple()));
    let user_id = insert_user(&fixture.store, &token.email).await;
    let state = IdentityLinkState::new(IdentityLinkStore::new(fixture.store.clone()), false);
    let correlation_id = Uuid::new_v4();

    let first = link_verified_identity(&state, &token, Some(" link/key "), correlation_id)
        .await
        .expect("link enabled existing user");
    assert_eq!(first.status, axum::http::StatusCode::CREATED);
    assert_eq!(first.body, json!({"user_id": user_id, "linked": true}));

    let command = sqlx::query_as::<
        _,
        (
            Uuid,
            Uuid,
            String,
            String,
            String,
            Vec<u8>,
            String,
            Option<Uuid>,
            Option<i32>,
            Option<Value>,
            Option<String>,
        ),
    >(
        "select id,actor_user_id,scope,command_kind,idempotency_key,request_digest,state,
                operation_id,response_status,response_body,result_ref
           from control.commands",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("identity-link command");
    assert_eq!(command.1, user_id);
    assert_eq!(command.2, format!("user:{user_id}"));
    assert_eq!(command.3, "identity.link");
    assert_eq!(command.4, "link/key");
    assert_eq!(
        command.5,
        request_digest(&json!({
            "issuer": token.issuer,
            "subject": token.subject,
            "email": token.email,
        }))
        .expect("identity-link semantic digest")
    );
    assert_eq!(command.6, "completed");
    assert_eq!(command.7, None);
    assert_eq!(command.8, Some(201));
    assert_eq!(command.9, Some(first.body.clone()));
    assert_eq!(command.10, None);
    let audit = sqlx::query_as::<
        _,
        (
            Option<Uuid>,
            Option<Uuid>,
            String,
            String,
            String,
            Uuid,
            Value,
        ),
    >(
        "select actor_audit_subject_id,workshop_id,action,target_type,target_id,
                correlation_id,detail from control.audit_events",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("identity-link audit");
    let audit_subject: Uuid =
        sqlx::query_scalar("select audit_subject_id from control.users where id=$1")
            .bind(user_id)
            .fetch_one(fixture.store.pool())
            .await
            .expect("identity-link audit subject");
    assert_eq!(audit.0, Some(audit_subject));
    assert_eq!(audit.1, None);
    assert_eq!(audit.2, "identity.link");
    assert_eq!(audit.3, "user");
    assert_eq!(audit.4, user_id.to_string());
    assert_eq!(audit.5, correlation_id);
    assert_eq!(audit.6["command_id"], command.0.to_string());

    let replay = link_verified_identity(&state, &token, Some("link/key"), Uuid::new_v4())
        .await
        .expect("replay exact identity link");
    assert_eq!(replay.status, first.status);
    assert_eq!(replay.body, first.body);
    let counts = sqlx::query_as::<_, (i64, i64, i64)>(
        "select (select count(*) from control.external_identities),
                (select count(*) from control.commands),
                (select count(*) from control.audit_events)",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("identity-link replay counts");
    assert_eq!(counts, (1, 1, 1));

    let changed_email = VerifiedToken {
        email: format!("changed-{}@example.test", Uuid::new_v4().simple()),
        ..token.clone()
    };
    let mismatch = link_verified_identity(&state, &changed_email, Some("link/key"), Uuid::new_v4())
        .await
        .expect_err("same command key must reject different verified semantics");
    assert!(matches!(mismatch, IdentityLinkError::Conflict));

    let existing = verified(format!("existing-{}@example.test", Uuid::new_v4().simple()));
    let existing_user = insert_user(&fixture.store, &existing.email).await;
    insert_identity(&fixture.store, existing_user, &existing).await;
    let already_linked =
        link_verified_identity(&state, &existing, Some("existing/key"), Uuid::new_v4())
            .await
            .expect("resolve active existing identity");
    assert_eq!(already_linked.status, axum::http::StatusCode::OK);
    assert_eq!(
        already_linked.body,
        json!({"user_id": existing_user, "linked": false})
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL for a disposable PostgreSQL database"]
async fn disabled_or_already_linked_accounts_fail_closed_without_effects() {
    let fixture = fixture().await;
    let state = IdentityLinkState::new(IdentityLinkStore::new(fixture.store.clone()), true);

    let disabled_identity = verified(format!(
        "disabled-i-{}@example.test",
        Uuid::new_v4().simple()
    ));
    let identity_user = insert_user(&fixture.store, &disabled_identity.email).await;
    let identity_id = insert_identity(&fixture.store, identity_user, &disabled_identity).await;
    sqlx::query("update control.external_identities set disabled_at=now() where id=$1")
        .bind(identity_id)
        .execute(fixture.store.pool())
        .await
        .expect("disable external identity");

    let disabled_user = verified(format!(
        "disabled-u-{}@example.test",
        Uuid::new_v4().simple()
    ));
    let disabled_user_id = insert_user(&fixture.store, &disabled_user.email).await;
    insert_identity(&fixture.store, disabled_user_id, &disabled_user).await;
    sqlx::query("update control.users set disabled_at=now() where id=$1")
        .bind(disabled_user_id)
        .execute(fixture.store.pool())
        .await
        .expect("disable linked user");

    let occupied = verified(format!("occupied-{}@example.test", Uuid::new_v4().simple()));
    let occupied_user = insert_user(&fixture.store, &occupied.email).await;
    insert_identity(&fixture.store, occupied_user, &occupied).await;
    let other_claims = VerifiedToken {
        subject: format!("other-{}", Uuid::new_v4()),
        ..occupied.clone()
    };

    for token in [&disabled_identity, &disabled_user, &other_claims] {
        let error = link_verified_identity(&state, token, None, Uuid::new_v4())
            .await
            .expect_err("disabled or occupied identity must fail closed");
        assert!(matches!(error, IdentityLinkError::Unauthenticated));
    }
    let effects = sqlx::query_as::<_, (i64, i64)>(
        "select (select count(*) from control.commands),
                (select count(*) from control.audit_events)",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("fail-closed effect counts");
    assert_eq!(effects, (0, 0));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL for a disposable PostgreSQL database"]
async fn disabled_self_signup_rejects_unknown_claims_before_command_admission() {
    let fixture = fixture().await;
    let token = verified(format!("unknown-{}@example.test", Uuid::new_v4().simple()));
    let state = IdentityLinkState::new(IdentityLinkStore::new(fixture.store.clone()), false);

    let error = link_verified_identity(&state, &token, None, Uuid::new_v4())
        .await
        .expect_err("disabled self-signup must reject unknown identity");
    assert!(matches!(error, IdentityLinkError::Unauthenticated));
    let effects = sqlx::query_as::<_, (i64, i64, i64)>(
        "select (select count(*) from control.users where email=$1),
                (select count(*) from control.commands),
                (select count(*) from control.audit_events)",
    )
    .bind(&token.email)
    .fetch_one(fixture.store.pool())
    .await
    .expect("self-signup rejection effect counts");
    assert_eq!(effects, (0, 0, 0));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL for a disposable PostgreSQL database"]
async fn admitted_command_projects_exact_operation_free_in_progress_response() {
    let fixture = fixture().await;
    let token = verified(format!("progress-{}@example.test", Uuid::new_v4().simple()));
    let user_id = insert_user(&fixture.store, &token.email).await;
    insert_identity(&fixture.store, user_id, &token).await;
    let command_id = Uuid::new_v4();
    let semantic = json!({
        "issuer": token.issuer,
        "subject": token.subject,
        "email": token.email,
    });
    sqlx::query(
        "insert into control.commands(
           id,actor_user_id,scope,command_kind,idempotency_key,request_digest)
         values($1,$2,$3,'identity.link','identity-link',$4)",
    )
    .bind(command_id)
    .bind(user_id)
    .bind(format!("user:{user_id}"))
    .bind(
        request_digest(&semantic)
            .expect("in-progress identity semantic digest")
            .as_slice(),
    )
    .execute(fixture.store.pool())
    .await
    .expect("insert admitted identity-link command");
    let state = IdentityLinkState::new(IdentityLinkStore::new(fixture.store.clone()), false);

    let outcome = link_verified_identity(&state, &token, None, Uuid::new_v4())
        .await
        .expect("project admitted identity-link command");
    assert_eq!(outcome.status, axum::http::StatusCode::ACCEPTED);
    assert_eq!(
        outcome.body,
        json!({
            "command_id": command_id,
            "operation_id": null,
            "in_progress": true,
        })
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL for a disposable PostgreSQL database"]
async fn package_http_route_projects_status_specific_bodies_without_etags() {
    let fixture = fixture().await;
    let token = verified(format!("http-{}@example.test", Uuid::new_v4().simple()));
    let user_id = insert_user(&fixture.store, &token.email).await;
    let state = std::sync::Arc::new(IdentityLinkState::new(
        IdentityLinkStore::new(fixture.store.clone()),
        false,
    ));
    let app = link_router::<()>(state.clone()).layer(axum::Extension(token.clone()));

    let (created_status, created_headers, created_body) =
        post_identity_link(app.clone(), Some("http-created")).await;
    assert_eq!(created_status, axum::http::StatusCode::CREATED);
    assert_eq!(created_body, json!({"user_id": user_id, "linked": true}));
    assert!(!created_headers.contains_key(axum::http::header::ETAG));

    let (existing_status, existing_headers, existing_body) =
        post_identity_link(app, Some("http-existing")).await;
    assert_eq!(existing_status, axum::http::StatusCode::OK);
    assert_eq!(existing_body, json!({"user_id": user_id, "linked": false}));
    assert!(!existing_headers.contains_key(axum::http::header::ETAG));

    let progress = verified(format!(
        "http-progress-{}@example.test",
        Uuid::new_v4().simple()
    ));
    let progress_user = insert_user(&fixture.store, &progress.email).await;
    insert_identity(&fixture.store, progress_user, &progress).await;
    let command_id = Uuid::new_v4();
    let digest = request_digest(&json!({
        "issuer": progress.issuer,
        "subject": progress.subject,
        "email": progress.email,
    }))
    .expect("HTTP in-progress semantic digest");
    sqlx::query(
        "insert into control.commands(
           id,actor_user_id,scope,command_kind,idempotency_key,request_digest)
         values($1,$2,$3,'identity.link','http-progress',$4)",
    )
    .bind(command_id)
    .bind(progress_user)
    .bind(format!("user:{progress_user}"))
    .bind(digest.as_slice())
    .execute(fixture.store.pool())
    .await
    .expect("insert HTTP in-progress command");
    let progress_app = link_router::<()>(state).layer(axum::Extension(progress));
    let (progress_status, progress_headers, progress_body) =
        post_identity_link(progress_app, Some("http-progress")).await;
    assert_eq!(progress_status, axum::http::StatusCode::ACCEPTED);
    assert_eq!(
        progress_body,
        json!({
            "command_id": command_id,
            "operation_id": null,
            "in_progress": true,
        })
    );
    assert!(!progress_headers.contains_key(axum::http::header::ETAG));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL for a disposable PostgreSQL database"]
async fn concurrent_self_signup_serializes_to_one_identity_and_one_audit() {
    let fixture = fixture().await;
    let token = verified(format!(
        "concurrent-{}@example.test",
        Uuid::new_v4().simple()
    ));
    let state = IdentityLinkState::new(IdentityLinkStore::new(fixture.store.clone()), true);
    let left = link_verified_identity(&state, &token, None, Uuid::new_v4());
    let right = link_verified_identity(&state, &token, None, Uuid::new_v4());
    let (left, right) = tokio::join!(left, right);
    let left = left.expect("first concurrent identity link");
    let right = right.expect("second concurrent identity link");
    assert_eq!(left.status, axum::http::StatusCode::CREATED);
    assert_eq!(right.status, axum::http::StatusCode::CREATED);
    assert_eq!(left.body, right.body);
    let counts = sqlx::query_as::<_, (i64, i64, i64, i64)>(
        "select (select count(*) from control.users where email=$1),
                (select count(*) from control.external_identities where issuer=$2 and subject=$3),
                (select count(*) from control.commands where command_kind='identity.link'),
                (select count(*) from control.audit_events where action='identity.link')",
    )
    .bind(&token.email)
    .bind(&token.issuer)
    .bind(&token.subject)
    .fetch_one(fixture.store.pool())
    .await
    .expect("concurrent identity-link counts");
    assert_eq!(counts, (1, 1, 1, 1));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL for a disposable PostgreSQL database"]
async fn late_completion_failure_rolls_back_signup_identity_command_and_audit() {
    let fixture = fixture().await;
    sqlx::query(
        "create function public.reject_identity_link_completion() returns trigger language plpgsql as $$
         begin
           if new.command_kind='identity.link' and new.state='completed' then
             raise exception 'forced identity-link completion failure';
           end if;
           return new;
         end $$",
    )
    .execute(fixture.store.pool())
    .await
    .expect("create scoped identity-link completion rejection function");
    sqlx::query(
        "create trigger reject_identity_link_completion before update on control.commands
         for each row execute function public.reject_identity_link_completion()",
    )
    .execute(fixture.store.pool())
    .await
    .expect("create scoped identity-link completion rejection trigger");
    let token = verified(format!("rollback-{}@example.test", Uuid::new_v4().simple()));
    let state = IdentityLinkState::new(IdentityLinkStore::new(fixture.store.clone()), true);

    let error = link_verified_identity(&state, &token, None, Uuid::new_v4())
        .await
        .expect_err("late completion failure must reject identity link");
    assert!(matches!(error, IdentityLinkError::Persistence(_)));
    let counts = sqlx::query_as::<_, (i64, i64, i64, i64)>(
        "select (select count(*) from control.users where email=$1),
                (select count(*) from control.external_identities where issuer=$2 and subject=$3),
                (select count(*) from control.commands where command_kind='identity.link'),
                (select count(*) from control.audit_events where action='identity.link')",
    )
    .bind(&token.email)
    .bind(&token.issuer)
    .bind(&token.subject)
    .fetch_one(fixture.store.pool())
    .await
    .expect("identity-link rollback counts");
    assert_eq!(counts, (0, 0, 0, 0));
    fixture.cleanup().await;
}
