use control_api::invitation::{InvitationVerifier, VerifiedInvitation};
use control_api::workshops::{
    CreateWorkshop, IntegrationOrigins, InviteBody, ModuleEnableScope, RoleBody, WorkshopError,
    WorkshopState, accept_invitation, accept_ownership_transfer, create_ownership_transfer,
    create_workshop, enable_module, integrations, invite, modules, prepare_module_enable,
    prepare_ownership_acceptance, remove_member, resend_invitation, revoke_invitation,
    update_member,
};
use control_domain::{WorkshopPermission, WorkshopRole};
use control_persistence::Store;
use control_persistence::W3cTraceContext;
use control_persistence::api_workshops::WorkshopPersistence;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use uuid::Uuid;

fn verified_invitation(
    verifier: &InvitationVerifier,
    invitation_id: Uuid,
    generation: i32,
) -> VerifiedInvitation {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use serde::Serialize;
    use time::OffsetDateTime;

    #[derive(Serialize)]
    struct Claims {
        iss: &'static str,
        aud: &'static str,
        jti: Uuid,
        #[serde(rename = "gen")]
        generation: i32,
        iat: i64,
        nbf: i64,
        exp: i64,
    }

    let private = include_bytes!("../../../test-fixtures/invitation-private.pem");
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("test-1".into());
    header.typ = Some("mb-invitation+jwt".into());
    let token = encode(
        &header,
        &Claims {
            iss: "mb-control",
            aud: "mb-invitation",
            jti: invitation_id,
            generation,
            iat: now,
            nbf: now,
            exp: now + 3600,
        },
        &EncodingKey::from_ed_pem(private).expect("test invitation private key"),
    )
    .expect("sign test invitation");
    verifier.verify(&token).expect("verify test invitation")
}

struct Fixture {
    store: Store,
    persistence: WorkshopPersistence,
    invitation_verifier: Arc<InvitationVerifier>,
    admin: sqlx::PgPool,
    database_name: String,
}

impl Fixture {
    async fn cleanup(self) {
        let Self {
            store,
            persistence,
            invitation_verifier,
            admin,
            database_name,
        } = self;
        drop((persistence, invitation_verifier));
        drop(store);
        sqlx::query(
            "select pg_terminate_backend(pid) from pg_stat_activity
             where datname=$1 and pid<>pg_backend_pid()",
        )
        .bind(&database_name)
        .execute(&admin)
        .await
        .expect("terminate workshop test database clients");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "drop database \"{database_name}\""
        )))
        .execute(&admin)
        .await
        .expect("drop workshop test database");
    }
}

async fn fixture() -> Fixture {
    let admin_url =
        std::env::var("CONTROL_TEST_ADMIN_URL").expect("disposable PostgreSQL admin URL");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect admin database");
    let database_name = format!("api_workshops_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create workshop test database");
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url)
        .await
        .expect("connect workshop test database");
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate workshop test database");
    let persistence = WorkshopPersistence::new(store.clone(), store.worker_tenant_scope());
    let invitation_verifier = Arc::new(
        InvitationVerifier::from_ed_pem(
            "test-1".into(),
            include_bytes!("../../../test-fixtures/invitation-public.pem"),
        )
        .expect("test invitation verifier"),
    );
    Fixture {
        store,
        persistence,
        invitation_verifier,
        admin,
        database_name,
    }
}

async fn user(store: &Store, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(id)
        .bind(format!("{label}-{id}@example.test"))
        .execute(store.pool())
        .await
        .expect("insert user");
    id
}

async fn workshop(store: &Store, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "insert into control.workshops(id,slug,display_name,time_zone)
         values($1,$2,$3,'Europe/Paris')",
    )
    .bind(id)
    .bind(format!("{label}-{}", id.simple()))
    .bind(label)
    .execute(store.pool())
    .await
    .expect("insert workshop");
    id
}

async fn membership(store: &Store, workshop: Uuid, user: Uuid, role: &str, epoch: i32) {
    sqlx::query("insert into control.memberships(workshop_id,user_id,role,status,authority_epoch) values($1,$2,$3,'active',$4)")
        .bind(workshop).bind(user).bind(role).bind(epoch).execute(store.pool()).await
        .expect("insert membership");
}

fn state(fixture: &Fixture) -> WorkshopState {
    WorkshopState::new(
        fixture.persistence.clone(),
        "example.test".into(),
        "test-signing-key".into(),
        fixture.invitation_verifier.clone(),
    )
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn workshop_reads_are_tenant_scoped_and_exclude_cross_tenant_members() {
    let fixture = fixture().await;
    let first_user = user(&fixture.store, "first").await;
    let second_user = user(&fixture.store, "second").await;
    let first = workshop(&fixture.store, "first").await;
    let second = workshop(&fixture.store, "second").await;
    for (workshop, user) in [(first, first_user), (second, second_user)] {
        sqlx::query(
            "insert into control.memberships(workshop_id,user_id,role,status)
             values($1,$2,'owner','active')",
        )
        .bind(workshop)
        .bind(user)
        .execute(fixture.store.pool())
        .await
        .expect("insert membership");
    }

    let visible = fixture
        .persistence
        .workshops(first_user)
        .await
        .expect("list workshops");
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].id, first);
    let state = WorkshopState::new(
        fixture.persistence.clone(),
        "example.test".into(),
        "key".into(),
        fixture.invitation_verifier.clone(),
    );
    let claim = state
        .authorize(
            first,
            first_user,
            WorkshopRole::Owner,
            1,
            WorkshopPermission::ViewWorkshop,
        )
        .await
        .expect("authorize first tenant");
    assert!(
        control_api::workshops::member(&state, claim, second_user)
            .await
            .is_err()
    );
    sqlx::query(
        "update control.memberships set authority_epoch=2 where workshop_id=$1 and user_id=$2",
    )
    .bind(first)
    .bind(first_user)
    .execute(fixture.store.pool())
    .await
    .expect("rotate read authority");
    assert!(matches!(
        control_api::workshops::members(&state, claim).await,
        Err(WorkshopError::Forbidden)
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn module_snapshot_is_tenant_bound_and_revalidates_exact_authority() {
    let fixture = fixture().await;
    let actor = user(&fixture.store, "module-reader").await;
    let owner = user(&fixture.store, "module-owner").await;
    let workshop_id = workshop(&fixture.store, "module-snapshot").await;
    let other_workshop = workshop(&fixture.store, "other-module-snapshot").await;
    membership(&fixture.store, workshop_id, owner, "owner", 1).await;
    membership(&fixture.store, other_workshop, owner, "owner", 1).await;
    membership(&fixture.store, workshop_id, actor, "studio_manager", 4).await;
    membership(&fixture.store, other_workshop, actor, "studio_manager", 4).await;
    sqlx::query(
        "insert into control.capability_registry_versions(version,source_digest)
         values(1,$1)",
    )
    .bind(format!("sha256:{}{}", actor.simple(), actor.simple()))
    .execute(fixture.store.pool())
    .await
    .expect("insert module registry version");
    sqlx::query(
        "insert into control.capability_registry_entries(
            registry_version,capability_key,odoo_modules,service,minimum_release,enforcement_adapter
         ) values
           (1,'documents','{}','paperless','test','paperless_service'),
           (1,'webshop',array['website_sale'],null,'test','odoo_modules')",
    )
    .execute(fixture.store.pool())
    .await
    .expect("insert module registry entries");
    for (id, capability) in [(workshop_id, "documents"), (other_workshop, "webshop")] {
        sqlx::query(
            "insert into control.workshop_modules(
                workshop_id,module_key,state,requested_by,version,registry_version
             ) values($1,$2,'requested',$3,2,1)",
        )
        .bind(id)
        .bind(capability)
        .bind(actor)
        .execute(fixture.store.pool())
        .await
        .expect("insert workshop module");
    }
    sqlx::query(
        "insert into control.entitlements(
            workshop_id,version,plan,status,limits,signature
         ) values($1,1,'studio','active',$2,'fixture-signature')",
    )
    .bind(workshop_id)
    .bind(serde_json::json!({"capabilities":["documents"]}))
    .execute(fixture.store.pool())
    .await
    .expect("insert entitlement");
    let state = state(&fixture);
    let authority = state
        .authorize(
            workshop_id,
            actor,
            WorkshopRole::StudioManager,
            4,
            WorkshopPermission::ViewWorkshop,
        )
        .await
        .expect("authorize module reader");
    let projected = modules(&state, authority)
        .await
        .expect("project tenant modules");
    let documents = projected
        .iter()
        .find(|module| module.key == "documents")
        .expect("documents catalogue entry");
    assert_eq!(documents.state, "requested");
    assert!(documents.entitled);
    assert!(!documents.release_available);
    assert!(!documents.can_manage);
    assert_eq!(
        documents.registry_version,
        control_domain::modules::REGISTRY_VERSION
    );
    assert_eq!(documents.application_release_id, None);
    assert!(projected.iter().all(|module| module.key != "other-only"));
    let webshop = projected
        .iter()
        .find(|module| module.key == "webshop")
        .expect("webshop catalogue entry");
    assert_eq!(webshop.state, "unavailable");

    sqlx::query(
        "update control.memberships set role='viewer',authority_epoch=5
         where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop_id)
    .bind(actor)
    .execute(fixture.store.pool())
    .await
    .expect("demote module reader");
    assert!(matches!(
        modules(&state, authority).await,
        Err(WorkshopError::Forbidden)
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn module_enable_is_atomic_replayable_and_revalidates_authority() {
    let fixture = fixture().await;
    let actor = user(&fixture.store, "module-operator").await;
    let owner = user(&fixture.store, "module-owner").await;
    let workshop_id = workshop(&fixture.store, "module-enable").await;
    membership(&fixture.store, workshop_id, owner, "owner", 1).await;
    membership(&fixture.store, workshop_id, actor, "studio_manager", 7).await;

    let digest = |byte: char| format!("sha256:{}", byte.to_string().repeat(64));
    let release_id = format!("odoo-2026.09.08-{}", &actor.simple().to_string()[..12]);
    sqlx::query(
        "insert into control.capability_registry_versions(version,source_digest,active)
         values(1,$1,true)",
    )
    .bind(digest('1'))
    .execute(fixture.store.pool())
    .await
    .expect("insert registry version");
    sqlx::query(
        "insert into control.capability_registry_entries(
           registry_version,capability_key,dependencies,odoo_modules,service,
           minimum_release,enforcement_adapter)
         values
           (1,'documents','{}','{}','paperless','0.1.0','paperless_service'),
           (1,'invoice-capture',array['documents'],array['mb_invoice_capture'],null,
            '0.1.0','odoo_modules')",
    )
    .execute(fixture.store.pool())
    .await
    .expect("insert registry entries");
    sqlx::query(
        "insert into control.application_releases(
           id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,
           odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,
           compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,
           manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,status,
           publication_idempotency_key,publication_request_digest)
         values($1,$2,'19.0',$3,$4,'{}','{}','[{}]',$5,'{}','{}','mb_control/v1',1,'A',
                '[]',$6,'oci://signature','oci://extension-signature','oci://sbom',now(),
                'active',$7,$8)",
    )
    .bind(&release_id)
    .bind("a".repeat(40))
    .bind(digest('2'))
    .bind(digest('3'))
    .bind(digest('4'))
    .bind(serde_json::json!({"release_id":release_id,"capability_registry_version":1}))
    .bind(format!("publish-{release_id}"))
    .bind(vec![8_u8; 32])
    .execute(fixture.store.pool())
    .await
    .expect("insert active release");
    let database_id = Uuid::new_v4();
    sqlx::query(
        "insert into control.odoo_databases(
           id,workshop_id,kind,database_ref,public_hostname,label,state,routable)
         values($1,$2,'primary',$3,$4,'Module enable database','ready',true)",
    )
    .bind(database_id)
    .bind(workshop_id)
    .bind(format!("mb_{}", database_id.simple()))
    .bind(format!("{}.example.test", database_id.simple()))
    .execute(fixture.store.pool())
    .await
    .expect("insert database");
    sqlx::query(
        "insert into control.tenant_release_adoptions(
           id,workshop_id,database_id,release_id,registry_version,state,target_schema_epoch,
           activated_at)
         values($1,$2,$3,$4,1,'active',1,now())",
    )
    .bind(Uuid::new_v4())
    .bind(workshop_id)
    .bind(database_id)
    .bind(&release_id)
    .execute(fixture.store.pool())
    .await
    .expect("insert active adoption");
    sqlx::query(
        "insert into control.entitlements(workshop_id,version,plan,status,limits,signature)
         values($1,3,'studio','active',$2,'fixture-signature')",
    )
    .bind(workshop_id)
    .bind(serde_json::json!({"capabilities":["documents","invoice-capture"]}))
    .execute(fixture.store.pool())
    .await
    .expect("insert entitlement");

    let state = state(&fixture);
    let scope = ModuleEnableScope {
        workshop_id,
        principal_id: actor,
        role: WorkshopRole::StudioManager,
        authority_epoch: 7,
    };
    let trace = W3cTraceContext {
        trace_parent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into()),
        trace_state: Some("vendor=module-enable".into()),
    };
    let semantic_request = serde_json::json!({
        "module_key":"documents",
        "registry_version":1,
        "application_release_id":release_id,
        "entitlement_version":3,
        "resolved_implementation":{"odoo_modules":[],"service":"paperless"},
    });
    let pending_command = Uuid::new_v4();
    sqlx::query(
        "insert into control.commands(
           id,actor_user_id,scope,command_kind,idempotency_key,request_digest,expected_version)
         values($1,$2,$3,'capability.enable','module-enable-pending',$4,1)",
    )
    .bind(pending_command)
    .bind(actor)
    .bind(format!("workshop:{workshop_id}:capability:documents"))
    .bind(
        control_persistence::api_commands::request_digest(&semantic_request)
            .expect("pending command digest")
            .as_slice(),
    )
    .execute(fixture.store.pool())
    .await
    .expect("insert pending module command");
    let in_progress = enable_module(
        &state,
        scope,
        prepare_module_enable("documents").expect("documents catalog entry"),
        1,
        "module-enable-pending",
        W3cTraceContext::default(),
    )
    .await
    .expect("project pending command");
    assert_eq!(in_progress.status, axum::http::StatusCode::ACCEPTED);
    assert_eq!(in_progress.version, 1);
    assert_eq!(
        in_progress.body,
        serde_json::json!({
            "command_id":pending_command,
            "operation_id":null,
            "in_progress":true,
        })
    );
    sqlx::query("delete from control.commands where id=$1")
        .bind(pending_command)
        .execute(fixture.store.pool())
        .await
        .expect("remove pending command fixture");

    sqlx::query(
        "update control.capability_registry_entries set dependencies=array['invoice-capture']
         where registry_version=1 and capability_key='documents'",
    )
    .execute(fixture.store.pool())
    .await
    .expect("drift registry entry");
    assert!(matches!(
        enable_module(
            &state,
            scope,
            prepare_module_enable("documents").expect("documents catalog entry"),
            1,
            "module-enable-registry-drift",
            W3cTraceContext::default(),
        )
        .await,
        Err(WorkshopError::Conflict(
            "active release capability registry does not match this control release"
        ))
    ));
    sqlx::query(
        "update control.capability_registry_entries set dependencies='{}'
         where registry_version=1 and capability_key='documents'",
    )
    .execute(fixture.store.pool())
    .await
    .expect("restore registry entry");
    sqlx::query(
        "update control.entitlements set expires_at=now()-interval '1 second'
         where workshop_id=$1",
    )
    .bind(workshop_id)
    .execute(fixture.store.pool())
    .await
    .expect("expire entitlement");
    assert!(matches!(
        enable_module(
            &state,
            scope,
            prepare_module_enable("documents").expect("documents catalog entry"),
            1,
            "module-enable-expired-entitlement",
            W3cTraceContext::default(),
        )
        .await,
        Err(WorkshopError::Forbidden)
    ));
    sqlx::query("update control.entitlements set expires_at=null where workshop_id=$1")
        .bind(workshop_id)
        .execute(fixture.store.pool())
        .await
        .expect("restore entitlement expiry");

    let mut lifecycle_writer = fixture.store.begin().await.expect("begin lifecycle writer");
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(workshop_id.to_string())
        .execute(&mut *lifecycle_writer)
        .await
        .expect("lock lifecycle writer");
    let lifecycle_id = Uuid::new_v4();
    let concurrent_state = state.clone();
    let mut enable_task = tokio::spawn(async move {
        enable_module(
            &concurrent_state,
            scope,
            prepare_module_enable("documents").expect("documents catalog entry"),
            1,
            "module-enable-behind-lifecycle",
            W3cTraceContext::default(),
        )
        .await
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut enable_task)
            .await
            .is_err(),
        "module enable must wait for the lifecycle lock"
    );
    sqlx::query(
        "insert into control.operations(
           id,kind,queue,workshop_id,payload,requested_by,correlation_id,idempotency_key)
         values($1,'tenant.lifecycle','tenant-lifecycle',$2,'{}',$3,$4,$5)",
    )
    .bind(lifecycle_id)
    .bind(workshop_id)
    .bind(actor)
    .bind(Uuid::new_v4())
    .bind(format!("lifecycle-{lifecycle_id}"))
    .execute(&mut *lifecycle_writer)
    .await
    .expect("insert concurrent lifecycle operation");
    lifecycle_writer
        .commit()
        .await
        .expect("commit lifecycle writer");
    assert!(matches!(
        enable_task.await.expect("join blocked module enable"),
        Err(WorkshopError::Conflict(
            "another database operation is already running"
        ))
    ));
    let serialized_writes = sqlx::query_as::<_, (i64, i64)>(
        "select
           (select count(*) from control.commands where idempotency_key='module-enable-behind-lifecycle'),
           (select count(*) from control.workshop_modules where workshop_id=$1)",
    )
    .bind(workshop_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("load serialized no-write evidence");
    assert_eq!(serialized_writes, (0, 0));
    sqlx::query("delete from control.operations where id=$1")
        .bind(lifecycle_id)
        .execute(fixture.store.pool())
        .await
        .expect("remove lifecycle fixture");

    let first = enable_module(
        &state,
        scope,
        prepare_module_enable("documents").expect("documents catalog entry"),
        1,
        "module-enable-documents",
        trace.clone(),
    )
    .await
    .expect("enable documents");
    assert_eq!(first.status, axum::http::StatusCode::ACCEPTED);
    assert_eq!(first.version, 2);
    assert_eq!(first.body["state"], "requested");
    let replay = enable_module(
        &state,
        scope,
        prepare_module_enable("documents").expect("documents catalog entry"),
        1,
        "module-enable-documents",
        trace,
    )
    .await
    .expect("replay documents");
    assert_eq!(replay.status, first.status);
    assert_eq!(replay.body, first.body);

    let operation_id = Uuid::parse_str(
        first.body["operation_id"]
            .as_str()
            .expect("operation response id"),
    )
    .expect("operation UUID");
    let evidence = sqlx::query_as::<_, (String, i64, String, String, Option<String>, i64, i64)>(
        "select wm.state,wm.version,o.kind,c.command_kind,c.result_ref,
                (select count(*) from control.audit_events where action='module.enable'
                   and workshop_id=$1 and target_id='documents'),
                (select count(*) from control.operations where id=$2 and workshop_id=$1
                   and trace_parent is not null and trace_state='vendor=module-enable')
         from control.workshop_modules wm
         join control.operations o on o.id=wm.operation_id
         join control.commands c on c.operation_id=o.id
         where wm.workshop_id=$1 and wm.module_key='documents'",
    )
    .bind(workshop_id)
    .bind(operation_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("load atomic module evidence");
    assert_eq!(
        evidence,
        (
            "requested".into(),
            2,
            "module.enable".into(),
            "capability.enable".into(),
            None,
            1,
            1
        )
    );
    let durable_operation = sqlx::query_as::<
        _,
        (
            String,
            String,
            serde_json::Value,
            Option<Uuid>,
            String,
            Uuid,
            Option<String>,
            Option<String>,
        ),
    >(
        "select kind,queue,payload,requested_by,idempotency_key,correlation_id,
                trace_parent,trace_state
         from control.operations where id=$1",
    )
    .bind(operation_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("load exact operation evidence");
    assert_eq!(durable_operation.0, "module.enable");
    assert_eq!(durable_operation.1, "tenant-reconciliation");
    assert_eq!(durable_operation.2, semantic_request);
    assert_eq!(durable_operation.3, Some(actor));
    assert!(durable_operation.4.starts_with("command:"));
    assert_eq!(
        durable_operation.6.as_deref(),
        Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    );
    assert_eq!(durable_operation.7.as_deref(), Some("vendor=module-enable"));
    let durable_command = sqlx::query_as::<
        _,
        (
            Uuid,
            Option<i32>,
            Option<serde_json::Value>,
            Vec<u8>,
            Option<String>,
            Uuid,
            serde_json::Value,
        ),
    >(
        "select c.id,c.response_status,c.response_body,c.request_digest,c.result_ref,
                a.correlation_id,a.detail
         from control.commands c
         join control.audit_events a on a.workshop_id=$2 and a.action='module.enable'
           and a.target_id='documents' and a.detail->>'command_id'=c.id::text
         where c.operation_id=$1",
    )
    .bind(operation_id)
    .bind(workshop_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("load exact command and audit evidence");
    assert_eq!(durable_command.1, Some(202));
    assert_eq!(durable_command.2.as_ref(), Some(&first.body));
    assert_eq!(
        durable_command.3,
        control_persistence::api_commands::request_digest(&semantic_request)
            .expect("expected command digest")
    );
    assert_eq!(durable_command.4, None);
    assert_eq!(durable_command.5, durable_operation.5);
    assert_eq!(
        durable_command.6["command_id"],
        durable_command.0.to_string()
    );
    assert_eq!(durable_command.6["result_class"], "accepted");

    let missing_dependency = enable_module(
        &state,
        scope,
        prepare_module_enable("invoice-capture").expect("invoice catalog entry"),
        1,
        "module-enable-invoice",
        W3cTraceContext::default(),
    )
    .await;
    assert!(matches!(
        missing_dependency,
        Err(WorkshopError::Conflict("enable Documents first"))
    ));
    assert!(matches!(
        enable_module(
            &state,
            scope,
            prepare_module_enable("documents").expect("documents catalog entry"),
            1,
            "module-enable-stale-cas",
            W3cTraceContext::default(),
        )
        .await,
        Err(WorkshopError::PreconditionFailed("If-Match is stale"))
    ));
    sqlx::query(
        "update control.memberships set authority_epoch=8
         where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop_id)
    .bind(actor)
    .execute(fixture.store.pool())
    .await
    .expect("rotate module authority");
    assert!(matches!(
        enable_module(
            &state,
            scope,
            prepare_module_enable("documents").expect("documents catalog entry"),
            2,
            "module-enable-after-revocation",
            W3cTraceContext::default(),
        )
        .await,
        Err(WorkshopError::Forbidden)
    ));
    let current_scope = ModuleEnableScope {
        authority_epoch: 8,
        ..scope
    };
    sqlx::query("update control.entitlements set status='revoked' where workshop_id=$1")
        .bind(workshop_id)
        .execute(fixture.store.pool())
        .await
        .expect("revoke entitlement");
    assert!(matches!(
        enable_module(
            &state,
            current_scope,
            prepare_module_enable("documents").expect("documents catalog entry"),
            2,
            "module-enable-revoked-entitlement",
            W3cTraceContext::default(),
        )
        .await,
        Err(WorkshopError::Forbidden)
    ));
    sqlx::query("update control.entitlements set status='active' where workshop_id=$1")
        .bind(workshop_id)
        .execute(fixture.store.pool())
        .await
        .expect("restore entitlement");
    sqlx::query(
        "update control.workshop_modules
         set state='installing',version=version+1
         where workshop_id=$1 and module_key='documents'",
    )
    .bind(workshop_id)
    .execute(fixture.store.pool())
    .await
    .expect("start documents installation");
    sqlx::query(
        "update control.workshop_modules
         set state='enabled',version=version+1,enabled_at=now()
         where workshop_id=$1 and module_key='documents'",
    )
    .bind(workshop_id)
    .execute(fixture.store.pool())
    .await
    .expect("finish documents installation");
    let already_enabled = enable_module(
        &state,
        current_scope,
        prepare_module_enable("documents").expect("documents catalog entry"),
        4,
        "module-enable-already-enabled",
        W3cTraceContext::default(),
    )
    .await
    .expect("complete already-enabled command");
    assert_eq!(already_enabled.status, axum::http::StatusCode::OK);
    assert_eq!(already_enabled.version, 4);
    assert_eq!(
        already_enabled.body,
        serde_json::json!({"state":"enabled","version":4})
    );
    let unchanged_effects = sqlx::query_as::<_, (i64, i64)>(
        "select
           (select count(*) from control.operations where workshop_id=$1 and kind='module.enable'),
           (select count(*) from control.audit_events where workshop_id=$1 and action='module.enable')",
    )
    .bind(workshop_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("load already-enabled no-effect evidence");
    assert_eq!(unchanged_effects, (1, 1));
    sqlx::query(
        "create function control.reject_module_enable_audit() returns trigger
         language plpgsql as $$ begin
           if new.action='module.enable' and new.target_id='invoice-capture' then
             raise exception 'forced module audit failure';
           end if;
           return new;
         end $$",
    )
    .execute(fixture.store.pool())
    .await
    .expect("create scoped late-failure function");
    sqlx::query(
        "create trigger reject_module_enable_audit before insert on control.audit_events
         for each row execute function control.reject_module_enable_audit()",
    )
    .execute(fixture.store.pool())
    .await
    .expect("create scoped late-failure trigger");
    assert!(matches!(
        enable_module(
            &state,
            current_scope,
            prepare_module_enable("invoice-capture").expect("invoice catalog entry"),
            1,
            "module-enable-late-failure",
            W3cTraceContext::default(),
        )
        .await,
        Err(WorkshopError::Persistence(_))
    ));
    let rolled_back = sqlx::query_as::<_, (i64, i64, i64)>(
        "select
           (select count(*) from control.workshop_modules
             where workshop_id=$1 and module_key='invoice-capture'),
           (select count(*) from control.operations
             where workshop_id=$1 and kind='module.enable'),
           (select count(*) from control.commands where scope=$2)",
    )
    .bind(workshop_id)
    .bind(format!("workshop:{workshop_id}:capability:invoice-capture"))
    .fetch_one(fixture.store.pool())
    .await
    .expect("load late rollback evidence");
    assert_eq!(rolled_back, (0, 1, 0));
    let counts = sqlx::query_as::<_, (i64, i64)>(
        "select (select count(*) from control.operations where workshop_id=$1),
                (select count(*) from control.commands where scope like $2)",
    )
    .bind(workshop_id)
    .bind(format!("workshop:{workshop_id}:capability:%"))
    .fetch_one(fixture.store.pool())
    .await
    .expect("load no-write counts");
    assert_eq!(counts, (1, 2));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn integration_projection_is_tenant_scoped_and_revalidates_exact_authority() {
    let fixture = fixture().await;
    let actor = user(&fixture.store, "integration-reader").await;
    let owner = user(&fixture.store, "integration-owner").await;
    let tenant = workshop(&fixture.store, "integration-projection").await;
    let other = workshop(&fixture.store, "other-integration-projection").await;
    membership(&fixture.store, tenant, owner, "owner", 1).await;
    membership(&fixture.store, tenant, actor, "viewer", 7).await;
    let database = Uuid::new_v4();
    sqlx::query(
        "insert into control.odoo_databases(
           id,workshop_id,kind,database_ref,public_hostname,label,state,routable
         ) values($1,$2,'primary',$3,$4,'Failed but selected primary','failed',true)",
    )
    .bind(database)
    .bind(tenant)
    .bind(format!("mb_{}", database.simple()))
    .bind("odoo.integration.example.test")
    .execute(fixture.store.pool())
    .await
    .expect("insert primary database");
    for (owned_workshop, service, base_url, health, desired, applied, error) in [
        (
            tenant,
            "paperless",
            "http://paperless.internal:8000",
            "degraded",
            5,
            3,
            Some("probe_failed"),
        ),
        (
            tenant,
            "odoo",
            "http://odoo.internal:8069",
            "ready",
            4,
            4,
            None,
        ),
        (
            other,
            "odoo",
            "http://other.internal:8069",
            "ready",
            1,
            1,
            None,
        ),
    ] {
        sqlx::query(
            "insert into control.service_instances(
               id,workshop_id,service,base_url,secret_ref,health,
               desired_epoch,applied_epoch,safe_error_class
             ) values($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        )
        .bind(Uuid::new_v4())
        .bind(owned_workshop)
        .bind(service)
        .bind(base_url)
        .bind(format!("docker/test/{service}"))
        .bind(health)
        .bind(desired)
        .bind(applied)
        .bind(error)
        .execute(fixture.store.pool())
        .await
        .expect("insert service instance");
    }
    let state = state(&fixture);
    let authority = state
        .authorize(
            tenant,
            actor,
            WorkshopRole::Viewer,
            7,
            WorkshopPermission::ViewWorkshop,
        )
        .await
        .expect("authorize integration reader");
    let rows = integrations(
        &state,
        authority,
        &IntegrationOrigins {
            scheme: "https".into(),
            tenant_domain: "example.test".into(),
            tenant_public_port: Some(8443),
        },
    )
    .await
    .expect("project integrations");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].service, "odoo");
    assert_eq!(rows[0].url, "http://odoo.internal:8069");
    assert_eq!(
        rows[0].external_url.as_deref(),
        Some("https://odoo.integration.example.test")
    );
    assert_eq!(rows[0].health, "ready");
    assert_eq!((rows[0].desired_epoch, rows[0].applied_epoch), (4, 4));
    assert_eq!(rows[0].error, None);
    assert_eq!(rows[1].service, "paperless");
    let paperless_url = format!(
        "https://docs-integration-projection-{}.example.test",
        tenant.simple()
    );
    assert_eq!(
        rows[1].external_url.as_deref(),
        Some(paperless_url.as_str())
    );
    assert_eq!(rows[1].error.as_deref(), Some("probe_failed"));

    sqlx::query(
        "update control.memberships set authority_epoch=8
         where workshop_id=$1 and user_id=$2",
    )
    .bind(tenant)
    .bind(actor)
    .execute(fixture.store.pool())
    .await
    .expect("rotate authority");
    assert!(matches!(
        integrations(
            &state,
            authority,
            &IntegrationOrigins {
                scheme: "https".into(),
                tenant_domain: "example.test".into(),
                tenant_public_port: None,
            },
        )
        .await,
        Err(WorkshopError::Forbidden)
    ));
    sqlx::query(
        "update control.memberships set status='revoked',revoked_at=now()
         where workshop_id=$1 and user_id=$2",
    )
    .bind(tenant)
    .bind(actor)
    .execute(fixture.store.pool())
    .await
    .expect("deactivate authority");
    assert!(matches!(
        integrations(
            &state,
            authority,
            &IntegrationOrigins {
                scheme: "https".into(),
                tenant_domain: "example.test".into(),
                tenant_public_port: None,
            },
        )
        .await,
        Err(WorkshopError::NotFound)
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[cfg(any())]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn workshop_insert_rolls_back_as_one_platform_transaction() {
    let fixture = fixture().await;
    let id = Uuid::new_v4();
    let mut tx = fixture.store.begin().await.expect("begin transaction");
    let inserted = api_workshops::insert_workshop(
        &mut tx,
        id,
        &format!("rollback-{}", id.simple()),
        "Rollback",
        &None,
        "Europe/Paris",
    )
    .await
    .expect("insert workshop");
    assert_eq!(inserted, Some(id));
    tx.rollback().await.expect("roll back workshop");
    let count: i64 = sqlx::query_scalar("select count(*) from control.workshops where id=$1")
        .bind(id)
        .fetch_one(fixture.store.pool())
        .await
        .expect("count rolled-back workshop");
    assert_eq!(count, 0);
    fixture.cleanup().await;
}

#[tokio::test]
#[cfg(any())]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn invitation_command_replays_without_repeating_durable_insert_and_rejects_substitution() {
    let fixture = fixture().await;
    let actor = user(&fixture.store, "actor").await;
    let workshop = workshop(&fixture.store, "replay").await;
    sqlx::query(
        "insert into control.memberships(workshop_id,user_id,role,status)
         values($1,$2,'owner','active')",
    )
    .bind(workshop)
    .bind(actor)
    .execute(fixture.store.pool())
    .await
    .expect("insert owner");
    let semantic = json!({"workshop_id":workshop,"email":"invitee@example.test","role":"viewer","locale":"en"});
    let scope = format!("workshop:{workshop}");
    let tenant_store = fixture.store.worker_tenant_scope();
    let mut tx = tenant_store
        .begin(workshop)
        .await
        .expect("begin tenant transaction");
    let command = match tx
        .admit_command(NewCommand {
            actor_user_id: actor,
            scope: &scope,
            command_kind: "invitation.create",
            idempotency_key: "workshop-replay",
            semantic_request: &semantic,
            expected_version: None,
        })
        .await
        .expect("admit invitation")
    {
        CommandAdmission::New { command_id } => command_id,
        other => panic!("unexpected first admission: {other:?}"),
    };
    let invitation = Uuid::new_v4();
    api_workshops::insert_invitation(
        &mut tx,
        invitation,
        workshop,
        "invitee@example.test",
        "viewer",
        "en",
        actor,
        "workshop-replay",
        OffsetDateTime::now_utc() + time::Duration::days(7),
    )
    .await
    .expect("insert invitation");
    let response = json!({"id":invitation});
    tx.complete_command(
        command,
        CommandResult {
            operation_id: None,
            response_status: 202,
            response_body: Some(&response),
            result_ref: None,
        },
    )
    .await
    .expect("complete invitation command");
    tx.commit().await.expect("commit invitation");

    let mut replay_tx = tenant_store.begin(workshop).await.expect("begin replay");
    let replay = replay_tx
        .admit_command(NewCommand {
            actor_user_id: actor,
            scope: &scope,
            command_kind: "invitation.create",
            idempotency_key: "workshop-replay",
            semantic_request: &semantic,
            expected_version: None,
        })
        .await
        .expect("replay invitation");
    assert!(matches!(
        replay,
        CommandAdmission::Replay {
            response_status: 202,
            ..
        }
    ));
    replay_tx.commit().await.expect("commit replay");

    let count: i64 = sqlx::query_scalar(
        "select count(*) from control.invitations where workshop_id=$1 and email=$2",
    )
    .bind(workshop)
    .bind("invitee@example.test")
    .fetch_one(fixture.store.pool())
    .await
    .expect("count invitation");
    assert_eq!(count, 1);

    let substitution = json!({"workshop_id":workshop,"email":"attacker@example.test","role":"viewer","locale":"en"});
    let mut mismatch_tx = tenant_store.begin(workshop).await.expect("begin mismatch");
    assert!(
        mismatch_tx
            .admit_command(NewCommand {
                actor_user_id: actor,
                scope: &scope,
                command_kind: "invitation.create",
                idempotency_key: "workshop-replay",
                semantic_request: &substitution,
                expected_version: None,
            })
            .await
            .is_err()
    );
    mismatch_tx.rollback().await.expect("roll back mismatch");
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn production_invite_revalidates_authority_then_replays_without_repeating_effect_rows() {
    let fixture = fixture().await;
    let actor = user(&fixture.store, "manager").await;
    let workshop = workshop(&fixture.store, "production-replay").await;
    sqlx::query("insert into control.memberships(workshop_id,user_id,role,status,authority_epoch) values($1,$2,'owner','active',4)")
        .bind(workshop).bind(actor).execute(fixture.store.pool()).await.expect("insert manager");
    let state = WorkshopState::new(
        fixture.persistence.clone(),
        "example.test".into(),
        "test-signing-key".into(),
        fixture.invitation_verifier.clone(),
    );
    let authority = state
        .authorize(
            workshop,
            actor,
            WorkshopRole::Owner,
            4,
            WorkshopPermission::ManageMembers,
        )
        .await
        .expect("authorize manager");
    let first = invite(
        &state,
        authority,
        "production-invite-replay",
        InviteBody {
            email: "Invitee@Example.Test".into(),
            role: WorkshopRole::Viewer,
            locale: "en".into(),
        },
        W3cTraceContext {
            trace_parent: Some("00-11111111111111111111111111111111-2222222222222222-01".into()),
            trace_state: None,
        },
    )
    .await
    .expect("first production invitation");
    let replay = invite(
        &state,
        authority,
        "production-invite-replay",
        InviteBody {
            email: "invitee@example.test".into(),
            role: WorkshopRole::Viewer,
            locale: "en".into(),
        },
        W3cTraceContext::default(),
    )
    .await
    .expect("replay production invitation");
    assert_eq!(replay.status, first.status);
    assert_eq!(replay.body, first.body);
    let counts: (i64, i64, i64) = sqlx::query_as(
        "select
           (select count(*) from control.invitations where workshop_id=$1),
           (select count(*) from control.outbox where workshop_id=$1 and kind='invitation'),
           (select count(*) from control.operations where workshop_id=$1 and kind='email.delivery')",
    ).bind(workshop).fetch_one(fixture.store.pool()).await.expect("count production invitation effects");
    assert_eq!(counts, (1, 1, 1));

    sqlx::query(
        "update control.memberships set authority_epoch=5 where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop)
    .bind(actor)
    .execute(fixture.store.pool())
    .await
    .expect("rotate authority");
    let denied = invite(
        &state,
        authority,
        "stale-authority",
        InviteBody {
            email: "other@example.test".into(),
            role: WorkshopRole::Viewer,
            locale: "en".into(),
        },
        W3cTraceContext::default(),
    )
    .await;
    assert!(matches!(
        denied,
        Err(control_api::workshops::WorkshopError::Forbidden)
    ));
    let command_count: i64 = sqlx::query_scalar(
        "select count(*) from control.commands where idempotency_key='stale-authority'",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("count denied commands");
    assert_eq!(command_count, 0);
    fixture.cleanup().await;
}

async fn creation_release_fixture(store: &Store, status: &str) -> String {
    let id = format!("odoo-2026.09.14-{}", Uuid::new_v4().simple());
    let digest = format!("sha256:{}", Uuid::new_v4().simple().to_string().repeat(2));
    sqlx::query("insert into control.application_releases(id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,publication_idempotency_key,publication_request_digest,status,version) values($1,repeat('a',40),'19.0',$2,$2,'{}','{}','[{}]',$2,'{}','{}','mb_control/v1',1,'A','[]','{}','oci://signature','oci://extension-signature','oci://sbom',now(),$1,$3,$4,1)")
        .bind(&id).bind(&digest).bind(vec![7_u8;32]).bind(status).execute(store.pool()).await.unwrap();
    id
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn production_create_replays_exact_response_without_duplicate_tenant_or_operation() {
    let fixture = fixture().await;
    let actor = user(&fixture.store, "creator").await;
    let state = WorkshopState::new(
        fixture.persistence.clone(),
        "example.test".into(),
        "test-signing-key".into(),
        fixture.invitation_verifier.clone(),
    );
    let slug = format!("created-{}", Uuid::new_v4().simple());
    let body = || CreateWorkshop {
        slug: slug.clone(),
        display_name: " Created workshop ".into(),
        country_code: Some("FR".into()),
        time_zone: "Europe/Paris".into(),
    };
    // Missing or merely prepared releases must leave no tenant or command behind.
    for release_status in [None, Some("prepared")] {
        if let Some(status) = release_status {
            creation_release_fixture(&fixture.store, status).await;
        }
        let error = match create_workshop(
            &state,
            actor,
            "production-create-replay",
            body(),
            W3cTraceContext::default(),
        )
        .await
        {
            Err(error) => error,
            Ok(_) => panic!("creation must require a deployed release"),
        };
        assert!(
            matches!(error,WorkshopError::Conflict(message) if message.contains("deploy a release"))
        );
        use axum::response::IntoResponse;
        assert_eq!(
            error.into_response().status(),
            axum::http::StatusCode::CONFLICT
        );
        let counts:(i64,i64,i64,i64)=sqlx::query_as("select (select count(*) from control.workshops),(select count(*) from control.odoo_databases),(select count(*) from control.operations where kind='tenant.provision'),(select count(*) from control.commands where idempotency_key='production-create-replay')").fetch_one(fixture.store.pool()).await.unwrap();
        assert_eq!(counts, (0, 0, 0, 0));
    }
    let active_release = creation_release_fixture(&fixture.store, "active").await;
    let first = create_workshop(
        &state,
        actor,
        "production-create-replay",
        body(),
        W3cTraceContext::default(),
    )
    .await
    .expect("create workshop");
    // A completed intent still replays if the active release later changes.
    sqlx::query(
        "update control.application_releases set status='retained',version=version+1 where id=$1",
    )
    .bind(&active_release)
    .execute(fixture.store.pool())
    .await
    .unwrap();
    let replay = create_workshop(
        &state,
        actor,
        "production-create-replay",
        body(),
        W3cTraceContext::default(),
    )
    .await
    .expect("replay workshop creation");
    assert_eq!(replay.status, first.status);
    assert_eq!(replay.body, first.body);
    let workshop_id = first.body["id"].as_str().expect("workshop id");
    let counts: (i64, i64, i64) = sqlx::query_as(
        "select
           (select count(*) from control.workshops where id=$1::uuid),
           (select count(*) from control.operations where workshop_id=$1::uuid and kind='tenant.provision'),
           (select count(*) from control.audit_events where workshop_id=$1::uuid and action='workshop.create')",
    )
    .bind(workshop_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("count workshop creation effects");
    assert_eq!(counts, (1, 1, 1));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL with control_api role and creates a disposable database"]
async fn workshop_creation_reports_route_publication_fence_and_rolls_back_command() {
    use axum::response::IntoResponse;

    let fixture = fixture().await;
    creation_release_fixture(&fixture.store, "active").await;
    let actor = user(&fixture.store, "fenced-creator").await;
    sqlx::raw_sql(
        "update control.route_set_publication_protocol_state
         set mode='generation_v1',activation_epoch=1,activated_at=now(),
             normal_ready=true,recovery_ready=true,startup_ready=true,release_ready=true;
         insert into control.deployment_driver_operations
             (idempotency_key,action,request_digest,safe_error)
         values ('workshop-fence-test','release',repeat('a',64),'runtime_outcome_unknown');
         update control.deployment_driver_resource_leases
         set state='quarantined',authority_kind='release',fence_token=1,
             driver_operation_id=(select id from control.deployment_driver_operations
                                  where idempotency_key='workshop-fence-test'),
             lease_owner=gen_random_uuid(),heartbeat_at=now(),quarantined_at=now(),
             safe_error='runtime_outcome_unknown'
         where resource_key='runtime/shared-odoo';",
    )
    .execute(fixture.store.pool())
    .await
    .expect("seed routing quarantine");

    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").expect("admin URL");
    let slash = admin_url.rfind('/').expect("database path");
    let role_url = format!(
        "{}{}?options=-c%20role%3Dcontrol_api",
        &admin_url[..=slash],
        fixture.database_name,
    );
    let api_store = Store::connect(&role_url).await.expect("connect API role");
    let role: String = sqlx::query_scalar("select current_user::text")
        .fetch_one(api_store.pool())
        .await
        .expect("check API role");
    assert_eq!(role, "control_api");
    let state = WorkshopState::new(
        WorkshopPersistence::new(api_store.clone(), api_store.worker_tenant_scope()),
        "example.test".into(),
        "test-signing-key".into(),
        fixture.invitation_verifier.clone(),
    );
    let body = || CreateWorkshop {
        slug: "fenced-workshop".into(),
        display_name: "Fenced workshop".into(),
        country_code: Some("FR".into()),
        time_zone: "Europe/Paris".into(),
    };
    let error = match create_workshop(
        &state,
        actor,
        "fenced-create",
        body(),
        W3cTraceContext::default(),
    )
    .await
    {
        Err(error) => error,
        Ok(_) => panic!("quarantined routing must block creation"),
    };
    assert!(
        matches!(error, WorkshopError::Conflict(message) if message.contains("platform routing"))
    );
    assert_eq!(
        error.into_response().status(),
        axum::http::StatusCode::CONFLICT
    );
    let counts: (i64, i64) = sqlx::query_as(
        "select (select count(*) from control.workshops where slug='fenced-workshop'),
                (select count(*) from control.commands where idempotency_key='fenced-create')",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("check rollback");
    assert_eq!(counts, (0, 0));

    sqlx::query(
        "update control.deployment_driver_resource_leases
         set state='idle',authority_kind=null,driver_operation_id=null,lease_owner=null,
             heartbeat_at=null,quarantined_at=null,safe_error=null
         where resource_key='runtime/shared-odoo'",
    )
    .execute(fixture.store.pool())
    .await
    .expect("finish routing recovery");
    let result = create_workshop(
        &state,
        actor,
        "fenced-create",
        body(),
        W3cTraceContext::default(),
    )
    .await
    .expect("same command succeeds after recovery");
    assert_eq!(result.status, axum::http::StatusCode::ACCEPTED);
    drop((state, api_store));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn membership_mutations_replay_reject_substitution_and_roll_back_stale_cas() {
    let fixture = fixture().await;
    let actor = user(&fixture.store, "owner").await;
    let target = user(&fixture.store, "member").await;
    let substitute = user(&fixture.store, "substitute").await;
    let workshop = workshop(&fixture.store, "membership-workflows").await;
    membership(&fixture.store, workshop, actor, "owner", 7).await;
    membership(&fixture.store, workshop, target, "viewer", 2).await;
    membership(&fixture.store, workshop, substitute, "viewer", 1).await;
    let state = state(&fixture);
    let authority = state
        .authorize(
            workshop,
            actor,
            WorkshopRole::Owner,
            7,
            WorkshopPermission::ManageMembers,
        )
        .await
        .expect("authorize owner");
    let first = update_member(
        &state,
        authority,
        target,
        1,
        "member-update",
        RoleBody {
            role: WorkshopRole::StudioManager,
        },
        W3cTraceContext::default(),
    )
    .await
    .expect("update member");
    let replay = update_member(
        &state,
        authority,
        target,
        1,
        "member-update",
        RoleBody {
            role: WorkshopRole::StudioManager,
        },
        W3cTraceContext::default(),
    )
    .await
    .expect("replay update");
    assert_eq!(replay.body, first.body);
    assert!(matches!(
        update_member(
            &state,
            authority,
            target,
            1,
            "member-update",
            RoleBody {
                role: WorkshopRole::Viewer,
            },
            W3cTraceContext::default()
        )
        .await,
        Err(WorkshopError::Command(_))
    ));

    assert!(matches!(
        remove_member(
            &state,
            authority,
            target,
            99,
            "member-remove-stale",
            W3cTraceContext::default()
        )
        .await,
        Err(WorkshopError::PreconditionFailed(_))
    ));
    let state_after: (String, i64) = sqlx::query_as(
        "select status,version from control.memberships where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop)
    .bind(target)
    .fetch_one(fixture.store.pool())
    .await
    .expect("member state");
    assert_eq!(state_after, ("active".into(), 2));
    let denied_commands: i64 = sqlx::query_scalar(
        "select count(*) from control.commands where idempotency_key='member-remove-stale'",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("rolled back command");
    assert_eq!(denied_commands, 0);

    let removed = remove_member(
        &state,
        authority,
        target,
        2,
        "member-remove",
        W3cTraceContext::default(),
    )
    .await
    .expect("remove member");
    let removed_replay = remove_member(
        &state,
        authority,
        target,
        2,
        "member-remove",
        W3cTraceContext::default(),
    )
    .await
    .expect("replay removal");
    assert_eq!(removed_replay.body, removed.body);
    assert!(matches!(
        remove_member(
            &state,
            authority,
            target,
            99,
            "member-remove",
            W3cTraceContext::default()
        )
        .await,
        Err(WorkshopError::Command(_))
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn invitation_management_replays_and_revalidates_durable_authority() {
    let fixture = fixture().await;
    let actor = user(&fixture.store, "owner").await;
    let workshop = workshop(&fixture.store, "invitation-workflows").await;
    membership(&fixture.store, workshop, actor, "owner", 3).await;
    let state = state(&fixture);
    let authority = state
        .authorize(
            workshop,
            actor,
            WorkshopRole::Owner,
            3,
            WorkshopPermission::ManageMembers,
        )
        .await
        .expect("authorize owner");
    let created = invite(
        &state,
        authority,
        "invite-create",
        InviteBody {
            email: "person@example.test".into(),
            role: WorkshopRole::Viewer,
            locale: "en".into(),
        },
        W3cTraceContext::default(),
    )
    .await
    .expect("create invitation");
    let invitation =
        Uuid::parse_str(created.body["id"].as_str().expect("invitation id")).expect("uuid");
    let resent = resend_invitation(
        &state,
        actor,
        invitation,
        "invite-resend",
        W3cTraceContext::default(),
    )
    .await
    .expect("resend");
    let replay = resend_invitation(
        &state,
        actor,
        invitation,
        "invite-resend",
        W3cTraceContext::default(),
    )
    .await
    .expect("replay resend");
    assert_eq!(replay.body, resent.body);
    let counts: (i32, i64) = sqlx::query_as(
        "select sent_count,(select count(*) from control.outbox where invitation_id=$1) from control.invitations where id=$1")
        .bind(invitation).fetch_one(fixture.store.pool()).await.expect("invitation effects");
    assert_eq!(counts, (2, 2));
    let revoked = revoke_invitation(&state, actor, invitation, "invite-revoke")
        .await
        .expect("revoke");
    let revoked_replay = revoke_invitation(&state, actor, invitation, "invite-revoke").await;
    assert!(matches!(revoked_replay, Err(WorkshopError::NotFound)));
    assert_eq!(revoked.status.as_u16(), 204);

    let substitute = invite(
        &state,
        authority,
        "invite-substitute-create",
        InviteBody {
            email: "substitute@example.test".into(),
            role: WorkshopRole::Viewer,
            locale: "en".into(),
        },
        W3cTraceContext::default(),
    )
    .await
    .expect("create substitute invitation");
    let substitute_id =
        Uuid::parse_str(substitute.body["id"].as_str().expect("substitute id")).expect("uuid");
    assert!(matches!(
        revoke_invitation(&state, actor, substitute_id, "invite-revoke").await,
        Err(WorkshopError::Command(_))
    ));
    let still_live: bool =
        sqlx::query_scalar("select revoked_at is null from control.invitations where id=$1")
            .bind(substitute_id)
            .fetch_one(fixture.store.pool())
            .await
            .expect("substitute state");
    assert!(still_live);

    sqlx::query(
        "update control.memberships set authority_epoch=4 where workshop_id=$1 and user_id=$2",
    )
    .bind(workshop)
    .bind(actor)
    .execute(fixture.store.pool())
    .await
    .expect("rotate authority");
    assert!(matches!(
        invite(
            &state,
            authority,
            "stale-invite",
            InviteBody {
                email: "stale@example.test".into(),
                role: WorkshopRole::Viewer,
                locale: "en".into(),
            },
            W3cTraceContext::default()
        )
        .await,
        Err(WorkshopError::Forbidden)
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn invitation_acceptance_binds_identity_and_rolls_back_forbidden_identity() {
    let fixture = fixture().await;
    let inviter = user(&fixture.store, "inviter").await;
    let workshop = workshop(&fixture.store, "accept-invitation").await;
    membership(&fixture.store, workshop, inviter, "owner", 1).await;
    let invitation = Uuid::new_v4();
    sqlx::query("insert into control.invitations(id,workshop_id,email,role,locale,invited_by,idempotency_key,expires_at) values($1,$2,'accepted@example.test','viewer','en',$3,'seed-accept',now()+interval '1 day')")
        .bind(invitation).bind(workshop).bind(inviter).execute(fixture.store.pool()).await
        .expect("seed invitation");
    let state = state(&fixture);
    let claims = verified_invitation(&fixture.invitation_verifier, invitation, 1);
    let untrusted_verifier = InvitationVerifier::from_ed_pem(
        "test-1".into(),
        include_bytes!("../../../test-fixtures/invitation-public.pem"),
    )
    .expect("untrusted verifier instance");
    let wrong_verifier = accept_invitation(
        &state,
        untrusted_verifier
            .bind_identity(
                verified_invitation(&untrusted_verifier, invitation, 1),
                "issuer".into(),
                "subject".into(),
                "accepted@example.test".into(),
            )
            .expect("untrusted verifier binds its own claim"),
        "accept-wrong-verifier",
        W3cTraceContext::default(),
    )
    .await;
    assert!(matches!(wrong_verifier, Err(WorkshopError::NotFound)));
    let denied = accept_invitation(
        &state,
        fixture
            .invitation_verifier
            .bind_identity(
                claims,
                "issuer".into(),
                "wrong".into(),
                "wrong@example.test".into(),
            )
            .expect("bind denied identity"),
        "accept-denied",
        W3cTraceContext::default(),
    )
    .await;
    assert!(matches!(denied, Err(WorkshopError::Forbidden)));
    let denied_rows: (i64, i64) = sqlx::query_as(
        "select (select count(*) from control.users where email='wrong@example.test'),(select count(*) from control.commands where idempotency_key='accept-denied')")
        .fetch_one(fixture.store.pool()).await.expect("denied mutation counts");
    assert_eq!(denied_rows, (0, 0));

    let accepted = accept_invitation(
        &state,
        fixture
            .invitation_verifier
            .bind_identity(
                claims,
                "issuer".into(),
                "subject".into(),
                "accepted@example.test".into(),
            )
            .expect("bind accepted identity"),
        "accept-success",
        W3cTraceContext::default(),
    )
    .await
    .expect("accept invitation");
    assert_eq!(accepted.status.as_u16(), 202);
    let repeated = accept_invitation(
        &state,
        fixture
            .invitation_verifier
            .bind_identity(
                claims,
                "issuer".into(),
                "subject".into(),
                "accepted@example.test".into(),
            )
            .expect("bind replay identity"),
        "accept-success",
        W3cTraceContext::default(),
    )
    .await;
    assert!(matches!(repeated, Err(WorkshopError::NotFound)));
    let effects: (i64, i64, i64) = sqlx::query_as(
        "select (select count(*) from control.memberships where workshop_id=$1 and status='active'),(select count(*) from control.commands where idempotency_key='accept-success'),(select count(*) from control.operations where workshop_id=$1 and kind='membership.reconcile')")
        .bind(workshop).fetch_one(fixture.store.pool()).await.expect("accept effects");
    assert_eq!(effects, (2, 1, 1));

    let second = Uuid::new_v4();
    sqlx::query("insert into control.invitations(id,workshop_id,email,role,locale,invited_by,idempotency_key,expires_at) values($1,$2,'accepted@example.test','viewer','en',$3,'seed-substitute',now()+interval '1 day')")
        .bind(second).bind(workshop).bind(inviter).execute(fixture.store.pool()).await
        .expect("seed substitute invitation");
    assert!(matches!(
        accept_invitation(
            &state,
            fixture
                .invitation_verifier
                .bind_identity(
                    verified_invitation(&fixture.invitation_verifier, second, 1),
                    "issuer".into(),
                    "subject".into(),
                    "accepted@example.test".into(),
                )
                .expect("bind substitute identity"),
            "accept-success",
            W3cTraceContext::default()
        )
        .await,
        Err(WorkshopError::Command(_))
    ));
    let second_live: bool =
        sqlx::query_scalar("select accepted_at is null from control.invitations where id=$1")
            .bind(second)
            .fetch_one(fixture.store.pool())
            .await
            .expect("substitute invitation state");
    assert!(second_live);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn ownership_transfer_is_bound_replayable_and_atomic() {
    let fixture = fixture().await;
    let owner = user(&fixture.store, "owner").await;
    let recipient = user(&fixture.store, "recipient").await;
    let outsider = user(&fixture.store, "outsider").await;
    let workshop = workshop(&fixture.store, "ownership-workflows").await;
    membership(&fixture.store, workshop, owner, "owner", 5).await;
    membership(&fixture.store, workshop, recipient, "viewer", 2).await;
    membership(&fixture.store, workshop, outsider, "viewer", 1).await;
    let state = state(&fixture);
    let authority = state
        .authorize(
            workshop,
            owner,
            WorkshopRole::Owner,
            5,
            WorkshopPermission::TransferOwnership,
        )
        .await
        .expect("authorize owner");
    let created = create_ownership_transfer(&state, authority, recipient, 1, "transfer-create")
        .await
        .expect("create transfer");
    let replay = create_ownership_transfer(&state, authority, recipient, 1, "transfer-create")
        .await
        .expect("replay transfer");
    assert_eq!(replay.body, created.body);
    assert!(matches!(
        create_ownership_transfer(&state, authority, outsider, 1, "transfer-create").await,
        Err(WorkshopError::Command(_))
    ));
    let transfer =
        Uuid::parse_str(created.body["id"].as_str().expect("transfer id")).expect("uuid");
    assert!(matches!(
        prepare_ownership_acceptance(&state, outsider, transfer).await,
        Err(WorkshopError::Forbidden)
    ));
    let prepared = prepare_ownership_acceptance(&state, recipient, transfer)
        .await
        .expect("prepare acceptance");
    let accepted = accept_ownership_transfer(
        &state,
        prepared,
        2,
        "transfer-accept",
        W3cTraceContext::default(),
    )
    .await
    .expect("accept transfer");
    assert_eq!(accepted.status.as_u16(), 200);
    let replay_prepared = prepare_ownership_acceptance(&state, recipient, transfer)
        .await
        .expect("prepare replay");
    let replayed_acceptance = accept_ownership_transfer(
        &state,
        replay_prepared,
        2,
        "transfer-accept",
        W3cTraceContext::default(),
    )
    .await
    .expect("replay acceptance");
    assert_eq!(replayed_acceptance.body, accepted.body);
    let roles: Vec<(Uuid, String)> = sqlx::query_as(
        "select user_id,role from control.memberships where workshop_id=$1 order by user_id",
    )
    .bind(workshop)
    .fetch_all(fixture.store.pool())
    .await
    .expect("roles");
    assert!(roles.contains(&(owner, "studio_manager".into())));
    assert!(roles.contains(&(recipient, "owner".into())));
    assert!(matches!(
        create_ownership_transfer(&state, authority, outsider, 3, "transfer-stale-authority").await,
        Err(WorkshopError::Forbidden)
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL with control_api role and creates a disposable database"]
async fn members_read_pending_and_reconciled_projections_under_api_role() {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").expect("admin URL");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect role setup");
    sqlx::raw_sql("do $$ begin if not exists(select 1 from pg_roles where rolname='control_tenant_api') then create role control_tenant_api nologin nosuperuser nobypassrls; end if; end $$;")
        .execute(&admin).await.expect("ensure tenant API test role before migrations");
    admin.close().await;
    let fixture = fixture().await;
    let actor = user(&fixture.store, "members-owner").await;
    let outsider = user(&fixture.store, "members-outsider").await;
    let workshop_id = workshop(&fixture.store, "pending-members").await;
    let other = workshop(&fixture.store, "other-members").await;
    membership(&fixture.store, workshop_id, actor, "owner", 1).await;
    membership(&fixture.store, other, outsider, "owner", 1).await;

    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").expect("admin URL");
    let slash = admin_url.rfind('/').expect("database path");
    let role_url = format!(
        "{}{}?options=-c%20role%3Dcontrol_api",
        &admin_url[..=slash],
        fixture.database_name,
    );
    let api_store = Store::connect(&role_url).await.expect("connect API role");
    let role: String = sqlx::query_scalar("select current_user::text")
        .fetch_one(api_store.pool())
        .await
        .expect("read API role");
    assert_eq!(role, "control_api");
    let tenant_url = role_url.replace("role%3Dcontrol_api", "role%3Dcontrol_tenant_api");
    let tenant_store = control_persistence::TenantStore::connect(&tenant_url)
        .await
        .expect("connect tenant API role");
    let state = WorkshopState::new(
        WorkshopPersistence::new(api_store.clone(), tenant_store),
        "example.test".into(),
        "key".into(),
        fixture.invitation_verifier.clone(),
    );
    let claim = state
        .authorize(
            workshop_id,
            actor,
            WorkshopRole::Owner,
            1,
            WorkshopPermission::ViewWorkshop,
        )
        .await
        .expect("authorize member read");
    let members = control_api::workshops::members(&state, claim)
        .await
        .expect("read pending members");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].id, actor);
    assert!(members[0].targets.is_empty());
    assert_eq!(members[0].operation_id, None);
    assert_eq!(members[0].operation_state, None);

    sqlx::query("insert into control.membership_targets(workshop_id,user_id,target,desired_epoch) values($1,$2,'odoo',1)")
        .bind(workshop_id).bind(actor).execute(fixture.store.pool()).await.expect("insert pending target");
    let operation = Uuid::new_v4();
    sqlx::query("insert into control.operations(id,kind,queue,workshop_id,target_user_id,payload,requested_by,correlation_id,idempotency_key) values($1,'membership.reconcile','membership',$2,$3,'{}',$3,$4,$5)")
        .bind(operation).bind(workshop_id).bind(actor).bind(Uuid::new_v4())
        .bind(format!("members-{operation}")).execute(fixture.store.pool()).await.expect("insert reconciliation");
    let members = control_api::workshops::members(&state, claim)
        .await
        .expect("read reconciliation projection");
    assert_eq!(members.len(), 1);
    assert_eq!(
        members[0].id, actor,
        "member identity must not decode the operation id"
    );
    assert_eq!(members[0].operation_id, Some(operation));
    assert_eq!(members[0].operation_state.as_deref(), Some("pending"));
    assert_eq!(
        serde_json::to_value(&members[0].targets).unwrap()["odoo"]["state"],
        "pending"
    );
    api_store.pool().close().await;
    fixture.cleanup().await;
}
